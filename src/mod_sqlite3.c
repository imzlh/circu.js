/*
 * circu.js
 *
 * Copyright (c) 2023-present Saúl Ibarra Corretgé <s@saghul.net>
 * Copyright (c) 2025-2026 iz
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include "private.h"
#include "capability.h"

#include <sqlite3.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>

#include "sqlite-error-names.h"

#define TJS_SQLITE3_MAX_SAFE_INTEGER INT64_C(9007199254740991)

static JSClassID tjs_sqlite3_class_id;

#ifdef TJS_SQLITE_HAS_SESSION
typedef struct TJSSqlite3Session TJSSqlite3Session;
#endif

typedef struct {
    sqlite3 *handle;
    unsigned references;
    unsigned backups;
    unsigned callbacks;
    bool closed;
#ifdef TJS_SQLITE_HAS_SESSION
    TJSSqlite3Session *sessions;
#endif
} TJSSqlite3Handle;

#ifdef TJS_SQLITE_HAS_SESSION
static void tjs_sqlite3_invalidate_sessions(TJSSqlite3Handle *database);
#endif

static void tjs_sqlite3_release_handle(JSRuntime *rt, TJSSqlite3Handle *h) {
    if (--h->references != 0)
        return;
    if (h->handle)
        sqlite3_close_v2(h->handle);
    js_free_rt(rt, h);
}

static void tjs_sqlite3_finalizer(JSRuntime *rt, JSValue val) {
    TJSSqlite3Handle *h = JS_GetOpaque(val, tjs_sqlite3_class_id);
    if (!h) {
        return;
    }
    h->closed = true;
#ifdef TJS_SQLITE_HAS_SESSION
    tjs_sqlite3_invalidate_sessions(h);
#endif
    tjs_sqlite3_release_handle(rt, h);
}

static JSClassDef tjs_sqlite3_class = {
    "Handle",
    .finalizer = tjs_sqlite3_finalizer,
};

static JSValue tjs_new_sqlite3(JSContext *ctx, sqlite3 *handle) {
    TJSSqlite3Handle *h;
    JSValue obj;

    obj = JS_NewObjectClass(ctx, tjs_sqlite3_class_id);
    if (JS_IsException(obj)) {
        return obj;
    }

    h = js_mallocz(ctx, sizeof(*h));
    if (!h) {
        JS_FreeValue(ctx, obj);
        return JS_EXCEPTION;
    }

    h->handle = handle;
    h->references = 1;

    JS_SetOpaque(obj, h);
    return obj;
}

static TJSSqlite3Handle *tjs_sqlite3_get(JSContext *ctx, JSValue obj) {
    return JS_GetOpaque2(ctx, obj, tjs_sqlite3_class_id);
}

static TJSSqlite3Handle *tjs_sqlite3_get_open(JSContext *ctx, JSValue obj) {
    TJSSqlite3Handle *h = tjs_sqlite3_get(ctx, obj);
    if (!h) {
        return NULL;
    }
    if (!h->handle || h->closed) {
        tjs_throw_errno_msg(ctx, UV_EBADF, "database closed");
        return NULL;
    }
    return h;
}

static JSClassID tjs_sqlite3_stmt_class_id;
static JSClassID tjs_sqlite3_backup_class_id;

typedef struct {
    sqlite3_backup *handle;
    sqlite3 *destination;
    TJSSqlite3Handle *source;
    JSValue owner;
    bool done;
} TJSSqlite3Backup;

static int tjs_sqlite3_backup_release(JSRuntime *rt, TJSSqlite3Backup *backup) {
    int result = SQLITE_OK;
    if (backup->handle) {
        result = sqlite3_backup_finish(backup->handle);
        backup->handle = NULL;
    }
    if (backup->destination) {
        sqlite3_close_v2(backup->destination);
        backup->destination = NULL;
    }
    if (backup->source) {
        TJSSqlite3Handle *source = backup->source;
        backup->source = NULL;
        source->backups--;
        if (source->closed && source->backups == 0 && source->handle) {
            sqlite3_close_v2(source->handle);
            source->handle = NULL;
        }
        tjs_sqlite3_release_handle(rt, source);
    }
    JSValue owner = backup->owner;
    backup->owner = JS_UNDEFINED;
    JS_FreeValueRT(rt, owner);
    return result;
}

static void tjs_sqlite3_backup_finalizer(JSRuntime *rt, JSValue value) {
    TJSSqlite3Backup *backup = JS_GetOpaque(value, tjs_sqlite3_backup_class_id);
    if (!backup)
        return;
    tjs_sqlite3_backup_release(rt, backup);
    js_free_rt(rt, backup);
}

static void tjs_sqlite3_backup_mark(JSRuntime *rt, JSValue value, JS_MarkFunc *mark) {
    TJSSqlite3Backup *backup = JS_GetOpaque(value, tjs_sqlite3_backup_class_id);
    if (backup)
        JS_MarkValue(rt, backup->owner, mark);
}

static JSClassDef tjs_sqlite3_backup_class = {
    "SQLiteBackup",
    .finalizer = tjs_sqlite3_backup_finalizer,
    .gc_mark = tjs_sqlite3_backup_mark,
};

typedef struct {
    sqlite3_stmt *stmt;
    int read_big_ints;
    bool executing;
} TJSSqlite3Stmt;

static void tjs_sqlite3_stmt_finalizer(JSRuntime *rt, JSValue val) {
    TJSSqlite3Stmt *h = JS_GetOpaque(val, tjs_sqlite3_stmt_class_id);
    if (!h) {
        return;
    }
    if (h->stmt) {
        sqlite3_reset(h->stmt);
        sqlite3_finalize(h->stmt);
    }
    js_free_rt(rt, h);
}

static JSClassDef tjs_sqlite3_stmt_class = {
    "Statement",
    .finalizer = tjs_sqlite3_stmt_finalizer,
};

static JSValue tjs_new_sqlite3_stmt(JSContext *ctx, sqlite3_stmt *stmt) {
    TJSSqlite3Stmt *h;
    JSValue obj;

    obj = JS_NewObjectClass(ctx, tjs_sqlite3_stmt_class_id);
    if (JS_IsException(obj)) {
        return obj;
    }

    h = js_mallocz(ctx, sizeof(*h));
    if (!h) {
        JS_FreeValue(ctx, obj);
        return JS_EXCEPTION;
    }

    h->stmt = stmt;

    JS_SetOpaque(obj, h);
    return obj;
}

static TJSSqlite3Stmt *tjs_sqlite3_stmt_get(JSContext *ctx, JSValue obj) {
    TJSSqlite3Stmt *statement = JS_GetOpaque2(ctx, obj, tjs_sqlite3_stmt_class_id);
    if (statement && statement->executing) {
        JS_ThrowTypeError(ctx, "This statement is busy executing a query");
        return NULL;
    }
    return statement;
}

static int tjs__sqlite3_reset(TJSSqlite3Stmt *statement) {
    statement->executing = true;
    int status = sqlite3_reset(statement->stmt);
    statement->executing = false;
    return status;
}

static JSValue tjs_sqlite3_error_code_name(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1)
        return JS_ThrowTypeError(ctx, "errorCodeName(code) requires a result code");
    if (!JS_IsNumber(argv[0]))
        return JS_ThrowTypeError(ctx, "result code must be a number");
    double code;
    if (JS_ToFloat64(ctx, &code, argv[0]))
        return JS_EXCEPTION;
    if (!(code >= 0 && code <= INT_MAX) || code != (int)code)
        return JS_UNDEFINED;
    const char *name = tjs_sqlite3_error_name((int)code);
    return name ? JS_NewString(ctx, name) : JS_UNDEFINED;
}

JSValue tjs_throw_sqlite3_errno(JSContext *ctx, int err) {
    JSValue obj;
    obj = JS_NewError(ctx);
    JS_DefinePropertyValueStr(ctx,
                              obj,
                              "message",
                              JS_NewString(ctx, sqlite3_errstr(err)),
                              JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);
    JS_DefinePropertyValueStr(ctx, obj, "errno", JS_NewInt32(ctx, err), JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);
    if (JS_IsException(obj)) {
        obj = JS_NULL;
    }
    return JS_Throw(ctx, obj);
}

static JSValue tjs_sqlite3_error_code_name(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "errorCodeName(errno) requires a result code");
    }
    int result_code;
    if (JS_ToInt32(ctx, &result_code, argv[0])) {
        return JS_EXCEPTION;
    }
    switch (result_code) {
#include "sqlite3-error-names.inc"
        default:
            return JS_UNDEFINED;
    }
}

/**
 * Node reports SQLite's *extended* result code and the detailed sqlite3_errmsg,
 * so five distinguishable constraint failures stay distinguishable: UNIQUE 2067,
 * PRIMARY KEY 1555, NOT NULL 1299, CHECK 275, FOREIGN KEY 787. The primary code
 * is 19 for all five and sqlite3_errstr() is "constraint failed" for all five,
 * so without this they collapse into one error a caller cannot branch on.
 *
 * Both values live on the *connection*, not the statement, so only a caller
 * holding a db handle can reach them. The connection reports its most recent
 * error, so trust it only when that error is the one being thrown: compare
 * masked, since `err` from step/exec is the primary code. That check is what
 * keeps a stale errmsg from a previous failure off this error.
 *
 * sqlite3_extended_result_codes() is NOT a prerequisite: it only sets
 * db->errMask, which sqlite3_errcode() applies and sqlite3_extended_errcode()
 * does not. And sqlite3_errstr() masks to the primary code internally, so
 * passing the extended code still yields the primary string Node puts in
 * `errstr`.
 */
static JSValue tjs__sqlite3_error(JSContext *ctx, sqlite3 *db, int err, int sql_offset) {
    int extended = err;
    int position = -1;
    const char *msg = NULL;
    if (db) {
        int db_err = sqlite3_extended_errcode(db);
        if ((db_err & 0xff) == (err & 0xff) && db_err != SQLITE_OK) {
            extended = db_err;
            msg = sqlite3_errmsg(db);
#if SQLITE_VERSION_NUMBER >= 3038000
            if (sql_offset >= 0) position = sqlite3_error_offset(db);
#endif
        }
    }
    JSValue obj = JS_NewError(ctx);
    if (JS_IsException(obj)) return obj;
    JS_DefinePropertyValueStr(ctx,
                              obj,
                              "message",
                              JS_NewString(ctx, msg ? msg : sqlite3_errstr(err)),
                              JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);
    JS_DefinePropertyValueStr(ctx, obj, "errno", JS_NewInt32(ctx, extended), JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);
    JS_DefinePropertyValueStr(ctx,
                              obj,
                              "errstr",
                              JS_NewString(ctx, sqlite3_errstr(extended)),
                              JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);
    if (position >= 0) {
        JS_DefinePropertyValueStr(ctx, obj, "byteOffset", JS_NewInt64(ctx, (int64_t)sql_offset + position),
                                  JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);
    }
    return JS_Throw(ctx, obj);
}

static JSValue tjs_sqlite3_open(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "open(path, flags) requires a path and flags");
    }
    const char *db_name = JS_ToCString(ctx, argv[0]);

    if (!db_name) {
        return JS_EXCEPTION;
    }

    int flags;
    if (JS_ToInt32(ctx, &flags, argv[1])) {
        JS_FreeCString(ctx, db_name);
        return JS_EXCEPTION;
    }

    int access_flags = flags & (SQLITE_OPEN_READONLY | SQLITE_OPEN_READWRITE |
                                SQLITE_OPEN_CREATE);
    if (access_flags != SQLITE_OPEN_READONLY &&
        access_flags != SQLITE_OPEN_READWRITE &&
        access_flags != (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)) {
        JS_FreeCString(ctx, db_name);
        return JS_ThrowTypeError(ctx, "invalid sqlite open access flags");
    }

    TJSCapabilityMask mask = TJS_CAP_IO;
    if (flags & (SQLITE_OPEN_READONLY | SQLITE_OPEN_READWRITE)) mask |= TJS_CAP_IO_READ;
    if (flags & (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)) mask |= TJS_CAP_IO_WRITE;
    TJS_CAPABILITY(tjs__capability_io(ctx, mask, TJS_CAP_FLAG_REPLACEABLE, "sqlite3.open", db_name), JS_FreeCString(ctx, db_name));

    sqlite3 *handle = NULL;
    int r = sqlite3_open_v2(db_name, &handle, flags, NULL);

    JS_FreeCString(ctx, db_name);

    if (r != SQLITE_OK) {
        /* sqlite3_open_v2 may return a partially initialized handle on
         * failure.  Always close it before propagating the error. */
        if (handle)
            sqlite3_close_v2(handle);
        return tjs_throw_sqlite3_errno(ctx, r);
    }

    // Enable sqlite extensions (but only via C calls)
#ifdef SQLITE_HAS_LOAD_EXTENSION
    r = sqlite3_db_config(handle, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, NULL);
    if (r != SQLITE_OK) {
        sqlite3_close_v2(handle);
        return tjs_throw_sqlite3_errno(ctx, r);
    }
#endif

    JSValue obj = tjs_new_sqlite3(ctx, handle);
    if (JS_IsException(obj)) {
        sqlite3_close_v2(handle);
    }

    return obj;
}

static JSValue tjs_sqlite3_close(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Handle *h = tjs_sqlite3_get(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }
    if (!h->handle || h->closed) {
        return JS_UNDEFINED;
    }
    if (h->callbacks != 0) {
        JSValue error = JS_NewError(ctx);
        if (JS_IsException(error))
            return error;
        JS_DefinePropertyValueStr(ctx, error, "message", JS_NewString(ctx, "database cannot be closed while in a callback"), JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);
        JS_DefinePropertyValueStr(ctx, error, "code", JS_NewString(ctx, "ERR_INVALID_STATE"), JS_PROP_C_W_E);
        return JS_Throw(ctx, error);
    }
#ifdef TJS_SQLITE_HAS_SESSION
    tjs_sqlite3_invalidate_sessions(h);
#endif
    if (h->backups != 0) {
        h->closed = true;
        return JS_UNDEFINED;
    }

    int r = sqlite3_close_v2(h->handle);
    if (r != SQLITE_OK) {
        return tjs_throw_sqlite3_errno(ctx, r);
    }

    h->handle = NULL;
    h->closed = true;

    return JS_UNDEFINED;
}

#ifdef SQLITE_HAS_LOAD_EXTENSION
static JSValue tjs_sqlite3_load_extension(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "loadExtension(path[, entrypoint]) requires a path");
    }
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    const char *zFile = JS_ToCString(ctx, argv[0]);
    if (!zFile) {
        return JS_EXCEPTION;
    }
    const char *zProc = JS_IsUndefined(argv[1]) ? NULL : JS_ToCString(ctx, argv[1]);
    if (!JS_IsUndefined(argv[1]) && !zProc) {
        JS_FreeCString(ctx, zFile);
        return JS_EXCEPTION;
    }

    // zProc can be 0, it means "sqlite, do your best to quess it"

    h = tjs_sqlite3_get_open(ctx, this_val);
    if (!h) {
        JS_FreeCString(ctx, zFile);
        if (zProc) JS_FreeCString(ctx, zProc);
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY_REVALIDATE(tjs__capability_resource(ctx, TJS_CAP_DYNLIB | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "sqlite3.loadExtension", zFile), (zProc ? JS_FreeCString(ctx, zProc) : (void)0, JS_FreeCString(ctx, zFile)), do { h = tjs_sqlite3_get_open(ctx, this_val); if (!h) { JS_FreeCString(ctx, zFile); if (zProc) JS_FreeCString(ctx, zProc); return JS_EXCEPTION; } } while (0));

    int r = sqlite3_db_config(h->handle, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 1, NULL);
    if (r != SQLITE_OK) {
        JS_FreeCString(ctx, zFile);
        if (zProc) {
            JS_FreeCString(ctx, zProc);
        }
        return tjs_throw_sqlite3_errno(ctx, r);
    }

    r = sqlite3_load_extension(h->handle, zFile, zProc, NULL);
    sqlite3_db_config(h->handle, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, NULL);

    JS_FreeCString(ctx, zFile);
    if (zProc) {
        JS_FreeCString(ctx, zProc);
    }

    if (r != SQLITE_OK) {
        return tjs_throw_sqlite3_errno(ctx, r);
    }

    return JS_UNDEFINED;
}
#endif

static JSValue tjs_sqlite3_exec(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "exec(sql) requires SQL text");
    }
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    const char *sql = JS_ToCString(ctx, argv[0]);

    if (!sql) {
        return JS_EXCEPTION;
    }

    h = tjs_sqlite3_get_open(ctx, this_val);
    if (!h) {
        JS_FreeCString(ctx, sql);
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "sqlite3.exec", NULL), JS_FreeCString(ctx, sql), do { h = tjs_sqlite3_get_open(ctx, this_val); if (!h) { JS_FreeCString(ctx, sql); return JS_EXCEPTION; } } while (0));

    int r = sqlite3_exec(h->handle, sql, NULL, NULL, NULL);

    JS_FreeCString(ctx, sql);

    if (r != SQLITE_OK) {
        return tjs__sqlite3_error(ctx, h->handle, r, -1);
    }

    return JS_UNDEFINED;
}

static JSValue tjs_sqlite3_prepare(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "prepare(sql) requires SQL text");
    }
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    const char *sql = JS_ToCString(ctx, argv[0]);

    if (!sql) {
        return JS_EXCEPTION;
    }

    h = tjs_sqlite3_get_open(ctx, this_val);
    if (!h) {
        JS_FreeCString(ctx, sql);
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "sqlite3.prepare", NULL), JS_FreeCString(ctx, sql), do { h = tjs_sqlite3_get_open(ctx, this_val); if (!h) { JS_FreeCString(ctx, sql); return JS_EXCEPTION; } } while (0));

    sqlite3_stmt *stmt = NULL;
    int r = sqlite3_prepare_v2(h->handle, sql, -1, &stmt, NULL);

    JS_FreeCString(ctx, sql);

    if (r != SQLITE_OK) {
        return tjs__sqlite3_error(ctx, h->handle, r, 0);
    }

    JSValue obj = tjs_new_sqlite3_stmt(ctx, stmt);
    if (JS_IsException(obj)) {
        sqlite3_finalize(stmt);
    }

    return obj;
}

static JSValue tjs_sqlite3_in_transaction(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, sqlite3_get_autocommit(h->handle) == 0);
}

static JSValue tjs_sqlite3_filename(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Handle *database = tjs_sqlite3_get_open(ctx, this_val);
    if (!database) {
        return JS_EXCEPTION;
    }

    const char *schema = "main";
    bool owned_schema = argc > 0 && !JS_IsUndefined(argv[0]);
    if (owned_schema) {
        schema = JS_ToCString(ctx, argv[0]);
        if (!schema) {
            return JS_EXCEPTION;
        }
        database = tjs_sqlite3_get_open(ctx, this_val);
        if (!database) {
            JS_FreeCString(ctx, schema);
            return JS_EXCEPTION;
        }
    }

    const char *filename = sqlite3_db_filename(database->handle, schema);
    JSValue result = filename && filename[0] ? JS_NewString(ctx, filename) : JS_NULL;
    if (owned_schema) {
        JS_FreeCString(ctx, schema);
    }
    return result;
}

static JSValue tjs_sqlite3_changes(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    return JS_NewInt32(ctx, sqlite3_changes(h->handle));
}

static JSValue tjs_sqlite3_last_insert_rowid(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    int64_t rowid = sqlite3_last_insert_rowid(h->handle);
    return argc > 0 && JS_ToBool(ctx, argv[0]) ? JS_NewBigInt64(ctx, rowid) : JS_NewInt64(ctx, rowid);
}

static JSValue tjs_sqlite3_interrupt(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    sqlite3_interrupt(h->handle);
    return JS_UNDEFINED;
}

static JSValue tjs_sqlite3_busy_timeout(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "busyTimeout(milliseconds) requires a value");
    }
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    int ms;
    if (JS_ToInt32(ctx, &ms, argv[0])) {
        return JS_EXCEPTION;
    }

    h = tjs_sqlite3_get_open(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    int r = sqlite3_busy_timeout(h->handle, ms);
    if (r != SQLITE_OK) {
        return tjs_throw_sqlite3_errno(ctx, r);
    }

    return JS_UNDEFINED;
}

/* JS scalar UDF registration (sqlite3_create_function_v2) */
typedef struct {
    JSContext *ctx;
    JSRuntime *rt;
    JSValue func;
    int use_bigint;
} TJSSqlite3Func;

static void tjs_sqlite3_func_destroy(void *p) {
    TJSSqlite3Func *f = p;
    if (!f)
        return;
    JS_FreeValueRT(f->rt, f->func);
    js_free_rt(f->rt, f);
}

static void tjs__sqlite3_result_exception(JSContext *ctx, sqlite3_context *context, const char *fallback) {
    JSValue exc = JS_GetException(ctx);
    const char *msg = JS_ToCString(ctx, exc);
    if (msg) {
        sqlite3_result_error(context, msg, -1);
        JS_FreeCString(ctx, msg);
    } else {
        JS_FreeValue(ctx, JS_GetException(ctx));
        sqlite3_result_error(context, fallback, -1);
    }
    JS_FreeValue(ctx, exc);
}

static JSValue tjs__sqlite3_value_to_js(JSContext *ctx, sqlite3_value *val, int use_bigint) {
    switch (sqlite3_value_type(val)) {
        case SQLITE_INTEGER: {
            int64_t x = sqlite3_value_int64(val);
            if (use_bigint)
                return JS_NewBigInt64(ctx, x);
            if (x < -TJS_SQLITE3_MAX_SAFE_INTEGER || x > TJS_SQLITE3_MAX_SAFE_INTEGER) {
                return JS_ThrowRangeError(ctx, "Value is too large to be represented as a JavaScript number: %" PRId64, x);
            }
            if (x >= INT32_MIN && x <= INT32_MAX)
                return JS_NewInt32(ctx, (int32_t)x);
            return JS_NewInt64(ctx, x);
        }
        case SQLITE_FLOAT:
            return JS_NewFloat64(ctx, sqlite3_value_double(val));
        case SQLITE3_TEXT: {
            const unsigned char *text = sqlite3_value_text(val);
            int len = text ? sqlite3_value_bytes(val) : 0;
            return JS_NewStringLen(ctx, text ? (const char *)text : "", (size_t)len);
        }
        case SQLITE_BLOB: {
            int len = sqlite3_value_bytes(val);
            const void *blob = sqlite3_value_blob(val);
            return JS_NewUint8ArrayCopy(ctx,
                                         len > 0 ? (const uint8_t *)blob : NULL,
                                         len > 0 ? (size_t)len : 0);
        }
        default:
            return JS_NULL;
    }
}

/* QuickJS preserves lone surrogates as WTF-8; SQLite text must be valid UTF-8. */
static int tjs__sqlite3_replace_lone_surrogates(JSContext *ctx, const char *src, size_t len, char **out) {
    *out = NULL;
    for (size_t i = 0; i + 3 <= len; i++) {
        const unsigned char *p = (const unsigned char *)src + i;
        if (p[0] != 0xed || p[1] < 0xa0 || p[1] > 0xbf || p[2] < 0x80 || p[2] > 0xbf)
            continue;

        char *copy = js_malloc(ctx, len);
        if (!copy)
            return -1;
        memcpy(copy, src, len);
        for (size_t j = 0; j + 3 <= len; j++) {
            unsigned char *q = (unsigned char *)copy + j;
            if (q[0] == 0xed && q[1] >= 0xa0 && q[1] <= 0xbf && q[2] >= 0x80 && q[2] <= 0xbf) {
                q[0] = 0xef;
                q[1] = 0xbf;
                q[2] = 0xbd;
                j += 2;
            }
        }
        *out = copy;
        return 0;
    }
    return 0;
}

static int tjs__sqlite3_result_from_js(JSContext *ctx, sqlite3_context *context, JSValue v) {
    int r;

    if (JS_IsUndefined(v) || JS_IsNull(v)) {
        sqlite3_result_null(context);
        return 0;
    }

    switch (JS_VALUE_GET_NORM_TAG(v)) {
        case JS_TAG_SHORT_BIG_INT:
        case JS_TAG_BIG_INT: {
            int64_t x;
            if (JS_ToBigInt64(ctx, &x, v))
                return -1;
            JSValue back = JS_NewBigInt64(ctx, x);
            bool exact = JS_IsStrictEqual(ctx, back, v);
            JS_FreeValue(ctx, back);
            if (!exact) {
                sqlite3_result_error(context, "BigInt value is too large for SQLite", -1);
                return 1;
            }
            sqlite3_result_int64(context, x);
            return 0;
        }
        case JS_TAG_STRING: {
            size_t len;
            const char *x = JS_ToCStringLen(ctx, &len, v);
            if (!x)
                return -1;
            if (len > INT_MAX) {
                JS_FreeCString(ctx, x);
                sqlite3_result_error(context, "string result too large", -1);
                return 1;
            }
            char *normalized = NULL;
            if (tjs__sqlite3_replace_lone_surrogates(ctx, x, len, &normalized) < 0) {
                JS_FreeCString(ctx, x);
                return -1;
            }
            sqlite3_result_text(context, normalized ? normalized : x, (int)len, SQLITE_TRANSIENT);
            if (normalized) js_free(ctx, normalized);
            JS_FreeCString(ctx, x);
            return 0;
        }
        case JS_TAG_OBJECT: {
            size_t len = 0;
            const uint8_t *x = JS_GetUint8Array(ctx, &len, v);
            if (!x) {
                JS_FreeValue(ctx, JS_GetException(ctx));
                sqlite3_result_error(context, "unsupported object result type", -1);
                return 1;
            }
            if (len > INT_MAX) {
                sqlite3_result_error(context, "blob result too large", -1);
                return 1;
            }
            sqlite3_result_blob(context, x, (int)len, SQLITE_TRANSIENT);
            return 0;
        }
        case JS_TAG_INT: {
            int64_t x;
            if (JS_ToInt64(ctx, &x, v))
                return -1;
            if (x < INT_MIN || x > INT_MAX)
                sqlite3_result_int64(context, x);
            else
                sqlite3_result_int(context, (int)x);
            return 0;
        }
        case JS_TAG_BOOL: {
            r = JS_ToBool(ctx, v);
            if (r < 0)
                return -1;
            sqlite3_result_int(context, r);
            return 0;
        }
        case JS_TAG_FLOAT64: {
            double x;
            if (JS_ToFloat64(ctx, &x, v))
                return -1;
            sqlite3_result_double(context, x);
            return 0;
        }
        default:
            sqlite3_result_error(context, "unsupported function result type", -1);
            return 1;
    }
}

static void tjs_sqlite3_func_xFunc(sqlite3_context *context, int argc, sqlite3_value **argv) {
    TJSSqlite3Func *f = sqlite3_user_data(context);
    if (!f || !f->ctx) {
        sqlite3_result_error(context, "missing function state", -1);
        return;
    }

    JSContext *ctx = f->ctx;
    JSValue *js_argv = NULL;
    if (argc > 0) {
        js_argv = js_malloc(ctx, (size_t)argc * sizeof(JSValue));
        if (!js_argv) {
            sqlite3_result_error_nomem(context);
            return;
        }
        for (int i = 0; i < argc; i++) {
            js_argv[i] = tjs__sqlite3_value_to_js(ctx, argv[i], f->use_bigint);
            if (JS_IsException(js_argv[i])) {
                for (int j = 0; j < i; j++)
                    JS_FreeValue(ctx, js_argv[j]);
                js_free(ctx, js_argv);
                JS_FreeValue(ctx, JS_GetException(ctx));
                sqlite3_result_error(context, "failed to convert argument", -1);
                return;
            }
        }
    }

    JSValue ret = JS_Call(ctx, f->func, JS_UNDEFINED, argc, js_argv);
    if (js_argv) {
        for (int i = 0; i < argc; i++)
            JS_FreeValue(ctx, js_argv[i]);
        js_free(ctx, js_argv);
    }

    if (JS_IsException(ret)) {
        tjs__sqlite3_result_exception(ctx, context, "function threw");
        return;
    }

    if (tjs__sqlite3_result_from_js(ctx, context, ret) < 0) {
        JS_FreeValue(ctx, ret);
        JS_FreeValue(ctx, JS_GetException(ctx));
        sqlite3_result_error(context, "failed to convert result", -1);
        return;
    }
    JS_FreeValue(ctx, ret);
}

/* Aggregate UDF: createAggregate(name, nArg, { start, step, result?, inverse? }) */
typedef struct {
    JSContext *ctx;
    JSRuntime *rt;
    JSValue start;
    int start_is_func;
    JSValue step;
    JSValue result;
    int has_result;
    JSValue inverse;
    int has_inverse;
    int use_bigint;
} TJSSqlite3Agg;

typedef struct {
    JSValue acc;
    int inited;
    int failed;
} TJSSqlite3AggCtx;

static void tjs_sqlite3_agg_destroy(void *p) {
    TJSSqlite3Agg *a = p;
    if (!a)
        return;
    JS_FreeValueRT(a->rt, a->start);
    JS_FreeValueRT(a->rt, a->step);
    if (a->has_result)
        JS_FreeValueRT(a->rt, a->result);
    if (a->has_inverse)
        JS_FreeValueRT(a->rt, a->inverse);
    js_free_rt(a->rt, a);
}

static int tjs_sqlite3_agg_ensure(sqlite3_context *context, TJSSqlite3Agg *a, TJSSqlite3AggCtx **out) {
    TJSSqlite3AggCtx *ac = sqlite3_aggregate_context(context, (int)sizeof(TJSSqlite3AggCtx));
    if (!ac) {
        sqlite3_result_error_nomem(context);
        return -1;
    }
    if (ac->failed)
        return -1;
    if (!ac->inited) {
        JSContext *ctx = a->ctx;
        JSValue acc;
        if (a->start_is_func) {
            acc = JS_Call(ctx, a->start, JS_UNDEFINED, 0, NULL);
            if (JS_IsException(acc)) {
                ac->failed = 1;
                tjs__sqlite3_result_exception(ctx, context, "aggregate start threw");
                return -1;
            }
        } else {
            acc = JS_DupValue(ctx, a->start);
        }
        ac->acc = acc;
        ac->inited = 1;
    }
    *out = ac;
    return 0;
}

static void tjs_sqlite3_agg_clear(JSContext *ctx, TJSSqlite3AggCtx *ac) {
    if (ac->inited)
        JS_FreeValue(ctx, ac->acc);
    ac->acc = JS_UNDEFINED;
    ac->inited = 0;
}

static int tjs_sqlite3_agg_emit(sqlite3_context *context, TJSSqlite3Agg *a, TJSSqlite3AggCtx *ac) {
    JSContext *ctx = a->ctx;
    JSValue out;
    if (a->has_result) {
        JSValue argv0 = JS_DupValue(ctx, ac->acc);
        out = JS_Call(ctx, a->result, JS_UNDEFINED, 1, &argv0);
        JS_FreeValue(ctx, argv0);
        if (JS_IsException(out)) {
            ac->failed = 1;
            tjs__sqlite3_result_exception(ctx, context, "aggregate result threw");
            return -1;
        }
    } else {
        out = JS_DupValue(ctx, ac->acc);
    }

    int r = tjs__sqlite3_result_from_js(ctx, context, out);
    JS_FreeValue(ctx, out);
    if (r < 0) {
        JS_FreeValue(ctx, JS_GetException(ctx));
        sqlite3_result_error(context, "failed to convert aggregate result", -1);
    }
    if (r != 0)
        ac->failed = 1;
    return r;
}

static void tjs_sqlite3_agg_xStep(sqlite3_context *context, int argc, sqlite3_value **argv) {
    TJSSqlite3Agg *a = sqlite3_user_data(context);
    if (!a || !a->ctx) {
        sqlite3_result_error(context, "missing aggregate state", -1);
        return;
    }
    TJSSqlite3AggCtx *ac;
    if (tjs_sqlite3_agg_ensure(context, a, &ac) < 0)
        return;

    JSContext *ctx = a->ctx;
    int n = argc + 1;
    JSValue *js_argv = js_malloc(ctx, (size_t)n * sizeof(JSValue));
    if (!js_argv) {
        ac->failed = 1;
        sqlite3_result_error_nomem(context);
        return;
    }
    js_argv[0] = JS_DupValue(ctx, ac->acc);
    for (int i = 0; i < argc; i++) {
        js_argv[i + 1] = tjs__sqlite3_value_to_js(ctx, argv[i], a->use_bigint);
        if (JS_IsException(js_argv[i + 1])) {
            for (int j = 0; j <= i; j++)
                JS_FreeValue(ctx, js_argv[j]);
            js_free(ctx, js_argv);
            JS_FreeValue(ctx, JS_GetException(ctx));
            ac->failed = 1;
            sqlite3_result_error(context, "failed to convert aggregate argument", -1);
            return;
        }
    }

    JSValue ret = JS_Call(ctx, a->step, JS_UNDEFINED, n, js_argv);
    for (int i = 0; i < n; i++)
        JS_FreeValue(ctx, js_argv[i]);
    js_free(ctx, js_argv);

    if (JS_IsException(ret)) {
        ac->failed = 1;
        tjs__sqlite3_result_exception(ctx, context, "aggregate step threw");
        return;
    }
    JS_FreeValue(ctx, ac->acc);
    ac->acc = ret;
}

static void tjs_sqlite3_agg_xInverse(sqlite3_context *context, int argc, sqlite3_value **argv) {
    TJSSqlite3Agg *a = sqlite3_user_data(context);
    if (!a || !a->ctx || !a->has_inverse) {
        sqlite3_result_error(context, "aggregate inverse not configured", -1);
        return;
    }
    TJSSqlite3AggCtx *ac;
    if (tjs_sqlite3_agg_ensure(context, a, &ac) < 0)
        return;

    JSContext *ctx = a->ctx;
    int n = argc + 1;
    JSValue *js_argv = js_malloc(ctx, (size_t)n * sizeof(JSValue));
    if (!js_argv) {
        ac->failed = 1;
        sqlite3_result_error_nomem(context);
        return;
    }
    js_argv[0] = JS_DupValue(ctx, ac->acc);
    for (int i = 0; i < argc; i++) {
        js_argv[i + 1] = tjs__sqlite3_value_to_js(ctx, argv[i], a->use_bigint);
        if (JS_IsException(js_argv[i + 1])) {
            for (int j = 0; j <= i; j++)
                JS_FreeValue(ctx, js_argv[j]);
            js_free(ctx, js_argv);
            JS_FreeValue(ctx, JS_GetException(ctx));
            ac->failed = 1;
            sqlite3_result_error(context, "failed to convert inverse argument", -1);
            return;
        }
    }

    JSValue ret = JS_Call(ctx, a->inverse, JS_UNDEFINED, n, js_argv);
    for (int i = 0; i < n; i++)
        JS_FreeValue(ctx, js_argv[i]);
    js_free(ctx, js_argv);

    if (JS_IsException(ret)) {
        ac->failed = 1;
        tjs__sqlite3_result_exception(ctx, context, "aggregate inverse threw");
        return;
    }
    JS_FreeValue(ctx, ac->acc);
    ac->acc = ret;
}

static void tjs_sqlite3_agg_xFinal(sqlite3_context *context) {
    TJSSqlite3Agg *a = sqlite3_user_data(context);
    if (!a || !a->ctx) {
        sqlite3_result_error(context, "missing aggregate state", -1);
        return;
    }

    TJSSqlite3AggCtx *ac = sqlite3_aggregate_context(context, (int)sizeof(TJSSqlite3AggCtx));
    if (!ac) {
        sqlite3_result_error_nomem(context);
        return;
    }
    if (ac->failed) {
        tjs_sqlite3_agg_clear(a->ctx, ac);
        return;
    }
    if (!ac->inited) {
        if (tjs_sqlite3_agg_ensure(context, a, &ac) < 0)
            return;
    }

    tjs_sqlite3_agg_emit(context, a, ac);
    tjs_sqlite3_agg_clear(a->ctx, ac);
}

static void tjs_sqlite3_agg_xValue(sqlite3_context *context) {
    TJSSqlite3Agg *a = sqlite3_user_data(context);
    if (!a || !a->ctx) {
        sqlite3_result_error(context, "missing aggregate state", -1);
        return;
    }

    TJSSqlite3AggCtx *ac;
    if (tjs_sqlite3_agg_ensure(context, a, &ac) < 0)
        return;
    tjs_sqlite3_agg_emit(context, a, ac);
}

/* createAggregate(name, nArg, optionsObject)
 * options: start (value|function), step (function), result? (function),
 *          inverse? (function), deterministic?, useBigIntArguments?
 */
static JSValue tjs_sqlite3_create_aggregate(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);
    if (!h)
        return JS_EXCEPTION;

    if (argc < 3)
        return JS_ThrowTypeError(ctx, "createAggregate(name, nArg, options) requires 3 arguments");

    const char *name = JS_ToCString(ctx, argv[0]);
    if (!name)
        return JS_EXCEPTION;

    int n_arg;
    if (JS_ToInt32(ctx, &n_arg, argv[1])) {
        JS_FreeCString(ctx, name);
        return JS_EXCEPTION;
    }
    if (n_arg < -1) {
        JS_FreeCString(ctx, name);
        return JS_ThrowRangeError(ctx, "nArg must be >= -1");
    }

    if (!JS_IsObject(argv[2])) {
        JS_FreeCString(ctx, name);
        return JS_ThrowTypeError(ctx, "createAggregate options must be an object");
    }

    JSValue start = JS_GetPropertyStr(ctx, argv[2], "start");
    if (JS_IsException(start)) {
        JS_FreeCString(ctx, name);
        return start;
    }
    if (JS_IsUndefined(start)) {
        JS_FreeValue(ctx, start);
        JS_FreeCString(ctx, name);
        return JS_ThrowTypeError(ctx, "options.start must be a function or a primitive value");
    }

    JSValue step = JS_GetPropertyStr(ctx, argv[2], "step");
    if (JS_IsException(step)) {
        JS_FreeValue(ctx, start);
        JS_FreeCString(ctx, name);
        return step;
    }
    if (!JS_IsFunction(ctx, step)) {
        JS_FreeValue(ctx, start);
        JS_FreeValue(ctx, step);
        JS_FreeCString(ctx, name);
        return JS_ThrowTypeError(ctx, "options.step must be a function");
    }

    JSValue result = JS_GetPropertyStr(ctx, argv[2], "result");
    if (JS_IsException(result)) {
        JS_FreeValue(ctx, start);
        JS_FreeValue(ctx, step);
        JS_FreeCString(ctx, name);
        return result;
    }
    int has_result = 0;
    if (!JS_IsUndefined(result) && !JS_IsNull(result)) {
        if (!JS_IsFunction(ctx, result)) {
            JS_FreeValue(ctx, start);
            JS_FreeValue(ctx, step);
            JS_FreeValue(ctx, result);
            JS_FreeCString(ctx, name);
            return JS_ThrowTypeError(ctx, "options.result must be a function");
        }
        has_result = 1;
    } else {
        JS_FreeValue(ctx, result);
        result = JS_UNDEFINED;
    }

    JSValue inverse = JS_GetPropertyStr(ctx, argv[2], "inverse");
    if (JS_IsException(inverse)) {
        JS_FreeValue(ctx, start);
        JS_FreeValue(ctx, step);
        if (has_result)
            JS_FreeValue(ctx, result);
        JS_FreeCString(ctx, name);
        return inverse;
    }
    int has_inverse = 0;
    if (!JS_IsUndefined(inverse) && !JS_IsNull(inverse)) {
        if (!JS_IsFunction(ctx, inverse)) {
            JS_FreeValue(ctx, start);
            JS_FreeValue(ctx, step);
            if (has_result)
                JS_FreeValue(ctx, result);
            JS_FreeValue(ctx, inverse);
            JS_FreeCString(ctx, name);
            return JS_ThrowTypeError(ctx, "options.inverse must be a function");
        }
        has_inverse = 1;
    } else {
        JS_FreeValue(ctx, inverse);
        inverse = JS_UNDEFINED;
    }

    int eflags = SQLITE_UTF8;
    int use_bigint = 0;
    JSValue det = JS_GetPropertyStr(ctx, argv[2], "deterministic");
    if (JS_IsException(det)) {
        JS_FreeValue(ctx, start);
        JS_FreeValue(ctx, step);
        if (has_result)
            JS_FreeValue(ctx, result);
        if (has_inverse)
            JS_FreeValue(ctx, inverse);
        JS_FreeCString(ctx, name);
        return det;
    }
    if (JS_ToBool(ctx, det))
        eflags |= SQLITE_DETERMINISTIC;
    JS_FreeValue(ctx, det);

    JSValue direct = JS_GetPropertyStr(ctx, argv[2], "directOnly");
    if (JS_IsException(direct)) {
        JS_FreeValue(ctx, start);
        JS_FreeValue(ctx, step);
        if (has_result)
            JS_FreeValue(ctx, result);
        if (has_inverse)
            JS_FreeValue(ctx, inverse);
        JS_FreeCString(ctx, name);
        return direct;
    }
    if (JS_ToBool(ctx, direct))
        eflags |= SQLITE_DIRECTONLY;
    JS_FreeValue(ctx, direct);

    JSValue bi = JS_GetPropertyStr(ctx, argv[2], "useBigIntArguments");
    if (JS_IsException(bi)) {
        JS_FreeValue(ctx, start);
        JS_FreeValue(ctx, step);
        if (has_result)
            JS_FreeValue(ctx, result);
        if (has_inverse)
            JS_FreeValue(ctx, inverse);
        JS_FreeCString(ctx, name);
        return bi;
    }
    use_bigint = JS_ToBool(ctx, bi) ? 1 : 0;
    JS_FreeValue(ctx, bi);

    TJSSqlite3Agg *agg = js_mallocz(ctx, sizeof(*agg));
    if (!agg) {
        JS_FreeValue(ctx, start);
        JS_FreeValue(ctx, step);
        if (has_result)
            JS_FreeValue(ctx, result);
        if (has_inverse)
            JS_FreeValue(ctx, inverse);
        JS_FreeCString(ctx, name);
        return JS_EXCEPTION;
    }
    agg->ctx = ctx;
    agg->rt = JS_GetRuntime(ctx);
    agg->start = start;
    agg->start_is_func = JS_IsFunction(ctx, start);
    agg->step = step;
    agg->result = result;
    agg->has_result = has_result;
    agg->inverse = inverse;
    agg->has_inverse = has_inverse;
    agg->use_bigint = use_bigint;

    h = tjs_sqlite3_get_open(ctx, this_val);
    if (!h) {
        tjs_sqlite3_agg_destroy(agg);
        JS_FreeCString(ctx, name);
        return JS_EXCEPTION;
    }
    int r;
    if (has_inverse) {
        r = sqlite3_create_window_function(h->handle,
                                           name,
                                           n_arg,
                                           eflags,
                                           agg,
                                           tjs_sqlite3_agg_xStep,
                                           tjs_sqlite3_agg_xFinal,
                                           tjs_sqlite3_agg_xValue,
                                           tjs_sqlite3_agg_xInverse,
                                           tjs_sqlite3_agg_destroy);
    } else {
        r = sqlite3_create_function_v2(h->handle,
                                       name,
                                       n_arg,
                                       eflags,
                                       agg,
                                       NULL,
                                       tjs_sqlite3_agg_xStep,
                                       tjs_sqlite3_agg_xFinal,
                                       tjs_sqlite3_agg_destroy);
    }
    JS_FreeCString(ctx, name);
    if (r != SQLITE_OK) {
        return tjs_throw_sqlite3_errno(ctx, r);
    }
    return JS_UNDEFINED;
}

/* backupTo(destPath [, sourceName [, destName]]) — online copy via sqlite3_backup_*
 * Returns total page count of the completed backup (Node backup() result shape).
 */
#ifdef TJS_SQLITE_HAS_SESSION
static JSClassID tjs_sqlite3_session_class_id;

struct TJSSqlite3Session {
    sqlite3_session *handle;
    TJSSqlite3Handle *database;
    TJSSqlite3Session *previous;
    TJSSqlite3Session *next;
    JSValue owner;
};

static void tjs_sqlite3_invalidate_sessions(TJSSqlite3Handle *database) {
    for (TJSSqlite3Session *session = database->sessions; session; session = session->next) {
        if (session->handle) {
            sqlite3session_delete(session->handle);
            session->handle = NULL;
        }
    }
}

static void tjs_sqlite3_session_release(JSRuntime *rt, TJSSqlite3Session *session) {
    if (session->handle) {
        sqlite3session_delete(session->handle);
        session->handle = NULL;
    }
    if (session->database) {
        TJSSqlite3Handle *database = session->database;
        if (session->previous) session->previous->next = session->next;
        else database->sessions = session->next;
        if (session->next) session->next->previous = session->previous;
        session->database = NULL;
        session->previous = NULL;
        session->next = NULL;
        tjs_sqlite3_release_handle(rt, database);
    }
    JSValue owner = session->owner;
    session->owner = JS_UNDEFINED;
    JS_FreeValueRT(rt, owner);
}

static void tjs_sqlite3_session_finalizer(JSRuntime *rt, JSValue value) {
    TJSSqlite3Session *session = JS_GetOpaque(value, tjs_sqlite3_session_class_id);
    if (!session)
        return;
    tjs_sqlite3_session_release(rt, session);
    js_free_rt(rt, session);
}

static void tjs_sqlite3_session_mark(JSRuntime *rt, JSValue value, JS_MarkFunc *mark) {
    TJSSqlite3Session *session = JS_GetOpaque(value, tjs_sqlite3_session_class_id);
    if (session) JS_MarkValue(rt, session->owner, mark);
}

static JSClassDef tjs_sqlite3_session_class = {
    "SQLiteSession",
    .finalizer = tjs_sqlite3_session_finalizer,
    .gc_mark = tjs_sqlite3_session_mark,
};

static JSValue tjs_sqlite3_create_session(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Handle *database = tjs_sqlite3_get_open(ctx, this_val);
    if (!database) return JS_EXCEPTION;
    const char *table = NULL;
    const char *schema = NULL;
    if (argc > 0 && !JS_IsUndefined(argv[0])) {
        table = JS_ToCString(ctx, argv[0]);
        if (!table) return JS_EXCEPTION;
    }
    if (argc > 1 && !JS_IsUndefined(argv[1])) {
        schema = JS_ToCString(ctx, argv[1]);
        if (!schema) {
            if (table) JS_FreeCString(ctx, table);
            return JS_EXCEPTION;
        }
    }
    database = tjs_sqlite3_get_open(ctx, this_val);
    if (!database) {
        if (table) JS_FreeCString(ctx, table);
        if (schema) JS_FreeCString(ctx, schema);
        return JS_EXCEPTION;
    }
    sqlite3_session *handle = NULL;
    int status = sqlite3session_create(database->handle, schema ? schema : "main", &handle);
    if (status == SQLITE_OK) status = sqlite3session_attach(handle, table);
    if (table) JS_FreeCString(ctx, table);
    if (schema) JS_FreeCString(ctx, schema);
    if (status != SQLITE_OK) {
        if (handle) sqlite3session_delete(handle);
        return tjs__sqlite3_error(ctx, database->handle, status, -1);
    }
    JSValue object = JS_NewObjectClass(ctx, tjs_sqlite3_session_class_id);
    TJSSqlite3Session *session = NULL;
    if (!JS_IsException(object)) session = js_mallocz(ctx, sizeof(*session));
    if (!session) {
        JS_FreeValue(ctx, object);
        sqlite3session_delete(handle);
        return JS_EXCEPTION;
    }
    session->handle = handle;
    session->database = database;
    session->owner = JS_DupValue(ctx, this_val);
    session->next = database->sessions;
    if (session->next) session->next->previous = session;
    database->sessions = session;
    database->references++;
    JS_SetOpaque(object, session);
    return object;
}

static JSValue tjs_sqlite3_session_export(JSContext *ctx, JSValue this_val, int argc, JSValue *argv, int patchset) {
    TJSSqlite3Session *session = JS_GetOpaque2(ctx, this_val, tjs_sqlite3_session_class_id);
    if (!session) return JS_EXCEPTION;
    if (!session->handle) return JS_ThrowTypeError(ctx, "session is not open");
    int length = 0;
    void *bytes = NULL;
    int status = patchset ? sqlite3session_patchset(session->handle, &length, &bytes)
                          : sqlite3session_changeset(session->handle, &length, &bytes);
    JSValue result = status == SQLITE_OK ? JS_NewUint8ArrayCopy(ctx, bytes, (size_t)length)
                                        : tjs__sqlite3_error(ctx, session->database->handle, status, -1);
    sqlite3_free(bytes);
    return result;
}

static JSValue tjs_sqlite3_session_close(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Session *session = JS_GetOpaque2(ctx, this_val, tjs_sqlite3_session_class_id);
    if (!session) return JS_EXCEPTION;
    tjs_sqlite3_session_release(JS_GetRuntime(ctx), session);
    return JS_UNDEFINED;
}

typedef struct {
    JSContext *ctx;
    TJSSqlite3Handle *database;
    JSValue filter;
    JSValue conflict;
    JSValue error;
    bool failed;
} TJSSqlite3Apply;

static int tjs_sqlite3_apply_filter(void *opaque, const char *table) {
    TJSSqlite3Apply *apply = opaque;
    if (apply->failed) return 0;
    if (JS_IsUndefined(apply->filter)) return 1;
    JSValue name = JS_NewString(apply->ctx, table);
    JSValue result = JS_IsException(name) ? name : JS_Call(apply->ctx, apply->filter, JS_NULL, 1, &name);
    JS_FreeValue(apply->ctx, name);
    if (JS_IsException(result)) {
        apply->error = JS_GetException(apply->ctx);
        apply->failed = true;
        return 0;
    }
    int include = JS_ToBool(apply->ctx, result);
    JS_FreeValue(apply->ctx, result);
    return include;
}

static int tjs_sqlite3_apply_conflict(void *opaque, int reason, sqlite3_changeset_iter *iterator) {
    TJSSqlite3Apply *apply = opaque;
    if (apply->failed || JS_IsUndefined(apply->conflict)) return SQLITE_CHANGESET_ABORT;
    JSValue argument = JS_NewInt32(apply->ctx, reason);
    JSValue result = JS_Call(apply->ctx, apply->conflict, JS_NULL, 1, &argument);
    if (JS_IsException(result)) {
        apply->error = JS_GetException(apply->ctx);
        apply->failed = true;
        return SQLITE_CHANGESET_ABORT;
    }
    int decision = -1;
    if (JS_IsNumber(result)) {
        double number;
        if (!JS_ToFloat64(apply->ctx, &number, result) && (number == 0 || number == 1 || number == 2) && !signbit(number))
            decision = (int)number;
    }
    JS_FreeValue(apply->ctx, result);
    return decision;
}

static JSValue tjs_sqlite3_apply_changeset(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Handle *database = tjs_sqlite3_get_open(ctx, this_val);
    if (!database) return JS_EXCEPTION;
    if (argc < 1 || JS_GetTypedArrayType(argv[0]) != JS_TYPED_ARRAY_UINT8)
        return JS_ThrowTypeError(ctx, "changeset must be a Uint8Array");
    JSValue filter = argc > 1 ? argv[1] : JS_UNDEFINED;
    JSValue conflict = argc > 2 ? argv[2] : JS_UNDEFINED;
    if ((!JS_IsUndefined(filter) && !JS_IsFunction(ctx, filter))
        || (!JS_IsUndefined(conflict) && !JS_IsFunction(ctx, conflict)))
        return JS_ThrowTypeError(ctx, "changeset callbacks must be functions");
    size_t length = 0;
    const uint8_t *input = JS_GetUint8Array(ctx, &length, argv[0]);
    if (!input && JS_HasException(ctx)) {
        JS_FreeValue(ctx, JS_GetException(ctx));
        return JS_TRUE;
    }
    if (length > INT_MAX) return JS_ThrowRangeError(ctx, "changeset is too large");
    uint8_t *bytes = js_malloc(ctx, length ? length : 1);
    if (!bytes) return JS_EXCEPTION;
    if (length) memcpy(bytes, input, length);
    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "sqlite3.applyChangeset", NULL), js_free(ctx, bytes), do { database = tjs_sqlite3_get_open(ctx, this_val); if (!database) { js_free(ctx, bytes); return JS_EXCEPTION; } } while (0));
    TJSSqlite3Apply apply = { ctx, database, filter, conflict, JS_UNDEFINED, false };
    database->callbacks++;
    int status = sqlite3changeset_apply(database->handle, (int)length, bytes, tjs_sqlite3_apply_filter, tjs_sqlite3_apply_conflict, &apply);
    database->callbacks--;
    js_free(ctx, bytes);
    if (apply.failed) return JS_Throw(ctx, apply.error);
    if (status == SQLITE_ABORT) return JS_FALSE;
    if (status != SQLITE_OK) return tjs__sqlite3_error(ctx, database->handle, status, -1);
    return JS_TRUE;
}
#endif

static JSValue tjs_sqlite3_backup_start(JSContext *ctx, JSValue this_val, int argc, JSValue *argv, int incremental) {
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);
    if (!h)
        return JS_EXCEPTION;

    if (argc < 1)
        return JS_ThrowTypeError(ctx, "backupTo(destPath[, sourceName[, destName]]) requires destPath");

    const char *dest_path = JS_ToCString(ctx, argv[0]);
    if (!dest_path)
        return JS_EXCEPTION;

    const char *src_name = "main";
    const char *dst_name = "main";
    char *src_owned = NULL;
    char *dst_owned = NULL;

    if (argc >= 2 && !JS_IsUndefined(argv[1]) && !JS_IsNull(argv[1])) {
        src_owned = (char *)JS_ToCString(ctx, argv[1]);
        if (!src_owned) {
            JS_FreeCString(ctx, dest_path);
            return JS_EXCEPTION;
        }
        src_name = src_owned;
    }
    if (argc >= 3 && !JS_IsUndefined(argv[2]) && !JS_IsNull(argv[2])) {
        dst_owned = (char *)JS_ToCString(ctx, argv[2]);
        if (!dst_owned) {
            JS_FreeCString(ctx, dest_path);
            if (src_owned)
                JS_FreeCString(ctx, src_owned);
            return JS_EXCEPTION;
        }
        dst_name = dst_owned;
    }

    h = tjs_sqlite3_get_open(ctx, this_val);
    if (!h) {
        JS_FreeCString(ctx, dest_path);
        if (src_owned) JS_FreeCString(ctx, src_owned);
        if (dst_owned) JS_FreeCString(ctx, dst_owned);
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "sqlite3.backupTo", dest_path), (dst_owned ? JS_FreeCString(ctx, dst_owned) : (void)0, src_owned ? JS_FreeCString(ctx, src_owned) : (void)0, JS_FreeCString(ctx, dest_path)), do { h = tjs_sqlite3_get_open(ctx, this_val); if (!h) { JS_FreeCString(ctx, dest_path); if (src_owned) JS_FreeCString(ctx, src_owned); if (dst_owned) JS_FreeCString(ctx, dst_owned); return JS_EXCEPTION; } } while (0));

    sqlite3 *dest = NULL;
    int pages = 0;
    JSValue failure = JS_UNDEFINED;
    int result = sqlite3_open_v2(dest_path, &dest, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    if (result != SQLITE_OK) {
        if (incremental)
            failure = tjs__sqlite3_error(ctx, dest, result, -1);
        goto cleanup;
    }

    sqlite3_backup *bak = sqlite3_backup_init(dest, dst_name, h->handle, src_name);
    if (!bak) {
        result = sqlite3_errcode(dest);
        if (result == SQLITE_OK)
            result = SQLITE_ERROR;
        if (incremental)
            failure = tjs__sqlite3_error(ctx, dest, result, -1);
        goto cleanup;
    }

    if (incremental) {
        JSValue object = JS_NewObjectClass(ctx, tjs_sqlite3_backup_class_id);
        TJSSqlite3Backup *backup = NULL;
        if (!JS_IsException(object))
            backup = js_mallocz(ctx, sizeof(*backup));
        if (!backup) {
            JS_FreeValue(ctx, object);
            sqlite3_backup_finish(bak);
            sqlite3_close_v2(dest);
            JS_FreeCString(ctx, dest_path);
            if (src_owned) JS_FreeCString(ctx, src_owned);
            if (dst_owned) JS_FreeCString(ctx, dst_owned);
            return JS_EXCEPTION;
        }
        backup->handle = bak;
        backup->destination = dest;
        backup->source = h;
        backup->owner = JS_DupValue(ctx, this_val);
        h->references++;
        h->backups++;
        JS_SetOpaque(object, backup);
        JS_FreeCString(ctx, dest_path);
        if (src_owned) JS_FreeCString(ctx, src_owned);
        if (dst_owned) JS_FreeCString(ctx, dst_owned);
        return object;
    }

    const int step_result = sqlite3_backup_step(bak, -1);
    pages = sqlite3_backup_pagecount(bak);
    const int finish_result = sqlite3_backup_finish(bak);
    result = step_result == SQLITE_DONE ? finish_result : step_result;

cleanup:
    if (dest)
        sqlite3_close_v2(dest);
    JS_FreeCString(ctx, dest_path);
    if (src_owned)
        JS_FreeCString(ctx, src_owned);
    if (dst_owned)
        JS_FreeCString(ctx, dst_owned);

    if (result != SQLITE_OK)
        return JS_IsException(failure) ? failure : tjs_throw_sqlite3_errno(ctx, result);
    return JS_NewInt32(ctx, pages);
}

static JSValue tjs_sqlite3_backup_step(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    int pages = -1;
    if (argc > 0 && !JS_IsUndefined(argv[0]) && JS_ToInt32(ctx, &pages, argv[0]))
        return JS_EXCEPTION;
    if (pages == 0)
        return JS_ThrowRangeError(ctx, "backup pages must not be zero");
    TJSSqlite3Backup *backup = JS_GetOpaque2(ctx, this_val, tjs_sqlite3_backup_class_id);
    if (!backup)
        return JS_EXCEPTION;
    if (!backup->handle)
        return JS_ThrowTypeError(ctx, "backup has been finished");

    int result = backup->done ? SQLITE_DONE : sqlite3_backup_step(backup->handle, pages);
    if (result != SQLITE_OK && result != SQLITE_DONE && result != SQLITE_BUSY && result != SQLITE_LOCKED) {
        JSValue error = tjs__sqlite3_error(ctx, backup->destination, result, -1);
        tjs_sqlite3_backup_release(JS_GetRuntime(ctx), backup);
        return error;
    }
    backup->done = result == SQLITE_DONE;
    JSValue progress = JS_NewObject(ctx);
    if (JS_IsException(progress)) {
        tjs_sqlite3_backup_release(JS_GetRuntime(ctx), backup);
        return progress;
    }
    if (JS_DefinePropertyValueStr(ctx, progress, "done", JS_NewBool(ctx, backup->done), JS_PROP_C_W_E) < 0
        || JS_DefinePropertyValueStr(ctx, progress, "busy", JS_NewBool(ctx, result == SQLITE_BUSY || result == SQLITE_LOCKED), JS_PROP_C_W_E) < 0
        || JS_DefinePropertyValueStr(ctx, progress, "totalPages", JS_NewInt32(ctx, sqlite3_backup_pagecount(backup->handle)), JS_PROP_C_W_E) < 0
        || JS_DefinePropertyValueStr(ctx, progress, "remainingPages", JS_NewInt32(ctx, sqlite3_backup_remaining(backup->handle)), JS_PROP_C_W_E) < 0) {
        JS_FreeValue(ctx, progress);
        tjs_sqlite3_backup_release(JS_GetRuntime(ctx), backup);
        return JS_EXCEPTION;
    }
    return progress;
}

static JSValue tjs_sqlite3_backup_finish(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Backup *backup = JS_GetOpaque2(ctx, this_val, tjs_sqlite3_backup_class_id);
    if (!backup)
        return JS_EXCEPTION;
    int result = tjs_sqlite3_backup_release(JS_GetRuntime(ctx), backup);
    if (result != SQLITE_OK)
        return tjs_throw_sqlite3_errno(ctx, result);
    return JS_UNDEFINED;
}

/* createFunction(name, nArg, func [, options])
 * options.deterministic (bool), options.useBigIntArguments (bool)
 * nArg < 0 → SQLITE varargs (-1)
 */
static JSValue tjs_sqlite3_create_function(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Handle *h = tjs_sqlite3_get_open(ctx, this_val);
    if (!h)
        return JS_EXCEPTION;

    if (argc < 3)
        return JS_ThrowTypeError(ctx, "createFunction(name, nArg, func[, options]) requires 3 arguments");

    const char *name = JS_ToCString(ctx, argv[0]);
    if (!name)
        return JS_EXCEPTION;

    int n_arg;
    if (JS_ToInt32(ctx, &n_arg, argv[1])) {
        JS_FreeCString(ctx, name);
        return JS_EXCEPTION;
    }
    if (n_arg < -1) {
        JS_FreeCString(ctx, name);
        return JS_ThrowRangeError(ctx, "nArg must be >= -1");
    }

    if (!JS_IsFunction(ctx, argv[2])) {
        JS_FreeCString(ctx, name);
        return JS_ThrowTypeError(ctx, "createFunction func must be a function");
    }

    int eflags = SQLITE_UTF8;
    int use_bigint = 0;
    if (argc >= 4 && !JS_IsUndefined(argv[3]) && !JS_IsNull(argv[3])) {
        if (!JS_IsObject(argv[3])) {
            JS_FreeCString(ctx, name);
            return JS_ThrowTypeError(ctx, "createFunction options must be an object");
        }
        JSValue det = JS_GetPropertyStr(ctx, argv[3], "deterministic");
        if (JS_IsException(det)) {
            JS_FreeCString(ctx, name);
            return det;
        }
        if (JS_ToBool(ctx, det))
            eflags |= SQLITE_DETERMINISTIC;
        JS_FreeValue(ctx, det);

        JSValue direct = JS_GetPropertyStr(ctx, argv[3], "directOnly");
        if (JS_IsException(direct)) {
            JS_FreeCString(ctx, name);
            return direct;
        }
        if (JS_ToBool(ctx, direct))
            eflags |= SQLITE_DIRECTONLY;
        JS_FreeValue(ctx, direct);

        JSValue bi = JS_GetPropertyStr(ctx, argv[3], "useBigIntArguments");
        if (JS_IsException(bi)) {
            JS_FreeCString(ctx, name);
            return bi;
        }
        use_bigint = JS_ToBool(ctx, bi) ? 1 : 0;
        JS_FreeValue(ctx, bi);
    }

    h = tjs_sqlite3_get_open(ctx, this_val);
    if (!h) {
        JS_FreeCString(ctx, name);
        return JS_EXCEPTION;
    }
    TJSSqlite3Func *f = js_mallocz(ctx, sizeof(*f));
    if (!f) {
        JS_FreeCString(ctx, name);
        return JS_EXCEPTION;
    }
    f->ctx = ctx;
    f->rt = JS_GetRuntime(ctx);
    f->func = JS_DupValue(ctx, argv[2]);
    f->use_bigint = use_bigint;

    int r = sqlite3_create_function_v2(h->handle,
                                       name,
                                       n_arg,
                                       eflags,
                                       f,
                                       tjs_sqlite3_func_xFunc,
                                       NULL,
                                       NULL,
                                       tjs_sqlite3_func_destroy);
    JS_FreeCString(ctx, name);
    if (r != SQLITE_OK) {
        return tjs_throw_sqlite3_errno(ctx, r);
    }

    return JS_UNDEFINED;
}

static JSValue tjs_sqlite3_stmt_finalize(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Stmt *h = tjs_sqlite3_stmt_get(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    if (!h->stmt) {
        return JS_UNDEFINED;
    }

    /* sqlite3_finalize invalidates the statement even when it reports an
     * error.  Clear the owner first so a retry or GC finalizer cannot touch
     * the freed handle. */
    sqlite3_stmt *stmt = h->stmt;
    h->stmt = NULL;
    sqlite3_reset(stmt);
    int r = sqlite3_finalize(stmt);
    if (r != SQLITE_OK) {
        return tjs_throw_sqlite3_errno(ctx, r);
    }

    return JS_UNDEFINED;
}

static JSValue tjs_sqlite3_stmt_expand(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Stmt *h = tjs_sqlite3_stmt_get(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    if (!h->stmt) {
        return JS_NewString(ctx, "");
    }

    char *sql = sqlite3_expanded_sql(h->stmt);
    if (sql == NULL) {
        return JS_ThrowOutOfMemory(ctx);
    }

    JSValue ret = JS_NewString(ctx, sql);
    sqlite3_free(sql);
    return ret;
}

typedef enum {
    SQLITE_ROW_OBJECT,
    SQLITE_ROW_VALUES,
    SQLITE_ROW_RAW,
    SQLITE_ROW_TYPES,
} TJSSqlite3RowFormat;

static JSValue tjs__sqlite3_column(JSContext *ctx, TJSSqlite3Stmt *statement, int index, TJSSqlite3RowFormat format) {
    sqlite3_stmt *stmt = statement->stmt;
    if (format == SQLITE_ROW_TYPES) {
        if (sqlite3_data_count(stmt) == 0) return JS_NewString(ctx, "NULL");
        switch (sqlite3_column_type(stmt, index)) {
            case SQLITE_INTEGER: return JS_NewString(ctx, "INTEGER");
            case SQLITE_FLOAT: return JS_NewString(ctx, "FLOAT");
            case SQLITE3_TEXT: return JS_NewString(ctx, "TEXT");
            case SQLITE_BLOB: return JS_NewString(ctx, "BLOB");
            case SQLITE_NULL: return JS_NewString(ctx, "NULL");
            default: return JS_NULL;
        }
    }

    switch (sqlite3_column_type(stmt, index)) {
        case SQLITE_INTEGER: {
            int64_t integer = sqlite3_column_int64(stmt, index);
            if (format == SQLITE_ROW_RAW) return JS_NewUint8ArrayCopy(ctx, (const uint8_t *)&integer, sizeof(integer));
            if (statement->read_big_ints || integer < -TJS_SQLITE3_MAX_SAFE_INTEGER || integer > TJS_SQLITE3_MAX_SAFE_INTEGER)
                return JS_NewBigInt64(ctx, integer);
            return JS_NewInt64(ctx, integer);
        }
        case SQLITE_FLOAT: {
            double number = sqlite3_column_double(stmt, index);
            if (format == SQLITE_ROW_RAW) return JS_NewUint8ArrayCopy(ctx, (const uint8_t *)&number, sizeof(number));
            return JS_NewFloat64(ctx, number);
        }
        case SQLITE3_TEXT: {
            const unsigned char *text = sqlite3_column_text(stmt, index);
            if (!text) return JS_ThrowOutOfMemory(ctx);
            size_t length = (size_t)sqlite3_column_bytes(stmt, index);
            if (format == SQLITE_ROW_RAW) return JS_NewUint8ArrayCopy(ctx, text, length);
            return JS_NewStringLen(ctx, (const char *)text, length);
        }
        case SQLITE_BLOB: {
            const void *blob = sqlite3_column_blob(stmt, index);
            size_t length = (size_t)sqlite3_column_bytes(stmt, index);
            if (!blob && length) return JS_ThrowOutOfMemory(ctx);
            return JS_NewUint8ArrayCopy(ctx, blob, length);
        }
        default: return JS_NULL;
    }
}

static JSValue tjs__sqlite3_row(JSContext *ctx, TJSSqlite3Stmt *statement, TJSSqlite3RowFormat format) {
    bool named = format == SQLITE_ROW_OBJECT;
    JSValue row = named ? JS_NewObjectProto(ctx, JS_NULL) : JS_NewArray(ctx);
    if (JS_IsException(row)) return row;

    int count = sqlite3_column_count(statement->stmt);
    for (int index = 0; index < count; index++) {
        const char *name = named ? sqlite3_column_name(statement->stmt, index) : NULL;
        if (named && !name) {
            JS_FreeValue(ctx, row);
            return JS_ThrowOutOfMemory(ctx);
        }
        JSValue value = tjs__sqlite3_column(ctx, statement, index, format);
        if (JS_IsException(value)) {
            JS_FreeValue(ctx, row);
            return value;
        }
        int status = named ? JS_DefinePropertyValueStr(ctx, row, name, value, JS_PROP_C_W_E)
                           : JS_DefinePropertyValueUint32(ctx, row, (uint32_t)index, value, JS_PROP_C_W_E);
        if (status < 0) {
            JS_FreeValue(ctx, row);
            return JS_EXCEPTION;
        }
    }
    return row;
}

static JSValue tjs__sqlite3_bind_param(JSContext *ctx, sqlite3_stmt *stmt, int idx, JSValue v) {
    int r;

#define CHECK_VALUE(ret, i)                                                                                            \
    if (ret == -1) {                                                                                                   \
        return JS_ThrowTypeError(ctx, "Failed to convert type at position %d", idx);                                   \
    }

#define CHECK_RET(ret)                                                                                                 \
    if (r != SQLITE_OK) {                                                                                              \
        return tjs_throw_sqlite3_errno(ctx, ret);                                                                      \
    }

    switch (JS_VALUE_GET_NORM_TAG(v)) {
        case JS_TAG_SHORT_BIG_INT:
        case JS_TAG_BIG_INT: {
            int64_t x;
            /* Two defects lived here. (1) Only JS_TAG_BIG_INT was handled, but a
               BigInt small enough to fit inline carries JS_TAG_SHORT_BIG_INT (=7,
               a distinct tag from JS_TAG_BIG_INT=-9), so `42n` fell through to
               default: and was rejected while huge values were accepted — exactly
               inverted. (2) JS_ToBigInt64 does no range check: quickjs.c:15784
               documents "return the value mod 2^64", so 2n**63n persisted as a
               negative and 2n**64n+5n persisted as 5, silently.
               There is no range-checking variant in this quickjs, so verify by
               round-trip: convert back and require strict equality. */
            r = JS_ToBigInt64(ctx, &x, v);
            CHECK_VALUE(r, idx);
            JSValue back = JS_NewBigInt64(ctx, x);
            bool exact = JS_IsStrictEqual(ctx, back, v);
            JS_FreeValue(ctx, back);
            if (!exact) {
                return JS_ThrowRangeError(ctx,
                    "BigInt value is out of int64 range at position %d", idx);
            }
            r = sqlite3_bind_int64(stmt, idx, x);
            CHECK_RET(r);
            break;
        }
        case JS_TAG_STRING: {
            size_t len;
            const char *x = JS_ToCStringLen(ctx, &len, v);
            if (!x) {
                return JS_EXCEPTION;
            }
            if (len > INT_MAX) {
                JS_FreeCString(ctx, x);
                return JS_ThrowRangeError(ctx, "Bound string is too large");
            }
            char *normalized = NULL;
            if (tjs__sqlite3_replace_lone_surrogates(ctx, x, len, &normalized) < 0) {
                JS_FreeCString(ctx, x);
                return JS_EXCEPTION;
            }
            r = sqlite3_bind_text(stmt, idx, normalized ? normalized : x, (int)len, SQLITE_TRANSIENT);
            if (normalized) js_free(ctx, normalized);
            JS_FreeCString(ctx, x);
            CHECK_RET(r);
            break;
        }
        case JS_TAG_OBJECT: {
            size_t len = 0;
            const uint8_t *x = JS_GetUint8Array(ctx, &len, v);
            if (!x) {
                return JS_EXCEPTION;
            }
            if (len > INT_MAX) {
                return JS_ThrowRangeError(ctx, "Bound blob is too large");
            }
            r = sqlite3_bind_blob(stmt, idx, x, len, SQLITE_TRANSIENT);
            CHECK_RET(r);
            break;
        }
        case JS_TAG_INT: {
            int64_t x;
            r = JS_ToInt64(ctx, &x, v);
            CHECK_VALUE(r, idx);
            if (x < INT_MIN || x > INT_MAX) {
                r = sqlite3_bind_int64(stmt, idx, x);
            } else {
                r = sqlite3_bind_int(stmt, idx, x);
            }
            CHECK_RET(r);
            break;
        }
        case JS_TAG_BOOL: {
            r = JS_ToBool(ctx, v);
            CHECK_VALUE(r, idx);
            r = sqlite3_bind_int(stmt, idx, r);
            CHECK_RET(r);
            break;
        }
        case JS_TAG_NULL: {
            r = sqlite3_bind_null(stmt, idx);
            CHECK_RET(r);
            break;
        }
        case JS_TAG_FLOAT64: {
            double x;
            r = JS_ToFloat64(ctx, &x, v);
            CHECK_VALUE(r, idx);
            r = sqlite3_bind_double(stmt, idx, x);
            CHECK_RET(r);
            break;
        }
        default:
            return JS_ThrowTypeError(ctx, "Invalid bound parameter type at position %d", idx);
    }

    return JS_UNDEFINED;

#undef CHECK_VALUE
#undef CHECK_RET
}

static int tjs__sqlite3_bind_stmt_is_current(JSContext *ctx,
                                             TJSSqlite3Stmt *h,
                                             sqlite3_stmt *stmt) {
    if (h->stmt != stmt) {
        JS_ThrowTypeError(ctx, "Statement has been finalized during parameter binding");
        return 0;
    }
    return 1;
}

static JSValue tjs__sqlite3_bind_params(JSContext *ctx, TJSSqlite3Stmt *h, JSValue params) {
    sqlite3_stmt *stmt = h->stmt;
    sqlite3_clear_bindings(stmt);

    if (JS_IsArray(params)) {
        JSValue js_length = JS_GetPropertyStr(ctx, params, "length");
        if (JS_IsException(js_length)) {
            return JS_EXCEPTION;
        }
        if (!tjs__sqlite3_bind_stmt_is_current(ctx, h, stmt)) {
            JS_FreeValue(ctx, js_length);
            return JS_EXCEPTION;
        }
        uint64_t len;
        if (JS_ToIndex(ctx, &len, js_length)) {
            JS_FreeValue(ctx, js_length);
            return JS_EXCEPTION;
        }
        JS_FreeValue(ctx, js_length);
        if (!tjs__sqlite3_bind_stmt_is_current(ctx, h, stmt)) {
            return JS_EXCEPTION;
        }
        if (len > UINT32_MAX) {
            return JS_ThrowRangeError(ctx, "Too many bound parameters");
        }
        for (uint32_t i = 0; i < (uint32_t)len; i++) {
            JSValue v = JS_GetPropertyUint32(ctx, params, i);
            if (JS_IsException(v)) {
                return v;
            }
            if (!tjs__sqlite3_bind_stmt_is_current(ctx, h, stmt)) {
                JS_FreeValue(ctx, v);
                return JS_EXCEPTION;
            }
            bool is_exception = JS_IsException(tjs__sqlite3_bind_param(ctx, stmt, i + 1, v));
            JS_FreeValue(ctx, v);
            if (is_exception) {
                return JS_EXCEPTION;
            }
        }
    } else if (JS_IsObject(params)) {
        JSPropertyEnum *ptab;
        uint32_t plen;
        if (JS_GetOwnPropertyNames(ctx, &ptab, &plen, params, JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY)) {
            return JS_EXCEPTION;
        }
        if (!tjs__sqlite3_bind_stmt_is_current(ctx, h, stmt)) {
            JS_FreePropertyEnum(ctx, ptab, plen);
            return JS_EXCEPTION;
        }
        for (uint32_t i = 0; i < plen; i++) {
            JSAtom patom = ptab[i].atom;
            JSValue prop = JS_GetProperty(ctx, params, patom);
            if (JS_IsException(prop)) {
                JS_FreePropertyEnum(ctx, ptab, plen);
                return JS_EXCEPTION;
            }
            if (!tjs__sqlite3_bind_stmt_is_current(ctx, h, stmt)) {
                JS_FreeValue(ctx, prop);
                JS_FreePropertyEnum(ctx, ptab, plen);
                return JS_EXCEPTION;
            }
            const char *key = JS_AtomToCString(ctx, patom);
            if (!key) {
                JS_FreeValue(ctx, prop);
                JS_FreePropertyEnum(ctx, ptab, plen);
                return JS_EXCEPTION;
            }
            int idx = sqlite3_bind_parameter_index(stmt, key);
            if (idx == 0 || JS_IsException(tjs__sqlite3_bind_param(ctx, stmt, idx, prop))) {
                if (idx == 0) {
                    JS_ThrowReferenceError(ctx, "Could not find parameter '%s'", key);
                }
                JS_FreeValue(ctx, prop);
                JS_FreeCString(ctx, key);
                JS_FreePropertyEnum(ctx, ptab, plen);
                return JS_EXCEPTION;
            }
            JS_FreeValue(ctx, prop);
            JS_FreeCString(ctx, key);
        }
        JS_FreePropertyEnum(ctx, ptab, plen);
    } else {
        return JS_ThrowTypeError(ctx, "Invalid bind parameters type: expected object or array");
    }

    return JS_UNDEFINED;
}

static JSValue tjs_sqlite3_stmt_bind(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Stmt *h = tjs_sqlite3_stmt_get(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    if (!h->stmt) {
        return tjs_throw_errno_msg(ctx, UV_EBADF, "Statement has been finalized");
    }

    int r = tjs__sqlite3_reset(h);
    if (r != SQLITE_OK) {
        return tjs_throw_sqlite3_errno(ctx, r);
    }

    if (argc == 0 || JS_IsUndefined(argv[0])) {
        r = sqlite3_clear_bindings(h->stmt);
        if (r != SQLITE_OK) {
            return tjs_throw_sqlite3_errno(ctx, r);
        }
        return JS_UNDEFINED;
    }

    return tjs__sqlite3_bind_params(ctx, h, argv[0]);
}

static JSValue tjs_sqlite3_stmt_reset(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Stmt *h = tjs_sqlite3_stmt_get(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }

    if (!h->stmt) {
        return tjs_throw_errno_msg(ctx, UV_EBADF, "Statement has been finalized");
    }

    int r = tjs__sqlite3_reset(h);
    if (r != SQLITE_OK) {
        return tjs_throw_sqlite3_errno(ctx, r);
    }

    return JS_UNDEFINED;
}

static JSValue tjs_sqlite3_stmt_set_read_big_ints(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Stmt *h = tjs_sqlite3_stmt_get(ctx, this_val);
    if (!h)
        return JS_EXCEPTION;
    if (!h->stmt)
        return tjs_throw_errno_msg(ctx, UV_EBADF, "Statement has been finalized");
    h->read_big_ints = argc > 0 && JS_ToBool(ctx, argv[0]);
    return JS_UNDEFINED;
}

/* Return prepared-statement metadata without calling sqlite3_step().  The
 * sqlite3_column_* metadata APIs are valid immediately after prepare, so this
 * remains a pure operation even for INSERT/UPDATE/DELETE statements. */
static JSValue tjs__sqlite3_names(JSContext *ctx, sqlite3_stmt *statement, bool parameters) {
    int count = parameters ? sqlite3_bind_parameter_count(statement) : sqlite3_column_count(statement);
    JSValue result = JS_NewArray(ctx);
    if (JS_IsException(result)) {
        return result;
    }
    for (int index = 0; index < count; index++) {
        const char *name = parameters ? sqlite3_bind_parameter_name(statement, index + 1) : sqlite3_column_name(statement, index);
        if (!parameters && !name) {
            JS_FreeValue(ctx, result);
            return JS_ThrowOutOfMemory(ctx);
        }
        JSValue value = name ? JS_NewString(ctx, name) : JS_NULL;
        if (JS_IsException(value)) {
            JS_FreeValue(ctx, result);
            return value;
        }
        if (JS_DefinePropertyValueUint32(ctx, result, (uint32_t)index, value, JS_PROP_C_W_E) < 0) {
            JS_FreeValue(ctx, result);
            return JS_EXCEPTION;
        }
    }
    return result;
}

static JSValue tjs_sqlite3_stmt_names(JSContext *ctx, JSValue this_val, int argc, JSValue *argv, int parameters) {
    TJSSqlite3Stmt *statement = tjs_sqlite3_stmt_get(ctx, this_val);
    if (!statement) return JS_EXCEPTION;
    if (!statement->stmt) return tjs_throw_errno_msg(ctx, UV_EBADF, "Statement has been finalized");
    return tjs__sqlite3_names(ctx, statement->stmt, parameters);
}

/* Set `key` to a string, or to null when SQLite has no answer. Node's
   columns() always carries all five keys, using null for a result column with
   no table origin (an expression, a literal, PRAGMA output), so an absent key
   is never the right shape. Takes ownership of nothing; returns -1 on failure. */
static int tjs__sqlite3_set_str_or_null(JSContext *ctx, JSValue obj, const char *key, const char *str) {
    JSValue value = str ? JS_NewString(ctx, str) : JS_NULL;
    if (JS_IsException(value)) {
        return -1;
    }
    if (JS_DefinePropertyValueStr(ctx, obj, key, value, JS_PROP_C_W_E) < 0) {
        return -1;
    }
    return 0;
}

/* Full per-column metadata in Node's StatementSync.columns() shape: an array of
   { column, database, name, table, type } in that key order, with null for any
   field SQLite cannot attribute to a table column. `columnNames()` above cannot
   serve this -- the four non-name fields are not derivable from a name, and the
   TS layer must not guess them from the SQL text.

   `type` is sqlite3_column_decltype, which every SQLite build provides. The
   other three need the library to be built with SQLITE_ENABLE_COLUMN_METADATA,
   so they are gated on TJS_SQLITE_HAS_COLUMN_METADATA (a CMake link check). When
   that is off the keys are still present and null, which keeps the shape stable
   and lets the TS layer stay unconditional.

   Never steps the statement: metadata on a DML statement must not execute it.
   sqlite3_column_count is 0 there, so the loop yields [] -- Node's answer. */
static JSValue tjs_sqlite3_stmt_column_metadata(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Stmt *h = tjs_sqlite3_stmt_get(ctx, this_val);

    if (!h) {
        return JS_EXCEPTION;
    }
    if (!h->stmt) {
        return tjs_throw_errno_msg(ctx, UV_EBADF, "Statement has been finalized");
    }

    int count = sqlite3_column_count(h->stmt);
    JSValue result = JS_NewArray(ctx);
    if (JS_IsException(result)) {
        return result;
    }

    for (int i = 0; i < count; i++) {
        const char *name = sqlite3_column_name(h->stmt, i);
        if (!name) {
            JS_FreeValue(ctx, result);
            return JS_ThrowOutOfMemory(ctx);
        }

        /* Null prototype, like the row objects tjs__sqlite3_row builds and like
           Node: its columns() entries are `[Object: null prototype] {...}`, and
           assert.deepStrictEqual compares prototypes, so a plain JS_NewObject
           here fails against Node's own output. */
        JSValue entry = JS_NewObjectProto(ctx, JS_NULL);
        if (JS_IsException(entry)) {
            JS_FreeValue(ctx, result);
            return entry;
        }

#ifdef TJS_SQLITE_HAS_COLUMN_METADATA
        const char *origin = sqlite3_column_origin_name(h->stmt, i);
        const char *table = sqlite3_column_table_name(h->stmt, i);
        const char *database = sqlite3_column_database_name(h->stmt, i);
#else
        const char *origin = NULL;
        const char *table = NULL;
        const char *database = NULL;
#endif

        /* Key order matches Node's, so Object.keys() compares equal. */
        if (tjs__sqlite3_set_str_or_null(ctx, entry, "column", origin) < 0
            || tjs__sqlite3_set_str_or_null(ctx, entry, "database", database) < 0
            || tjs__sqlite3_set_str_or_null(ctx, entry, "name", name) < 0
            || tjs__sqlite3_set_str_or_null(ctx, entry, "table", table) < 0
            || tjs__sqlite3_set_str_or_null(ctx, entry, "type", sqlite3_column_decltype(h->stmt, i)) < 0) {
            JS_FreeValue(ctx, entry);
            JS_FreeValue(ctx, result);
            return JS_EXCEPTION;
        }

        if (JS_DefinePropertyValueUint32(ctx, result, (uint32_t)i, entry, JS_PROP_C_W_E) < 0) {
            JS_FreeValue(ctx, result);
            return JS_EXCEPTION;
        }
    }
    return result;
}

static JSValue tjs_sqlite3_stmt_readonly(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSqlite3Stmt *statement = tjs_sqlite3_stmt_get(ctx, this_val);
    if (!statement) return JS_EXCEPTION;
    if (!statement->stmt) return tjs_throw_errno_msg(ctx, UV_EBADF, "Statement has been finalized");
    return JS_NewBool(ctx, sqlite3_stmt_readonly(statement->stmt));
}

typedef enum {
    SQLITE_STMT_ALL,
    SQLITE_STMT_VALUES,
    SQLITE_STMT_RAW,
    SQLITE_STMT_GET,
    SQLITE_STMT_STEP,
    SQLITE_STMT_COLUMN_TYPES,
    SQLITE_STMT_RUN,
    SQLITE_STMT_EXECUTE,
} TJSSqlite3Operation;

static int tjs__sqlite3_execute(sqlite3_stmt *statement, sqlite3_int64 *changes) {
    sqlite3 *database = sqlite3_db_handle(statement);
#if SQLITE_VERSION_NUMBER >= 3037000
    sqlite3_int64 previous = sqlite3_total_changes64(database);
#else
    int previous = sqlite3_total_changes(database);
#endif
    int status;
    do {
        status = sqlite3_step(statement);
    } while (status == SQLITE_ROW);
    if (status != SQLITE_DONE) return status;
#if SQLITE_VERSION_NUMBER >= 3037000
    if (sqlite3_total_changes64(database) != previous) *changes += sqlite3_changes64(database);
#else
    if (sqlite3_total_changes(database) != previous) *changes += sqlite3_changes(database);
#endif
    return SQLITE_OK;
}

static JSValue tjs__sqlite3_script_bind(JSContext *ctx, sqlite3_stmt *statement, JSValue binder) {
    JSValue names = tjs__sqlite3_names(ctx, statement, true);
    if (JS_IsException(names)) return JS_EXCEPTION;
    JSValue params = JS_Call(ctx, binder, JS_UNDEFINED, 1, &names);
    JS_FreeValue(ctx, names);
    if (JS_IsException(params)) return JS_EXCEPTION;
    TJSSqlite3Stmt target = { .stmt = statement };
    JSValue result = tjs__sqlite3_bind_params(ctx, &target, params);
    JS_FreeValue(ctx, params);
    return result;
}

static JSValue tjs_sqlite3_execute_script(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1 || !JS_IsString(argv[0])) return JS_ThrowTypeError(ctx, "executeScript requires SQL text");
    JSValue binder = argc > 1 ? argv[1] : JS_UNDEFINED;
    if (!JS_IsUndefined(binder) && !JS_IsFunction(ctx, binder)) return JS_ThrowTypeError(ctx, "expected a parameter binder");
    TJSSqlite3Handle *database = tjs_sqlite3_get_open(ctx, this_val);
    if (!database) return JS_EXCEPTION;
    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ | TJS_CAP_IO_WRITE,
                                                TJS_CAP_FLAG_REPLACEABLE, "sqlite3.executeScript", NULL),
                              (void)0,
                              do {
                                  database = tjs_sqlite3_get_open(ctx, this_val);
                                  if (!database) return JS_EXCEPTION;
                              } while (0));

    size_t length;
    const char *sql = JS_ToCStringLen(ctx, &length, argv[0]);
    if (!sql) return JS_EXCEPTION;
    if (length >= INT_MAX) {
        JS_FreeCString(ctx, sql);
        return JS_ThrowRangeError(ctx, "SQL text is too large");
    }

    sqlite3_int64 changes = 0;
    bool executed = false;
    JSValue result = JS_EXCEPTION;
    const char *cursor = sql;
    while (*cursor) {
        sqlite3_stmt *statement = NULL;
        const char *tail = NULL;
        int offset = (int)(cursor - sql);
        int status = sqlite3_prepare_v2(database->handle, cursor, (int)length - offset + 1, &statement, &tail);
        if (status != SQLITE_OK) {
            result = tjs__sqlite3_error(ctx, database->handle, status, offset);
            goto done;
        }
        if (!statement) break;
        if (!executed && !JS_IsUndefined(binder)) {
            if (JS_IsException(tjs__sqlite3_script_bind(ctx, statement, binder)) || !tjs_sqlite3_get_open(ctx, this_val)) {
                sqlite3_finalize(statement);
                goto done;
            }
        }
        status = tjs__sqlite3_execute(statement, &changes);
        if (status != SQLITE_OK) {
            result = tjs__sqlite3_error(ctx, database->handle, status, offset);
            sqlite3_finalize(statement);
            goto done;
        }
        status = sqlite3_finalize(statement);
        if (!tjs_sqlite3_get_open(ctx, this_val)) goto done;
        if (status != SQLITE_OK) {
            result = tjs__sqlite3_error(ctx, database->handle, status, offset);
            goto done;
        }
        executed = true;
        if (!tail || tail <= cursor || tail >= sql + length) break;
        cursor = tail;
    }
    result = executed ? JS_NewInt64(ctx, changes) : JS_NULL;
done:
    JS_FreeCString(ctx, sql);
    return result;
}

static JSValue tjs__sqlite3_fetch(JSContext *ctx, TJSSqlite3Stmt *statement, TJSSqlite3Operation operation, bool as_array) {
    sqlite3_stmt *stmt = statement->stmt;
    sqlite3 *database = sqlite3_db_handle(stmt);
    int status;
    if (operation == SQLITE_STMT_EXECUTE) {
        sqlite3_int64 changes = 0;
        status = tjs__sqlite3_execute(stmt, &changes);
        if (status != SQLITE_OK) return tjs__sqlite3_error(ctx, database, status, -1);
        return JS_NewInt64(ctx, changes);
    }
    if (operation == SQLITE_STMT_GET || operation == SQLITE_STMT_STEP ||
        operation == SQLITE_STMT_COLUMN_TYPES || operation == SQLITE_STMT_RUN) {
        status = sqlite3_step(stmt);
        if (status != SQLITE_ROW && status != SQLITE_DONE) return tjs__sqlite3_error(ctx, database, status, -1);
        if (operation == SQLITE_STMT_COLUMN_TYPES) return tjs__sqlite3_row(ctx, statement, SQLITE_ROW_TYPES);
        if (operation == SQLITE_STMT_RUN || status == SQLITE_DONE) return JS_UNDEFINED;
        return tjs__sqlite3_row(ctx, statement, as_array ? SQLITE_ROW_VALUES : SQLITE_ROW_OBJECT);
    }

    TJSSqlite3RowFormat format = SQLITE_ROW_OBJECT;
    if (operation == SQLITE_STMT_VALUES) format = SQLITE_ROW_VALUES;
    if (operation == SQLITE_STMT_RAW) format = SQLITE_ROW_RAW;
    JSValue result = JS_NewArray(ctx);
    if (JS_IsException(result)) return result;
    uint32_t index = 0;
    while ((status = sqlite3_step(stmt)) == SQLITE_ROW) {
        JSValue row = tjs__sqlite3_row(ctx, statement, format);
        if (JS_IsException(row) || JS_DefinePropertyValueUint32(ctx, result, index++, row, JS_PROP_C_W_E) < 0) {
            JS_FreeValue(ctx, result);
            return JS_EXCEPTION;
        }
    }
    if (status != SQLITE_DONE) {
        JS_FreeValue(ctx, result);
        return tjs__sqlite3_error(ctx, database, status, -1);
    }
    return result;
}

static JSValue tjs_sqlite3_stmt_execute(JSContext *ctx, JSValue this_val, int argc, JSValue *argv, int magic) {
    static const char *const operations[] = {
        [SQLITE_STMT_ALL] = "sqlite3.statement.all",
        [SQLITE_STMT_VALUES] = "sqlite3.statement.values",
        [SQLITE_STMT_RAW] = "sqlite3.statement.raw",
        [SQLITE_STMT_GET] = "sqlite3.statement.get",
        [SQLITE_STMT_STEP] = "sqlite3.statement.step",
        [SQLITE_STMT_COLUMN_TYPES] = "sqlite3.statement.columnTypes",
        [SQLITE_STMT_RUN] = "sqlite3.statement.run",
        [SQLITE_STMT_EXECUTE] = "sqlite3.statement.execute",
    };
    TJSSqlite3Stmt *statement = tjs_sqlite3_stmt_get(ctx, this_val);
    if (!statement) return JS_EXCEPTION;
    if (!statement->stmt) return tjs_throw_errno_msg(ctx, UV_EBADF, "Statement has been finalized");

    TJSCapabilityMask mask = TJS_CAP_IO | TJS_CAP_IO_READ;
    if (!sqlite3_stmt_readonly(statement->stmt)) {
        if (magic == SQLITE_STMT_COLUMN_TYPES) return JS_NULL;
        mask |= TJS_CAP_IO_WRITE;
    }
    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, mask, TJS_CAP_FLAG_REPLACEABLE, operations[magic], NULL),
                              (void)0,
                              do {
                                  statement = tjs_sqlite3_stmt_get(ctx, this_val);
                                  if (!statement) return JS_EXCEPTION;
                                  if (!statement->stmt) return tjs_throw_errno_msg(ctx, UV_EBADF, "Statement has been finalized");
                              } while (0));

    bool as_array = false;
    if (magic == SQLITE_STMT_STEP) {
        as_array = argc > 0 && JS_ToBool(ctx, argv[0]);
    } else {
        int status = tjs__sqlite3_reset(statement);
        if (status != SQLITE_OK) return tjs__sqlite3_error(ctx, sqlite3_db_handle(statement->stmt), status, -1);
        if (magic != SQLITE_STMT_COLUMN_TYPES && argc > 0 && !JS_IsUndefined(argv[0])) {
            if (JS_IsException(tjs__sqlite3_bind_params(ctx, statement, argv[0]))) return JS_EXCEPTION;
            if (!statement->stmt) return tjs_throw_errno_msg(ctx, UV_EBADF, "Statement has been finalized");
        }
        as_array = magic == SQLITE_STMT_GET && argc > 1 && JS_ToBool(ctx, argv[1]);
    }

    statement->executing = true;
    JSValue result = tjs__sqlite3_fetch(ctx, statement, magic, as_array);
    if (magic != SQLITE_STMT_STEP || JS_IsException(result) || JS_IsUndefined(result)) {
        int status = sqlite3_reset(statement->stmt);
        if (status != SQLITE_OK && !JS_IsException(result)) {
            JS_FreeValue(ctx, result);
            result = tjs__sqlite3_error(ctx, sqlite3_db_handle(statement->stmt), status, -1);
        }
    }
    statement->executing = false;
    return result;
}

static const JSCFunctionListEntry tjs_sqlite3_proto_funcs[] = {
    TJS_CFUNC_DEF("close", 0, tjs_sqlite3_close),
#ifdef SQLITE_HAS_LOAD_EXTENSION
    TJS_CFUNC_DEF("loadExtension", 2, tjs_sqlite3_load_extension),
#endif
    TJS_CFUNC_DEF("exec", 1, tjs_sqlite3_exec),
    TJS_CFUNC_DEF("executeScript", 2, tjs_sqlite3_execute_script),
    TJS_CFUNC_DEF("prepare", 1, tjs_sqlite3_prepare),
    TJS_CFUNC_DEF("inTransaction", 0, tjs_sqlite3_in_transaction),
    TJS_CFUNC_DEF("filename", 1, tjs_sqlite3_filename),
    TJS_CFUNC_DEF("changes", 0, tjs_sqlite3_changes),
    TJS_CFUNC_DEF("lastInsertRowid", 1, tjs_sqlite3_last_insert_rowid),
    TJS_CFUNC_DEF("interrupt", 0, tjs_sqlite3_interrupt),
    TJS_CFUNC_DEF("busyTimeout", 1, tjs_sqlite3_busy_timeout),
    TJS_CFUNC_DEF("createFunction", 4, tjs_sqlite3_create_function),
    TJS_CFUNC_DEF("createAggregate", 4, tjs_sqlite3_create_aggregate),
#ifdef TJS_SQLITE_HAS_SESSION
    TJS_CFUNC_DEF("createSession", 2, tjs_sqlite3_create_session),
    TJS_CFUNC_DEF("applyChangeset", 3, tjs_sqlite3_apply_changeset),
#endif
    TJS_CFUNC_MAGIC_DEF("backupTo", 3, tjs_sqlite3_backup_start, 0),
    TJS_CFUNC_MAGIC_DEF("createBackup", 3, tjs_sqlite3_backup_start, 1),
};

static const JSCFunctionListEntry tjs_sqlite3_backup_proto_funcs[] = {
    TJS_CFUNC_DEF("step", 1, tjs_sqlite3_backup_step),
    TJS_CFUNC_DEF("finish", 0, tjs_sqlite3_backup_finish),
};

#ifdef TJS_SQLITE_HAS_SESSION
static const JSCFunctionListEntry tjs_sqlite3_session_proto_funcs[] = {
    TJS_CFUNC_MAGIC_DEF("changeset", 0, tjs_sqlite3_session_export, 0),
    TJS_CFUNC_MAGIC_DEF("patchset", 0, tjs_sqlite3_session_export, 1),
    TJS_CFUNC_DEF("close", 0, tjs_sqlite3_session_close),
};
#endif

static const JSCFunctionListEntry tjs_sqlite3_stmt_proto_funcs[] = {
    TJS_CFUNC_DEF("finalize", 0, tjs_sqlite3_stmt_finalize),
    TJS_CFUNC_DEF("expand", 0, tjs_sqlite3_stmt_expand),
    TJS_CFUNC_DEF("bind", 1, tjs_sqlite3_stmt_bind),
    TJS_CFUNC_DEF("reset", 0, tjs_sqlite3_stmt_reset),
    TJS_CFUNC_DEF("setReadBigInts", 1, tjs_sqlite3_stmt_set_read_big_ints),
    TJS_CFUNC_MAGIC_DEF("columnNames", 0, tjs_sqlite3_stmt_names, 0),
    TJS_CFUNC_MAGIC_DEF("parameterNames", 0, tjs_sqlite3_stmt_names, 1),
    TJS_CFUNC_DEF("columnMetadata", 0, tjs_sqlite3_stmt_column_metadata),
    TJS_CFUNC_DEF("isReadOnly", 0, tjs_sqlite3_stmt_readonly),
    TJS_CFUNC_MAGIC_DEF("all", 1, tjs_sqlite3_stmt_execute, SQLITE_STMT_ALL),
    TJS_CFUNC_MAGIC_DEF("values", 1, tjs_sqlite3_stmt_execute, SQLITE_STMT_VALUES),
    TJS_CFUNC_MAGIC_DEF("raw", 1, tjs_sqlite3_stmt_execute, SQLITE_STMT_RAW),
    TJS_CFUNC_MAGIC_DEF("get", 2, tjs_sqlite3_stmt_execute, SQLITE_STMT_GET),
    TJS_CFUNC_MAGIC_DEF("step", 1, tjs_sqlite3_stmt_execute, SQLITE_STMT_STEP),
    TJS_CFUNC_MAGIC_DEF("columnTypes", 0, tjs_sqlite3_stmt_execute, SQLITE_STMT_COLUMN_TYPES),
    TJS_CFUNC_MAGIC_DEF("run", 1, tjs_sqlite3_stmt_execute, SQLITE_STMT_RUN),
    TJS_CFUNC_MAGIC_DEF("execute", 1, tjs_sqlite3_stmt_execute, SQLITE_STMT_EXECUTE),
};

static const JSCFunctionListEntry tjs_sqlite3_funcs[] = {
    TJS_CFUNC_DEF("open", 2, tjs_sqlite3_open),
    TJS_CFUNC_DEF("errorCodeName", 1, tjs_sqlite3_error_code_name),
    TJS_CFUNC_DEF("errorCodeName", 1, tjs_sqlite3_error_code_name),
    TJS_CONST2("O_CREATE", SQLITE_OPEN_CREATE),
    TJS_CONST2("O_READONLY", SQLITE_OPEN_READONLY),
    TJS_CONST2("O_READWRITE", SQLITE_OPEN_READWRITE),
	TJS_CONST2("O_MEMORY", SQLITE_OPEN_MEMORY),
	TJS_CONST2("O_URI", SQLITE_OPEN_URI),
	TJS_CONST2("O_URL", SQLITE_OPEN_URI),
	TJS_CONST2("O_NOMUTEX", SQLITE_OPEN_NOMUTEX),
    TJS_CONST2("O_FULLMUTEX", SQLITE_OPEN_FULLMUTEX),
    TJS_CONST2("O_SHAREDCACHE", SQLITE_OPEN_SHAREDCACHE),
    TJS_CONST2("O_PRIVATECACHE", SQLITE_OPEN_PRIVATECACHE),
	TJS_CONST2("O_NOFOLLOW", SQLITE_OPEN_NOFOLLOW)
};


void tjs__mod_sqlite3_init(JSContext *ctx, JSValue ns) {
    JSRuntime *rt = JS_GetRuntime(ctx);

    /* Handle object */
    if (JS_NewClassID(rt, &tjs_sqlite3_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate SQLite class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_sqlite3_class_id) &&
        JS_NewClass(rt, tjs_sqlite3_class_id, &tjs_sqlite3_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register SQLite class");
        return;
    }
    JSValue handle_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, handle_proto, tjs_sqlite3_proto_funcs, countof(tjs_sqlite3_proto_funcs));
    JS_SetClassProto(ctx, tjs_sqlite3_class_id, handle_proto);

    if (JS_NewClassID(rt, &tjs_sqlite3_backup_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate SQLite backup class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_sqlite3_backup_class_id) &&
        JS_NewClass(rt, tjs_sqlite3_backup_class_id, &tjs_sqlite3_backup_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register SQLite backup class");
        return;
    }
    JSValue backup_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, backup_proto, tjs_sqlite3_backup_proto_funcs, countof(tjs_sqlite3_backup_proto_funcs));
    JS_SetClassProto(ctx, tjs_sqlite3_backup_class_id, backup_proto);

#ifdef TJS_SQLITE_HAS_SESSION
    if (JS_NewClassID(rt, &tjs_sqlite3_session_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate SQLite session class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_sqlite3_session_class_id) &&
        JS_NewClass(rt, tjs_sqlite3_session_class_id, &tjs_sqlite3_session_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register SQLite session class");
        return;
    }
    JSValue session_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, session_proto, tjs_sqlite3_session_proto_funcs, countof(tjs_sqlite3_session_proto_funcs));
    JS_SetClassProto(ctx, tjs_sqlite3_session_class_id, session_proto);
#endif

    /* Statement object */
    if (JS_NewClassID(rt, &tjs_sqlite3_stmt_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate SQLite statement class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_sqlite3_stmt_class_id) &&
        JS_NewClass(rt, tjs_sqlite3_stmt_class_id, &tjs_sqlite3_stmt_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register SQLite statement class");
        return;
    }
    JSValue stmt_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, stmt_proto, tjs_sqlite3_stmt_proto_funcs, countof(tjs_sqlite3_stmt_proto_funcs));
    JS_SetClassProto(ctx, tjs_sqlite3_stmt_class_id, stmt_proto);

    JS_SetPropertyFunctionList(ctx, ns, tjs_sqlite3_funcs, countof(tjs_sqlite3_funcs));
}
