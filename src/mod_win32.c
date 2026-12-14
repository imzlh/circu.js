/*
 * circu.js win32
 *
 * Copyright (c) 2026-present iz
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
#include "mem.h"

#include <windows.h>
#include <wincrypt.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

static JSValue throw_win32_error(JSContext *ctx, DWORD code) {
    return tjs_throw_errno(ctx, uv_translate_sys_error(code));
}

#define THROW_WIN32() throw_win32_error(ctx, GetLastError())

/* ── String helpers ─────────────────────────────────────────── */

static WCHAR *to_wcs(JSContext *ctx, JSValue v) {
    const char *s = JS_ToCString(ctx, v);
    if (!s) return NULL;
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (n <= 0) {
        DWORD error = GetLastError();
        JS_FreeCString(ctx, s);
        throw_win32_error(ctx, error);
        return NULL;
    }
    WCHAR *w = js_malloc(ctx, n * sizeof(WCHAR));
    if (!w) { JS_FreeCString(ctx, s); return NULL; }
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    JS_FreeCString(ctx, s);
    return w;
}

static JSValue from_wcs(JSContext *ctx, const WCHAR *w, int nchars) {
    if (nchars == 0) return JS_NewString(ctx, "");
    int n = WideCharToMultiByte(CP_UTF8, 0, w, nchars, NULL, 0, NULL, NULL);
    if (n <= 0) return THROW_WIN32();
    char *s = js_malloc(ctx, (size_t) n + 1);
    if (!s) return JS_EXCEPTION;
    WideCharToMultiByte(CP_UTF8, 0, w, nchars, s, n, NULL, NULL);
    s[n] = '\0';
    JSValue v = JS_NewString(ctx, s);
    js_free(ctx, s);
    return v;
}

/* Predefined HKEY values are signed LONGs widened to pointers by Windows. */
static inline HKEY to_hkey(JSContext *ctx, JSValue v) {
    int32_t value;
    if (JS_ToInt32(ctx, &value, v)) return NULL;
    if (value == 0) { tjs_throw_errno(ctx, UV_EBADF); return NULL; }
    return (HKEY)(intptr_t)value;
}

/* Open an already validated registry key; sets JS exception on failure. */
static HKEY open_key(JSContext *ctx, HKEY hive, const WCHAR *key, REGSAM access) {
    HKEY hk;
    LONG r = RegOpenKeyExW(hive, key, 0, access, &hk);
    if (r != ERROR_SUCCESS) { throw_win32_error(ctx, r); return NULL; }
    return hk;
}

/* ── Registry value type conversion ─────────────────────────── */

static JSValue reg_to_js(JSContext *ctx, DWORD type, const BYTE *data, DWORD sz) {
    switch (type) {
    case REG_SZ: case REG_EXPAND_SZ: {
        int n = sz / sizeof(WCHAR);
        if (n > 0 && ((const WCHAR *)data)[n - 1] == L'\0') n--;
        return from_wcs(ctx, (const WCHAR *)data, n);
    }
    case REG_DWORD:
        if (sz < sizeof(DWORD)) return JS_UNDEFINED;
        return JS_NewUint32(ctx, *(const DWORD *)data);
    case REG_QWORD:
        if (sz < sizeof(int64_t)) return JS_UNDEFINED;
        return JS_NewInt64(ctx, *(const int64_t *)data);
    case REG_MULTI_SZ: {
        JSValue arr = JS_NewArray(ctx);
        if (JS_IsException(arr)) return arr;
        /* The registry data is not guaranteed to be double-NUL terminated; stay within sz. */
        const WCHAR *p = (const WCHAR *)data;
        const WCHAR *end = p + sz / sizeof(WCHAR);
        uint32_t i = 0;
        while (p < end && *p) {
            const WCHAR *q = p;
            while (q < end && *q) q++;
            JSValue str = from_wcs(ctx, p, (int)(q - p));
            if (JS_IsException(str)) {
                JS_FreeValue(ctx, arr);
                return JS_EXCEPTION;
            }
            /* JS_SetPropertyUint32 consumes str even on failure. */
            if (JS_SetPropertyUint32(ctx, arr, i++, str) < 0) {
                JS_FreeValue(ctx, arr);
                return JS_EXCEPTION;
            }
            p = q < end ? q + 1 : q;
        }
        return arr;
    }
    default:
        /* js_malloc(0) can return NULL (reported as OOM) for empty REG_BINARY/REG_NONE;
         * JS_NewUint8ArrayCopy handles len 0. */
        return JS_NewUint8ArrayCopy(ctx, data, sz);
    }
}

/* ── reg_read(hive, key, name) ──────────────────────────────── */

static JSValue tjs_reg_read(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 3) return JS_ThrowTypeError(ctx, "expected hive, key and value name");
    HKEY hive = to_hkey(ctx, argv[0]);
    if (!hive) return JS_EXCEPTION;
    WCHAR *key = to_wcs(ctx, argv[1]);
    if (!key) return JS_EXCEPTION;
    WCHAR *name = to_wcs(ctx, argv[2]);
    if (!name) { js_free(ctx, key); return JS_EXCEPTION; }
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_WIN32 | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "win32.readRegistry"), (js_free(ctx, name), js_free(ctx, key)));
    HKEY hk = open_key(ctx, hive, key, KEY_READ);
    js_free(ctx, key);
    if (!hk) { js_free(ctx, name); return JS_EXCEPTION; }

    DWORD type, size;
    LONG r = RegQueryValueExW(hk, name, NULL, &type, NULL, &size);
    if (r != ERROR_SUCCESS) { js_free(ctx, name); RegCloseKey(hk); return throw_win32_error(ctx, r); }

    BYTE *data = js_malloc(ctx, size + 2);  /* +2: guard missing null terminator */
    if (!data) { js_free(ctx, name); RegCloseKey(hk); return JS_EXCEPTION; }
    memset(data + size, 0, 2);
    r = RegQueryValueExW(hk, name, NULL, &type, data, &size);
    js_free(ctx, name); RegCloseKey(hk);
    if (r != ERROR_SUCCESS) { js_free(ctx, data); return throw_win32_error(ctx, r); }

    JSValue result = reg_to_js(ctx, type, data, size);
    js_free(ctx, data);
    return result;
}

/* ── reg_write(hive, key, name, value) ──────────────────────── */
/* value: string → REG_SZ, number → REG_DWORD, Uint8Array → REG_BINARY */

static JSValue tjs_reg_write(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 4) return JS_ThrowTypeError(ctx, "expected hive, key, value name and value");
    HKEY hive = to_hkey(ctx, argv[0]);
    if (!hive) return JS_EXCEPTION;
    WCHAR *key = to_wcs(ctx, argv[1]);
    if (!key) return JS_EXCEPTION;
    WCHAR *name = to_wcs(ctx, argv[2]);
    if (!name) { js_free(ctx, key); return JS_EXCEPTION; }
    JSValue val = argv[3];
    DWORD type, size;
    WCHAR *wbuf = NULL;
    DWORD dword_val;
    const BYTE *data;
    bool is_binary = false;

    if (JS_IsString(val)) {
        wbuf = to_wcs(ctx, val);
        if (!wbuf) { js_free(ctx, name); js_free(ctx, key); return JS_EXCEPTION; }
        type = REG_SZ; size = (wcslen(wbuf) + 1) * sizeof(WCHAR);
        data = (const BYTE *)wbuf;
    } else if (JS_IsNumber(val)) {
        uint32_t dword_val32;
        if (JS_ToUint32(ctx, &dword_val32, val)) { js_free(ctx, name); js_free(ctx, key); return JS_EXCEPTION; }
        dword_val = (DWORD)dword_val32;
        type = REG_DWORD; size = sizeof(DWORD);
        data = (const BYTE *)&dword_val;
    } else {
        size_t sz;
        uint8_t *buf = JS_GetUint8Array(ctx, &sz, val);
        if (!buf) { js_free(ctx, name); js_free(ctx, key); return JS_EXCEPTION; }
        if (sz > UINT32_MAX) { js_free(ctx, name); js_free(ctx, key); return JS_ThrowRangeError(ctx, "registry value is too large"); }
        type = REG_BINARY; size = (DWORD)sz; data = buf; is_binary = true;
    }

    TJS_CAPABILITY_REVALIDATE(tjs__capability(ctx, TJS_CAP_WIN32 | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "win32.writeRegistry"), (js_free(ctx, wbuf), js_free(ctx, name), js_free(ctx, key)), do { if (is_binary) { size_t sz; uint8_t *buf = JS_GetUint8Array(ctx, &sz, val); if (!buf) { js_free(ctx, name); js_free(ctx, key); return JS_EXCEPTION; } if (sz > UINT32_MAX) { js_free(ctx, name); js_free(ctx, key); return JS_ThrowRangeError(ctx, "registry value is too large"); } size = (DWORD)sz; data = buf; } } while (0));
    HKEY hk = open_key(ctx, hive, key, KEY_WRITE);
    js_free(ctx, key);
    if (!hk) { js_free(ctx, name); js_free(ctx, wbuf); return JS_EXCEPTION; }
    LONG r = RegSetValueExW(hk, name, 0, type, data, size);
    js_free(ctx, name); RegCloseKey(hk);
    if (wbuf) js_free(ctx, wbuf);
    return r == ERROR_SUCCESS ? JS_UNDEFINED : throw_win32_error(ctx, r);
}

/* ── reg_delete(hive, key, name) ────────────────────────────── */

static JSValue tjs_reg_delete(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 3) return JS_ThrowTypeError(ctx, "expected hive, key and value name");
    HKEY hive = to_hkey(ctx, argv[0]);
    if (!hive) return JS_EXCEPTION;
    WCHAR *key = to_wcs(ctx, argv[1]);
    if (!key) return JS_EXCEPTION;
    WCHAR *name = to_wcs(ctx, argv[2]);
    if (!name) { js_free(ctx, key); return JS_EXCEPTION; }
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_WIN32 | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "win32.delRegistry"), (js_free(ctx, name), js_free(ctx, key)));
    HKEY hk = open_key(ctx, hive, key, KEY_WRITE);
    js_free(ctx, key);
    if (!hk) { js_free(ctx, name); return JS_EXCEPTION; }
    LONG r = RegDeleteValueW(hk, name);
    js_free(ctx, name); RegCloseKey(hk);
    return r == ERROR_SUCCESS ? JS_UNDEFINED : throw_win32_error(ctx, r);
}

/* ── RegWatch class ──────────────────────────────────────────── */

static JSClassID tjs_regwatch_classid;

typedef struct {
    HKEY        hkey;
    HANDLE      event;
    uv_async_t  async;
    uv_thread_t thread;
    JSValue     callback;
    JSContext  *jsctx;
    volatile LONG stopped;
    int         closed;
    int         finalized;
} tjs_regwatch_t;

static void reg_watch_thread(void *arg) {
    tjs_regwatch_t *w = arg;
    for (;;) {
        /* re-arm before waiting to avoid missing changes */
        RegNotifyChangeKeyValue(w->hkey, true,
            REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_ATTRIBUTES,
            w->event, true);
        if (WaitForSingleObject(w->event, INFINITE) == WAIT_OBJECT_0) {
            if (InterlockedCompareExchange(&w->stopped, 0, 0)) break;
            uv_async_send(&w->async);
        }
    }
}

static void reg_watch_async_cb(uv_async_t *handle) {
    tjs_regwatch_t *w = uv_handle_get_data((uv_handle_t *)handle);
    if (InterlockedCompareExchange(&w->stopped, 0, 0) || JS_IsUndefined(w->callback)) return;
    /* The callback may call close(), which frees w->callback; tjs_call_handler holds its own ref. */
    tjs_call_handler(w->jsctx, w->callback, 0, NULL);
}

static void regwatch_close_cb(uv_handle_t *handle);

/* Stop the watcher (idempotent, pure C, no JS calls) */
static void regwatch_stop(tjs_regwatch_t *w) {
    if (!InterlockedExchange(&w->stopped, 1)) {
        SetEvent(w->event);             /* unblock thread */
        uv_thread_join(&w->thread);     /* wait for exit */
        RegCloseKey(w->hkey);
        CloseHandle(w->event);
        if (!uv_is_closing((uv_handle_t *)&w->async))
            uv_close((uv_handle_t *)&w->async, regwatch_close_cb);
    }
}

static JSValue tjs_regwatch_close(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    tjs_regwatch_t *w = JS_GetOpaque(this_val, tjs_regwatch_classid);
    if (!w) return JS_UNDEFINED;
    regwatch_stop(w);
    if (!JS_IsUndefined(w->callback)) {
        JS_FreeValue(ctx, w->callback);
        w->callback = JS_UNDEFINED;
    }
    return JS_UNDEFINED;
}

static void regwatch_close_cb(uv_handle_t *handle) {
    tjs_regwatch_t *w = uv_handle_get_data(handle);
    if (!w) return;
    w->closed = 1;
    if (w->finalized) {
        tjs__free(w);
    }
}

static void tjs_regwatch_finalizer(JSRuntime *rt, JSValue val) {
    tjs_regwatch_t *w = JS_GetOpaque(val, tjs_regwatch_classid);
    if (!w) return;
    regwatch_stop(w);
    JS_FreeValueRT(rt, w->callback);
    w->callback = JS_UNDEFINED;
    /* Two-flag rendezvous with the close cb: free on whichever lands last. */
    w->finalized = 1;
    if (w->closed) {
        tjs__free(w);
    }
}

static void tjs_regwatch_gc_mark(JSRuntime *rt, JSValue val, JS_MarkFunc *mark_func) {
    tjs_regwatch_t *w = JS_GetOpaque(val, tjs_regwatch_classid);
    if (w && !JS_IsUndefined(w->callback))
        JS_MarkValue(rt, w->callback, mark_func);
}

static JSClassDef tjs_regwatch_class = {
    "RegWatch", .finalizer = tjs_regwatch_finalizer, .gc_mark = tjs_regwatch_gc_mark
};

static JSValue tjs_regwatch_unref(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    tjs_regwatch_t *w = JS_GetOpaque(this_val, tjs_regwatch_classid);
    if (w) uv_unref((uv_handle_t *)&w->async);
    return JS_UNDEFINED;
}

static const JSCFunctionListEntry tjs_regwatch_proto_funcs[] = {
    TJS_CFUNC_DEF("close", 0, tjs_regwatch_close),
    TJS_CFUNC_DEF("unref", 0, tjs_regwatch_unref),
};

/* ── reg_watch(hive, key, callback) → RegWatch ──────────────── */

static JSValue tjs_reg_watch(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 3) return JS_ThrowTypeError(ctx, "expected hive, key and callback");
    TJS_CHECK_ARG_RET(ctx, JS_IsFunction(ctx, argv[2]), 2, "function");
    HKEY hive = to_hkey(ctx, argv[0]);
    if (!hive) return JS_EXCEPTION;
    WCHAR *key = to_wcs(ctx, argv[1]);
    if (!key) return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_WIN32 | TJS_CAP_IO_WATCH, TJS_CAP_FLAG_REPLACEABLE, "win32.watchRegistry"), js_free(ctx, key));
    HKEY hk = open_key(ctx, hive, key, KEY_NOTIFY);
    js_free(ctx, key);
    if (!hk) return JS_EXCEPTION;

    HANDLE event = CreateEventW(NULL, false, false, NULL);
    if (!event) {
        DWORD error = GetLastError();
        RegCloseKey(hk);
        return throw_win32_error(ctx, error);
    }

    tjs_regwatch_t *w = tjs__mallocz(sizeof(*w));
    if (!w) {
        CloseHandle(event);
        RegCloseKey(hk);
        return JS_ThrowOutOfMemory(ctx);
    }
    w->hkey = hk; w->event = event; w->jsctx = ctx; w->stopped = 0;
    w->callback = JS_DupValue(ctx, argv[2]);

    int r = uv_async_init(tjs_get_loop(ctx), &w->async, reg_watch_async_cb);
    if (r != 0) {
        JS_FreeValue(ctx, w->callback);
        CloseHandle(event);
        RegCloseKey(hk);
        tjs__free(w);
        return tjs_throw_errno(ctx, r);
    }
    uv_handle_set_data((uv_handle_t *)&w->async, w);

    JSValue obj = JS_NewObjectClass(ctx, tjs_regwatch_classid);
    if (JS_IsException(obj)) {
        JS_FreeValue(ctx, w->callback);
        CloseHandle(event);
        RegCloseKey(hk);
        /* no JS wrapper owns w: let the close cb be the sole owner */
        w->finalized = 1;
        uv_close((uv_handle_t *)&w->async, regwatch_close_cb);
        return obj;
    }

    r = uv_thread_create(&w->thread, reg_watch_thread, w);
    if (r != 0) {
        JS_FreeValue(ctx, w->callback);
        JS_FreeValue(ctx, obj);
        CloseHandle(event);
        RegCloseKey(hk);
        /* opaque was never set, so no finalizer will run for w */
        w->finalized = 1;
        uv_close((uv_handle_t *)&w->async, regwatch_close_cb);
        return tjs_throw_errno(ctx, r);
    }

    JS_SetOpaque(obj, w);
    return obj;
}

/* ── get_certs([storeName]) → string[] ──────────────────────── */
/* Returns PEM strings; storeName defaults to "ROOT", can also be "CA", "MY" */

static JSValue tjs_get_certs(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    const char *store_name = "ROOT";
    const char *store_cstr = NULL;
    if (argc > 0 && JS_IsString(argv[0])) {
        store_name = store_cstr = JS_ToCString(ctx, argv[0]);
        if (!store_cstr) return JS_EXCEPTION;
    }
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_WIN32 | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "win32.exportCerts"), JS_FreeCString(ctx, store_cstr));

    HCERTSTORE store = CertOpenSystemStoreA(0, store_name);
    DWORD error = store ? ERROR_SUCCESS : GetLastError();
    if (store_cstr) JS_FreeCString(ctx, store_cstr);
    if (!store) return throw_win32_error(ctx, error);

    JSValue arr = JS_NewArray(ctx);
    uint32_t i = 0;
    PCCERT_CONTEXT cert = NULL;
    while ((cert = CertEnumCertificatesInStore(store, cert))) {
        /* CRYPT_STRING_BASE64HEADER produces -----BEGIN/END CERTIFICATE----- wrapped PEM */
        DWORD pem_len = 0;
        CryptBinaryToStringA(cert->pbCertEncoded, cert->cbCertEncoded,
                             CRYPT_STRING_BASE64HEADER, NULL, &pem_len);
        char *pem = js_malloc(ctx, pem_len);
        if (!pem) { CertFreeCertificateContext(cert); CertCloseStore(store, 0); JS_FreeValue(ctx, arr); return JS_EXCEPTION; }
        CryptBinaryToStringA(cert->pbCertEncoded, cert->cbCertEncoded,
                             CRYPT_STRING_BASE64HEADER, pem, &pem_len);
        JS_SetPropertyUint32(ctx, arr, i++, JS_NewString(ctx, pem));
        js_free(ctx, pem);
    }
    CertCloseStore(store, 0);
    return arr;
}

typedef struct {
    void *(__cdecl *ucal_openTimeZones)(int32_t *);
    const char *(__cdecl *uenum_next)(void *, int32_t *, int32_t *);
    void (__cdecl *uenum_close)(void *);
    int32_t (__cdecl *ucal_getDefaultTimeZone)(uint16_t *, int32_t, int32_t *);
    int32_t (__cdecl *ucal_getCanonicalTimeZoneID)(const uint16_t *, int32_t, uint16_t *, int32_t, int8_t *, int32_t *);
    void *(__cdecl *ucal_open)(const uint16_t *, int32_t, const char *, int32_t, int32_t *);
    void (__cdecl *ucal_close)(void *);
    void (__cdecl *ucal_setMillis)(void *, double, int32_t *);
    int32_t (__cdecl *ucal_get)(const void *, int32_t, int32_t *);
} WinTimeZoneApi;

static WinTimeZoneApi zone_api;
static uv_once_t zone_once = UV_ONCE_INIT;

static void load_zone_api(void) {
    HMODULE library = LoadLibraryExW(L"icu.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!library) return;
    WinTimeZoneApi api;
#define LOAD_ZONE_API(name) do {                                        \
    FARPROC address = GetProcAddress(library, #name);                     \
    if (!address) { FreeLibrary(library); return; }                       \
    memcpy(&api.name, &address, sizeof(address));                         \
} while (0)
    LOAD_ZONE_API(ucal_openTimeZones);
    LOAD_ZONE_API(uenum_next);
    LOAD_ZONE_API(uenum_close);
    LOAD_ZONE_API(ucal_getDefaultTimeZone);
    LOAD_ZONE_API(ucal_getCanonicalTimeZoneID);
    LOAD_ZONE_API(ucal_open);
    LOAD_ZONE_API(ucal_close);
    LOAD_ZONE_API(ucal_setMillis);
    LOAD_ZONE_API(ucal_get);
#undef LOAD_ZONE_API
    zone_api = api;
}

static JSValue tjs_zone_names(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_WIN32 | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "win32.timeZoneNames"), (void)0);
    uv_once(&zone_once, load_zone_api);
    if (!zone_api.ucal_openTimeZones) return JS_UNDEFINED;
    int32_t status = 0;
    void *zones = zone_api.ucal_openTimeZones(&status);
    if (!zones || status > 0) {
        if (zones) zone_api.uenum_close(zones);
        return JS_UNDEFINED;
    }
    JSValue result = JS_NewObjectProto(ctx, JS_NULL);
    while (!JS_IsException(result)) {
        const char *name = zone_api.uenum_next(zones, NULL, &status);
        if (status > 0 || !name) break;
        if (!strcmp(name, "Etc/Unknown") || !strcmp(name, "Factory")) continue;
        uint16_t id[128], canonical[128];
        int length = MultiByteToWideChar(CP_UTF8, 0, name, -1, id, countof(id));
        if (!length) continue;
        int32_t error = 0;
        int8_t system = 0;
        int32_t size = zone_api.ucal_getCanonicalTimeZoneID(id, length - 1, canonical, countof(canonical), &system, &error);
        if (error > 0 || !system) continue;
        JSValue value = JS_NewStringUTF16(ctx, canonical, size);
        if (JS_IsException(value) || JS_DefinePropertyValueStr(ctx, result, name, value, JS_PROP_C_W_E) < 0) {
            JS_FreeValue(ctx, result);
            result = JS_EXCEPTION;
        }
    }
    zone_api.uenum_close(zones);
    if (status > 0) {
        JS_FreeValue(ctx, result);
        return JS_UNDEFINED;
    }
    return result;
}

static JSValue tjs_default_zone(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_WIN32 | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "win32.defaultTimeZone"), (void)0);
    uv_once(&zone_once, load_zone_api);
    if (!zone_api.ucal_getDefaultTimeZone) return JS_UNDEFINED;
    uint16_t name[128];
    int32_t status = 0;
    int32_t length = zone_api.ucal_getDefaultTimeZone(name, countof(name), &status);
    return status > 0 ? JS_UNDEFINED : JS_NewStringUTF16(ctx, name, length);
}

static JSValue zone_offset(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv, int magic, void *calendar) {
    enum { ZONE_OFFSET = 15, DST_OFFSET = 16 };
    double time;
    if (argc < 1) return JS_ThrowTypeError(ctx, "expected an epoch timestamp");
    if (JS_ToFloat64(ctx, &time, argv[0])) return JS_EXCEPTION;
    int32_t status = 0;
    zone_api.ucal_setMillis(calendar, time, &status);
    int32_t offset = zone_api.ucal_get(calendar, ZONE_OFFSET, &status);
    offset += zone_api.ucal_get(calendar, DST_OFFSET, &status);
    if (status > 0) return JS_ThrowRangeError(ctx, "Invalid time value");
    return JS_NewInt32(ctx, offset / 1000);
}

static JSValue tjs_open_zone(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1 || !JS_IsString(argv[0])) return JS_ThrowTypeError(ctx, "expected a time zone name");
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_WIN32 | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "win32.openTimeZone"), (void)0);
    uv_once(&zone_once, load_zone_api);
    if (!zone_api.ucal_open) return JS_UNDEFINED;
    size_t length;
    const uint16_t *name = JS_ToCStringLenUTF16(ctx, &length, argv[0]);
    if (!name) return JS_EXCEPTION;
    int32_t status = 0;
    int8_t system = 0;
    uint16_t canonical[128];
    int32_t size = zone_api.ucal_getCanonicalTimeZoneID(name, (int32_t)length, canonical, countof(canonical), &system, &status);
    JS_FreeCStringUTF16(ctx, name);
    if (status > 0 || !system) return JS_UNDEFINED;
    void *calendar = zone_api.ucal_open(canonical, size, NULL, 0, &status);
    if (!calendar) return JS_UNDEFINED;
    JSValue offset = JS_NewCClosure(ctx, zone_offset, NULL, zone_api.ucal_close, 1, 0, calendar);
    if (JS_IsException(offset)) zone_api.ucal_close(calendar);
    return offset;
}

/* ── Module init ─────────────────────────────────────────────── */

#define HKEY_CONST(alias, key) JS_PROP_INT32_DEF(#alias, (int32_t)(uintptr_t)(key), JS_PROP_ENUMERABLE)

static const JSCFunctionListEntry win32_funcs[] = {
    TJS_CFUNC_DEF("readRegistry",   3, tjs_reg_read),
    TJS_CFUNC_DEF("writeRegistry",  4, tjs_reg_write),
    TJS_CFUNC_DEF("delRegistry", 3, tjs_reg_delete),
    TJS_CFUNC_DEF("watchRegistry",  3, tjs_reg_watch),
    TJS_CFUNC_DEF("exportCerts",  1, tjs_get_certs),
    TJS_CFUNC_DEF("timeZoneNames", 0, tjs_zone_names),
    TJS_CFUNC_DEF("defaultTimeZone", 0, tjs_default_zone),
    TJS_CFUNC_DEF("openTimeZone", 1, tjs_open_zone),
    HKEY_CONST(HKCR, HKEY_CLASSES_ROOT),
    HKEY_CONST(HKCU, HKEY_CURRENT_USER),
    HKEY_CONST(HKLM, HKEY_LOCAL_MACHINE),
    HKEY_CONST(HKU,  HKEY_USERS),
    HKEY_CONST(HKCC, HKEY_CURRENT_CONFIG),
};

void tjs__mod_win32_init(JSContext *ctx, JSValue ns) {
    JSRuntime *rt = JS_GetRuntime(ctx);
    if (JS_NewClassID(rt, &tjs_regwatch_classid) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate RegWatch class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_regwatch_classid) &&
        JS_NewClass(rt, tjs_regwatch_classid, &tjs_regwatch_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register RegWatch class");
        return;
    }
    JSValue proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, proto, tjs_regwatch_proto_funcs, countof(tjs_regwatch_proto_funcs));
    JS_SetClassProto(ctx, tjs_regwatch_classid, proto);
    JS_SetPropertyFunctionList(ctx, ns, win32_funcs, countof(win32_funcs));
}
