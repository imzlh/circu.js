/*
 * circu.js
 *
 * Copyright (c) 2022-present Saúl Ibarra Corretgé <s@saghul.net>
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

#include "mem.h"
#include "private.h"
#include "utils.h"
#include "capability.h"

#include <uv/embedder.h>

typedef struct {
    JSContext *ctx;
    uv_fs_event_t handle;
    JSValue callback;
    JSValue error_callback;
    JSValue this_val;
    int closed;
    int finalized;
    bool detailed;
} TJSFsWatch;

static JSClassID tjs_fswatch_class_id;

static TJSFsWatch *tjs_fswatch_get(JSValue obj) {
    return JS_GetOpaque(obj, tjs_fswatch_class_id);
}

static void fswatch_release_callback(JSContext *ctx, TJSFsWatch *fw) {
    JSValue callback = fw->callback;
    JSValue error_callback = fw->error_callback;
    fw->callback = JS_UNDEFINED;
    fw->error_callback = JS_UNDEFINED;
    JS_FreeValue(ctx, callback);
    JS_FreeValue(ctx, error_callback);
}

static void fswatch_release_callback_rt(JSRuntime *rt, TJSFsWatch *fw) {
    JSValue callback = fw->callback;
    JSValue error_callback = fw->error_callback;
    fw->callback = JS_UNDEFINED;
    fw->error_callback = JS_UNDEFINED;
    JS_FreeValueRT(rt, callback);
    JS_FreeValueRT(rt, error_callback);
}

static void uv__fsevent_close_cb(uv_handle_t *handle) {
    TJSFsWatch *fw = handle->data;
    if (fw) {
        fw->closed = 1;
        if (fw->finalized) {
            tjs__free(fw);
        }
    }
}

static void maybe_close(TJSFsWatch *fw) {
    if (!fw->closed && !uv_is_closing((uv_handle_t *) &fw->handle)) {
        uv_close((uv_handle_t *) &fw->handle, uv__fsevent_close_cb);
    }
}

static void tjs_fswatch_finalizer(JSRuntime *rt, JSValue val) {
    TJSFsWatch *fw = tjs_fswatch_get(val);
    if (fw) {
        JSValue callback = fw->callback;
        JSValue error_callback = fw->error_callback;
        /* The wrapper itself is being finalized; its self-pin is consumed by
         * the finalizer and must not be freed recursively. */
        fw->this_val = JS_UNDEFINED;
        fw->callback = JS_UNDEFINED;
        fw->error_callback = JS_UNDEFINED;
        fw->finalized = 1;
        if (fw->closed) {
            tjs__free(fw);
        } else {
            maybe_close(fw);
        }
        JS_FreeValueRT(rt, callback);
        JS_FreeValueRT(rt, error_callback);
    }
}

static void tjs_fswatch_mark(JSRuntime *rt, JSValue val, JS_MarkFunc *mark_func) {
    TJSFsWatch *fw = tjs_fswatch_get(val);
    if (fw) {
        JS_MarkValue(rt, fw->callback, mark_func);
        JS_MarkValue(rt, fw->error_callback, mark_func);
        JS_MarkValue(rt, fw->this_val, mark_func);
    }
}

static JSClassDef tjs_fswatch_class = {
    "FsWatcher",
    .finalizer = tjs_fswatch_finalizer,
    .gc_mark = tjs_fswatch_mark,
};

static JSValue tjs_fswatch_close(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSFsWatch *fw = tjs_fswatch_get(this_val);
    if (!fw) {
        return JS_EXCEPTION;
    }
    JSValue self = fw->this_val;
    fw->this_val = JS_UNDEFINED;
    maybe_close(fw);

    /* No future event callback can use the function once close was requested. */
    fswatch_release_callback(ctx, fw);

    /* Release the GC-prevention self-reference so the object can be collected. */
    JS_FreeValue(ctx, self);

    return JS_UNDEFINED;
}

static JSValue tjs_fswatch_ref(JSContext *ctx, JSValue this_val, int argc, JSValue *argv, int magic) {
    TJSFsWatch *fw = JS_GetOpaque2(ctx, this_val, tjs_fswatch_class_id);
    if (!fw) return JS_EXCEPTION;
    if (!fw->closed && !fw->finalized && !uv_is_closing((uv_handle_t *) &fw->handle)) {
        if (magic) uv_ref((uv_handle_t *) &fw->handle);
        else uv_unref((uv_handle_t *) &fw->handle);
    }
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_fswatch_path_get(JSContext *ctx, JSValue this_val) {
    TJSFsWatch *fw = tjs_fswatch_get(this_val);
    if (!fw || fw->closed || fw->finalized || uv_is_closing((uv_handle_t *) &fw->handle)) {
        return JS_UNDEFINED;
    }

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_ACCESS, TJS_CAP_FLAG_REPLACEABLE, "fswatch.path", NULL), (void)0, do { fw = tjs_fswatch_get(this_val); if (!fw || fw->closed || fw->finalized || uv_is_closing((uv_handle_t *) &fw->handle)) return (JS_UNDEFINED); } while (0));

    char buf[1024];
    size_t size = sizeof(buf);
    char *dbuf = buf;
    int r;

    r = uv_fs_event_getpath(&fw->handle, dbuf, &size);
    if (r != 0) {
        if (r != UV_ENOBUFS) {
            return tjs_throw_errno(ctx, r);
        }
        dbuf = js_malloc(ctx, size);
        if (!dbuf) {
            return JS_EXCEPTION;
        }
        r = uv_fs_event_getpath(&fw->handle, dbuf, &size);
        if (r != 0) {
            js_free(ctx, dbuf);
            return tjs_throw_errno(ctx, r);
        }
    }

    JSValue ret = JS_NewStringLen(ctx, dbuf, size);

    if (dbuf != buf) {
        js_free(ctx, dbuf);
    }

    return ret;
}

static void uv__fs_event_cb(uv_fs_event_t *handle, const char *filename, int events, int status) {
    TJSFsWatch *fw = handle->data;
    CHECK_NOT_NULL(fw);
    JSContext *ctx = fw->ctx;

    JSRuntime *rt = ctx ? JS_GetRuntime(ctx) : NULL;
    TJSRuntime *qrt = rt ? JS_GetRuntimeOpaque(rt) : NULL;
    if (!qrt || qrt->freeing) {
        /* During runtime teardown no JS callback is allowed. */
        maybe_close(fw);
        if (rt) {
            JSValue self = fw->this_val;
            fw->this_val = JS_UNDEFINED;
            fswatch_release_callback_rt(rt, fw);
            JS_FreeValueRT(rt, self);
        }
        return;
    }

    if (fw->closed || fw->finalized || uv_is_closing((uv_handle_t *) &fw->handle)) return;

    if (status != 0) {
        JSValue error_callback = fw->error_callback;
        JSValue self = fw->this_val;
        fw->error_callback = JS_UNDEFINED;
        fw->this_val = JS_UNDEFINED;
        maybe_close(fw);
        fswatch_release_callback(ctx, fw);
        if (!JS_IsUndefined(error_callback)) {
            JSValue error = tjs_new_error(ctx, status);
            if (JS_IsException(error)) error = JS_GetException(ctx);
            tjs_call_handler(ctx, error_callback, 1, &error);
            JS_FreeValue(ctx, error);
        }
        JS_FreeValue(ctx, error_callback);
        JS_FreeValue(ctx, self);
        return;
    }

    // libuv could set both, if we get rename, ignore change.

    JSValue event;
    if (events & UV_RENAME) {
        event = JS_NewString(ctx, "rename");
    } else if (events & UV_CHANGE) {
        event = JS_NewString(ctx, "change");
    } else {
        return;
    }

    /* libuv may pass filename == NULL (e.g. for some events); JS_NewString
     * would strlen(NULL) and crash, so guard it. */
    JSValue args[3] = {
        filename ? JS_NewString(ctx, filename) : JS_NULL,
        event,
        JS_NewInt32(ctx, events & UV_FS_EVENT_DETAIL_MASK),
    };

    tjs_call_handler(ctx, fw->callback, fw->detailed ? countof(args) : 2, args);

    JS_FreeValue(ctx, args[0]);
    JS_FreeValue(ctx, args[1]);
}

static JSValue tjs_fs_watch(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "path and callback are required");
    }

    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    if (!JS_IsFunction(ctx, argv[1])) {
        JS_FreeCString(ctx, path);
        return JS_ThrowTypeError(ctx, "no callback function provided");
    }

    if (argc > 3 && !JS_IsUndefined(argv[3]) && !JS_IsFunction(ctx, argv[3])) {
        JS_FreeCString(ctx, path);
        return JS_ThrowTypeError(ctx, "error callback must be a function");
    }

    int recursive = 0;
    if (argc > 2) {
        recursive = JS_ToBool(ctx, argv[2]);
        /* ToPrimitive can run user JS; -1 means it threw. */
        if (recursive < 0) {
            JS_FreeCString(ctx, path);
            return JS_EXCEPTION;
        }
    }
    int detailed = argc > 4 ? JS_ToBool(ctx, argv[4]) : 0;
    if (detailed < 0) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WATCH, TJS_CAP_FLAG_REPLACEABLE, "fswatch.watch", path), JS_FreeCString(ctx, path));

    JSValue obj = JS_NewObjectClass(ctx, tjs_fswatch_class_id);
    if (JS_IsException(obj)) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    TJSFsWatch *fw = tjs__mallocz(sizeof(*fw));
    if (!fw) {
        JS_FreeCString(ctx, path);
        JS_FreeValue(ctx, obj);
        return JS_ThrowOutOfMemory(ctx);
    }

    fw->callback = JS_UNDEFINED;
    fw->error_callback = JS_UNDEFINED;
    fw->this_val = JS_UNDEFINED;

    int r = uv_fs_event_init(tjs_get_loop(ctx), &fw->handle);
    if (r != 0) {
        JS_FreeCString(ctx, path);
        JS_FreeValue(ctx, obj);
        tjs__free(fw);
        return tjs_throw_errno(ctx, r);
    }

    fw->ctx = ctx;
    fw->handle.data = fw;
    fw->detailed = detailed;

    unsigned flags = recursive ? UV_FS_EVENT_RECURSIVE : 0;
    r = detailed ? uv_fs_event_start_detailed(&fw->handle, uv__fs_event_cb, path, flags) : UV_ENOSYS;
    if (r == UV_ENOSYS)
        r = uv_fs_event_start(&fw->handle, uv__fs_event_cb, path, flags);
    if (r != 0) {
        JS_FreeCString(ctx, path);
        /* handle is registered with the loop; close before freeing memory. */
        fw->finalized = 1;
        uv_close((uv_handle_t *) &fw->handle, uv__fsevent_close_cb);
        JS_FreeValue(ctx, obj);
        return tjs_throw_errno(ctx, r);
    }

    JS_FreeCString(ctx, path);

    fw->handle.data = fw;
    fw->callback = JS_DupValue(ctx, argv[1]);
    if (argc > 3) fw->error_callback = JS_DupValue(ctx, argv[3]);

    JS_SetOpaque(obj, fw);

    /* Prevent GC while the watcher is active. */
    fw->this_val = JS_DupValue(ctx, obj);

    return obj;
}

static const JSCFunctionListEntry tjs_fswatch_proto_funcs[] = {
    TJS_CFUNC_DEF("close", 0, tjs_fswatch_close),
    TJS_CFUNC_MAGIC_DEF("ref", 0, tjs_fswatch_ref, 1),
    TJS_CFUNC_MAGIC_DEF("unref", 0, tjs_fswatch_ref, 0),
    JS_CGETSET_DEF("path", tjs_fswatch_path_get, NULL),
    JS_PROP_STRING_DEF("[Symbol.toStringTag]", "FsWatcher", JS_PROP_CONFIGURABLE),
};

static const JSCFunctionListEntry tjs_fswatch_funcs[] = {
    TJS_CFUNC_DEF("watch", 5, tjs_fs_watch),
    JS_PROP_INT32_DEF("CREATE", UV_FS_EVENT_DETAIL_CREATE, JS_PROP_ENUMERABLE),
    JS_PROP_INT32_DEF("REMOVE", UV_FS_EVENT_DETAIL_REMOVE, JS_PROP_ENUMERABLE),
    JS_PROP_INT32_DEF("MOVE_FROM", UV_FS_EVENT_DETAIL_MOVE_FROM, JS_PROP_ENUMERABLE),
    JS_PROP_INT32_DEF("MOVE_TO", UV_FS_EVENT_DETAIL_MOVE_TO, JS_PROP_ENUMERABLE),
    JS_PROP_INT32_DEF("MOVE_SELF", UV_FS_EVENT_DETAIL_MOVE_SELF, JS_PROP_ENUMERABLE),
    JS_PROP_INT32_DEF("MODIFY", UV_FS_EVENT_DETAIL_MODIFY, JS_PROP_ENUMERABLE),
    JS_PROP_INT32_DEF("DIRECTORY", UV_FS_EVENT_DETAIL_DIRECTORY, JS_PROP_ENUMERABLE),
    JS_PROP_INT32_DEF("SELF", UV_FS_EVENT_DETAIL_SELF, JS_PROP_ENUMERABLE),
    JS_PROP_INT32_DEF("OVERFLOW", UV_FS_EVENT_DETAIL_OVERFLOW, JS_PROP_ENUMERABLE),
};

void tjs__mod_fswatch_init(JSContext *ctx, JSValue ns) {
    JSRuntime *rt = JS_GetRuntime(ctx);

    if (JS_NewClassID(rt, &tjs_fswatch_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate FsWatcher class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_fswatch_class_id) &&
        JS_NewClass(rt, tjs_fswatch_class_id, &tjs_fswatch_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register FsWatcher class");
        return;
    }
    JSValue proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, proto, tjs_fswatch_proto_funcs, countof(tjs_fswatch_proto_funcs));
    JS_SetClassProto(ctx, tjs_fswatch_class_id, proto);

    JS_SetPropertyFunctionList(ctx, ns, tjs_fswatch_funcs, countof(tjs_fswatch_funcs));
}
