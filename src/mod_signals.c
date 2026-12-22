/*
 * circu.js
 *
 * Copyright (c) 2019-present Saúl Ibarra Corretgé <s@saghul.net>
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
#include "capability.h"
#include "private.h"
#include "utils.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <uv/embedder.h>

typedef struct {
    JSContext *ctx;
    TJSRuntime *trt;
    int closed;
    int finalized;
    uv_signal_ingress_t handle;
    int sig_num;
    JSValue func;

} TJSSignalHandler;

static JSClassID tjs_signal_handler_class_id;

static int tjs_signal_ingress_debug(void) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("CNO_DEBUG_SIGNAL_INGRESS") != NULL;
    return enabled;
}

static void uv__signal_close_cb(uv_handle_t *handle) {
    TJSSignalHandler *sh = handle->data;
    if (sh) {
        sh->closed = 1;
        if (sh->finalized) {
            tjs__free(sh);
        }
    }
}

static void maybe_close(TJSSignalHandler *sh) {
    if (!uv_is_closing((uv_handle_t *) &sh->handle.handle)) {
        uv_close((uv_handle_t *) &sh->handle.handle, uv__signal_close_cb);
    }
    if (sh->trt->evaluation.signal_owner == sh)
        sh->trt->evaluation.signal_owner = NULL;
}

static void tjs_signal_handler_finalizer(JSRuntime *rt, JSValue val) {
    TJSSignalHandler *sh = JS_GetOpaque(val, tjs_signal_handler_class_id);
    if (sh) {
        JS_FreeValueRT(rt, sh->func);
        sh->finalized = 1;
        if (sh->closed) {
            tjs__free(sh);
        } else {
            maybe_close(sh);
        }
    }
}

static void tjs_signal_handler_mark(JSRuntime *rt, JSValue val, JS_MarkFunc *mark_func) {
    TJSSignalHandler *sh = JS_GetOpaque(val, tjs_signal_handler_class_id);
    if (sh) {
        JS_MarkValue(rt, sh->func, mark_func);
    }
}

static JSClassDef tjs_signal_handler_class = {
    "SignalHandler",
    .finalizer = tjs_signal_handler_finalizer,
    .gc_mark = tjs_signal_handler_mark,
};

static void uv__signal_cb(uv_signal_t *handle, int sig_num) {
    TJSSignalHandler *sh = handle->data;
    CHECK_NOT_NULL(sh);
    tjs_call_handler(sh->ctx, sh->func, 0, NULL);
}

static int tjs_signal_ingress(void *opaque, int sig_num) {
    int targeted = tjs__evaluation_request(opaque);
    if (tjs_signal_ingress_debug())
        fprintf(stderr, "[cno-signal] ingress sig=%d targeted=%d\n", sig_num, targeted);
    return targeted;
}

static void tjs_signal_delivery(uv_signal_t *handle, int sig_num, int targeted) {
    TJSSignalHandler *sh = handle->data;
    if (tjs_signal_ingress_debug())
        fprintf(stderr, "[cno-signal] delivery sig=%d targeted=%d\n", sig_num, targeted);
    if (targeted)
        tjs__evaluation_deliver(sh->ctx);
    JSValue arg = JS_NewBool(sh->ctx, targeted);
    tjs_call_handler(sh->ctx, sh->func, 1, &arg);
    JS_FreeValue(sh->ctx, arg);
}

static JSValue tjs_signal(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSRuntime *qrt = TJS_GetRuntime(ctx);
    if (!qrt || qrt->is_worker) {
        return JS_ThrowTypeError(ctx, "signal() is unavailable inside a worker");
    }
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "signal(number, callback) requires two arguments");
    }

    int sig_num = TJS_ToSignal(ctx, argv[0], -1);
    if (sig_num < 0) return JS_EXCEPTION;

    JSValue func = argv[1];
    if (!JS_IsFunction(ctx, func)) {
        return JS_ThrowTypeError(ctx, "not a function");
    }

    bool interrupt_evaluation = argc >= 3 && JS_ToBool(ctx, argv[2]);
    if (interrupt_evaluation && sig_num != SIGINT)
        return JS_ThrowTypeError(ctx, "evaluation interruption requires SIGINT");
    if (interrupt_evaluation && !atomic_is_lock_free(&qrt->evaluation.state))
        return JS_ThrowTypeError(ctx, "evaluation interruption requires lock-free atomics");

    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_PROCESS | TJS_CAP_IO_WATCH, TJS_CAP_FLAG_REPLACEABLE, "signals.watch"), (void)0);

    JSValue obj = JS_NewObjectClass(ctx, tjs_signal_handler_class_id);
    if (JS_IsException(obj)) {
        return obj;
    }

    TJSSignalHandler *sh = tjs__mallocz(sizeof(*sh));
    if (!sh) {
        JS_FreeValue(ctx, obj);
        return JS_ThrowOutOfMemory(ctx);
    }

    if (interrupt_evaluation && qrt->evaluation.signal_owner) {
        JS_FreeValue(ctx, obj);
        tjs__free(sh);
        return JS_ThrowTypeError(ctx, "an evaluation interrupt signal handler is already active");
    }

    sh->ctx = ctx;
    sh->trt = qrt;
    sh->sig_num = sig_num;
    if (interrupt_evaluation)
        qrt->evaluation.signal_owner = sh;

    int r = interrupt_evaluation
        ? uv_signal_ingress_init(tjs_get_loop(ctx), &sh->handle,
                                 tjs_signal_ingress, tjs_signal_delivery, qrt)
        : uv_signal_init(tjs_get_loop(ctx), &sh->handle.handle);
    if (r != 0) {
        if (qrt->evaluation.signal_owner == sh)
            qrt->evaluation.signal_owner = NULL;
        JS_FreeValue(ctx, obj);
        tjs__free(sh);
        return tjs_throw_errno(ctx, r);
    }

    sh->handle.handle.data = sh;
    sh->func = JS_DupValue(ctx, func);
    JS_SetOpaque(obj, sh);

    r = uv_signal_start(&sh->handle.handle, uv__signal_cb, sig_num);
    if (r != 0) {
        JS_FreeValue(ctx, obj);
        return tjs_throw_errno(ctx, r);
    }
    uv_unref((uv_handle_t *) &sh->handle.handle);

    return obj;
}

static TJSSignalHandler *tjs_signal_handler_get(JSContext *ctx, JSValue obj) {
    return JS_GetOpaque2(ctx, obj, tjs_signal_handler_class_id);
}

static JSValue tjs_signal_handler_close(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSignalHandler *sh = tjs_signal_handler_get(ctx, this_val);
    if (!sh) {
        return JS_EXCEPTION;
    }
    maybe_close(sh);
    return JS_UNDEFINED;
}

static JSValue tjs_signal_handler_ref(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSignalHandler *sh = tjs_signal_handler_get(ctx, this_val);
    if (!sh) return JS_EXCEPTION;
    if (!uv_is_closing((uv_handle_t *) &sh->handle.handle))
        uv_ref((uv_handle_t *) &sh->handle.handle);
    return JS_UNDEFINED;
}

static JSValue tjs_signal_handler_unref(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSSignalHandler *sh = tjs_signal_handler_get(ctx, this_val);
    if (!sh) return JS_EXCEPTION;
    if (!uv_is_closing((uv_handle_t *) &sh->handle.handle))
        uv_unref((uv_handle_t *) &sh->handle.handle);
    return JS_UNDEFINED;
}

static JSValue tjs_signal_handler_signal_get(JSContext *ctx, JSValue this_val) {
    TJSSignalHandler *sh = tjs_signal_handler_get(ctx, this_val);
    if (!sh) {
        return JS_EXCEPTION;
    }
    return JS_NewInt32(ctx, sh->sig_num);
}

static const JSCFunctionListEntry tjs_signal_handler_proto_funcs[] = {
    TJS_CFUNC_DEF("close", 0, tjs_signal_handler_close),
    TJS_CFUNC_DEF("ref", 0, tjs_signal_handler_ref),
    TJS_CFUNC_DEF("unref", 0, tjs_signal_handler_unref),
    JS_CGETSET_DEF("signal", tjs_signal_handler_signal_get, NULL),
    JS_PROP_STRING_DEF("[Symbol.toStringTag]", "Signal Handler", JS_PROP_CONFIGURABLE),
};

static const JSCFunctionListEntry tjs_signal_funcs[] = {
    TJS_CFUNC_DEF("signal", 3, tjs_signal),
};

void tjs__mod_signals_init(JSContext *ctx, JSValue ns) {
    JSRuntime *rt = JS_GetRuntime(ctx);

    if (JS_NewClassID(rt, &tjs_signal_handler_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate SignalHandler class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_signal_handler_class_id) &&
        JS_NewClass(rt, tjs_signal_handler_class_id, &tjs_signal_handler_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register SignalHandler class");
        return;
    }
    JSValue proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, proto, tjs_signal_handler_proto_funcs, countof(tjs_signal_handler_proto_funcs));
    JS_SetClassProto(ctx, tjs_signal_handler_class_id, proto);

    JSValue signals = TJS_NewSignalEnum(ctx);
    JS_SetPropertyStr(ctx, ns, "signals", signals);

    JS_SetPropertyFunctionList(ctx, ns, tjs_signal_funcs, countof(tjs_signal_funcs));
}
