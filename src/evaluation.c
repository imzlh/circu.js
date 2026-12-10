#include "private.h"

#include <limits.h>

enum {
    TJS_EVAL_IDLE,
    TJS_EVAL_ACTIVE,
    TJS_EVAL_REQUESTED,
    TJS_EVAL_OBSERVED,
    TJS_EVAL_PHASE_MASK = 3,
    TJS_EVAL_EPOCH_STEP = 4,
};

typedef enum {
    TJS_EVALUATION_NEW,
    TJS_EVALUATION_STARTING,
    TJS_EVALUATION_RUNNING,
    TJS_EVALUATION_FINISHED,
} TJSEvaluationState;

typedef struct {
    JSExecutionScope *scope;
    JSValue promise;
    JSValue resolvers[2];
    JSValue reason;
    JSValue completion;
    unsigned int epoch;
    TJSEvaluationState state;
    bool cancelled;
    bool completed;
    bool rejected;
} TJSEvaluation;

static JSClassID tjs_evaluation_class_id;
static void tjs_evaluation_boundary(JSContext *ctx, TJSEvaluation *evaluation,
                                    JSValue *result);

static TJSEvaluation *tjs_evaluation_active(TJSRuntime *trt) {
    return JS_GetOpaque(trt->evaluation.owner, tjs_evaluation_class_id);
}

int tjs__evaluation_request(TJSRuntime *trt) {
    unsigned int state = atomic_load_explicit(&trt->evaluation.state, memory_order_relaxed);
    unsigned int epoch = state & ~TJS_EVAL_PHASE_MASK;
    if ((state & TJS_EVAL_PHASE_MASK) == TJS_EVAL_IDLE)
        return 0;
    if ((state & TJS_EVAL_PHASE_MASK) == TJS_EVAL_ACTIVE) {
        if (atomic_compare_exchange_strong_explicit(&trt->evaluation.state, &state,
                epoch | TJS_EVAL_REQUESTED, memory_order_relaxed, memory_order_relaxed))
            return 1;
    }
    return (state & ~TJS_EVAL_PHASE_MASK) == epoch &&
           (state & TJS_EVAL_PHASE_MASK) >= TJS_EVAL_REQUESTED;
}

static bool tjs_evaluation_requested(TJSRuntime *trt, TJSEvaluation *evaluation) {
    unsigned int state = atomic_load_explicit(&trt->evaluation.state, memory_order_relaxed);
    return (state & ~TJS_EVAL_PHASE_MASK) == evaluation->epoch &&
           (state & TJS_EVAL_PHASE_MASK) >= TJS_EVAL_REQUESTED;
}

int tjs__evaluation_interrupt(JSContext *ctx, void *opaque) {
    TJSRuntime *trt = opaque;
    if (tjs__is_worker_stopping(trt))
        return 1;
    TJSEvaluation *evaluation = tjs_evaluation_active(trt);
    if (!evaluation || evaluation->state != TJS_EVALUATION_RUNNING ||
        JS_GetExecutionScope(trt->rt) != evaluation->scope ||
        !tjs_evaluation_requested(trt, evaluation))
        return 0;
    unsigned int requested = evaluation->epoch | TJS_EVAL_REQUESTED;
    atomic_compare_exchange_strong_explicit(&trt->evaluation.state, &requested,
        evaluation->epoch | TJS_EVAL_OBSERVED, memory_order_relaxed, memory_order_relaxed);
    JS_RequestExecutionScopeInterrupt(ctx, evaluation->scope);
    return 1;
}

JSValue tjs__evaluation_check_interrupt(JSContext *ctx) {
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    TJSEvaluation *evaluation = tjs_evaluation_active(trt);
    if (evaluation && evaluation->state == TJS_EVALUATION_RUNNING &&
        JS_GetExecutionScope(trt->rt) == evaluation->scope &&
        tjs_evaluation_requested(trt, evaluation) && !tjs__is_worker_stopping(trt))
        return JS_ThrowExecutionScopeInterrupt(ctx, evaluation->scope);
    return JS_UNDEFINED;
}

void tjs__evaluation_deliver(JSContext *ctx) {
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    TJSEvaluation *evaluation = tjs_evaluation_active(trt);
    if (!evaluation || evaluation->state != TJS_EVALUATION_RUNNING ||
        !tjs_evaluation_requested(trt, evaluation) || tjs__is_worker_stopping(trt))
        return;
    JSValue result = JS_UNDEFINED;
    tjs_evaluation_boundary(ctx, evaluation, &result);
    JS_FreeValue(ctx, result);
}

static JSValue tjs_evaluation_detach(TJSRuntime *trt, TJSEvaluation *evaluation,
                                     bool *cancelled) {
    unsigned int state = atomic_exchange_explicit(&trt->evaluation.state,
                                                  evaluation->epoch, memory_order_relaxed);
    *cancelled = (state & TJS_EVAL_PHASE_MASK) >= TJS_EVAL_REQUESTED;
    evaluation->state = TJS_EVALUATION_FINISHED;
    JSValue owner = trt->evaluation.owner;
    trt->evaluation.owner = JS_UNDEFINED;
    return owner;
}

static JSValue tjs_evaluation_finish(JSContext *ctx, TJSEvaluation *evaluation,
                                     bool rejected, JSValueConst value) {
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (evaluation->state != TJS_EVALUATION_RUNNING ||
        tjs_evaluation_active(trt) != evaluation ||
        JS_IsExecutionScopeRunning(trt->rt, evaluation->scope))
        return JS_UNDEFINED;
    JSValue owner = tjs_evaluation_detach(trt, evaluation, &evaluation->cancelled);
    JSExecutionScope *previous = JS_SetExecutionScope(trt->rt, NULL);
    JSValue resolver = evaluation->resolvers[rejected || evaluation->cancelled];
    JSValue unused = evaluation->resolvers[!(rejected || evaluation->cancelled)];
    JSValue promise = evaluation->promise;
    JSValue completion = evaluation->completion;
    evaluation->resolvers[0] = evaluation->resolvers[1] = evaluation->promise = JS_UNDEFINED;
    evaluation->completion = JS_UNDEFINED;
    JSValue result;
    if (evaluation->cancelled &&
        JS_CancelExecutionScope(ctx, evaluation->scope, evaluation->reason) < 0) {
        result = JS_EXCEPTION;
    } else {
        JSValueConst argument = evaluation->cancelled ? evaluation->reason : value;
        result = JS_Call(ctx, resolver, JS_UNDEFINED, 1, &argument);
    }
    JS_SetExecutionScope(trt->rt, previous);
    JS_FreeValue(ctx, resolver);
    JS_FreeValue(ctx, unused);
    JS_FreeValue(ctx, promise);
    JS_FreeValue(ctx, completion);
    JS_FreeValue(ctx, owner);
    return result;
}

static void tjs_evaluation_boundary(JSContext *ctx, TJSEvaluation *evaluation,
                                    JSValue *result) {
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (evaluation->state != TJS_EVALUATION_RUNNING || tjs__is_worker_stopping(trt))
        return;
    if (JS_IsException(*result)) {
        JSValue interrupt = JS_TakeExecutionScopeInterrupt(ctx, evaluation->scope);
        if (JS_IsUndefined(interrupt))
            return;
        JS_FreeValue(ctx, interrupt);
        *result = JS_UNDEFINED;
    }
    if (!JS_HasException(ctx) &&
        (evaluation->completed || tjs_evaluation_requested(trt, evaluation)) &&
        !JS_IsExecutionScopeRunning(trt->rt, evaluation->scope)) {
        JS_FreeValue(ctx, *result);
        *result = tjs_evaluation_finish(ctx, evaluation, evaluation->rejected,
                                        evaluation->completion);
    }
}

void tjs__evaluation_job_hook(JSRuntime *rt, JSContext *ctx,
                              JSExecutionScope *scope, JSValue *result, void *opaque) {
    TJSRuntime *trt = opaque;
    TJSEvaluation *evaluation = tjs_evaluation_active(trt);
    if (evaluation)
        tjs_evaluation_boundary(ctx, evaluation, result);
}

static void tjs_evaluation_finalizer(JSRuntime *rt, JSValue value) {
    TJSEvaluation *evaluation = JS_GetOpaque(value, tjs_evaluation_class_id);
    if (!evaluation)
        return;
    JS_FreeExecutionScope(rt, evaluation->scope);
    JS_FreeValueRT(rt, evaluation->promise);
    JS_FreeValueRT(rt, evaluation->resolvers[0]);
    JS_FreeValueRT(rt, evaluation->resolvers[1]);
    JS_FreeValueRT(rt, evaluation->reason);
    JS_FreeValueRT(rt, evaluation->completion);
    js_free_rt(rt, evaluation);
}

static void tjs_evaluation_mark(JSRuntime *rt, JSValueConst value, JS_MarkFunc *mark) {
    TJSEvaluation *evaluation = JS_GetOpaque(value, tjs_evaluation_class_id);
    if (!evaluation)
        return;
    JS_MarkValue(rt, evaluation->promise, mark);
    JS_MarkValue(rt, evaluation->resolvers[0], mark);
    JS_MarkValue(rt, evaluation->resolvers[1], mark);
    JS_MarkValue(rt, evaluation->reason, mark);
    JS_MarkValue(rt, evaluation->completion, mark);
}

static const JSClassDef tjs_evaluation_class = {
    "Evaluation",
    .finalizer = tjs_evaluation_finalizer,
    .gc_mark = tjs_evaluation_mark,
};

static JSValue tjs_evaluation_value(JSContext *ctx, JSValueConst result) {
    if (!JS_IsObject(result) || JS_IsProxy(result))
        return JS_ThrowTypeError(ctx, "invalid evaluation result");
    JSPropertyDescriptor property;
    int present = JS_GetOwnProperty(ctx, &property, result, JS_ATOM_value);
    if (present < 0)
        return JS_EXCEPTION;
    if (!present)
        return JS_ThrowTypeError(ctx, "missing evaluation result value");
    JS_FreeValue(ctx, property.getter);
    JS_FreeValue(ctx, property.setter);
    if (property.flags & JS_PROP_GETSET) {
        JS_FreeValue(ctx, property.value);
        return JS_ThrowTypeError(ctx, "evaluation result value must be a data property");
    }
    return property.value;
}

static JSValue tjs_evaluation_observe(JSContext *ctx, JSValueConst this_val, int argc,
                                      JSValueConst *argv, int rejected,
                                      JSValueConst *data) {
    TJSEvaluation *evaluation = JS_GetOpaque(data[0], tjs_evaluation_class_id);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (evaluation->state != TJS_EVALUATION_RUNNING ||
        tjs_evaluation_active(trt) != evaluation)
        return JS_UNDEFINED;
    JSValue value = argc > 0 ? JS_DupValue(ctx, argv[0]) : JS_UNDEFINED;
    if (!rejected) {
        JSValue inner = tjs_evaluation_value(ctx, value);
        if (evaluation->state != TJS_EVALUATION_RUNNING ||
            tjs_evaluation_active(trt) != evaluation) {
            JS_FreeValue(ctx, value);
            JS_FreeValue(ctx, inner);
            return JS_IsException(inner) ? JS_EXCEPTION : JS_UNDEFINED;
        }
        if (JS_IsException(inner)) {
            JS_FreeValue(ctx, value);
            value = JS_GetException(ctx);
            rejected = true;
            if (JS_IsUncatchableError(value))
                return JS_Throw(ctx, value);
        } else {
            JSValue result = JS_NewObjectProto(ctx, JS_NULL);
            if (JS_IsException(result)) {
                JS_FreeValue(ctx, inner);
            } else if (JS_DefinePropertyValueStr(ctx, result, "value", inner, JS_PROP_C_W_E) < 0) {
                JS_FreeValue(ctx, result);
                result = JS_EXCEPTION;
            }
            JS_FreeValue(ctx, value);
            value = JS_IsException(result) ? JS_GetException(ctx) : result;
            rejected = JS_IsException(result);
            if (rejected && JS_IsUncatchableError(value))
                return JS_Throw(ctx, value);
        }
    }
    evaluation->completion = value;
    evaluation->completed = true;
    evaluation->rejected = rejected;
    JSValue result = JS_UNDEFINED;
    tjs_evaluation_boundary(ctx, evaluation, &result);
    return result;
}

static JSValue tjs_evaluation_run(JSContext *ctx, JSValueConst this_val,
                                  int argc, JSValueConst *argv) {
    TJSEvaluation *evaluation = JS_GetOpaque2(ctx, this_val, tjs_evaluation_class_id);
    if (!evaluation)
        return JS_EXCEPTION;
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (evaluation->state != TJS_EVALUATION_NEW)
        return JS_ThrowTypeError(ctx, "evaluation can only run once");
    if (!JS_IsUndefined(trt->evaluation.owner))
        return JS_ThrowTypeError(ctx, "another evaluation is pending");
    if (argc < 1 || (!JS_IsString(argv[0]) && !JS_IsFunction(ctx, argv[0])) ||
        (argc > 1 && !JS_IsUndefined(argv[1]) && !JS_IsString(argv[1])))
        return JS_ThrowTypeError(ctx, "run requires source or a source callback and an optional filename string");
    if (trt->evaluation.next_epoch > UINT_MAX - TJS_EVAL_EPOCH_STEP)
        return JS_ThrowRangeError(ctx, "evaluation generation exhausted");

    const char *source = NULL;
    const char *filename = argc > 1 && JS_IsString(argv[1]) ? JS_ToCString(ctx, argv[1]) : NULL;
    if (argc > 1 && JS_IsString(argv[1]) && !filename)
        return JS_EXCEPTION;
    evaluation->state = TJS_EVALUATION_STARTING;
    evaluation->epoch = trt->evaluation.next_epoch += TJS_EVAL_EPOCH_STEP;
    trt->evaluation.owner = JS_DupValue(ctx, this_val);
    atomic_store_explicit(&trt->evaluation.state, evaluation->epoch | TJS_EVAL_ACTIVE,
                          memory_order_relaxed);
    JSExecutionScope *previous = JS_SetExecutionScope(trt->rt, NULL);
    evaluation->promise = JS_NewPromiseCapability(ctx, evaluation->resolvers);
    JSValue fulfilled = JS_UNDEFINED;
    JSValue rejected = JS_UNDEFINED;
    JSValue promise = JS_EXCEPTION;
    JSValue result = JS_UNDEFINED;
    if (JS_IsException(evaluation->promise))
        goto fail;
    fulfilled = JS_NewCFunctionData(ctx, tjs_evaluation_observe, 1, 0, 1, &this_val);
    rejected = JS_NewCFunctionData(ctx, tjs_evaluation_observe, 1, 1, 1, &this_val);
    if (JS_IsException(fulfilled) || JS_IsException(rejected))
        goto fail;
    promise = JS_DupValue(ctx, evaluation->promise);
    evaluation->state = TJS_EVALUATION_RUNNING;
    if (!tjs_evaluation_requested(trt, evaluation)) {
        JS_SetExecutionScope(trt->rt, evaluation->scope);
        JSValue prepared = JS_IsString(argv[0]) ? JS_DupValue(ctx, argv[0])
            : JS_Call(ctx, argv[0], JS_UNDEFINED, 0, NULL);
        if (JS_IsException(prepared)) {
            result = JS_EXCEPTION;
        } else if (!JS_IsString(prepared)) {
            result = JS_ThrowTypeError(ctx, "source callback must return a string");
        } else if (!tjs_evaluation_requested(trt, evaluation)) {
            size_t length;
            source = JS_ToCStringLen(ctx, &length, prepared);
            if (!source) {
                result = JS_EXCEPTION;
            } else if (!tjs_evaluation_requested(trt, evaluation)) {
                result = JS_Eval(ctx, source, length, filename ? filename : "<eval>",
                                 JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_ASYNC |
                                 JS_EVAL_FLAG_BACKTRACE_BARRIER);
            }
        }
        JS_FreeValue(ctx, prepared);
        JS_SetExecutionScope(trt->rt, NULL);
    }
    tjs_evaluation_boundary(ctx, evaluation, &result);
    if (evaluation->state == TJS_EVALUATION_FINISHED) {
        if (JS_IsException(result))
            goto fail;
    } else if (JS_IsException(result)) {
        JSValue error = JS_GetException(ctx);
        if (JS_IsUncatchableError(error)) {
            JS_Throw(ctx, error);
            goto fail;
        }
        JSValue settled = tjs_evaluation_finish(ctx, evaluation, true, error);
        JS_FreeValue(ctx, error);
        if (JS_IsException(settled))
            goto fail;
        JS_FreeValue(ctx, settled);
    } else if (JS_ObservePromise(ctx, result, fulfilled, rejected) < 0) {
        goto fail;
    }
    goto done;

fail:
    if (tjs_evaluation_active(trt) == evaluation) {
        bool cancelled;
        JSValue owner = tjs_evaluation_detach(trt, evaluation, &cancelled);
        JS_FreeValue(ctx, owner);
    }
    JS_FreeValue(ctx, promise);
    promise = JS_EXCEPTION;
done:
    JS_SetExecutionScope(trt->rt, previous);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, fulfilled);
    JS_FreeValue(ctx, rejected);
    JS_FreeCString(ctx, filename);
    JS_FreeCString(ctx, source);
    return promise;
}

static JSValue tjs_evaluation_cancel(JSContext *ctx, JSValueConst this_val,
                                     int argc, JSValueConst *argv) {
    TJSEvaluation *evaluation = JS_GetOpaque2(ctx, this_val, tjs_evaluation_class_id);
    if (!evaluation)
        return JS_EXCEPTION;
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (tjs_evaluation_active(trt) != evaluation)
        return JS_UNDEFINED;
    tjs__evaluation_request(trt);
    JSValue result = JS_UNDEFINED;
    tjs_evaluation_boundary(ctx, evaluation, &result);
    return result;
}

static JSValue tjs_evaluation_pending(JSContext *ctx, JSValueConst this_val) {
    TJSEvaluation *evaluation = JS_GetOpaque2(ctx, this_val, tjs_evaluation_class_id);
    if (!evaluation)
        return JS_EXCEPTION;
    return JS_NewBool(ctx, evaluation->state == TJS_EVALUATION_STARTING ||
                           evaluation->state == TJS_EVALUATION_RUNNING);
}

static JSValue tjs_evaluation_cancelled(JSContext *ctx, JSValueConst this_val) {
    TJSEvaluation *evaluation = JS_GetOpaque2(ctx, this_val, tjs_evaluation_class_id);
    if (!evaluation)
        return JS_EXCEPTION;
    return JS_NewBool(ctx, evaluation->cancelled);
}

static const JSCFunctionListEntry tjs_evaluation_methods[] = {
    JS_CFUNC_DEF("run", 2, tjs_evaluation_run),
    JS_CFUNC_DEF("cancel", 0, tjs_evaluation_cancel),
    JS_CGETSET_DEF("pending", tjs_evaluation_pending, NULL),
    JS_CGETSET_DEF("cancelled", tjs_evaluation_cancelled, NULL),
};

static JSValue tjs_create_evaluation(JSContext *ctx, JSValueConst this_val,
                                     int argc, JSValueConst *argv) {
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (TJS_GetApp(ctx)->is_sandbox)
        return JS_ThrowTypeError(ctx, "evaluation is unavailable in sandbox mode");
    if (!atomic_is_lock_free(&trt->evaluation.state))
        return JS_ThrowTypeError(ctx, "evaluation requires lock-free atomics");
    JSValue object = JS_NewObjectClass(ctx, tjs_evaluation_class_id);
    if (JS_IsException(object))
        return object;
    TJSEvaluation *evaluation = js_mallocz(ctx, sizeof(*evaluation));
    if (!evaluation) {
        JS_FreeValue(ctx, object);
        return JS_EXCEPTION;
    }
    evaluation->promise = evaluation->resolvers[0] = evaluation->resolvers[1] =
        evaluation->reason = evaluation->completion = JS_UNDEFINED;
    JS_SetOpaque(object, evaluation);
    evaluation->scope = JS_NewExecutionScope(trt->rt);
    if (!evaluation->scope) {
        JS_FreeValue(ctx, object);
        return JS_ThrowOutOfMemory(ctx);
    }
    evaluation->reason = tjs_new_coded_error(ctx, "AbortError",
        JS_NewString(ctx, "ERR_SCRIPT_EXECUTION_INTERRUPTED"),
        JS_NewString(ctx, "Script execution interrupted"));
    if (JS_IsException(evaluation->reason) || JS_HasException(ctx)) {
        JS_FreeValue(ctx, object);
        return JS_EXCEPTION;
    }
    return object;
}

void tjs__evaluation_init(JSContext *ctx, JSValue ns) {
    JSRuntime *rt = JS_GetRuntime(ctx);
    if (JS_NewClassID(rt, &tjs_evaluation_class_id) == JS_INVALID_CLASS_ID ||
        (!JS_IsRegisteredClass(rt, tjs_evaluation_class_id) &&
         JS_NewClass(rt, tjs_evaluation_class_id, &tjs_evaluation_class) < 0)) {
        JS_ThrowInternalError(ctx, "failed to register Evaluation class");
        return;
    }
    JSValue prototype = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, prototype, tjs_evaluation_methods,
                               countof(tjs_evaluation_methods));
    JS_SetClassProto(ctx, tjs_evaluation_class_id, prototype);
    JS_SetPropertyStr(ctx, ns, "createEvaluation",
        JS_NewCFunction(ctx, tjs_create_evaluation, "createEvaluation", 0));
}

void tjs__evaluation_cleanup(TJSRuntime *trt) {
    JS_SetExecutionScopeJobHook(trt->rt, NULL, NULL);
    JS_SetInterruptHandler(trt->rt, NULL, NULL);
    atomic_store_explicit(&trt->evaluation.state, trt->evaluation.next_epoch,
                           memory_order_relaxed);
    JSValue owner = trt->evaluation.owner;
    trt->evaluation.owner = JS_UNDEFINED;
    JS_FreeValueRT(trt->rt, owner);
}
