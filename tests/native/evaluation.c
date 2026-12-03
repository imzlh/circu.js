#include "private.h"

#include <string.h>

static void evaluate(JSContext *ctx, const char *source) {
    JSValue result = JS_Eval(ctx, source, strlen(source), "<evaluation-test>",
                             JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(result))
        TJS_DumpException(ctx);
    CHECK(!JS_IsException(result));
    JS_FreeValue(ctx, result);
}

static void drain_jobs(TJSRuntime *runtime) {
    unsigned int remaining = 1000;
    while (JS_IsJobPending(runtime->rt)) {
        CHECK(remaining--);
        JSContext *ctx = NULL;
        int result = JS_ExecutePendingJob(runtime->rt, &ctx);
        if (result < 0)
            TJS_DumpException(ctx);
        CHECK_EQ(result, 1);
    }
}

int main(void) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue engine = JS_NewObject(ctx);
    CHECK(!JS_IsException(engine));
    tjs__mod_engine_init(ctx, engine);
    CHECK(!JS_HasException(ctx));
    JSValue global = JS_GetGlobalObject(ctx);
    CHECK_GE(JS_SetPropertyStr(ctx, global, "engine", engine), 0);
    JS_FreeValue(ctx, global);

    evaluate(ctx,
        "globalThis.check = (value, message) => {"
        "  if (!value) throw new Error(message);"
        "};"
        "globalThis.expectTypeError = action => {"
        "  let caught;"
        "  try { action(); } catch (error) { caught = error; }"
        "  check(caught instanceof TypeError, 'evaluation guard');"
        "};"
        "globalThis.stale = 0;"
        "globalThis.gate = new Promise(resolve => { globalThis.openGate = resolve; });"
        "globalThis.first = engine.createEvaluation();"
        "globalThis.next = engine.createEvaluation();"
        "check(!first.pending && !first.cancelled, 'initial state');"
        "globalThis.output = first.run("
        "  'globalThis.saved = function () { return 40; };' +"
        "  'globalThis.child = (async () => { await gate; await Promise.resolve(); stale++; })();' +"
        "  'await child; saved() + 2', '<first>');"
        "output.then(() => { globalThis.fulfilled = true; }, error => { globalThis.failure = error; });"
        "child.catch(error => { globalThis.childFailure = error; });"
        "check(first.pending && !first.cancelled, 'pending state');"
        "expectTypeError(() => first.run('1'));"
        "expectTypeError(() => next.run('2'));"
        "check(first.pending && !first.cancelled, 'cancel remains pending until dispatched');"
        "expectTypeError(() => first.run('3'));"
    );
    CHECK_EQ(tjs__evaluation_request(runtime), 1);
    tjs__evaluation_deliver(ctx);
    evaluate(ctx, "check(!first.pending && first.cancelled, 'dispatched cancellation');");
    drain_jobs(runtime);
    evaluate(ctx,
        "check(globalThis.fulfilled !== true && failure.name === 'AbortError', 'root cancellation');"
        "check(failure.code === 'ERR_SCRIPT_EXECUTION_INTERRUPTED', 'cancellation code');"
        "check(childFailure === failure, 'child cancellation');"
        "check(stale === 0, 'suspended continuation');"
        "openGate();"
    );
    drain_jobs(runtime);
    JS_RunGC(runtime->rt);
    evaluate(ctx,
        "check(stale === 0, 'late continuation');"
        "globalThis.success = next.run('await Promise.resolve(); saved() + 2', '<next>');"
        "success.then(result => { globalThis.answer = result.value; });"
        "first.cancel();"
    );
    tjs__evaluation_deliver(ctx);
    evaluate(ctx, "check(next.pending && !next.cancelled, 'stale targeted delivery');");
    drain_jobs(runtime);
    evaluate(ctx,
        "check(answer === 42 && !next.pending && !next.cancelled, 'subsequent evaluation');"
        "globalThis.first = globalThis.next = globalThis.child = null;"
        "globalThis.output = globalThis.success = null;"
        "globalThis.abandoned = engine.createEvaluation();"
        "abandoned.run('await new Promise(() => {}); stale++').catch(() => {});"
        "globalThis.abandoned = null;"
    );
    JS_RunGC(runtime->rt);
    TJS_FreeRuntime(runtime);
    return 0;
}
