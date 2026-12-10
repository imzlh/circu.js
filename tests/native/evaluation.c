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

static JSValue prepare_cancelled_source(JSContext *ctx, JSValueConst this_val,
                                        int argc, JSValueConst *argv) {
    (void)this_val;
    (void)argc;
    (void)argv;
    CHECK_EQ(tjs__evaluation_request(TJS_GetRuntime(ctx)), 1);
    return JS_NewString(ctx, "preparationSideEffect++");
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
    CHECK_GE(JS_SetPropertyStr(ctx, global, "prepareCancelledSource",
        JS_NewCFunction(ctx, prepare_cancelled_source, "prepareCancelledSource", 0)), 0);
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
        "globalThis.preparationRuns = 0;"
        "globalThis.prepared = engine.createEvaluation();"
        "prepared.run(() => {"
        "  check(prepared.pending && !prepared.cancelled, 'preparation pending');"
        "  expectTypeError(() => engine.createEvaluation().run('0'));"
        "  preparationRuns++;"
        "  return 'await Promise.resolve(); 6 * 7';"
        "}, '<prepared>').then(result => { globalThis.preparedAnswer = result.value; });"
        "check(preparationRuns === 1, 'preparation is synchronous');"
    );
    drain_jobs(runtime);
    evaluate(ctx,
        "check(preparedAnswer === 42 && !prepared.pending && !prepared.cancelled, 'prepared result');"
        "globalThis.preparationError = new Error('preparation');"
        "globalThis.throwingPreparation = engine.createEvaluation();"
        "throwingPreparation.run(() => { throw preparationError; }).catch(error => {"
        "  globalThis.preparationFailure = error;"
        "});"
        "globalThis.invalidPreparationFailures = [];"
        "for (const source of [42, new String('0'), Promise.resolve('0')]) {"
        "  const invalid = engine.createEvaluation();"
        "  invalid.run(() => source).catch(error => invalidPreparationFailures.push(error));"
        "  check(!invalid.pending && !invalid.cancelled, 'invalid preparation finished');"
        "}"
        "globalThis.preparationSideEffect = 0;"
        "globalThis.cancelledPreparation = engine.createEvaluation();"
        "cancelledPreparation.run(prepareCancelledSource).catch(error => {"
        "  globalThis.preparationCancelError = error;"
        "});"
        "check(!cancelledPreparation.pending && cancelledPreparation.cancelled, 'preparation cancellation');"
    );
    drain_jobs(runtime);
    evaluate(ctx,
        "check(preparationFailure === preparationError && !throwingPreparation.pending, 'preparation error identity');"
        "check(invalidPreparationFailures.length === 3 &&"
        "  invalidPreparationFailures.every(error => error instanceof TypeError), 'preparation returns a primitive string');"
        "check(preparationCancelError.name === 'AbortError' &&"
        "  preparationCancelError.code === 'ERR_SCRIPT_EXECUTION_INTERRUPTED', 'preparation cancellation error');"
        "check(preparationSideEffect === 0, 'cancelled preparation skips source execution');"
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
        "globalThis.importEntered = globalThis.importFinished = globalThis.importResumed = 0;"
        "globalThis.importGate = new Promise(resolve => { globalThis.openImportGate = resolve; });"
        "globalThis.importHooks = engine.onModule({ dynamicImport: async () => {"
        "  importEntered++;"
        "  await importGate;"
        "  importFinished++;"
        "  return { answer: 42 };"
        "} });"
        "globalThis.heldImport = engine.createEvaluation();"
        "heldImport.run(\"const heldNamespace = await import('evaluation:held');\" +"
        "  'importResumed++; heldNamespace.answer', '<held-import>').then("
        "  () => { globalThis.heldFulfilled = true; },"
        "  error => { globalThis.heldFailure = error; });"
    );
    drain_jobs(runtime);
    evaluate(ctx,
        "check(importEntered === 1 && importFinished === 0 && heldImport.pending, 'import hook suspended');"
        "heldImport.cancel();"
    );
    tjs__evaluation_deliver(ctx);
    evaluate(ctx, "openImportGate();");
    drain_jobs(runtime);
    evaluate(ctx,
        "check(!heldImport.pending && heldImport.cancelled, 'import cancellation state');"
        "check(globalThis.heldFulfilled !== true && heldFailure.name === 'AbortError', 'import cancellation');"
        "check(heldFailure.code === 'ERR_SCRIPT_EXECUTION_INTERRUPTED', 'import cancellation code');"
        "check(importFinished === 0 && importResumed === 0, 'cancelled import continuation');"
        "globalThis.importGate = new Promise(resolve => { globalThis.openImportGate = resolve; });"
        "globalThis.queuedImport = engine.createEvaluation();"
        "queuedImport.run(\"await import('evaluation:queued'); importResumed++\", '<queued-import>').then("
        "  () => { globalThis.queuedFulfilled = true; },"
        "  error => { globalThis.queuedFailure = error; });"
        "queuedImport.cancel();"
    );
    tjs__evaluation_deliver(ctx);
    evaluate(ctx, "openImportGate();");
    drain_jobs(runtime);
    evaluate(ctx,
        "check(!queuedImport.pending && queuedImport.cancelled, 'queued import cancellation state');"
        "check(globalThis.queuedFulfilled !== true && queuedFailure.name === 'AbortError', 'queued import cancellation');"
        "check(importEntered === 1 && importFinished === 0 && importResumed === 0, 'cancelled import job');"
        "globalThis.importGate = new Promise(resolve => { globalThis.openImportGate = resolve; });"
        "globalThis.normalImport = engine.createEvaluation();"
        "normalImport.run(\"const normalNamespace = await import('evaluation:normal');\" +"
        "  'importResumed++; normalNamespace.answer', '<normal-import>').then("
        "  result => { globalThis.importAnswer = result.value; },"
        "  error => { globalThis.normalFailure = error; });"
    );
    drain_jobs(runtime);
    evaluate(ctx,
        "check(importEntered === 2 && importFinished === 0 && normalImport.pending, 'subsequent import suspended');"
        "openImportGate();"
    );
    drain_jobs(runtime);
    evaluate(ctx,
        "check(importAnswer === 42 && importFinished === 1 && importResumed === 1, 'subsequent import completion');"
        "check(!normalImport.pending && !normalImport.cancelled && !globalThis.normalFailure, 'subsequent import state');"
        "check(importHooks.dispose(), 'import hooks disposal');"
        "globalThis.heldImport = globalThis.queuedImport = globalThis.normalImport = null;"
        "globalThis.importHooks = globalThis.importGate = globalThis.openImportGate = null;"
        "globalThis.moduleEntered = globalThis.moduleResumed = 0;"
        "globalThis.moduleGate = new Promise(resolve => { globalThis.openModuleGate = resolve; });"
        "globalThis.ownedModule = new engine.Module("
        "  'moduleEntered++; await gate; moduleResumed++; export const answer = 42;',"
        "  'evaluation:owned-module', ['gate']);"
        "ownedModule.bind('gate', moduleGate);"
        "globalThis.startOwnedModule = () => {"
        "  globalThis.moduleCompletion = ownedModule.eval();"
        "  return moduleCompletion;"
        "};"
        "globalThis.moduleEvaluation = engine.createEvaluation();"
        "moduleEvaluation.run('await startOwnedModule()', '<owned-module>').then("
        "  () => { globalThis.moduleEvaluationFulfilled = true; },"
        "  error => { globalThis.moduleEvaluationFailure = error; });"
        "moduleCompletion.then("
        "  () => { globalThis.moduleFulfilled = true; },"
        "  error => { globalThis.moduleFailure = error; });"
    );
    drain_jobs(runtime);
    evaluate(ctx,
        "check(moduleEntered === 1 && moduleResumed === 0 && moduleEvaluation.pending, 'module suspended');"
        "check(ownedModule.state === engine.ModuleState.EvaluatingAsync, 'module async state');"
        "moduleEvaluation.cancel();"
    );
    tjs__evaluation_deliver(ctx);
    evaluate(ctx, "openModuleGate();");
    drain_jobs(runtime);
    evaluate(ctx,
        "check(!moduleEvaluation.pending && moduleEvaluation.cancelled, 'module cancellation state');"
        "check(globalThis.moduleEvaluationFulfilled !== true && moduleEvaluationFailure.name === 'AbortError', 'module cancellation');"
        "check(moduleEvaluationFailure.code === 'ERR_SCRIPT_EXECUTION_INTERRUPTED', 'module cancellation code');"
        "check(globalThis.moduleFulfilled !== true && moduleFailure === moduleEvaluationFailure, 'module completion cancellation identity');"
        "check(ownedModule.state === engine.ModuleState.Failed && moduleResumed === 0, 'cancelled module cannot resume');"
        "globalThis.externalEntered = globalThis.externalResumed = globalThis.parentResumed = 0;"
        "globalThis.externalGate = new Promise(resolve => { globalThis.openExternalGate = resolve; });"
        "globalThis.moduleTransaction = engine.createModuleTransaction();"
        "globalThis.externalModule = moduleTransaction.compile("
        "  'externalEntered++; await gate; externalResumed++; export const answer = 42;',"
        "  'evaluation:external-module', ['gate']);"
        "externalModule.bind('gate', externalGate);"
        "globalThis.parentModule = moduleTransaction.compile("
        "  \"import { answer } from 'evaluation:external-module'; parentResumed++; export { answer };\","
        "  'evaluation:parent-module');"
        "parentModule.setDependency(0, externalModule);"
        "moduleTransaction.commit();"
        "globalThis.externalCompletion = externalModule.eval();"
        "externalCompletion.then("
        "  () => { globalThis.externalFulfilled = true; },"
        "  error => { globalThis.externalFailure = error; });"
        "globalThis.startParentModule = () => {"
        "  globalThis.externalObservation = externalModule.observeEvaluation();"
        "  globalThis.parentCompletion = parentModule.eval();"
        "  return parentCompletion;"
        "};"
        "globalThis.parentEvaluation = engine.createEvaluation();"
        "parentEvaluation.run('await startParentModule()', '<parent-module>').then("
        "  () => { globalThis.parentEvaluationFulfilled = true; },"
        "  error => { globalThis.parentEvaluationFailure = error; });"
        "parentCompletion.then("
        "  () => { globalThis.parentFulfilled = true; },"
        "  error => { globalThis.parentFailure = error; });"
        "externalObservation.then("
        "  () => { globalThis.externalObserved = true; },"
        "  error => { globalThis.externalObservationFailure = error; });"
    );
    drain_jobs(runtime);
    evaluate(ctx,
        "check(externalEntered === 1 && externalResumed === 0 && parentResumed === 0, 'shared dependency suspended');"
        "check(parentEvaluation.pending && externalModule.state === engine.ModuleState.EvaluatingAsync, 'external module pending');"
        "check(parentModule.state === engine.ModuleState.EvaluatingAsync, 'parent module pending');"
        "parentEvaluation.cancel();"
    );
    tjs__evaluation_deliver(ctx);
    evaluate(ctx, "openExternalGate();");
    drain_jobs(runtime);
    evaluate(ctx,
        "check(!parentEvaluation.pending && parentEvaluation.cancelled, 'parent cancellation state');"
        "check(globalThis.parentEvaluationFulfilled !== true && parentEvaluationFailure.name === 'AbortError', 'parent cancellation');"
        "check(parentEvaluationFailure.code === 'ERR_SCRIPT_EXECUTION_INTERRUPTED', 'parent cancellation code');"
        "check(globalThis.parentFulfilled !== true && parentFailure === parentEvaluationFailure, 'parent completion cancellation identity');"
        "check(parentModule.state === engine.ModuleState.Failed && parentResumed === 0, 'cancelled parent cannot execute');"
        "check(externalFulfilled === true && externalObserved === true && externalResumed === 1, 'external module survives observer cancellation');"
        "check(!globalThis.externalFailure && !globalThis.externalObservationFailure, 'external completion remains successful');"
        "check(externalModule.state === engine.ModuleState.Evaluated && externalModule.namespace.answer === 42, 'external module evaluated');"
        "globalThis.ownedModule = globalThis.externalModule = globalThis.parentModule = null;"
        "globalThis.moduleEvaluation = globalThis.parentEvaluation = globalThis.moduleTransaction = null;"
        "globalThis.moduleCompletion = globalThis.parentCompletion = globalThis.externalCompletion = null;"
        "globalThis.externalObservation = globalThis.startOwnedModule = globalThis.startParentModule = null;"
        "globalThis.moduleGate = globalThis.externalGate = globalThis.openModuleGate = globalThis.openExternalGate = null;"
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
