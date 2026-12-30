#include "private.h"
#include "mem.h"

#include <stdatomic.h>

#ifndef _WIN32
#include <unistd.h>
#else
#include <winsock2.h>
#endif

/* Keep the transport implementation private; cleanup-only endpoints need no
 * transfer channel and do not require the executable's attached JS core. */
struct TJSMessagePipeChannel;
extern JSValue tjs_new_msgpipe(JSContext *ctx, uv_os_sock_t fd,
                              struct TJSMessagePipeChannel *channel,
                              unsigned side);

/* Mirror the private refcount header so this test can create an in-process
 * peer pair without starting a worker runtime. */
struct TJSMessagePipeChannel {
    _Atomic unsigned refs;
    unsigned closed_sides;
};

static void count_pipe_handles(uv_handle_t *handle, void *opaque) {
    unsigned *count = opaque;
    if (handle->type == UV_NAMED_PIPE || handle->type == UV_TCP)
        (*count)++;
}

static JSValue new_closed_msgpipe(TJSRuntime *qrt) {
    uv_os_sock_t fds[2];
    CHECK_EQ(uv_socketpair(SOCK_STREAM, 0, fds,
                          UV_NONBLOCK_PIPE, UV_NONBLOCK_PIPE), 0);
    JSValue pipe = tjs_new_msgpipe(qrt->main_ctx, fds[0], NULL, 0);
    CHECK(!JS_IsException(pipe));
#ifndef _WIN32
    CHECK_EQ(close(fds[1]), 0);
#else
    CHECK_EQ(closesocket(fds[1]), 0);
#endif
    /* Complete the actual MessagePipe EOF/close callbacks while its JS
     * wrapper remains alive. Its later finalizer can then free it inline. */
    uint64_t deadline = uv_hrtime() + UINT64_C(3000000000);
    for (;;) {
        uv_run(&qrt->loop, UV_RUN_NOWAIT);
        unsigned remaining = 0;
        uv_walk(&qrt->loop, count_pipe_handles, &remaining);
        if (remaining == 0) break;
        CHECK_LT(uv_hrtime(), deadline);
    }
    return pipe;
}

static JSValue call_method(JSContext *ctx, JSValue target, const char *name,
                           int argc, JSValue *argv) {
    JSValue fn = JS_GetPropertyStr(ctx, target, name);
    CHECK(JS_IsFunction(ctx, fn));
    JSValue result = JS_Call(ctx, fn, target, argc, argv);
    JS_FreeValue(ctx, fn);
    return result;
}

static JSValue try_receive_until(TJSRuntime *runtime, JSValue pipe) {
    JSContext *ctx = runtime->main_ctx;
    uint64_t deadline = uv_hrtime() + UINT64_C(3000000000);
    for (;;) {
        JSValue result = call_method(ctx, pipe, "tryReceive", 0, NULL);
        CHECK(!JS_IsException(result));
        JSValue found = JS_GetPropertyStr(ctx, result, "found");
        CHECK(JS_IsBool(found));
        bool available = JS_VALUE_GET_BOOL(found);
        JS_FreeValue(ctx, found);
        if (available) return result;
        JS_FreeValue(ctx, result);
        CHECK_LT(uv_hrtime(), deadline);
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
}

static TJSRuntime *new_runtime_with_worker_module(void);

static void check_msgpipe_try_receive(void) {
    TJSRuntime *runtime = new_runtime_with_worker_module();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    uv_os_sock_t fds[2];
    CHECK_EQ(uv_socketpair(SOCK_STREAM, 0, fds,
                          UV_NONBLOCK_PIPE, UV_NONBLOCK_PIPE), 0);

    struct TJSMessagePipeChannel *channel = tjs__mallocz(sizeof(*channel));
    CHECK(channel);
    atomic_init(&channel->refs, 1);
    JSValue sender = tjs_new_msgpipe(ctx, fds[0], channel, 0);
    CHECK(!JS_IsException(sender));
    JSValue receiver = tjs_new_msgpipe(ctx, fds[1], channel, 1);
    CHECK(!JS_IsException(receiver));
    CHECK_EQ(atomic_fetch_sub_explicit(&channel->refs, 1,
                                       memory_order_acq_rel), 3);

    JSValue empty = call_method(ctx, receiver, "tryReceive", 0, NULL);
    CHECK(!JS_IsException(empty));
    JSValue found = JS_GetPropertyStr(ctx, empty, "found");
    CHECK(JS_IsBool(found));
    CHECK(!JS_VALUE_GET_BOOL(found));
    JS_FreeValue(ctx, found);
    JSValue value = JS_GetPropertyStr(ctx, empty, "value");
    CHECK(JS_IsUndefined(value));
    JS_FreeValue(ctx, value);
    JS_FreeValue(ctx, empty);

    JSValue undefined = JS_UNDEFINED;
    JSValue sent = call_method(ctx, sender, "postMessage", 1, &undefined);
    CHECK(!JS_IsException(sent));
    JS_FreeValue(ctx, sent);

    JSValue object = JS_NewObject(ctx);
    CHECK(!JS_IsException(object));
    CHECK_GE(JS_SetPropertyStr(ctx, object, "value", JS_NewInt32(ctx, 42)), 0);
    sent = call_method(ctx, sender, "postMessage", 1, &object);
    CHECK(!JS_IsException(sent));
    JS_FreeValue(ctx, sent);
    JS_FreeValue(ctx, object);

    JSValue first = try_receive_until(runtime, receiver);
    found = JS_GetPropertyStr(ctx, first, "found");
    CHECK(JS_IsBool(found) && JS_VALUE_GET_BOOL(found));
    JS_FreeValue(ctx, found);
    value = JS_GetPropertyStr(ctx, first, "value");
    CHECK(JS_IsUndefined(value));
    JS_FreeValue(ctx, value);
    JS_FreeValue(ctx, first);

    JSValue second = try_receive_until(runtime, receiver);
    found = JS_GetPropertyStr(ctx, second, "found");
    CHECK(JS_IsBool(found) && JS_VALUE_GET_BOOL(found));
    JS_FreeValue(ctx, found);
    value = JS_GetPropertyStr(ctx, second, "value");
    CHECK(JS_IsObject(value));
    JSValue number = JS_GetPropertyStr(ctx, value, "value");
    int32_t actual;
    CHECK_EQ(JS_ToInt32(ctx, &actual, number), 0);
    CHECK_EQ(actual, 42);
    JS_FreeValue(ctx, number);
    JS_FreeValue(ctx, value);
    JS_FreeValue(ctx, second);

    JS_FreeValue(ctx, receiver);
    JS_FreeValue(ctx, sender);
    TJS_FreeRuntime(runtime);
}

static TJSRuntime *new_runtime_with_worker_module(void) {
    TJSRuntime *qrt = TJS_NewRuntime();
    CHECK(qrt);
    JSContext *ctx = qrt->main_ctx;
    JSValue ns = JS_NewObject(ctx);
    CHECK(!JS_IsException(ns));
    tjs__mod_worker_init(ctx, ns);
    CHECK(!JS_HasException(ctx));
    tjs__mod_worker_init(ctx, ns);
    CHECK(!JS_HasException(ctx));
    JS_FreeValue(ctx, ns);
    return qrt;
}

static void check_msgpipe_terminal_read(int failure_kind, bool late_handler) {
    TJSRuntime *runtime = new_runtime_with_worker_module();
    JSContext *ctx = runtime->main_ctx;
    uv_os_sock_t fds[2];
    CHECK_EQ(uv_socketpair(SOCK_STREAM, 0, fds,
                          UV_NONBLOCK_PIPE, UV_NONBLOCK_PIPE), 0);
    struct TJSMessagePipeChannel *channel = tjs__mallocz(sizeof(*channel));
    CHECK(channel);
    atomic_init(&channel->refs, 1);
    JSValue receiver = tjs_new_msgpipe(ctx, fds[0], channel, 0);
    JSValue sender = tjs_new_msgpipe(ctx, fds[1], channel, 1);
    CHECK(!JS_IsException(receiver));
    CHECK(!JS_IsException(sender));
    CHECK_EQ(atomic_fetch_sub_explicit(&channel->refs, 1,
                                       memory_order_acq_rel), 3);
    JSValue global = JS_GetGlobalObject(ctx);
    CHECK_GE(JS_SetPropertyStr(ctx, global, "terminalPipe", JS_DupValue(ctx, receiver)), 0);
    const char *setup =
        "globalThis.terminalEvents = [];"
        "globalThis.terminalCloses = 0;"
        "terminalPipe.onmessage = value => terminalEvents.push(value);"
        "terminalPipe.onmessageerror = error => terminalEvents.push(error.code);";
    JSValue evaluated = JS_Eval(ctx, setup, strlen(setup),
                                 "<terminal-pipe>", JS_EVAL_TYPE_GLOBAL);
    CHECK(!JS_IsException(evaluated));
    JS_FreeValue(ctx, evaluated);
    const char *install_close =
        "terminalPipe.onclose = error => {"
        "terminalEvents.push(error ? error.code : 0); terminalCloses++; };";
    if (!late_handler) {
        evaluated = JS_Eval(ctx, install_close, strlen(install_close),
                             "<terminal-pipe-close>", JS_EVAL_TYPE_GLOBAL);
        CHECK(!JS_IsException(evaluated));
        JS_FreeValue(ctx, evaluated);
    }
    JSValue payload = JS_NewInt32(ctx, 42);
    JSValue sent = call_method(ctx, sender, "postMessage", 1, &payload);
    CHECK(!JS_IsException(sent));
    JS_FreeValue(ctx, sent);
    uint64_t message_deadline = uv_hrtime() + UINT64_C(2000000000);
    for (;;) {
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        tjs__execute_jobs(runtime);
        JSValue events = JS_GetPropertyStr(ctx, global, "terminalEvents");
        JSValue length = JS_GetPropertyStr(ctx, events, "length");
        uint32_t count;
        CHECK_EQ(JS_ToUint32(ctx, &count, length), 0);
        JS_FreeValue(ctx, length);
        JS_FreeValue(ctx, events);
        if (count >= 1) break;
        CHECK_LT(uv_hrtime(), message_deadline);
        uv_sleep(1);
    }
    if (failure_kind == UV_EOF || failure_kind == UV_EPROTO) {
        unsigned char malformed[64] = { 0 };
        int length = failure_kind == UV_EOF ? 1 : (int) sizeof(malformed);
#ifndef _WIN32
        CHECK_EQ(send(fds[1], malformed, length, 0), length);
#else
        CHECK_EQ(send(fds[1], (const char *) malformed, length, 0), length);
#endif
    } else if (failure_kind == UV_ECONNRESET) {
        CHECK_EQ(send(fds[0], "unread", 6, 0), 6);
    }
    JS_FreeValue(ctx, sender);
    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    for (;;) {
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        tjs__execute_jobs(runtime);
        JSValue events = JS_GetPropertyStr(ctx, global, "terminalEvents");
        JSValue length = JS_GetPropertyStr(ctx, events, "length");
        uint32_t count;
        CHECK_EQ(JS_ToUint32(ctx, &count, length), 0);
        JS_FreeValue(ctx, length);
        JS_FreeValue(ctx, events);
        if (late_handler && count >= (failure_kind == 0 ? 1 : 2)) {
            evaluated = JS_Eval(ctx, install_close, strlen(install_close),
                                 "<terminal-pipe-late-close>", JS_EVAL_TYPE_GLOBAL);
            CHECK(!JS_IsException(evaluated));
            JS_FreeValue(ctx, evaluated);
            late_handler = false;
        }
        JSValue closes = JS_GetPropertyStr(ctx, global, "terminalCloses");
        int32_t closed;
        CHECK_EQ(JS_ToInt32(ctx, &closed, closes), 0);
        JS_FreeValue(ctx, closes);
        if (closed) { CHECK_EQ(closed, 1); break; }
        CHECK_LT(uv_hrtime(), deadline);
        uv_sleep(1);
    }
    const char *verify =
        "if (terminalEvents[0] !== 42) throw new Error('message lost before close');"
        "if (terminalEvents.length > 1 && terminalEvents.at(-1) !== terminalEvents[1])"
        "throw new Error('close lost the terminal error');";
    evaluated = JS_Eval(ctx, verify, strlen(verify),
                         "<terminal-pipe-verify>", JS_EVAL_TYPE_GLOBAL);
    CHECK(!JS_IsException(evaluated));
    JS_FreeValue(ctx, evaluated);
    JSValue events = JS_GetPropertyStr(ctx, global, "terminalEvents");
    JSValue length = JS_GetPropertyStr(ctx, events, "length");
    uint32_t count;
    CHECK_EQ(JS_ToUint32(ctx, &count, length), 0);
    CHECK_EQ(count, failure_kind == 0 ? 2 : 3);
    JSValue code = JS_GetPropertyUint32(ctx, events, 1);
    int32_t actual_code;
    CHECK_EQ(JS_ToInt32(ctx, &actual_code, code), 0);
    CHECK_EQ(actual_code, failure_kind);
    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, length);
    JS_FreeValue(ctx, events);
    JS_FreeValue(ctx, global);
    JS_FreeValue(ctx, receiver);
    TJS_FreeRuntime(runtime);
}

static JSValue unused_handler(JSContext *ctx, JSValueConst self, int argc,
                              JSValueConst *argv, int magic,
                              JSValueConst *data) {
    CHECK(false); /* Runtime cleanup must release, never invoke, handlers. */
    return JS_UNDEFINED;
}

static void check_cleanup_captured_pipes(void) {
    TJSRuntime *qrt = new_runtime_with_worker_module();
    JSContext *ctx = qrt->main_ctx;
    /* Retain the intentional self-cycle until close_all breaks it. */
    JS_SetGCThreshold(qrt->rt, SIZE_MAX);
    JSValue owner = new_closed_msgpipe(qrt);
    JSValue successor = new_closed_msgpipe(qrt);
    JSValue captures[] = { owner, successor };
    JSValue handler = JS_NewCFunctionData(ctx, unused_handler, 0, 0,
                                          2, captures);
    CHECK(!JS_IsException(handler));
    CHECK_GE(JS_SetPropertyStr(ctx, owner, "onmessage", handler), 0);
    JS_FreeValue(ctx, owner);
    JS_FreeValue(ctx, successor);
    /* Releasing the first handler removes both the current pipe and the
     * cached successor. The old list_for_each_safe loop used freed nodes. */
    tjs__close_all_msgpipes(qrt);
    CHECK(list_empty(&qrt->msgpipes));
    tjs__close_all_msgpipes(qrt);
    TJS_FreeRuntime(qrt);
}

typedef struct {
    TJSRuntime *qrt;
    unsigned calls;
} CleanupReentry;

static JSValue unused_closure(JSContext *ctx, JSValueConst self, int argc,
                              JSValueConst *argv, int magic, void *opaque) {
    CHECK(false);
    return JS_UNDEFINED;
}

static void reenter_cleanup(void *opaque) {
    CleanupReentry *state = opaque;
    state->calls++;
    tjs__close_all_msgpipes(state->qrt);
}

static void check_cleanup_reentry(bool from_finalizer) {
    TJSRuntime *qrt = new_runtime_with_worker_module();
    JSContext *ctx = qrt->main_ctx;
    JSValue owner = new_closed_msgpipe(qrt);
    JSValue successor = new_closed_msgpipe(qrt);
    CleanupReentry state = { .qrt = qrt };
    JSValue handler = JS_NewCClosure(ctx, unused_closure, "cleanup_reentry",
                                     reenter_cleanup, 0, 0, &state);
    CHECK(!JS_IsException(handler));
    CHECK_GE(JS_SetPropertyStr(ctx, owner, "onmessage", handler), 0);
    if (from_finalizer)
        JS_FreeValue(ctx, owner);
    else {
        tjs__close_all_msgpipes(qrt);
        JS_FreeValue(ctx, owner);
    }
    CHECK_EQ(state.calls, 1);
    CHECK(list_empty(&qrt->msgpipes));
    JS_FreeValue(ctx, successor);
    tjs__close_all_msgpipes(qrt);
    TJS_FreeRuntime(qrt);
}

static void check_worker_module_init(void) {
    TJSRuntime *runtime = TJS_NewRuntimeWorker();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = JS_NewObject(ctx);
    CHECK(!JS_IsException(ns));
    tjs__mod_worker_init(ctx, ns);
    CHECK(!JS_HasException(ctx));
    JSValue worker = JS_GetPropertyStr(ctx, ns, "Worker");
    CHECK(JS_IsFunction(ctx, worker));
    JS_FreeValue(ctx, worker);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);
}

typedef enum {
    WORKER_STOP,
    WORKER_SELF_CLOSE,
    WORKER_TERMINATE,
} WorkerStopKind;

static void check_worker_exit_listener(WorkerStopKind kind) {
    TJSRuntime *runtime = TJS_NewRuntimeWorker();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue evbus = JS_NewObject(ctx);
    CHECK(!JS_IsException(evbus));
    tjs__mod_evbus_init(ctx, evbus);
    CHECK(!JS_HasException(ctx));
    JSValue global = JS_GetGlobalObject(ctx);
    CHECK_GE(JS_SetPropertyStr(ctx, global, "evbus", evbus), 0);
    JS_FreeValue(ctx, global);
    const char *source =
        "globalThis.exitListenerCompleted = false;"
        "globalThis.exitListenerCaught = false;"
        "evbus.on(evbus.RUNTIME_NAMESPACE, evbus.RUNTIME_EVENT, frame => {"
        "  if (frame.name !== 2) return;"
        "  try {"
        "    for (let iteration = 0; iteration < 100000; iteration++) {}"
        "  } catch (error) {"
        "    globalThis.exitListenerCaught = true;"
        "  }"
        "  globalThis.exitListenerCompleted = true;"
        "});";
    JSValue result = JS_Eval(ctx, source, strlen(source),
                             "<worker-runtime-test>", JS_EVAL_TYPE_GLOBAL);
    CHECK(!JS_IsException(result));
    JS_FreeValue(ctx, result);

    if (kind == WORKER_TERMINATE) {
        tjs__request_worker_termination(runtime);
    } else if (kind == WORKER_SELF_CLOSE) {
        JSValue worker = JS_NewObject(ctx);
        CHECK(!JS_IsException(worker));
        tjs__mod_worker_init(ctx, worker);
        CHECK(!JS_HasException(ctx));
        JSValue close_current = JS_GetPropertyStr(ctx, worker, "close");
        CHECK(JS_IsFunction(ctx, close_current));
        JSValue global_before_close = JS_GetGlobalObject(ctx);
        CHECK_GE(JS_SetPropertyStr(ctx, global_before_close, "closeCurrentWorker",
                                  close_current), 0);
        JS_FreeValue(ctx, global_before_close);
        JS_FreeValue(ctx, worker);
        const char *close_source =
            "closeCurrentWorker();"
            "for (let iteration = 0; iteration < 100000; iteration++) {}";
        result = JS_Eval(ctx, close_source, strlen(close_source),
                         "<worker-self-close-test>", JS_EVAL_TYPE_GLOBAL);
        CHECK(JS_IsException(result));
        JSValue error = JS_GetException(ctx);
        CHECK(JS_IsUncatchableError(error));
        tjs__stop_uncatchable_error(ctx, error);
        JS_FreeValue(ctx, error);
        JS_FreeValue(ctx, result);
    } else {
        TJS_Stop(runtime);
    }
    CHECK_EQ(TJS_Run(runtime), 0);
    CHECK(runtime->unload_dispatched);
    CHECK(!atomic_load_explicit(&runtime->jobs.stop_pending,
                               memory_order_acquire));
    CHECK(!JS_HasException(ctx));

    JSValue global_after = JS_GetGlobalObject(ctx);
    JSValue completed = JS_GetPropertyStr(ctx, global_after,
                                          "exitListenerCompleted");
    JSValue caught = JS_GetPropertyStr(ctx, global_after,
                                       "exitListenerCaught");
    CHECK(JS_IsBool(completed));
    CHECK(JS_IsBool(caught));
    CHECK_EQ(JS_VALUE_GET_BOOL(completed), kind != WORKER_TERMINATE);
    CHECK(!JS_VALUE_GET_BOOL(caught));
    JS_FreeValue(ctx, completed);
    JS_FreeValue(ctx, caught);
    JS_FreeValue(ctx, global_after);
    TJS_FreeRuntime(runtime);
}

static void check_worker_class_ids_are_process_wide(void) {
    TJSRuntime *first = new_runtime_with_worker_module();
    CHECK(first);
    JSValue first_pipe = new_closed_msgpipe(first);

    TJSRuntime *second = TJS_NewRuntime();
    CHECK(second);
    JSContext *ctx = second->main_ctx;
    JSValue streams_ns = JS_NewObject(ctx);
    CHECK(!JS_IsException(streams_ns));
    tjs__mod_streams_init(ctx, streams_ns);
    CHECK(!JS_HasException(ctx));
    JS_FreeValue(ctx, streams_ns);

    JSValue worker_ns = JS_NewObject(ctx);
    CHECK(!JS_IsException(worker_ns));
    tjs__mod_worker_init(ctx, worker_ns);
    CHECK(!JS_HasException(ctx));
    JSValue pipe = new_closed_msgpipe(second);
    CHECK(!JS_IsException(pipe));
    CHECK_EQ(JS_GetClassID(first_pipe), JS_GetClassID(pipe));
    JSAtom class_name = JS_GetClassName(second->rt, JS_GetClassID(pipe));
    const char *class_name_str = JS_AtomToCString(ctx, class_name);
    CHECK(class_name_str);
    CHECK_EQ(strcmp(class_name_str, "MessagePipe"), 0);
    JS_FreeCString(ctx, class_name_str);
    JS_FreeAtom(ctx, class_name);

    /* Interleave two live runtimes whose module initialization order differs.
     * Access and finalization must retain the same process-wide class IDs. */
    JSValue first_ref = JS_GetPropertyStr(first->main_ctx, first_pipe, "ref");
    JSValue result = JS_Call(first->main_ctx, first_ref, first_pipe, 0, NULL);
    CHECK(!JS_IsException(result));
    JS_FreeValue(first->main_ctx, result);
    JS_FreeValue(first->main_ctx, first_ref);
    JSValue first_later_pipe = new_closed_msgpipe(first);
    JS_FreeValue(first->main_ctx, first_later_pipe);
    JS_FreeValue(first->main_ctx, first_pipe);
    CHECK(list_empty(&first->msgpipes));
    TJS_FreeRuntime(first);

    JS_FreeValue(ctx, pipe);
    CHECK(list_empty(&second->msgpipes));
    JS_FreeValue(ctx, worker_ns);
    TJS_FreeRuntime(second);
}

int main(void) {
    check_msgpipe_try_receive();
    for (int late_handler = 0; late_handler <= 1; late_handler++) {
        check_msgpipe_terminal_read(0, late_handler);
        check_msgpipe_terminal_read(UV_EOF, late_handler);
        check_msgpipe_terminal_read(UV_EPROTO, late_handler);
#if defined(__linux__)
        check_msgpipe_terminal_read(UV_ECONNRESET, late_handler);
#endif
    }
    check_worker_module_init();
    check_worker_exit_listener(WORKER_STOP);
    check_worker_exit_listener(WORKER_SELF_CLOSE);
    check_worker_exit_listener(WORKER_TERMINATE);
    check_worker_class_ids_are_process_wide();
    check_cleanup_captured_pipes();
    check_cleanup_reentry(false);
    check_cleanup_reentry(true);
    return 0;
}
