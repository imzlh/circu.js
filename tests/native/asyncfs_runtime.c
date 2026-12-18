#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "private.h"

#include <math.h>
#include <string.h>
#include <fcntl.h>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#endif
#ifndef _WIN32
#include <limits.h>
#include <stdlib.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

typedef struct {
    JSValue target;
    JSValue buffer;
    const char *method;
    bool called;
    bool threw;
    int error_code;
} HookState;

typedef struct {
    uv_work_t req;
    uv_sem_t *started;
    uv_sem_t *release;
    unsigned *completed;
} Blocker;

static JSValue call(JSContext *ctx, JSValue obj, const char *method,
                    int argc, JSValue *argv) {
    JSValue fn = JS_GetPropertyStr(ctx, obj, method);
    CHECK(JS_IsFunction(ctx, fn));
    JSValue result = JS_Call(ctx, fn, obj, argc, argv);
    JS_FreeValue(ctx, fn);
    return result;
}

static JSValue cancel_read_hook(JSContext *ctx, const TJSCapability *capability,
                                void *opaque) {
    HookState *state = opaque;
    if (!state->called && strcmp(capability->api, "asyncfs.file.read") == 0) {
        state->called = true;
        JSValue result = call(ctx, state->target, "cancelRead", 0, NULL);
        if (JS_IsException(result)) return result;
        JS_FreeValue(ctx, result);
    }
    return TJS_CAPABILITY_PASS;
}

static void promise_hook(JSContext *ctx, JSPromiseHookType type,
                          JSValueConst promise, JSValueConst parent,
                          void *opaque) {
    (void)promise;
    (void)parent;
    HookState *state = opaque;
    if (type != JS_PROMISE_HOOK_INIT || state->called) return;
    state->called = true;
    JS_SetPromiseHook(JS_GetRuntime(ctx), NULL, NULL);
    if (!JS_IsUndefined(state->buffer)) {
        CHECK_EQ(JS_DetachArrayBuffer(ctx, state->buffer), 0);
    } else {
        JSValue result = call(ctx, state->target, state->method, 0, NULL);
        state->threw = JS_IsException(result);
        if (state->threw) {
            JSValue error = JS_GetException(ctx);
            JSValue code = JS_GetPropertyStr(ctx, error, "code");
            if (JS_IsNumber(code))
                CHECK_EQ(JS_ToInt32(ctx, &state->error_code, code), 0);
            JS_FreeValue(ctx, code);
            JS_FreeValue(ctx, error);
        }
        JS_FreeValue(ctx, result);
    }
}

static JSValue await_result(TJSRuntime *runtime, JSValue promise) {
    JSContext *ctx = runtime->main_ctx;
    CHECK(!JS_IsException(promise));
    while (JS_PromiseState(ctx, promise) == JS_PROMISE_PENDING)
        uv_run(&runtime->loop, UV_RUN_ONCE);
    CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_FULFILLED);
    JSValue result = JS_PromiseResult(ctx, promise);
    JS_FreeValue(ctx, promise);
    return result;
}

static JSValue await_result_before(TJSRuntime *runtime, JSValue promise,
                                   uint64_t timeout_ns) {
    JSContext *ctx = runtime->main_ctx;
    uint64_t deadline = uv_hrtime() + timeout_ns;
    CHECK(!JS_IsException(promise));
    while (JS_PromiseState(ctx, promise) == JS_PROMISE_PENDING) {
        CHECK_LT(uv_hrtime(), deadline);
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_FULFILLED);
    JSValue result = JS_PromiseResult(ctx, promise);
    JS_FreeValue(ctx, promise);
    return result;
}

static void assert_rejection_before(TJSRuntime *runtime, JSValue promise,
                                     int expected_code) {
    JSContext *ctx = runtime->main_ctx;
    uint64_t deadline = uv_hrtime() + UINT64_C(3000000000);
    CHECK(!JS_IsException(promise));
    while (JS_PromiseState(ctx, promise) == JS_PROMISE_PENDING) {
        CHECK_LT(uv_hrtime(), deadline);
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_REJECTED);
    JSValue error = JS_PromiseResult(ctx, promise);
    JSValue code = JS_GetPropertyStr(ctx, error, "code");
    int actual_code;
    CHECK_EQ(JS_ToInt32(ctx, &actual_code, code), 0);
    CHECK_EQ(actual_code, expected_code);
    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, error);
    JS_FreeValue(ctx, promise);
}

static JSValue module(TJSRuntime *runtime) {
    JSValue ns = JS_NewObject(runtime->main_ctx);
    CHECK(!JS_IsException(ns));
    tjs__mod_asyncfs_init(runtime->main_ctx, ns);
    return ns;
}

static void assert_file_times(TJSRuntime *runtime, JSValue file,
                              int64_t atime_ms, int64_t mtime_ms) {
    JSContext *ctx = runtime->main_ctx;
    JSValue stat = await_result_before(runtime, call(ctx, file, "stat", 0, NULL),
                                       UINT64_C(5000000000));
    const char *properties[] = { "atim", "mtim" };
    int64_t expected[] = { atime_ms, mtime_ms };
    for (size_t index = 0; index < countof(properties); index++) {
        JSValue date = JS_GetPropertyStr(ctx, stat, properties[index]);
        JSValue result = call(ctx, date, "getTime", 0, NULL);
        int64_t milliseconds;
        CHECK(!JS_IsException(result));
        CHECK_EQ(JS_ToInt64(ctx, &milliseconds, result), 0);
        CHECK_EQ(milliseconds, expected[index]);
        JS_FreeValue(ctx, result);
        JS_FreeValue(ctx, date);
    }
    JS_FreeValue(ctx, stat);
}

static void assert_call_error(JSContext *ctx, JSValue target, const char *method,
                               int argc, JSValue *argv, const char *expected) {
    JSValue result = call(ctx, target, method, argc, argv);
    CHECK(JS_IsException(result));
    JSValue error = JS_GetException(ctx);
    JSValue name = JS_GetPropertyStr(ctx, error, "name");
    const char *actual = JS_ToCString(ctx, name);
    CHECK(actual);
    CHECK_EQ(strcmp(actual, expected), 0);
    JS_FreeCString(ctx, actual);
    JS_FreeValue(ctx, name);
    JS_FreeValue(ctx, error);
}

#if defined(__linux__) || defined(_WIN32)
#define ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED 1
#else
#define ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED 0
#endif

static void close_test_fd(uv_file fd) {
    uv_fs_t req;
    CHECK_EQ(uv_fs_close(NULL, &req, fd, NULL), 0);
    uv_fs_req_cleanup(&req);
}

static void block_work(uv_work_t *req) {
    Blocker *blocker = req->data;
    uv_sem_post(blocker->started);
    uv_sem_wait(blocker->release);
}

static void after_block(uv_work_t *req, int status) {
    Blocker *blocker = req->data;
    CHECK_EQ(status, 0);
    (*blocker->completed)++;
}

static void test_directory_close_sync(void) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue path = JS_NewString(ctx, ".");
    JSValue dir = await_result(runtime, call(ctx, ns, "readDir", 1, &path));
    JS_FreeValue(ctx, path);
    JSValue result = call(ctx, dir, "closeSync", 0, NULL);
    CHECK(JS_IsUndefined(result));
    result = JS_GetPropertyStr(ctx, dir, "path");
    CHECK(JS_IsUndefined(result));
    result = call(ctx, dir, "closeSync", 0, NULL);
    CHECK(JS_IsUndefined(result));
    result = call(ctx, dir, "next", 0, NULL);
    CHECK(JS_IsUndefined(result));
    result = await_result(runtime, call(ctx, dir, "close", 0, NULL));
    CHECK(JS_IsUndefined(result));
    JS_FreeValue(ctx, dir);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);
}

static void test_directory_teardown(bool close_directory) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue path = JS_NewString(ctx, ".");
    JSValue dir = await_result(runtime, call(ctx, ns, "readDir", 1, &path));
    JS_FreeValue(ctx, path);

    uv_sem_t started, release;
    CHECK_EQ(uv_sem_init(&started, 0), 0);
    CHECK_EQ(uv_sem_init(&release, 0), 0);
    Blocker blockers[4];
    unsigned completed = 0;
    for (size_t i = 0; i < countof(blockers); i++) {
        blockers[i].started = &started;
        blockers[i].release = &release;
        blockers[i].completed = &completed;
        blockers[i].req.data = &blockers[i];
        CHECK_EQ(uv_queue_work(&runtime->loop, &blockers[i].req,
                               block_work, after_block), 0);
    }
    for (size_t i = 0; i < countof(blockers); i++) uv_sem_wait(&started);

    JSValue pending = call(ctx, dir, close_directory ? "close" : "next", 0, NULL);
    CHECK(!JS_IsException(pending));
    JSValue result = call(ctx, dir, "closeSync", 0, NULL);
    CHECK(JS_IsException(result));
    JSValue error = JS_GetException(ctx);
    JSValue code = JS_GetPropertyStr(ctx, error, "code");
    int error_code;
    CHECK_EQ(JS_ToInt32(ctx, &error_code, code), 0);
    CHECK_EQ(error_code, UV_EBUSY);
    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, error);
    JS_FreeValue(ctx, pending);
    JS_FreeValue(ctx, dir);
    JS_FreeValue(ctx, ns);
    /* Deterministically cancel a queued CLOSEDIR/READDIR before its worker
     * starts, then let runtime teardown deliver the canceled callback. */
    tjs__mod_asyncfs_cleanup_runtime(runtime);
    runtime->freeing = true;
    for (size_t i = 0; i < countof(blockers); i++) uv_sem_post(&release);
    /* These blockers belong to the test, not the runtime's request registry.
     * Drain them ourselves while canceled FS callbacks take the teardown path. */
    while (completed != countof(blockers))
        uv_run(&runtime->loop, UV_RUN_ONCE);
    TJS_FreeRuntime(runtime);
    uv_sem_destroy(&started);
    uv_sem_destroy(&release);
}

static void test_promise_reentry(void) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    uv_fs_t req;
    int fd = uv_fs_mkstemp(NULL, &req, "asyncfs-review-XXXXXX", NULL);
    CHECK_GE(fd, 0);
    char *filename = js_strdup(ctx, req.path);
    CHECK(filename);
    uv_fs_req_cleanup(&req);
    JSValue options = JS_NewObject(ctx);
    CHECK_EQ(JS_SetPropertyStr(ctx, options, "closeOnClose",
                               ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED
                                   ? JS_TRUE
                                   : JS_FALSE), 1);
    JSValue create_args[] = { JS_NewInt32(ctx, fd), JS_UNDEFINED, options };
    JSValue file = call(ctx, ns, "createFrom", countof(create_args), create_args);
    JS_FreeValue(ctx, options);
    CHECK(!JS_IsException(file));

    JSValue bytes = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"test", 4);
    JSValue buffer = JS_GetTypedArrayBuffer(ctx, bytes, NULL, NULL, NULL);
    CHECK(!JS_IsException(buffer));
    HookState state = { .target = file, .buffer = buffer };
    JS_SetPromiseHook(runtime->rt, promise_hook, &state);
    JSValue result = call(ctx, file, "write", 1, &bytes);
    CHECK(state.called);
    CHECK(JS_IsException(result));
    JS_FreeValue(ctx, JS_GetException(ctx));
    JS_FreeValue(ctx, bytes);
    JS_FreeValue(ctx, buffer);

    bytes = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"!", 1);
    state = (HookState) { .target = file, .buffer = JS_UNDEFINED,
                          .method = "cancelRead" };
    JS_SetPromiseHook(runtime->rt, promise_hook, &state);
    result = call(ctx, file, "read", 1, &bytes);
    CHECK(state.called && !state.threw);
    assert_rejection_before(runtime, result, UV_ECANCELED);
    CHECK(list_empty(&runtime->asyncfs_requests));
    JS_FreeValue(ctx, bytes);

    bytes = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"!", 1);
    state = (HookState) { .target = file };
    CHECK(TJS_SetCapabilityHook(runtime, cancel_read_hook, &state, 0));
    result = call(ctx, file, "read", 1, &bytes);
    TJS_SetCapabilityHook(runtime, NULL, NULL, 0);
    CHECK(state.called);
    assert_rejection_before(runtime, result, UV_ECANCELED);
    CHECK(list_empty(&runtime->asyncfs_requests));
    JS_FreeValue(ctx, bytes);

    state = (HookState) { .target = file, .buffer = JS_UNDEFINED, .method = "close" };
    JS_SetPromiseHook(runtime->rt, promise_hook, &state);
    result = await_result(runtime, call(ctx, file, "stat", 0, NULL));
    CHECK(state.called && state.threw);
    JS_FreeValue(ctx, result);
    state = (HookState) { .target = file, .buffer = JS_UNDEFINED, .method = "detach" };
    JS_SetPromiseHook(runtime->rt, promise_hook, &state);
    result = await_result(runtime, call(ctx, file, "stat", 0, NULL));
    CHECK(state.called && state.threw);
    JS_FreeValue(ctx, result);
    const char *methods[] = { "close", "detach" };
    for (size_t index = 0; index < countof(methods); index++) {
        JSValue times[] = {
            JS_NewInt32(ctx, index ? -2 : 1),
            JS_NewInt32(ctx, index ? 999000000 : 1000000),
            JS_NewInt32(ctx, index ? 1 : -2),
            JS_NewInt32(ctx, index ? 1000000 : 999000000),
        };
        state = (HookState) { .target = file, .buffer = JS_UNDEFINED,
                              .method = methods[index] };
        JS_SetPromiseHook(runtime->rt, promise_hook, &state);
        result = await_result_before(runtime, call(ctx, file, "utimeNs",
                                                   countof(times), times),
                                      UINT64_C(5000000000));
        CHECK(state.called && state.threw);
        CHECK_EQ(state.error_code, UV_EBUSY);
        JS_FreeValue(ctx, result);
        assert_file_times(runtime, file, index ? -1001 : 1001,
                           index ? 1001 : -1001);
    }
    state.method = "close";
    state.called = state.threw = false;
    JS_SetPromiseHook(runtime->rt, promise_hook, &state);
    result = await_result(runtime, call(ctx, file, "close", 0, NULL));
    CHECK(state.called && state.threw);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, file);
    if (!ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED)
        close_test_fd(fd);

    JSValue path = JS_NewString(ctx, ".");
    JSValue dir = await_result(runtime, call(ctx, ns, "readDir", 1, &path));
    JS_FreeValue(ctx, path);
    state = (HookState) { .target = dir, .buffer = JS_UNDEFINED, .method = "close" };
    JS_SetPromiseHook(runtime->rt, promise_hook, &state);
    result = await_result(runtime, call(ctx, dir, "next", 0, NULL));
    CHECK(state.called && state.threw);
    JS_FreeValue(ctx, result);
    state = (HookState) { .target = dir, .buffer = JS_UNDEFINED, .method = "next" };
    JS_SetPromiseHook(runtime->rt, promise_hook, &state);
    result = await_result(runtime, call(ctx, dir, "close", 0, NULL));
    CHECK(state.called && !state.threw);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, dir);
    JS_FreeValue(ctx, ns);
    CHECK_EQ(uv_fs_unlink(NULL, &req, filename, NULL), 0);
    uv_fs_req_cleanup(&req);
    js_free(ctx, filename);
    TJS_FreeRuntime(runtime);
}

static void test_utime_precision_and_arguments(void) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue syncfs = JS_NewObject(ctx);
    tjs__mod_fs_init(ctx, syncfs);
    uv_fs_t req;
    int fd = uv_fs_mkstemp(NULL, &req, "asyncfs-utime-XXXXXX", NULL);
    CHECK_GE(fd, 0);
    char *filename = js_strdup(ctx, req.path);
    CHECK(filename);
    uv_fs_req_cleanup(&req);
    JSValue path = JS_NewString(ctx, filename);
    JSValue options = JS_NewObject(ctx);
    CHECK_EQ(JS_SetPropertyStr(ctx, options, "closeOnClose",
                               ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED
                                   ? JS_TRUE : JS_FALSE), 1);
    JSValue create_args[] = { JS_NewInt32(ctx, fd), JS_UNDEFINED, options };
    JSValue file = call(ctx, ns, "createFrom", countof(create_args), create_args);
    JS_FreeValue(ctx, options);
    CHECK(!JS_IsException(file));
    struct {
        JSValue target;
        JSValue argument;
        const char *method;
        bool asynchronous;
        bool file;
    } apis[] = {
        { syncfs, path, "utimesNs", false, false },
        { syncfs, JS_NewInt32(ctx, fd), "futimesNs", false, false },
        { ns, path, "utimeNs", true, false },
        { file, JS_UNDEFINED, "utimeNs", true, true },
    };
    const double invalid[][2] = {
        { NAN, 0 }, { INFINITY, 0 }, { 1.5, 0 }, { 0, NAN },
        { 0, INFINITY }, { 0, -1 }, { 0, 1000000000 },
        { 0x1p63, 0 }, { -0x1p64, 0 },
    };
    for (size_t api = 0; api < countof(apis); api++) {
        JSValue time_args[] = {
            apis[api].argument, JS_NewInt32(ctx, 1), JS_NewInt32(ctx, 1000000),
            JS_NewInt32(ctx, -2), JS_NewInt32(ctx, 999000000),
        };
        int offset = apis[api].file ? 1 : 0;
        int argc = countof(time_args) - offset;
        JSValue result = call(ctx, apis[api].target, apis[api].method,
                               argc, time_args + offset);
        if (apis[api].asynchronous)
            result = await_result_before(runtime, result, UINT64_C(5000000000));
        CHECK(!JS_IsException(result));
        JS_FreeValue(ctx, result);
        assert_file_times(runtime, file, 1001, -1001);
        assert_call_error(ctx, apis[api].target, apis[api].method,
                           argc - 1, time_args + offset, "TypeError");
        for (size_t stamp = 0; stamp < 2; stamp++) {
            for (size_t index = 0; index < countof(invalid); index++) {
                time_args[1 + stamp * 2] = JS_NewFloat64(ctx, invalid[index][0]);
                time_args[2 + stamp * 2] = JS_NewFloat64(ctx, invalid[index][1]);
                assert_call_error(ctx, apis[api].target, apis[api].method,
                                   argc, time_args + offset, "RangeError");
            }
            time_args[1 + stamp * 2] = JS_NewInt32(ctx, stamp ? -2 : 1);
            time_args[2 + stamp * 2] = JS_NewInt32(ctx, stamp ? 999000000 : 1000000);
        }
        CHECK(list_empty(&runtime->asyncfs_requests));
        assert_file_times(runtime, file, 1001, -1001);
    }
    JSValue result = await_result(runtime, call(ctx, file, "close", 0, NULL));
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, file);
    JS_FreeValue(ctx, path);
    JS_FreeValue(ctx, syncfs);
    JS_FreeValue(ctx, ns);
    if (!ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED) close_test_fd(fd);
    CHECK_EQ(uv_fs_unlink(NULL, &req, filename, NULL), 0);
    uv_fs_req_cleanup(&req);
    js_free(ctx, filename);
    TJS_FreeRuntime(runtime);
}

static void test_utime_queued_teardown(bool file_target) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    uv_fs_t req;
    int fd = uv_fs_mkstemp(NULL, &req, "asyncfs-utime-cancel-XXXXXX", NULL);
    CHECK_GE(fd, 0);
    char *filename = js_strdup(ctx, req.path);
    CHECK(filename);
    uv_fs_req_cleanup(&req);
    CHECK_EQ(uv_fs_futime(NULL, &req, fd, 42, 43, NULL), 0);
    uv_fs_req_cleanup(&req);
    JSValue file = JS_UNDEFINED;
    if (file_target) {
        JSValue options = JS_NewObject(ctx);
        CHECK_EQ(JS_SetPropertyStr(ctx, options, "closeOnClose",
                                   ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED
                                       ? JS_TRUE : JS_FALSE), 1);
        JSValue create_args[] = { JS_NewInt32(ctx, fd), JS_UNDEFINED, options };
        file = call(ctx, ns, "createFrom", countof(create_args), create_args);
        JS_FreeValue(ctx, options);
        CHECK(!JS_IsException(file));
    }
    uv_sem_t started, release;
    CHECK_EQ(uv_sem_init(&started, 0), 0);
    CHECK_EQ(uv_sem_init(&release, 0), 0);
    Blocker blockers[4];
    unsigned completed = 0;
    for (size_t index = 0; index < countof(blockers); index++) {
        blockers[index].started = &started;
        blockers[index].release = &release;
        blockers[index].completed = &completed;
        blockers[index].req.data = &blockers[index];
        CHECK_EQ(uv_queue_work(&runtime->loop, &blockers[index].req,
                               block_work, after_block), 0);
    }
    for (size_t index = 0; index < countof(blockers); index++) uv_sem_wait(&started);
    JSValue time_args[] = {
        JS_NewString(ctx, filename), JS_NewInt32(ctx, 1), JS_NewInt32(ctx, 1000000),
        JS_NewInt32(ctx, -2), JS_NewInt32(ctx, 999000000),
    };
    JSValue pending = call(ctx, file_target ? file : ns, "utimeNs",
                            file_target ? 4 : 5, time_args + (file_target ? 1 : 0));
    CHECK(!JS_IsException(pending));
    CHECK_EQ(JS_PromiseState(ctx, pending), JS_PROMISE_PENDING);
    CHECK(!list_empty(&runtime->asyncfs_requests));
    tjs__mod_asyncfs_cleanup_runtime(runtime);
    runtime->freeing = true;
    for (size_t index = 0; index < countof(blockers); index++) uv_sem_post(&release);
    uint64_t deadline = uv_hrtime() + UINT64_C(5000000000);
    while (completed != countof(blockers) || !list_empty(&runtime->asyncfs_requests)) {
        CHECK_LT(uv_hrtime(), deadline);
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    CHECK_EQ(uv_fs_fstat(NULL, &req, fd, NULL), 0);
    CHECK_EQ(req.statbuf.st_atim.tv_sec, 42);
    CHECK_EQ(req.statbuf.st_atim.tv_nsec, 0);
    CHECK_EQ(req.statbuf.st_mtim.tv_sec, 43);
    CHECK_EQ(req.statbuf.st_mtim.tv_nsec, 0);
    uv_fs_req_cleanup(&req);
    if (file_target) {
        JSValue result = call(ctx, file, "detach", 0, NULL);
        int detached_fd;
        CHECK(!JS_IsException(result));
        CHECK_EQ(JS_ToInt32(ctx, &detached_fd, result), 0);
        JS_FreeValue(ctx, result);
        close_test_fd(detached_fd);
        if (!ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED) close_test_fd(fd);
    } else {
        close_test_fd(fd);
    }
    JS_FreeValue(ctx, pending);
    JS_FreeValue(ctx, time_args[0]);
    JS_FreeValue(ctx, file);
    JS_FreeValue(ctx, ns);
    CHECK_EQ(uv_fs_unlink(NULL, &req, filename, NULL), 0);
    uv_fs_req_cleanup(&req);
    js_free(ctx, filename);
    TJS_FreeRuntime(runtime);
    uv_sem_destroy(&started);
    uv_sem_destroy(&release);
}

static void test_file_detach(void) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    uv_fs_t req;
    int fd = uv_fs_mkstemp(NULL, &req, "asyncfs-detach-XXXXXX", NULL);
    CHECK_GE(fd, 0);
    char *filename = js_strdup(ctx, req.path);
    CHECK(filename);
    uv_fs_req_cleanup(&req);
    JSValue options = JS_NewObject(ctx);
    CHECK_EQ(JS_SetPropertyStr(ctx, options, "closeOnClose",
                               ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED
                                   ? JS_TRUE
                                   : JS_FALSE), 1);
    JSValue create_args[] = { JS_NewInt32(ctx, fd), JS_UNDEFINED, options };
    JSValue file = call(ctx, ns, "createFrom", countof(create_args), create_args);
    JS_FreeValue(ctx, options);
    CHECK(!JS_IsException(file));
    JSValue result = call(ctx, file, "detach", 0, NULL);
    CHECK(!JS_IsException(result));
    int detached_fd;
    CHECK_EQ(JS_ToInt32(ctx, &detached_fd, result), 0);
    if (ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED)
        CHECK_EQ(detached_fd, fd);
    else
        CHECK_NE(detached_fd, fd);
    JS_FreeValue(ctx, result);
    result = call(ctx, file, "fileno", 0, NULL);
    CHECK(JS_IsException(result));
    JS_FreeValue(ctx, JS_GetException(ctx));
    JS_FreeValue(ctx, file);
    JS_RunGC(runtime->rt);
    CHECK_EQ(uv_fs_fstat(NULL, &req, detached_fd, NULL), 0);
    uv_fs_req_cleanup(&req);
    close_test_fd(detached_fd);
    if (!ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED)
        close_test_fd(fd);
    CHECK_EQ(uv_fs_unlink(NULL, &req, filename, NULL), 0);
    uv_fs_req_cleanup(&req);
    js_free(ctx, filename);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);
}

static void test_file_open_sync(void) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);

    uv_fs_t req;
    int seed_fd = uv_fs_mkstemp(NULL, &req, "asyncfs-openSync-XXXXXX", NULL);
    CHECK_GE(seed_fd, 0);
    char *filename = js_strdup(ctx, req.path);
    CHECK(filename);
    uv_fs_req_cleanup(&req);
    close_test_fd(seed_fd);

    JSValue open_args[] = {
        JS_NewString(ctx, filename),
        JS_NewString(ctx, "r+"),
        JS_NewInt32(ctx, 0600),
    };
    JSValue file = call(ctx, ns, "openSync", countof(open_args), open_args);
    JS_FreeValue(ctx, open_args[0]);
    JS_FreeValue(ctx, open_args[1]);
    JS_FreeValue(ctx, open_args[2]);
    CHECK(!JS_IsException(file));

    JSValue file_path = JS_GetPropertyStr(ctx, file, "path");
    const char *actual_path = JS_ToCString(ctx, file_path);
    CHECK(actual_path);
    CHECK_EQ(strcmp(actual_path, filename), 0);
    JS_FreeCString(ctx, actual_path);
    JS_FreeValue(ctx, file_path);

    JSValue fd_value = call(ctx, file, "fileno", 0, NULL);
    CHECK(!JS_IsException(fd_value));
    int fd;
    CHECK_EQ(JS_ToInt32(ctx, &fd, fd_value), 0);
    JS_FreeValue(ctx, fd_value);

    char byte = 'x';
    uv_buf_t buffer = uv_buf_init(&byte, 1);
    CHECK_EQ(uv_fs_write(NULL, &req, fd, &buffer, 1, -1, NULL), 1);
    uv_fs_req_cleanup(&req);
    CHECK_EQ(uv_fs_fstat(NULL, &req, fd, NULL), 0);
    CHECK_EQ(req.statbuf.st_size, 1);
    uv_fs_req_cleanup(&req);

    JSValue close_promise = call(ctx, file, "close", 0, NULL);
    JSValue close_result = await_result(runtime, close_promise);
    CHECK(JS_IsUndefined(close_result));
    JS_FreeValue(ctx, close_result);
    JS_FreeValue(ctx, file);

    CHECK_LT(uv_fs_fstat(NULL, &req, fd, NULL), 0);
    uv_fs_req_cleanup(&req);

    char missing_path[512];
    CHECK((size_t) snprintf(missing_path, sizeof(missing_path), "%s.missing",
                             filename) < sizeof(missing_path));
    JSValue missing_args[] = {
        JS_NewString(ctx, missing_path),
        JS_NewString(ctx, "r"),
    };
    JSValue missing = call(ctx, ns, "openSync", countof(missing_args),
                           missing_args);
    JS_FreeValue(ctx, missing_args[0]);
    JS_FreeValue(ctx, missing_args[1]);
    CHECK(JS_IsException(missing));
    CHECK(JS_HasException(ctx));
    JS_FreeValue(ctx, JS_GetException(ctx));
    JS_FreeValue(ctx, missing);

    CHECK_EQ(uv_fs_unlink(NULL, &req, filename, NULL), 0);
    uv_fs_req_cleanup(&req);
    js_free(ctx, filename);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);
}

#ifndef _WIN32
static void test_open_nonblocking_fifo_option(void) {
    char scratch[] = "/tmp/cjs-asyncfs-nonblock-XXXXXX";
    CHECK(mkdtemp(scratch));
    char fifo_path[sizeof(scratch) + 8];
    char file_path[sizeof(scratch) + 8];
    CHECK((size_t) snprintf(fifo_path, sizeof(fifo_path), "%s/fifo", scratch) <
          sizeof(fifo_path));
    CHECK((size_t) snprintf(file_path, sizeof(file_path), "%s/file", scratch) <
          sizeof(file_path));
    CHECK_EQ(mkfifo(fifo_path, 0600), 0);
    int seed_fd = open(file_path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    CHECK_GE(seed_fd, 0);
    CHECK_EQ(close(seed_fd), 0);

    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue options = JS_NewObject(ctx);
    CHECK_EQ(JS_SetPropertyStr(ctx, options, "nonblockingFifo", JS_TRUE), 1);

    JSValue fifo_args[] = {
        JS_NewString(ctx, fifo_path),
        JS_NewString(ctx, "r"),
        JS_UNDEFINED,
        JS_DupValue(ctx, options),
    };
    JSValue fifo_promise = call(ctx, ns, "open", countof(fifo_args), fifo_args);
    JS_FreeValue(ctx, fifo_args[0]);
    JS_FreeValue(ctx, fifo_args[1]);
    JS_FreeValue(ctx, fifo_args[3]);
    JSValue fifo_file = await_result_before(runtime, fifo_promise,
                                             UINT64_C(3000000000));
    JSValue fd_value = call(ctx, fifo_file, "fileno", 0, NULL);
    CHECK(!JS_IsException(fd_value));
    int fifo_fd;
    CHECK_EQ(JS_ToInt32(ctx, &fifo_fd, fd_value), 0);
    JS_FreeValue(ctx, fd_value);
    int status_flags = fcntl(fifo_fd, F_GETFL);
    CHECK_GE(status_flags, 0);
    CHECK(status_flags & O_NONBLOCK);
    struct stat statbuf;
    CHECK_EQ(fstat(fifo_fd, &statbuf), 0);
    CHECK(S_ISFIFO(statbuf.st_mode));
    JSValue close_result = await_result(runtime, call(ctx, fifo_file, "close", 0,
                                                      NULL));
    CHECK(JS_IsUndefined(close_result));
    JS_FreeValue(ctx, close_result);
    JS_FreeValue(ctx, fifo_file);

    JSValue file_args[] = {
        JS_NewString(ctx, file_path),
        JS_NewString(ctx, "r"),
        JS_UNDEFINED,
        JS_DupValue(ctx, options),
    };
    JSValue file_promise = call(ctx, ns, "open", countof(file_args), file_args);
    JS_FreeValue(ctx, file_args[0]);
    JS_FreeValue(ctx, file_args[1]);
    JS_FreeValue(ctx, file_args[3]);
    JSValue file = await_result_before(runtime, file_promise,
                                       UINT64_C(3000000000));
    fd_value = call(ctx, file, "fileno", 0, NULL);
    CHECK(!JS_IsException(fd_value));
    int file_fd;
    CHECK_EQ(JS_ToInt32(ctx, &file_fd, fd_value), 0);
    JS_FreeValue(ctx, fd_value);
    status_flags = fcntl(file_fd, F_GETFL);
    CHECK_GE(status_flags, 0);
    CHECK(!(status_flags & O_NONBLOCK));
    close_result = await_result(runtime, call(ctx, file, "close", 0, NULL));
    CHECK(JS_IsUndefined(close_result));
    JS_FreeValue(ctx, close_result);
    JS_FreeValue(ctx, file);

    JS_FreeValue(ctx, options);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);

    uv_fs_t req;
    CHECK_EQ(uv_fs_unlink(NULL, &req, fifo_path, NULL), 0);
    uv_fs_req_cleanup(&req);
    CHECK_EQ(uv_fs_unlink(NULL, &req, file_path, NULL), 0);
    uv_fs_req_cleanup(&req);
    CHECK_EQ(uv_fs_rmdir(NULL, &req, scratch, NULL), 0);
    uv_fs_req_cleanup(&req);
}

typedef struct {
    int target_fd;
    int replacement_fd;
    bool reused;
} ReuseFdHookState;

static JSValue reuse_fd_hook(JSContext *ctx, const TJSCapability *capability,
                             void *opaque) {
    ReuseFdHookState *state = opaque;
    if (!state->reused && strcmp(capability->api, "asyncfs.createFrom") == 0) {
        if (close(state->target_fd) != 0)
            return JS_ThrowInternalError(ctx, "close test fd failed");
        if (dup2(state->replacement_fd, state->target_fd) < 0)
            return JS_ThrowInternalError(ctx, "replace test fd failed");
        state->reused = true;
    }
    return TJS_CAPABILITY_PASS;
}

static void test_close_on_close_reused_same_inode(void) {
    char scratch[] = "/tmp/cjs-asyncfs-XXXXXX";
    CHECK(mkdtemp(scratch));
    char filename[sizeof(scratch) + 8];
    snprintf(filename, sizeof(filename), "%s/file", scratch);
    int first = open(filename, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    CHECK_GE(first, 0);
    int second = open(filename, O_RDWR | O_CLOEXEC);
    CHECK_GE(second, 0);
    struct stat first_stat;
    struct stat second_stat;
    CHECK_EQ(fstat(first, &first_stat), 0);
    CHECK_EQ(fstat(second, &second_stat), 0);
    CHECK_EQ(first_stat.st_dev, second_stat.st_dev);
    CHECK_EQ(first_stat.st_ino, second_stat.st_ino);

    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    ReuseFdHookState hook_state = {
        .target_fd = first,
        .replacement_fd = second,
    };
    CHECK(TJS_SetCapabilityHook(runtime, reuse_fd_hook, &hook_state, 0));
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue options = JS_NewObject(ctx);
    CHECK_EQ(JS_SetPropertyStr(ctx, options, "closeOnClose", JS_TRUE), 1);
    JSValue create_args[] = { JS_NewInt32(ctx, first), JS_UNDEFINED, options };
    JSValue file = call(ctx, ns, "createFrom", countof(create_args), create_args);
    JS_FreeValue(ctx, options);
    TJS_SetCapabilityHook(runtime, NULL, NULL, 0);
    CHECK(hook_state.reused);

    if (ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED) {
        CHECK(!JS_IsException(file));
        JSValue detached = call(ctx, file, "detach", 0, NULL);
        CHECK(!JS_IsException(detached));
        int pinned_fd;
        CHECK_EQ(JS_ToInt32(ctx, &pinned_fd, detached), 0);
        CHECK_NE(pinned_fd, first);
        close_test_fd(pinned_fd);
        JS_FreeValue(ctx, detached);
        JS_FreeValue(ctx, file);
    } else {
        CHECK(JS_IsException(file));
        JSValue exception = JS_GetException(ctx);
        const char *message = JS_ToCString(ctx, exception);
        CHECK(message);
        CHECK(strcmp(message,
                     "TypeError: object handle identity comparison is not supported on this platform") == 0);
        JS_FreeCString(ctx, message);
        JS_FreeValue(ctx, exception);
    }
    CHECK(fcntl(first, F_GETFD) >= 0);
    JS_FreeValue(ctx, ns);

    TJS_FreeRuntime(runtime);
    CHECK_EQ(close(first), 0);
    CHECK_EQ(close(second), 0);
    CHECK_EQ(unlink(filename), 0);
    CHECK_EQ(rmdir(scratch), 0);
}

static void test_file_pipe_io(void) {
    int pipe_fds[2];
    CHECK_EQ(pipe(pipe_fds), 0);

    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue create_args[] = { JS_NewInt32(ctx, pipe_fds[0]) };
    JSValue file = call(ctx, ns, "createFrom", countof(create_args), create_args);
    CHECK(!JS_IsException(file));
    int original_flags = fcntl(pipe_fds[0], F_GETFL);
    CHECK_GE(original_flags, 0);
    uint8_t storage[8] = { 0 };
    JSValue bytes = JS_NewUint8ArrayCopy(ctx, storage, sizeof(storage));
    JSValue pending = call(ctx, file, "read", 1, &bytes);
    CHECK(!JS_IsException(pending));
    CHECK_EQ(JS_PromiseState(ctx, pending), JS_PROMISE_PENDING);
    CHECK_EQ(fcntl(pipe_fds[0], F_GETFL), original_flags);
    CHECK_EQ(write(pipe_fds[1], "pipe", 4), 4);
    JSValue result = await_result_before(runtime, pending, UINT64_C(3000000000));
    int count;
    CHECK_EQ(JS_ToInt32(ctx, &count, result), 0);
    CHECK_EQ(count, 4);
    JS_FreeValue(ctx, result);
    size_t length;
    uint8_t *data = JS_GetUint8Array(ctx, &length, bytes);
    CHECK(data && length == sizeof(storage));
    CHECK_EQ(memcmp(data, "pipe", 4), 0);
    CHECK_EQ(fcntl(pipe_fds[0], F_GETFL), original_flags);

    JSValue writer_fd = JS_NewInt32(ctx, pipe_fds[1]);
    JSValue writer = call(ctx, ns, "createFrom", 1, &writer_fd);
    CHECK(!JS_IsException(writer));
    JSValue payload = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"out", 3);
    result = await_result_before(runtime, call(ctx, writer, "write", 1, &payload),
                                  UINT64_C(3000000000));
    CHECK_EQ(JS_ToInt32(ctx, &count, result), 0);
    CHECK_EQ(count, 3);
    JS_FreeValue(ctx, result);
    CHECK_EQ(read(pipe_fds[0], storage, sizeof(storage)), 3);
    CHECK_EQ(memcmp(storage, "out", 3), 0);
    JS_FreeValue(ctx, payload);
    JS_FreeValue(ctx, writer);
    CHECK_EQ(close(pipe_fds[1]), 0);
    result = await_result_before(runtime, call(ctx, file, "read", 1, &bytes),
                                  UINT64_C(3000000000));
    CHECK(JS_IsNull(result));
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, bytes);
    JS_FreeValue(ctx, file);
    JS_FreeValue(ctx, ns);
    CHECK_EQ(close(pipe_fds[0]), 0);
    TJS_FreeRuntime(runtime);
}

static void test_file_special_and_directory_io(void) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    uv_fs_t req;
    int fd = uv_fs_open(NULL, &req, "/dev/null", O_RDWR, 0, NULL);
    uv_fs_req_cleanup(&req);
    CHECK_GE(fd, 0);
    JSValue descriptor = JS_NewInt32(ctx, fd);
    JSValue file = call(ctx, ns, "createFrom", 1, &descriptor);
    CHECK(!JS_IsException(file));
    JSValue empty = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"", 0);
    JSValue result = await_result_before(runtime, call(ctx, file, "write", 1, &empty),
                                          UINT64_C(3000000000));
    int count;
    CHECK_EQ(JS_ToInt32(ctx, &count, result), 0);
    CHECK_EQ(count, 0);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, empty);
    JSValue bytes = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"a", 1);
    result = await_result_before(runtime, call(ctx, file, "read", 1, &bytes),
                                  UINT64_C(3000000000));
    CHECK(JS_IsNull(result));
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, file);
    close_test_fd(fd);

    fd = uv_fs_open(NULL, &req, ".", O_RDONLY, 0, NULL);
    uv_fs_req_cleanup(&req);
    CHECK_GE(fd, 0);
    descriptor = JS_NewInt32(ctx, fd);
    file = call(ctx, ns, "createFrom", 1, &descriptor);
    CHECK(!JS_IsException(file));
    char byte;
    uv_buf_t buffer = uv_buf_init(&byte, 1);
    int expected = uv_fs_read(NULL, &req, fd, &buffer, 1, -1, NULL);
    uv_fs_req_cleanup(&req);
    JSValue promise = call(ctx, file, "read", 1, &bytes);
    CHECK(!JS_IsException(promise));
    uint64_t deadline = uv_hrtime() + UINT64_C(3000000000);
    while (JS_PromiseState(ctx, promise) == JS_PROMISE_PENDING) {
        CHECK_LT(uv_hrtime(), deadline);
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    result = JS_PromiseResult(ctx, promise);
    if (expected < 0) {
        CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_REJECTED);
        JSValue error_number = JS_GetPropertyStr(ctx, result, "code");
        CHECK_EQ(JS_ToInt32(ctx, &count, error_number), 0);
        CHECK_EQ(count, expected);
        JS_FreeValue(ctx, error_number);
    } else {
        CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_FULFILLED);
    }
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, promise);
    JS_FreeValue(ctx, bytes);
    JS_FreeValue(ctx, file);
    close_test_fd(fd);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);
}
#endif

static void test_file_pipe_pending_teardown(bool writing) {
    uv_file fds[2];
    CHECK_EQ(uv_pipe(fds, 0, 0), 0);
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue descriptor = JS_NewInt32(ctx, fds[writing ? 1 : 0]);
    JSValue file = call(ctx, ns, "createFrom", 1, &descriptor);
    CHECK(!JS_IsException(file));
    size_t length = writing ? 1024 * 1024 : 8;
    uint8_t *storage = js_mallocz(ctx, length);
    CHECK(storage);
    JSValue bytes = JS_NewUint8ArrayCopy(ctx, storage, length);
    js_free(ctx, storage);
    CHECK(!JS_IsException(bytes));
    JSValue promise = call(ctx, file, writing ? "write" : "read", 1, &bytes);
    CHECK(!JS_IsException(promise));
    /* Keep the peer open without consuming or producing data. A large write
     * must encounter pipe backpressure; the read has no way to complete. */
    uint64_t deadline = uv_hrtime() + UINT64_C(50000000);
    do {
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    } while (uv_hrtime() < deadline);
    CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_PENDING);
    JS_FreeValue(ctx, promise);
    JS_FreeValue(ctx, bytes);
    JS_FreeValue(ctx, file);
    JS_FreeValue(ctx, ns);
    uint64_t start = uv_hrtime();
    TJS_FreeRuntime(runtime);
    CHECK_LT(uv_hrtime() - start, UINT64_C(3000000000));
    close_test_fd(fds[0]);
    close_test_fd(fds[1]);
}

static void test_file_cancel_read(bool active) {
    uv_file fds[2], other_fds[2];
#ifdef _WIN32
    CHECK_EQ(uv_pipe(fds, 0, 0), 0);
#else
    char scratch[] = "/tmp/cjs-asyncfs-cancel-XXXXXX";
    CHECK(mkdtemp(scratch));
    char filename[sizeof(scratch) + 8];
    snprintf(filename, sizeof(filename), "%s/fifo", scratch);
    CHECK_EQ(mkfifo(filename, 0600), 0);
    fds[0] = open(filename, O_RDWR);
    CHECK_GE(fds[0], 0);
    fds[1] = dup(fds[0]);
    CHECK_GE(fds[1], 0);
#endif
    CHECK_EQ(uv_pipe(other_fds, 0, 0), 0);
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue descriptor = JS_NewInt32(ctx, fds[0]);
    JSValue file = call(ctx, ns, "createFrom", 1, &descriptor);
    CHECK(!JS_IsException(file));
    descriptor = JS_NewInt32(ctx, other_fds[0]);
    JSValue other = call(ctx, ns, "createFrom", 1, &descriptor);
    CHECK(!JS_IsException(other));
    descriptor = JS_NewInt32(ctx, fds[1]);
    JSValue writer = call(ctx, ns, "createFrom", 1, &descriptor);
    CHECK(!JS_IsException(writer));
    JSValue bytes = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"!", 1);
    JSValue other_bytes = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"?", 1);
    JSValue pending = call(ctx, file, "read", 1, &bytes);
    JSValue other_pending = call(ctx, other, "read", 1, &other_bytes);
    CHECK(!JS_IsException(pending));
    CHECK(!JS_IsException(other_pending));
    if (active) uv_sleep(50);
    CHECK_EQ(JS_PromiseState(ctx, pending), JS_PROMISE_PENDING);
    JSValue result = call(ctx, file, "cancelRead", 0, NULL);
    CHECK(!JS_IsException(result));
    JS_FreeValue(ctx, result);
    result = call(ctx, file, "cancelRead", 0, NULL);
    CHECK(!JS_IsException(result));
    JS_FreeValue(ctx, result);
    result = call(ctx, file, "close", 0, NULL);
    CHECK(JS_IsException(result));
    JSValue error = JS_GetException(ctx);
    JSValue code = JS_GetPropertyStr(ctx, error, "code");
    int actual;
    CHECK_EQ(JS_ToInt32(ctx, &actual, code), 0);
    CHECK_EQ(actual, UV_EBUSY);
    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, error);
    assert_rejection_before(runtime, pending, UV_ECANCELED);
    size_t length;
    uint8_t *data = JS_GetUint8Array(ctx, &length, bytes);
    CHECK(data && length == 1);
    CHECK_EQ(data[0], '!');
    CHECK_EQ(JS_PromiseState(ctx, other_pending), JS_PROMISE_PENDING);

    JSValue write_pending = call(ctx, writer, "write", 1, &other_bytes);
    result = call(ctx, writer, "cancelRead", 0, NULL);
    CHECK(!JS_IsException(result));
    JS_FreeValue(ctx, result);
    result = await_result_before(runtime, write_pending, UINT64_C(3000000000));
    CHECK_EQ(JS_ToInt32(ctx, &actual, result), 0);
    CHECK_EQ(actual, 1);
    JS_FreeValue(ctx, result);
    result = await_result_before(runtime, call(ctx, file, "read", 1, &bytes),
                                  UINT64_C(3000000000));
    CHECK_EQ(JS_ToInt32(ctx, &actual, result), 0);
    CHECK_EQ(actual, 1);
    JS_FreeValue(ctx, result);
    data = JS_GetUint8Array(ctx, &length, bytes);
    CHECK(data && length == 1);
    CHECK_EQ(data[0], '?');

    result = call(ctx, file, "fileno", 0, NULL);
    int owned_fd;
    CHECK_EQ(JS_ToInt32(ctx, &owned_fd, result), 0);
    JS_FreeValue(ctx, result);
    pending = call(ctx, file, "read", 1, &bytes);
    CHECK(!JS_IsException(pending));
    result = call(ctx, file, "cancelRead", 0, NULL);
    CHECK(!JS_IsException(result));
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, file);
    JS_RunGC(runtime->rt);
    uv_fs_t req;
    CHECK_EQ(uv_fs_fstat(NULL, &req, owned_fd, NULL), 0);
    uv_fs_req_cleanup(&req);
    assert_rejection_before(runtime, pending, UV_ECANCELED);
    CHECK_EQ(uv_fs_fstat(NULL, &req, owned_fd, NULL), UV_EBADF);
    uv_fs_req_cleanup(&req);

    result = call(ctx, other, "cancelRead", 0, NULL);
    CHECK(!JS_IsException(result));
    JS_FreeValue(ctx, result);
    assert_rejection_before(runtime, other_pending, UV_ECANCELED);
    result = await_result_before(runtime, call(ctx, other, "close", 0, NULL),
                                  UINT64_C(3000000000));
    JS_FreeValue(ctx, result);
    result = await_result_before(runtime, call(ctx, writer, "close", 0, NULL),
                                  UINT64_C(3000000000));
    JS_FreeValue(ctx, result);
    CHECK(list_empty(&runtime->asyncfs_requests));
    JS_FreeValue(ctx, bytes);
    JS_FreeValue(ctx, other_bytes);
    JS_FreeValue(ctx, other);
    JS_FreeValue(ctx, writer);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);
    close_test_fd(fds[0]);
    close_test_fd(fds[1]);
    close_test_fd(other_fds[0]);
    close_test_fd(other_fds[1]);
#ifndef _WIN32
    CHECK_EQ(unlink(filename), 0);
    CHECK_EQ(rmdir(scratch), 0);
#endif
}

static void test_file_cancel_queued_read(void) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    uv_fs_t req;
    int fd = uv_fs_mkstemp(NULL, &req, "asyncfs-cancel-read-XXXXXX", NULL);
    CHECK_GE(fd, 0);
    char *filename = js_strdup(ctx, req.path);
    CHECK(filename);
    uv_fs_req_cleanup(&req);
    uv_buf_t buffer = uv_buf_init("data", 4);
    CHECK_EQ(uv_fs_write(NULL, &req, fd, &buffer, 1, 0, NULL), 4);
    uv_fs_req_cleanup(&req);
    JSValue options = JS_NewObject(ctx);
    CHECK_EQ(JS_SetPropertyStr(ctx, options, "closeOnClose",
                               ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED
                                   ? JS_TRUE : JS_FALSE), 1);
    JSValue create_args[] = { JS_NewInt32(ctx, fd), JS_UNDEFINED, options };
    JSValue file = call(ctx, ns, "createFrom", countof(create_args), create_args);
    JSValue other = call(ctx, ns, "createFrom", countof(create_args), create_args);
    JS_FreeValue(ctx, options);
    CHECK(!JS_IsException(file));
    CHECK(!JS_IsException(other));

    uv_sem_t started, release;
    CHECK_EQ(uv_sem_init(&started, 0), 0);
    CHECK_EQ(uv_sem_init(&release, 0), 0);
    Blocker blockers[4];
    unsigned completed = 0;
    for (size_t index = 0; index < countof(blockers); index++) {
        blockers[index].started = &started;
        blockers[index].release = &release;
        blockers[index].completed = &completed;
        blockers[index].req.data = &blockers[index];
        CHECK_EQ(uv_queue_work(&runtime->loop, &blockers[index].req,
                               block_work, after_block), 0);
    }
    for (size_t index = 0; index < countof(blockers); index++) uv_sem_wait(&started);
    JSValue bytes = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"!", 1);
    JSValue other_bytes = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"?", 1);
    JSValue read_args[] = { bytes, JS_NewInt32(ctx, 0) };
    JSValue pending = call(ctx, file, "read", countof(read_args), read_args);
    read_args[0] = other_bytes;
    JSValue other_pending = call(ctx, other, "read", countof(read_args), read_args);
    JSValue write_args[] = { other_bytes, JS_NewInt32(ctx, 4) };
    JSValue writing = call(ctx, file, "write", countof(write_args), write_args);
    JSValue stat = call(ctx, file, "stat", 0, NULL);
    JSValue times[] = { JS_NewInt32(ctx, 42), JS_NewInt32(ctx, 0),
                        JS_NewInt32(ctx, 43), JS_NewInt32(ctx, 0) };
    JSValue utime = call(ctx, file, "utimeNs", countof(times), times);
    JSValue result = call(ctx, file, "cancelRead", 0, NULL);
    CHECK(!JS_IsException(result));
    JS_FreeValue(ctx, result);
    for (size_t index = 0; index < countof(blockers); index++) uv_sem_post(&release);
    assert_rejection_before(runtime, pending, UV_ECANCELED);
    result = await_result_before(runtime, other_pending, UINT64_C(3000000000));
    int actual;
    CHECK_EQ(JS_ToInt32(ctx, &actual, result), 0);
    CHECK_EQ(actual, 1);
    JS_FreeValue(ctx, result);
    result = await_result_before(runtime, writing, UINT64_C(3000000000));
    CHECK_EQ(JS_ToInt32(ctx, &actual, result), 0);
    CHECK_EQ(actual, 1);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, await_result_before(runtime, stat, UINT64_C(3000000000)));
    JS_FreeValue(ctx, await_result_before(runtime, utime, UINT64_C(3000000000)));
    size_t length;
    uint8_t *data = JS_GetUint8Array(ctx, &length, bytes);
    CHECK(data && length == 1);
    CHECK_EQ(data[0], '!');
    data = JS_GetUint8Array(ctx, &length, other_bytes);
    CHECK(data && length == 1);
    CHECK_EQ(data[0], 'd');
    result = call(ctx, other, "detach", 0, NULL);
    int other_fd;
    CHECK_EQ(JS_ToInt32(ctx, &other_fd, result), 0);
    JS_FreeValue(ctx, result);
    if (!ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED) close_test_fd(other_fd);
    JS_FreeValue(ctx, await_result_before(runtime, call(ctx, file, "close", 0, NULL),
                                          UINT64_C(3000000000)));
    JS_FreeValue(ctx, file);
    JS_FreeValue(ctx, other);
    JS_FreeValue(ctx, bytes);
    JS_FreeValue(ctx, other_bytes);
    JS_FreeValue(ctx, ns);
    if (!ASYNCFS_TEST_CLOSE_ON_CLOSE_SUPPORTED) close_test_fd(fd);
    CHECK_EQ(uv_fs_unlink(NULL, &req, filename, NULL), 0);
    uv_fs_req_cleanup(&req);
    js_free(ctx, filename);
    TJS_FreeRuntime(runtime);
    CHECK_EQ(completed, countof(blockers));
    uv_sem_destroy(&started);
    uv_sem_destroy(&release);
}

#ifndef _WIN32
typedef struct {
    const char *path;
    uv_sem_t opened;
    uv_sem_t release;
    uv_sem_t closed;
    const char *payload;
} FifoWriter;

static void fifo_writer(void *opaque) {
    FifoWriter *writer = opaque;
    int fd = open(writer->path, O_WRONLY);
    CHECK_GE(fd, 0);
    uv_sem_post(&writer->opened);
    uv_sem_wait(&writer->release);
    if (writer->payload) {
        size_t length = strlen(writer->payload);
        CHECK_EQ(write(fd, writer->payload, length), (ssize_t) length);
    }
    CHECK_EQ(close(fd), 0);
    uv_sem_post(&writer->closed);
}

static void fifo_init(const char *filename, FifoWriter *writer,
                      uv_thread_t *thread, const char *payload) {
    writer->path = filename;
    writer->payload = payload;
    CHECK_EQ(uv_sem_init(&writer->opened, 0), 0);
    CHECK_EQ(uv_sem_init(&writer->release, 0), 0);
    CHECK_EQ(uv_sem_init(&writer->closed, 0), 0);
    CHECK_EQ(uv_thread_create(thread, fifo_writer, writer), 0);
}

#ifdef __linux__
static void fifo_empty_writer(void *opaque) {
    FifoWriter *writer = opaque;
    int fd = open(writer->path, O_WRONLY);
    CHECK_GE(fd, 0);
    uv_sem_post(&writer->opened);
    CHECK_EQ(close(fd), 0);
    uv_sem_post(&writer->closed);
}

static void fifo_init_empty(const char *filename, FifoWriter *writer,
                            uv_thread_t *thread) {
    writer->path = filename;
    writer->payload = NULL;
    CHECK_EQ(uv_sem_init(&writer->opened, 0), 0);
    CHECK_EQ(uv_sem_init(&writer->release, 0), 0);
    CHECK_EQ(uv_sem_init(&writer->closed, 0), 0);
    CHECK_EQ(uv_thread_create(thread, fifo_empty_writer, writer), 0);
}
#endif

static void fifo_destroy(FifoWriter *writer, uv_thread_t *thread) {
    CHECK_EQ(uv_thread_join(thread), 0);
    uv_sem_destroy(&writer->opened);
    uv_sem_destroy(&writer->release);
    uv_sem_destroy(&writer->closed);
}

static void test_readfile_fifo_no_writer(void) {
    char scratch[] = "/tmp/cjs-asyncfs-XXXXXX";
    CHECK(mkdtemp(scratch));
    char filename[sizeof(scratch) + 8];
    snprintf(filename, sizeof(filename), "%s/fifo", scratch);
    CHECK_EQ(mkfifo(filename, 0600), 0);

    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue path = JS_NewString(ctx, filename);
    JSValue promise = call(ctx, ns, "readFile", 1, &path);
    CHECK(!JS_IsException(promise));
    for (int i = 0; i < 5; i++) {
        uv_sleep(20);
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
    }
    CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_PENDING);
    JS_FreeValue(ctx, promise);
    JS_FreeValue(ctx, path);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);

    CHECK_EQ(unlink(filename), 0);
    CHECK_EQ(rmdir(scratch), 0);
}

#ifdef __linux__
static void test_readfile_fifo_empty_writer(void) {
    char scratch[] = "/tmp/cjs-asyncfs-XXXXXX";
    CHECK(mkdtemp(scratch));
    char filename[sizeof(scratch) + 8];
    snprintf(filename, sizeof(filename), "%s/fifo", scratch);
    CHECK_EQ(mkfifo(filename, 0600), 0);

    FifoWriter writer;
    uv_thread_t thread;
    fifo_init_empty(filename, &writer, &thread);

    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue path = JS_NewString(ctx, filename);
    JSValue promise = call(ctx, ns, "readFile", 1, &path);
    CHECK(!JS_IsException(promise));
    JSValue result = await_result_before(runtime, promise, UINT64_C(3000000000));
    size_t length = 0;
    uint8_t *bytes = JS_GetUint8Array(ctx, &length, result);
    CHECK(bytes || length == 0);
    CHECK_EQ(length, 0);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, path);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);
    fifo_destroy(&writer, &thread);

    CHECK_EQ(unlink(filename), 0);
    CHECK_EQ(rmdir(scratch), 0);
}
#endif

static void test_readfile_fifo_data_eof(void) {
    char scratch[] = "/tmp/cjs-asyncfs-XXXXXX";
    CHECK(mkdtemp(scratch));
    char filename[sizeof(scratch) + 8];
    snprintf(filename, sizeof(filename), "%s/fifo", scratch);
    CHECK_EQ(mkfifo(filename, 0600), 0);

    FifoWriter writer;
    uv_thread_t thread;
    fifo_init(filename, &writer, &thread, "fifo-data");

    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue path = JS_NewString(ctx, filename);
    JSValue promise = call(ctx, ns, "readFile", 1, &path);
    CHECK(!JS_IsException(promise));
    uv_sem_wait(&writer.opened);
    uv_sleep(50);
    CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_PENDING);
    uv_sem_post(&writer.release);
    JSValue result = await_result(runtime, promise);
    size_t length;
    uint8_t *bytes = JS_GetUint8Array(ctx, &length, result);
    CHECK(bytes);
    CHECK_EQ(length, sizeof("fifo-data") - 1);
    CHECK_EQ(memcmp(bytes, "fifo-data", length), 0);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, path);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);
    fifo_destroy(&writer, &thread);

    CHECK_EQ(unlink(filename), 0);
    CHECK_EQ(rmdir(scratch), 0);
}

static void test_readfile_fifo_running_teardown(void) {
    char scratch[] = "/tmp/cjs-asyncfs-XXXXXX";
    CHECK(mkdtemp(scratch));
    char filename[sizeof(scratch) + 8];
    snprintf(filename, sizeof(filename), "%s/fifo", scratch);
    CHECK_EQ(mkfifo(filename, 0600), 0);

    FifoWriter writer;
    uv_thread_t thread;
    fifo_init(filename, &writer, &thread, NULL);

    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue path = JS_NewString(ctx, filename);
    JSValue promise = call(ctx, ns, "readFile", 1, &path);
    CHECK(!JS_IsException(promise));
    /* The writer can open only after the worker has opened the FIFO. Keeping
     * it open prevents natural EOF; the readFile work callback has definitely
     * started and is executing rather than remaining queued when canceled. */
    uv_sem_wait(&writer.opened);
    CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_PENDING);
    JS_FreeValue(ctx, promise);
    JS_FreeValue(ctx, path);
    JS_FreeValue(ctx, ns);

    runtime->freeing = true;
    tjs__mod_asyncfs_cleanup_runtime(runtime);
    TJS_FreeRuntime(runtime);

    /* The external writer is deliberately released only after the runtime
     * has drained the running work request. */
    uv_sem_post(&writer.release);
    fifo_destroy(&writer, &thread);

    CHECK_EQ(unlink(filename), 0);
    CHECK_EQ(rmdir(scratch), 0);
}

static void test_readfile_fifo_queued_teardown(void) {
    char scratch[] = "/tmp/cjs-asyncfs-XXXXXX";
    CHECK(mkdtemp(scratch));
    char filename[sizeof(scratch) + 8];
    snprintf(filename, sizeof(filename), "%s/fifo", scratch);
    CHECK_EQ(mkfifo(filename, 0600), 0);

    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);

    uv_sem_t started, release;
    CHECK_EQ(uv_sem_init(&started, 0), 0);
    CHECK_EQ(uv_sem_init(&release, 0), 0);
    Blocker blockers[4];
    unsigned completed = 0;
    for (size_t i = 0; i < countof(blockers); i++) {
        blockers[i].started = &started;
        blockers[i].release = &release;
        blockers[i].completed = &completed;
        blockers[i].req.data = &blockers[i];
        CHECK_EQ(uv_queue_work(&runtime->loop, &blockers[i].req,
                               block_work, after_block), 0);
    }
    for (size_t i = 0; i < countof(blockers); i++) uv_sem_wait(&started);

    JSValue path = JS_NewString(ctx, filename);
    JSValue promise = call(ctx, ns, "readFile", 1, &path);
    CHECK(!JS_IsException(promise));
    CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_PENDING);
    JS_FreeValue(ctx, promise);
    JS_FreeValue(ctx, path);
    JS_FreeValue(ctx, ns);

    tjs__mod_asyncfs_cleanup_runtime(runtime);
    runtime->freeing = true;
    for (size_t i = 0; i < countof(blockers); i++) uv_sem_post(&release);
    while (completed != countof(blockers))
        uv_run(&runtime->loop, UV_RUN_ONCE);
    TJS_FreeRuntime(runtime);
    uv_sem_destroy(&started);
    uv_sem_destroy(&release);

    CHECK_EQ(unlink(filename), 0);
    CHECK_EQ(rmdir(scratch), 0);
}

#else
static void test_readfile_named_pipe_is_rejected(void) {
    char pipe_path[128];
    snprintf(pipe_path, sizeof(pipe_path), "\\\\.\\pipe\\cjs-asyncfs-%lu",
             (unsigned long)GetCurrentProcessId());
    HANDLE server = CreateNamedPipeA(pipe_path, PIPE_ACCESS_INBOUND,
                                     PIPE_TYPE_BYTE | PIPE_WAIT, 1,
                                     4096, 4096, 0, NULL);
    CHECK(server != INVALID_HANDLE_VALUE);

    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue path = JS_NewString(ctx, pipe_path);
    JSValue promise = call(ctx, ns, "readFile", 1, &path);
    CHECK(!JS_IsException(promise));

    uint64_t deadline = uv_hrtime() + UINT64_C(3000000000);
    while (JS_PromiseState(ctx, promise) == JS_PROMISE_PENDING) {
        CHECK_LT(uv_hrtime(), deadline);
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_REJECTED);
    JS_FreeValue(ctx, JS_PromiseResult(ctx, promise));
    JS_FreeValue(ctx, promise);
    JS_FreeValue(ctx, path);
    JS_FreeValue(ctx, ns);
    TJS_FreeRuntime(runtime);
    CHECK(CloseHandle(server));
}
#endif

#if defined(__linux__)
static void teardown_timeout(int signal_number) {
    (void)signal_number;
    _exit(124);
}

static void test_readfile_special_teardown(void) {
    /* A pty slave is a character device whose canonical read blocks until
     * input arrives. Keep the master open while readFile is pending so the
     * worker reaches the read/poll path deterministically. */
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK);
    CHECK_GE(master, 0);
    CHECK_EQ(grantpt(master), 0);
    CHECK_EQ(unlockpt(master), 0);
    char slave[PATH_MAX];
    CHECK_EQ(ptsname_r(master, slave, sizeof(slave)), 0);

    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = runtime->main_ctx;
    JSValue ns = module(runtime);
    JSValue path = JS_NewString(ctx, slave);
    JSValue promise = call(ctx, ns, "readFile", 1, &path);
    CHECK(!JS_IsException(promise));
    uint64_t pending_deadline = uv_hrtime() + UINT64_C(1000000000);
    while (JS_PromiseState(ctx, promise) == JS_PROMISE_PENDING &&
           uv_hrtime() < pending_deadline) {
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    CHECK_EQ(JS_PromiseState(ctx, promise), JS_PROMISE_PENDING);
    JS_FreeValue(ctx, promise);
    JS_FreeValue(ctx, path);
    JS_FreeValue(ctx, ns);

    struct sigaction timeout_action = { 0 };
    struct sigaction previous_action = { 0 };
    timeout_action.sa_handler = teardown_timeout;
    sigemptyset(&timeout_action.sa_mask);
    CHECK_EQ(sigaction(SIGALRM, &timeout_action, &previous_action), 0);
    alarm(5);
    runtime->freeing = true;
    tjs__mod_asyncfs_cleanup_runtime(runtime);
    TJS_FreeRuntime(runtime);
    alarm(0);
    CHECK_EQ(sigaction(SIGALRM, &previous_action, NULL), 0);
    CHECK_EQ(close(master), 0);
}
#endif

int main(void) {
    CHECK_EQ(uv_os_setenv("UV_THREADPOOL_SIZE", "4"), 0);
    test_promise_reentry();
    test_utime_precision_and_arguments();
    test_utime_queued_teardown(false);
    test_utime_queued_teardown(true);
    test_file_detach();
    test_file_open_sync();
    test_file_pipe_pending_teardown(false);
    test_file_pipe_pending_teardown(true);
    test_file_cancel_read(false);
    test_file_cancel_read(true);
    test_file_cancel_queued_read();
#ifndef _WIN32
    test_open_nonblocking_fifo_option();
    test_close_on_close_reused_same_inode();
    test_file_pipe_io();
    test_file_special_and_directory_io();
#endif
    test_directory_close_sync();
    test_directory_teardown(false);
    test_directory_teardown(true);
#ifndef _WIN32
    test_readfile_fifo_no_writer();
#ifdef __linux__
    test_readfile_fifo_empty_writer();
#endif
    test_readfile_fifo_data_eof();
    test_readfile_fifo_running_teardown();
    test_readfile_fifo_queued_teardown();
#if defined(__linux__)
    test_readfile_special_teardown();
#endif
#else
    test_readfile_named_pipe_is_rejected();
#endif
    return 0;
}
