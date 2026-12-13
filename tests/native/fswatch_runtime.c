#include "private.h"

typedef struct {
    TJSRuntime *runtime;
    uv_fs_event_t *handle;
    unsigned events;
    unsigned errors;
    unsigned released;
} WatchProbe;

typedef struct {
    uv_fs_event_t *handle;
    unsigned count;
} EventHandles;

static void inspect_handle(uv_handle_t *handle, void *opaque) {
    EventHandles *handles = opaque;
    if (handle->type == UV_FS_EVENT) {
        handles->handle = (uv_fs_event_t *)handle;
        handles->count++;
    }
}

static EventHandles event_handles(TJSRuntime *runtime) {
    EventHandles handles = { 0 };
    uv_walk(&runtime->loop, inspect_handle, &handles);
    return handles;
}

static void drain_event_handles(TJSRuntime *runtime) {
    for (unsigned tick = 0; tick < 1000; tick++) {
        if (event_handles(runtime).count == 0) return;
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        if (event_handles(runtime).count == 0) return;
        uv_sleep(1);
    }
    CHECK_EQ(event_handles(runtime).count, 0);
}

static JSValue call_method(JSContext *ctx, JSValue target, const char *name) {
    JSValue method = JS_GetPropertyStr(ctx, target, name);
    CHECK(JS_IsFunction(ctx, method));
    JSValue result = JS_Call(ctx, method, target, 0, NULL);
    CHECK(!JS_IsException(result));
    JS_FreeValue(ctx, method);
    return result;
}

static void release_callback(void *opaque) {
    WatchProbe *probe = opaque;
    probe->released++;
}

static JSValue on_event(JSContext *ctx, JSValueConst this_val, int argc,
                        JSValueConst *argv, int magic, void *opaque) {
    (void)ctx;
    (void)this_val;
    (void)magic;
    WatchProbe *probe = opaque;
    CHECK(!probe->runtime->freeing);
    CHECK_EQ(argc, 2);
    CHECK(JS_IsNull(argv[0]));
    CHECK(JS_IsString(argv[1]));
    probe->events++;
    return JS_UNDEFINED;
}

static JSValue on_error(JSContext *ctx, JSValueConst this_val, int argc,
                        JSValueConst *argv, int magic, void *opaque) {
    (void)this_val;
    (void)magic;
    WatchProbe *probe = opaque;
    CHECK(!probe->runtime->freeing);
    CHECK_EQ(argc, 1);
    JSValue code = JS_GetPropertyStr(ctx, argv[0], "code");
    int32_t error_code;
    CHECK_EQ(JS_ToInt32(ctx, &error_code, code), 0);
    CHECK_EQ(error_code, UV_ENOENT);
    JS_FreeValue(ctx, code);
    CHECK_EQ(++probe->errors, 1);
    CHECK_EQ(probe->released, 1);

    JSValue global = JS_GetGlobalObject(ctx);
    JSValue watcher = JS_GetPropertyStr(ctx, global, "watcher");
    CHECK(JS_IsObject(watcher));
    JSValue result = call_method(ctx, watcher, "close");
    CHECK(JS_IsUndefined(result));
    JS_FreeValue(ctx, result);
    result = call_method(ctx, watcher, "close");
    JS_FreeValue(ctx, result);
    result = call_method(ctx, watcher, "ref");
    CHECK(JS_IsSameValue(ctx, result, watcher));
    JS_FreeValue(ctx, result);
    result = call_method(ctx, watcher, "unref");
    CHECK(JS_IsSameValue(ctx, result, watcher));
    JS_FreeValue(ctx, result);
    CHECK_GE(JS_SetPropertyStr(ctx, global, "watcher", JS_UNDEFINED), 0);
    JS_FreeValue(ctx, watcher);
    JS_FreeValue(ctx, global);

    uv_fs_event_t *handle = probe->handle;
    CHECK(uv_is_closing((uv_handle_t *)handle));
    handle->cb(handle, NULL, UV_CHANGE, 0);
    handle->cb(handle, NULL, 0, UV_ENOENT);
    CHECK_EQ(probe->events, 1);
    CHECK_EQ(probe->errors, 1);
    probe->handle = NULL;
    drain_event_handles(probe->runtime);
    JS_RunGC(probe->runtime->rt);
    CHECK_EQ(event_handles(probe->runtime).count, 0);
    CHECK_EQ(probe->released, 1);
    return JS_UNDEFINED;
}

static void create_watcher(WatchProbe *probe) {
    JSContext *ctx = probe->runtime->main_ctx;
    JSValue module = JS_NewObject(ctx);
    CHECK(!JS_IsException(module));
    tjs__mod_fswatch_init(ctx, module);
    CHECK(!JS_HasException(ctx));
    JSValue watch = JS_GetPropertyStr(ctx, module, "watch");
    CHECK(JS_IsFunction(ctx, watch));
    JSValue arguments[] = {
        JS_NewString(ctx, "."),
        JS_NewCClosure(ctx, on_event, "watch_event", release_callback, 2, 0, probe),
        JS_FALSE,
        JS_NewCClosure(ctx, on_error, "watch_error", release_callback, 1, 0, probe),
    };
    for (unsigned index = 0; index < countof(arguments); index++)
        CHECK(!JS_IsException(arguments[index]));
    JSValue watcher = JS_Call(ctx, watch, module, countof(arguments), arguments);
    CHECK(!JS_IsException(watcher));
    for (unsigned index = 0; index < countof(arguments); index++)
        JS_FreeValue(ctx, arguments[index]);
    JS_FreeValue(ctx, watch);
    JS_FreeValue(ctx, module);
    JSValue global = JS_GetGlobalObject(ctx);
    CHECK_GE(JS_SetPropertyStr(ctx, global, "watcher", watcher), 0);
    JS_FreeValue(ctx, global);
    EventHandles handles = event_handles(probe->runtime);
    CHECK_EQ(handles.count, 1);
    probe->handle = handles.handle;
    CHECK_EQ(probe->released, 0);
}

static void test_error_reentry_and_refs(void) {
    WatchProbe probe = { .runtime = TJS_NewRuntime() };
    CHECK(probe.runtime);
    create_watcher(&probe);
    JSContext *ctx = probe.runtime->main_ctx;
    JSValue global = JS_GetGlobalObject(ctx);
    JSValue watcher = JS_GetPropertyStr(ctx, global, "watcher");
    CHECK_EQ(uv_has_ref((uv_handle_t *)probe.handle), 1);
    JSValue result = call_method(ctx, watcher, "unref");
    CHECK(JS_IsSameValue(ctx, result, watcher));
    CHECK_EQ(uv_has_ref((uv_handle_t *)probe.handle), 0);
    JS_FreeValue(ctx, result);
    result = call_method(ctx, watcher, "ref");
    CHECK(JS_IsSameValue(ctx, result, watcher));
    CHECK_EQ(uv_has_ref((uv_handle_t *)probe.handle), 1);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, watcher);
    JS_FreeValue(ctx, global);

    uv_fs_event_t *handle = probe.handle;
    handle->cb(handle, NULL, UV_RENAME, 0);
    CHECK_EQ(probe.events, 1);
    handle->cb(handle, NULL, 0, UV_ENOENT);
    CHECK_EQ(probe.errors, 1);
    CHECK_EQ(probe.released, 2);
    CHECK_NULL(probe.handle);
    CHECK(!JS_HasException(ctx));
    JS_RunGC(probe.runtime->rt);
    TJS_FreeRuntime(probe.runtime);
    CHECK_EQ(probe.released, 2);
}

static void test_teardown(bool inject_error) {
    WatchProbe probe = { .runtime = TJS_NewRuntime() };
    CHECK(probe.runtime);
    create_watcher(&probe);
    if (inject_error) {
        probe.runtime->freeing = true;
        uv_fs_event_t *handle = probe.handle;
        handle->cb(handle, NULL, 0, UV_ENOENT);
        probe.handle = NULL;
        drain_event_handles(probe.runtime);
        CHECK_EQ(probe.released, 2);
    }
    TJS_FreeRuntime(probe.runtime);
    CHECK_EQ(probe.events, 0);
    CHECK_EQ(probe.errors, 0);
    CHECK_EQ(probe.released, 2);
}

int main(void) {
    test_error_reentry_and_refs();
    test_teardown(false);
    test_teardown(true);
    return 0;
}
