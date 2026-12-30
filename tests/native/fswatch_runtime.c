#include "private.h"
#include <uv/embedder.h>

#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

typedef struct {
    TJSRuntime *runtime;
    uv_fs_event_t *handle;
    unsigned events;
    unsigned errors;
    unsigned released;
    bool detailed;
    int expected_details;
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
    (void)this_val;
    (void)magic;
    WatchProbe *probe = opaque;
    CHECK(!probe->runtime->freeing);
    CHECK_EQ(argc, probe->detailed ? 3 : 2);
    CHECK(JS_IsNull(argv[0]));
    CHECK(JS_IsString(argv[1]));
    if (probe->detailed) {
        int32_t details;
        CHECK_EQ(JS_ToInt32(ctx, &details, argv[2]), 0);
        CHECK_EQ(details, probe->expected_details);
    }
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
        JS_NewCClosure(ctx, on_event, "watch_event", release_callback,
                        probe->detailed ? 3 : 2, 0, probe),
        JS_FALSE,
        JS_NewCClosure(ctx, on_error, "watch_error", release_callback, 1, 0, probe),
        JS_NewBool(ctx, probe->detailed),
    };
    for (unsigned index = 0; index < countof(arguments); index++)
        CHECK(!JS_IsException(arguments[index]));
    JSValue watcher = JS_Call(ctx, watch, module,
                              probe->detailed ? countof(arguments) : countof(arguments) - 1,
                              arguments);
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

static void test_error_reentry_and_refs(bool detailed) {
    WatchProbe probe = { .runtime = TJS_NewRuntime(), .detailed = detailed };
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
    int events = UV_RENAME;
#ifdef __linux__
    if (detailed) {
        probe.expected_details = UV_FS_EVENT_DETAIL_CREATE;
        events |= UV_FS_EVENT_DETAIL_CREATE;
    }
#endif
    handle->cb(handle, NULL, events, 0);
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

#ifdef __linux__
typedef struct {
    char name[64];
    int events;
} RecordedWatchEvent;

typedef struct DetailedWatchProbe {
    uv_fs_event_t handle;
    RecordedWatchEvent events[64];
    unsigned count;
    bool detailed;
    bool closed;
    struct DetailedWatchProbe *close_target;
} DetailedWatchProbe;

static void detailed_watch_closed(uv_handle_t *handle) {
    DetailedWatchProbe *probe = handle->data;
    probe->closed = true;
}

static void record_watch_event(uv_fs_event_t *handle, const char *filename,
                                int events, int status) {
    DetailedWatchProbe *probe = handle->data;
    CHECK_EQ(status, 0);
    CHECK_NOT_NULL(filename);
    CHECK_NE(events & (UV_RENAME | UV_CHANGE), 0);
    if (!probe->detailed) CHECK_EQ(events & ~(UV_RENAME | UV_CHANGE), 0);
    CHECK_LT(probe->count, countof(probe->events));
    RecordedWatchEvent *record = &probe->events[probe->count++];
    CHECK_LT(strlen(filename), sizeof(record->name));
    strcpy(record->name, filename);
    record->events = events;
    if (probe->close_target && strcmp(filename, "close-trigger") == 0) {
        DetailedWatchProbe *target = probe->close_target;
        probe->close_target = NULL;
        uv_close((uv_handle_t *)&target->handle, detailed_watch_closed);
    }
}

static int recorded_event_index(const DetailedWatchProbe *probe,
                                 const char *filename, int required) {
    for (unsigned index = 0; index < probe->count; index++) {
        const RecordedWatchEvent *record = &probe->events[index];
        if (strcmp(record->name, filename) == 0 &&
            (record->events & required) == required) return (int)index;
    }
    return -1;
}

static void drain_watch_barrier(uv_loop_t *loop, DetailedWatchProbe *first,
                                 DetailedWatchProbe *second, const char *barrier) {
    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    while (uv_hrtime() < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
        if (recorded_event_index(first, barrier, UV_CHANGE) >= 0 &&
            (!second || recorded_event_index(second, barrier, UV_CHANGE) >= 0)) return;
        uv_sleep(1);
    }
    CHECK_GE(recorded_event_index(first, barrier, UV_CHANGE), 0);
    if (second) CHECK_GE(recorded_event_index(second, barrier, UV_CHANGE), 0);
}

static void watch_fixture_path(char path[512], const char *root, const char *name) {
    int length = snprintf(path, 512, "%s/%s", root, name);
    CHECK_GT(length, 0);
    CHECK_LT(length, 512);
}

static void create_watch_fixture_file(const char *root, const char *name) {
    char path[512];
    watch_fixture_path(path, root, name);
    int descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK_GE(descriptor, 0);
    CHECK_EQ(write(descriptor, "x", 1), 1);
    CHECK_EQ(close(descriptor), 0);
}

static void remove_watch_fixture_file(const char *root, const char *name) {
    char path[512];
    watch_fixture_path(path, root, name);
    CHECK_EQ(unlink(path), 0);
}

static void assert_transient_history(const DetailedWatchProbe *probe, const char *name) {
    int created = recorded_event_index(probe, name, UV_FS_EVENT_DETAIL_CREATE);
    int modified = recorded_event_index(probe, name, UV_FS_EVENT_DETAIL_MODIFY);
    int removed = recorded_event_index(probe, name, UV_FS_EVENT_DETAIL_REMOVE);
    CHECK_GE(created, 0);
    CHECK_GT(modified, created);
    CHECK_GT(removed, modified);
}

static void test_linux_event_details(void) {
    char root[] = "/tmp/cno-watch-details-XXXXXX";
    CHECK_NOT_NULL(mkdtemp(root));
    create_watch_fixture_file(root, "recreated");
    create_watch_fixture_file(root, "move-source");
    uv_loop_t loop;
    CHECK_EQ(uv_loop_init(&loop), 0);
    DetailedWatchProbe detailed = { .detailed = true };
    DetailedWatchProbe legacy = { 0 };
    CHECK_EQ(uv_fs_event_init(&loop, &detailed.handle), 0);
    CHECK_EQ(uv_fs_event_init(&loop, &legacy.handle), 0);
    detailed.handle.data = &detailed;
    legacy.handle.data = &legacy;
    CHECK_EQ(uv_fs_event_start_detailed(&detailed.handle, record_watch_event, root, 0), 0);
    CHECK_EQ(uv_fs_event_start(&legacy.handle, record_watch_event, root, 0), 0);

    create_watch_fixture_file(root, "transient");
    remove_watch_fixture_file(root, "transient");
    remove_watch_fixture_file(root, "recreated");
    create_watch_fixture_file(root, "recreated");
    char source[512], destination[512];
    watch_fixture_path(source, root, "move-source");
    watch_fixture_path(destination, root, "move-destination");
    CHECK_EQ(rename(source, destination), 0);
    watch_fixture_path(source, root, "directory");
    CHECK_EQ(mkdir(source, 0700), 0);
    CHECK_EQ(rmdir(source), 0);
    CHECK_EQ(chmod(root, 0750), 0);
    create_watch_fixture_file(root, "first-barrier");
    drain_watch_barrier(&loop, &detailed, &legacy, "first-barrier");
    assert_transient_history(&detailed, "transient");
    int removed = recorded_event_index(&detailed, "recreated", UV_FS_EVENT_DETAIL_REMOVE);
    CHECK_GE(removed, 0);
    CHECK_GT(recorded_event_index(&detailed, "recreated", UV_FS_EVENT_DETAIL_CREATE), removed);
    CHECK_GE(recorded_event_index(&detailed, "move-source", UV_FS_EVENT_DETAIL_MOVE_FROM), 0);
    CHECK_GE(recorded_event_index(&detailed, "move-destination", UV_FS_EVENT_DETAIL_MOVE_TO), 0);
    CHECK_GE(recorded_event_index(&detailed, "directory",
                                  UV_FS_EVENT_DETAIL_CREATE | UV_FS_EVENT_DETAIL_DIRECTORY), 0);
    CHECK_GE(recorded_event_index(&detailed, "directory",
                                  UV_FS_EVENT_DETAIL_REMOVE | UV_FS_EVENT_DETAIL_DIRECTORY), 0);
    CHECK_GE(recorded_event_index(&detailed, strrchr(root, '/') + 1,
                                  UV_FS_EVENT_DETAIL_MODIFY | UV_FS_EVENT_DETAIL_SELF), 0);

    CHECK_EQ(uv_fs_event_stop(&detailed.handle), 0);
    CHECK_EQ(uv_fs_event_start(&detailed.handle, record_watch_event, root, 0), 0);
    detailed.detailed = false;
    detailed.count = legacy.count = 0;
    create_watch_fixture_file(root, "restarted");
    remove_watch_fixture_file(root, "restarted");
    create_watch_fixture_file(root, "restart-barrier");
    drain_watch_barrier(&loop, &detailed, &legacy, "restart-barrier");
    CHECK_GE(recorded_event_index(&detailed, "restarted", UV_RENAME), 0);

    CHECK_EQ(uv_fs_event_stop(&detailed.handle), 0);
    CHECK_EQ(uv_fs_event_start_detailed(&detailed.handle, record_watch_event, root, 0), 0);
    detailed.detailed = true;
    CHECK_EQ(uv_loop_fork(&loop), 0);
    detailed.count = legacy.count = 0;
    create_watch_fixture_file(root, "rearmed");
    remove_watch_fixture_file(root, "rearmed");
    create_watch_fixture_file(root, "rearm-barrier");
    drain_watch_barrier(&loop, &detailed, &legacy, "rearm-barrier");
    assert_transient_history(&detailed, "rearmed");

    CHECK_EQ(uv_fs_event_stop(&detailed.handle), 0);
    CHECK_EQ(uv_fs_event_stop(&legacy.handle), 0);
    CHECK_EQ(uv_fs_event_start_detailed(&detailed.handle, record_watch_event, root, 0), 0);
    CHECK_EQ(uv_fs_event_start(&legacy.handle, record_watch_event, root, 0), 0);
    detailed.count = legacy.count = 0;
    detailed.close_target = &legacy;
    create_watch_fixture_file(root, "close-trigger");
    create_watch_fixture_file(root, "close-barrier");
    drain_watch_barrier(&loop, &detailed, NULL, "close-barrier");
    CHECK_EQ(legacy.count, 0);
    uv_close((uv_handle_t *)&detailed.handle, detailed_watch_closed);
    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    while ((!detailed.closed || !legacy.closed) && uv_hrtime() < deadline) {
        uv_run(&loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    CHECK(detailed.closed);
    CHECK(legacy.closed);
    CHECK_EQ(uv_loop_close(&loop), 0);
    const char *files[] = { "recreated", "move-destination", "first-barrier",
                            "restart-barrier", "rearm-barrier",
                            "close-trigger", "close-barrier" };
    for (unsigned index = 0; index < countof(files); index++)
        remove_watch_fixture_file(root, files[index]);
    CHECK_EQ(rmdir(root), 0);
}
#endif

int main(void) {
    test_error_reentry_and_refs(false);
    test_error_reentry_and_refs(true);
    test_teardown(false);
    test_teardown(true);
#ifdef __linux__
    test_linux_event_details();
#endif
    return 0;
}
