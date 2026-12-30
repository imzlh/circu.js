#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "private.h"
#include <uv/embedder.h>

#include <stdio.h>
#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <stdlib.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static thread_local int overflow_read_fd = -1;
static thread_local bool overflow_read_pending;
static thread_local unsigned overflow_reads;

ssize_t read(int descriptor, void *buffer, size_t length) {
    if (descriptor == overflow_read_fd && overflow_read_pending) {
        const struct inotify_event event = { .wd = -1, .mask = IN_Q_OVERFLOW };
        CHECK_GE(length, sizeof(event));
        overflow_read_pending = false;
        overflow_reads++;
        memcpy(buffer, &event, sizeof(event));
        return sizeof(event);
    }
    return (ssize_t)syscall(SYS_read, descriptor, buffer, length);
}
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
    CHECK_EQ(probe->events, probe->detailed ? 2 : 1);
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
    if (detailed) {
        probe.expected_details = UV_FS_EVENT_DETAIL_OVERFLOW;
        handle->cb(handle, NULL, UV_CHANGE | UV_FS_EVENT_DETAIL_OVERFLOW, 0);
        CHECK_EQ(probe.events, 2);
        CHECK(!uv_is_closing((uv_handle_t *)handle));
    }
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

typedef struct OverflowWatchFixture OverflowWatchFixture;

typedef struct {
    uv_fs_event_t handle;
    OverflowWatchFixture *fixture;
    const char *root;
    unsigned overflows;
    bool detailed;
    bool marker_seen;
    bool closed;
} OverflowWatchProbe;

struct OverflowWatchFixture {
    uv_loop_t loop;
    OverflowWatchProbe probes[7];
    const char *marker;
    bool mutate;
};

static void overflow_watch_closed(uv_handle_t *handle) {
    OverflowWatchProbe *probe = handle->data;
    probe->closed = true;
}

static void record_overflow_watch_event(uv_fs_event_t *handle, const char *filename,
                                         int events, int status);

static void start_overflow_watch(OverflowWatchProbe *probe) {
    int result = probe->detailed
        ? uv_fs_event_start_detailed(&probe->handle, record_overflow_watch_event, probe->root, 0)
        : uv_fs_event_start(&probe->handle, record_overflow_watch_event, probe->root, 0);
    CHECK_EQ(result, 0);
}

static void record_overflow_watch_event(uv_fs_event_t *handle, const char *filename,
                                         int events, int status) {
    OverflowWatchProbe *probe = handle->data;
    OverflowWatchFixture *fixture = probe->fixture;
    CHECK_EQ(status, 0);
    if (events & UV_FS_EVENT_DETAIL_OVERFLOW) {
        CHECK(probe->detailed);
        CHECK_NULL(filename);
        CHECK_EQ(events, UV_CHANGE | UV_FS_EVENT_DETAIL_OVERFLOW);
        probe->overflows++;
        if (fixture->mutate && probe == &fixture->probes[0]) {
            fixture->mutate = false;
            uv_close((uv_handle_t *)&fixture->probes[3].handle, overflow_watch_closed);
            CHECK_EQ(uv_fs_event_stop(&fixture->probes[4].handle), 0);
            start_overflow_watch(&fixture->probes[4]);
            start_overflow_watch(&fixture->probes[5]);
            CHECK_EQ(uv_fs_event_init(&fixture->loop, &fixture->probes[6].handle), 0);
            fixture->probes[6].handle.data = &fixture->probes[6];
            start_overflow_watch(&fixture->probes[6]);
        }
        return;
    }
    CHECK_NOT_NULL(filename);
    CHECK_NE(events & (UV_RENAME | UV_CHANGE), 0);
    if (!probe->detailed) CHECK_EQ(events & ~(UV_RENAME | UV_CHANGE), 0);
    if ((events & UV_CHANGE) && strcmp(filename, fixture->marker) == 0)
        probe->marker_seen = true;
}

static void inject_watch_overflow(OverflowWatchFixture *fixture, const char *marker,
                                   const char *const roots[3], unsigned active_count) {
    fixture->marker = marker;
    for (unsigned index = 0; index < countof(fixture->probes); index++)
        fixture->probes[index].marker_seen = false;
    char trigger[64];
    int length = snprintf(trigger, sizeof(trigger), "%s-trigger", marker);
    CHECK_GT(length, 0);
    CHECK_LT((size_t)length, sizeof(trigger));
    create_watch_fixture_file(roots[0], trigger);
    overflow_read_fd = fixture->loop.inotify_fd;
    CHECK_GE(overflow_read_fd, 0);
    overflow_read_pending = true;
    unsigned expected_reads = overflow_reads + 1;
    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    bool complete = false;
    bool markers_created = false;
    while (uv_hrtime() < deadline) {
        uv_run(&fixture->loop, UV_RUN_NOWAIT);
        if (!markers_created && overflow_reads == expected_reads) {
            for (unsigned index = 0; index < 3; index++)
                create_watch_fixture_file(roots[index], marker);
            markers_created = true;
        }
        unsigned observed = 0;
        for (unsigned index = 0; index < countof(fixture->probes); index++)
            if (fixture->probes[index].marker_seen) observed++;
        if (observed == active_count && overflow_reads == expected_reads) {
            complete = true;
            break;
        }
        uv_sleep(1);
    }
    overflow_read_fd = -1;
    overflow_read_pending = false;
    CHECK_EQ(overflow_reads, expected_reads);
    CHECK(complete);
    remove_watch_fixture_file(roots[0], trigger);
}

static void test_linux_overflow_fanout(void) {
    char first_root[] = "/tmp/cno-watch-overflow-first-XXXXXX";
    char second_root[] = "/tmp/cno-watch-overflow-second-XXXXXX";
    char third_root[] = "/tmp/cno-watch-overflow-third-XXXXXX";
    const char *roots[] = { first_root, second_root, third_root };
    CHECK_NOT_NULL(mkdtemp(first_root));
    CHECK_NOT_NULL(mkdtemp(second_root));
    CHECK_NOT_NULL(mkdtemp(third_root));
    OverflowWatchFixture fixture = { 0 };
    CHECK_EQ(uv_loop_init(&fixture.loop), 0);
    for (unsigned index = 0; index < countof(fixture.probes); index++) {
        OverflowWatchProbe *probe = &fixture.probes[index];
        probe->fixture = &fixture;
        probe->root = roots[index == 1 || index == 4 ? 1 : index >= 3 ? 2 : 0];
        probe->detailed = index != 2;
        if (index == 6) continue;
        CHECK_EQ(uv_fs_event_init(&fixture.loop, &probe->handle), 0);
        probe->handle.data = probe;
        if (index < 5) start_overflow_watch(probe);
    }
    inject_watch_overflow(&fixture, "first-marker", roots, 5);
    for (unsigned index = 0; index < 6; index++)
        CHECK_EQ(fixture.probes[index].overflows, index == 2 || index == 5 ? 0 : 1);

    fixture.mutate = true;
    inject_watch_overflow(&fixture, "mutation-marker", roots, 6);
    CHECK(!fixture.mutate);
    CHECK(fixture.probes[3].closed);
    const unsigned after_mutation[] = { 2, 2, 0, 1, 1, 0, 0 };
    for (unsigned index = 0; index < countof(fixture.probes); index++)
        CHECK_EQ(fixture.probes[index].overflows, after_mutation[index]);

    inject_watch_overflow(&fixture, "final-marker", roots, 6);
    for (unsigned index = 0; index < countof(fixture.probes); index++) {
        OverflowWatchProbe *probe = &fixture.probes[index];
        CHECK_EQ(probe->overflows, after_mutation[index] + (index == 2 || index == 3 ? 0 : 1));
        if (!probe->closed) uv_close((uv_handle_t *)&probe->handle, overflow_watch_closed);
    }
    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    bool all_closed = false;
    while (!all_closed && uv_hrtime() < deadline) {
        uv_run(&fixture.loop, UV_RUN_NOWAIT);
        all_closed = true;
        for (unsigned index = 0; index < countof(fixture.probes); index++)
            all_closed = all_closed && fixture.probes[index].closed;
        if (!all_closed) uv_sleep(1);
    }
    CHECK(all_closed);
    CHECK_EQ(uv_loop_close(&fixture.loop), 0);
    const char *markers[] = { "first-marker", "mutation-marker", "final-marker" };
    for (unsigned root_index = 0; root_index < countof(roots); root_index++) {
        for (unsigned marker_index = 0; marker_index < countof(markers); marker_index++)
            remove_watch_fixture_file(roots[root_index], markers[marker_index]);
        CHECK_EQ(rmdir(roots[root_index]), 0);
    }
}
#endif

#ifdef _WIN32
typedef struct {
    uv_fs_event_t handle;
    const char *prime_name;
    const char *leaf_name;
    const char *barrier_name;
    bool prime_seen;
    bool leaf_seen;
    bool barrier_seen;
    bool closed;
} WindowsRecursionProbe;

static void windows_recursion_closed(uv_handle_t *handle) {
    WindowsRecursionProbe *probe = handle->data;
    probe->closed = true;
}

static void record_windows_recursion(uv_fs_event_t *handle, const char *filename,
                                      int events, int status) {
    WindowsRecursionProbe *probe = handle->data;
    CHECK_EQ(status, 0);
    CHECK_NOT_NULL(filename);
    CHECK_NE(events & (UV_RENAME | UV_CHANGE), 0);
    if (strcmp(filename, probe->prime_name) == 0) probe->prime_seen = true;
    if ((strncmp(filename, "nested/", 7) == 0 ||
         strncmp(filename, "nested\\", 7) == 0) &&
        strcmp(filename + 7, probe->leaf_name) == 0) probe->leaf_seen = true;
    if (strcmp(filename, probe->barrier_name) == 0) {
        probe->barrier_seen = true;
        CHECK_EQ(uv_fs_event_stop(handle), 0);
    }
}

static void await_windows_watch_event(uv_loop_t *loop, const bool *observed) {
    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    while (!*observed && uv_hrtime() < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
        if (!*observed) uv_sleep(1);
    }
    CHECK(*observed);
}

static void windows_watch_path(char path[1024], const char *root, const char *name) {
    int length = snprintf(path, 1024, "%s/%s", root, name);
    CHECK_GT(length, 0);
    CHECK_LT(length, 1024);
}

static void create_windows_watch_file(const char *path) {
    uv_fs_t request;
    int descriptor = uv_fs_open(NULL, &request, path,
                                 UV_FS_O_WRONLY | UV_FS_O_CREAT | UV_FS_O_EXCL,
                                 0600, NULL);
    CHECK_GE(descriptor, 0);
    uv_fs_req_cleanup(&request);
    CHECK_EQ(uv_fs_close(NULL, &request, descriptor, NULL), 0);
    uv_fs_req_cleanup(&request);
}

static void test_windows_recursion_rearm(void) {
    char temporary[1024];
    size_t length = sizeof(temporary);
    CHECK_EQ(uv_os_tmpdir(temporary, &length), 0);
    char root[1024];
    windows_watch_path(root, temporary, "cno-watch-recursion-XXXXXX");
    uv_fs_t request;
    CHECK_EQ(uv_fs_mkdtemp(NULL, &request, root, NULL), 0);
    CHECK_LT(strlen(request.path), sizeof(root));
    strcpy(root, request.path);
    uv_fs_req_cleanup(&request);
    char nested[1024];
    windows_watch_path(nested, root, "nested");
    CHECK_EQ(uv_fs_mkdir(NULL, &request, nested, 0700, NULL), 0);
    uv_fs_req_cleanup(&request);
    const char *names[][3] = {
        { "prime-flat", "nested/leaf-flat", "barrier-flat" },
        { "prime-tree", "nested/leaf-tree", "barrier-tree" },
        { "prime-restarted", "nested/leaf-restarted", "barrier-restarted" },
    };

    uv_loop_t loop;
    CHECK_EQ(uv_loop_init(&loop), 0);
    WindowsRecursionProbe probe = { 0 };
    CHECK_EQ(uv_fs_event_init(&loop, &probe.handle), 0);
    probe.handle.data = &probe;
    const unsigned options[] = { 0, UV_FS_EVENT_RECURSIVE, 0 };
    for (unsigned phase = 0; phase < countof(options); phase++) {
        char paths[3][1024];
        for (unsigned index = 0; index < countof(paths); index++)
            windows_watch_path(paths[index], root, names[phase][index]);
        probe.prime_name = names[phase][0];
        probe.leaf_name = names[phase][1] + 7;
        probe.barrier_name = names[phase][2];
        probe.prime_seen = probe.leaf_seen = probe.barrier_seen = false;
        CHECK_EQ(uv_fs_event_start(&probe.handle, record_windows_recursion,
                                    root, options[phase]), 0);
        create_windows_watch_file(paths[0]);
        await_windows_watch_event(&loop, &probe.prime_seen);
        CHECK(probe.handle.req_pending);
        create_windows_watch_file(paths[1]);
        if (options[phase] == UV_FS_EVENT_RECURSIVE)
            await_windows_watch_event(&loop, &probe.leaf_seen);
        create_windows_watch_file(paths[2]);
        await_windows_watch_event(&loop, &probe.barrier_seen);
        CHECK_EQ(probe.leaf_seen, options[phase] == UV_FS_EVENT_RECURSIVE);
        CHECK(!uv_is_active((uv_handle_t *)&probe.handle));
        CHECK(!probe.handle.req_pending);
        for (unsigned index = 0; index < countof(paths); index++) {
            CHECK_EQ(uv_fs_unlink(NULL, &request, paths[index], NULL), 0);
            uv_fs_req_cleanup(&request);
        }
    }
    uv_close((uv_handle_t *)&probe.handle, windows_recursion_closed);
    await_windows_watch_event(&loop, &probe.closed);
    CHECK_EQ(uv_loop_close(&loop), 0);
    CHECK_EQ(uv_fs_rmdir(NULL, &request, nested, NULL), 0);
    uv_fs_req_cleanup(&request);
    CHECK_EQ(uv_fs_rmdir(NULL, &request, root, NULL), 0);
    uv_fs_req_cleanup(&request);
}
#endif

int main(void) {
    test_error_reentry_and_refs(false);
    test_error_reentry_and_refs(true);
    test_teardown(false);
    test_teardown(true);
#ifdef __linux__
    test_linux_event_details();
    test_linux_overflow_fanout();
#endif
#ifdef _WIN32
    test_windows_recursion_rearm();
#endif
    return 0;
}
