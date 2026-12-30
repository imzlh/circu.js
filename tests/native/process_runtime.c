#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "private.h"
#include <uv/embedder.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

extern pthread_mutex_t tjs_process_env_mutex;

static pid_t fail_kill_pids[2];
static size_t fail_kill_pid_count;
static unsigned injected_kill_failures;
static volatile sig_atomic_t teardown_watchdog_pids[2];
static unsigned fail_poll_after_ready;
static bool await_spawn_sync_exit_before_poll;

static int process_runtime_poll_syscall(struct pollfd *fds, nfds_t count,
                                        int timeout) {
#ifdef SYS_poll
    return (int)syscall(SYS_poll, fds, count, timeout);
#else
    struct timespec value;
    struct timespec *timeout_value = NULL;
    if (timeout >= 0) {
        value.tv_sec = timeout / 1000;
        value.tv_nsec = (long)(timeout % 1000) * 1000000L;
        timeout_value = &value;
    }
    return (int)syscall(SYS_ppoll, fds, count, timeout_value, NULL,
                        sizeof(uint64_t));
#endif
}

int poll(struct pollfd *fds, nfds_t count, int timeout) {
    if (await_spawn_sync_exit_before_poll) {
        await_spawn_sync_exit_before_poll = false;
        siginfo_t info;
        int waited;
        do { waited = waitid(P_ALL, 0, &info, WEXITED | WNOWAIT); }
        while (waited < 0 && errno == EINTR);
        CHECK(waited == 0 || (waited < 0 && errno == ECHILD));
    }
    int result = process_runtime_poll_syscall(fds, count, timeout);
    if (result > 0 && fail_poll_after_ready != 0) {
        fail_poll_after_ready--;
        errno = EBADF;
        return -1;
    }
    return result;
}

static void teardown_timeout(int signal_number) {
    (void)signal_number;
    for (unsigned index = 0; index < countof(teardown_watchdog_pids); index++) {
        pid_t pid = (pid_t)teardown_watchdog_pids[index];
        if (pid <= 0) continue;
        pid_t waited;
        do { waited = waitpid(pid, NULL, WNOHANG); }
        while (waited < 0 && errno == EINTR);
        if (waited != 0) continue;
        (void)syscall(SYS_kill, pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    }
    _exit(124);
}

int kill(pid_t pid, int signal_number) {
    for (size_t i = 0; i < fail_kill_pid_count; i++) {
        if (pid == fail_kill_pids[i]) {
            injected_kill_failures++;
            errno = EPERM;
            return -1;
        }
    }
    return (int)syscall(SYS_kill, pid, signal_number);
}

static JSValue eval(JSContext *ctx, const char *source) {
    JSValue value = JS_Eval(ctx, source, strlen(source), "<process-runtime>",
                            JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(value)) TJS_DumpException(ctx);
    CHECK(!JS_IsException(value));
    return value;
}

static void init_module(JSContext *ctx, const char *name,
                        void (*initialize)(JSContext *, JSValue)) {
    JSValue namespace = JS_NewObject(ctx);
    CHECK(!JS_IsException(namespace));
    initialize(ctx, namespace);
    CHECK(!JS_HasException(ctx));
    JSValue global = JS_GetGlobalObject(ctx);
    CHECK_GE(JS_SetPropertyStr(ctx, global, name, namespace), 0);
    JS_FreeValue(ctx, global);
}

static TJSRuntime *new_runtime(void) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    init_module(runtime->main_ctx, "process", tjs__mod_process_init);
    /* The embedded runner normally unreferences this before executing JS. */
    uv_unref((uv_handle_t *)&runtime->stop);
    return runtime;
}

static void assert_process_usage(JSContext *ctx, JSValue child, bool available) {
    JSValue check = eval(ctx,
        "((child, available) => {"
        " const usage = child.resourceUsage();"
        " if (!available) return usage === undefined;"
        " if (!usage) return false;"
        " const cpu = usage.cpuTime;"
        " if (![cpu.user, cpu.system, cpu.total].every(value =>"
        "     typeof value === 'bigint' && value >= 0n) ||"
        "     cpu.total !== cpu.user + cpu.system) return false;"
        " const values = snapshot => ["
        "     snapshot.cpuTime.user, snapshot.cpuTime.system, snapshot.cpuTime.total,"
        "     snapshot.contextSwitches.voluntary, snapshot.contextSwitches.involuntary,"
        "     snapshot.maxRSS, snapshot.messages.sent, snapshot.messages.received,"
        "     snapshot.ops.in, snapshot.ops.out, snapshot.shmSize,"
        "     snapshot.signalCount, snapshot.swapCount];"
        " const expected = values(usage);"
        " if (usage.maxRSS <= 0 || !expected.slice(3).every(value =>"
        "     Number.isFinite(value) && value >= 0)) return false;"
        " const repeated = values(child.resourceUsage());"
        " usage.cpuTime.total = -1n; usage.maxRSS = -1;"
        " usage.contextSwitches.voluntary = -1;"
        " return [repeated, values(child.resourceUsage())].every(snapshot =>"
        "     snapshot.every((value, index) => value === expected[index]));"
        "})");
    JSValue arguments[] = { child, JS_NewBool(ctx, available) };
    JSValue result = JS_Call(ctx, check, JS_UNDEFINED,
                             countof(arguments), arguments);
    if (JS_IsException(result)) TJS_DumpException(ctx);
    CHECK(!JS_IsException(result));
    CHECK_EQ(JS_ToBool(ctx, result), 1);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, check);
}

static void test_async_process_usage(void) {
    const char *sources[] = {
        "process.spawn(['/bin/sh', '-c', 'exit 17'])",
        "process.spawn(['/bin/sh', '-c', 'kill -TERM $$'])",
        "process.spawn([], {pty: true, name: '/bin/sh', argv: ['sh', '-c', 'exit 29']})",
    };
    for (unsigned index = 0; index < countof(sources); index++) {
        TJSRuntime *runtime = new_runtime();
        JSContext *ctx = runtime->main_ctx;
        JSValue child = eval(ctx, sources[index]);
        assert_process_usage(ctx, child, false);
        JSValue wait = JS_GetPropertyStr(ctx, child, "wait");
        JSValue pending = JS_Call(ctx, wait, child, 0, NULL);
        CHECK(!JS_IsException(pending));
        uint64_t deadline = uv_hrtime() + UINT64_C(5000000000);
        while (JS_PromiseState(ctx, pending) == JS_PROMISE_PENDING &&
               uv_hrtime() < deadline) {
            uv_run(&runtime->loop, UV_RUN_NOWAIT);
            tjs__execute_jobs(runtime);
            uv_sleep(1);
        }
        CHECK_EQ(JS_PromiseState(ctx, pending), JS_PROMISE_FULFILLED);
        JSValue status = JS_PromiseResult(ctx, pending);
        JSValue code = JS_GetPropertyStr(ctx, status,
                                         index == 1 ? "term_signal" : "exit_status");
        int32_t exit_code;
        CHECK_EQ(JS_ToInt32(ctx, &exit_code, code), 0);
        CHECK_EQ(exit_code, index == 0 ? 17 : index == 1 ? SIGTERM : 29);
        assert_process_usage(ctx, child, true);
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        JS_RunGC(runtime->rt);
        assert_process_usage(ctx, child, true);
        JS_FreeValue(ctx, code);
        JS_FreeValue(ctx, status);
        JS_FreeValue(ctx, pending);
        JS_FreeValue(ctx, wait);
        JS_FreeValue(ctx, child);
        TJS_FreeRuntime(runtime);
    }
}

typedef struct {
    unsigned processes;
    unsigned timers;
} ProcessWaitHandles;

static void inspect_process_wait_handle(uv_handle_t *handle, void *opaque) {
    ProcessWaitHandles *handles = opaque;
    if (!uv_is_active(handle) || uv_is_closing(handle)) return;
    if (handle->type == UV_PROCESS) handles->processes++;
    if (handle->type == UV_TIMER) handles->timers++;
}

static void test_adopted_process_wait(bool raw_fork, bool stolen) {
    TJSRuntime *runtime = new_runtime();
    JSContext *ctx = runtime->main_ctx;
    int gate[2] = { -1, -1 };
    if (raw_fork) CHECK_EQ(pipe(gate), 0);
    JSValue child = eval(ctx, raw_fork
        ? "globalThis.child = process.fork()"
        : "globalThis.child = process.spawn([], {pty: true, name: '/bin/sleep', argv: ['sleep', '60']})");
    if (JS_IsNull(child)) {
        CHECK_EQ(close(gate[1]), 0);
        char marker;
        ssize_t received;
        do { received = read(gate[0], &marker, 1); }
        while (received < 0 && errno == EINTR);
        _exit(received == 1 && marker == 'x' ? 23 : 99);
    }
    if (raw_fork) CHECK_EQ(close(gate[0]), 0);
    CHECK(JS_IsObject(child));
    JSValue child_pid = JS_GetPropertyStr(ctx, child, "pid");
    int32_t pid;
    CHECK_EQ(JS_ToInt32(ctx, &pid, child_pid), 0);
    CHECK_GT(pid, 0);
    JS_FreeValue(ctx, child_pid);
    struct sigaction timeout_action = { 0 };
    struct sigaction previous_action;
    timeout_action.sa_handler = teardown_timeout;
    sigemptyset(&timeout_action.sa_mask);
    CHECK_EQ(sigaction(SIGALRM, &timeout_action, &previous_action), 0);
    teardown_watchdog_pids[0] = (sig_atomic_t)pid;
    alarm(5);

    ProcessWaitHandles handles = { 0 };
    uv_walk(&runtime->loop, inspect_process_wait_handle, &handles);
    CHECK_EQ(handles.processes, 1);
    CHECK_EQ(handles.timers, 0);
    assert_process_usage(ctx, child, false);
    JSValue pending = eval(ctx, "globalThis.pending = child.wait(); pending.catch(() => {}); pending");
    CHECK_EQ(JS_PromiseState(ctx, pending), JS_PROMISE_PENDING);
    if (stolen) {
        CHECK_EQ(syscall(SYS_kill, (pid_t)pid, SIGKILL), 0);
        int status;
        pid_t waited;
        do { waited = waitpid(pid, &status, 0); }
        while (waited < 0 && errno == EINTR);
        CHECK_EQ(waited, pid);
        CHECK(WIFSIGNALED(status));
        CHECK_EQ(WTERMSIG(status), SIGKILL);
        teardown_watchdog_pids[0] = 0;
        fail_kill_pids[0] = pid;
        fail_kill_pid_count = 1;
        injected_kill_failures = 0;
    } else if (raw_fork) {
        ssize_t written;
        do { written = write(gate[1], "x", 1); }
        while (written < 0 && errno == EINTR);
        CHECK_EQ(written, 1);
    } else {
        CHECK_EQ(kill(pid, SIGTERM), 0);
    }
    if (raw_fork) CHECK_EQ(close(gate[1]), 0);
    uint64_t deadline = uv_hrtime() + UINT64_C(4000000000);
    while (JS_PromiseState(ctx, pending) == JS_PROMISE_PENDING &&
           uv_hrtime() < deadline) {
        uv_run(&runtime->loop, UV_RUN_NOWAIT);
        tjs__execute_jobs(runtime);
        uv_sleep(1);
    }
    CHECK_EQ(JS_PromiseState(ctx, pending),
              stolen ? JS_PROMISE_REJECTED : JS_PROMISE_FULFILLED);
    teardown_watchdog_pids[0] = 0;
    alarm(0);
    CHECK_EQ(sigaction(SIGALRM, &previous_action, NULL), 0);
    JSValue result = JS_PromiseResult(ctx, pending);
    JSValue code = JS_GetPropertyStr(ctx, result, stolen ? "code" : "exit_status");
    int32_t actual_code;
    CHECK_EQ(JS_ToInt32(ctx, &actual_code, code), 0);
    CHECK_EQ(actual_code, stolen ? uv_translate_sys_error(ECHILD) : raw_fork ? 23 : 128 + SIGTERM);
    assert_process_usage(ctx, child, !stolen);
    uv_run(&runtime->loop, UV_RUN_NOWAIT);
    handles = (ProcessWaitHandles) { 0 };
    uv_walk(&runtime->loop, inspect_process_wait_handle, &handles);
    CHECK_EQ(handles.processes, 0);
    CHECK_EQ(handles.timers, 0);
    if (stolen) {
        JSValue repeated = eval(ctx, "(() => { const wait = child.wait(); wait.catch(() => {}); return wait; })()");
        CHECK_EQ(JS_PromiseState(ctx, repeated), JS_PROMISE_REJECTED);
        JS_FreeValue(ctx, repeated);
        JSValue sync_error = eval(ctx, "(() => { try { child.waitSync(); return 0; } catch (error) { return error.code; } })()");
        CHECK_EQ(JS_ToInt32(ctx, &actual_code, sync_error), 0);
        CHECK_EQ(actual_code, uv_translate_sys_error(ECHILD));
        JS_FreeValue(ctx, sync_error);
    }
    tjs__execute_jobs(runtime);
    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, pending);
    JS_FreeValue(ctx, child);
    TJS_FreeRuntime(runtime);
    CHECK_EQ(injected_kill_failures, 0);
    fail_kill_pid_count = 0;
    fail_kill_pids[0] = 0;
}

typedef struct {
    uv_process_t process;
    uv_process_rusage_t usage;
    int expected_status;
    bool capture;
    bool exited;
    bool closed;
} ProcessUsageProbe;

static void usage_process_closed(uv_handle_t *handle) {
    ProcessUsageProbe *probe = handle->data;
    probe->closed = true;
}

static void usage_process_exited(uv_process_t *handle, int64_t exit_status,
                                  int term_signal) {
    ProcessUsageProbe *probe = handle->data;
    CHECK(!probe->exited);
    CHECK_EQ(exit_status, probe->expected_status);
    CHECK_EQ(term_signal, 0);
    CHECK_EQ(probe->usage.available, probe->capture ? 1 : -1);
    if (probe->capture) {
        CHECK_GE(probe->usage.usage.ru_utime.tv_sec, 0);
        CHECK_GE(probe->usage.usage.ru_utime.tv_usec, 0);
        CHECK_LT(probe->usage.usage.ru_utime.tv_usec, 1000000);
        CHECK_GE(probe->usage.usage.ru_stime.tv_sec, 0);
        CHECK_GE(probe->usage.usage.ru_stime.tv_usec, 0);
        CHECK_LT(probe->usage.usage.ru_stime.tv_usec, 1000000);
        CHECK_GT(probe->usage.usage.ru_maxrss, 0);
    }
    uv_process_rusage_t late = { 0 };
    CHECK_EQ(uv_process_capture_rusage(handle, &late), UV_EINVAL);
    probe->exited = true;
    uv_close((uv_handle_t *)handle, usage_process_closed);
}

static void test_libuv_process_usage_capture(void) {
    uv_loop_t loop;
    CHECK_EQ(uv_loop_init(&loop), 0);
    uv_process_t invalid = { 0 };
    uv_process_rusage_t duplicate = { .available = -1 };
    CHECK_EQ(uv_process_capture_rusage(NULL, &duplicate), UV_EINVAL);
    CHECK_EQ(uv_process_capture_rusage(&invalid, NULL), UV_EINVAL);
    CHECK_EQ(uv_process_capture_rusage(&invalid, &duplicate), UV_EINVAL);
    ProcessUsageProbe probes[] = {
        { .usage.available = -1, .expected_status = 11, .capture = false },
        { .usage.available = -1, .expected_status = 13, .capture = true },
    };
    for (unsigned index = 0; index < countof(probes); index++) {
        ProcessUsageProbe *probe = &probes[index];
        char *arguments[] = { "/bin/sh", "-c",
                              index == 0 ? "exit 11" : "exit 13", NULL };
        uv_process_options_t options = {
            .exit_cb = usage_process_exited,
            .file = arguments[0],
            .args = arguments,
        };
        CHECK_EQ(uv_spawn(&loop, &probe->process, &options), 0);
        probe->process.data = probe;
        if (probe->capture) {
            CHECK_EQ(uv_process_capture_rusage(&probe->process, &probe->usage), 0);
            CHECK_EQ(probe->usage.available, 0);
            CHECK_EQ(uv_process_capture_rusage(&probe->process, &duplicate), UV_EBUSY);
            CHECK_EQ(duplicate.available, -1);
        }
    }
    uint64_t deadline = uv_hrtime() + UINT64_C(5000000000);
    while ((!probes[0].closed || !probes[1].closed) && uv_hrtime() < deadline) {
        uv_run(&loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    for (unsigned index = 0; index < countof(probes); index++) {
        CHECK(probes[index].exited);
        CHECK(probes[index].closed);
    }
    CHECK_EQ(uv_loop_close(&loop), 0);
}

typedef struct {
    uv_mutex_t mutex;
    uv_cond_t cond;
    bool env_locked;
} EnvMutexHold;

static void hold_process_env_mutex(void *arg) {
    EnvMutexHold *hold = arg;
    CHECK_EQ(pthread_mutex_lock(&tjs_process_env_mutex), 0);
    uv_mutex_lock(&hold->mutex);
    hold->env_locked = true;
    uv_cond_signal(&hold->cond);
    uv_mutex_unlock(&hold->mutex);
    uv_sleep(250);
    CHECK_EQ(pthread_mutex_unlock(&tjs_process_env_mutex), 0);
}

static void test_environment_atfork_handlers_unlock_both_processes(void) {
    TJSRuntime *runtime = new_runtime();
    EnvMutexHold hold = { 0 };
    CHECK_EQ(uv_mutex_init(&hold.mutex), 0);
    CHECK_EQ(uv_cond_init(&hold.cond), 0);
    uv_thread_t holder;
    CHECK_EQ(uv_thread_create(&holder, hold_process_env_mutex, &hold), 0);

    uv_mutex_lock(&hold.mutex);
    while (!hold.env_locked)
        uv_cond_wait(&hold.cond, &hold.mutex);
    uv_mutex_unlock(&hold.mutex);

    pid_t pid = fork();
    if (pid == 0) {
        int r = pthread_mutex_trylock(&tjs_process_env_mutex);
        if (r != 0) _exit(41);
        if (pthread_mutex_unlock(&tjs_process_env_mutex) != 0) _exit(42);
        _exit(0);
    }
    CHECK_GT(pid, 0);
    CHECK_EQ(pthread_mutex_trylock(&tjs_process_env_mutex), 0);
    CHECK_EQ(pthread_mutex_unlock(&tjs_process_env_mutex), 0);

    int status;
    CHECK_EQ(waitpid(pid, &status, 0), pid);
    CHECK(WIFEXITED(status));
    CHECK_EQ(WEXITSTATUS(status), 0);
    CHECK_EQ(uv_thread_join(&holder), 0);
    uv_cond_destroy(&hold.cond);
    uv_mutex_destroy(&hold.mutex);
    TJS_FreeRuntime(runtime);
}

static void test_spawn_sync_inherits_cloexec_stdio(void) {
    TJSRuntime *runtime = new_runtime();
    JSContext *ctx = runtime->main_ctx;
    int original = dup(STDOUT_FILENO);
    CHECK_GE(original, 0);
    int original_flags = fcntl(STDOUT_FILENO, F_GETFD);
    CHECK_GE(original_flags, 0);
    char output_path[] = "/tmp/cno-spawn-sync-output-XXXXXX";
    int output = mkstemp(output_path);
    CHECK_GE(output, 0);
    CHECK_EQ(unlink(output_path), 0);
    CHECK_EQ(dup2(output, STDOUT_FILENO), STDOUT_FILENO);
    CHECK_EQ(fcntl(STDOUT_FILENO, F_SETFD, FD_CLOEXEC), 0);

    const char *source =
        "process.spawnSync(['/bin/sh', '-c', 'printf retained'],"
        " { stdout: 1, stderr: 'ignore' }).status";
    JSValue result = JS_Eval(ctx, source, strlen(source),
                             "<process-stdio>", JS_EVAL_TYPE_GLOBAL);
    CHECK_EQ(dup2(original, STDOUT_FILENO), STDOUT_FILENO);
    CHECK_EQ(fcntl(STDOUT_FILENO, F_SETFD, original_flags), 0);
    close(original);
    CHECK_EQ(lseek(output, 0, SEEK_SET), 0);
    char bytes[16];
    ssize_t length = read(output, bytes, sizeof(bytes));
    close(output);
    if (JS_IsException(result)) TJS_DumpException(ctx);
    CHECK(!JS_IsException(result));
    int32_t status;
    CHECK_EQ(JS_ToInt32(ctx, &status, result), 0);
    JS_FreeValue(ctx, result);
    TJS_FreeRuntime(runtime);
    CHECK_EQ(status, 0);
    CHECK_EQ(length, strlen("retained"));
    CHECK_EQ(memcmp(bytes, "retained", length), 0);
}

static void test_spawn_sync_reaps_after_poll_error(void) {
    TJSRuntime *runtime = new_runtime();
    JSContext *ctx = runtime->main_ctx;
    char pid_path[] = "/tmp/cno-spawn-sync-pid-XXXXXX";
    int fd = mkstemp(pid_path);
    CHECK_GE(fd, 0);
    close(fd);

    char source[2048];
    int source_len = snprintf(source, sizeof(source),
        "process.spawnSync('/bin/sh', ['-c', '"
        "printf %%s $$ > %s; printf ready; exec sleep 60'])", pid_path);
    CHECK_GT(source_len, 0);
    CHECK_LT((size_t)source_len, sizeof(source));

    fail_poll_after_ready = 1;
    JSValue result = JS_Eval(ctx, source, (size_t)source_len,
                             "<spawn-sync-poll-error>",
                             JS_EVAL_TYPE_GLOBAL);
    fail_poll_after_ready = 0;
    bool result_is_exception = JS_IsException(result);
    JSValue error = result_is_exception ? JS_GetException(ctx) : JS_UNDEFINED;
    JSValue code = result_is_exception
        ? JS_GetPropertyStr(ctx, error, "code")
        : JS_UNDEFINED;
    int32_t code_value;
    int code_conversion = result_is_exception
        ? JS_ToInt32(ctx, &code_value, code)
        : -1;

    FILE *pid_file = fopen(pid_path, "r");
    bool pid_file_opened = pid_file != NULL;
    int child_pid = 0;
    int pid_read = pid_file_opened ? fscanf(pid_file, "%d", &child_pid) : -1;
    if (pid_file_opened) fclose(pid_file);
    unlink(pid_path);

    bool reaped = false;
    bool cleaned_up = false;
    if (pid_read == 1 && child_pid > 0) {
        int child_status = 0;
        errno = 0;
        pid_t waited = waitpid((pid_t)child_pid, &child_status, WNOHANG);
        reaped = waited == -1 && errno == ECHILD;
        cleaned_up = reaped;
        if (!cleaned_up) {
            (void)kill((pid_t)child_pid, SIGKILL);
            for (;;) {
                waited = waitpid((pid_t)child_pid, &child_status, 0);
                if (waited == (pid_t)child_pid) {
                    cleaned_up = true;
                    break;
                }
                if (waited == -1 && errno == EINTR) continue;
                cleaned_up = waited == -1 && errno == ECHILD;
                break;
            }
        }
    }

    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, error);
    if (!result_is_exception) JS_FreeValue(ctx, result);

    CHECK(result_is_exception);
    CHECK_EQ(code_conversion, 0);
    CHECK_EQ(code_value, UV_EBADF);
    CHECK(pid_file_opened);
    CHECK_EQ(pid_read, 1);
    CHECK(reaped);
    CHECK(cleaned_up);
    TJS_FreeRuntime(runtime);
}

static void test_spawn_sync_resets_child_signal_mask(void) {
    TJSRuntime *runtime = new_runtime();
    JSContext *ctx = runtime->main_ctx;
    sigset_t blocked, original;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGTERM);
    CHECK_EQ(pthread_sigmask(SIG_BLOCK, &blocked, &original), 0);

    JSValue result = JS_Eval(ctx,
        "process.spawnSync('/bin/sh', ['-c',"
        "'kill -TERM $$; printf survived'])",
        strlen("process.spawnSync('/bin/sh', ['-c',"
               "'kill -TERM $$; printf survived'])"),
        "<spawn-sync-signal-mask>", JS_EVAL_TYPE_GLOBAL);
    int restore = pthread_sigmask(SIG_SETMASK, &original, NULL);
    CHECK_EQ(restore, 0);
    if (JS_IsException(result)) TJS_DumpException(ctx);
    CHECK(!JS_IsException(result));

    JSValue signal = JS_GetPropertyStr(ctx, result, "signal");
    int32_t signal_number;
    CHECK_EQ(JS_ToInt32(ctx, &signal_number, signal), 0);
    CHECK_EQ(signal_number, SIGTERM);
    JSValue status = JS_GetPropertyStr(ctx, result, "status");
    CHECK(JS_IsNull(status));
    JS_FreeValue(ctx, status);
    JS_FreeValue(ctx, signal);
    JS_FreeValue(ctx, result);
    TJS_FreeRuntime(runtime);
}

static void test_spawn_sync_reports_budget_after_exit(void) {
    TJSRuntime *runtime = new_runtime();
    JSContext *ctx = runtime->main_ctx;
    await_spawn_sync_exit_before_poll = true;
    JSValue result = eval(ctx,
        "process.spawnSync('/bin/sh', ['-c', 'printf A; printf B >&2'],"
        " {maxOutputLength: 1})");
    CHECK(!await_spawn_sync_exit_before_poll);
    JSValue status = JS_GetPropertyStr(ctx, result, "status");
    int32_t exit_status;
    CHECK_EQ(JS_ToInt32(ctx, &exit_status, status), 0);
    CHECK_EQ(exit_status, 0);
    JS_FreeValue(ctx, status);
    JSValue signal = JS_GetPropertyStr(ctx, result, "signal");
    CHECK(JS_IsNull(signal));
    JS_FreeValue(ctx, signal);
    JSValue error = JS_GetPropertyStr(ctx, result, "error");
    CHECK(JS_IsUndefined(error));
    JS_FreeValue(ctx, error);
    JSValue termination = JS_GetPropertyStr(ctx, result, "terminationError");
    JSValue code = JS_GetPropertyStr(ctx, termination, "code");
    int32_t reason;
    CHECK_EQ(JS_ToInt32(ctx, &reason, code), 0);
    CHECK_EQ(reason, UV_ENOBUFS);
    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, termination);
    JSValue output = JS_GetPropertyStr(ctx, result, "stdout");
    size_t length;
    uint8_t *bytes = JS_GetArrayBuffer(ctx, &length, output);
    CHECK_EQ(length, 1);
    CHECK_EQ(bytes[0], 'A');
    JS_FreeValue(ctx, output);
    output = JS_GetPropertyStr(ctx, result, "stderr");
    bytes = JS_GetArrayBuffer(ctx, &length, output);
    CHECK_EQ(length, 1);
    CHECK_EQ(bytes[0], 'B');
    JS_FreeValue(ctx, output);
    JS_FreeValue(ctx, result);
    TJS_FreeRuntime(runtime);
}

typedef struct {
    JSValue child;
    JSValue wait;
    JSValue wait_sync;
    JSValue nested_wait;
    bool finish_in_hook;
    bool called;
} WaitInitReentry;

static void wait_init_hook(JSContext *ctx, JSPromiseHookType type,
                           JSValueConst promise, JSValueConst parent,
                           void *opaque) {
    (void)promise;
    (void)parent;
    WaitInitReentry *state = opaque;
    if (type != JS_PROMISE_HOOK_INIT || state->called) return;
    state->called = true;
    JS_SetPromiseHook(JS_GetRuntime(ctx), NULL, NULL);
    if (state->finish_in_hook) {
        JSValue status = JS_Call(ctx, state->wait_sync, state->child, 0, NULL);
        CHECK(!JS_IsException(status));
        JS_FreeValue(ctx, status);
    } else {
        state->nested_wait = JS_Call(ctx, state->wait, state->child, 0, NULL);
        CHECK(!JS_IsException(state->nested_wait));
    }
}

static void test_wait_init_reentry(bool finish_in_hook) {
    TJSRuntime *runtime = new_runtime();
    JSContext *ctx = runtime->main_ctx;
    JSValue child = eval(ctx, "process.spawn(['/bin/sh', '-c', 'exit 19'])");
    assert_process_usage(ctx, child, false);
    JSValue wait = JS_GetPropertyStr(ctx, child, "wait");
    WaitInitReentry state = {
        .child = child,
        .wait = wait,
        .wait_sync = JS_GetPropertyStr(ctx, child, "waitSync"),
        .nested_wait = JS_UNDEFINED,
        .finish_in_hook = finish_in_hook,
    };
    CHECK(JS_IsFunction(ctx, wait));
    CHECK(JS_IsFunction(ctx, state.wait_sync));
    JS_SetPromiseHook(runtime->rt, wait_init_hook, &state);
    JSValue result = JS_Call(ctx, wait, child, 0, NULL);
    CHECK(!JS_IsException(result));
    CHECK(state.called);
    if (!finish_in_hook) {
        CHECK(JS_IsSameValue(ctx, result, state.nested_wait));
        CHECK_EQ(JS_PromiseState(ctx, result), JS_PROMISE_PENDING);
        JSValue repeated = JS_Call(ctx, wait, child, 0, NULL);
        CHECK(JS_IsSameValue(ctx, result, repeated));
        JS_FreeValue(ctx, repeated);
        JSValue sync_status = JS_Call(ctx, state.wait_sync, child, 0, NULL);
        CHECK(!JS_IsException(sync_status));
        JS_FreeValue(ctx, sync_status);
    }
    CHECK_EQ(JS_PromiseState(ctx, result), JS_PROMISE_FULFILLED);
    if (!finish_in_hook)
        CHECK_EQ(JS_PromiseState(ctx, state.nested_wait), JS_PROMISE_FULFILLED);
    JSValue status = JS_PromiseResult(ctx, result);
    JSValue code = JS_GetPropertyStr(ctx, status, "exit_status");
    int32_t exit_code;
    CHECK_EQ(JS_ToInt32(ctx, &exit_code, code), 0);
    CHECK_EQ(exit_code, 19);
    assert_process_usage(ctx, child, true);
    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, status);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, state.nested_wait);
    JS_FreeValue(ctx, state.wait_sync);
    JS_FreeValue(ctx, wait);
    JS_FreeValue(ctx, child);
    TJS_FreeRuntime(runtime);
}

typedef struct {
    JSValue first_wait;
    JSValue sibling;
    JSValue sibling_wait_sync;
    bool called;
} WaitResolveReentry;

static void wait_resolve_hook(JSContext *ctx, JSPromiseHookType type,
                              JSValueConst promise, JSValueConst parent,
                              void *opaque) {
    (void)parent;
    WaitResolveReentry *state = opaque;
    if (type != JS_PROMISE_HOOK_RESOLVE || state->called ||
        !JS_IsSameValue(ctx, promise, state->first_wait)) return;
    state->called = true;
    JS_SetPromiseHook(JS_GetRuntime(ctx), NULL, NULL);
    JSValue status = JS_Call(ctx, state->sibling_wait_sync, state->sibling, 0, NULL);
    if (JS_IsException(status)) TJS_DumpException(ctx);
    CHECK(!JS_IsException(status));
    JSValue code = JS_GetPropertyStr(ctx, status, "exit_status");
    int32_t exit_status;
    CHECK_EQ(JS_ToInt32(ctx, &exit_status, code), 0);
    CHECK_EQ(exit_status, 47);
    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, status);
}

static void test_adopted_wait_resolve_reentry(bool first_pty, bool sibling_pty) {
    TJSRuntime *runtime = new_runtime();
    JSContext *ctx = runtime->main_ctx;
    JS_FreeValue(ctx, eval(ctx, first_pty
        ? "globalThis.first = process.spawn([], {pty: true, name: '/bin/sh', argv: ['sh', '-c', 'exit 43']})"
        : "globalThis.first = process.spawn(['/bin/sh', '-c', 'exit 43'])"));
    JS_FreeValue(ctx, eval(ctx, sibling_pty
        ? "globalThis.sibling = process.spawn([], {pty: true, name: '/bin/sh', argv: ['sh', '-c', 'exit 47']})"
        : "globalThis.sibling = process.spawn(['/bin/sh', '-c', 'exit 47'])"));
    JSValue children = eval(ctx,
        "globalThis.children = [first, sibling];"
        " globalThis.waits = children.map(child => child.wait()); children");
    for (unsigned index = 0; index < 2; index++) {
        JSValue child = JS_GetPropertyUint32(ctx, children, index);
        JSValue child_pid = JS_GetPropertyStr(ctx, child, "pid");
        int32_t pid;
        CHECK_EQ(JS_ToInt32(ctx, &pid, child_pid), 0);
        siginfo_t info;
        int waited;
        do { waited = waitid(P_PID, (id_t)pid, &info, WEXITED | WNOWAIT); }
        while (waited < 0 && errno == EINTR);
        CHECK_EQ(waited, 0);
        CHECK_EQ(info.si_pid, pid);
        JS_FreeValue(ctx, child_pid);
        JS_FreeValue(ctx, child);
    }
    WaitResolveReentry state = {
        .first_wait = eval(ctx, "waits[0]"),
        .sibling = JS_GetPropertyUint32(ctx, children, 1),
    };
    state.sibling_wait_sync = JS_GetPropertyStr(ctx, state.sibling, "waitSync");
    JS_SetPromiseHook(runtime->rt, wait_resolve_hook, &state);
    uv_run(&runtime->loop, UV_RUN_NOWAIT);
    JS_SetPromiseHook(runtime->rt, NULL, NULL);
    CHECK(state.called);
    JSValue sibling_wait = eval(ctx, "waits[1]");
    CHECK_EQ(JS_PromiseState(ctx, state.first_wait), JS_PROMISE_FULFILLED);
    CHECK_EQ(JS_PromiseState(ctx, sibling_wait), JS_PROMISE_FULFILLED);
    assert_process_usage(ctx, state.sibling, true);
    tjs__execute_jobs(runtime);
    JS_FreeValue(ctx, sibling_wait);
    JS_FreeValue(ctx, state.sibling_wait_sync);
    JS_FreeValue(ctx, state.sibling);
    JS_FreeValue(ctx, state.first_wait);
    JS_FreeValue(ctx, children);
    TJS_FreeRuntime(runtime);
}

static void test_process_classes_across_runtimes(void) {
    TJSRuntime *first_runtime = new_runtime();
    TJSRuntime *second_runtime = TJS_NewRuntime();
    CHECK(second_runtime);
    uv_unref((uv_handle_t *)&second_runtime->stop);
    JSContext *first_context = first_runtime->main_ctx;
    JSContext *second_context = second_runtime->main_ctx;
    JSValue first_child = eval(first_context,
        "globalThis.child = process.spawn(['/bin/sleep', '60'],"
        " { stdout: 'pipe' }); child");
    JSValue first_process_proto = JS_GetPrototype(first_context, first_child);
    JSValue first_pipe = JS_GetPropertyStr(first_context, first_child, "stdout");
    JSValue first_pipe_proto = JS_GetPrototype(first_context, first_pipe);
    CHECK(JS_IsObject(first_process_proto));
    CHECK(JS_IsObject(first_pipe_proto));
    init_module(first_context, "process", tjs__mod_process_init);
    init_module(first_context, "streams", tjs__mod_streams_init);
    init_module(first_context, "streams", tjs__mod_streams_init);
    JSValue later_pipe = eval(first_context, "new streams.Pipe()");
    JSValue later_pipe_proto = JS_GetPrototype(first_context, later_pipe);
    CHECK(JS_IsSameValue(first_context, first_pipe_proto, later_pipe_proto));
    JS_FreeValue(first_context, later_pipe_proto);
    JS_FreeValue(first_context, later_pipe);

    init_module(second_context, "streams", tjs__mod_streams_init);
    JSValue second_tcp = eval(second_context,
        "globalThis.tcpBeforeProcess = new streams.TCP()");
    init_module(second_context, "process", tjs__mod_process_init);
    JSValue streams_valid = eval(second_context,
        "globalThis.tcpAfterProcess = new streams.TCP();"
        " Object.getPrototypeOf(tcpBeforeProcess) ==="
        " Object.getPrototypeOf(tcpAfterProcess) &&"
        " typeof tcpAfterProcess.bind === 'function'");
    CHECK_EQ(JS_ToBool(second_context, streams_valid), 1);
    JS_FreeValue(second_context, streams_valid);
    JSValue second_child = eval(second_context,
        "globalThis.child = process.spawn(['/bin/sleep', '60'],"
        " { stdout: 'pipe' }); child");
    CHECK_EQ(JS_GetClassID(first_child), JS_GetClassID(second_child));
    JSValue second_pipe = JS_GetPropertyStr(second_context, second_child, "stdout");
    CHECK_EQ(JS_GetClassID(first_pipe), JS_GetClassID(second_pipe));
    JS_FreeValue(second_context, second_pipe);
    JSValue later_child = eval(first_context,
        "globalThis.laterChild = process.spawn(['/bin/true']);"
        " laterChild.waitSync(); laterChild");
    JSValue later_process_proto = JS_GetPrototype(first_context, later_child);
    CHECK(JS_IsSameValue(first_context, first_process_proto, later_process_proto));
    JS_FreeValue(first_context, later_process_proto);
    JS_FreeValue(first_context, later_child);
    JS_FreeValue(first_context, first_process_proto);
    JS_FreeValue(first_context, first_pipe_proto);
    JS_FreeValue(first_context, first_pipe);

    JSContext *realm = JS_NewContext(first_runtime->rt);
    CHECK(realm);
    init_module(realm, "process", tjs__mod_process_init);
    init_module(realm, "streams", tjs__mod_streams_init);
    JSValue realm_child = eval(realm,
        "globalThis.child = process.spawn(['/bin/true'], { stdout: 'pipe' });"
        " child.waitSync(); child");
    JSValue realm_proto = JS_GetPrototype(realm, realm_child);
    JSValue realm_pipe = JS_GetPropertyStr(realm, realm_child, "stdout");
    JSValue realm_pipe_proto = JS_GetPrototype(realm, realm_pipe);
    CHECK(JS_IsObject(realm_proto));
    CHECK(JS_IsObject(realm_pipe_proto));
    JSValue realm_methods = eval(realm,
        "typeof child.wait === 'function' &&"
        " typeof child.stdout.read === 'function' &&"
        " typeof child.stdout.close === 'function'");
    CHECK_EQ(JS_ToBool(realm, realm_methods), 1);
    JS_FreeValue(realm, realm_methods);
    JS_FreeValue(realm, realm_pipe_proto);
    JS_FreeValue(realm, realm_pipe);
    JS_FreeValue(realm, realm_proto);
    JS_FreeValue(realm, realm_child);
    JS_FreeContext(realm);
    JSValue tcp_bind = JS_GetPropertyStr(second_context, second_tcp, "bind");
    CHECK(JS_IsFunction(second_context, tcp_bind));
    JS_FreeValue(second_context, tcp_bind);

    TJSRuntime *runtimes[] = { first_runtime, second_runtime };
    for (unsigned runtime_index = 0; runtime_index < countof(runtimes); runtime_index++) {
        TJSRuntime *runtime = runtimes[runtime_index];
        JSContext *ctx = runtime->main_ctx;
        JSValue valid = eval(ctx,
            "child.pid > 0 && typeof child.wait === 'function' &&"
            " typeof child.waitSync === 'function' &&"
            " typeof child.kill === 'function' &&"
            " child.stdout instanceof Object &&"
            " typeof child.stdout.read === 'function' &&"
            " typeof child.stdout.close === 'function'");
        CHECK_EQ(JS_ToBool(ctx, valid), 1);
        JS_FreeValue(ctx, valid);
        JSValue status = eval(ctx,
            "globalThis.wait = child.wait(); child.kill();"
            " child.waitSync().term_signal");
        int32_t term_signal;
        CHECK_EQ(JS_ToInt32(ctx, &term_signal, status), 0);
        CHECK_EQ(term_signal, SIGTERM);
        JS_FreeValue(ctx, status);
        tjs__execute_jobs(runtime);
        JSValue wait = eval(ctx, "wait");
        CHECK_EQ(JS_PromiseState(ctx, wait), JS_PROMISE_FULFILLED);
        JS_FreeValue(ctx, wait);
    }

    for (unsigned runtime_index = 0; runtime_index < countof(runtimes); runtime_index++)
        CHECK_EQ(uv_run(&runtimes[runtime_index]->loop, UV_RUN_NOWAIT), 0);

    for (unsigned runtime_index = 0; runtime_index < countof(runtimes); runtime_index++) {
        JSContext *ctx = runtimes[runtime_index]->main_ctx;
        int expected_status = 31 + (int)runtime_index;
        JSValue child = eval(ctx, "globalThis.forked = process.fork()");
        if (JS_IsNull(child)) _exit(expected_status);
        CHECK(JS_IsObject(child));
        assert_process_usage(ctx, child, false);
        JSValue status = eval(ctx, "forked.waitSync().exit_status");
        int32_t exit_status;
        CHECK_EQ(JS_ToInt32(ctx, &exit_status, status), 0);
        CHECK_EQ(exit_status, expected_status);
        assert_process_usage(ctx, child, true);
        JS_FreeValue(ctx, status);
        JS_FreeValue(ctx, child);
        CHECK_EQ(uv_run(&runtimes[runtime_index]->loop, UV_RUN_NOWAIT), 0);
    }

    JS_FreeValue(first_context, first_child);
    JS_FreeValue(second_context, second_child);
    JS_FreeValue(second_context, second_tcp);
    TJS_FreeRuntime(second_runtime);
    JSValue valid = eval(first_context,
        "child.pid > 0 && typeof child.wait === 'function'");
    CHECK_EQ(JS_ToBool(first_context, valid), 1);
    JS_FreeValue(first_context, valid);
    JSValue status = eval(first_context, "child.waitSync().term_signal");
    int32_t term_signal;
    CHECK_EQ(JS_ToInt32(first_context, &term_signal, status), 0);
    CHECK_EQ(term_signal, SIGTERM);
    JS_FreeValue(first_context, status);
    TJS_FreeRuntime(first_runtime);
}

static void test_process_probe_preserves_permission_errors(void) {
    TJSRuntime *runtime = new_runtime();
    JSContext *ctx = runtime->main_ctx;
    fail_kill_pids[0] = 424242;
    fail_kill_pid_count = 1;
    injected_kill_failures = 0;

    JSValue result = eval(ctx,
        "(() => {"
        " let code;"
        " try { process.probe(424242); } catch (error) { code = error.code; }"
        " return [code, process.isAlive(424242)];"
        "})()");
    JSValue code = JS_GetPropertyUint32(ctx, result, 0);
    int32_t error_code;
    CHECK_EQ(JS_ToInt32(ctx, &error_code, code), 0);
    CHECK_EQ(error_code, UV_EPERM);
    JSValue alive = JS_GetPropertyUint32(ctx, result, 1);
    CHECK(JS_ToBool(ctx, alive));
    CHECK_EQ(injected_kill_failures, 2);
    JS_FreeValue(ctx, alive);
    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, result);

    fail_kill_pids[0] = 0;
    fail_kill_pid_count = 0;
    injected_kill_failures = 0;
    TJS_FreeRuntime(runtime);
}

static unsigned fork_jobs_run;

static JSValue fork_last_job(JSContext *ctx, int argc, JSValueConst *argv) {
    CHECK(!JS_IsJobPending(JS_GetRuntime(ctx)));
    JSValue child = eval(ctx, "process.fork()");
    if (JS_IsNull(child)) _exit(23);
    CHECK(JS_IsObject(child));
    JSValue wait = JS_GetPropertyStr(ctx, child, "waitSync");
    JSValue status = JS_Call(ctx, wait, child, 0, NULL);
    CHECK(!JS_IsException(status));
    JSValue code = JS_GetPropertyStr(ctx, status, "exit_status");
    int32_t exit_code;
    CHECK_EQ(JS_ToInt32(ctx, &exit_code, code), 0);
    CHECK_EQ(exit_code, 23);
    JS_FreeValue(ctx, code);
    JS_FreeValue(ctx, status);
    JS_FreeValue(ctx, wait);
    JS_FreeValue(ctx, child);
    fork_jobs_run++;
    return JS_UNDEFINED;
}

static void test_fork_last_job(void) {
    TJSRuntime *runtime = new_runtime();
    CHECK_EQ(JS_EnqueueJob(runtime->main_ctx, fork_last_job, 0, NULL), 0);
    tjs__notify_work(runtime);
    CHECK(uv_is_active((uv_handle_t *)&runtime->jobs.idle));
    tjs__execute_jobs(runtime);
    CHECK_EQ(fork_jobs_run, 1);
    TJS_FreeRuntime(runtime);
}

static void unused_timer(uv_timer_t *timer) {
    CHECK(false);
}

static void test_fork_rejects_unref_timer(void) {
    TJSRuntime *runtime = new_runtime();
    uv_timer_t timer;
    CHECK_EQ(uv_timer_init(&runtime->loop, &timer), 0);
    CHECK_EQ(uv_timer_start(&timer, unused_timer, 60000, 0), 0);
    uv_unref((uv_handle_t *)&timer);
    CHECK(!uv_loop_alive(&runtime->loop));
    JSValue result = eval(runtime->main_ctx,
        "(() => { try { process.fork(); return false; }"
        " catch (error) { return error instanceof TypeError &&"
        " error.message.includes('idle event loop'); } })()");
    CHECK(JS_ToBool(runtime->main_ctx, result));
    JS_FreeValue(runtime->main_ctx, result);
    uv_close((uv_handle_t *)&timer, NULL);
    uv_run(&runtime->loop, UV_RUN_NOWAIT);
    TJS_FreeRuntime(runtime);
}

static void test_teardown_reaps_children(void) {
    TJSRuntime *runtime = new_runtime();
    JSContext *ctx = runtime->main_ctx;
    /* Include a failed spawn (closing handle, no JS wrapper) beside two live
     * children. Their wait promises and pipes hold each other's wrappers. */
    JSValue children = eval(ctx,
        "(() => {"
        " try { process.spawn(['/circu-test-missing-executable']); } catch {}"
        " const a = process.spawn(['/bin/sleep', '60'], { stdout: 'pipe' });"
        " const b = process.spawn([], { pty: true, name: '/bin/sleep',"
        " argv: ['sleep', '60'] });"
        " a.wait().peer = b; b.wait().peer = a;"
        " a.stdout.peer = b;"
        " return [a.pid, b.pid];"
        "})()");
    int32_t pids[2];
    for (unsigned i = 0; i < 2; i++) {
        JSValue pid = JS_GetPropertyUint32(ctx, children, i);
        CHECK_EQ(JS_ToInt32(ctx, &pids[i], pid), 0);
        CHECK_GT(pids[i], 0);
        JS_FreeValue(ctx, pid);
    }
    JS_FreeValue(ctx, children);
    TJS_FreeRuntime(runtime);
    for (unsigned i = 0; i < 2; i++) {
        int status;
        errno = 0;
        CHECK_EQ(waitpid(pids[i], &status, WNOHANG), -1);
        CHECK_EQ(errno, ECHILD);
    }
}

static void test_teardown_transfers_wait_ownership(bool unreferenced) {
    TJSRuntime *runtime = new_runtime();
    JSContext *ctx = runtime->main_ctx;
    JSValue children = eval(ctx,
        "globalThis.children = ["
        " process.spawn(['/bin/sleep', '60']),"
        " process.spawn([], {pty: true, name: '/bin/sh',"
        " argv: ['sh', '-c', \"trap '' HUP; printf r; exec /bin/sleep 60\"]})"
        "]; children.map(child => child.pid)");
    int32_t pids[2];
    for (unsigned i = 0; i < countof(pids); i++) {
        JSValue child_pid = JS_GetPropertyUint32(ctx, children, i);
        CHECK_EQ(JS_ToInt32(ctx, &pids[i], child_pid), 0);
        CHECK_GT(pids[i], 0);
        JS_FreeValue(ctx, child_pid);
    }
    JS_FreeValue(ctx, children);
    JSValue descriptor = eval(ctx, "children[1].readable.fileno");
    int32_t pty_fd;
    CHECK_EQ(JS_ToInt32(ctx, &pty_fd, descriptor), 0);
    JS_FreeValue(ctx, descriptor);
    struct pollfd readiness = { .fd = pty_fd, .events = POLLIN };
    int ready;
    do { ready = poll(&readiness, 1, 2000); }
    while (ready < 0 && errno == EINTR);
    CHECK_EQ(ready, 1);
    char marker;
    ssize_t received;
    do { received = read(pty_fd, &marker, 1); }
    while (received < 0 && errno == EINTR);
    CHECK_EQ(received, 1);
    CHECK_EQ(marker, 'r');
    CHECK(uv_loop_alive(&runtime->loop));
    JS_FreeValue(ctx, eval(ctx, "children.forEach(child => {child.unref(); child.unref()})"));
    CHECK(!uv_loop_alive(&runtime->loop));
    if (!unreferenced) {
        JS_FreeValue(ctx, eval(ctx, "children.forEach(child => {child.ref(); child.ref()})"));
        CHECK(uv_loop_alive(&runtime->loop));
    }

    struct sigaction timeout_action = { 0 };
    struct sigaction previous_action;
    timeout_action.sa_handler = teardown_timeout;
    sigemptyset(&timeout_action.sa_mask);
    CHECK_EQ(sigaction(SIGALRM, &timeout_action, &previous_action), 0);
    for (unsigned index = 0; index < countof(pids); index++)
        teardown_watchdog_pids[index] = (sig_atomic_t)pids[index];
    alarm(5);
    fail_kill_pids[0] = (pid_t)pids[0];
    fail_kill_pids[1] = (pid_t)pids[1];
    injected_kill_failures = 0;
    fail_kill_pid_count = countof(fail_kill_pids);
    TJS_FreeRuntime(runtime);
    alarm(0);
    fail_kill_pid_count = 0;
    fail_kill_pids[0] = 0;
    fail_kill_pids[1] = 0;
    for (unsigned index = 0; index < countof(pids); index++)
        teardown_watchdog_pids[index] = 0;
    CHECK_EQ(sigaction(SIGALRM, &previous_action, NULL), 0);
    CHECK_EQ(injected_kill_failures, unreferenced ? 1 : countof(pids));

    for (unsigned i = 0; i < countof(pids); i++)
        CHECK_EQ(syscall(SYS_kill, (pid_t)pids[i], SIGKILL), 0);

    /* Observe without consuming the status: only the runtime's reaper may
     * transition this child from waitable to ECHILD. */
    for (unsigned i = 0; i < countof(pids); i++) {
        bool reaped = false;
        for (unsigned attempt = 0; attempt < 5000; attempt++) {
            siginfo_t info;
            memset(&info, 0, sizeof(info));
            if (waitid(P_PID, (id_t)pids[i], &info,
                       WEXITED | WNOHANG | WNOWAIT) == -1) {
                if (errno == ECHILD) {
                    reaped = true;
                    break;
                }
                CHECK_EQ(errno, EINTR);
            }
            uv_sleep(1);
        }
        if (!reaped) {
            int status;
            (void)waitpid((pid_t)pids[i], &status, 0);
        }
        CHECK(reaped);
    }

    /* A later raw fork must join the now-idle reaper thread before forking. */
    runtime = new_runtime();
    ctx = runtime->main_ctx;
    JSValue forked = eval(ctx, "globalThis.forked = process.fork()");
    if (JS_IsNull(forked)) _exit(37);
    JSValue status = eval(ctx, "forked.waitSync().exit_status");
    int32_t exit_status;
    CHECK_EQ(JS_ToInt32(ctx, &exit_status, status), 0);
    CHECK_EQ(exit_status, 37);
    JS_FreeValue(ctx, status);
    JS_FreeValue(ctx, forked);
    TJS_FreeRuntime(runtime);
}

int main(void) {
    test_libuv_process_usage_capture();
    test_async_process_usage();
    test_adopted_process_wait(false, false);
    test_adopted_process_wait(true, false);
    test_adopted_process_wait(false, true);
    test_adopted_process_wait(true, true);
    test_wait_init_reentry(true);
    test_wait_init_reentry(false);
    test_adopted_wait_resolve_reentry(true, true);
    test_adopted_wait_resolve_reentry(true, false);
    test_adopted_wait_resolve_reentry(false, true);
    test_adopted_wait_resolve_reentry(false, false);
    test_environment_atfork_handlers_unlock_both_processes();
    test_spawn_sync_inherits_cloexec_stdio();
    test_spawn_sync_reaps_after_poll_error();
    test_spawn_sync_resets_child_signal_mask();
    test_spawn_sync_reports_budget_after_exit();
    test_process_classes_across_runtimes();
    test_process_probe_preserves_permission_errors();
    test_fork_last_job();
    test_fork_rejects_unref_timer();
    test_teardown_reaps_children();
    test_teardown_transfers_wait_ownership(false);
    test_teardown_transfers_wait_ownership(true);
    return 0;
}
