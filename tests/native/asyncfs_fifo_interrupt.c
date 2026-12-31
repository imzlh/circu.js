#include "uv-common.h"
#include "unix/internal.h"
#include "tjs.h"
#include <uv/embedder.h>

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

void tjs__mod_asyncfs_init(JSContext* ctx, JSValue ns);

typedef struct {
    uv_loop_t loop;
    uv_fs_t active;
    uv_fs_t queued;
    uv_fs_t regular;
    _Atomic int dequeued;
    int active_done;
    int queued_done;
    int regular_done;
} state_t;

typedef struct {
    uv_work_t request;
    const char* fifo;
    _Atomic int entered;
    _Atomic int allow_open;
    _Atomic int after_done;
    int skip_open;
    uv_mutex_t gate_mutex;
    uv_cond_t gate_cond;
    int result;
    int interrupt_result;
} preopen_state_t;

typedef struct {
    uv_work_t request;
    sigset_t saved_mask;
    pid_t thread_id;
    int inspecting;
    int restoring;
    int completed;
} signal_mask_state_t;

typedef struct {
    uv_mutex_t mutex;
    uv_cond_t condition;
    const char* path;
    int finished;
    int used;
} fifo_rescue_state_t;

enum {
    FIFO_UNCHANGED,
    FIFO_UNLINKED,
    FIFO_REPLACED,
};

static void update_worker_signal_mask(uv_work_t* request) {
    signal_mask_state_t* state = request->data;
    state->thread_id = syscall(SYS_gettid);
    int interrupt_signal = uv__threadpool_interrupt_signal();
    if (interrupt_signal < 0) return;
    if (state->inspecting || state->restoring) {
        sigset_t mask;
        assert(pthread_sigmask(SIG_SETMASK, NULL, &mask) == 0);
        assert(sigismember(&mask, interrupt_signal) == 1);
        if (state->restoring)
            assert(pthread_sigmask(SIG_SETMASK, &state->saved_mask, NULL) == 0);
    } else {
        sigset_t mask;
        assert(sigemptyset(&mask) == 0);
        assert(sigaddset(&mask, interrupt_signal) == 0);
        assert(pthread_sigmask(SIG_BLOCK, &mask, &state->saved_mask) == 0);
    }
}

static void after_worker_signal_mask(uv_work_t* request, int status) {
    signal_mask_state_t* state = request->data;
    assert(status == 0);
    state->completed = 1;
}

static void set_worker_signal_mask(uv_loop_t* loop, signal_mask_state_t* state) {
    state->completed = 0;
    state->request.data = state;
    assert(uv_queue_work(loop, &state->request, update_worker_signal_mask,
                         after_worker_signal_mask) == 0);
    while (!state->completed) uv_run(loop, UV_RUN_ONCE);
}

static int fifo_descriptor_count(const struct stat* identity) {
    DIR* directory = opendir("/proc/self/fd");
    assert(directory != NULL);
    int count = 0;
    struct dirent* entry;
    while ((entry = readdir(directory)) != NULL) {
        char* end;
        long descriptor = strtol(entry->d_name, &end, 10);
        if (*entry->d_name == '\0' || *end != '\0' || descriptor < 0) continue;
        struct stat current;
        if (fstat((int) descriptor, &current) == 0 &&
            current.st_dev == identity->st_dev && current.st_ino == identity->st_ino)
            count++;
    }
    assert(closedir(directory) == 0);
    return count;
}

static int worker_is_opening(pid_t thread_id) {
    char path[80];
    assert(snprintf(path, sizeof(path), "/proc/self/task/%ld/syscall",
                     (long) thread_id) < (int) sizeof(path));
    FILE* file = fopen(path, "r");
    assert(file != NULL);
    long operation = -1;
    int scanned = fscanf(file, "%ld", &operation);
    assert(fclose(file) == 0);
    if (scanned != 1) return 0;
#ifdef SYS_open
    if (operation == SYS_open) return 1;
#endif
#ifdef SYS_openat
    if (operation == SYS_openat) return 1;
#endif
    return 0;
}

static void rescue_fifo_open(void* opaque) {
    fifo_rescue_state_t* state = opaque;
    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    uv_mutex_lock(&state->mutex);
    while (!state->finished) {
        uint64_t now = uv_hrtime();
        if (now >= deadline) break;
        int status = uv_cond_timedwait(&state->condition, &state->mutex,
                                        deadline - now);
        assert(status == 0 || status == UV_ETIMEDOUT);
    }
    if (state->finished) {
        uv_mutex_unlock(&state->mutex);
        return;
    }
    state->used = 1;
    uv_mutex_unlock(&state->mutex);
    assert(chmod(state->path, 0600) == 0);
    int descriptor = open(state->path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    assert(descriptor >= 0);
    uv_mutex_lock(&state->mutex);
    while (!state->finished) uv_cond_wait(&state->condition, &state->mutex);
    uv_mutex_unlock(&state->mutex);
    assert(close(descriptor) == 0);
}

static void masked_open_done(uv_fs_t* request) {
    int* completed = request->data;
    *completed = 1;
}

static int prepare_sqpoll(uv_loop_t* loop, const char* regular_path) {
    if (uv_loop_configure(loop, UV_LOOP_USE_IO_URING_SQPOLL) != 0) return 0;
    uv_fs_t request = {0};
    int completed = 0;
    request.data = &completed;
    assert(uv_fs_open(loop, &request, regular_path, O_RDONLY, 0,
                       masked_open_done) == 0);
    int using_ring = request.work_req.done == NULL;
    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    while (!completed) {
        assert(uv_hrtime() < deadline);
        uv_run(loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    using_ring = using_ring && request.work_req.done == NULL;
    assert(request.result >= 0);
    assert(close((int) request.result) == 0);
    uv_fs_req_cleanup(&request);
    return using_ring;
}

typedef struct {
    int completed;
    ssize_t result;
} ring_open_state_t;

static void ring_open_done(uv_fs_t* request) {
    ring_open_state_t* state = request->data;
    state->result = request->result;
    state->completed = 1;
}

static int open_fifo_peer(const char* fifo, int flags) {
    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    for (;;) {
        int descriptor = open(fifo, flags | O_NONBLOCK | O_CLOEXEC);
        if (descriptor >= 0) return descriptor;
        if (errno != ENXIO && errno != EAGAIN && errno != EINTR) return -1;
        if (uv_hrtime() >= deadline) return -1;
        usleep(1000);
    }
}

static int finish_ring_open(uv_loop_t* loop, uv_fs_t* request,
                            ring_open_state_t* state, const char* fifo,
                            int peer_flags, int expect_cancel, int skip_ring) {
    int peer = -1;
    if (!expect_cancel) {
        peer = open_fifo_peer(fifo, peer_flags);
        if (peer < 0) return 1;
    }

    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    while (!state->completed && uv_hrtime() < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
        if (!state->completed) usleep(1000);
    }
    if (!state->completed) return 1;

    if (expect_cancel) {
        if (state->result >= 0) return 1;
    } else {
        if (state->result < 0) return 1;
        if (close((int) state->result) != 0) return 1;
        if (close(peer) != 0) return 1;
    }

    uv_fs_req_cleanup(request);
    if (!skip_ring) return 0;
    if (uv_loop_close(loop) != 0) return 1;
    return 77;
}

static int run_sqpoll_open_cancel_child(const char* fifo,
                                        const char* regular_path) {
    uv_loop_t loop;
    if (uv_loop_init(&loop) != 0) return 1;
    if (uv__kernel_version() < 0x060000) {
        fprintf(stderr, "io_uring FIFO cancel skipped: kernel %06x\n",
                uv__kernel_version());
        assert(uv_loop_close(&loop) == 0);
        return 77;
    }
    if (!prepare_sqpoll(&loop, regular_path)) {
        fprintf(stderr, "io_uring FIFO cancel skipped: SQPOLL unavailable\n");
        assert(uv_loop_close(&loop) == 0);
        return 77;
    }

    ring_open_state_t state = {0};
    uv_fs_t request = {0};
    request.data = &state;
    if (uv_fs_open(&loop, &request, fifo, O_WRONLY | O_CREAT, 0600,
                   ring_open_done) != 0) {
        uv_fs_req_cleanup(&request);
        assert(uv_loop_close(&loop) == 0);
        return 1;
    }

    uint64_t dispatch_deadline = uv_hrtime() + UINT64_C(2000000000);
    while (request.work_req.done == NULL && !state.completed &&
           uv_hrtime() < dispatch_deadline) {
        uv_run(&loop, UV_RUN_NOWAIT);
        usleep(1000);
    }
    if (state.completed) {
        fprintf(stderr, "io_uring FIFO cancel failed: open completed early (%zd)\n",
                state.result);
        uv_fs_req_cleanup(&request);
        assert(uv_loop_close(&loop) == 0);
        return 1;
    }
    if (request.work_req.done != NULL) {
        fprintf(stderr, "io_uring FIFO cancel skipped: request used threadpool\n");
        return finish_ring_open(&loop, &request, &state, fifo,
                                O_RDONLY, 0, 1);
    }

    uint64_t settle_deadline = uv_hrtime() + UINT64_C(100000000);
    while (!state.completed && uv_hrtime() < settle_deadline) {
        uv_run(&loop, UV_RUN_NOWAIT);
        usleep(1000);
    }
    if (state.completed) {
        fprintf(stderr, "io_uring FIFO cancel failed: open completed before cancel (%zd)\n",
                state.result);
        uv_fs_req_cleanup(&request);
        assert(uv_loop_close(&loop) == 0);
        return 1;
    }

    uint64_t cancel_start = uv_hrtime();
    int cancel_status = UV_EBUSY;
    for (int attempt = 0; attempt < 200 && cancel_status == UV_EBUSY &&
         !state.completed; attempt++) {
        cancel_status = uv_cancel((uv_req_t*) &request);
        if (cancel_status == UV_EBUSY) usleep(1000);
    }
    uint64_t cancel_elapsed = uv_hrtime() - cancel_start;
    if (cancel_elapsed > UINT64_C(1000000000)) {
        fprintf(stderr, "io_uring FIFO cancel failed: cancel took too long\n");
        return 1;
    }
    if (cancel_status != 0) {
        fprintf(stderr, "io_uring FIFO cancel skipped: uv_cancel=%d\n",
                cancel_status);
        return finish_ring_open(&loop, &request, &state, fifo,
                                O_RDONLY, 0, 1);
    }
    int result = finish_ring_open(&loop, &request, &state, fifo,
                                  O_RDONLY, 1, 0);
    if (result != 0) return result;

    uv_fs_t verification = {0};
    int verification_done = 0;
    verification.data = &verification_done;
    assert(uv_fs_open(&loop, &verification, regular_path, O_RDONLY, 0,
                      masked_open_done) == 0);
    uint64_t reuse_deadline = uv_hrtime() + UINT64_C(2000000000);
    while (!verification_done && uv_hrtime() < reuse_deadline) {
        uv_run(&loop, UV_RUN_NOWAIT);
        usleep(1000);
    }
    if (!verification_done || verification.result < 0) return 1;
    assert(close((int) verification.result) == 0);
    uv_fs_req_cleanup(&verification);
    assert(uv_loop_close(&loop) == 0);
    return 0;
}

static int run_sqpoll_open_cancel_watchdog(const char* executable,
                                           const char* fifo,
                                           const char* regular_path) {
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        execl(executable, executable, "--sqpoll-open-cancel-child", fifo,
              regular_path, (char*) NULL);
        _exit(127);
    }

    uint64_t deadline = uv_hrtime() + UINT64_C(5000000000);
    int status;
    for (;;) {
        pid_t result = waitpid(child, &status, WNOHANG);
        if (result == child) break;
        if (result < 0 && errno != EINTR) {
            kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
            return 1;
        }
        if (uv_hrtime() >= deadline) {
            kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
            return 1;
        }
        usleep(1000);
    }
    if (!WIFEXITED(status)) return 1;
    return WEXITSTATUS(status);
}

static int check_masked_fifo_teardown(uv_loop_t* restore_loop, const char* fifo,
                                      const char* regular_path, int use_sqpoll,
                                      int writing, int path_state, mode_t fifo_mode) {
    TJSRuntime* runtime = TJS_NewRuntime();
    assert(runtime != NULL);
    JSContext* context = TJS_GetMainContext(runtime);
    uv_loop_t* loop = TJS_GetLoop(runtime);
    if (use_sqpoll && !prepare_sqpoll(loop, regular_path)) {
        TJS_FreeRuntime(runtime);
        return 0;
    }
    char rescue_path[256];
    assert(snprintf(rescue_path, sizeof(rescue_path), "%s.original", fifo) <
           (int) sizeof(rescue_path));
    assert(link(fifo, rescue_path) == 0);
    assert(chmod(fifo, fifo_mode) == 0);
    struct stat identity;
    assert(stat(fifo, &identity) == 0);
    int descriptors = fifo_descriptor_count(&identity);
    signal_mask_state_t mask_state = {0};
    set_worker_signal_mask(loop, &mask_state);
    pid_t blocked_thread = mask_state.thread_id;

    JSValue module = JS_NewObject(context);
    assert(!JS_IsException(module));
    tjs__mod_asyncfs_init(context, module);
    assert(!JS_HasException(context));
    JSValue open_function = JS_GetPropertyStr(context, module, "open");
    assert(JS_IsFunction(context, open_function));
    JSValue arguments[] = {
        JS_NewString(context, fifo), JS_NewString(context, writing ? "w" : "r"),
    };
    JSValue pending = JS_Call(context, open_function, module, 2, arguments);
    assert(!JS_IsException(pending));
    assert(JS_PromiseState(context, pending) == JS_PROMISE_PENDING);
    uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
    while (!worker_is_opening(blocked_thread)) {
        assert(uv_hrtime() < deadline);
        uv_sleep(1);
    }
    assert(fifo_descriptor_count(&identity) == descriptors);
    if (path_state != FIFO_UNCHANGED) assert(unlink(fifo) == 0);
    if (path_state == FIFO_REPLACED) {
        assert(mkfifo(fifo, 0600) == 0);
        struct stat replacement;
        assert(stat(fifo, &replacement) == 0);
        assert(replacement.st_dev != identity.st_dev ||
               replacement.st_ino != identity.st_ino);
    }
    JS_FreeValue(context, arguments[0]);
    JS_FreeValue(context, arguments[1]);
    JS_FreeValue(context, pending);
    JS_FreeValue(context, open_function);
    JS_FreeValue(context, module);

    fifo_rescue_state_t rescue = { .path = rescue_path };
    assert(uv_mutex_init(&rescue.mutex) == 0);
    assert(uv_cond_init(&rescue.condition) == 0);
    uv_thread_t rescue_thread;
    assert(uv_thread_create(&rescue_thread, rescue_fifo_open, &rescue) == 0);
    TJS_FreeRuntime(runtime);
    uv_mutex_lock(&rescue.mutex);
    rescue.finished = 1;
    uv_cond_signal(&rescue.condition);
    uv_mutex_unlock(&rescue.mutex);
    assert(uv_thread_join(&rescue_thread) == 0);
    uv_cond_destroy(&rescue.condition);
    uv_mutex_destroy(&rescue.mutex);
    assert(fifo_descriptor_count(&identity) == descriptors);
    mask_state.restoring = 1;
    set_worker_signal_mask(restore_loop, &mask_state);
    assert(mask_state.thread_id == blocked_thread);
    assert(unlink(rescue_path) == 0);
    if (path_state != FIFO_UNLINKED) assert(unlink(fifo) == 0);
    assert(mkfifo(fifo, 0666) == 0);
    assert(!rescue.used);
    return 1;
}

static void check_masked_open_results(uv_loop_t* loop, const char* regular_path) {
    signal_mask_state_t mask_state = {0};
    set_worker_signal_mask(loop, &mask_state);
    pid_t masked_thread = mask_state.thread_id;
    const char* paths[] = { regular_path, "" };
    for (unsigned index = 0; index < ARRAY_SIZE(paths); index++) {
        uv_fs_t request;
        int completed = 0;
        request.data = &completed;
        assert(uv_fs_open_threadpool(loop, &request, paths[index], O_RDONLY, 0,
                                      masked_open_done) == 0);
        assert(request.work_req.done != NULL);
        while (!completed) uv_run(loop, UV_RUN_ONCE);
        if (index == 0) {
            assert(request.result >= 0);
            assert(close((int) request.result) == 0);
        } else {
            assert(request.result == UV_ENOENT);
        }
        uv_fs_req_cleanup(&request);
        mask_state.inspecting = 1;
        set_worker_signal_mask(loop, &mask_state);
        assert(mask_state.thread_id == masked_thread);
    }
    mask_state.restoring = 1;
    set_worker_signal_mask(loop, &mask_state);
}

static void on_active(uv_fs_t* request) {
    state_t* state = request->data;
    state->active_done = request->result;
}

static void on_queued(uv_fs_t* request) {
    state_t* state = request->data;
    state->queued_done = request->result;
}

static void on_regular(uv_fs_t* request) {
    state_t* state = request->data;
    state->regular_done = request->result;
}

static void on_reserved_signal(uv_signal_t* handle, int signum) {
    (void)handle;
    (void)signum;
}

static void occupy_signal_handler(int signum) {
    (void)signum;
}

static void occupy_realtime_signals(void) {
    struct sigaction action = {0};
    action.sa_handler = occupy_signal_handler;
    assert(sigfillset(&action.sa_mask) == 0);
    for (int signum = SIGRTMIN; signum <= SIGRTMAX; signum++)
        assert(sigaction(signum, &action, NULL) == 0);
}

static void before_fifo_open(uv_work_t* request) {
    preopen_state_t* state = request->data;
    if (uv__work_interrupt_requested(&request->work_req)) {
        state->result = UV_ECANCELED;
        return;
    }
    atomic_store_explicit(&state->entered, 1, memory_order_release);
    uv_mutex_lock(&state->gate_mutex);
    while (!atomic_load_explicit(&state->allow_open, memory_order_acquire))
        uv_cond_wait(&state->gate_cond, &state->gate_mutex);
    uv_mutex_unlock(&state->gate_mutex);
    if (state->skip_open) return;
    int fd = open(state->fifo, O_RDONLY);
    state->result = fd < 0 ? UV__ERR(errno) : 0;
    if (fd >= 0) close(fd);
}

static void after_fifo_open(uv_work_t* request, int status) {
    preopen_state_t* state = request->data;
    if (status < 0) state->result = status;
    atomic_store_explicit(&state->after_done, 1, memory_order_release);
}

static void interrupt_before_fifo_open(void* opaque) {
    preopen_state_t* state = opaque;
    state->interrupt_result = uv__work_interrupt(&state->request.work_req);
}

static _Thread_local state_t* dequeue_gate;

static void gate_next_dequeue(uv_work_t* request) {
    dequeue_gate = request->data;
}

int __real_pthread_mutex_unlock(pthread_mutex_t* mutex);

int __wrap_pthread_mutex_unlock(pthread_mutex_t* mutex) {
    int result = __real_pthread_mutex_unlock(mutex);
    state_t* state = dequeue_gate;
    if (state && mutex != &state->loop.wq_mutex) {
        dequeue_gate = NULL;
        atomic_store_explicit(&state->dequeued, 1, memory_order_release);
        uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
        while (!uv__work_interrupt_requested(&state->active.work_req)) {
            assert(uv_hrtime() < deadline);
            usleep(1000);
        }
    }
    return result;
}

int main(int argc, char** argv) {
#if defined(_WIN32) || !defined(__linux__)
    return 77;
#else
    int use_sqpoll = argc == 2 && strcmp(argv[1], "--sqpoll") == 0;
    int signal_conflict = argc == 2 && strcmp(argv[1], "--signal-conflict") == 0;
    int signal_exhaustion = argc == 2 && strcmp(argv[1], "--signal-exhaustion") == 0;
    int sqpoll_open_cancel = argc == 2 &&
        strcmp(argv[1], "--sqpoll-open-cancel") == 0;
    int sqpoll_open_cancel_child = argc == 4 &&
        strcmp(argv[1], "--sqpoll-open-cancel-child") == 0;
    assert(argc == 1 || use_sqpoll || signal_conflict || signal_exhaustion ||
           sqpoll_open_cancel || sqpoll_open_cancel_child);
    assert(setenv("UV_THREADPOOL_SIZE", "1", 1) == 0);
    assert(setenv("UV_USE_IO_URING",
                  use_sqpoll || sqpoll_open_cancel || sqpoll_open_cancel_child
                      ? "1" : "0", 1) == 0);
    assert(uv__threadpool_interrupt_reserved() == 0);
    if (sqpoll_open_cancel_child)
        return run_sqpoll_open_cancel_child(argv[2], argv[3]);
    if (signal_exhaustion) occupy_realtime_signals();
    uv_loop_t occupied_loop;
    uv_signal_t occupied_signal;
    const int occupied_signum = SIGRTMIN + 5;
    if (signal_conflict) {
        assert(uv_loop_init(&occupied_loop) == 0);
        assert(uv_signal_init(&occupied_loop, &occupied_signal) == 0);
        assert(uv_signal_start(&occupied_signal, on_reserved_signal, occupied_signum) == 0);
    }

    char fifo[] = "/tmp/circujs-fifo-interrupt.XXXXXX";
    int placeholder = mkstemp(fifo);
    assert(placeholder >= 0);
    close(placeholder);
    unlink(fifo);
    assert(mkfifo(fifo, 0666) == 0);

    char regular_path[] = "/tmp/circujs-fifo-interrupt-regular.XXXXXX";
    int regular_fd = mkstemp(regular_path);
    assert(regular_fd >= 0);
    close(regular_fd);
    if (sqpoll_open_cancel) {
        int child_result = run_sqpoll_open_cancel_watchdog(argv[0], fifo,
                                                           regular_path);
        unlink(fifo);
        unlink(regular_path);
        return child_result;
    }

    state_t state = {0};
    int result = 0;
    assert(uv_loop_init(&state.loop) == 0);
    if (use_sqpoll && !prepare_sqpoll(&state.loop, regular_path)) {
        result = 77;
        goto cleanup;
    }
    if (signal_exhaustion) {
        signal_mask_state_t mask_state = {0};
        set_worker_signal_mask(&state.loop, &mask_state);
        assert(!uv__threadpool_interrupt_reserved());
        assert(uv__threadpool_interrupt_signal() < 0);
        for (int writing = 0; writing <= 1; writing++) {
            assert(check_masked_fifo_teardown(&state.loop, fifo, regular_path,
                                              0, writing, FIFO_UNCHANGED, 0600));
        }
        goto cleanup;
    }
    assert(uv_fs_interrupt_open(NULL) == UV_EINVAL);
    assert(uv_fs_open_is_pending(NULL) == UV_EINVAL);
    uv_fs_t unsupported = {0};
    unsupported.type = UV_FS;
    unsupported.fs_type = UV_FS_STAT;
    unsupported.loop = &state.loop;
    unsupported.cb = on_active;
    assert(uv_fs_interrupt_open(&unsupported) == UV_EINVAL);
    assert(uv_fs_open_is_pending(&unsupported) == UV_EINVAL);
    unsupported.fs_type = UV_FS_OPEN;
    assert(uv_fs_interrupt_open(&unsupported) == UV_ENOSYS);
    assert(uv_fs_open_is_pending(&unsupported) == UV_ENOSYS);
    uv_fs_t synchronous;
    int synchronous_fd = uv_fs_open(NULL, &synchronous, regular_path, O_RDONLY, 0, NULL);
    assert(synchronous_fd >= 0);
    assert(uv_fs_interrupt_open(&synchronous) == UV_EINVAL);
    assert(uv_fs_open_is_pending(&synchronous) == UV_EINVAL);
    uv_fs_req_cleanup(&synchronous);
    uv_fs_close(NULL, &synchronous, synchronous_fd, NULL);
    uv_fs_req_cleanup(&synchronous);
    uv_work_t gate = { .data = &state };
    assert(uv_queue_work(&state.loop, &gate, gate_next_dequeue, NULL) == 0);
    assert(uv_fs_open_threadpool(&state.loop, &state.active, fifo, O_RDONLY, 0,
                                  on_active) == 0);
    assert(state.active.work_req.done != NULL);
    if (signal_conflict)
        assert(uv__threadpool_interrupt_signal() != occupied_signum);
    state.active.data = &state;

    uint64_t dequeue_deadline = uv_hrtime() + UINT64_C(2000000000);
    while (!atomic_load_explicit(&state.dequeued, memory_order_acquire)) {
        assert(uv_hrtime() < dequeue_deadline);
        usleep(1000);
    }
    assert(uv_fs_open_is_pending(&state.active) == 1);

    uv_signal_t reserved_signal;
    assert(uv_signal_init(&state.loop, &reserved_signal) == 0);
    assert(uv_signal_start(&reserved_signal, on_reserved_signal,
                           uv__threadpool_interrupt_signal()) == UV_EBUSY);
    uv_close((uv_handle_t*)&reserved_signal, NULL);

    assert(uv_fs_open_threadpool(&state.loop, &state.queued, fifo, O_RDONLY, 0,
                                  on_queued) == 0);
    assert(state.queued.work_req.done != NULL);
    state.queued.data = &state;
    assert(uv_fs_open_is_pending(&state.queued) == 1);
    assert(uv_fs_interrupt_open(&state.queued) == UV_EBUSY);
    assert(uv_cancel((uv_req_t*)&state.queued) == 0);
    assert(uv_fs_open_is_pending(&state.queued) == 0);

    assert(uv_cancel((uv_req_t*)&state.active) == UV_EBUSY);
    assert(uv_fs_interrupt_open(&state.active) == 0);
    assert(uv_fs_open_is_pending(&state.active) == 0);
    assert(state.active_done == 0);

    for (int attempt = 0; attempt < 2000 && (!state.active_done || !state.queued_done); attempt++) {
        uv_run(&state.loop, UV_RUN_NOWAIT);
        usleep(1000);
    }
    assert(state.active_done == UV__ERR(EINTR));
    assert(state.queued_done == UV_ECANCELED);

    assert(uv_fs_open_threadpool(&state.loop, &state.regular, regular_path,
                                  O_RDONLY, 0, on_regular) == 0);
    assert(state.regular.work_req.done != NULL);
    state.regular.data = &state;
    while (!state.regular_done) {
        uv_run(&state.loop, UV_RUN_NOWAIT);
        usleep(1000);
    }
    assert(state.regular_done >= 0);
    uv_fs_req_cleanup(&state.active);
    uv_fs_req_cleanup(&state.queued);
    uv_fs_close(NULL, &state.regular, state.regular_done, NULL);
    uv_fs_req_cleanup(&state.regular);

    preopen_state_t preopen = {0};
    preopen.fifo = fifo;
    preopen.request.data = &preopen;
    assert(uv_mutex_init(&preopen.gate_mutex) == 0);
    assert(uv_cond_init(&preopen.gate_cond) == 0);
    assert(uv_queue_work(&state.loop, &preopen.request,
                         before_fifo_open, after_fifo_open) == 0);
    for (int attempt = 0; attempt < 2000 &&
         !atomic_load_explicit(&preopen.entered, memory_order_acquire); attempt++)
        usleep(1000);
    assert(atomic_load_explicit(&preopen.entered, memory_order_acquire));

    uv_thread_t interrupt_thread;
    assert(uv_thread_create(&interrupt_thread, interrupt_before_fifo_open, &preopen) == 0);
    for (int attempt = 0; attempt < 2000 &&
         atomic_load_explicit(&preopen.request.work_req.interrupt_ack_count,
                              memory_order_acquire) == 0; attempt++)
        usleep(1000);
    assert(atomic_load_explicit(&preopen.request.work_req.interrupt_ack_count,
                                memory_order_acquire) > 0);
    uv_mutex_lock(&preopen.gate_mutex);
    atomic_store_explicit(&preopen.allow_open, 1, memory_order_release);
    uv_cond_signal(&preopen.gate_cond);
    uv_mutex_unlock(&preopen.gate_mutex);
    uv_thread_join(&interrupt_thread);
    assert(preopen.interrupt_result == 0);
    for (int attempt = 0; attempt < 2000 &&
         !atomic_load_explicit(&preopen.after_done, memory_order_acquire); attempt++) {
        uv_run(&state.loop, UV_RUN_NOWAIT);
        usleep(1000);
    }
    assert(atomic_load_explicit(&preopen.after_done, memory_order_acquire));
    assert(preopen.result == UV__ERR(EINTR));
    assert(atomic_load_explicit(&preopen.request.work_req.work_completed,
                                memory_order_acquire));
    uv_cond_destroy(&preopen.gate_cond);
    uv_mutex_destroy(&preopen.gate_mutex);

    preopen_state_t timed_out = {0};
    timed_out.skip_open = 1;
    timed_out.request.data = &timed_out;
    assert(uv_mutex_init(&timed_out.gate_mutex) == 0);
    assert(uv_cond_init(&timed_out.gate_cond) == 0);
    assert(uv_queue_work(&state.loop, &timed_out.request,
                         before_fifo_open, after_fifo_open) == 0);
    for (int attempt = 0; attempt < 2000 &&
         !atomic_load_explicit(&timed_out.entered, memory_order_acquire); attempt++)
        usleep(1000);
    assert(atomic_load_explicit(&timed_out.entered, memory_order_acquire));
    uint64_t interrupt_start = uv_hrtime();
    assert(uv__work_interrupt(&timed_out.request.work_req) == UV_EBUSY);
    assert(uv_hrtime() - interrupt_start >= UINT64_C(1000000000));
    assert(atomic_load_explicit(&timed_out.request.work_req.interrupt_ack_count,
                                memory_order_acquire) > 0);
    assert(!atomic_load_explicit(&timed_out.request.work_req.work_completed,
                                 memory_order_acquire));
    assert(!atomic_load_explicit(&timed_out.after_done, memory_order_acquire));
    uv_mutex_lock(&timed_out.gate_mutex);
    atomic_store_explicit(&timed_out.allow_open, 1, memory_order_release);
    uv_cond_signal(&timed_out.gate_cond);
    uv_mutex_unlock(&timed_out.gate_mutex);
    for (int attempt = 0; attempt < 2000 &&
         !atomic_load_explicit(&timed_out.after_done, memory_order_acquire); attempt++) {
        uv_run(&state.loop, UV_RUN_NOWAIT);
        usleep(1000);
    }
    assert(atomic_load_explicit(&timed_out.after_done, memory_order_acquire));
    assert(timed_out.result == 0);
    uv_cond_destroy(&timed_out.gate_cond);
    uv_mutex_destroy(&timed_out.gate_mutex);

    const int path_states[] = { FIFO_UNLINKED, FIFO_REPLACED, FIFO_UNCHANGED };
    for (unsigned index = 0; index < ARRAY_SIZE(path_states); index++) {
        for (int writing = 0; writing <= 1; writing++) {
            if (!check_masked_fifo_teardown(&state.loop, fifo, regular_path,
                                             use_sqpoll, writing, path_states[index],
                                             writing ? 0200 : 0400)) {
                result = 77;
                goto cleanup;
            }
        }
    }
    check_masked_open_results(&state.loop, regular_path);

    state.regular_done = 0;
    assert(uv_fs_open_threadpool(&state.loop, &state.regular, regular_path,
                                  O_RDONLY, 0, on_regular) == 0);
    assert(state.regular.work_req.done != NULL);
    state.regular.data = &state;
    while (!state.regular_done) {
        uv_run(&state.loop, UV_RUN_NOWAIT);
        usleep(1000);
    }
    assert(state.regular_done >= 0);
    uv_fs_req_cleanup(&state.regular);
    uv_fs_close(NULL, &state.regular, state.regular_done, NULL);
    uv_fs_req_cleanup(&state.regular);
cleanup:
    assert(uv_loop_close(&state.loop) == 0);
    if (signal_conflict) {
        assert(occupied_signal.signum == occupied_signum);
        assert(uv_signal_stop(&occupied_signal) == 0);
        uv_close((uv_handle_t*) &occupied_signal, NULL);
        uv_run(&occupied_loop, UV_RUN_DEFAULT);
        assert(uv_loop_close(&occupied_loop) == 0);
    }
    assert(unlink(fifo) == 0);
    assert(unlink(regular_path) == 0);
    if (result == 77) fprintf(stderr, "SQPOLL open backend unavailable\n");
    return result;
#endif
}
