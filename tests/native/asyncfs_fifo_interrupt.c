#include "uv-common.h"
#include "unix/internal.h"
#include <uv/embedder.h>

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    uv_loop_t loop;
    uv_fs_t active;
    uv_fs_t queued;
    uv_fs_t regular;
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

static int running(struct uv__work* work) {
    int result;
    if (work->loop == NULL) return 0;
    uv_mutex_lock(&work->loop->wq_mutex);
    result = atomic_load_explicit(&work->active_thread_valid, memory_order_acquire);
    uv_mutex_unlock(&work->loop->wq_mutex);
    return result;
}

static int post_open(uv_loop_t* loop, uv_fs_t* request, const char* path,
                     uv_fs_cb callback) {
    memset(request, 0, sizeof(*request));
    UV_REQ_INIT(request, UV_FS);
    request->fs_type = UV_FS_OPEN;
    request->result = 0;
    request->ptr = NULL;
    request->loop = loop;
    request->path = uv__strdup(path);
    request->flags = O_RDONLY;
    request->mode = 0;
    request->cb = callback;
    if (request->path == NULL) return UV_ENOMEM;
    uv__fs_post(loop, request);
    return 0;
}

int main(void) {
#if defined(_WIN32) || !defined(__linux__)
    return 77;
#else
    setenv("UV_THREADPOOL_SIZE", "1", 1);
    setenv("UV_USE_IO_URING", "0", 1);
    assert(uv__threadpool_interrupt_reserved() == 0);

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

    state_t state = {0};
    assert(uv_loop_init(&state.loop) == 0);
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
    assert(post_open(&state.loop, &state.active, fifo, on_active) == 0);
    state.active.data = &state;

    for (int attempt = 0; attempt < 2000 && !running(&state.active.work_req); attempt++)
        usleep(1000);
    if (!running(&state.active.work_req)) return 77;
    assert(uv_fs_open_is_pending(&state.active) == 1);

    uv_signal_t reserved_signal;
    assert(uv_signal_init(&state.loop, &reserved_signal) == 0);
    assert(uv_signal_start(&reserved_signal, on_reserved_signal,
                           uv__threadpool_interrupt_signal()) == UV_EBUSY);
    uv_close((uv_handle_t*)&reserved_signal, NULL);

    assert(post_open(&state.loop, &state.queued, fifo, on_queued) == 0);
    state.queued.data = &state;
    assert(uv_fs_open_is_pending(&state.queued) == 1);
    assert(uv_fs_interrupt_open(&state.queued) == UV_EBUSY);
    assert(uv_cancel((uv_req_t*)&state.queued) == 0);
    assert(uv_fs_open_is_pending(&state.queued) == 0);

    int interrupted = UV_EBUSY;
    for (int attempt = 0; attempt < 2000 && interrupted == UV_EBUSY; attempt++) {
        interrupted = uv_fs_interrupt_open(&state.active);
        if (interrupted == UV_EBUSY) usleep(1000);
    }
    assert(interrupted == 0);
    assert(uv_fs_open_is_pending(&state.active) == 0);
    assert(state.active_done == 0);

    for (int attempt = 0; attempt < 2000 && (!state.active_done || !state.queued_done); attempt++) {
        uv_run(&state.loop, UV_RUN_NOWAIT);
        usleep(1000);
    }
    assert(state.active_done == UV__ERR(EINTR));
    assert(state.queued_done == UV_ECANCELED);

    assert(post_open(&state.loop, &state.regular, regular_path, on_regular) == 0);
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

    state.regular_done = 0;
    assert(post_open(&state.loop, &state.regular, regular_path, on_regular) == 0);
    state.regular.data = &state;
    while (!state.regular_done) {
        uv_run(&state.loop, UV_RUN_NOWAIT);
        usleep(1000);
    }
    assert(state.regular_done >= 0);
    uv_fs_req_cleanup(&state.regular);
    uv_fs_close(NULL, &state.regular, state.regular_done, NULL);
    uv_fs_req_cleanup(&state.regular);
    assert(uv_loop_close(&state.loop) == 0);
    unlink(fifo);
    unlink(regular_path);
    return 0;
#endif
}
