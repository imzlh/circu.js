#include "uv-common.h"
#include "unix/internal.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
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
    assert(post_open(&state.loop, &state.active, fifo, on_active) == 0);
    state.active.data = &state;

    for (int attempt = 0; attempt < 2000 && !running(&state.active.work_req); attempt++)
        usleep(1000);
    if (!running(&state.active.work_req)) return 77;

    uv_signal_t reserved_signal;
    assert(uv_signal_init(&state.loop, &reserved_signal) == 0);
    assert(uv_signal_start(&reserved_signal, on_reserved_signal,
                           uv__threadpool_interrupt_signal()) == UV_EBUSY);
    uv_close((uv_handle_t*)&reserved_signal, NULL);

    assert(post_open(&state.loop, &state.queued, fifo, on_queued) == 0);
    state.queued.data = &state;
    assert(uv_cancel((uv_req_t*)&state.queued) == 0);

    int interrupted = UV_EBUSY;
    for (int attempt = 0; attempt < 2000 && interrupted == UV_EBUSY; attempt++) {
        interrupted = uv__work_interrupt(&state.active.work_req);
        if (interrupted == UV_EBUSY) usleep(1000);
    }
    assert(interrupted == 0);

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
    assert(uv_loop_close(&state.loop) == 0);
    unlink(fifo);
    unlink(regular_path);
    return 0;
#endif
}
