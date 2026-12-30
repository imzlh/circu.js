#include <uv.h>
#include <uv/embedder.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(condition) do {                                               \
    if (!(condition)) {                                                     \
        fprintf(stderr, "check failed at %s:%d: %s\n", __FILE__, __LINE__, \
                #condition);                                                \
        abort();                                                            \
    }                                                                       \
} while (0)

typedef struct {
    int completed;
    ssize_t result;
} OpenCompletion;

static void open_done(uv_fs_t *request) {
    OpenCompletion *completion = request->data;
    completion->result = request->result;
    completion->completed = 1;
}

static void wait_for_open(uv_loop_t *loop, OpenCompletion *completion) {
    uint64_t deadline = uv_hrtime() + UINT64_C(5000000000);
    while (!completion->completed && uv_hrtime() < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    CHECK(completion->completed);
}

static void cancel_blocked_open(uv_loop_t *loop, uv_fs_t *request) {
    uint64_t deadline = uv_hrtime() + UINT64_C(5000000000);
    for (;;) {
        int result = uv_fs_interrupt_open(request);
        if (result == 0)
            return;
        CHECK(result == UV_EBUSY);
        CHECK(uv_hrtime() < deadline);
        uv_run(loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
}

static void check_cancelled_open(uv_loop_t *loop,
                                 const char *path,
                                 int flags) {
    uv_fs_t request = { 0 };
    OpenCompletion completion = { 0 };
    request.data = &completion;
    CHECK(uv_fs_open_threadpool(loop, &request, path, flags, 0, open_done) == 0);
    CHECK(uv_fs_open_is_pending(&request) == 1);
    cancel_blocked_open(loop, &request);
    wait_for_open(loop, &completion);
    CHECK(completion.result == uv_translate_sys_error(EINTR));
    uv_fs_req_cleanup(&request);
}

static void check_fifo_rendezvous(uv_loop_t *loop, const char *path) {
    uv_fs_t reader = { 0 };
    uv_fs_t writer = { 0 };
    OpenCompletion reader_completion = { 0 };
    OpenCompletion writer_completion = { 0 };
    reader.data = &reader_completion;
    writer.data = &writer_completion;
    CHECK(uv_fs_open_threadpool(loop, &reader, path, O_RDONLY, 0, open_done) == 0);
    CHECK(uv_fs_open_threadpool(loop, &writer, path, O_WRONLY, 0, open_done) == 0);
    wait_for_open(loop, &reader_completion);
    wait_for_open(loop, &writer_completion);
    CHECK(reader_completion.result >= 0);
    CHECK(writer_completion.result >= 0);

    uv_fs_t close_request;
    CHECK(uv_fs_close(NULL, &close_request, (uv_file) reader_completion.result,
                      NULL) == 0);
    uv_fs_req_cleanup(&close_request);
    CHECK(uv_fs_close(NULL, &close_request, (uv_file) writer_completion.result,
                      NULL) == 0);
    uv_fs_req_cleanup(&close_request);
    uv_fs_req_cleanup(&reader);
    uv_fs_req_cleanup(&writer);
}

int main(void) {
    char directory[] = "/tmp/cno-open-interrupt-XXXXXX";
    CHECK(setenv("UV_THREADPOOL_SIZE", "2", 1) == 0);
    CHECK(mkdtemp(directory) != NULL);

    char fifo[sizeof(directory) + sizeof("/fifo")];
    CHECK(snprintf(fifo, sizeof(fifo), "%s/fifo", directory) <
          (int) sizeof(fifo));
    CHECK(mkfifo(fifo, 0600) == 0);

    uv_loop_t loop;
    CHECK(uv_loop_init(&loop) == 0);
    check_cancelled_open(&loop, fifo, O_RDONLY);
    check_cancelled_open(&loop, fifo, O_WRONLY);
    check_fifo_rendezvous(&loop, fifo);
    CHECK(uv_loop_close(&loop) == 0);

    CHECK(unlink(fifo) == 0);
    CHECK(rmdir(directory) == 0);
    return 0;
}
