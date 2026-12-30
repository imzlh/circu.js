#include <uv.h>
#include <uv/embedder.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static volatile sig_atomic_t occupied_signal_deliveries;
static int occupied_callback_deliveries;

static void occupied_signal_handler(int signum) {
    (void) signum;
    occupied_signal_deliveries++;
}

static int preferred_signal(void) {
#if defined(__linux__) && defined(SIGRTMIN) && defined(SIGRTMAX)
    return SIGRTMIN + 5;
#else
    return SIGUSR2;
#endif
}

static void occupied_signal_callback(uv_signal_t *handle, int signum) {
    (void) handle;
    CHECK(signum == preferred_signal());
    occupied_callback_deliveries++;
}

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

int main(int argc, char **argv) {
    int signal_conflict = argc == 2 && strcmp(argv[1], "--signal-conflict") == 0;
    int watcher_conflict = argc == 2 && strcmp(argv[1], "--watcher-conflict") == 0;
    CHECK(argc == 1 || signal_conflict || watcher_conflict);
    struct sigaction previous;
    if (signal_conflict) {
        struct sigaction action;
        memset(&action, 0, sizeof(action));
        action.sa_handler = occupied_signal_handler;
        CHECK(sigemptyset(&action.sa_mask) == 0);
        CHECK(sigaction(preferred_signal(), &action, &previous) == 0);
    }
    char directory[] = "/tmp/cno-open-interrupt-XXXXXX";
    CHECK(setenv("UV_THREADPOOL_SIZE", "2", 1) == 0);
    CHECK(mkdtemp(directory) != NULL);

    char fifo[sizeof(directory) + sizeof("/fifo")];
    CHECK(snprintf(fifo, sizeof(fifo), "%s/fifo", directory) <
          (int) sizeof(fifo));
    CHECK(mkfifo(fifo, 0600) == 0);

    uv_loop_t loop;
    CHECK(uv_loop_init(&loop) == 0);
    uv_signal_t occupied_watcher;
    if (watcher_conflict) {
        CHECK(uv_signal_init(&loop, &occupied_watcher) == 0);
        CHECK(uv_signal_start(&occupied_watcher, occupied_signal_callback, preferred_signal()) == 0);
    }
    check_cancelled_open(&loop, fifo, O_RDONLY);
    check_cancelled_open(&loop, fifo, O_WRONLY);
    check_fifo_rendezvous(&loop, fifo);
    if (watcher_conflict) {
        CHECK(occupied_callback_deliveries == 0);
        CHECK(raise(preferred_signal()) == 0);
        uint64_t deadline = uv_hrtime() + UINT64_C(5000000000);
        while (occupied_callback_deliveries == 0 && uv_hrtime() < deadline) {
            uv_run(&loop, UV_RUN_NOWAIT);
            uv_sleep(1);
        }
        CHECK(occupied_callback_deliveries == 1);
        CHECK(uv_signal_stop(&occupied_watcher) == 0);
        uv_close((uv_handle_t *) &occupied_watcher, NULL);
        uv_run(&loop, UV_RUN_DEFAULT);
    }
    CHECK(uv_loop_close(&loop) == 0);
    if (signal_conflict) {
        struct sigaction current;
        CHECK(sigaction(preferred_signal(), NULL, &current) == 0);
        CHECK(current.sa_handler == occupied_signal_handler);
        CHECK(occupied_signal_deliveries == 0);
        CHECK(raise(preferred_signal()) == 0);
        CHECK(occupied_signal_deliveries == 1);
        CHECK(sigaction(preferred_signal(), &previous, NULL) == 0);
    }

    CHECK(unlink(fifo) == 0);
    CHECK(rmdir(directory) == 0);
    return 0;
}
