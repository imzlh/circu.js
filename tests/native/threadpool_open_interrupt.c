#include <uv.h>
#include <uv/embedder.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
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

#ifdef TEST_INTERRUPT_INIT_FORK
static uv_sem_t reservation_gate;
static _Atomic int reservation_ready;
static pid_t reservation_owner;
static _Thread_local int reservation_acquired;

int __real_sigaction(int signum, const struct sigaction *action, struct sigaction *previous);
int __real_pthread_sigmask(int how, const sigset_t *mask, sigset_t *previous);

int __wrap_sigaction(int signum, const struct sigaction *action, struct sigaction *previous) {
    int result = __real_sigaction(signum, action, previous);
    if (result == 0 && action && action->sa_handler != SIG_DFL && getpid() == reservation_owner) {
        reservation_acquired = 1;
        atomic_store_explicit(&reservation_ready, 1, memory_order_release);
        uv_sem_wait(&reservation_gate);
    }
    return result;
}

int __wrap_pthread_sigmask(int how, const sigset_t *mask, sigset_t *previous) {
    int result = __real_pthread_sigmask(how, mask, previous);
    if (result == 0 && how == SIG_SETMASK && mask && !previous &&
        reservation_acquired && getpid() == reservation_owner) {
        reservation_acquired = 0;
        atomic_store_explicit(&reservation_ready, 2, memory_order_release);
        uv_sem_wait(&reservation_gate);
    }
    return result;
}
#endif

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

static void check_pool(uv_loop_t *loop, const char *path) {
    check_cancelled_open(loop, path, O_RDONLY);
    check_cancelled_open(loop, path, O_WRONLY);
    check_fifo_rendezvous(loop, path);
}

static void check_occupied_signal(uv_loop_t *loop, int watcher_conflict, int expected) {
    if (watcher_conflict) {
        CHECK(occupied_callback_deliveries == expected);
        CHECK(raise(preferred_signal()) == 0);
        uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
        while (occupied_callback_deliveries == expected && uv_hrtime() < deadline) {
            uv_run(loop, UV_RUN_NOWAIT);
            uv_sleep(1);
        }
        CHECK(occupied_callback_deliveries == expected + 1);
    } else {
        struct sigaction current;
        CHECK(sigaction(preferred_signal(), NULL, &current) == 0);
        CHECK(current.sa_handler == occupied_signal_handler);
        CHECK(occupied_signal_deliveries == expected);
        CHECK(raise(preferred_signal()) == 0);
        CHECK(occupied_signal_deliveries == expected + 1);
    }
}

static void close_loop(uv_loop_t *loop, uv_signal_t *watcher) {
    if (watcher) {
        CHECK(uv_signal_stop(watcher) == 0);
        uv_close((uv_handle_t *) watcher, NULL);
        uv_run(loop, UV_RUN_DEFAULT);
    }
    CHECK(uv_loop_close(loop) == 0);
    uv_library_shutdown();
}

static int wait_for_child(pid_t child) {
    uint64_t deadline = uv_hrtime() + UINT64_C(8000000000);
    int status;
    for (;;) {
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) {
            if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 1;
            fprintf(stderr, "forked pool failed with wait status %d\n", status);
            return 0;
        }
        if (waited < 0 && errno != EINTR) {
            perror("waitpid");
            return 0;
        }
        if (uv_hrtime() >= deadline) break;
        uv_sleep(1);
    }
    CHECK(kill(child, SIGKILL) == 0 || errno == ESRCH);
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    CHECK(waited == child);
    fprintf(stderr, "forked pool exceeded its eight-second deadline\n");
    return 0;
}

#ifdef TEST_INTERRUPT_INIT_FORK
static void initialize_work(uv_work_t *request) {
    (void) request;
}

static void initialized_work(uv_work_t *request, int status) {
    (void) request;
    CHECK(status == 0);
}

static void initialize_pool(void *opaque) {
    (void) opaque;
    uv_loop_t loop;
    uv_work_t request;
    CHECK(uv_loop_init(&loop) == 0);
    CHECK(uv_queue_work(&loop, &request, initialize_work, initialized_work) == 0);
    uv_run(&loop, UV_RUN_DEFAULT);
    CHECK(uv_loop_close(&loop) == 0);
}

static int check_initializing_fork(uv_loop_t *loop, const char *path) {
    CHECK(uv_sem_init(&reservation_gate, 0) == 0);
    reservation_owner = getpid();
    uv_thread_t initializer;
    CHECK(uv_thread_create(&initializer, initialize_pool, NULL) == 0);
    int children_passed = 1;
    for (int phase = 1; phase <= 2; phase++) {
        uint64_t deadline = uv_hrtime() + UINT64_C(2000000000);
        while (atomic_load_explicit(&reservation_ready, memory_order_acquire) < phase &&
               uv_hrtime() < deadline)
            uv_sleep(1);
        if (atomic_load_explicit(&reservation_ready, memory_order_acquire) != phase) {
            fprintf(stderr, "reservation phase %d was not reached\n", phase);
            children_passed = 0;
            break;
        }
        pid_t child = fork();
        if (child == 0) {
            CHECK(uv_loop_fork(loop) == 0);
            check_pool(loop, path);
            check_occupied_signal(loop, 0, 0);
            close_loop(loop, NULL);
            _exit(0);
        }
        uv_sem_post(&reservation_gate);
        if (child < 0 || !wait_for_child(child)) {
            children_passed = 0;
            break;
        }
    }
    uv_sem_post(&reservation_gate);
    uv_sem_post(&reservation_gate);
    CHECK(uv_thread_join(&initializer) == 0);
    uv_sem_destroy(&reservation_gate);
    reservation_owner = 0;
    return children_passed;
}
#endif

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
#ifdef TEST_INTERRUPT_INIT_FORK
    if (signal_conflict && !check_initializing_fork(&loop, fifo)) {
        close_loop(&loop, NULL);
        CHECK(sigaction(preferred_signal(), &previous, NULL) == 0);
        CHECK(unlink(fifo) == 0);
        CHECK(rmdir(directory) == 0);
        return 1;
    }
#endif
    check_pool(&loop, fifo);
    if (signal_conflict || watcher_conflict)
        check_occupied_signal(&loop, watcher_conflict, 0);

    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(uv_loop_fork(&loop) == 0);
        check_pool(&loop, fifo);
        if (signal_conflict || watcher_conflict)
            check_occupied_signal(&loop, watcher_conflict, 1);
        close_loop(&loop, watcher_conflict ? &occupied_watcher : NULL);
        _exit(0);
    }
    int child_passed = wait_for_child(child);
    if (child_passed) {
        check_pool(&loop, fifo);
        if (signal_conflict || watcher_conflict)
            check_occupied_signal(&loop, watcher_conflict, 1);
    }
    close_loop(&loop, watcher_conflict ? &occupied_watcher : NULL);
    if (signal_conflict) {
        struct sigaction current;
        CHECK(sigaction(preferred_signal(), NULL, &current) == 0);
        CHECK(current.sa_handler == occupied_signal_handler);
        CHECK(sigaction(preferred_signal(), &previous, NULL) == 0);
    }

    CHECK(unlink(fifo) == 0);
    CHECK(rmdir(directory) == 0);
    return child_passed ? 0 : 1;
}
