#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "private.h"
#include <uv/embedder.h>

#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef WNOWAIT
int main(void) {
    return 77;
}
#else

typedef struct AdoptionProbe AdoptionProbe;

typedef struct {
    uv_loop_t loop;
    unsigned callbacks;
    unsigned closed;
} AdoptionTest;

struct AdoptionProbe {
    AdoptionTest *test;
    uv_process_adopt_t adopted;
    uv_process_rusage_t usage;
    AdoptionProbe *sync_sibling;
    pid_t pid;
    int gate;
    int expected_exit;
    int expected_signal;
    int expected_error;
    unsigned watchdog_slot;
    unsigned callbacks;
    bool capture;
    bool defer_close;
    bool closed;
};

static volatile sig_atomic_t watchdog_pids[16];
static unsigned watchdog_count;

static void timeout(int signum) {
    (void)signum;
    for (unsigned index = 0; index < countof(watchdog_pids); index++) {
        pid_t pid = (pid_t)watchdog_pids[index];
        if (pid <= 0) continue;
        pid_t waited;
        do { waited = waitpid(pid, NULL, WNOHANG); }
        while (waited < 0 && errno == EINTR);
        if (waited != 0) continue;
        (void)kill(pid, SIGKILL);
        do { waited = waitpid(pid, NULL, 0); }
        while (waited < 0 && errno == EINTR);
    }
    _exit(124);
}

static void begin_test(AdoptionTest *test) {
    memset(test, 0, sizeof(*test));
    CHECK_EQ(uv_loop_init(&test->loop), 0);
}

static void close_gate(AdoptionProbe *probe) {
    if (probe->gate < 0) return;
    CHECK_EQ(close(probe->gate), 0);
    probe->gate = -1;
}

static void spawn_child(AdoptionTest *test, AdoptionProbe *probe, int status) {
    int gate[2];
    int ready[2];
    CHECK_EQ(pipe(gate), 0);
    CHECK_EQ(pipe(ready), 0);
    memset(probe, 0, sizeof(*probe));
    probe->test = test;
    probe->gate = gate[1];
    probe->expected_exit = status;
    CHECK_LT(watchdog_count, countof(watchdog_pids));
    probe->watchdog_slot = watchdog_count++;
    pid_t pid = fork();
    CHECK_GE(pid, 0);
    if (pid == 0) {
        CHECK_EQ(close(gate[1]), 0);
        CHECK_EQ(close(ready[0]), 0);
        size_t length = 8 * 1024 * 1024;
        volatile unsigned char *memory = malloc(length);
        CHECK(memory);
        for (size_t offset = 0; offset < length; offset += 4096)
            memory[offset] = (unsigned char)offset;
        memory[length - 1] = 1;
        ssize_t written;
        do { written = write(ready[1], "r", 1); }
        while (written < 0 && errno == EINTR);
        CHECK_EQ(written, 1);
        CHECK_EQ(close(ready[1]), 0);
        char marker;
        ssize_t received;
        do { received = read(gate[0], &marker, 1); }
        while (received < 0 && errno == EINTR);
        CHECK_EQ(received, 1);
        CHECK_EQ(marker, 'x');
        _exit(status);
    }
    probe->pid = pid;
    watchdog_pids[probe->watchdog_slot] = (sig_atomic_t)pid;
    CHECK_EQ(close(gate[0]), 0);
    CHECK_EQ(close(ready[1]), 0);
    char marker;
    ssize_t received;
    do { received = read(ready[0], &marker, 1); }
    while (received < 0 && errno == EINTR);
    CHECK_EQ(received, 1);
    CHECK_EQ(marker, 'r');
    CHECK_EQ(close(ready[0]), 0);
}

static void release_child(AdoptionProbe *probe) {
    ssize_t written;
    do { written = write(probe->gate, "x", 1); }
    while (written < 0 && errno == EINTR);
    CHECK_EQ(written, 1);
    close_gate(probe);
}

static void await_zombie(AdoptionProbe *probe) {
    siginfo_t info;
    memset(&info, 0, sizeof(info));
    int result;
    do { result = waitid(P_PID, probe->pid, &info, WEXITED | WNOWAIT); }
    while (result < 0 && errno == EINTR);
    CHECK_EQ(result, 0);
    CHECK_EQ(info.si_pid, probe->pid);
    CHECK_EQ(info.si_code, CLD_EXITED);
    CHECK_EQ(info.si_status, probe->expected_exit);
}

static void check_usage(const AdoptionProbe *probe) {
    if (!probe->capture) return;
    CHECK_EQ(probe->usage.available, 1);
    CHECK_GT(probe->usage.usage.ru_maxrss, 0);
    CHECK_GE(probe->usage.usage.ru_utime.tv_sec, 0);
    CHECK_GE(probe->usage.usage.ru_utime.tv_usec, 0);
    CHECK_LT(probe->usage.usage.ru_utime.tv_usec, 1000000);
    CHECK_GE(probe->usage.usage.ru_stime.tv_sec, 0);
    CHECK_GE(probe->usage.usage.ru_stime.tv_usec, 0);
    CHECK_LT(probe->usage.usage.ru_stime.tv_usec, 1000000);
}

static void closed(uv_handle_t *handle) {
    AdoptionProbe *probe = handle->data;
    CHECK(!probe->closed);
    probe->closed = true;
    probe->test->closed++;
}

static void close_probe(AdoptionProbe *probe) {
    close_gate(probe);
    CHECK(!uv_is_closing((uv_handle_t *)&probe->adopted.handle));
    uv_close((uv_handle_t *)&probe->adopted.handle, closed);
}

static void complete_sync(AdoptionProbe *probe, bool cached) {
    CHECK_EQ(probe->callbacks, 0);
    if (cached && probe->capture) CHECK_EQ(probe->usage.available, 1);
    int64_t exit_status = -1;
    int term_signal = -1;
    CHECK_EQ(uv_process_adopt_wait(&probe->adopted, 1, &exit_status, &term_signal), 1);
    CHECK_EQ(exit_status, probe->expected_exit);
    CHECK_EQ(term_signal, probe->expected_signal);
    CHECK_EQ(probe->callbacks, 0);
    CHECK(!uv_is_active((uv_handle_t *)&probe->adopted.handle));
    CHECK_EQ(uv_process_kill(&probe->adopted.handle, 0), UV_ESRCH);
    check_usage(probe);
    watchdog_pids[probe->watchdog_slot] = 0;
    close_probe(probe);
}

static void exited(uv_process_adopt_t *adopted, int64_t exit_status,
                    int term_signal, int wait_error) {
    AdoptionProbe *probe = adopted->handle.data;
    CHECK_EQ(probe->callbacks, 0);
    CHECK_EQ(exit_status, probe->expected_exit);
    CHECK_EQ(term_signal, probe->expected_signal);
    CHECK_EQ(wait_error, probe->expected_error);
    CHECK(!uv_is_active((uv_handle_t *)&adopted->handle));
    CHECK_EQ(uv_process_kill(&adopted->handle, 0), UV_ESRCH);
    probe->callbacks++;
    probe->test->callbacks++;
    watchdog_pids[probe->watchdog_slot] = 0;
    if (wait_error == 0) check_usage(probe);
    else CHECK_EQ(probe->usage.available, 0);
    if (probe->sync_sibling) complete_sync(probe->sync_sibling, true);
    if (!probe->defer_close) close_probe(probe);
}

static void adopt_child(AdoptionProbe *probe) {
    CHECK_EQ(uv_process_adopt(&probe->test->loop, &probe->adopted, probe->pid, exited), 0);
    probe->adopted.handle.data = probe;
    CHECK_EQ(probe->callbacks, 0);
    CHECK(uv_is_active((uv_handle_t *)&probe->adopted.handle));
    int result = uv_process_capture_rusage(&probe->adopted.handle, &probe->usage);
    CHECK(result == 0 || result == UV_ENOSYS);
    probe->capture = result == 0;
    CHECK_EQ(probe->usage.available, 0);
}

static void finish_test(AdoptionTest *test, unsigned callbacks, unsigned closes) {
    CHECK_EQ(uv_run(&test->loop, UV_RUN_DEFAULT), 0);
    CHECK_EQ(test->callbacks, callbacks);
    CHECK_EQ(test->closed, closes);
    CHECK_EQ(uv_run(&test->loop, UV_RUN_NOWAIT), 0);
    CHECK_EQ(test->callbacks, callbacks);
    CHECK_EQ(test->closed, closes);
    CHECK_EQ(uv_loop_close(&test->loop), 0);
}

static void test_pre_registration_exit(void) {
    AdoptionTest test;
    AdoptionProbe probe;
    AdoptionProbe sibling;
    begin_test(&test);
    spawn_child(&test, &probe, 17);
    release_child(&probe);
    await_zombie(&probe);
    spawn_child(&test, &sibling, 19);
    probe.defer_close = true;
    adopt_child(&probe);
    adopt_child(&sibling);
    CHECK_EQ(test.callbacks, 0);
    CHECK_EQ(uv_run(&test.loop, UV_RUN_ONCE), 1);
    CHECK_EQ(probe.callbacks, 1);
    CHECK(!probe.closed);
    CHECK_EQ(sibling.callbacks, 0);
    close_probe(&probe);
    release_child(&sibling);
    finish_test(&test, 2, 2);
}

static void test_ownership_and_signal(void) {
    AdoptionTest test;
    AdoptionProbe live;
    AdoptionProbe detached;
    AdoptionProbe signalled;
    begin_test(&test);
    spawn_child(&test, &live, 23);
    adopt_child(&live);
    int64_t exit_status = -1;
    int term_signal = -1;
    CHECK_EQ(uv_process_adopt_wait(&live.adopted, 0, &exit_status, &term_signal), 0);
    CHECK_EQ(live.callbacks, 0);
    CHECK_EQ(live.usage.available, 0);
    uv_process_adopt_t rejected;
    unsigned char original[sizeof(rejected)];
    memset(&rejected, 0xa5, sizeof(rejected));
    memcpy(original, &rejected, sizeof(original));
    CHECK_EQ(uv_process_adopt(&test.loop, &rejected, live.pid, exited), UV_EBUSY);
    CHECK_EQ(memcmp(&rejected, original, sizeof(original)), 0);
    CHECK_EQ(uv_process_adopt(&test.loop, &rejected, 0, exited), UV_EINVAL);
    CHECK_EQ(memcmp(&rejected, original, sizeof(original)), 0);

    spawn_child(&test, &detached, 31);
    adopt_child(&detached);
    uv_close((uv_handle_t *)&detached.adopted.handle, closed);
    CHECK_EQ(waitpid(detached.pid, NULL, WNOHANG), 0);
    release_child(&detached);
    int status;
    pid_t waited;
    do { waited = waitpid(detached.pid, &status, 0); }
    while (waited < 0 && errno == EINTR);
    CHECK_EQ(waited, detached.pid);
    CHECK(WIFEXITED(status));
    CHECK_EQ(WEXITSTATUS(status), detached.expected_exit);
    watchdog_pids[detached.watchdog_slot] = 0;
    CHECK_EQ(uv_process_adopt(&test.loop, &rejected, detached.pid, exited),
              uv_translate_sys_error(ECHILD));
    CHECK_EQ(memcmp(&rejected, original, sizeof(original)), 0);

    spawn_child(&test, &signalled, 0);
    signalled.expected_signal = SIGTERM;
    adopt_child(&signalled);
    CHECK_EQ(uv_run(&test.loop, UV_RUN_NOWAIT), 1);
    CHECK_EQ(test.callbacks, 0);
    CHECK(uv_is_active((uv_handle_t *)&live.adopted.handle));
    CHECK(uv_is_active((uv_handle_t *)&signalled.adopted.handle));
    CHECK_EQ(uv_process_kill(&signalled.adopted.handle, SIGTERM), 0);
    release_child(&live);
    finish_test(&test, 2, 3);
    CHECK_EQ(detached.callbacks, 0);
}

static void test_cached_sibling_sync_wait(void) {
    AdoptionTest test;
    AdoptionProbe first;
    AdoptionProbe sibling;
    begin_test(&test);
    spawn_child(&test, &first, 37);
    spawn_child(&test, &sibling, 41);
    release_child(&first);
    release_child(&sibling);
    await_zombie(&first);
    await_zombie(&sibling);
    first.sync_sibling = &sibling;
    adopt_child(&first);
    adopt_child(&sibling);
    finish_test(&test, 1, 2);
    CHECK_EQ(first.callbacks, 1);
    CHECK_EQ(sibling.callbacks, 0);
}

static void test_stolen_wait_is_terminal(void) {
    AdoptionTest test;
    AdoptionProbe probe;
    begin_test(&test);
    spawn_child(&test, &probe, 0);
    adopt_child(&probe);
    release_child(&probe);
    pid_t waited;
    do { waited = waitpid(probe.pid, NULL, 0); }
    while (waited < 0 && errno == EINTR);
    CHECK_EQ(waited, probe.pid);
    watchdog_pids[probe.watchdog_slot] = 0;
    probe.expected_error = uv_translate_sys_error(ECHILD);
    finish_test(&test, 1, 1);
}

int main(void) {
    struct sigaction action;
    struct sigaction previous;
    memset(&action, 0, sizeof(action));
    action.sa_handler = timeout;
    sigemptyset(&action.sa_mask);
    CHECK_EQ(sigaction(SIGALRM, &action, &previous), 0);
    alarm(10);
    test_pre_registration_exit();
    test_ownership_and_signal();
    test_cached_sibling_sync_wait();
    test_stolen_wait_is_terminal();
    alarm(0);
    CHECK_EQ(sigaction(SIGALRM, &previous, NULL), 0);
    return 0;
}
#endif
