#include "private.h"
#include <uv/embedder.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct ProcessUsageProbe ProcessUsageProbe;

typedef struct {
    uv_loop_t loop;
    uv_timer_t watchdog;
    ProcessUsageProbe *probes;
    unsigned exited;
    unsigned closed;
    bool timed_out;
    bool supported;
    bool saved_first;
    uv_process_rusage_t first_snapshot;
} ProcessUsageTest;

struct ProcessUsageProbe {
    ProcessUsageTest *test;
    uv_process_t process;
    uv_pipe_t input;
    uv_process_rusage_t usage;
    uv_process_rusage_t initial_usage;
    int expected_status;
    unsigned index;
    bool capture;
    bool has_input;
    bool exited;
    bool closed;
};

static void close_input(ProcessUsageProbe *probe) {
    if (probe->has_input && !uv_is_closing((uv_handle_t *)&probe->input))
        uv_close((uv_handle_t *)&probe->input, NULL);
}

static void check_rejected_registration(uv_process_t *process, int expected) {
    uv_process_rusage_t rejected;
    unsigned char original[sizeof(rejected)];
    memset(&rejected, 0xa5, sizeof(rejected));
    memcpy(original, &rejected, sizeof(original));
    CHECK_EQ(uv_process_capture_rusage(process, &rejected), expected);
    CHECK_EQ(memcmp(&rejected, original, sizeof(original)), 0);
}

static void check_usage(const uv_process_rusage_t *snapshot) {
    CHECK_EQ(snapshot->available, 1);
    CHECK_GE(snapshot->usage.ru_utime.tv_sec, 0);
    CHECK_GE(snapshot->usage.ru_utime.tv_usec, 0);
    CHECK_LT(snapshot->usage.ru_utime.tv_usec, 1000000);
    CHECK_GE(snapshot->usage.ru_stime.tv_sec, 0);
    CHECK_GE(snapshot->usage.ru_stime.tv_usec, 0);
    CHECK_LT(snapshot->usage.ru_stime.tv_usec, 1000000);
    CHECK_GT(snapshot->usage.ru_maxrss, 0);
}

static void process_closed(uv_handle_t *handle) {
    ProcessUsageProbe *probe = handle->data;
    CHECK(probe->exited);
    CHECK(!probe->closed);
    check_rejected_registration(&probe->process, UV_EINVAL);
    probe->closed = true;
    probe->test->closed++;
}

static void process_exited(uv_process_t *handle, int64_t exit_status,
                           int term_signal) {
    ProcessUsageProbe *probe = handle->data;
    ProcessUsageTest *test = probe->test;
    CHECK(!probe->exited);
    if (!test->timed_out) {
        CHECK_EQ(exit_status, probe->expected_status);
        CHECK_EQ(term_signal, 0);
        if (probe->capture && test->supported) {
            check_usage(&probe->usage);
            if (probe->index == 0) {
                CHECK(!test->probes[1].exited);
                CHECK_EQ(test->probes[1].usage.available, 0);
                memcpy(&test->first_snapshot, &probe->usage, sizeof(probe->usage));
                test->saved_first = true;
            } else {
                CHECK(test->saved_first);
                CHECK_EQ(memcmp(&test->probes[0].usage, &test->first_snapshot,
                                 sizeof(test->first_snapshot)), 0);
            }
        } else {
            CHECK_EQ(memcmp(&probe->usage, &probe->initial_usage,
                             sizeof(probe->usage)), 0);
        }
        check_rejected_registration(handle, UV_EINVAL);
    }
    probe->exited = true;
    test->exited++;
    close_input(probe);
    if (probe->index == 0) close_input(&test->probes[1]);
    uv_close((uv_handle_t *)handle, process_closed);
    if (test->exited == 3 && !uv_is_closing((uv_handle_t *)&test->watchdog))
        uv_close((uv_handle_t *)&test->watchdog, NULL);
}

static void timeout(uv_timer_t *timer) {
    ProcessUsageTest *test = timer->data;
    test->timed_out = true;
    for (unsigned index = 0; index < 3; index++) {
        ProcessUsageProbe *probe = &test->probes[index];
        close_input(probe);
        if (!probe->exited) {
            int status = uv_process_kill(&probe->process, SIGTERM);
            CHECK(status == 0 || status == UV_ESRCH);
        }
    }
    uv_close((uv_handle_t *)timer, NULL);
}

static int run_child(int exit_status) {
    size_t length = (exit_status == 29 ? 32 : 8) * 1024 * 1024;
    volatile unsigned char *memory = malloc(length);
    CHECK(memory);
    for (size_t offset = 0; offset < length; offset += 4096)
        memory[offset] = (unsigned char)offset;
    memory[length - 1] = 1;
    if (exit_status != 11) {
        CHECK_EQ(fgetc(stdin), EOF);
        CHECK_EQ(ferror(stdin), 0);
    }
    free((void *)memory);
    return exit_status;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--usage-child") == 0)
        return run_child(atoi(argv[2]));

    ProcessUsageTest test = { 0 };
    ProcessUsageProbe probes[3] = { 0 };
    test.probes = probes;
#if defined(_WIN32) || defined(__linux__) || defined(__APPLE__) || \
    defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || \
    defined(__DragonFly__)
    test.supported = true;
#endif
    CHECK_EQ(uv_loop_init(&test.loop), 0);
    CHECK_EQ(uv_timer_init(&test.loop, &test.watchdog), 0);
    test.watchdog.data = &test;
    CHECK_EQ(uv_timer_start(&test.watchdog, timeout, 10000, 0), 0);

    uv_process_t invalid = { 0 };
    check_rejected_registration(NULL, UV_EINVAL);
    check_rejected_registration(&invalid, UV_EINVAL);
    CHECK_EQ(uv_process_capture_rusage(&invalid, NULL), UV_EINVAL);

#ifdef _WIN32
    uv_rusage_t usage;
    unsigned char original[sizeof(usage)];
    memset(&usage, 0xa5, sizeof(usage));
    memcpy(original, &usage, sizeof(original));
    CHECK_LT(uv_getrusage_process(NULL, &usage), 0);
    CHECK_EQ(memcmp(&usage, original, sizeof(original)), 0);
    CHECK_EQ(uv_getrusage_process(GetCurrentProcess(), NULL), UV_EINVAL);
    CHECK_EQ(uv_getrusage_process(GetCurrentProcess(), &usage), 0);
    CHECK_GT(usage.ru_maxrss, 0);
#endif

    char executable[65536];
    size_t executable_length = sizeof(executable);
    CHECK_EQ(uv_exepath(executable, &executable_length), 0);
    char *statuses[] = { "13", "29", "11" };
    for (unsigned index = 0; index < 3; index++) {
        ProcessUsageProbe *probe = &probes[index];
        probe->test = &test;
        probe->index = index;
        probe->capture = index < 2;
        probe->has_input = probe->capture;
        probe->expected_status = atoi(statuses[index]);
        probe->usage.available = -1;
        memcpy(&probe->initial_usage, &probe->usage, sizeof(probe->usage));
        uv_stdio_container_t stdio[3] = { 0 };
        if (probe->has_input) {
            CHECK_EQ(uv_pipe_init(&test.loop, &probe->input, 0), 0);
            stdio[0].flags = UV_CREATE_PIPE | UV_READABLE_PIPE;
            stdio[0].data.stream = (uv_stream_t *)&probe->input;
        }
        char *arguments[] = { executable, "--usage-child", statuses[index], NULL };
        uv_process_options_t options = { 0 };
        options.exit_cb = process_exited;
        options.file = executable;
        options.args = arguments;
        options.stdio_count = 3;
        options.stdio = stdio;
        CHECK_EQ(uv_spawn(&test.loop, &probe->process, &options), 0);
        probe->process.data = probe;
        if (probe->capture) {
            CHECK_EQ(uv_process_capture_rusage(&probe->process, &probe->usage),
                      test.supported ? 0 : UV_ENOSYS);
            if (test.supported) {
                unsigned char empty[sizeof(probe->usage)] = { 0 };
                CHECK_EQ(memcmp(&probe->usage, empty, sizeof(empty)), 0);
                check_rejected_registration(&probe->process, UV_EBUSY);
                CHECK_EQ(probe->usage.available, 0);
            } else {
                CHECK_EQ(memcmp(&probe->usage, &probe->initial_usage,
                                 sizeof(probe->usage)), 0);
            }
        }
    }
    close_input(&probes[0]);
    CHECK_EQ(uv_run(&test.loop, UV_RUN_DEFAULT), 0);
    CHECK_EQ(test.exited, 3);
    CHECK_EQ(test.closed, 3);
    CHECK(!test.timed_out);
    if (test.supported) {
        CHECK(test.saved_first);
        CHECK_EQ(memcmp(&probes[0].usage, &test.first_snapshot,
                         sizeof(test.first_snapshot)), 0);
    }
    CHECK_EQ(uv_loop_close(&test.loop), 0);
    return test.supported ? 0 : 77;
}
