#include <uv.h>
#include <uv/embedder.h>

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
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
    volatile sig_atomic_t ingress_calls;
    volatile sig_atomic_t ingress_signum;
    unsigned ordinary_deliveries;
    unsigned targeted_deliveries;
    unsigned delivery_calls;
} SignalIngressState;

static int signal_ingress(void *opaque, int signum) {
    SignalIngressState *state = opaque;
    state->ingress_calls++;
    state->ingress_signum = signum;
    return signum == SIGINT;
}

static void ordinary_signal(uv_signal_t *handle, int signum) {
    SignalIngressState *state = handle->data;
    CHECK(signum == SIGUSR1);
    state->ordinary_deliveries++;
}

static void targeted_signal(uv_signal_t *handle, int signum, int targeted) {
    SignalIngressState *state = handle->data;
    CHECK(signum == SIGINT);
    state->delivery_calls++;
    if (targeted)
        state->targeted_deliveries++;
}

static void fill_signal_pipe(uv_signal_t *ordinary) {
    unsigned int caught = ordinary->caught_signals;
    for (unsigned int attempt = 0; attempt < (1u << 20); attempt++) {
        CHECK(raise(SIGUSR1) == 0);
        if (ordinary->caught_signals == caught)
            return;
        caught = ordinary->caught_signals;
    }
    CHECK(0);
}

static void drain_signals(uv_loop_t *loop, uv_signal_t *ordinary,
                          uv_signal_ingress_t *ingress) {
    for (unsigned int attempt = 0; attempt < 16; attempt++)
        uv_run(loop, UV_RUN_NOWAIT);
    CHECK(ordinary->caught_signals == ordinary->dispatched_signals);
    CHECK(ingress->handle.caught_signals == ingress->handle.dispatched_signals);
}

static void close_signals(uv_loop_t *loop, uv_signal_t *ordinary,
                          uv_signal_ingress_t *ingress) {
    uv_close((uv_handle_t *)ordinary, NULL);
    uv_close((uv_handle_t *)&ingress->handle, NULL);
    uv_run(loop, UV_RUN_DEFAULT);
    CHECK(ordinary->caught_signals == ordinary->dispatched_signals);
    CHECK(ingress->handle.caught_signals == ingress->handle.dispatched_signals);
    CHECK(uv_loop_close(loop) == 0);
}

int main(void) {
    uv_loop_t loop;
    uv_signal_t ordinary;
    uv_signal_ingress_t ingress;
    SignalIngressState state = { 0 };

    CHECK(uv_loop_init(&loop) == 0);
    CHECK(uv_signal_init(&loop, &ordinary) == 0);
    CHECK(uv_signal_ingress_init(&loop, &ingress, signal_ingress,
                                 targeted_signal, &state) == 0);
    ordinary.data = &state;
    ingress.handle.data = &state;
    CHECK(uv_signal_start(&ordinary, ordinary_signal, SIGUSR1) == 0);
    CHECK(uv_signal_start(&ingress.handle, ordinary_signal, SIGINT) == 0);
    CHECK(loop.signal_pipefd[1] >= 0);

    fill_signal_pipe(&ordinary);
    for (unsigned int attempt = 0; attempt < 3; attempt++)
        CHECK(raise(SIGINT) == 0);
    CHECK(state.ingress_calls == 3);
    CHECK(state.ingress_signum == SIGINT);
    CHECK(ingress.handle.caught_signals == 1);
    drain_signals(&loop, &ordinary, &ingress);

    CHECK(state.targeted_deliveries == 1);
    CHECK(state.delivery_calls == 1);
    CHECK(state.ordinary_deliveries > 0);

    fill_signal_pipe(&ordinary);
    CHECK(raise(SIGINT) == 0);
    CHECK(state.ingress_calls == 4);
    CHECK(uv_signal_stop(&ingress.handle) == 0);
    CHECK(ingress.handle.caught_signals == ingress.handle.dispatched_signals);
    CHECK(uv_signal_start(&ingress.handle, ordinary_signal, SIGINT) == 0);
    drain_signals(&loop, &ordinary, &ingress);
    CHECK(state.delivery_calls == 1);
    CHECK(raise(SIGINT) == 0);
    drain_signals(&loop, &ordinary, &ingress);
    CHECK(state.ingress_calls == 5);
    CHECK(state.delivery_calls == 2);
    CHECK(state.targeted_deliveries == 2);

    fill_signal_pipe(&ordinary);
    CHECK(raise(SIGINT) == 0);
    CHECK(state.ingress_calls == 6);
    unsigned ordinary_deliveries = state.ordinary_deliveries;
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(uv_loop_fork(&loop) == 0);
        CHECK(ordinary.caught_signals == 0);
        CHECK(ordinary.dispatched_signals == 0);
        CHECK(ingress.handle.caught_signals == 0);
        CHECK(ingress.handle.dispatched_signals == 0);
        drain_signals(&loop, &ordinary, &ingress);
        CHECK(state.ordinary_deliveries == ordinary_deliveries);
        CHECK(state.delivery_calls == 2);
        CHECK(raise(SIGINT) == 0);
        drain_signals(&loop, &ordinary, &ingress);
        CHECK(state.ingress_calls == 7);
        CHECK(state.delivery_calls == 3);
        CHECK(state.targeted_deliveries == 3);
        close_signals(&loop, &ordinary, &ingress);
        _exit(0);
    }
    int child_status;
    pid_t waited;
    do {
        waited = waitpid(child, &child_status, 0);
    } while (waited == -1 && errno == EINTR);
    CHECK(waited == child);
    CHECK(WIFEXITED(child_status));
    CHECK(WEXITSTATUS(child_status) == 0);
    drain_signals(&loop, &ordinary, &ingress);
    CHECK(state.ingress_calls == 6);
    CHECK(state.delivery_calls == 3);
    CHECK(state.targeted_deliveries == 3);

    fill_signal_pipe(&ordinary);
    CHECK(raise(SIGINT) == 0);
    CHECK(state.ingress_calls == 7);
    close_signals(&loop, &ordinary, &ingress);
    CHECK(state.delivery_calls == 3);
    return 0;
}
