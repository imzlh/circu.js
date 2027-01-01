/*
 * circu.js
 *
 * Copyright (c) 2019-present Saúl Ibarra Corretgé <s@saghul.net>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#ifndef TJS_PRIVATE_H
#define TJS_PRIVATE_H

#include "../deps/quickjs/cutils.h"
#include "../deps/quickjs/quickjs.h"
#include "../deps/quickjs/list.h"
#include "uthash.h"
#include "tjs.h"
#include "utils.h"
#include "sourcemap.h"

#include <curl/curl.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <uv.h>
#include <openssl/ssl.h>

#ifdef HAVE_THREADS_H
#include <threads.h>
#else
#define thread_local _Thread_local
#endif

enum {
    __JS_ATOM_NULL = JS_ATOM_NULL,
#define DEF(name, str) JS_ATOM_ ## name,
#include "../deps/quickjs/quickjs-atom.h"
#undef DEF
    JS_ATOM_END,
};

typedef struct TJSTimer TJSTimer;
typedef struct TJSImmediateState TJSImmediateState;
typedef struct TJSEvBus TJSEvBus;
typedef struct ConsoleCounter ConsoleCounter;
typedef struct ConsoleTimer ConsoleTimer;

typedef struct DebugControlBlock DebugControlBlock;

typedef struct TJSBreakpoint {
    JSAtom filename;
    int line;
    int col;                // -1 = match line only
    UT_hash_handle hh;
} TJSBreakpoint;

typedef struct TJSBinding TJSBinding;
typedef struct TJSBindingInstall TJSBindingInstall;

struct TJSBinding {
    JSAtom name;
    JSValue callback;
    uint64_t context_id;
    uint64_t token;
    TJSBindingInstall *installs;
    TJSBinding *next;
};

struct TJSBindingInstall {
    uint64_t context_id;
    TJSBindingInstall *next;
};

struct TJSRuntime {
    TJSRunOptions options;
    JSRuntime *rt;
    JSContext *main_ctx;
    TJSCapabilityHook capability_hook;
    void *capability_userdata;
    uint32_t capability_hook_flags;
    uint32_t capability_hook_depth;
    uv_loop_t loop;
    struct list_head native_cleanup;
    struct {
        uv_check_t check;
        uv_idle_t idle;
        uv_prepare_t prepare;
		bool paused;
		int waitio_depth;  /* Track nested waitIO calls */
		/* Set by engine.notifyNextTick(), cleared by tjs__run_next_ticks();
		 * ticks_draining blocks drain re-entry from a tick callback. */
		bool ticks_pending;
		bool ticks_draining;
		/* Rejection deferrals belong to this runtime. Multiple runtimes may be
		 * driven sequentially on one thread, so thread-local state is incorrect. */
		unsigned int rejection_deferrals;
		/* A module body is an ESM checkpoint: its Promise jobs must run before
		 * nextTick callbacks queued by that body. The boundary hook only marks
		 * this state; the normal checkpoint consumes it without re-entering the
		 * QuickJS job queue. */
		bool module_checkpoint_pending;
		/* Set by TJS_Stop until uv__stop dispatched EV_EXIT. While set, the
		 * loop counts as having work: a stop requested from a callback must
		 * never be lost to a natural drain that would otherwise exit before
		 * the stop async is processed. */
		_Atomic bool stop_pending;
    } jobs;
    uv_async_t stop;

    bool is_worker;
    bool worker_restricted;
    _Atomic bool termination_requested;
    struct {
        atomic_uint state;
        unsigned int next_epoch;
        JSValue owner;
        void *signal_owner;
    } evaluation;
    TJSEvBus *evbus;
    /* Worker exit uses an uncatchable exception only to unwind JS. */
    bool explicit_exit;
    int exit_code;
    /* JS-pushed process.exitCode, NOT exit_code: TJS_Run early-returns on a
     * nonzero exit_code (fatal path). Flag, not sentinel: 0 is meaningful. */
    int js_exit_code;
    bool js_exit_code_set;
    /* Set once EV_EXIT is dispatched (uv__stop, os.exit, or natural drain);
     * gates a second teardown when the loop drains afterwards. */
    bool unload_dispatched;
    struct list_head workers;
    struct list_head streams;
    struct list_head msgpipes;
    /* Raw DNS UDP queries own a libuv handle until completion/teardown. */
    struct list_head dns_queries;
    /* Resolver requests are uv_req_t objects, not walkable handles. */
    struct list_head dns_getaddrinfo;
    struct list_head dns_getnameinfo;
    struct list_head asyncfs_requests;
    struct list_head processes;
    struct list_head sockets;
    struct list_head udps;

    /* Opaque cleanup queue owned by mod_ffi.c. */
    void *ffi_cleanup;
    size_t ffi_native_depth;
    bool ffi_cleanup_draining;

	bool freeing;
    struct {
        TJSTimer *timers;
        TJSImmediateState *immediates;
        int64_t next_timer;
        size_t pending_immediates;
    } timers;
    struct {
        ConsoleCounter *counters;
        ConsoleTimer *timers;
        int group_indent;
        JSValue map_size;
        JSValue map_entries;
        JSValue map_iterator_next;
        JSValue set_size;
        JSValue set_values;
        JSValue set_iterator_next;
        JSValue date_to_iso_string;
    } console;
    struct {
        JSValue promise_hook_fn;
		JSValue message_pipe;	// for worker messaging
		JSValue worker_udata;	// user-data passed from parent
		/* nextTick drain registered via engine.setNextTickDrain(); the nextTick
		 * queue lives outside the promise job queue. */
		JSValue nexttick_drain_fn;
    } builtins;
	struct {
		JSValue resolver;
		JSValue loader;
		JSValue metaloader;
		JSValue attrchecker;
		JSValue dynamic_importer;
		uint64_t hook_generation;
		uint64_t hook_owner;

		JSValue imod_ns;
		JSValue dyn_registry;       /* name -> path map for external native modules */
		struct list_head dyn_libs;  /* loaded handles; Node-API owners may defer unload */
		MappingContext* mapctx;
	} module;
    struct {
        JSValue onBreak;
        uint64_t context_revision;
        struct TJSDebugScript *scripts;
        size_t script_bytes;
        unsigned script_count;
        bool script_overflowed;
        bool active;
        int exception_break_mode;
        bool breakpoints_active;  // DevTools "Deactivate breakpoints" toggle
        TJSBreakpoint *breakpoints;
        int step_mode;   // 0=none, 1=into, 2=over, 3=out
        int step_depth;  // stack depth at pause time (for over/out)
        int pause_depth; // stack depth captured at the most recent pause site
        DebugControlBlock *channel;  // owned ref (decref on stop)
        TJSBinding *bindings;
        uint64_t next_binding_token;
        uint64_t binding_context_revision;
    } debug;
    struct list_head zstd_requests;
    struct list_head brotli_requests;
};

struct TJSApp {
    TJSRuntime* trt;
    JSContext *ctx;

    bool is_sandbox;
    /* The Sandbox wrapper may be collected before native users release the
     * context. This gates new evbus ownership without claiming that the
     * JSContext has already been physically freed. */
    bool context_invalid;
    struct list_head link;
};

typedef struct {
    App *app;
    TJSRuntime *trt; // app maybe freed when trt->freeing
    JSValue global;
    bool g_inited;
} TJSSandbox;

typedef struct TJSDynLib {
	uv_lib_t lib;
	struct list_head link;
	bool nodeapi;
	size_t nodeapi_pins;
	bool nodeapi_deferred;
} TJSDynLib;

typedef enum {
    TJS_WORKER_UNSTARTED,
    TJS_WORKER_JOINABLE,
    TJS_WORKER_JOINING,
    /* The thread is joined, but releasing JS references can run finalizers. */
    TJS_WORKER_RELEASING,
    TJS_WORKER_JOINED,
} TJSWorkerState;

typedef struct {
    JSContext *ctx;
    uv_thread_t tid;
    uv_mutex_t lock;
    JSValue self_obj;
    JSValue message_pipe;
    TJSRuntime *wrt;
    TJSWorkerState state;
    bool stop_requested;
    bool finalized_by_gc;
    int init_error;
    struct list_head link;
} TJSWorker;

typedef enum {
	EV_UNHANDLED_REJECTION = 0,
	EV_JOB_EXCEPTION,
	EV_EXIT,
	EV_LOAD,
	/* Append-only: JS hardcodes 0-3 as fallbacks; renumbering misroutes events. */
	EV_BEFORE_UNLOAD,
	/* Must stay last (JS fallback table pins 0-4); dispatched before
	 * EV_BEFORE_UNLOAD and re-fired while listeners queue work. */
	EV_BEFORE_EXIT
} TJSEvents;

void tjs__mod_algorithm_init(JSContext* ctx, JSValue ns);
void tjs__mod_bjson_init(JSContext *ctx, JSValue ns);
void tjs__mod_dns_init(JSContext *ctx, JSValue ns);
const char *tjs__dns_uv_gai_code(int status);
void tjs__mod_dns_cleanup_runtime(TJSRuntime *trt);
void tjs__mod_dns_drain_runtime(TJSRuntime *trt);
void tjs__mod_engine_init(JSContext *ctx, JSValue ns);
void tjs__evaluation_init(JSContext *ctx, JSValue ns);
void tjs__evaluation_cleanup(TJSRuntime *trt);
int tjs__evaluation_request(TJSRuntime *trt);
int tjs__evaluation_interrupt(JSContext *ctx, void *opaque);
JSValue tjs__evaluation_check_interrupt(JSContext *ctx);
void tjs__evaluation_deliver(JSContext *ctx);
void tjs__evaluation_job_hook(JSRuntime *rt, JSContext *ctx,
                              JSExecutionScope *scope, JSValue *result,
                              void *opaque);
void tjs__mod_evbus_init(JSContext *ctx, JSValue ns);
JSValue tjs__mod_evbus_dispatch_runtime_event(JSContext *ctx, int32_t event_name,
                                              JSValueConst data);
void tjs__evbus_cleanup(App *app);
void tjs__evbus_cleanup_rt(TJSRuntime *trt);
void tjs__mod_error_init(JSContext *ctx, JSValue ns);
int tjs__console_init_runtime(TJSRuntime *trt);
void tjs__console_cleanup_runtime(TJSRuntime *trt);
void tjs__mod_ffi_init(JSContext *ctx, JSValue ns);
void tjs__mod_ffi_drain_runtime(TJSRuntime *trt);
void tjs__mod_asyncfs_init(JSContext *ctx, JSValue ns);
void tjs__mod_asyncfs_cleanup_runtime(TJSRuntime *trt);
void tjs__mod_asyncfs_drain_runtime(TJSRuntime *trt);
void tjs__mod_fs_init(JSContext* ctx, JSValue ns);
void tjs__mod_fswatch_init(JSContext *ctx, JSValue ns);
void tjs__mod_os_init(JSContext *ctx, JSValue ns);
void tjs__mod_process_init(JSContext *ctx, JSValue ns);
void tjs__mod_process_cleanup_runtime(TJSRuntime *trt);
void tjs__mod_process_drain_runtime(TJSRuntime *trt);
void tjs__mod_signals_init(JSContext *ctx, JSValue ns);
void tjs__mod_sqlite3_init(JSContext *ctx, JSValue ns);
void tjs__mod_streams_init(JSContext *ctx, JSValue ns);
int tjs__streams_register_pipe_class(JSContext *ctx);
void tjs__mod_timers_init(JSContext *ctx, JSValue ns);
void tjs__mod_udp_init(JSContext *ctx, JSValue ns);
void tjs__mod_udp_cleanup_runtime(TJSRuntime *trt);
void tjs__mod_udp_drain_runtime(TJSRuntime *trt);
void tjs__mod_worker_init(JSContext *ctx, JSValue ns);
bool tjs__is_worker_stopping(TJSRuntime *qrt);
void tjs__request_worker_termination(TJSRuntime *qrt);
bool tjs__worker_is_joined(TJSWorker *w);
void tjs__worker_stop_and_join(JSContext *ctx, TJSWorker *w);
void tjs__mod_http_init(JSContext *ctx, JSValue ns);
void tjs__mod_curl_init(JSContext* ctx, JSValue ns);
void tjs__mod_crypto_init(JSContext* ctx, JSValue ns);
void tjs__mod_console_init(JSContext *ctx, JSValue ns);
#define TJS_NAPI_VERSION 10
void tjs__mod_nodeapi_init(JSContext *ctx, JSValue ns);
void tjs__nodeapi_cleanup_runtime(TJSRuntime *trt);
bool tjs__nodeapi_defer_dynlib(TJSDynLib *lib);
void tjs__mod_zlib_init(JSContext* ctx, JSValue ns);
void tjs__mod_sourcemap_init(JSContext* ctx, JSValue ns);
void tjs__mod_xml_init(JSContext *ctx, JSValue ns);
void tjs__mod_ssl_init(JSContext *ctx, JSValue ns);
void tjs__mod_socket_init(JSContext *ctx, JSValue ns);
void tjs__mod_socket_cleanup_runtime(TJSRuntime *trt);
void tjs__mod_debug_init(JSContext *ctx, JSValue ns);
void tjs__debug_clear_scripts(TJSRuntime *trt);
void tjs__debug_clear_bindings(TJSRuntime *trt);
void tjs__debug_context_created(TJSRuntime *trt, JSContext *ctx);

#ifdef _WIN32
void tjs__mod_win32_init(JSContext *ctx, JSValue ns);
#endif

#ifdef CJS__HAS_ICONV
void tjs__mod_text_init(JSContext *ctx, JSValue ns);
#endif

#ifdef CJS__HAS_WASM
void tjs__mod_wasm_init(JSContext *ctx, JSValue ns);
#endif

#ifdef CJS_HAVE_BROTLI
void tjs__mod_brotli_init(JSContext* ctx, JSValue ns);
void tjs__mod_brotli_cleanup_runtime(TJSRuntime *runtime);
void tjs__mod_brotli_drain_runtime(TJSRuntime *runtime);
#endif

#ifdef CJS_HAVE_ZSTD
void tjs__mod_zstd_init(JSContext *ctx, JSValue ns);
void tjs__mod_zstd_cleanup_runtime(TJSRuntime *runtime);
void tjs__mod_zstd_drain_runtime(TJSRuntime *runtime);
#endif

#ifdef _WIN32
/* 64-bit Windows stat timestamps via FILETIME (libuv's tv_sec is 32-bit and
 * truncates). Best-effort: on failure valid == 0 and the caller falls back. */
typedef struct {
    int valid;
    double atim_ms;
    double mtim_ms;
    double ctim_ms;
    double birthtim_ms;
    double atim_raw_ms;
    double mtim_raw_ms;
    double ctim_raw_ms;
    double birthtim_raw_ms;
} tjs_win_stat_times_t;

/* follow_symlinks == 0 describes the reparse point itself, for lstat. */
void tjs_win_stat_times_from_path(const char* path, int follow_symlinks, tjs_win_stat_times_t* out);
void tjs_win_stat_times_from_fd(int fd, tjs_win_stat_times_t* out);
#endif

/* Takes ownership of code and msg. */
JSValue tjs_new_coded_error(JSContext *ctx, const char *name, JSValue code, JSValue msg);
JSValue tjs_throw_coded_error(JSContext *ctx, const char *name, JSValue code, JSValue msg);
JSValue tjs_new_error(JSContext *ctx, int err);
JSValue tjs_new_error_path(JSContext *ctx, int err, const char *path);
JSValue tjs_throw_errno(JSContext *ctx, int err);
JSValue tjs_throw_errno_path(JSContext *ctx, int err, const char *path);

/* Catchable operational errors; see mod_error.c. InternalError must not be
 * used for conditions user code is expected to handle (it is uncatchable). */
JSValue tjs_new_plain_error(JSContext *ctx, const char *fmt, ...) JS_PRINTF_FORMAT_ATTR(2, 3);
JSValue tjs_throw_plain_error(JSContext *ctx, const char *fmt, ...) JS_PRINTF_FORMAT_ATTR(2, 3);
JSValue tjs_throw_errno_msg(JSContext *ctx, int err, const char *fmt, ...) JS_PRINTF_FORMAT_ATTR(3, 4);

JSValue tjs_new_pipe(JSContext *ctx);
uv_stream_t *tjs_pipe_get_stream(JSContext *ctx, JSValue obj);
uv_pipe_t *tjs_pipe_get_pipe(JSContext *ctx, JSValue obj);
void tjs_pipe_set_pty_master(JSContext *ctx, JSValue obj);

void tjs__execute_jobs(TJSRuntime *trt);
/* Runs the JS-side process.nextTick drain if one is registered and ticks are
 * pending. Defined in mod_engine.c, called from tjs__execute_jobs() in vm.c. */
void tjs__run_next_ticks(TJSRuntime *trt);
void tjs__stop_uncatchable_error(JSContext *ctx, JSValueConst error);
void tjs__handle_job_exception(JSContext *ctx, JSValueConst error);
int tjs__load_file(JSContext *ctx, DynBuf *dbuf, const char *filename);

JSValue tjs__module_use(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv, int magic, JSValueConst* value);
JSValue tjs__module_register(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv);
JSValue tjs__mod_list_init(JSContext* ctx);

JSModuleDef *tjs__module_loader(JSContext *ctx, const char *module_name, void *opaque, JSValueConst attributes);
char *tjs__module_normalizer(JSContext *ctx, const char *base_name, const char *name, void *opaque);
char *tjs__module_normalizer_attr(JSContext *ctx, const char *base_name, const char *name, JSValueConst attributes, void *opaque);
char *tjs__module_normalizer_operation(JSContext *ctx, const char *base_name, const char *name, JSValueConst attributes, int operation, void *opaque);
int tjs__module_checkattr(JSContext *ctx, void *opaque, JSValueConst attributes);

int js_module_set_import_meta(JSContext *ctx, JSValue func_val, bool use_realpath, bool is_main);

JSValue tjs__get_args(JSContext *ctx);
int tjs__run_main(TJSRuntime* qrt);
void tjs__destroy_timers(TJSRuntime *qrt);
void tjs__cancel_timers_for_context(TJSRuntime *qrt, JSContext *ctx);
void tjs__close_all_streams(TJSRuntime *qrt);
void tjs__free_orphaned_streams(TJSRuntime *qrt);
void tjs__close_all_msgpipes(TJSRuntime *qrt);
/* Wake the loop for newly enqueued work (jobs queued from I/O callbacks run
 * after the current pass's checkpoint, and without a ref'd handle the loop
 * would otherwise exit first). Implemented in vm.c. */
void tjs__notify_work(TJSRuntime *qrt);
/* Number of Worker threads whose native runtime has not fully returned. */
size_t tjs__active_worker_count(void);

void tjs__sab_free(void *opaque, void *ptr);
void tjs__sab_dup(void *opaque, void *ptr);
void *tjs__sab_alloc(void *opaque, size_t size);

// Warn: will not dup, use JS_Dup if you want to keep it alive
JSModuleDef* tjs__module_getdef(JSContext* ctx, JSValueConst this_val);
JSValue tjs__new_module(JSContext* ctx, JSModuleDef* def);
SSL_CTX* tjs__sslctx_get(JSContext *ctx, JSValueConst obj);

JSValue tjs__dispatch_event(JSContext *ctx, TJSEvents evname, JSValue data);
void tjs__dispatch_event2(JSContext *ctx, TJSEvents evname, JSValue data);

App* TJS_NewAppInternal(TJSRuntime* trt, bool is_sandbox);
#endif
