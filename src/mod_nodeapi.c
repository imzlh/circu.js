/*
 * circu.js — Node-API (N-API) C ABI runtime on top of QuickJS
 *
 * Copyright (c) 2026-present iz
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
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#endif

#include "private.h"
#include "capability.h"
#include "tjs.h"
#include "mem.h"
#include "utf8.h"

#include <uv.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#ifdef _WIN32
#include <windows.h>
#endif

#include "../deps/quickjs/list.h"

/* We are the host: do NOT define BUILDING_NODE_EXTENSION, so NAPI_EXTERN
 * expands to the export decoration. */
#define NAPI_VERSION TJS_NAPI_VERSION
#include "../deps/nodeapi/node_api.h"

/* Internal structures */

static struct list_head napi_deferred_dynlibs;
typedef struct napi_dynlib_state {
    struct list_head link;
    TJSDynLib *lib;
} napi_dynlib_state;

static struct list_head napi_dynlib_states;
static uv_mutex_t napi_deferred_dynlibs_mutex;
static uv_once_t napi_deferred_dynlibs_once = UV_ONCE_INIT;

#ifdef _WIN32
static uv_once_t napi_host_shim_once = UV_ONCE_INIT;
static HMODULE napi_host_shim;
static DWORD napi_host_shim_error;

static bool napi_path_from_executable(const wchar_t *suffix, wchar_t *output, size_t capacity) {
    DWORD length = GetModuleFileNameW(NULL, output, (DWORD) capacity);
    if (length == 0 || length >= capacity) {
        napi_host_shim_error = length == 0 ? GetLastError() : ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    wchar_t *separator = wcsrchr(output, L'\\');
    if (!separator) separator = wcsrchr(output, L'/');
    if (!separator) {
        napi_host_shim_error = ERROR_BAD_PATHNAME;
        return false;
    }
    separator[1] = L'\0';
    size_t prefix = wcslen(output);
    size_t suffix_length = wcslen(suffix);
    if (prefix + suffix_length + 1 > capacity) {
        napi_host_shim_error = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    memcpy(output + prefix, suffix, (suffix_length + 1) * sizeof(wchar_t));
    return true;
}

static bool napi_path_from_parent(const wchar_t *suffix, wchar_t *output, size_t capacity) {
    DWORD length = GetModuleFileNameW(NULL, output, (DWORD) capacity);
    if (length == 0 || length >= capacity) {
        napi_host_shim_error = length == 0 ? GetLastError() : ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    wchar_t *separator = wcsrchr(output, L'\\');
    if (!separator) separator = wcsrchr(output, L'/');
    if (!separator) {
        napi_host_shim_error = ERROR_BAD_PATHNAME;
        return false;
    }
    *separator = L'\0';
    separator = wcsrchr(output, L'\\');
    if (!separator) separator = wcsrchr(output, L'/');
    if (!separator) {
        napi_host_shim_error = ERROR_BAD_PATHNAME;
        return false;
    }
    separator[1] = L'\0';
    size_t prefix = wcslen(output);
    size_t suffix_length = wcslen(suffix);
    if (prefix + suffix_length + 1 > capacity) {
        napi_host_shim_error = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    memcpy(output + prefix, suffix, (suffix_length + 1) * sizeof(wchar_t));
    return true;
}

static bool napi_same_file(const wchar_t *left_path, const wchar_t *right_path) {
    HANDLE left = CreateFileW(left_path, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (left == INVALID_HANDLE_VALUE) return false;
    HANDLE right = CreateFileW(right_path, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (right == INVALID_HANDLE_VALUE) {
        CloseHandle(left);
        return false;
    }
    BY_HANDLE_FILE_INFORMATION left_info, right_info;
    bool same = GetFileInformationByHandle(left, &left_info)
        && GetFileInformationByHandle(right, &right_info)
        && left_info.dwVolumeSerialNumber == right_info.dwVolumeSerialNumber
        && left_info.nFileIndexHigh == right_info.nFileIndexHigh
        && left_info.nFileIndexLow == right_info.nFileIndexLow;
    CloseHandle(right);
    CloseHandle(left);
    return same;
}

static HMODULE napi_load_host_shim_at(const wchar_t *expected) {
    HMODULE module = LoadLibraryW(expected);
    if (!module) {
        napi_host_shim_error = GetLastError();
        return NULL;
    }
    wchar_t actual[32768];
    DWORD length = GetModuleFileNameW(module, actual, (DWORD) (sizeof(actual) / sizeof(actual[0])));
    if (length == 0 || length >= sizeof(actual) / sizeof(actual[0])
        || !napi_same_file(expected, actual)) {
        napi_host_shim_error = length == 0 ? GetLastError() : ERROR_INVALID_DLL;
        FreeLibrary(module);
        return NULL;
    }
    typedef BOOL (WINAPI *napi_host_validate_fn)(void);
    napi_host_validate_fn validate = (napi_host_validate_fn) GetProcAddress(module, "cno_nodeapi_host_validate");
    if (!validate || !validate()) {
        napi_host_shim_error = ERROR_PROC_NOT_FOUND;
        FreeLibrary(module);
        return NULL;
    }
    return module;
}

static HMODULE napi_load_host_shim(const wchar_t *suffix, wchar_t *expected, size_t capacity) {
    if (!napi_path_from_executable(suffix, expected, capacity)) return NULL;
    return napi_load_host_shim_at(expected);
}

static void napi_load_host_shim_once(void) {
    static const wchar_t stage_suffix[] = L"lib\\cno\\node.exe";
    wchar_t expected[32768];
    napi_host_shim = napi_load_host_shim(stage_suffix, expected,
        sizeof(expected) / sizeof(expected[0]));
    if (napi_host_shim) return;
    if (napi_host_shim_error != ERROR_FILE_NOT_FOUND
        && napi_host_shim_error != ERROR_PATH_NOT_FOUND) return;

    static const wchar_t install_suffix[] = L"lib\\cno\\node.exe";
    if (!napi_path_from_parent(install_suffix, expected,
        sizeof(expected) / sizeof(expected[0]))) return;
    napi_host_shim = napi_load_host_shim_at(expected);
}

static bool napi_ensure_host_shim(void) {
    uv_once(&napi_host_shim_once, napi_load_host_shim_once);
    return napi_host_shim != NULL;
}
#endif

static void napi_dynlib_cleanup_at_exit(void);

static void napi_init_deferred_dynlibs(void) {
    init_list_head(&napi_deferred_dynlibs);
    init_list_head(&napi_dynlib_states);
    CHECK_EQ(uv_mutex_init(&napi_deferred_dynlibs_mutex), 0);
    (void) atexit(napi_dynlib_cleanup_at_exit);
}

static void napi_dynlib_init(void) {
    uv_once(&napi_deferred_dynlibs_once, napi_init_deferred_dynlibs);
}

static napi_dynlib_state *napi_dynlib_state_find_locked(TJSDynLib *lib) {
    struct list_head *el;
    list_for_each(el, &napi_dynlib_states) {
        napi_dynlib_state *state = list_entry(el, napi_dynlib_state, link);
        if (state->lib == lib) return state;
    }
    return NULL;
}

static bool napi_dynlib_pin(TJSDynLib *lib) {
    if (!lib) return true;
    napi_dynlib_init();
    uv_mutex_lock(&napi_deferred_dynlibs_mutex);
    napi_dynlib_state *state = napi_dynlib_state_find_locked(lib);
    if (!state) {
        state = calloc(1, sizeof(*state));
        if (!state) {
            uv_mutex_unlock(&napi_deferred_dynlibs_mutex);
            return false;
        }
        init_list_head(&state->link);
        state->lib = lib;
        list_add_tail(&state->link, &napi_dynlib_states);
    }
    if (lib->nodeapi_deferred) {
        uv_mutex_unlock(&napi_deferred_dynlibs_mutex);
        return false;
    }
    lib->nodeapi_pins++;
    uv_mutex_unlock(&napi_deferred_dynlibs_mutex);
    return true;
}

static void napi_dynlib_cleanup_at_exit(void) {
    napi_dynlib_init();
    uv_mutex_lock(&napi_deferred_dynlibs_mutex);
    struct list_head *el, *tmp;
    list_for_each_safe(el, tmp, &napi_deferred_dynlibs) {
        TJSDynLib *lib = list_entry(el, TJSDynLib, link);
        if (lib->nodeapi_pins != 0) continue;
        napi_dynlib_state *state = napi_dynlib_state_find_locked(lib);
        list_del(&lib->link);
        lib->nodeapi_deferred = false;
        if (state) {
            list_del(&state->link);
            free(state);
        }
        uv_dlclose(&lib->lib);
        free(lib);
    }
    uv_mutex_unlock(&napi_deferred_dynlibs_mutex);
}

static void napi_dynlib_unpin(TJSDynLib *lib) {
    if (!lib) return;
    napi_dynlib_init();
    napi_dynlib_state *free_state = NULL;
    uv_mutex_lock(&napi_deferred_dynlibs_mutex);
    CHECK_GT(lib->nodeapi_pins, 0);
    lib->nodeapi_pins--;
    napi_dynlib_state *state = napi_dynlib_state_find_locked(lib);
    if (lib->nodeapi_pins == 0 && state) {
        if (!lib->nodeapi_deferred) {
            list_del(&state->link);
            free_state = state;
        }
    }
    uv_mutex_unlock(&napi_deferred_dynlibs_mutex);
    free(free_state);
    /* Deferred images are intentionally retained until process exit. The
     * final unpin may happen after TJS_FreeRuntime() closed its loop, and it
     * may still be returning through addon code, so no continuation or
     * synchronous dlclose is safe here. */
}

bool tjs__nodeapi_defer_dynlib(TJSDynLib *lib) {
    if (!lib) return false;
    bool deferred = false;
    napi_dynlib_init();
    uv_mutex_lock(&napi_deferred_dynlibs_mutex);
    /* N-API exposes a process-wide C ABI. Runtime teardown cannot enumerate
     * every exported API invocation that may still be returning through an
     * addon image (for example napi_release_threadsafe_function on a worker
     * thread). Keep every Node-API image loaded until process exit instead of
     * relying solely on TSFN pins, which only model one subset of that ABI. */
    if (!lib->nodeapi_deferred) {
        list_add_tail(&lib->link, &napi_deferred_dynlibs);
        lib->nodeapi_deferred = true;
        deferred = true;
    }
    uv_mutex_unlock(&napi_deferred_dynlibs_mutex);
    return deferred;
}

#define NAPI_HS_BLOCK 64

typedef struct napi_hs_block {
    struct napi_hs_block *next;
    size_t used;
    JSValue slots[NAPI_HS_BLOCK];
} napi_hs_block;

struct napi_handle_scope__ {
    struct napi_handle_scope__ *parent;
    napi_hs_block *head;       /* most-recently-allocated block */
    napi_env env;
    bool escapable;
    bool escape_called;
};

struct napi_env__ {
    JSContext *ctx;
    TJSRuntime *trt;
    uv_loop_t *loop;
    napi_extended_error_info last_error;
    JSValue pending_exception;        /* JS_UNINITIALIZED == none */
    napi_handle_scope open_scope;     /* top of the scope stack */
    napi_hs_block *orphan_handles;    /* handles created with no open scope */
    int api_version;                  /* from node_api_module_get_api_version_v1 */
    char *filename;                   /* module path, for node_api_get_module_file_name */
    TJSDynLib *dynlib;                /* owning Node-API image */
    uv_idle_t finalizer_idle;
    struct list_head attached_finalizers;
    struct list_head pending_finalizers;
    struct list_head released_refs;
    bool in_finalizer;
    bool values_released;
    bool cleanup_done;
    bool cleanup_lock_initialized;
    bool linked;
    void *instance_data;
    napi_finalize instance_finalize_cb;
    void *instance_finalize_hint;
    struct list_head refs;            /* live napi_ref values owned by env */
    struct list_head tsfns;           /* live napi_threadsafe_function values */
    struct list_head cleanup_hooks;   /* napi_cleanup_hook entries */
    struct list_head async_cleanup_hooks;
    struct list_head async_works;
    uv_mutex_t cleanup_mutex;
    uv_async_t *cleanup_wakeup;        /* loop-thread teardown waiter, mutex protected */
    size_t async_cleanup_running;
    size_t async_work_callbacks;
    int callback_depth;
    napi_hs_block *deferred_handles;
    struct list_head link;            /* all envs, for runtime shutdown */
};

/* External / wrap carrier opaque (shared layout for napi_create_external,
 * napi_wrap and napi_add_finalizer carriers). */
typedef struct {
    napi_env env;
    void *data;
    napi_finalize finalize_cb;
    void *finalize_hint;
    struct list_head link;
    napi_ref reference;
    /* optional type tag (napi_type_tag_object) */
    bool has_tag;
    napi_type_tag tag;
    /* True while this carrier holds a live napi_wrap payload. */
    bool wrapped;
} napi_ext_payload;

/* C-function closure bundle, carried inside a func object's data. */
typedef struct {
    napi_env env;
    napi_callback cb;
    void *data;
} napi_cb_bundle;

struct napi_callback_info__ {
    JSContext *ctx;
    JSValueConst this_val;
    int argc;
    JSValueConst *argv;
    JSValueConst new_target;
    void *data;
};

struct napi_ref__ {
    JSValue value;
    JSValue weakref;
    napi_ext_payload *finalizer;
    uint32_t count;
    struct list_head link;
};

static void napi_ref_clear_values(napi_env env, napi_ref ref) {
    JSValue value = ref->value;
    JSValue weakref = ref->weakref;
    ref->value = JS_UNINITIALIZED;
    ref->weakref = JS_UNINITIALIZED;
    if (!JS_IsUninitialized(value)) {
        JS_FreeValue(env->ctx, value);
    }
    if (!JS_IsUninitialized(weakref)) {
        JS_FreeValue(env->ctx, weakref);
    }
}

struct napi_deferred__ {
    napi_env env;
    JSValue resolve;
    JSValue reject;
};

struct napi_callback_scope__ {
    napi_handle_scope scope;
};

struct napi_async_context__ {
    napi_env env;
    JSValue resource;
    JSValue name;
};

struct napi_async_work__ {
    napi_env env;
    uv_work_t req;
    napi_async_execute_callback execute;
    napi_async_complete_callback complete;
    void *data;
    enum {
        NAPI_ASYNC_WORK_CREATED,
        NAPI_ASYNC_WORK_QUEUED,
        NAPI_ASYNC_WORK_COMPLETED,
    } state;
    bool cancelled;
    bool linked;
    struct list_head link;
};

typedef struct napi_tsfn_item {
    void *data;
    struct list_head link;
} napi_tsfn_item;

struct napi_threadsafe_function__ {
    napi_env env;
    napi_env owner_env;
    TJSDynLib *dynlib;
    JSValue func;
    void *context;
    void *finalize_data;
    napi_finalize finalize_cb;
    napi_threadsafe_function_call_js call_js_cb;
    uv_async_t async;
    uv_mutex_t mutex;
    uv_cond_t cond;
    struct list_head queue;
    size_t queue_size;
    size_t max_queue_size;            /* 0 means unbounded */
    size_t thread_count;
    bool closing;
    bool close_started;
    bool retired;                    /* runtime resources are detached */
    bool reap_claimed;               /* control block free is single-owner */
    size_t api_inflight;             /* any-thread API calls using this block */
    struct list_head link;
};

/* cleanup hook entry */
typedef struct {
    napi_cleanup_hook fn;
    void *arg;
    struct list_head link;
} napi_cleanup_entry;

typedef struct napi_async_cleanup_hook_handle__ {
    napi_env env;
    napi_async_cleanup_hook hook;
    void *data;
    struct list_head link;
    bool called;
    bool linked;
    bool running;
} napi_async_cleanup_entry;

/* Process-wide class ids and thread-local registries */

static JSClassID napi_ext_class_id;   /* external + wrap carriers */
static JSClassID napi_func_class_id;  /* func bundle carrier      */

static thread_local struct list_head napi_envs;    /* all napi_env in this ctx */
static thread_local bool napi_envs_inited = false;

/* deprecated napi_module_register capture (set during dlopen) */
static thread_local napi_module *napi_pending_module = NULL;
static thread_local bool legacy_node_module_pending = false;

/* Hidden property key used to attach wrap carriers to user objects. */
#define NAPI_WRAP_PROP "\xff""napi_wrap"
#define NAPI_FUNC_PROP "\xff""napi_func"

/* Forward decls */

static napi_value napi_add_handle(napi_env env, JSValue owned);
static napi_status napi_set_error(napi_env env, napi_status status);
static void napi_capture_exception(napi_env env);
static void napi_handle_callback_exception(napi_env env, bool enforce);
static napi_handle_scope napi_scope_open(napi_env env, bool escapable);
static void napi_scope_close(napi_env env, napi_handle_scope scope);
static void napi_free_handle_blocks(napi_env env, napi_hs_block *b);
static void napi_free_deferred_handles(napi_env env);
static JSValue napi_fn_call(JSContext *ctx, JSValueConst func_obj,
                            JSValueConst this_val, int argc,
                            JSValueConst *argv, int flags);
static JSValue napi_fn_cfunc(JSContext *ctx, JSValueConst this_val,
                             int argc, JSValueConst *argv, int magic);
static void napi_tsfn_close_cb(uv_handle_t *handle);
static void napi_tsfn_create_fail_close_cb(uv_handle_t *handle);
static void napi_env_signal(napi_env env);

static bool napi_tsfn_begin_api(napi_threadsafe_function tsfn) {
    uv_mutex_lock(&tsfn->mutex);
    if (tsfn->reap_claimed || (tsfn->retired && tsfn->thread_count == 0)) {
        uv_mutex_unlock(&tsfn->mutex);
        return false;
    }
    tsfn->api_inflight++;
    uv_mutex_unlock(&tsfn->mutex);
    return true;
}

static bool napi_tsfn_claim_reap_locked(napi_threadsafe_function tsfn) {
    if (!tsfn->retired || tsfn->thread_count != 0 ||
        tsfn->api_inflight != 0 || tsfn->reap_claimed)
        return false;
    tsfn->reap_claimed = true;
    return true;
}

static void napi_tsfn_dispose(napi_threadsafe_function tsfn) {
    napi_env owner_env = tsfn->owner_env;
    TJSDynLib *dynlib = tsfn->dynlib;
    if (owner_env) {
        uv_mutex_lock(&owner_env->cleanup_mutex);
        if (tsfn->link.prev && tsfn->link.next)
            list_del(&tsfn->link);
        /* Removing the last TSFN may let the runtime cleanup waiter proceed
         * to env finalization. Notify it before releasing the lock, and do not
         * access owner_env after unlocking. */
        if (owner_env->cleanup_wakeup)
            uv_async_send(owner_env->cleanup_wakeup);
        uv_mutex_unlock(&owner_env->cleanup_mutex);
    }
    uv_mutex_destroy(&tsfn->mutex);
    uv_cond_destroy(&tsfn->cond);
    free(tsfn);
    napi_dynlib_unpin(dynlib);
}

static void napi_tsfn_end_api(napi_threadsafe_function tsfn) {
    bool reap;
    uv_mutex_lock(&tsfn->mutex);
    if (tsfn->api_inflight > 0)
        tsfn->api_inflight--;
    reap = napi_tsfn_claim_reap_locked(tsfn);
    uv_mutex_unlock(&tsfn->mutex);
    if (reap)
        napi_tsfn_dispose(tsfn);
}

static void napi_env_signal(napi_env env) {
    if (!env || !env->cleanup_lock_initialized) return;
    uv_mutex_lock(&env->cleanup_mutex);
    if (env->cleanup_wakeup)
        uv_async_send(env->cleanup_wakeup);
    uv_mutex_unlock(&env->cleanup_mutex);
}

static void napi_async_work_unlink_locked(napi_async_work work) {
    if (!work->linked) return;
    list_del(&work->link);
    work->linked = false;
}

static bool napi_env_has_pending(napi_env env) {
    bool pending;
    uv_mutex_lock(&env->cleanup_mutex);
    pending = !list_empty(&env->async_cleanup_hooks) ||
              !list_empty(&env->async_works) ||
              !list_empty(&env->tsfns) ||
              env->async_cleanup_running != 0 ||
              env->async_work_callbacks != 0;
    uv_mutex_unlock(&env->cleanup_mutex);
    return pending;
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_create_reference(napi_env env, napi_value value, uint32_t initial_refcount,
                      napi_ref *result);

/* Value <-> handle helpers */

static inline JSValue v(napi_value n) {
    return *(JSValue *) n;
}

/* Appends an owned JSValue to the open scope; with no scope open the value
 * lands in env->orphan_handles and is freed at env teardown. */
static napi_value napi_add_handle(napi_env env, JSValue owned) {
    napi_handle_scope s = env->open_scope;
    if (!s) {
        /* No explicit scope: keep the handle stable until env cleanup. */
        napi_hs_block *b = env->orphan_handles;
        if (!b || b->used >= NAPI_HS_BLOCK) {
            napi_hs_block *nb = calloc(1, sizeof(*nb));
            if (!nb) { JS_FreeValue(env->ctx, owned); return NULL; }
            nb->next = env->orphan_handles;
            env->orphan_handles = nb;
            b = nb;
        }
        JSValue *slot = &b->slots[b->used++];
        *slot = owned;
        return (napi_value) slot;
    }
    napi_hs_block *b = s->head;
    if (!b || b->used >= NAPI_HS_BLOCK) {
        napi_hs_block *nb = calloc(1, sizeof(*nb));
        if (!nb) { JS_FreeValue(env->ctx, owned); return NULL; }
        nb->next = s->head;
        s->head = nb;
        b = nb;
    }
    JSValue *slot = &b->slots[b->used++];
    *slot = owned;
    return (napi_value) slot;
}

/* Error state */

static const char *napi_error_messages[] = {
    NULL,                                     /* napi_ok */
    "Invalid argument",
    "An object was expected",
    "A string was expected",
    "A string or symbol was expected",
    "A function was expected",
    "A number was expected",
    "A boolean was expected",
    "An array was expected",
    "Unknown failure",
    "An exception is pending",
    "The async work item was cancelled",
    "napi_escape_handle already called on scope",
    "Invalid handle scope usage",
    "Invalid callback scope usage",
    "Thread-safe function queue is full",
    "Thread-safe function handle is closing",
    "A bigint was expected",
    "A date was expected",
    "An arraybuffer was expected",
    "A detachable arraybuffer was expected",
    "Main thread would deadlock",
    "External buffers are not allowed",
    "Cannot run JavaScript",
};

static napi_status napi_set_error(napi_env env, napi_status status) {
    if (!env) return status;
    env->last_error.error_code = status;
    env->last_error.engine_error_code = 0;
    env->last_error.engine_reserved = NULL;
    if (status == napi_ok) {
        env->last_error.error_message = NULL;
    } else {
        size_t n = sizeof(napi_error_messages) / sizeof(napi_error_messages[0]);
        env->last_error.error_message =
            ((size_t) status < n) ? napi_error_messages[status] : "Unknown failure";
    }
    return status;
}

#define NAPI_OK(env)        napi_set_error((env), napi_ok)
#define NAPI_RET(env, st)   napi_set_error((env), (st))

/* check args; on failure return invalid_arg */
#define NAPI_CHECK_ARG(env, a)  do { if ((a) == NULL) return NAPI_RET((env), napi_invalid_arg); } while (0)
#define NAPI_CHECK_ENV(env)     do { if ((env) == NULL) return napi_invalid_arg; } while (0)
#define NAPI_CHECK_JS(env) do { \
    if ((env)->cleanup_done || (env)->trt->freeing) \
        return NAPI_RET((env), (env)->api_version >= 10 ? napi_cannot_run_js : napi_pending_exception); \
} while (0)

/* If a QuickJS call raised, fold it into the pending exception and return
 * napi_pending_exception. */
static void napi_capture_exception(napi_env env) {
    JSValue exc = JS_GetException(env->ctx);
    if (JS_IsUninitialized(env->pending_exception)) {
        env->pending_exception = exc;
    } else {
        JS_FreeValue(env->ctx, exc);
    }
}

#define NAPI_PENDING(env) (!JS_IsUninitialized((env)->pending_exception))

/* Class registration (external / wrap carriers) */

static void napi_func_finalizer(JSRuntime *rt, JSValue val) {
    napi_cb_bundle *b = JS_GetOpaque(val, napi_func_class_id);
    if (b) free(b);
}

static void napi_func_bundle_finalize(napi_env env, void *data, void *hint) {
    (void) env; (void) hint;
    free(data);
}

static void napi_disarm_finalizer(napi_ext_payload *payload) {
    if (payload->reference) {
        payload->reference->finalizer = NULL;
        payload->reference = NULL;
    }
    payload->finalize_cb = NULL;
}

static void napi_invoke_finalizer(napi_ext_payload *payload) {
    napi_env env = payload->env;
    napi_finalize callback = payload->finalize_cb;
    if (!callback) return;
    napi_disarm_finalizer(payload);
    napi_handle_scope scope = napi_scope_open(env, false);
    bool previous = env->in_finalizer;
    env->in_finalizer = true;
    callback(env, payload->data, payload->finalize_hint);
    env->in_finalizer = previous;
    if (!env->cleanup_done && !env->trt->freeing)
        napi_handle_callback_exception(env, true);
    napi_scope_close(env, scope);
}

static void napi_drain_finalizers(napi_env env) {
    while (!list_empty(&env->pending_finalizers)) {
        napi_ext_payload *payload = list_entry(env->pending_finalizers.next, napi_ext_payload, link);
        list_del(&payload->link);
        napi_invoke_finalizer(payload);
        free(payload);
    }
}

static void napi_finalizer_idle(uv_idle_t *idle) {
    napi_env env = idle->data;
    uv_idle_stop(idle);
    if (!env->trt->freeing && !env->cleanup_done)
        napi_drain_finalizers(env);
}

static void napi_release_payload(JSRuntime *rt, void *opaque) {
    (void)rt;
    napi_ext_payload *payload = opaque;
    if (!payload) return;
    if (payload->link.prev) list_del(&payload->link);
    napi_env env = payload->env;
    if (payload->finalize_cb == napi_func_bundle_finalize) {
        napi_func_bundle_finalize(env, payload->data, NULL);
    } else if (payload->finalize_cb) {
        if (!env->cleanup_done && !env->trt->freeing) {
            if (list_empty(&env->pending_finalizers))
                uv_idle_start(&env->finalizer_idle, napi_finalizer_idle);
            list_add_tail(&payload->link, &env->pending_finalizers);
            return;
        }
        napi_invoke_finalizer(payload);
    }
    free(payload);
}

static void napi_ext_finalizer(JSRuntime *rt, JSValue val) {
    napi_release_payload(rt, JS_GetOpaque(val, napi_ext_class_id));
}

static napi_ext_payload *napi_new_payload(napi_env env, void *data,
                                          napi_finalize callback, void *hint) {
    napi_ext_payload *payload = calloc(1, sizeof(*payload));
    if (payload) {
        payload->env = env;
        payload->data = data;
        payload->finalize_cb = callback;
        payload->finalize_hint = hint;
    }
    return payload;
}

/* Build an external-carrier JSValue (owned). */
static JSValue napi_make_ext(napi_env env, void *data,
                             napi_finalize finalize_cb, void *finalize_hint) {
    napi_ext_payload *p = napi_new_payload(env, data, finalize_cb, finalize_hint);
    if (!p) return JS_ThrowOutOfMemory(env->ctx);
    JSValue obj = JS_NewObjectClass(env->ctx, napi_ext_class_id);
    if (JS_IsException(obj)) { free(p); return obj; }
    if (finalize_cb && finalize_cb != napi_func_bundle_finalize)
        list_add_tail(&p->link, &env->attached_finalizers);
    JS_SetOpaque(obj, p);
    return obj;
}

/* env lifecycle */

static void napi_run_runtime_finalizer(JSRuntime *rt, void *arg);

static napi_env napi_env_new(JSContext *ctx, const char *filename, int api_version,
                             TJSDynLib *dynlib) {
    if (!napi_envs_inited) { init_list_head(&napi_envs); napi_envs_inited = true; }
    napi_env env = calloc(1, sizeof(*env));
    if (!env) return NULL;
    env->ctx = ctx;
    env->trt = TJS_GetRuntime(ctx);
    env->loop = TJS_GetLoop(env->trt);
    env->pending_exception = JS_UNINITIALIZED;
    env->open_scope = NULL;
    env->api_version = api_version;
    env->filename = filename ? strdup(filename) : NULL;
    env->dynlib = dynlib;
    init_list_head(&env->pending_finalizers);
    init_list_head(&env->attached_finalizers);
    init_list_head(&env->released_refs);
    init_list_head(&env->refs);
    init_list_head(&env->tsfns);
    init_list_head(&env->cleanup_hooks);
    init_list_head(&env->async_cleanup_hooks);
    init_list_head(&env->async_works);
    if (uv_mutex_init(&env->cleanup_mutex) != 0) {
        free(env->filename);
        free(env);
        return NULL;
    }
    env->cleanup_lock_initialized = true;
    if (JS_AddRuntimeFinalizer(JS_GetRuntime(ctx), napi_run_runtime_finalizer, env) < 0) {
        uv_mutex_destroy(&env->cleanup_mutex);
        free(env->filename);
        free(env);
        return NULL;
    }
    CHECK_EQ(uv_idle_init(env->loop, &env->finalizer_idle), 0);
    env->finalizer_idle.data = env;
    list_add_tail(&env->link, &napi_envs);
    env->linked = true;
    return env;
}

static void napi_env_cleanup(napi_env env) {
    struct list_head *el;
    bool run_cleanup = false;

    uv_mutex_lock(&env->cleanup_mutex);
    if (!env->cleanup_done) {
        env->cleanup_done = true;
        run_cleanup = true;
    }
    uv_mutex_unlock(&env->cleanup_mutex);

    if (run_cleanup) {
        uv_close((uv_handle_t *)&env->finalizer_idle, NULL);

        /* Close TSFNs before invoking async cleanup hooks. A hook commonly
         * wakes producer threads; those calls must observe napi_closing
         * instead of racing a late transition below. */
        uv_mutex_lock(&env->cleanup_mutex);
        list_for_each(el, &env->tsfns) {
            napi_threadsafe_function tsfn = list_entry(el, struct napi_threadsafe_function__, link);
            uv_mutex_lock(&tsfn->mutex);
            tsfn->closing = true;
            uv_cond_broadcast(&tsfn->cond);
            /* A producer may have unref'd the TSFN. Its closing notification
             * must still be delivered while runtime teardown waits. */
            if (!tsfn->close_started) {
                uv_ref((uv_handle_t *)&tsfn->async);
                uv_async_send(&tsfn->async);
            }
            uv_mutex_unlock(&tsfn->mutex);
        }
        uv_mutex_unlock(&env->cleanup_mutex);

        /* Start each hook once, in LIFO order. Returning from the callback is
         * not completion: only napi_remove_async_cleanup_hook ends its wait. */
        for (;;) {
            napi_async_cleanup_entry *e = NULL;
            napi_async_cleanup_hook hook = NULL;
            void *data = NULL;

            uv_mutex_lock(&env->cleanup_mutex);
            list_for_each_prev(el, &env->async_cleanup_hooks) {
                napi_async_cleanup_entry *candidate =
                    list_entry(el, napi_async_cleanup_entry, link);
                if (!candidate->called) {
                    candidate->called = true;
                    candidate->running = true;
                    env->async_cleanup_running++;
                    e = candidate;
                    hook = candidate->hook;
                    data = candidate->data;
                    break;
                }
            }
            uv_mutex_unlock(&env->cleanup_mutex);

            if (!e) break;
            if (hook) hook(e, data);

            uv_mutex_lock(&env->cleanup_mutex);
            e->running = false;
            if (env->async_cleanup_running > 0)
                env->async_cleanup_running--;
            if (!e->linked)
                free(e);
            uv_mutex_unlock(&env->cleanup_mutex);
            napi_env_signal(env);
        }
        while (!list_empty(&env->cleanup_hooks)) {
            napi_cleanup_entry *e = list_entry(env->cleanup_hooks.prev, napi_cleanup_entry, link);
            list_del(&e->link);
            if (e->fn) e->fn(e->arg);
            free(e);
        }
    }

}

/* Keep references and handle scopes alive through native completion/cleanup
 * callbacks. They may still delete references or release addon-owned data. */
static void napi_env_release_values(napi_env env) {
    if (env->values_released) return;
    napi_drain_finalizers(env);
    if (!JS_IsUninitialized(env->pending_exception))
        JS_FreeValue(env->ctx, env->pending_exception);
    env->pending_exception = JS_UNINITIALIZED;

    while (!list_empty(&env->refs)) {
        napi_ref ref = list_entry(env->refs.next, struct napi_ref__, link);
        list_del(&ref->link);
        list_add_tail(&ref->link, &env->released_refs);
        napi_ref_clear_values(env, ref);
        /* NOT freed here: addon finalizers run after env cleanup and may still
         * call napi_delete_reference(); freeing here is a double free. */
    }

    while (!list_empty(&env->attached_finalizers)) {
        napi_ext_payload *payload = list_entry(env->attached_finalizers.next, napi_ext_payload, link);
        list_del(&payload->link);
        napi_invoke_finalizer(payload);
    }
    env->values_released = true;
    napi_hs_block *b = env->orphan_handles;
    env->orphan_handles = NULL;
    while (b) {
        napi_hs_block *next = b->next;
        for (size_t i = 0; i < b->used; i++)
            JS_FreeValue(env->ctx, b->slots[i]);
        free(b);
        b = next;
    }

    /* Deferred blocks are pending when the env is torn down while
     * callback_depth > 0; they would otherwise leak with their JSValues. */
    b = env->deferred_handles;
    env->deferred_handles = NULL;
    while (b) {
        napi_hs_block *next = b->next;
        for (size_t i = 0; i < b->used; i++)
            JS_FreeValue(env->ctx, b->slots[i]);
        free(b);
        b = next;
    }
}

static void napi_cancel_env_async_work(napi_env env) {
    struct list_head *el;
    uv_mutex_lock(&env->cleanup_mutex);
    list_for_each(el, &env->async_works) {
        napi_async_work work = list_entry(el, struct napi_async_work__, link);
        if (uv_cancel((uv_req_t *)&work->req) == 0)
            work->cancelled = true;
    }
    uv_mutex_unlock(&env->cleanup_mutex);
}

static void napi_env_free(napi_env env) {
    napi_env_cleanup(env);
    /* tjs__nodeapi_cleanup_runtime waits for all asynchronous cleanup work
     * before JS_FreeRuntime reaches this finalizer. Keep this guard for a
     * defensive late-finalizer path: freeing the env while an addon can still
     * remove an async cleanup hook is a use-after-free. */
    if (napi_env_has_pending(env))
        return;
    if (env->linked) {
        list_del(&env->link);
        env->linked = false;
    }
    napi_env_release_values(env);
    if (env->instance_finalize_cb) {
        env->instance_finalize_cb(env, env->instance_data, env->instance_finalize_hint);
        env->instance_finalize_cb = NULL;
    }
    while (!list_empty(&env->released_refs)) {
        napi_ref ref = list_entry(env->released_refs.next, struct napi_ref__, link);
        list_del(&ref->link);
        free(ref);
    }
    if (env->cleanup_lock_initialized) {
        uv_mutex_destroy(&env->cleanup_mutex);
    }
    free(env->filename);
    free(env);
}

static void napi_run_runtime_finalizer(JSRuntime *rt, void *arg) {
    napi_env env = arg;
    /* Keep a pending env linked until the normal runtime cleanup pass has
     * drained it. The finalizer cannot safely free it while addon callbacks
     * may still remove hooks or finish work. */
    napi_env_free(env);
}

static void napi_cleanup_wakeup(uv_async_t *handle) {
    (void)handle;
}

static void napi_cleanup_wakeup_closed(uv_handle_t *handle) {
    bool *closed = handle->data;
    *closed = true;
}

void tjs__nodeapi_cleanup_runtime(TJSRuntime *trt) {
    if (!napi_envs_inited) return;
    struct list_head *el, *tmp;
    bool found = false;
    list_for_each(el, &napi_envs) {
        napi_env env = list_entry(el, struct napi_env__, link);
        if (env->trt == trt) {
            found = true;
            break;
        }
    }
    if (!found) return;

    /* An async hook can complete on a native thread with no libuv request.
     * Keep a referenced wakeup so UV_RUN_ONCE waits without spinning and a
     * thread-side removal can wake it even when all addon handles are unref'd. */
    uv_async_t wakeup;
    bool wakeup_closed = false;
    CHECK_EQ(uv_async_init(&trt->loop, &wakeup, napi_cleanup_wakeup), 0);
    wakeup.data = &wakeup_closed;
    list_for_each_safe(el, tmp, &napi_envs) {
        napi_env env = list_entry(el, struct napi_env__, link);
        if (env->trt == trt) {
            uv_mutex_lock(&env->cleanup_mutex);
            env->cleanup_wakeup = &wakeup;
            uv_mutex_unlock(&env->cleanup_mutex);
            napi_env_cleanup(env);
            napi_cancel_env_async_work(env);
        }
    }

    /* Do not unload a Node-API addon while its execute/complete pair, TSFN
     * close callback, or async cleanup hook can still call into addon code. */
    for (;;) {
        bool pending = false;
        list_for_each(el, &napi_envs) {
            napi_env env = list_entry(el, struct napi_env__, link);
            if (env->trt == trt && napi_env_has_pending(env)) {
                pending = true;
                break;
            }
        }
        if (!pending) break;
        uv_run(&trt->loop, UV_RUN_ONCE);
    }

    list_for_each(el, &napi_envs) {
        napi_env env = list_entry(el, struct napi_env__, link);
        if (env->trt == trt) {
            uv_mutex_lock(&env->cleanup_mutex);
            env->cleanup_wakeup = NULL;
            uv_mutex_unlock(&env->cleanup_mutex);
            napi_env_release_values(env);
        }
    }
    uv_close((uv_handle_t *)&wakeup, napi_cleanup_wakeup_closed);
    while (!wakeup_closed)
        uv_run(&trt->loop, UV_RUN_NOWAIT);
}

/* Registration can fail after an addon has created native state. Complete the
 * cleanup protocol now, but keep the image runtime-owned until QuickJS has run
 * the env finalizer and any remaining addon-owned JS finalizers. */
static void napi_env_cleanup_after_failed_registration(napi_env env) {
    napi_env_cleanup(env);
    napi_cancel_env_async_work(env);
}

/* Handle scopes */

static napi_handle_scope napi_scope_open(napi_env env, bool escapable) {
    napi_handle_scope s = calloc(1, sizeof(*s));
    /* OOM returns NULL (a no-op when closed); meanwhile-created handles fall
     * into orphan_handles and are freed at env cleanup. */
    if (!s) return NULL;
    s->parent = env->open_scope;
    s->head = NULL;
    s->env = env;
    s->escapable = escapable;
    s->escape_called = false;
    env->open_scope = s;
    return s;
}

static void napi_free_handle_blocks(napi_env env, napi_hs_block *b) {
    while (b) {
        napi_hs_block *next = b->next;
        for (size_t i = 0; i < b->used; i++)
            JS_FreeValue(env->ctx, b->slots[i]);
        free(b);
        b = next;
    }
}

static void napi_free_deferred_handles(napi_env env) {
    napi_hs_block *b = env->deferred_handles;
    env->deferred_handles = NULL;
    napi_free_handle_blocks(env, b);
}

static void napi_scope_close(napi_env env, napi_handle_scope s) {
    if (!s) return;  /* scope open failed (OOM); nothing was pushed */
    env->open_scope = s->parent;
    napi_hs_block *b = s->head;
    if (b && env->callback_depth > 0) {
        napi_hs_block *tail = b;
        while (tail->next) tail = tail->next;
        tail->next = env->deferred_handles;
        env->deferred_handles = b;
    } else {
        napi_free_handle_blocks(env, b);
    }
    free(s);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_open_handle_scope(napi_env env, napi_handle_scope *result) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, result);
    *result = napi_scope_open(env, false);
    if (!*result) return NAPI_RET(env, napi_generic_failure);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_close_handle_scope(napi_env env, napi_handle_scope scope) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, scope);
    if (env->open_scope != scope) return NAPI_RET(env, napi_handle_scope_mismatch);
    napi_scope_close(env, scope);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_open_escapable_handle_scope(napi_env env, napi_escapable_handle_scope *result) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, result);
    *result = (napi_escapable_handle_scope) napi_scope_open(env, true);
    if (!*result) return NAPI_RET(env, napi_generic_failure);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_close_escapable_handle_scope(napi_env env, napi_escapable_handle_scope scope) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, scope);
    napi_handle_scope s = (napi_handle_scope) scope;
    if (env->open_scope != s) return NAPI_RET(env, napi_handle_scope_mismatch);
    napi_scope_close(env, s);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_escape_handle(napi_env env, napi_escapable_handle_scope scope,
                   napi_value escapee, napi_value *result) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, scope);
    NAPI_CHECK_ARG(env, escapee);
    NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    napi_handle_scope s = (napi_handle_scope) scope;
    if (!s->escapable) return NAPI_RET(env, napi_invalid_arg);
    if (s->escape_called) return NAPI_RET(env, napi_escape_called_twice);
    s->escape_called = true;
    /* Promote the value into the parent scope. */
    JSValue dup = JS_DupValue(env->ctx, v(escapee));
    napi_handle_scope saved = env->open_scope;
    env->open_scope = s->parent;
    *result = napi_add_handle(env, dup);
    env->open_scope = saved;
    return NAPI_OK(env);
}

/* Errors & exceptions */

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_last_error_info(node_api_basic_env basic_env,
                         const napi_extended_error_info **result) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, result);
    *result = &env->last_error;
    return napi_ok;
}

NAPI_EXTERN napi_status NAPI_CDECL napi_throw(napi_env env, napi_value error) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, error);
    NAPI_CHECK_JS(env);
    if (NAPI_PENDING(env)) return NAPI_RET(env, napi_pending_exception);
    env->pending_exception = JS_DupValue(env->ctx, v(error));
    return NAPI_OK(env);
}

static napi_status napi_throw_named(napi_env env,
                                    JSValue (*create)(JSContext *, const char *, ...),
                                    const char *code, const char *msg) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_JS(env);
    if (NAPI_PENDING(env)) return NAPI_RET(env, napi_pending_exception);
    NAPI_CHECK_ARG(env, msg);
    JSValue err = create(env->ctx, "%s", "");
    if (JS_IsException(err)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    JSValue message = JS_NewString(env->ctx, msg);
    if (JS_IsException(message) || JS_DefinePropertyValueStr(env->ctx, err, "message", message,
                                                            JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE) < 0)
        goto fail;
    if (code) {
        JSValue value = JS_NewString(env->ctx, code);
        if (JS_IsException(value) || JS_DefinePropertyValueStr(env->ctx, err, "code", value, JS_PROP_C_W_E) < 0)
            goto fail;
    }
    env->pending_exception = err;
    return NAPI_OK(env);
fail:
    JS_FreeValue(env->ctx, err);
    napi_capture_exception(env);
    return NAPI_RET(env, napi_pending_exception);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_throw_error(napi_env env, const char *code, const char *msg) {
    return napi_throw_named(env, JS_NewPlainError, code, msg);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_throw_type_error(napi_env env, const char *code, const char *msg) {
    return napi_throw_named(env, JS_NewTypeError, code, msg);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_throw_range_error(napi_env env, const char *code, const char *msg) {
    return napi_throw_named(env, JS_NewRangeError, code, msg);
}
NAPI_EXTERN napi_status NAPI_CDECL
node_api_throw_syntax_error(napi_env env, const char *code, const char *msg) {
    return napi_throw_named(env, JS_NewSyntaxError, code, msg);
}

static napi_status napi_create_error_named(napi_env env, const char *name,
                                           napi_value code, napi_value msg,
                                           napi_value *result) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, msg);
    NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue err = JS_NewError(env->ctx);
    JS_SetPropertyStr(env->ctx, err, "message", JS_DupValue(env->ctx, v(msg)));
    if (name) JS_SetPropertyStr(env->ctx, err, "name", JS_NewString(env->ctx, name));
    if (code) JS_SetPropertyStr(env->ctx, err, "code", JS_DupValue(env->ctx, v(code)));
    *result = napi_add_handle(env, err);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_error(napi_env env, napi_value code, napi_value msg, napi_value *result) {
    return napi_create_error_named(env, "Error", code, msg, result);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_create_type_error(napi_env env, napi_value code, napi_value msg, napi_value *result) {
    return napi_create_error_named(env, "TypeError", code, msg, result);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_create_range_error(napi_env env, napi_value code, napi_value msg, napi_value *result) {
    return napi_create_error_named(env, "RangeError", code, msg, result);
}
NAPI_EXTERN napi_status NAPI_CDECL
node_api_create_syntax_error(napi_env env, napi_value code, napi_value msg, napi_value *result) {
    return napi_create_error_named(env, "SyntaxError", code, msg, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_is_error(napi_env env, napi_value value, bool *result) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, value);
    NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    *result = JS_IsError(v(value));
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_is_exception_pending(napi_env env, bool *result) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, result);
    *result = NAPI_PENDING(env);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_and_clear_last_exception(napi_env env, napi_value *result) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (!NAPI_PENDING(env)) {
        JSValue undef = JS_UNDEFINED;
        *result = napi_add_handle(env, undef);
        return NAPI_OK(env);
    }
    *result = napi_add_handle(env, env->pending_exception);
    env->pending_exception = JS_UNINITIALIZED;
    return NAPI_OK(env);
}

NAPI_EXTERN NAPI_NO_RETURN void NAPI_CDECL
napi_fatal_error(const char *location, size_t location_len,
                 const char *message, size_t message_len) {
    fprintf(stderr, "FATAL ERROR: %.*s %.*s\n",
            location_len == NAPI_AUTO_LENGTH ? (int) strlen(location) : (int) location_len, location,
            message_len == NAPI_AUTO_LENGTH ? (int) strlen(message) : (int) message_len, message);
    fflush(stderr);
    abort();
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_fatal_exception(napi_env env, napi_value err) {
    NAPI_CHECK_ENV(env);
    if (NAPI_PENDING(env)) return NAPI_RET(env, napi_pending_exception);
    NAPI_CHECK_ARG(env, err);
    NAPI_CHECK_JS(env);
    tjs__handle_job_exception(env->ctx, v(err));
    return NAPI_OK(env);
}

static void napi_handle_callback_exception(napi_env env, bool enforce) {
    if (!NAPI_PENDING(env)) return;
    JSValue error = env->pending_exception;
    env->pending_exception = JS_UNINITIALIZED;
    if (env->cleanup_done || env->trt->freeing) {
        JS_FreeValue(env->ctx, error);
        return;
    }
    if (enforce || env->api_version >= 10 || JS_IsUncatchableError(error)) {
        tjs__handle_job_exception(env->ctx, error);
    } else {
        JSValue result = TJS_EvBusEmit(env->ctx, "nodeapi", "uncaughtCallback", JS_UNDEFINED);
        if (JS_IsException(result)) {
            JSValue warning_error = JS_GetException(env->ctx);
            tjs__handle_job_exception(env->ctx, warning_error);
            JS_FreeValue(env->ctx, warning_error);
        }
        JS_FreeValue(env->ctx, result);
    }
    JS_FreeValue(env->ctx, error);
}

/* Singletons & basic value creation */

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_undefined(napi_env env, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue x = JS_UNDEFINED; *result = napi_add_handle(env, x);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_null(napi_env env, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue x = JS_NULL; *result = napi_add_handle(env, x);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_global(napi_env env, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    if (!env->in_finalizer || env->values_released) NAPI_CHECK_JS(env);
    *result = napi_add_handle(env, JS_GetGlobalObject(env->ctx));
    return NAPI_RET(env, *result ? napi_ok : napi_generic_failure);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_boolean(napi_env env, bool value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue x = JS_NewBool(env->ctx, value); *result = napi_add_handle(env, x);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_object(napi_env env, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    *result = napi_add_handle(env, JS_NewObject(env->ctx));
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_create_array(napi_env env, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    *result = napi_add_handle(env, JS_NewArray(env->ctx));
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_create_array_with_length(napi_env env, size_t length, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue arr = JS_NewArray(env->ctx);
    JS_SetLength(env->ctx, arr, (int64_t) length);
    *result = napi_add_handle(env, arr);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_double(napi_env env, double value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue x = JS_NewFloat64(env->ctx, value); *result = napi_add_handle(env, x);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_create_int32(napi_env env, int32_t value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue x = JS_NewInt32(env->ctx, value); *result = napi_add_handle(env, x);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_create_uint32(napi_env env, uint32_t value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue x = JS_NewUint32(env->ctx, value); *result = napi_add_handle(env, x);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_create_int64(napi_env env, int64_t value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue x = JS_NewInt64(env->ctx, value); *result = napi_add_handle(env, x);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_create_bigint_int64(napi_env env, int64_t value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue x = JS_NewBigInt64(env->ctx, value); *result = napi_add_handle(env, x);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_create_bigint_uint64(napi_env env, uint64_t value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue x = JS_NewBigUint64(env->ctx, value); *result = napi_add_handle(env, x);
    return NAPI_OK(env);
}

typedef enum {
    NAPI_STRING_UTF8,
    NAPI_STRING_LATIN1,
    NAPI_STRING_UTF16,
} napi_string_encoding;

static napi_status napi_check_string(napi_env env, const void *str, size_t *length,
                                     napi_string_encoding encoding, napi_value *result) {
    NAPI_CHECK_ENV(env);
    NAPI_CHECK_ARG(env, result);
    if (*length != 0) NAPI_CHECK_ARG(env, str);
    NAPI_CHECK_JS(env);
    if (*length == NAPI_AUTO_LENGTH) {
        if (encoding == NAPI_STRING_UTF16) {
            const char16_t *units = str;
            size_t count = 0;
            while (units[count]) count++;
            *length = count;
        } else {
            *length = strlen(str);
        }
    }
    if (*length > INT32_MAX) return NAPI_RET(env, napi_invalid_arg);
    return napi_ok;
}

static JSValue napi_new_utf8(JSContext *ctx, const char *str, size_t length) {
    const uint8_t *bytes = (const uint8_t *)str;
    size_t offset = 0;
    while (offset < length && bytes[offset] < 0x80) offset++;
    if (offset == length) return JS_NewStringLatin1(ctx, str, length);

    uint16_t *units = NULL;
    size_t start = 0, written = 0;
    while (offset < length) {
        size_t width;
        if (utf8_failure_kind(bytes + offset, length - offset, &width) != 0) {
            if (!units) {
                units = js_malloc(ctx, length * sizeof(*units));
                if (!units) return JS_EXCEPTION;
            }
            written += utf8_decode_buf16(units + written, length - written, str + start, offset - start);
            units[written++] = 0xfffd;
            start = offset + width;
        }
        offset += width;
    }
    if (!units) return JS_NewStringLen(ctx, str, length);
    written += utf8_decode_buf16(units + written, length - written, str + start, length - start);
    JSValue result = JS_NewStringUTF16(ctx, units, written);
    js_free(ctx, units);
    return result;
}

static napi_status napi_make_string(napi_env env, const void *str, size_t length,
                                    napi_string_encoding encoding, bool property_key,
                                    napi_value *result) {
    napi_status status = napi_check_string(env, str, &length, encoding, result);
    if (status != napi_ok) return status;
    JSContext *ctx = env->ctx;
    JSValue string;
    if (encoding == NAPI_STRING_UTF16) {
        string = JS_NewStringUTF16(ctx, str, length);
    } else if (encoding == NAPI_STRING_LATIN1) {
        string = JS_NewStringLatin1(ctx, str, length);
    } else {
        string = napi_new_utf8(ctx, str, length);
    }
    if (property_key && !JS_IsException(string)) {
        JSAtom atom = JS_ValueToAtom(ctx, string);
        JS_FreeValue(ctx, string);
        if (atom == JS_ATOM_NULL) {
            if (!JS_HasException(ctx)) return NAPI_RET(env, napi_generic_failure);
            string = JS_EXCEPTION;
        } else {
            string = JS_AtomToString(ctx, atom);
            JS_FreeAtom(ctx, atom);
        }
    }
    if (JS_IsException(string)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    *result = napi_add_handle(env, string);
    return NAPI_RET(env, *result ? napi_ok : napi_generic_failure);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_string_utf8(napi_env env, const char *str, size_t length, napi_value *result) {
    return napi_make_string(env, str, length, NAPI_STRING_UTF8, false, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_string_latin1(napi_env env, const char *str, size_t length, napi_value *result) {
    return napi_make_string(env, str, length, NAPI_STRING_LATIN1, false, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_string_utf16(napi_env env, const char16_t *str, size_t length, napi_value *result) {
    return napi_make_string(env, str, length, NAPI_STRING_UTF16, false, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
node_api_create_property_key_latin1(napi_env env, const char *str, size_t length, napi_value *result) {
    return napi_make_string(env, str, length, NAPI_STRING_LATIN1, true, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
node_api_create_property_key_utf8(napi_env env, const char *str, size_t length, napi_value *result) {
    return napi_make_string(env, str, length, NAPI_STRING_UTF8, true, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
node_api_create_property_key_utf16(napi_env env, const char16_t *str, size_t length, napi_value *result) {
    return napi_make_string(env, str, length, NAPI_STRING_UTF16, true, result);
}

static napi_status napi_make_external_string(napi_env env, void *str, size_t length,
                                             napi_string_encoding encoding,
                                             node_api_basic_finalize finalize_callback,
                                             void *finalize_hint, napi_value *result, bool *copied) {
    napi_status status = napi_check_string(env, str, &length, encoding, result);
    if (status != napi_ok) return status;
    napi_value handle = napi_add_handle(env, JS_UNDEFINED);
    if (!handle) return NAPI_RET(env, napi_generic_failure);
    napi_ext_payload *payload = NULL;
    if (finalize_callback) {
        payload = napi_new_payload(env, str, finalize_callback, finalize_hint);
        if (!payload) return NAPI_RET(env, napi_generic_failure);
    }
    JSValue string = JS_NewExternalString(env->ctx, str, length, encoding == NAPI_STRING_UTF16,
                                          payload ? napi_release_payload : NULL, payload);
    if (JS_IsException(string)) {
        free(payload);
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    *(JSValue *)handle = string;
    *result = handle;
    if (copied) *copied = false;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
node_api_create_external_string_latin1(napi_env env, char *str, size_t length,
                                       node_api_basic_finalize finalize_callback,
                                       void *finalize_hint, napi_value *result, bool *copied) {
    return napi_make_external_string(env, str, length, NAPI_STRING_LATIN1,
                                     finalize_callback, finalize_hint, result, copied);
}

NAPI_EXTERN napi_status NAPI_CDECL
node_api_create_external_string_utf16(napi_env env, char16_t *str, size_t length,
                                      node_api_basic_finalize finalize_callback,
                                      void *finalize_hint, napi_value *result, bool *copied) {
    return napi_make_external_string(env, str, length, NAPI_STRING_UTF16,
                                     finalize_callback, finalize_hint, result, copied);
}

static napi_status napi_finish_symbol(napi_env env, JSValue symbol, napi_value *result) {
    if (JS_IsException(symbol)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    *result = napi_add_handle(env, symbol);
    return NAPI_RET(env, *result ? napi_ok : napi_generic_failure);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_symbol(napi_env env, napi_value description, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (description && !JS_IsString(v(description))) return NAPI_RET(env, napi_string_expected);
    JSValueConst text = description ? v(description) : JS_UNDEFINED;
    return napi_finish_symbol(env, JS_NewSymbolFromValue(env->ctx, text, false), result);
}

/* typeof / value readers / coercion */

static napi_valuetype napi_typeof_value(JSContext *ctx, JSValue val) {
    if (JS_IsUndefined(val)) return napi_undefined;
    if (JS_IsNull(val)) return napi_null;
    if (JS_IsBool(val)) return napi_boolean;
    if (JS_IsNumber(val)) return napi_number;
    if (JS_IsString(val)) return napi_string;
    if (JS_IsSymbol(val)) return napi_symbol;
    if (JS_IsBigInt(val)) return napi_bigint;
    if (JS_IsFunction(ctx, val)) return napi_function;
    if (JS_GetOpaque(val, napi_ext_class_id)) return napi_external;
    if (JS_IsObject(val)) return napi_object;
    return napi_undefined;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_typeof(napi_env env, napi_value value, napi_valuetype *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    *result = napi_typeof_value(env->ctx, v(value));
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_double(napi_env env, napi_value value, double *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (!JS_IsNumber(v(value))) return NAPI_RET(env, napi_number_expected);
    if (JS_ToFloat64(env->ctx, result, v(value)) < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_number_expected); }
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_int32(napi_env env, napi_value value, int32_t *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (!JS_IsNumber(v(value))) return NAPI_RET(env, napi_number_expected);
    if (JS_ToInt32(env->ctx, result, v(value)) < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_number_expected); }
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_uint32(napi_env env, napi_value value, uint32_t *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (!JS_IsNumber(v(value))) return NAPI_RET(env, napi_number_expected);
    if (JS_ToUint32(env->ctx, result, v(value)) < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_number_expected); }
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_int64(napi_env env, napi_value value, int64_t *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (!JS_IsNumber(v(value))) return NAPI_RET(env, napi_number_expected);
    if (JS_ToInt64(env->ctx, result, v(value)) < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_number_expected); }
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_bool(napi_env env, napi_value value, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (!JS_IsBool(v(value))) return NAPI_RET(env, napi_boolean_expected);
    *result = JS_ToBool(env->ctx, v(value)) ? true : false;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_bigint_int64(napi_env env, napi_value value, int64_t *result, bool *lossless) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (!JS_IsBigInt(v(value))) return NAPI_RET(env, napi_bigint_expected);
    if (JS_ToBigInt64(env->ctx, result, v(value)) < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_bigint_expected); }
    if (lossless) *lossless = true; /* best-effort */
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_bigint_uint64(napi_env env, napi_value value, uint64_t *result, bool *lossless) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (!JS_IsBigInt(v(value))) return NAPI_RET(env, napi_bigint_expected);
    if (JS_ToBigUint64(env->ctx, result, v(value)) < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_bigint_expected); }
    if (lossless) *lossless = true;
    return NAPI_OK(env);
}

/* N-API contract: buf==NULL writes the required length to *result, else
 * copies up to bufsize-1 bytes + NUL and reports the bytes copied. */
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_string_utf8(napi_env env, napi_value value, char *buf, size_t bufsize, size_t *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value);
    NAPI_CHECK_JS(env);
    if (!JS_IsString(v(value))) return NAPI_RET(env, napi_string_expected);
    if (!buf) NAPI_CHECK_ARG(env, result);
    size_t len = 0;
    const char *s = JS_ToCStringLen(env->ctx, &len, v(value));
    if (!s) { napi_capture_exception(env); return NAPI_RET(env, napi_string_expected); }
    if (buf == NULL) {
        if (result) *result = len;
    } else if (bufsize > 0) {
        size_t n = len < bufsize - 1 ? len : bufsize - 1;
        /* Never split a multi-byte sequence. */
        if (n < len) {
            while (n > 0 && ((unsigned char) s[n] & 0xC0) == 0x80) n--;
        }
        memcpy(buf, s, n);
        for (size_t offset = 0; offset + 2 < n; offset++) {
            if ((uint8_t)buf[offset] == 0xed && (uint8_t)buf[offset + 1] >= 0xa0) {
                memcpy(buf + offset, "\xef\xbf\xbd", 3);
                offset += 2;
            }
        }
        buf[n] = '\0';
        if (result) *result = n;
    } else if (result) {
        *result = 0;
    }
    JS_FreeCString(env->ctx, s);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_string_latin1(napi_env env, napi_value value, char *buf, size_t bufsize, size_t *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value);
    NAPI_CHECK_JS(env);
    if (!JS_IsString(v(value))) return NAPI_RET(env, napi_string_expected);
    if (!buf) NAPI_CHECK_ARG(env, result);
    size_t len = 0;
    const uint16_t *s = JS_ToCStringLenUTF16(env->ctx, &len, v(value));
    if (!s) { napi_capture_exception(env); return NAPI_RET(env, napi_string_expected); }
    if (buf == NULL) {
        if (result) *result = len;
    } else if (bufsize > 0) {
        size_t n = len < bufsize - 1 ? len : bufsize - 1;
        for (size_t i = 0; i < n; i++) buf[i] = (char) (s[i] & 0xFF);
        buf[n] = '\0';
        if (result) *result = n;
    } else if (result) {
        *result = 0;
    }
    JS_FreeCStringUTF16(env->ctx, s);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_string_utf16(napi_env env, napi_value value, char16_t *buf, size_t bufsize, size_t *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value);
    NAPI_CHECK_JS(env);
    if (!JS_IsString(v(value))) return NAPI_RET(env, napi_string_expected);
    if (!buf) NAPI_CHECK_ARG(env, result);
    size_t len = 0;
    const uint16_t *s = JS_ToCStringLenUTF16(env->ctx, &len, v(value));
    if (!s) { napi_capture_exception(env); return NAPI_RET(env, napi_string_expected); }
    if (buf == NULL) {
        if (result) *result = len;
    } else if (bufsize > 0) {
        size_t n = len < bufsize - 1 ? len : bufsize - 1;
        memcpy(buf, s, n * sizeof(uint16_t));
        buf[n] = 0;
        if (result) *result = n;
    } else if (result) {
        *result = 0;
    }
    JS_FreeCStringUTF16(env->ctx, s);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_coerce_to_bool(napi_env env, napi_value value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    int b = JS_ToBool(env->ctx, v(value));
    if (b < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = napi_add_handle(env, JS_NewBool(env->ctx, b));
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_coerce_to_number(napi_env env, napi_value value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    double d;
    if (JS_ToFloat64(env->ctx, &d, v(value)) < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = napi_add_handle(env, JS_NewFloat64(env->ctx, d));
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_coerce_to_string(napi_env env, napi_value value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    size_t len; const char *s = JS_ToCStringLen(env->ctx, &len, v(value));
    if (!s) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    JSValue str = JS_NewStringLen(env->ctx, s, len);
    JS_FreeCString(env->ctx, s);
    *result = napi_add_handle(env, str);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_coerce_to_object(napi_env env, napi_value value, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    /* Object(value) via global Object() call */
    JSValue global = JS_GetGlobalObject(env->ctx);
    JSValue objctor = JS_GetPropertyStr(env->ctx, global, "Object");
    JS_FreeValue(env->ctx, global);
    JSValueConst arg = v(value);
    JSValue r = JS_Call(env->ctx, objctor, JS_UNDEFINED, 1, &arg);
    JS_FreeValue(env->ctx, objctor);
    if (JS_IsException(r)) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = napi_add_handle(env, r);
    return NAPI_OK(env);
}

/* Properties & objects */

NAPI_EXTERN napi_status NAPI_CDECL
napi_set_property(napi_env env, napi_value object, napi_value key, napi_value value) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, key); NAPI_CHECK_ARG(env, value);
    NAPI_CHECK_JS(env);
    JSAtom atom = JS_ValueToAtom(env->ctx, v(key));
    if (atom == JS_ATOM_NULL) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    int r = JS_SetProperty(env->ctx, v(object), atom, JS_DupValue(env->ctx, v(value)));
    JS_FreeAtom(env->ctx, atom);
    if (r < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_property(napi_env env, napi_value object, napi_value key, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, key); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSAtom atom = JS_ValueToAtom(env->ctx, v(key));
    if (atom == JS_ATOM_NULL) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    JSValue r = JS_GetProperty(env->ctx, v(object), atom);
    JS_FreeAtom(env->ctx, atom);
    if (JS_IsException(r)) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = napi_add_handle(env, r);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_has_property(napi_env env, napi_value object, napi_value key, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, key); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSAtom atom = JS_ValueToAtom(env->ctx, v(key));
    if (atom == JS_ATOM_NULL) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    int r = JS_HasProperty(env->ctx, v(object), atom);
    JS_FreeAtom(env->ctx, atom);
    if (r < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = r ? true : false;
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_delete_property(napi_env env, napi_value object, napi_value key, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, key);
    NAPI_CHECK_JS(env);
    JSAtom atom = JS_ValueToAtom(env->ctx, v(key));
    if (atom == JS_ATOM_NULL) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    int r = JS_DeleteProperty(env->ctx, v(object), atom, 0);
    JS_FreeAtom(env->ctx, atom);
    if (r < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    if (result) *result = r ? true : false;
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_has_own_property(napi_env env, napi_value object, napi_value key, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, key); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    /* use Object.prototype.hasOwnProperty */
    JSValue global = JS_GetGlobalObject(env->ctx);
    JSValue objc = JS_GetPropertyStr(env->ctx, global, "Object");
    JSValue proto = JS_GetPropertyStr(env->ctx, objc, "prototype");
    JSValue hop = JS_GetPropertyStr(env->ctx, proto, "hasOwnProperty");
    JSValueConst arg = v(key);
    JSValue r = JS_Call(env->ctx, hop, v(object), 1, &arg);
    JS_FreeValue(env->ctx, global); JS_FreeValue(env->ctx, objc);
    JS_FreeValue(env->ctx, proto); JS_FreeValue(env->ctx, hop);
    if (JS_IsException(r)) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = JS_ToBool(env->ctx, r) ? true : false;
    JS_FreeValue(env->ctx, r);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_set_named_property(napi_env env, napi_value object, const char *utf8name, napi_value value) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, value);
    NAPI_CHECK_JS(env);
    int r = JS_SetPropertyStr(env->ctx, v(object), utf8name, JS_DupValue(env->ctx, v(value)));
    if (r < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_named_property(napi_env env, napi_value object, const char *utf8name, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue r = JS_GetPropertyStr(env->ctx, v(object), utf8name);
    if (JS_IsException(r)) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = napi_add_handle(env, r);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_has_named_property(napi_env env, napi_value object, const char *utf8name, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSAtom atom = JS_NewAtom(env->ctx, utf8name);
    int r = JS_HasProperty(env->ctx, v(object), atom);
    JS_FreeAtom(env->ctx, atom);
    if (r < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = r ? true : false;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_set_element(napi_env env, napi_value object, uint32_t index, napi_value value) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, value);
    NAPI_CHECK_JS(env);
    int r = JS_SetPropertyUint32(env->ctx, v(object), index, JS_DupValue(env->ctx, v(value)));
    if (r < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_element(napi_env env, napi_value object, uint32_t index, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue r = JS_GetPropertyUint32(env->ctx, v(object), index);
    if (JS_IsException(r)) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = napi_add_handle(env, r);
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_has_element(napi_env env, napi_value object, uint32_t index, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSAtom atom = JS_NewAtomUInt32(env->ctx, index);
    int r = JS_HasProperty(env->ctx, v(object), atom);
    JS_FreeAtom(env->ctx, atom);
    if (r < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = r ? true : false;
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_delete_element(napi_env env, napi_value object, uint32_t index, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object);
    NAPI_CHECK_JS(env);
    JSAtom atom = JS_NewAtomUInt32(env->ctx, index);
    int r = JS_DeleteProperty(env->ctx, v(object), atom, 0);
    JS_FreeAtom(env->ctx, atom);
    if (r < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    if (result) *result = r ? true : false;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_prototype(napi_env env, napi_value object, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue proto = JS_GetPrototype(env->ctx, v(object));
    if (JS_IsException(proto)) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = napi_add_handle(env, proto);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_property_names(napi_env env, napi_value object, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSPropertyEnum *tab = NULL; uint32_t len = 0;
    if (JS_GetOwnPropertyNames(env->ctx, &tab, &len, v(object),
                               JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) < 0) {
        napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception);
    }
    JSValue arr = JS_NewArray(env->ctx);
    for (uint32_t i = 0; i < len; i++) {
        JS_SetPropertyUint32(env->ctx, arr, i, JS_AtomToValue(env->ctx, tab[i].atom));
    }
    JS_FreePropertyEnum(env->ctx, tab, len);
    *result = napi_add_handle(env, arr);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_all_property_names(napi_env env, napi_value object,
                            napi_key_collection_mode key_mode,
                            napi_key_filter key_filter,
                            napi_key_conversion key_conversion,
                            napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    int flags = 0;
    if (key_filter & napi_key_skip_strings) ; else flags |= JS_GPN_STRING_MASK;
    if (!(key_filter & napi_key_skip_symbols)) flags |= JS_GPN_SYMBOL_MASK;
    if (flags == 0) flags = JS_GPN_STRING_MASK;
    JSPropertyEnum *tab = NULL; uint32_t len = 0;
    if (JS_GetOwnPropertyNames(env->ctx, &tab, &len, v(object), flags) < 0) {
        napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception);
    }
    JSValue arr = JS_NewArray(env->ctx);
    uint32_t outi = 0;
    for (uint32_t i = 0; i < len; i++) {
        JS_SetPropertyUint32(env->ctx, arr, outi++, JS_AtomToValue(env->ctx, tab[i].atom));
    }
    JS_FreePropertyEnum(env->ctx, tab, len);
    *result = napi_add_handle(env, arr);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_is_array(napi_env env, napi_value value, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    *result = JS_IsArray(v(value));
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_array_length(napi_env env, napi_value value, uint32_t *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    int64_t len = 0;
    if (JS_GetLength(env->ctx, v(value), &len) < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = (uint32_t) len;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_strict_equals(napi_env env, napi_value lhs, napi_value rhs, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, lhs); NAPI_CHECK_ARG(env, rhs); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    /* Implement via a small JS helper to avoid needing internal API. */
    JSValueConst args[2] = { v(lhs), v(rhs) };
    JSValue global = JS_GetGlobalObject(env->ctx);
    JSValue obj = JS_GetPropertyStr(env->ctx, global, "Object");
    JSValue is = JS_GetPropertyStr(env->ctx, obj, "is");
    JSValue r = JS_Call(env->ctx, is, JS_UNDEFINED, 2, args);
    JS_FreeValue(env->ctx, global); JS_FreeValue(env->ctx, obj); JS_FreeValue(env->ctx, is);
    if (JS_IsException(r)) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = JS_ToBool(env->ctx, r) ? true : false;
    JS_FreeValue(env->ctx, r);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_instanceof(napi_env env, napi_value object, napi_value constructor, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, constructor); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    int r = JS_IsInstanceOf(env->ctx, v(object), v(constructor));
    if (r < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = r ? true : false;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_object_freeze(napi_env env, napi_value object) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object);
    NAPI_CHECK_JS(env);
    if (JS_FreezeObject(env->ctx, v(object)) < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_object_seal(napi_env env, napi_value object) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object);
    NAPI_CHECK_JS(env);
    if (JS_SealObject(env->ctx, v(object)) < 0) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    return NAPI_OK(env);
}

/* Functions, callbacks, classes */

/* Unified trampoline for napi-created callables; distinguishes construct vs
 * call via JS_CALL_FLAG_CONSTRUCTOR. */
static napi_cb_bundle *napi_get_func_bundle(JSContext *ctx, JSValueConst func_obj) {
    napi_cb_bundle *b = JS_GetOpaque(func_obj, napi_func_class_id);
    if (b) return b;
    JSValue carrier = JS_GetPropertyStr(ctx, func_obj, NAPI_FUNC_PROP);
    if (JS_IsException(carrier)) {
        JS_FreeValue(ctx, carrier);
        return NULL;
    }
    napi_ext_payload *p = JS_GetOpaque(carrier, napi_ext_class_id);
    b = p ? p->data : NULL;
    JS_FreeValue(ctx, carrier);
    return b;
}

static JSValue napi_fn_call_impl(JSContext *ctx, JSValueConst func_obj,
                                 JSValueConst this_val, int argc,
                                 JSValueConst *argv, bool is_ctor) {
    napi_cb_bundle *b = napi_get_func_bundle(ctx, func_obj);
    if (!b || !b->cb) return JS_ThrowTypeError(ctx, "napi: invalid function");
    napi_env env = b->env;

    JSValueConst new_target = JS_UNDEFINED;
    JSValue this_obj;
    bool free_this = false;
    if (is_ctor) {
        new_target = this_val;   /* per quickjs, this_val == new.target here */
        JSValue proto = JS_GetPropertyStr(ctx, new_target, "prototype");
        if (JS_IsException(proto)) return proto;
        this_obj = JS_IsObject(proto) ? JS_NewObjectProto(ctx, proto) : JS_NewObject(ctx);
        JS_FreeValue(ctx, proto);
        free_this = true;
    } else {
        this_obj = JS_DupValue(ctx, this_val);
        free_this = true;
    }

    napi_handle_scope scope = napi_scope_open(env, false);
    struct napi_callback_info__ info = {
        .ctx = ctx, .this_val = this_obj, .argc = argc, .argv = (JSValueConst *) argv,
        .new_target = new_target, .data = b->data,
    };
    env->callback_depth++;
    napi_value rv = b->cb(env, &info);

    JSValue out;
    if (NAPI_PENDING(env)) {
        out = JS_UNDEFINED;
    } else if (is_ctor) {
        if (rv && JS_IsObject(v(rv))) out = JS_DupValue(ctx, v(rv));
        else                         out = JS_DupValue(ctx, this_obj);
    } else {
        out = rv ? JS_DupValue(ctx, v(rv)) : JS_UNDEFINED;
    }
    env->callback_depth--;
    if (env->callback_depth == 0) napi_free_deferred_handles(env);
    napi_scope_close(env, scope);
    if (free_this) JS_FreeValue(ctx, this_obj);

    if (NAPI_PENDING(env)) {
        JSValue exc = env->pending_exception;
        env->pending_exception = JS_UNINITIALIZED;
        return JS_Throw(ctx, exc);
    }
    return out;
}

static JSValue napi_fn_call(JSContext *ctx, JSValueConst func_obj,
                            JSValueConst this_val, int argc,
                            JSValueConst *argv, int flags) {
    return napi_fn_call_impl(ctx, func_obj, this_val, argc, argv,
                             (flags & JS_CALL_FLAG_CONSTRUCTOR) != 0);
}

static JSValue napi_fn_cfunc(JSContext *ctx, JSValueConst this_val,
                             int argc, JSValueConst *argv, int magic) {
    JSValueConst func_obj = JS_GetActiveFunction(ctx);
    bool is_ctor = magic != 0 && !JS_IsUndefined(this_val);
    return napi_fn_call_impl(ctx, func_obj, this_val, argc, argv, is_ctor);
}

/* Create a callable object carrying (cb, data). */
static JSValue napi_make_function(napi_env env, napi_callback cb, void *data,
                                  const char *name, size_t name_len,
                                  bool is_constructor) {
    napi_cb_bundle *b = calloc(1, sizeof(*b));
    if (!b) return JS_ThrowOutOfMemory(env->ctx);
    b->env = env; b->cb = cb; b->data = data;
    const char *cname = NULL;
    char *owned_name = NULL;
    if (name && name_len) {
        if (name_len == NAPI_AUTO_LENGTH) {
            cname = name;
        } else {
            owned_name = malloc(name_len + 1);
            if (!owned_name) { free(b); return JS_ThrowOutOfMemory(env->ctx); }
            memcpy(owned_name, name, name_len);
            owned_name[name_len] = '\0';
            cname = owned_name;
        }
    }
    JSValue fn = JS_NewCFunction2(env->ctx, (JSCFunction *) napi_fn_cfunc, cname, 0,
                                  is_constructor ? JS_CFUNC_constructor_or_func_magic : JS_CFUNC_generic_magic,
                                  is_constructor ? 1 : 0);
    free(owned_name);
    if (JS_IsException(fn)) { free(b); return fn; }
    JSValue carrier = napi_make_ext(env, b, napi_func_bundle_finalize, NULL);
    if (JS_IsException(carrier)) {
        JS_FreeValue(env->ctx, fn);
        free(b);
        return carrier;
    }
    if (JS_DefinePropertyValueStr(env->ctx, fn, NAPI_FUNC_PROP, carrier, 0) < 0) {
        JS_FreeValue(env->ctx, fn);
        return JS_EXCEPTION;
    }
    return fn;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_function(napi_env env, const char *utf8name, size_t length,
                     napi_callback cb, void *data, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, cb); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue fn = napi_make_function(env, cb, data, utf8name, length, false);
    if (JS_IsException(fn)) { napi_capture_exception(env); return NAPI_RET(env, napi_generic_failure); }
    *result = napi_add_handle(env, fn);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_cb_info(napi_env env, napi_callback_info cbinfo, size_t *argc,
                 napi_value *argv, napi_value *this_arg, void **data) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, cbinfo);
    NAPI_CHECK_JS(env);
    struct napi_callback_info__ *info = cbinfo;
    if (argv != NULL && argc != NULL) {
        size_t want = *argc;
        size_t have = (size_t) info->argc;
        size_t n = want < have ? want : have;
        for (size_t i = 0; i < n; i++)
            argv[i] = napi_add_handle(env, JS_DupValue(env->ctx, info->argv[i]));
        for (size_t i = n; i < want; i++) {
            JSValue u = JS_UNDEFINED; argv[i] = napi_add_handle(env, u);
        }
    }
    if (argc != NULL) *argc = (size_t) info->argc;
    if (this_arg != NULL)
        *this_arg = napi_add_handle(env, JS_DupValue(env->ctx, info->this_val));
    if (data != NULL) *data = info->data;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_new_target(napi_env env, napi_callback_info cbinfo, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, cbinfo); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    struct napi_callback_info__ *info = cbinfo;
    if (JS_IsUndefined(info->new_target)) {
        *result = NULL;
    } else {
        *result = napi_add_handle(env, JS_DupValue(env->ctx, info->new_target));
    }
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_call_function(napi_env env, napi_value recv, napi_value func,
                   size_t argc, const napi_value *argv, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, func);
    NAPI_CHECK_JS(env);
    JSValueConst *args = NULL;
    if (argc > 0) {
        args = malloc(sizeof(JSValueConst) * argc);
        if (!args) return NAPI_RET(env, napi_generic_failure);
        for (size_t i = 0; i < argc; i++) args[i] = v(argv[i]);
    }
    JSValueConst this_v = recv ? v(recv) : JS_UNDEFINED;
    JSValue r = JS_Call(env->ctx, v(func), this_v, (int) argc, args);
    free(args);
    if (JS_IsException(r)) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    if (result) *result = napi_add_handle(env, r);
    else JS_FreeValue(env->ctx, r);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_new_instance(napi_env env, napi_value constructor, size_t argc,
                  const napi_value *argv, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, constructor); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValueConst *args = NULL;
    if (argc > 0) {
        args = malloc(sizeof(JSValueConst) * argc);
        if (!args) return NAPI_RET(env, napi_generic_failure);
        for (size_t i = 0; i < argc; i++) args[i] = v(argv[i]);
    }
    JSValue r = JS_CallConstructor(env->ctx, v(constructor), (int) argc, args);
    free(args);
    if (JS_IsException(r)) { napi_capture_exception(env); return NAPI_RET(env, napi_pending_exception); }
    *result = napi_add_handle(env, r);
    return NAPI_OK(env);
}

/* Apply a single napi_property_descriptor to a target object. */
static napi_status napi_apply_descriptor(napi_env env, JSValue target,
                                         const napi_property_descriptor *p) {
    JSAtom atom;
    if (p->utf8name) atom = JS_NewAtom(env->ctx, p->utf8name);
    else if (p->name) atom = JS_ValueToAtom(env->ctx, v(p->name));
    else return napi_invalid_arg;

    int flags = 0;
    if (p->attributes & napi_writable) flags |= JS_PROP_WRITABLE;
    if (p->attributes & napi_enumerable) flags |= JS_PROP_ENUMERABLE;
    if (p->attributes & napi_configurable) flags |= JS_PROP_CONFIGURABLE;

    if (p->getter || p->setter) {
        JSValue getter = p->getter ? napi_make_function(env, p->getter, p->data, NULL, 0, false) : JS_UNDEFINED;
        JSValue setter = p->setter ? napi_make_function(env, p->setter, p->data, NULL, 0, false) : JS_UNDEFINED;
        JS_DefineProperty(env->ctx, target, atom, JS_UNDEFINED, getter, setter,
                          flags | JS_PROP_HAS_GET | JS_PROP_HAS_SET |
                          JS_PROP_HAS_CONFIGURABLE | JS_PROP_HAS_ENUMERABLE);
        JS_FreeValue(env->ctx, getter);
        JS_FreeValue(env->ctx, setter);
    } else if (p->method) {
        JSValue fn = napi_make_function(env, p->method, p->data,
                                        p->utf8name, p->utf8name ? NAPI_AUTO_LENGTH : 0,
                                        false);
        JS_DefinePropertyValue(env->ctx, target, atom, fn,
                               flags | JS_PROP_HAS_VALUE | JS_PROP_HAS_CONFIGURABLE |
                               JS_PROP_HAS_WRITABLE | JS_PROP_HAS_ENUMERABLE);
    } else {
        JS_DefinePropertyValue(env->ctx, target, atom,
                               JS_DupValue(env->ctx, v(p->value)),
                               flags | JS_PROP_HAS_VALUE | JS_PROP_HAS_CONFIGURABLE |
                               JS_PROP_HAS_WRITABLE | JS_PROP_HAS_ENUMERABLE);
    }
    JS_FreeAtom(env->ctx, atom);
    return napi_ok;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_define_properties(napi_env env, napi_value object, size_t property_count,
                       const napi_property_descriptor *properties) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object);
    NAPI_CHECK_JS(env);
    for (size_t i = 0; i < property_count; i++) {
        napi_status s = napi_apply_descriptor(env, v(object), &properties[i]);
        if (s != napi_ok) return NAPI_RET(env, s);
    }
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_define_class(napi_env env, const char *utf8name, size_t length,
                  napi_callback constructor, void *data,
                  size_t property_count, const napi_property_descriptor *properties,
                  napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, constructor); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);

    JSValue ctor = napi_make_function(env, constructor, data, utf8name, length, true);
    if (JS_IsException(ctor)) { napi_capture_exception(env); return NAPI_RET(env, napi_generic_failure); }
    JS_SetConstructorBit(env->ctx, ctor, true);

    JSValue proto = JS_NewObject(env->ctx);
    /* link ctor.prototype <-> proto.constructor */
    JS_DefinePropertyValueStr(env->ctx, ctor, "prototype",
                              JS_DupValue(env->ctx, proto), JS_PROP_WRITABLE);
    JS_DefinePropertyValueStr(env->ctx, proto, "constructor",
                              JS_DupValue(env->ctx, ctor), JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);

    for (size_t i = 0; i < property_count; i++) {
        const napi_property_descriptor *p = &properties[i];
        JSValue tgt = (p->attributes & napi_static) ? ctor : proto;
        napi_apply_descriptor(env, tgt, p);
    }
    JS_FreeValue(env->ctx, proto);
    *result = napi_add_handle(env, ctor);
    return NAPI_OK(env);
}

/* Wrap / unwrap / external / type tags */

static napi_status napi_attach_finalizer(napi_env env, napi_value object, napi_ext_payload *payload,
                                         napi_finalize callback, napi_ref *result) {
    if (result) {
        napi_status status = napi_create_reference(env, object, 0, result);
        if (status != napi_ok) return status;
        payload->reference = *result;
        (*result)->finalizer = payload;
    }
    payload->finalize_cb = callback;
    if (callback) list_add_tail(&payload->link, &env->attached_finalizers);
    return NAPI_OK(env);
}

/* Forward decl: definition sits below napi_unwrap; keeps the call well-typed. */
static napi_ext_payload *napi_get_wrap_payload(napi_env env, napi_value js_object);

NAPI_EXTERN napi_status NAPI_CDECL
napi_wrap(napi_env env, napi_value js_object, void *native_object,
          napi_finalize finalize_cb, void *finalize_hint, napi_ref *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, js_object);
    NAPI_CHECK_JS(env);
    if (!JS_IsObject(v(js_object)) || (result && !finalize_cb)) return NAPI_RET(env, napi_invalid_arg);
    /* attach as a non-enumerable hidden property */
    JSAtom atom = JS_NewAtom(env->ctx, NAPI_WRAP_PROP);
    int has_wrap = JS_HasProperty(env->ctx, v(js_object), atom);
    if (has_wrap < 0) {
        JS_FreeAtom(env->ctx, atom);
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    if (has_wrap) {
        /* An emptied carrier (napi_remove_wrap) stays attached; node allows
         * re-wrapping, so re-arm in place. A live wrap is still invalid_arg. */
        napi_ext_payload *old = napi_get_wrap_payload(env, js_object);
        if (old && !old->wrapped) {
            JS_FreeAtom(env->ctx, atom);
            napi_status status = napi_attach_finalizer(env, js_object, old, finalize_cb, result);
            if (status != napi_ok) return status;
            old->data = native_object;
            old->finalize_hint = finalize_hint;
            old->wrapped = true;
            return NAPI_OK(env);
        }
        JS_FreeAtom(env->ctx, atom);
        return NAPI_RET(env, napi_invalid_arg);
    }
    JSValue carrier = napi_make_ext(env, native_object, NULL, finalize_hint);
    if (JS_IsException(carrier)) {
        JS_FreeAtom(env->ctx, atom);
        napi_capture_exception(env);
        return NAPI_RET(env, napi_generic_failure);
    }
    napi_ext_payload *payload = JS_GetOpaque(carrier, napi_ext_class_id);
    int def_rc = JS_DefinePropertyValue(env->ctx, v(js_object), atom, JS_DupValue(env->ctx, carrier),
                                       0 /* non-configurable: JS cannot `delete`
                                          * the wrap; removal uses `wrapped`. */);
    JS_FreeAtom(env->ctx, atom);
    if (def_rc <= 0) {
        JS_FreeValue(env->ctx, carrier);
        /* QuickJS returns 0 (carrier consumed) when the target refuses; only a
         * negative result carries a pending exception. */
        if (def_rc < 0) {
            napi_capture_exception(env);
            return NAPI_RET(env, napi_pending_exception);
        }
        return NAPI_RET(env, napi_generic_failure);
    }
    napi_status status = napi_attach_finalizer(env, js_object, payload, finalize_cb, result);
    payload->wrapped = status == napi_ok;
    JS_FreeValue(env->ctx, carrier);
    return status;
}

static napi_ext_payload *napi_get_wrap_payload(napi_env env, napi_value js_object) {
    JSValue carrier = JS_GetPropertyStr(env->ctx, v(js_object), NAPI_WRAP_PROP);
    if (JS_IsException(carrier)) { JS_FreeValue(env->ctx, carrier); return NULL; }
    napi_ext_payload *p = JS_GetOpaque(carrier, napi_ext_class_id);
    JS_FreeValue(env->ctx, carrier);
    return p;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_unwrap(napi_env env, napi_value js_object, void **result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, js_object); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    napi_ext_payload *p = napi_get_wrap_payload(env, js_object);
    /* Test `wrapped`, not just `p`: the non-deletable carrier outlives the
     * wrap, and unwrap-after-remove must not hand back a dangling pointer. */
    if (!p || !p->wrapped) return NAPI_RET(env, napi_invalid_arg);
    *result = p->data;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_remove_wrap(napi_env env, napi_value js_object, void **result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, js_object);
    NAPI_CHECK_JS(env);
    napi_ext_payload *p = napi_get_wrap_payload(env, js_object);
    if (!p || !p->wrapped) return NAPI_RET(env, napi_invalid_arg);
    if (p->link.prev) list_del(&p->link);
    napi_disarm_finalizer(p);
    p->finalize_hint = NULL;
    p->wrapped = false;
    if (result) *result = p->data;
    p->data = NULL;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_external(napi_env env, void *data, napi_finalize finalize_cb,
                     void *finalize_hint, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue ext = napi_make_ext(env, data, finalize_cb, finalize_hint);
    if (JS_IsException(ext)) { napi_capture_exception(env); return NAPI_RET(env, napi_generic_failure); }
    *result = napi_add_handle(env, ext);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_external(napi_env env, napi_value value, void **result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    napi_ext_payload *p = JS_GetOpaque(v(value), napi_ext_class_id);
    if (!p) return NAPI_RET(env, napi_invalid_arg);
    *result = p->data;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_type_tag_object(napi_env env, napi_value object, const napi_type_tag *type_tag) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, type_tag);
    NAPI_CHECK_JS(env);
    /* store tag inside a dedicated carrier hidden property */
    JSValue carrier = napi_make_ext(env, NULL, NULL, NULL);
    if (JS_IsException(carrier)) { napi_capture_exception(env); return NAPI_RET(env, napi_generic_failure); }
    napi_ext_payload *p = JS_GetOpaque(carrier, napi_ext_class_id);
    if (!p) { JS_FreeValue(env->ctx, carrier); return NAPI_RET(env, napi_generic_failure); }
    p->has_tag = true; p->tag = *type_tag;
    JSAtom atom = JS_NewAtom(env->ctx, "\xff""napi_tag");
    JS_DefinePropertyValue(env->ctx, v(object), atom, carrier, 0);
    JS_FreeAtom(env->ctx, atom);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_check_object_type_tag(napi_env env, napi_value object,
                           const napi_type_tag *type_tag, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, object); NAPI_CHECK_ARG(env, type_tag); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue carrier = JS_GetPropertyStr(env->ctx, v(object), "\xff""napi_tag");
    napi_ext_payload *p = JS_IsException(carrier) ? NULL :
        JS_GetOpaque(carrier, napi_ext_class_id);
    *result = (p && p->has_tag && p->tag.lower == type_tag->lower && p->tag.upper == type_tag->upper);
    JS_FreeValue(env->ctx, carrier);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_add_finalizer(napi_env env, napi_value js_object, void *finalize_data,
                   napi_finalize finalize_cb, void *finalize_hint, napi_ref *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, js_object); NAPI_CHECK_ARG(env, finalize_cb);
    NAPI_CHECK_JS(env);
    if (!JS_IsObject(v(js_object))) return NAPI_RET(env, napi_invalid_arg);
    JSValue carrier = napi_make_ext(env, finalize_data, NULL, finalize_hint);
    if (JS_IsException(carrier)) { napi_capture_exception(env); return NAPI_RET(env, napi_generic_failure); }
    /* attach under a unique-ish key so multiple finalizers can coexist */
    static thread_local uint32_t seq = 0;
    char key[32];
    snprintf(key, sizeof(key), "\xff""napi_fin%u", seq++);
    napi_ext_payload *payload = JS_GetOpaque(carrier, napi_ext_class_id);
    int def_rc = JS_DefinePropertyValueStr(env->ctx, v(js_object), key, JS_DupValue(env->ctx, carrier), 0);
    if (def_rc <= 0) {
        JS_FreeValue(env->ctx, carrier);
        /* JS_DefinePropertyValue consumes the carrier on a false result too;
         * its finalizer is disarmed, so the caller keeps ownership of data. */
        if (def_rc < 0) {
            napi_capture_exception(env);
            return NAPI_RET(env, napi_pending_exception);
        }
        return NAPI_RET(env, napi_generic_failure);
    }
    napi_status status = napi_attach_finalizer(env, js_object, payload, finalize_cb, result);
    JS_FreeValue(env->ctx, carrier);
    return status;
}

/* References */

static napi_status napi_ref_make_weak(napi_env env, napi_ref ref) {
    JSValue strong = ref->value;
    if (JS_CanBeHeldWeakly(strong)) {
        JSValue weakref = JS_NewWeakRef(env->ctx, strong);
        if (JS_IsException(weakref)) {
            napi_capture_exception(env);
            return NAPI_RET(env, napi_pending_exception);
        }
        ref->weakref = weakref;
    } else if (JS_IsSymbol(strong)) {
        ref->count = 0;
        return NAPI_OK(env);
    }
    ref->value = JS_UNINITIALIZED;
    ref->count = 0;
    JS_FreeValue(env->ctx, strong);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_reference(napi_env env, napi_value value, uint32_t initial_refcount,
                      napi_ref *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValueConst target = v(value);
    if (env->api_version < 10 && !JS_IsObject(target) && !JS_IsSymbol(target))
        return NAPI_RET(env, napi_invalid_arg);
    napi_ref ref = calloc(1, sizeof(*ref));
    if (!ref) return NAPI_RET(env, napi_generic_failure);
    ref->count = initial_refcount;
    ref->value = JS_DupValue(env->ctx, target);
    ref->weakref = JS_UNINITIALIZED;
    if (initial_refcount == 0) {
        napi_status status = napi_ref_make_weak(env, ref);
        if (status != napi_ok) {
            napi_ref_clear_values(env, ref);
            free(ref);
            return status;
        }
    }
    init_list_head(&ref->link);
    list_add_tail(&ref->link, &env->refs);
    *result = ref;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_delete_reference(napi_env env, napi_ref ref) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, ref);
    if (ref->finalizer) napi_disarm_finalizer(ref->finalizer);
    if (ref->link.prev && ref->link.next) {
        list_del(&ref->link);
    }
    napi_ref_clear_values(env, ref);
    free(ref);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_reference_ref(napi_env env, napi_ref ref, uint32_t *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, ref);
    NAPI_CHECK_JS(env);
    if (!JS_IsUninitialized(ref->weakref)) {
        JSValue target = JS_WeakRefDeref(env->ctx, ref->weakref);
        if (JS_IsException(target)) {
            napi_capture_exception(env);
            return NAPI_RET(env, napi_pending_exception);
        }
        JS_FreeValue(env->ctx, ref->weakref);
        ref->weakref = JS_UNINITIALIZED;
        if (!JS_IsUndefined(target)) ref->value = target;
    }
    if (!JS_IsUninitialized(ref->value)) ref->count++;
    if (result) *result = ref->count;
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_reference_unref(napi_env env, napi_ref ref, uint32_t *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, ref);
    NAPI_CHECK_JS(env);
    if (ref->count == 0) return NAPI_RET(env, napi_generic_failure);
    if (ref->count == 1) {
        napi_status st = napi_ref_make_weak(env, ref);
        if (st != napi_ok) return st;
        if (result) *result = 0;
        return NAPI_OK(env);
    }
    ref->count--;
    if (result) *result = ref->count;
    return NAPI_OK(env);
}
NAPI_EXTERN napi_status NAPI_CDECL
napi_get_reference_value(napi_env env, napi_ref ref, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, ref); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (!JS_IsUninitialized(ref->value)) {
        *result = napi_add_handle(env, JS_DupValue(env->ctx, ref->value));
        return NAPI_OK(env);
    }
    if (JS_IsUninitialized(ref->weakref)) {
        *result = NULL;
        return NAPI_OK(env);
    }
    JSValue target = JS_WeakRefDeref(env->ctx, ref->weakref);
    if (JS_IsException(target)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    if (JS_IsUndefined(target)) {
        JS_FreeValue(env->ctx, target);
        *result = NULL;
        return NAPI_OK(env);
    }
    *result = napi_add_handle(env, target);
    return NAPI_OK(env);
}

/* ArrayBuffer / TypedArray / Buffer / DataView */

static void *napi_raw_ab_free(JSRuntime *rt, void *opaque, void *ptr, size_t size) {
    (void)rt; (void)opaque;
    if (size == 0) { free(ptr); return NULL; }
    return realloc(ptr, size);
}

static void *napi_external_ab_free(JSRuntime *rt, void *opaque, void *ptr, size_t size) {
    (void)ptr;
    if (size != 0) return NULL;
    napi_release_payload(rt, opaque);
    return NULL;
}

static napi_status napi_get_buffer_ctor(napi_env env, JSValue *ctor) {
    NAPI_CHECK_JS(env);
    JSValue global = JS_GetGlobalObject(env->ctx);
    JSValue buffer = JS_GetPropertyStr(env->ctx, global, "Buffer");
    JS_FreeValue(env->ctx, global);
    if (JS_IsException(buffer)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    *ctor = buffer;
    return napi_ok;
}

static napi_status napi_finish_buffer(napi_env env, JSValue value, napi_value *result) {
    JSValue ctor = JS_UNDEFINED;
    napi_status status = napi_get_buffer_ctor(env, &ctor);
    if (status != napi_ok) {
        JS_FreeValue(env->ctx, value);
        return status;
    }
    JSValue proto = JS_GetPropertyStr(env->ctx, ctor, "prototype");
    JS_FreeValue(env->ctx, ctor);
    int rc = JS_IsException(proto) ? -1 : JS_SetPrototype(env->ctx, value, proto);
    JS_FreeValue(env->ctx, proto);
    if (rc < 0) {
        JS_FreeValue(env->ctx, value);
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    *result = napi_add_handle(env, value);
    return NAPI_RET(env, *result ? napi_ok : napi_generic_failure);
}

static napi_status napi_make_owned_arraybuffer(napi_env env, size_t byte_length,
                                               void **data, napi_value *result) {
    uint8_t *buf = NULL;
    if (byte_length > 0) {
        buf = malloc(byte_length);
        if (!buf) return NAPI_RET(env, napi_generic_failure);
    }
    JSValue ab = JS_NewArrayBuffer(env->ctx, buf, byte_length, 0, napi_raw_ab_free, NULL, false);
    if (JS_IsException(ab)) {
        free(buf);
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    if (data) *data = buf;
    *result = napi_add_handle(env, ab);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_is_arraybuffer(napi_env env, napi_value value, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    *result = JS_IsArrayBuffer(v(value));
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_arraybuffer(napi_env env, size_t byte_length, void **data,
                        napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    return napi_make_owned_arraybuffer(env, byte_length, data, result);
}

static napi_status napi_make_external_buffer(napi_env env, void *data, size_t length,
                                             napi_finalize finalize_cb, void *finalize_hint,
                                             bool as_buffer, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (NAPI_PENDING(env)) return NAPI_RET(env, napi_pending_exception);
    if (length && !data) return NAPI_RET(env, napi_invalid_arg);
    static thread_local uint8_t empty;
    napi_ext_payload *payload = NULL;
    if (finalize_cb) {
        payload = napi_new_payload(env, data, NULL, finalize_hint);
        if (!payload) return NAPI_RET(env, napi_generic_failure);
    }
    JSValue ab = JS_NewArrayBuffer(env->ctx, data ? data : &empty, length,
                                   0, napi_external_ab_free, payload, false);
    if (JS_IsException(ab)) {
        free(payload);
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    napi_status status;
    if (as_buffer) {
        JSValue view = JS_TryNewUint8ArrayView(env->ctx, ab, 0, length);
        if (JS_IsException(view)) {
            napi_capture_exception(env);
            status = NAPI_RET(env, napi_pending_exception);
        } else {
            status = napi_finish_buffer(env, view, result);
        }
        JS_FreeValue(env->ctx, ab);
    } else {
        *result = napi_add_handle(env, ab);
        status = NAPI_RET(env, *result ? napi_ok : napi_generic_failure);
    }
    if (status == napi_ok && payload) payload->finalize_cb = finalize_cb;
    return status;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_external_arraybuffer(napi_env env, void *external_data,
                                 size_t byte_length,
                                 napi_finalize finalize_cb,
                                 void *finalize_hint,
                                 napi_value *result) {
    return napi_make_external_buffer(env, external_data, byte_length, finalize_cb, finalize_hint, false, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_arraybuffer_info(napi_env env, napi_value arraybuffer, void **data,
                          size_t *byte_length) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, arraybuffer);
    NAPI_CHECK_JS(env);
    uint8_t *base;
    if (!JS_GetArrayBufferInfo(v(arraybuffer), &base, byte_length, NULL))
        return NAPI_RET(env, napi_invalid_arg);
    if (data) *data = base;
    return NAPI_OK(env);
}

static const struct {
    JSTypedArrayEnum type;
    unsigned width;
    const char *name;
} napi_typed_arrays[] = {
    [napi_int8_array] = { JS_TYPED_ARRAY_INT8, 1, "Int8Array" },
    [napi_uint8_array] = { JS_TYPED_ARRAY_UINT8, 1, "Uint8Array" },
    [napi_uint8_clamped_array] = { JS_TYPED_ARRAY_UINT8C, 1, "Uint8ClampedArray" },
    [napi_int16_array] = { JS_TYPED_ARRAY_INT16, 2, "Int16Array" },
    [napi_uint16_array] = { JS_TYPED_ARRAY_UINT16, 2, "Uint16Array" },
    [napi_int32_array] = { JS_TYPED_ARRAY_INT32, 4, "Int32Array" },
    [napi_uint32_array] = { JS_TYPED_ARRAY_UINT32, 4, "Uint32Array" },
    [napi_float32_array] = { JS_TYPED_ARRAY_FLOAT32, 4, "Float32Array" },
    [napi_float64_array] = { JS_TYPED_ARRAY_FLOAT64, 8, "Float64Array" },
    [napi_bigint64_array] = { JS_TYPED_ARRAY_BIG_INT64, 8, "BigInt64Array" },
    [napi_biguint64_array] = { JS_TYPED_ARRAY_BIG_UINT64, 8, "BigUint64Array" },
    [napi_float16_array] = { JS_TYPED_ARRAY_FLOAT16, 2, "Float16Array" },
};

static napi_status napi_view_info(napi_env env, JSValueConst value, size_t *length,
                                  void **data, napi_value *arraybuffer, size_t *byte_offset) {
    JSArrayBufferViewInfo view;
    if (!JS_GetArrayBufferViewInfo(value, &view)) return NAPI_RET(env, napi_invalid_arg);
    if (arraybuffer) {
        *arraybuffer = napi_add_handle(env, JS_DupValue(env->ctx, view.buffer));
        if (!*arraybuffer) return NAPI_RET(env, napi_generic_failure);
    }
    if (length) *length = view.byte_length / view.bytes_per_element;
    if (data) *data = view.data;
    if (byte_offset) *byte_offset = view.byte_offset;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_is_typedarray(napi_env env, napi_value value, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    *result = JS_GetTypedArrayType(v(value)) >= 0;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_typedarray(napi_env env, napi_typedarray_type type, size_t length,
                       napi_value arraybuffer, size_t byte_offset,
                       napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, arraybuffer); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (NAPI_PENDING(env)) return NAPI_RET(env, napi_pending_exception);
    if ((unsigned)type >= countof(napi_typed_arrays) ||
        !JS_GetArrayBufferInfo(v(arraybuffer), NULL, NULL, NULL))
        return NAPI_RET(env, napi_invalid_arg);
    JSValue view = JS_TryNewTypedArrayView(env->ctx, v(arraybuffer), byte_offset, length,
                                           napi_typed_arrays[type].type);
    if (JS_IsUndefined(view)) {
        unsigned width = napi_typed_arrays[type].width;
        if (byte_offset % width) {
            char message[96];
            snprintf(message, sizeof(message), "start offset of %s should be a multiple of %u",
                     napi_typed_arrays[type].name, width);
            napi_throw_range_error(env, "ERR_NAPI_INVALID_TYPEDARRAY_ALIGNMENT", message);
        } else {
            napi_throw_range_error(env, "ERR_NAPI_INVALID_TYPEDARRAY_LENGTH", "Invalid typed array length");
        }
        return NAPI_RET(env, napi_generic_failure);
    }
    if (JS_IsException(view)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    *result = napi_add_handle(env, view);
    return NAPI_RET(env, *result ? napi_ok : napi_generic_failure);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_typedarray_info(napi_env env, napi_value typedarray,
                         napi_typedarray_type *type, size_t *length,
                         void **data, napi_value *arraybuffer,
                         size_t *byte_offset) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, typedarray);
    NAPI_CHECK_JS(env);
    int qtype = JS_GetTypedArrayType(v(typedarray));
    if (qtype < 0) return NAPI_RET(env, napi_invalid_arg);
    if (type) {
        size_t index = 0;
        while (index < countof(napi_typed_arrays) && napi_typed_arrays[index].type != (JSTypedArrayEnum)qtype)
            index++;
        if (index == countof(napi_typed_arrays)) return NAPI_RET(env, napi_invalid_arg);
        *type = (napi_typedarray_type)index;
    }
    return napi_view_info(env, v(typedarray), length, data, arraybuffer, byte_offset);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_dataview(napi_env env, size_t length, napi_value arraybuffer,
                     size_t byte_offset, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, arraybuffer); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (NAPI_PENDING(env)) return NAPI_RET(env, napi_pending_exception);
    if (!JS_GetArrayBufferInfo(v(arraybuffer), NULL, NULL, NULL))
        return NAPI_RET(env, napi_invalid_arg);
    JSValue view = JS_TryNewDataView(env->ctx, v(arraybuffer), byte_offset, length);
    if (JS_IsUndefined(view)) {
        napi_throw_range_error(env, "ERR_NAPI_INVALID_DATAVIEW_ARGS",
                               "byte_offset + byte_length should be less than or "
                               "equal to the size in bytes of the array passed in");
        return NAPI_RET(env, napi_pending_exception);
    }
    if (JS_IsException(view)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    *result = napi_add_handle(env, view);
    return NAPI_RET(env, *result ? napi_ok : napi_generic_failure);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_is_dataview(napi_env env, napi_value value, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    *result = JS_IsDataView(v(value));
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_dataview_info(napi_env env, napi_value dataview, size_t *bytelength,
                       void **data, napi_value *arraybuffer,
                       size_t *byte_offset) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, dataview);
    NAPI_CHECK_JS(env);
    if (!JS_IsDataView(v(dataview))) return NAPI_RET(env, napi_invalid_arg);
    return napi_view_info(env, v(dataview), bytelength, data, arraybuffer, byte_offset);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_buffer(napi_env env, size_t length, void **data, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    uint8_t *buf = length ? malloc(length) : NULL;
    if (length && !buf) return NAPI_RET(env, napi_generic_failure);
    JSValue ab = JS_NewArrayBuffer(env->ctx, buf, length, 0, napi_raw_ab_free, NULL, false);
    if (JS_IsException(ab)) {
        free(buf);
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    JSValue view = JS_TryNewUint8ArrayView(env->ctx, ab, 0, length);
    JS_FreeValue(env->ctx, ab);
    if (JS_IsException(view)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    napi_status status = napi_finish_buffer(env, view, result);
    if (status == napi_ok && data) *data = buf;
    return status;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_external_buffer(napi_env env, size_t length, void *data,
                            napi_finalize finalize_cb, void *finalize_hint,
                            napi_value *result) {
    return napi_make_external_buffer(env, data, length, finalize_cb, finalize_hint, true, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
node_api_create_buffer_from_arraybuffer(napi_env env, napi_value arraybuffer,
                                        size_t byte_offset, size_t byte_length,
                                        napi_value *result) {
    NAPI_CHECK_ENV(env);
    if (NAPI_PENDING(env)) return NAPI_RET(env, napi_pending_exception);
    NAPI_CHECK_JS(env);
    NAPI_CHECK_ARG(env, arraybuffer);
    NAPI_CHECK_ARG(env, result);
    if (!JS_IsArrayBuffer(v(arraybuffer))) return NAPI_RET(env, napi_invalid_arg);
    JSValue view = JS_TryNewUint8ArrayView(env->ctx, v(arraybuffer), byte_offset, byte_length);
    if (JS_IsUndefined(view)) {
        return napi_throw_range_error(env, "ERR_OUT_OF_RANGE", "The byte offset + length is out of range");
    }
    if (JS_IsException(view)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    return napi_finish_buffer(env, view, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_buffer_copy(napi_env env, size_t length, const void *data,
                        void **result_data, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    void *buf = NULL;
    napi_status s = napi_create_buffer(env, length, &buf, result);
    if (s != napi_ok) return s;
    if (length && data) memcpy(buf, data, length);
    if (result_data) *result_data = buf;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_is_buffer(napi_env env, napi_value value, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    *result = JS_GetArrayBufferViewInfo(v(value), NULL);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_buffer_info(napi_env env, napi_value value, void **data, size_t *length) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value);
    NAPI_CHECK_JS(env);
    JSArrayBufferViewInfo view;
    if (!JS_GetArrayBufferViewInfo(v(value), &view)) return NAPI_RET(env, napi_invalid_arg);
    if (data) *data = view.data;
    if (length) *length = view.byte_length;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_detach_arraybuffer(napi_env env, napi_value arraybuffer) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, arraybuffer);
    NAPI_CHECK_JS(env);
    if (!JS_IsArrayBuffer(v(arraybuffer))) return NAPI_RET(env, napi_arraybuffer_expected);
    if (JS_DetachArrayBuffer(env->ctx, v(arraybuffer)) < 0) {
        /* N-API reports non-detachable buffers as a status, not as a pending
         * JavaScript exception. Consume QuickJS's internal diagnostic. */
        JSValue exception = JS_GetException(env->ctx);
        JS_FreeValue(env->ctx, exception);
        return NAPI_RET(env, napi_detachable_arraybuffer_expected);
    }
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_is_detached_arraybuffer(napi_env env, napi_value value, bool *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    bool detached;
    *result = JS_GetArrayBufferInfo(v(value), NULL, NULL, &detached) && detached;
    return NAPI_OK(env);
}

/* Promise / Date / BigInt words / misc values */

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_promise(napi_env env, napi_deferred *deferred, napi_value *promise) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, deferred); NAPI_CHECK_ARG(env, promise);
    NAPI_CHECK_JS(env);
    JSValue funcs[2];
    JSValue p = JS_NewPromiseCapability(env->ctx, funcs);
    if (JS_IsException(p)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    napi_deferred d = calloc(1, sizeof(*d));
    if (!d) {
        JS_FreeValue(env->ctx, funcs[0]); JS_FreeValue(env->ctx, funcs[1]); JS_FreeValue(env->ctx, p);
        return NAPI_RET(env, napi_generic_failure);
    }
    d->env = env;
    d->resolve = funcs[0];
    d->reject = funcs[1];
    *deferred = d;
    *promise = napi_add_handle(env, p);
    return NAPI_OK(env);
}

static napi_status napi_settle_deferred(napi_env env, napi_deferred deferred,
                                        napi_value value, bool reject) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, deferred); NAPI_CHECK_ARG(env, value);
    if (env->cleanup_done || env->trt->freeing) {
        JS_FreeValue(env->ctx, deferred->resolve);
        JS_FreeValue(env->ctx, deferred->reject);
        free(deferred);
        return NAPI_RET(env, napi_cannot_run_js);
    }
    JSValue fn = reject ? deferred->reject : deferred->resolve;
    JSValueConst arg = v(value);
    JSValue r = JS_Call(env->ctx, fn, JS_UNDEFINED, 1, &arg);
    JS_FreeValue(env->ctx, deferred->resolve);
    JS_FreeValue(env->ctx, deferred->reject);
    free(deferred);
    if (JS_IsException(r)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    JS_FreeValue(env->ctx, r);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_resolve_deferred(napi_env env, napi_deferred deferred, napi_value resolution) {
    return napi_settle_deferred(env, deferred, resolution, false);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_reject_deferred(napi_env env, napi_deferred deferred, napi_value rejection) {
    return napi_settle_deferred(env, deferred, rejection, true);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_is_promise(napi_env env, napi_value value, bool *is_promise) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, is_promise);
    NAPI_CHECK_JS(env);
    *is_promise = JS_IsPromise(v(value));
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_date(napi_env env, double time, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    JSValue d = JS_NewDate(env->ctx, time);
    if (JS_IsException(d)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    *result = napi_add_handle(env, d);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_is_date(napi_env env, napi_value value, bool *is_date) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, is_date);
    NAPI_CHECK_JS(env);
    *is_date = JS_IsDate(v(value));
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_date_value(napi_env env, napi_value value, double *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (!JS_IsDate(v(value))) return NAPI_RET(env, napi_date_expected);
    JSValue fn = JS_GetPropertyStr(env->ctx, v(value), "getTime");
    JSValue r = JS_Call(env->ctx, fn, v(value), 0, NULL);
    JS_FreeValue(env->ctx, fn);
    if (JS_IsException(r)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    int rc = JS_ToFloat64(env->ctx, result, r);
    JS_FreeValue(env->ctx, r);
    if (rc < 0) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_number_expected);
    }
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_bigint_words(napi_env env, int sign_bit, size_t word_count,
                         const uint64_t *words, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    if (sign_bit != 0 && sign_bit != 1) return NAPI_RET(env, napi_invalid_arg);
    if (word_count > 0 && words == NULL) return NAPI_RET(env, napi_invalid_arg);
    JSValue bi = JS_NewBigIntWords(env->ctx, sign_bit, word_count, words);
    if (JS_IsException(bi)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    *result = napi_add_handle(env, bi);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_value_bigint_words(napi_env env, napi_value value, int *sign_bit,
                            size_t *word_count, uint64_t *words) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, value); NAPI_CHECK_ARG(env, word_count);
    NAPI_CHECK_JS(env);
    if (!JS_IsBigInt(v(value))) return NAPI_RET(env, napi_bigint_expected);
    size_t count = words ? *word_count : 0;
    if (JS_GetBigIntWords(env->ctx, v(value), sign_bit, &count, words) < 0) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_bigint_expected);
    }
    *word_count = count;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
node_api_symbol_for(napi_env env, const char *utf8description, size_t length,
                    napi_value *result) {
    napi_status status = napi_check_string(env, utf8description, &length, NAPI_STRING_UTF8, result);
    if (status != napi_ok) return status;
    JSValue text = napi_new_utf8(env->ctx, utf8description, length);
    if (JS_IsException(text)) return napi_finish_symbol(env, text, result);
    JSValue symbol = JS_NewSymbolFromValue(env->ctx, text, true);
    JS_FreeValue(env->ctx, text);
    return napi_finish_symbol(env, symbol, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_run_script(napi_env env, napi_value script, napi_value *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, script); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    size_t len = 0;
    const char *src = JS_ToCStringLen(env->ctx, &len, v(script));
    if (!src) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_string_expected);
    }
    JSValue r = JS_Eval(env->ctx, src, len, "<napi>", JS_EVAL_TYPE_GLOBAL);
    JS_FreeCString(env->ctx, src);
    if (JS_IsException(r)) {
        napi_capture_exception(env);
        return NAPI_RET(env, napi_pending_exception);
    }
    *result = napi_add_handle(env, r);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_adjust_external_memory(node_api_basic_env basic_env, int64_t change_in_bytes,
                            int64_t *adjusted_value) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, adjusted_value);
    int64_t total = JS_AdjustExternalMemory(env->trt->rt, change_in_bytes);
    if (total < 0) return NAPI_RET(env, napi_invalid_arg);
    *adjusted_value = total;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_version(node_api_basic_env basic_env, uint32_t *result) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    *result = NAPI_VERSION;
    return NAPI_OK(env);
}

static const napi_node_version napi_node_ver = { 26, 6, 0, "node" };

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_node_version(node_api_basic_env basic_env, const napi_node_version **version) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, version);
    *version = &napi_node_ver;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_uv_event_loop(node_api_basic_env basic_env, uv_loop_t **loop) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, loop);
    *loop = env->loop;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
node_api_get_module_file_name(node_api_basic_env basic_env, const char **result) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    *result = env->filename ? env->filename : "";
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_set_instance_data(node_api_basic_env basic_env, void *data,
                       napi_finalize finalize_cb, void *finalize_hint) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env);
    env->instance_data = data;
    env->instance_finalize_cb = finalize_cb;
    env->instance_finalize_hint = finalize_hint;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_instance_data(node_api_basic_env basic_env, void **data) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, data);
    *data = env->instance_data;
    return NAPI_OK(env);
}

/* Callback scopes / async hooks / async work */

NAPI_EXTERN napi_status NAPI_CDECL
napi_async_init(napi_env env, napi_value async_resource,
                napi_value async_resource_name, napi_async_context *result) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    NAPI_CHECK_JS(env);
    napi_async_context c = calloc(1, sizeof(*c));
    if (!c) return NAPI_RET(env, napi_generic_failure);
    c->env = env;
    c->resource = async_resource ? JS_DupValue(env->ctx, v(async_resource)) : JS_UNDEFINED;
    c->name = async_resource_name ? JS_DupValue(env->ctx, v(async_resource_name)) : JS_UNDEFINED;
    *result = c;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_async_destroy(napi_env env, napi_async_context async_context) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, async_context);
    JS_FreeValue(env->ctx, async_context->resource);
    JS_FreeValue(env->ctx, async_context->name);
    free(async_context);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_make_callback(napi_env env, napi_async_context async_context,
                   napi_value recv, napi_value func, size_t argc,
                   const napi_value *argv, napi_value *result) {
    (void) async_context;
    return napi_call_function(env, recv, func, argc, argv, result);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_open_callback_scope(napi_env env, napi_value resource_object,
                         napi_async_context context,
                         napi_callback_scope *result) {
    (void) resource_object; (void) context;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    napi_callback_scope s = calloc(1, sizeof(*s));
    if (!s) return NAPI_RET(env, napi_generic_failure);
    s->scope = napi_scope_open(env, false);
    if (!s->scope) { free(s); return NAPI_RET(env, napi_generic_failure); }
    *result = s;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_close_callback_scope(napi_env env, napi_callback_scope scope) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, scope);
    if (env->open_scope != scope->scope) return NAPI_RET(env, napi_callback_scope_mismatch);
    napi_scope_close(env, scope->scope);
    free(scope);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_add_env_cleanup_hook(node_api_basic_env basic_env, napi_cleanup_hook fun,
                          void *arg) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, fun);
    napi_cleanup_entry *e = calloc(1, sizeof(*e));
    if (!e) return NAPI_RET(env, napi_generic_failure);
    e->fn = fun;
    e->arg = arg;
    list_add_tail(&e->link, &env->cleanup_hooks);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_remove_env_cleanup_hook(node_api_basic_env basic_env, napi_cleanup_hook fun,
                             void *arg) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, fun);
    struct list_head *el, *tmp;
    list_for_each_safe(el, tmp, &env->cleanup_hooks) {
        napi_cleanup_entry *e = list_entry(el, napi_cleanup_entry, link);
        if (e->fn == fun && e->arg == arg) {
            list_del(&e->link);
            free(e);
            return NAPI_OK(env);
        }
    }
    return NAPI_RET(env, napi_invalid_arg);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_add_async_cleanup_hook(node_api_basic_env basic_env,
                            napi_async_cleanup_hook hook, void *arg,
                            napi_async_cleanup_hook_handle *remove_handle) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, hook);
    napi_async_cleanup_entry *e = calloc(1, sizeof(*e));
    if (!e) return NAPI_RET(env, napi_generic_failure);
    e->env = env;
    e->hook = hook;
    e->data = arg;
    e->called = false;
    e->linked = true;
    e->running = false;
    uv_mutex_lock(&env->cleanup_mutex);
    if (env->cleanup_done) {
        uv_mutex_unlock(&env->cleanup_mutex);
        free(e);
        return NAPI_RET(env, napi_invalid_arg);
    }
    list_add_tail(&e->link, &env->async_cleanup_hooks);
    uv_mutex_unlock(&env->cleanup_mutex);
    if (remove_handle) *remove_handle = e;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_remove_async_cleanup_hook(napi_async_cleanup_hook_handle remove_handle) {
    if (!remove_handle) return napi_invalid_arg;
    napi_env env = remove_handle->env;
    if (!env) return napi_invalid_arg;

    uv_mutex_lock(&env->cleanup_mutex);
    if (remove_handle->env != env || !remove_handle->linked) {
        uv_mutex_unlock(&env->cleanup_mutex);
        return napi_invalid_arg;
    }
    list_del(&remove_handle->link);
    remove_handle->linked = false;
    if (!remove_handle->running)
        free(remove_handle);
    if (env->cleanup_wakeup)
        uv_async_send(env->cleanup_wakeup);
    uv_mutex_unlock(&env->cleanup_mutex);
    /* Removal is also used by native cleanup threads. Do not touch env after
     * dropping the lock: the runtime waiter can now finish and free it. */
    return napi_ok;
}

static void napi_async_work_execute(uv_work_t *req) {
    napi_async_work w = req->data;
    /* libuv owns cancellation/start arbitration. Runtime flags are loop-thread
     * state and must not be read unsynchronized from this pool thread. */
    if (w->execute)
        w->execute(w->env, w->data);
}

static void napi_async_work_complete(uv_work_t *req, int status) {
    napi_async_work w = req->data;
    napi_env env = w->env;
    napi_async_complete_callback complete;
    void *data;
    bool cancelled;

    uv_mutex_lock(&env->cleanup_mutex);
    napi_async_work_unlink_locked(w);
    CHECK_EQ(w->state, NAPI_ASYNC_WORK_QUEUED);
    w->state = NAPI_ASYNC_WORK_COMPLETED;
    if (status == UV_ECANCELED) w->cancelled = true;
    complete = w->complete;
    data = w->data;
    cancelled = w->cancelled;
    env->async_work_callbacks++;
    uv_mutex_unlock(&env->cleanup_mutex);

    /* complete is native addon code, including payload/reference cleanup.
     * Deliver it even during teardown; the addon still owns/deletes work. */
    if (complete) {
        napi_status work_status = cancelled ? napi_cancelled : napi_ok;
        napi_handle_scope scope = napi_scope_open(env, false);
        complete(env, work_status, data);
        napi_handle_callback_exception(env, true);
        napi_scope_close(env, scope);
    }

    uv_mutex_lock(&env->cleanup_mutex);
    if (env->async_work_callbacks > 0)
        env->async_work_callbacks--;
    uv_mutex_unlock(&env->cleanup_mutex);
    napi_env_signal(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_async_work(napi_env env, napi_value async_resource,
                       napi_value async_resource_name,
                       napi_async_execute_callback execute,
                       napi_async_complete_callback complete,
                       void *data, napi_async_work *result) {
    (void) async_resource; (void) async_resource_name;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, execute); NAPI_CHECK_ARG(env, complete); NAPI_CHECK_ARG(env, result);
    napi_async_work w = calloc(1, sizeof(*w));
    if (!w) return NAPI_RET(env, napi_generic_failure);
    w->env = env;
    w->execute = execute;
    w->complete = complete;
    w->data = data;
    w->req.data = w;
    init_list_head(&w->link);
    *result = w;
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_queue_async_work(node_api_basic_env basic_env, napi_async_work work) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, work);
    uv_mutex_lock(&env->cleanup_mutex);
    if (env->cleanup_done || env->trt->freeing) {
        uv_mutex_unlock(&env->cleanup_mutex);
        return NAPI_RET(env, napi_closing);
    }
    if (work->state != NAPI_ASYNC_WORK_CREATED) {
        uv_mutex_unlock(&env->cleanup_mutex);
        return NAPI_RET(env, napi_invalid_arg);
    }
    work->state = NAPI_ASYNC_WORK_QUEUED;
    work->cancelled = false;
    int r = uv_queue_work(env->loop, &work->req, napi_async_work_execute,
                          napi_async_work_complete);
    if (r != 0) {
        work->state = NAPI_ASYNC_WORK_CREATED;
        uv_mutex_unlock(&env->cleanup_mutex);
        return NAPI_RET(env, napi_generic_failure);
    }
    list_add_tail(&work->link, &env->async_works);
    work->linked = true;
    uv_mutex_unlock(&env->cleanup_mutex);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_cancel_async_work(node_api_basic_env basic_env, napi_async_work work) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, work);
    uv_mutex_lock(&env->cleanup_mutex);
    int r = uv_cancel((uv_req_t *) &work->req);
    if (r != 0) {
        uv_mutex_unlock(&env->cleanup_mutex);
        return NAPI_RET(env, napi_generic_failure);
    }
    work->cancelled = true;
    uv_mutex_unlock(&env->cleanup_mutex);
    return NAPI_OK(env);
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_delete_async_work(napi_env env, napi_async_work work) {
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, work);
    uv_mutex_lock(&env->cleanup_mutex);
    if (work->state == NAPI_ASYNC_WORK_QUEUED) {
        uv_mutex_unlock(&env->cleanup_mutex);
        return NAPI_RET(env, napi_invalid_arg);
    }
    napi_async_work_unlink_locked(work);
    uv_mutex_unlock(&env->cleanup_mutex);
    free(work);
    return NAPI_OK(env);
}

/* Thread-safe function */

static void napi_tsfn_close_cb(uv_handle_t *handle) {
    napi_threadsafe_function tsfn = handle->data;
    CHECK(napi_tsfn_begin_api(tsfn));

    napi_env env = tsfn->env;
    JSValue func;
    napi_finalize finalize_cb;
    void *finalize_data;
    void *context;

    /* Publish retirement before running any cleanup callback. External owners
     * must see a closed, runtime-independent control block while the finalizer
     * is still allowed to finish its addon-owned cleanup. */
    uv_mutex_lock(&tsfn->mutex);
    env = tsfn->env;
    func = tsfn->func;
    finalize_cb = tsfn->finalize_cb;
    finalize_data = tsfn->finalize_data;
    context = tsfn->context;
    tsfn->env = NULL;
    tsfn->func = JS_UNDEFINED;
    tsfn->context = NULL;
    tsfn->finalize_data = NULL;
    tsfn->finalize_cb = NULL;
    tsfn->call_js_cb = NULL;
    tsfn->retired = true;
    uv_mutex_unlock(&tsfn->mutex);

    JS_FreeValueRT(env->trt->rt, func);
    if (finalize_cb) {
        napi_handle_scope scope = napi_scope_open(env, false);
        finalize_cb(env, finalize_data, context);
        napi_handle_callback_exception(env, false);
        napi_scope_close(env, scope);
    }
    napi_tsfn_end_api(tsfn);
}

static void napi_tsfn_create_fail_close_cb(uv_handle_t *handle) {
    napi_threadsafe_function tsfn = handle->data;
    napi_env env = tsfn->env;
    JSValue func = tsfn->func;
    uv_mutex_destroy(&tsfn->mutex);
    uv_cond_destroy(&tsfn->cond);
    JS_FreeValueRT(env->trt->rt, func);
    free(tsfn);
}

static void napi_tsfn_async_cb(uv_async_t *handle) {
    napi_threadsafe_function tsfn = handle->data;
    napi_env env = tsfn->env;
    for (;;) {
        uv_mutex_lock(&tsfn->mutex);
        if (list_empty(&tsfn->queue)) {
            uv_cond_broadcast(&tsfn->cond);
            bool should_close = tsfn->closing && tsfn->thread_count == 0 &&
                !tsfn->close_started;
            if (should_close) {
                tsfn->close_started = true;
                uv_mutex_unlock(&tsfn->mutex);
                uv_close((uv_handle_t *) &tsfn->async, napi_tsfn_close_cb);
                return;
            }
            uv_mutex_unlock(&tsfn->mutex);
            return;
        }
        struct list_head *el = tsfn->queue.next;
        list_del(el);
        tsfn->queue_size--;
        uv_cond_broadcast(&tsfn->cond);
        uv_mutex_unlock(&tsfn->mutex);

        napi_tsfn_item *item = list_entry(el, napi_tsfn_item, link);
        if (env->trt->freeing || env->cleanup_done) {
            /* The payload belongs to the addon, not napi_tsfn_item. Let the
             * native callback release it even though JS calls are forbidden. */
            if (tsfn->call_js_cb)
                tsfn->call_js_cb(NULL, NULL, tsfn->context, item->data);
        } else {
            napi_handle_scope scope = napi_scope_open(env, false);
            napi_value js_cb = NULL;
            if (!JS_IsUndefined(tsfn->func))
                js_cb = napi_add_handle(env, JS_DupValue(env->ctx, tsfn->func));
            if (tsfn->call_js_cb) {
                tsfn->call_js_cb(env, js_cb, tsfn->context, item->data);
            } else if (js_cb) {
                napi_call_function(env, NULL, js_cb, 0, NULL, NULL);
            }
            napi_handle_callback_exception(env, false);
            napi_scope_close(env, scope);
        }
        free(item);
    }
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_create_threadsafe_function(napi_env env, napi_value func,
                                napi_value async_resource,
                                napi_value async_resource_name,
                                size_t max_queue_size,
                                size_t initial_thread_count,
                                void *thread_finalize_data,
                                napi_finalize thread_finalize_cb,
                                void *context,
                                napi_threadsafe_function_call_js call_js_cb,
                                napi_threadsafe_function *result) {
    (void) async_resource; (void) async_resource_name;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, result);
    if (initial_thread_count == 0) return NAPI_RET(env, napi_invalid_arg);
    if (!func && !call_js_cb) return NAPI_RET(env, napi_invalid_arg);
    napi_threadsafe_function tsfn = calloc(1, sizeof(*tsfn));
    if (!tsfn) return NAPI_RET(env, napi_generic_failure);
    tsfn->env = env;
    tsfn->owner_env = env;
    tsfn->dynlib = env->dynlib;
    tsfn->func = func ? JS_DupValue(env->ctx, v(func)) : JS_UNDEFINED;
    tsfn->context = context;
    tsfn->finalize_data = thread_finalize_data;
    tsfn->finalize_cb = thread_finalize_cb;
    tsfn->call_js_cb = call_js_cb;
    tsfn->max_queue_size = max_queue_size;
    tsfn->thread_count = initial_thread_count;
    init_list_head(&tsfn->queue);
    init_list_head(&tsfn->link);
    if (uv_mutex_init(&tsfn->mutex) != 0) {
        JS_FreeValue(env->ctx, tsfn->func);
        free(tsfn);
        return NAPI_RET(env, napi_generic_failure);
    }
    if (uv_cond_init(&tsfn->cond) != 0) {
        uv_mutex_destroy(&tsfn->mutex);
        JS_FreeValue(env->ctx, tsfn->func);
        free(tsfn);
        return NAPI_RET(env, napi_generic_failure);
    }
    uv_mutex_lock(&env->cleanup_mutex);
    if (env->cleanup_done || env->trt->freeing) {
        uv_mutex_unlock(&env->cleanup_mutex);
        uv_mutex_destroy(&tsfn->mutex);
        uv_cond_destroy(&tsfn->cond);
        JS_FreeValue(env->ctx, tsfn->func);
        free(tsfn);
        return NAPI_RET(env, napi_closing);
    }
    if (uv_async_init(env->loop, &tsfn->async, napi_tsfn_async_cb) != 0) {
        uv_mutex_unlock(&env->cleanup_mutex);
        uv_mutex_destroy(&tsfn->mutex);
        uv_cond_destroy(&tsfn->cond);
        JS_FreeValue(env->ctx, tsfn->func);
        free(tsfn);
        return NAPI_RET(env, napi_generic_failure);
    }
    tsfn->async.data = tsfn;
    if (!napi_dynlib_pin(tsfn->dynlib)) {
        uv_close((uv_handle_t *) &tsfn->async, napi_tsfn_create_fail_close_cb);
        uv_mutex_unlock(&env->cleanup_mutex);
        return NAPI_RET(env, napi_generic_failure);
    }
    list_add_tail(&tsfn->link, &env->tsfns);
    uv_mutex_unlock(&env->cleanup_mutex);
    *result = tsfn;
    return NAPI_OK(env);
}

/* The any-thread entry points */

NAPI_EXTERN napi_status NAPI_CDECL
napi_get_threadsafe_function_context(napi_threadsafe_function func, void **result) {
    if (!func || !result) return napi_invalid_arg;
    if (!napi_tsfn_begin_api(func)) return napi_closing;
    uv_mutex_lock(&func->mutex);
    napi_status status = func->retired ? napi_closing : napi_ok;
    *result = func->retired ? NULL : func->context;
    uv_mutex_unlock(&func->mutex);
    napi_tsfn_end_api(func);
    return status;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_call_threadsafe_function(napi_threadsafe_function func, void *data,
                              napi_threadsafe_function_call_mode is_blocking) {
    if (!func) return napi_invalid_arg;
    if (!napi_tsfn_begin_api(func)) return napi_closing;
    uv_mutex_lock(&func->mutex);
    while (!func->closing && func->max_queue_size > 0 &&
           func->queue_size >= func->max_queue_size) {
        if (is_blocking == napi_tsfn_nonblocking) {
            uv_mutex_unlock(&func->mutex);
            napi_tsfn_end_api(func);
            return napi_queue_full;
        }
        uv_cond_wait(&func->cond, &func->mutex);
    }
    if (func->closing) {
        /* Node-API treats napi_closing as this thread's final use. The
         * producer must not call another TSFN API after it receives it. */
        if (func->thread_count > 0) func->thread_count--;
        if (!func->retired && func->thread_count == 0 && !func->close_started)
            uv_async_send(&func->async);
        uv_mutex_unlock(&func->mutex);
        napi_tsfn_end_api(func);
        return napi_closing;
    }
    napi_tsfn_item *item = calloc(1, sizeof(*item));
    if (!item) {
        uv_mutex_unlock(&func->mutex);
        napi_tsfn_end_api(func);
        return napi_generic_failure;
    }
    item->data = data;
    list_add_tail(&item->link, &func->queue);
    func->queue_size++;
    uv_async_send(&func->async);
    uv_mutex_unlock(&func->mutex);
    napi_tsfn_end_api(func);
    return napi_ok;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_acquire_threadsafe_function(napi_threadsafe_function func) {
    if (!func) return napi_invalid_arg;
    if (!napi_tsfn_begin_api(func)) return napi_closing;
    uv_mutex_lock(&func->mutex);
    if (func->closing) {
        uv_mutex_unlock(&func->mutex);
        napi_tsfn_end_api(func);
        return napi_closing;
    }
    func->thread_count++;
    uv_mutex_unlock(&func->mutex);
    napi_tsfn_end_api(func);
    return napi_ok;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_release_threadsafe_function(napi_threadsafe_function func,
                                 napi_threadsafe_function_release_mode mode) {
    if (!func) return napi_invalid_arg;
    if (!napi_tsfn_begin_api(func)) return napi_closing;
    uv_mutex_lock(&func->mutex);
    if (func->thread_count == 0) {
        uv_mutex_unlock(&func->mutex);
        napi_tsfn_end_api(func);
        return napi_invalid_arg;
    }
    if (func->thread_count > 0) func->thread_count--;
    if (mode == napi_tsfn_abort || func->thread_count == 0) {
        func->closing = true;
        uv_cond_broadcast(&func->cond);
    }
    /* Publish while holding the same mutex that protects close_started. The
     * loop thread cannot free func between the decision and uv_async_send. */
    if (func->closing && !func->retired && !func->close_started)
        uv_async_send(&func->async);
    uv_mutex_unlock(&func->mutex);
    napi_tsfn_end_api(func);
    return napi_ok;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_unref_threadsafe_function(node_api_basic_env basic_env,
                               napi_threadsafe_function func) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, func);
    if (!napi_tsfn_begin_api(func)) return napi_closing;
    uv_mutex_lock(&func->mutex);
    if (func->retired || func->close_started) {
        uv_mutex_unlock(&func->mutex);
        napi_tsfn_end_api(func);
        return napi_closing;
    }
    uv_unref((uv_handle_t *) &func->async);
    uv_mutex_unlock(&func->mutex);
    napi_tsfn_end_api(func);
    return napi_ok;
}

NAPI_EXTERN napi_status NAPI_CDECL
napi_ref_threadsafe_function(node_api_basic_env basic_env,
                             napi_threadsafe_function func) {
    napi_env env = (napi_env) basic_env;
    NAPI_CHECK_ENV(env); NAPI_CHECK_ARG(env, func);
    if (!napi_tsfn_begin_api(func)) return napi_closing;
    uv_mutex_lock(&func->mutex);
    if (func->retired || func->close_started) {
        uv_mutex_unlock(&func->mutex);
        napi_tsfn_end_api(func);
        return napi_closing;
    }
    uv_ref((uv_handle_t *) &func->async);
    uv_mutex_unlock(&func->mutex);
    napi_tsfn_end_api(func);
    return napi_ok;
}

/* Node-API addon loading */

NAPI_EXTERN void NAPI_CDECL
napi_module_register(napi_module *mod) {
    napi_pending_module = mod;
}

NAPI_EXTERN void NAPI_CDECL
node_module_register(void *mod) {
    (void) mod;
    legacy_node_module_pending = true;
}

static JSValue napi_throw_dlerror(JSContext *ctx, uv_lib_t *lib, const char *path) {
    const char *msg = uv_dlerror(lib);
    return JS_ThrowReferenceError(ctx, "cannot load Node-API addon '%s': %s",
                                  path, msg ? msg : "unknown error");
}

static JSValue tjs__napi_dlopen(JSContext *ctx, JSValueConst this_val,
                                int argc, JSValueConst *argv) {
    (void) this_val;
    if (argc < 1) return JS_ThrowTypeError(ctx, "dlopen(path) requires a path");
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability_resource(ctx, TJS_CAP_DYNLIB | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "nodeapi.dlopen", path), JS_FreeCString(ctx, path));

#ifdef _WIN32
    if (!napi_ensure_host_shim()) {
        JSValue error = JS_ThrowReferenceError(ctx,
            "cannot load Node-API host shim (Windows error %lu)",
            (unsigned long) napi_host_shim_error);
        JS_FreeCString(ctx, path);
        return error;
    }
#endif

    TJSDynLib *node = calloc(1, sizeof(*node));
    if (!node) {
        JS_FreeCString(ctx, path);
        return JS_ThrowOutOfMemory(ctx);
    }
    napi_pending_module = NULL;
    legacy_node_module_pending = false;
    node->nodeapi = true;
    if (uv_dlopen(path, &node->lib) != 0) {
        JSValue err = napi_throw_dlerror(ctx, &node->lib, path);
        uv_dlclose(&node->lib);
        free(node);
        JS_FreeCString(ctx, path);
        return err;
    }

    node_api_addon_get_api_version_func version_fn = NULL;
    if (uv_dlsym(&node->lib, "node_api_module_get_api_version_v1",
                 (void **) &version_fn) != 0) {
        version_fn = NULL;
    }
    int api_version = version_fn ? version_fn() : 8;
    if (api_version < 8) api_version = 8;
    if (api_version > NAPI_VERSION && api_version != NAPI_VERSION_EXPERIMENTAL) {
        JSValue error = JS_ThrowReferenceError(ctx,
            "%s requires Node-API version %d, but this version of Node.js only supports version %d add-ons.",
            path, api_version, NAPI_VERSION);
        uv_dlclose(&node->lib);
        free(node);
        JS_FreeCString(ctx, path);
        return error;
    }

    napi_addon_register_func register_fn = NULL;
    if (uv_dlsym(&node->lib, "napi_register_module_v1",
                 (void **) &register_fn) != 0) {
        register_fn = NULL;
    }
    if (!register_fn && napi_pending_module) {
        register_fn = napi_pending_module->nm_register_func;
    }
    if (!register_fn) {
        JSValue err = legacy_node_module_pending
            ? JS_ThrowReferenceError(ctx,
                                     "Native addon '%s' uses legacy Node/V8 NODE_MODULE registration, which is not supported; only Node-API addons are supported",
                                     path)
            : JS_ThrowReferenceError(ctx,
                                     "Node-API addon '%s' has no registration symbol",
                                     path);
        uv_dlclose(&node->lib);
        free(node);
        JS_FreeCString(ctx, path);
        return err;
    }

    napi_env env = napi_env_new(ctx, path, api_version, node);
    if (!env) {
        uv_dlclose(&node->lib);
        free(node);
        JS_FreeCString(ctx, path);
        return JS_ThrowOutOfMemory(ctx);
    }
    napi_handle_scope scope = napi_scope_open(env, false);
    JSValue exports_obj = JS_NewObject(ctx);
    napi_value exports_handle = napi_add_handle(env, JS_DupValue(ctx, exports_obj));
    napi_value registered = register_fn(env, exports_handle);
    JSValue result = registered ? JS_DupValue(ctx, v(registered)) : JS_DupValue(ctx, exports_obj);
    JS_FreeValue(ctx, exports_obj);
    napi_scope_close(env, scope);

    if (NAPI_PENDING(env)) {
        JSValue exc = env->pending_exception;
        env->pending_exception = JS_UNINITIALIZED;
        JS_FreeValue(ctx, result);
        TJSRuntime *qrt = TJS_GetRuntime(ctx);
        (void) napi_env_cleanup_after_failed_registration(env);
        /* Keep the image loaded through JS_FreeRuntime: its env finalizer and
         * any remaining JS finalizers may still call addon code. */
        list_add_tail(&node->link, &qrt->module.dyn_libs);
        JS_FreeCString(ctx, path);
        return JS_Throw(ctx, exc);
    }

    TJSRuntime *qrt = TJS_GetRuntime(ctx);
    list_add_tail(&node->link, &qrt->module.dyn_libs);
    JS_FreeCString(ctx, path);
    return result;
}

static const JSCFunctionListEntry napi_module_funcs[] = {
    TJS_CFUNC_DEF("dlopen", 1, tjs__napi_dlopen),
};

void tjs__mod_nodeapi_init(JSContext *ctx, JSValue ns) {
    JSRuntime *rt = JS_GetRuntime(ctx);
    static JSClassDef ext_def = { .class_name = "NapiExternal", .finalizer = napi_ext_finalizer };
    static JSClassDef func_def = { .class_name = "NapiFunction",
                                   .finalizer = napi_func_finalizer,
                                   .call = napi_fn_call };

    if (JS_NewClassID(rt, &napi_ext_class_id) == JS_INVALID_CLASS_ID ||
        JS_NewClassID(rt, &napi_func_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate Node-API class IDs");
        return;
    }
    if ((!JS_IsRegisteredClass(rt, napi_ext_class_id) &&
         JS_NewClass(rt, napi_ext_class_id, &ext_def) < 0) ||
        (!JS_IsRegisteredClass(rt, napi_func_class_id) &&
         JS_NewClass(rt, napi_func_class_id, &func_def) < 0)) {
        JS_ThrowOutOfMemory(ctx);
        return;
    }
    JS_SetPropertyFunctionList(ctx, ns, napi_module_funcs, countof(napi_module_funcs));
}
