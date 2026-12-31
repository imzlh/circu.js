/*
 * circu.js debug module →DebugChannel
 *
 * Copyright (c) 2025 iz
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

#include "private.h"
#include "capability.h"
#include "tjs.h"
#include "utils.h"
#include "mem.h"

#ifndef CJS_DISABLE_DEBUG

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Branch hints: no __builtin_expect on MSVC; degrades to a plain expression. */
#if defined(__GNUC__) || defined(__clang__)
#  define DC_LIKELY(x)   __builtin_expect(!!(x), 1)
#  define DC_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#  define DC_LIKELY(x)   (x)
#  define DC_UNLIKELY(x) (x)
#endif

#ifdef _WIN32
#  include <windows.h>
   /* Wrap Win32 semaphore as sem_t-alike */
   typedef HANDLE tjs_sem_t;
   static inline void tjs_sem_init(tjs_sem_t *s)   { *s = CreateSemaphoreW(NULL, 0, 0x7fffffff, NULL); }
   static inline void tjs_sem_destroy(tjs_sem_t *s){ CloseHandle(*s); }
   static inline void tjs_sem_post(tjs_sem_t *s)   { ReleaseSemaphore(*s, 1, NULL); }
   static inline void tjs_sem_wait(tjs_sem_t *s)   { WaitForSingleObject(*s, INFINITE); }
   static inline int  tjs_sem_trywait(tjs_sem_t *s){ return WaitForSingleObject(*s, 0) == WAIT_OBJECT_0 ? 0 : -1; }
   static inline int  tjs_sem_timedwait(tjs_sem_t *s, uint32_t ms) {
       return WaitForSingleObject(*s, ms) == WAIT_OBJECT_0 ? 0 : -1;
   }
#elif defined(__APPLE__)
#  include <dispatch/dispatch.h>
#  include <errno.h>
   typedef dispatch_semaphore_t tjs_sem_t;
   static inline void tjs_sem_init(tjs_sem_t *s)   { *s = dispatch_semaphore_create(0); }
   static inline void tjs_sem_destroy(tjs_sem_t *s){ dispatch_release(*s); }
   static inline void tjs_sem_post(tjs_sem_t *s)   { dispatch_semaphore_signal(*s); }
   static inline void tjs_sem_wait(tjs_sem_t *s)   { dispatch_semaphore_wait(*s, DISPATCH_TIME_FOREVER); }
   static inline int  tjs_sem_trywait(tjs_sem_t *s){
       return dispatch_semaphore_wait(*s, DISPATCH_TIME_NOW) == 0 ? 0 : (errno = EAGAIN, -1);
   }
   static inline int  tjs_sem_timedwait(tjs_sem_t *s, uint32_t ms) {
       dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW,
                                                 (int64_t)ms * (int64_t)1000000);
       return dispatch_semaphore_wait(*s, deadline) == 0 ? 0 : (errno = ETIMEDOUT, -1);
   }
#else
#  include <semaphore.h>
#  include <time.h>
#  include <errno.h>
   typedef sem_t tjs_sem_t;
   static inline void tjs_sem_init(tjs_sem_t *s)   { sem_init(s, 0, 0); }
   static inline void tjs_sem_destroy(tjs_sem_t *s){ sem_destroy(s); }
   static inline void tjs_sem_post(tjs_sem_t *s)   { sem_post(s); }
   static inline void tjs_sem_wait(tjs_sem_t *s)   { while (sem_wait(s) == -1 && errno == EINTR) {} }
   static inline int  tjs_sem_trywait(tjs_sem_t *s){ int r; do { r = sem_trywait(s); } while (r == -1 && errno == EINTR); return r; }
   static inline int  tjs_sem_timedwait(tjs_sem_t *s, uint32_t ms) {
       struct timespec ts;
       clock_gettime(CLOCK_REALTIME, &ts);
       ts.tv_sec  += ms / 1000;
       ts.tv_nsec += (long)(ms % 1000) * 1000000L;
       if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
       int r; do { r = sem_timedwait(s, &ts); } while (r == -1 && errno == EINTR);
       return r;
   }
#endif

/* ---- SPSC ring buffer --------------------------------------------------- */

#define RING_CAP        64    /* must be power-of-2 */
#define MSG_INLINE_MAX  256   /* payload bytes stored inline per slot */

typedef struct {
    uint32_t type;
    uint32_t id;
    uint32_t len;
    union {
        char     payload[MSG_INLINE_MAX];
        uint8_t *heap_ptr;              /* valid when RING_FLAG_HEAP is set */
    };
} RingSlot;

/* Large payloads (> MSG_INLINE_MAX) live in a malloc'd buffer whose pointer is
 * stored in the slot; the high bit of `type` flags this. */
#define RING_FLAG_HEAP  0x80000000u

typedef struct {
    _Atomic uint32_t head;   /* producer writes here */
    _Atomic uint32_t tail;   /* consumer reads here  */
    RingSlot slots[RING_CAP];
} MsgRing;

/* A message copied out of the ring: `data` points at inline_buf, or at a
 * malloc'd buffer the consumer MUST ring_msg_free(). Safe after ring_pop(). */
typedef struct {
    uint32_t type;
    uint32_t id;
    uint32_t len;
    bool     is_heap;
    uint8_t  *data;
    uint8_t  inline_buf[MSG_INLINE_MAX];
} RingMsg;

/* GCC bug #101836: -Wstringop-overflow false positive on _Atomic head. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-overflow"
#endif

static inline bool ring_push(MsgRing *r, uint32_t type, uint32_t id,
                             uint8_t *payload, uint32_t len) {
    uint32_t h = atomic_load_explicit(&r->head, memory_order_relaxed);
    uint32_t t = atomic_load_explicit(&r->tail, memory_order_acquire);
    if (h - t >= RING_CAP) return false;   /* full */
    RingSlot *s = &r->slots[h & (RING_CAP - 1)];
    s->id  = id;
    s->len = len;
    if (len <= MSG_INLINE_MAX) {
        s->type = type;
        if (len && payload) memcpy(s->payload, payload, len);
    } else {
        uint8_t *buf = tjs__malloc(len);
        if (!buf) return false;
        memcpy(buf, payload, len);
        s->heap_ptr = buf;
        s->type = type | RING_FLAG_HEAP;
    }
    atomic_store_explicit(&r->head, h + 1, memory_order_release);
    return true;
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

/* Pop one message, copying it out of the ring before releasing the slot.
 * Returns false when the ring is empty. */
static inline bool ring_pop(MsgRing *r, RingMsg *out) {
    uint32_t t = atomic_load_explicit(&r->tail, memory_order_relaxed);
    uint32_t h = atomic_load_explicit(&r->head, memory_order_acquire);
    if (t == h) return false;
    RingSlot *s = &r->slots[t & (RING_CAP - 1)];
    out->id  = s->id;
    out->len = s->len;
    if (s->type & RING_FLAG_HEAP) {
        out->type    = s->type & ~RING_FLAG_HEAP;
        out->is_heap = true;
        out->data = s->heap_ptr;   /* take ownership */
    } else {
        out->type    = s->type;
        out->is_heap = false;
        uint32_t n = s->len <= MSG_INLINE_MAX ? s->len : MSG_INLINE_MAX;
        if (n) memcpy(out->inline_buf, s->payload, n);    /* COPY before releasing slot */
        out->data = out->inline_buf;
    }
    atomic_store_explicit(&r->tail, t + 1, memory_order_release);
    return true;
}

static inline void ring_msg_free(RingMsg *m) {
    if (m->is_heap && m->data) { tjs__free(m->data); m->data = NULL; }
}

/* ---- Message types ------------------------------------------------------- */

/* Control class (←5a) →handled in C safepoint, never needs JS */
#define MSG_ADD_BP       1
#define MSG_REMOVE_BP    2
#define MSG_CLEAR_BP     3
#define MSG_SET_EXC_BP   4
#define MSG_SET_STEP     5
#define MSG_SET_BP_ACTIVE 6

/* Generic carrier: CDP method lives in payload as method '\0' params '\0'. */
#define MSG_INSPECT      10
#define MSG_RESUME       15

/* Events / replies →from main to worker */
#define MSG_REPLY        20
#define MSG_EV_PAUSED    21
#define MSG_EV_RESUMED   22

#define MSG_REQ_INSPECT  30
#define MSG_REQ_RESUME   31
#define MSG_RES_EVENT    32
#define MSG_RES_REPLY    33

enum {
    TJS_DEBUG_EXCEPTION_NONE     = 0,
    TJS_DEBUG_EXCEPTION_CAUGHT   = 1,
    TJS_DEBUG_EXCEPTION_UNCAUGHT = 2,
    TJS_DEBUG_EXCEPTION_ALL      = 3,
};

/* ---- DebugControlBlock --------------------------------------------------- */

#define DCB_STATE_IDLE    0
#define DCB_STATE_RUNNING 1
#define DCB_STATE_PAUSED  2

typedef struct DebugControlBlock {
    _Atomic uint32_t refcount;     /* main handle + worker handle (2 at alloc) */
    _Atomic int32_t  state;        /* DCB_STATE_* */
    _Atomic uint32_t interrupt;    /* set by worker ←?main breaks at next safepoint */
    _Atomic uint32_t pending_step; /* reserved (resume step is driven via JS) */

    MsgRing to_main;    /* worker ←?main: control + inspect requests */
    MsgRing to_worker;  /* main  ←?worker: events + replies */

    tjs_sem_t main_sem;    /* posted when to_main gets a message; main waits on this */
    tjs_sem_t worker_sem;  /* posted when to_worker gets a message; worker timedwaits */
} DebugControlBlock;

static inline int tjs__debug_current_pause_depth(TJSRuntime *trt, JSContext *ctx);

static DebugControlBlock *dcb_alloc(void) {
    DebugControlBlock *cb = tjs__calloc(1, sizeof(DebugControlBlock));
    if (!cb) return NULL;
    atomic_store(&cb->refcount, 2);   /* main handle + worker handle each hold one ref */
    atomic_store(&cb->state,    DCB_STATE_RUNNING);
    atomic_store(&cb->interrupt, 0);
    atomic_store(&cb->pending_step, 0);
    tjs_sem_init(&cb->main_sem);
    tjs_sem_init(&cb->worker_sem);
    return cb;
}

static void dcb_decref(DebugControlBlock *cb) {
    if (!cb) return;
    if (atomic_fetch_sub(&cb->refcount, 1u) == 1u) {
        /* we were the last holder: release heap payloads still queued in
         * either ring (inline payloads need no cleanup). */
        RingMsg m;
        while (ring_pop(&cb->to_main, &m))   ring_msg_free(&m);
        while (ring_pop(&cb->to_worker, &m)) ring_msg_free(&m);
        tjs_sem_destroy(&cb->main_sem);
        tjs_sem_destroy(&cb->worker_sem);
        tjs__free(cb);
    }
}

/* ---- payload decode helpers --------------------------------------------- */

static const char *payload_str(const uint8_t *p, uint32_t len, uint32_t *off) {
    const char *s = (const char *)p + *off;
    uint32_t i = *off;
    while (i < len && p[i] != '\0') i++;
    *off = (i < len) ? i + 1 : len;
    return s;
}

static uint32_t payload_u32(const uint8_t *p, uint32_t len, uint32_t *off) {
    if (*off + 4 > len) return 0;
    uint32_t v;
    memcpy(&v, p + *off, 4);
    *off += 4;
    return v;
}

#ifdef _WIN32
static void normalize_debug_path_inplace(char *path) {
    if (!path) return;
    for (char *p = path; *p; p++) {
        if (*p == '\\') *p = '/';
    }
    if (((path[0] >= 'a' && path[0] <= 'z') || (path[0] >= 'A' && path[0] <= 'Z')) &&
        path[1] == ':' && path[2] == '/') {
        path[0] = (char)(path[0] - 'a' + 'A');
    }
}
#endif

static bool debug_path_eq(JSContext *ctx, JSAtom a, JSAtom b) {
    if (a == b) return true;
#ifndef _WIN32
    return false;
#else
    const char *sa = JS_AtomToCString(ctx, a);
    const char *sb = JS_AtomToCString(ctx, b);
    if (!sa || !sb) {
        if (sa) JS_FreeCString(ctx, sa);
        if (sb) JS_FreeCString(ctx, sb);
        return false;
    }
    bool eq = strcmp(sa, sb) == 0;
    if (!eq) {
        char *la = strdup(sa);
        char *lb = strdup(sb);
        if (la && lb) {
            normalize_debug_path_inplace(la);
            normalize_debug_path_inplace(lb);
            eq = strcmp(la, lb) == 0;
        }
        free(la);
        free(lb);
    }
    JS_FreeCString(ctx, sa);
    JS_FreeCString(ctx, sb);
    return eq;
#endif
}

static bool debug_breakpoint_matches(JSContext *ctx, const TJSBreakpoint *bp, JSAtom filename, int line, int col) {
    if (!bp || bp->line != line) return false;
    if (!debug_path_eq(ctx, bp->filename, filename)) return false;
    return bp->col == -1 || bp->col == col;
}

/* ---- structured payload (de)serialization -------------------------------- */
/* js_free(ctx, .) the blob; no BYTECODE flag: code never crosses runtimes. */
#define DC_WRITE_FLAGS (JS_WRITE_OBJ_SAB | JS_WRITE_OBJ_REFERENCE | JS_WRITE_OBJ_STRIP_SOURCE)
#define DC_READ_FLAGS  (JS_READ_OBJ_SAB | JS_READ_OBJ_REFERENCE)

/* Serialize `v` into a malloc'd blob (free with js_free(ctx, .)); on failure
 * returns NULL with a pending exception. */
static uint8_t *dc_write(JSContext *ctx, JSValueConst v, size_t *len) {
    return JS_WriteObject(ctx, len, v, DC_WRITE_FLAGS);
}

/* Rebuild a JS value from a dc_write() blob. An empty blob maps to undefined;
 * malformed bytes yield a pending exception (caller must propagate). */
static JSValue dc_read(JSContext *ctx, const uint8_t *data, uint32_t len) {
    if (!data || len == 0) return JS_UNDEFINED;
    return JS_ReadObject(ctx, data, len, DC_READ_FLAGS);
}

/* ---- C-level control application ------------------------------ */

/* Apply one control-class message in C. Returns true if it was a control
 * message (fully consumed here); false for inspect/resume messages. */
static bool dcb_apply_control(JSContext *ctx, TJSRuntime *trt, const RingMsg *m) {
    uint32_t off = 0;
    switch (m->type) {
        case MSG_ADD_BP: {
            const char *file = payload_str(m->data, m->len, &off);
            uint32_t line = payload_u32(m->data, m->len, &off);
            uint32_t col  = payload_u32(m->data, m->len, &off);
            JSAtom atom = JS_NewAtom(ctx, file);
            TJSBreakpoint key = { .filename = atom, .line = (int)line };
            TJSBreakpoint *found = NULL;
            HASH_FIND(hh, trt->debug.breakpoints, &key, sizeof(JSAtom)+sizeof(int), found);
            if (found) {
                found->col = (int)(int32_t)col;
            } else {
                TJSBreakpoint *bp = js_malloc(ctx, sizeof(TJSBreakpoint));
                if (bp) {
                    bp->filename = atom;
                    bp->line = (int)line;
                    bp->col  = (int)(int32_t)col;
                    HASH_ADD(hh, trt->debug.breakpoints, filename,
                             sizeof(JSAtom)+sizeof(int), bp);
                    atom = JS_ATOM_NULL;   /* ownership moved into table */
                }
            }
            if (atom != JS_ATOM_NULL) JS_FreeAtom(ctx, atom);
            return true;
        }
        case MSG_REMOVE_BP: {
            const char *file = payload_str(m->data, m->len, &off);
            uint32_t line = payload_u32(m->data, m->len, &off);
            JSAtom atom = JS_NewAtom(ctx, file);
            TJSBreakpoint key = { .filename = atom, .line = (int)line };
            TJSBreakpoint *found = NULL;
            HASH_FIND(hh, trt->debug.breakpoints, &key, sizeof(JSAtom)+sizeof(int), found);
            if (found) {
                HASH_DEL(trt->debug.breakpoints, found);
                JS_FreeAtom(ctx, found->filename);
                js_free(ctx, found);
            }
            JS_FreeAtom(ctx, atom);
            return true;
        }
        case MSG_CLEAR_BP: {
            TJSBreakpoint *bp, *tmp;
            HASH_ITER(hh, trt->debug.breakpoints, bp, tmp) {
                HASH_DEL(trt->debug.breakpoints, bp);
                JS_FreeAtom(ctx, bp->filename);
                js_free(ctx, bp);
            }
            return true;
        }
        case MSG_SET_EXC_BP:
            trt->debug.exception_break_mode = (int)payload_u32(m->data, m->len, &off);
            if (trt->debug.exception_break_mode < TJS_DEBUG_EXCEPTION_NONE ||
                trt->debug.exception_break_mode > TJS_DEBUG_EXCEPTION_ALL)
                trt->debug.exception_break_mode = TJS_DEBUG_EXCEPTION_NONE;
            return true;
        case MSG_SET_STEP:
            trt->debug.step_mode  = (int)payload_u32(m->data, m->len, &off);
            trt->debug.step_depth = tjs__debug_current_pause_depth(trt, ctx);
            return true;
        case MSG_SET_BP_ACTIVE:
            trt->debug.breakpoints_active = (payload_u32(m->data, m->len, &off) != 0);
            return true;
        default:
            return false;   /* inspect / resume →not handled here */
    }
}

/* Drain while RUNNING: late inspect/resume is dropped; main_sem balanced. */
static void dcb_drain_control(JSContext *ctx, DebugControlBlock *cb) {
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    RingMsg m;
    while (ring_pop(&cb->to_main, &m)) {
        tjs_sem_trywait(&cb->main_sem);    /* consume the matching post */
        dcb_apply_control(ctx, trt, &m);   /* control applied; inspect/resume dropped */
        ring_msg_free(&m);
    }
}

/* ---- Trace / throw hooks -------------------------------------------------- */

enum {
    TJS_DEBUG_BREAKPOINT = 0,
    TJS_DEBUG_EXCEPTION  = 1,
    TJS_DEBUG_DEBUGGER   = 2,
    TJS_DEBUG_STEP       = 3,
    TJS_DEBUG_INTERRUPT  = 4,
};

static inline int tjs__debug_current_pause_depth(TJSRuntime *trt, JSContext *ctx) {
    if (trt->debug.pause_depth > 0) return trt->debug.pause_depth;
    return JS_GetStackDepth(ctx);
}

static int tjs__debug_exception_mode_from_arg(JSContext *ctx, JSValueConst val, uint32_t *out) {
    uint32_t mode = TJS_DEBUG_EXCEPTION_NONE;
    if (JS_IsBool(val)) {
        mode = JS_ToBool(ctx, val) ? TJS_DEBUG_EXCEPTION_ALL : TJS_DEBUG_EXCEPTION_NONE;
    } else if (JS_ToUint32(ctx, &mode, val)) {
        return -1;
    }
    if (mode > TJS_DEBUG_EXCEPTION_ALL)
        return JS_ThrowRangeError(ctx, "invalid exception breakpoint mode"), -1;
    *out = mode;
    return 0;
}

static int tjs__debug_on_break(JSContext *ctx, TJSRuntime *trt, int reason, JSAtom filename,
                               JSAtom funcname, int line, int col, JSValueConst thrown) {
    JSValue file = filename == JS_ATOM_NULL ? JS_UNDEFINED : JS_AtomToString(ctx, filename);
    if (JS_IsException(file)) return -1;
    JSValue func = funcname == JS_ATOM_NULL ? JS_UNDEFINED : JS_AtomToString(ctx, funcname);
    if (JS_IsException(func)) {
        JS_FreeValue(ctx, file);
        return -1;
    }
    trt->debug.pause_depth = JS_GetStackDepth(ctx);
    JSValue argv[] = {
        JS_NewInt32(ctx, reason), file, func, JS_NewInt32(ctx, line), JS_NewInt32(ctx, col),
        JS_DupValue(ctx, thrown), JS_NewInt64(ctx, JS_GetContextID(ctx)),
        JS_NewInt32(ctx, trt->debug.pause_depth),
    };
    trt->debug.step_mode = 0;
    DebugControlBlock *channel = trt->debug.channel;
    if (channel) atomic_store(&channel->state, DCB_STATE_PAUSED);
    JSValue on_break = JS_DupValue(ctx, trt->debug.onBreak);
    JSValue ret = JS_Call(ctx, on_break, JS_UNDEFINED, countof(argv), argv);
    JS_FreeValue(ctx, on_break);
    channel = trt->debug.channel;
    if (channel) atomic_store(&channel->state, DCB_STATE_RUNNING);
    trt->debug.pause_depth = 0;
    for (size_t index = 0; index < countof(argv); index++) JS_FreeValue(ctx, argv[index]);
    int result = 0;
    if (JS_IsException(ret)) result = -1;
    else if (JS_IsNumber(ret)) JS_ToInt32(ctx, &result, ret);
    JS_FreeValue(ctx, ret);
    return result;
}

static void tjs__free_binding(TJSRuntime *trt, TJSBinding *binding) {
    while (binding->installs) {
        TJSBindingInstall *install = binding->installs;
        binding->installs = install->next;
        js_free_rt(trt->rt, install);
    }
    JS_FreeAtomRT(trt->rt, binding->name);
    JS_FreeValueRT(trt->rt, binding->callback);
    js_free_rt(trt->rt, binding);
}

void tjs__debug_clear_bindings(TJSRuntime *trt) {
    while (trt->debug.bindings) {
        TJSBinding *binding = trt->debug.bindings;
        trt->debug.bindings = binding->next;
        tjs__free_binding(trt, binding);
    }
}

static void tjs__prune_bindings(TJSRuntime *trt) {
    uint64_t revision = JS_GetContextRevision(trt->rt);
    if (trt->debug.binding_context_revision == revision) return;
    trt->debug.binding_context_revision = revision;
    TJSBinding **cursor = &trt->debug.bindings;
    while (*cursor) {
        TJSBinding *binding = *cursor;
        if (binding->context_id && !JS_GetContextByID(trt->rt, binding->context_id)) {
            *cursor = binding->next;
            tjs__free_binding(trt, binding);
            continue;
        }
        TJSBindingInstall **install = &binding->installs;
        while (*install) {
            TJSBindingInstall *entry = *install;
            if (!JS_GetContextByID(trt->rt, entry->context_id)) {
                *install = entry->next;
                js_free_rt(trt->rt, entry);
            } else {
                install = &entry->next;
            }
        }
        cursor = &binding->next;
    }
}

static JSValue tjs__debug_binding_call(JSContext *ctx, JSValueConst this_val, int argc,
                                      JSValueConst *argv, int magic, JSValueConst *data) {
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    uint64_t context_id = JS_GetContextID(ctx);
    uint64_t token;
    if (!trt || trt->freeing || !context_id || JS_ToIndex(ctx, &token, data[0]) < 0)
        return JS_UNDEFINED;
    TJSBinding *binding = trt->debug.bindings;
    while (binding && binding->token != token) binding = binding->next;
    if (!binding || (binding->context_id && binding->context_id != context_id)) return JS_UNDEFINED;
    if (argc != 1 || !JS_IsString(argv[0]))
        return JS_ThrowTypeError(ctx, "inspector binding requires exactly one string argument");
    JSContext *main_ctx = trt->main_ctx;
    JSValue callback = JS_DupValue(main_ctx, binding->callback);
    JSValue args[] = {
        JS_AtomToString(main_ctx, binding->name),
        JS_DupValue(main_ctx, argv[0]),
        JS_NewInt64(main_ctx, context_id),
    };
    JSValue result = JS_IsException(args[0]) ? JS_EXCEPTION
        : JS_Call(main_ctx, callback, JS_UNDEFINED, countof(args), args);
    JS_FreeValue(main_ctx, callback);
    for (size_t index = 0; index < countof(args); index++) JS_FreeValue(main_ctx, args[index]);
    if (JS_IsException(result)) {
        JS_FreeValue(main_ctx, JS_GetException(main_ctx));
    } else {
        JS_FreeValue(main_ctx, result);
    }
    return JS_UNDEFINED;
}

static int tjs__binding_install_error(JSContext *target, JSValue *error_out) {
    JSValue error = JS_GetException(target);
    if (error_out) *error_out = error;
    else JS_FreeValue(target, error);
    return -1;
}

static int tjs__install_binding_context(TJSBinding *binding, JSContext *target, JSValue *error_out) {
    uint64_t context_id = JS_GetContextID(target);
    if (!context_id || (binding->context_id && binding->context_id != context_id)) return 0;
    for (TJSBindingInstall *entry = binding->installs; entry; entry = entry->next) {
        if (entry->context_id == context_id) return 0;
    }
    JS_DupContext(target);
    TJSBindingInstall *install = js_mallocz(target, sizeof(*install));
    if (!install) {
        int result = tjs__binding_install_error(target, error_out);
        JS_FreeContext(target);
        return result;
    }
    JSValue token = JS_NewInt64(target, binding->token);
    JSValue function = JS_NewCFunctionData2(target, tjs__debug_binding_call, NULL, 1, 0, 1, &token);
    JS_FreeValue(target, token);
    if (JS_IsException(function)) {
        int result = tjs__binding_install_error(target, error_out);
        js_free(target, install);
        JS_FreeContext(target);
        return result;
    }
    JSValue name = JS_AtomToString(target, binding->name);
    int result = JS_IsException(name) ? -1
        : JS_DefinePropertyValueStr(target, function, "name", name, JS_PROP_CONFIGURABLE);
    if (result >= 0) {
        JSValue global = JS_GetGlobalObject(target);
        result = JS_DefinePropertyValue(target, global, binding->name,
                                        JS_DupValue(target, function), JS_PROP_C_W_E | JS_PROP_THROW);
        JS_FreeValue(target, global);
    }
    JS_FreeValue(target, function);
    if (result <= 0) {
        int install_error = tjs__binding_install_error(target, error_out);
        js_free(target, install);
        JS_FreeContext(target);
        return install_error;
    }
    install->context_id = context_id;
    install->next = binding->installs;
    binding->installs = install;
    JS_FreeContext(target);
    return 0;
}

static void tjs__install_pending_bindings(TJSRuntime *trt, JSContext *ctx) {
    if (!trt->debug.bindings || trt->freeing) return;
    tjs__prune_bindings(trt);
    for (TJSBinding *binding = trt->debug.bindings; binding; binding = binding->next) {
        (void)tjs__install_binding_context(binding, ctx, NULL);
    }
}

void tjs__debug_context_created(TJSRuntime *trt, JSContext *ctx) {
    if (!trt || !ctx || trt->freeing) return;
    tjs__install_pending_bindings(trt, ctx);
}

static void tjs__remove_binding(TJSRuntime *trt, JSAtom name, uint64_t context_id) {
    TJSBinding **cursor = &trt->debug.bindings;
    while (*cursor) {
        TJSBinding *binding = *cursor;
        if (binding->name == name && (!context_id || binding->context_id == context_id)) {
            *cursor = binding->next;
            tjs__free_binding(trt, binding);
        } else {
            cursor = &binding->next;
        }
    }
}

static int tjs__binding_context_arg(JSContext *ctx, JSValueConst value, uint64_t *context_id) {
    *context_id = 0;
    if (JS_IsUndefined(value)) return 0;
    if (!JS_IsNumber(value)) {
        JS_ThrowTypeError(ctx, "contextId must be zero or a positive safe integer");
        return -1;
    }
    if (JS_ToIndex(ctx, context_id, value) < 0) return -1;
    if (!JS_IsStrictEqual(ctx, value, JS_NewInt64(ctx, *context_id))) {
        JS_ThrowRangeError(ctx, "contextId must be zero or a positive safe integer");
        return -1;
    }
    return 0;
}

static int tjs__debug_trace_cb(JSContext *ctx, JSAtom filename, JSAtom funcname,
                              int line, int col, int flags, void *opaque);
static void debug_script_compiled(JSContext *ctx, const char *filename, const char *source,
                                  size_t length, int flags, void *opaque);

typedef struct {
    JSContext *ctx;
    JSValue global;
    JSPropertyDescriptor previous;
    bool existed;
    bool applied;
} TJSBindingChange;

static void tjs__release_binding_changes(TJSRuntime *trt, JSAtom name, TJSBindingChange *changes,
                                         size_t count, bool rollback) {
    while (count) {
        TJSBindingChange *change = &changes[--count];
        if (!change->ctx) continue;
        JSContext *ctx = change->ctx;
        JSPropertyDescriptor *previous = &change->previous;
        if (rollback && change->applied) {
            if (change->existed) {
                int flags = (previous->flags & JS_PROP_C_W_E) | JS_PROP_HAS_CONFIGURABLE | JS_PROP_HAS_ENUMERABLE;
                flags |= previous->flags & JS_PROP_GETSET
                    ? JS_PROP_HAS_GET | JS_PROP_HAS_SET : JS_PROP_HAS_VALUE | JS_PROP_HAS_WRITABLE;
                JS_DefineProperty(ctx, change->global, name, previous->value, previous->getter, previous->setter, flags);
            } else {
                JS_DeleteProperty(ctx, change->global, name, 0);
            }
        }
        JS_FreeValue(ctx, previous->value);
        JS_FreeValue(ctx, previous->getter);
        JS_FreeValue(ctx, previous->setter);
        JS_FreeValue(ctx, change->global);
        JS_FreeContext(ctx);
    }
    js_free_rt(trt->rt, changes);
}

static JSValue tjs_debug_install_binding(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2 || !JS_IsString(argv[0]) || !JS_IsFunction(ctx, argv[1]))
        return JS_ThrowTypeError(ctx, "installBinding requires (name, callback[, contextId])");
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.installBinding"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");
    uint64_t context_id;
    if (tjs__binding_context_arg(ctx, argc >= 3 ? argv[2] : JS_UNDEFINED, &context_id) < 0) return JS_EXCEPTION;
    if (context_id && !JS_GetContextByID(trt->rt, context_id))
        return JS_ThrowTypeError(ctx, "expected a live execution context");
    if (trt->debug.next_binding_token >= 9007199254740991ULL)
        return JS_ThrowRangeError(ctx, "inspector binding token space exhausted");
    TJSBinding *binding = js_mallocz(ctx, sizeof(*binding));
    if (!binding) return JS_EXCEPTION;
    binding->name = JS_ValueToAtom(ctx, argv[0]);
    if (binding->name == JS_ATOM_NULL) {
        js_free(ctx, binding);
        return JS_EXCEPTION;
    }
    binding->callback = JS_DupValue(ctx, argv[1]);
    binding->context_id = context_id;
    binding->token = ++trt->debug.next_binding_token;
    size_t count = context_id ? 1 : JS_GetContextIDs(trt->rt, NULL, 0);
    if (count > SIZE_MAX / sizeof(TJSBindingChange) || count > SIZE_MAX / sizeof(uint64_t)) {
        tjs__free_binding(trt, binding);
        return JS_ThrowOutOfMemory(ctx);
    }
    uint64_t *ids = count ? js_malloc(ctx, count * sizeof(*ids)) : NULL;
    if (count && !ids) {
        tjs__free_binding(trt, binding);
        return JS_EXCEPTION;
    }
    TJSBindingChange *changes = count ? js_mallocz(ctx, count * sizeof(*changes)) : NULL;
    if (count && !changes) {
        js_free(ctx, ids);
        tjs__free_binding(trt, binding);
        return JS_EXCEPTION;
    }
    if (context_id) ids[0] = context_id;
    else JS_GetContextIDs(trt->rt, ids, count);
    for (size_t index = 0; index < count; index++) {
        JSContext *target = JS_GetContextByID(trt->rt, ids[index]);
        if (!target) continue;
        TJSBindingChange *change = &changes[index];
        change->ctx = JS_DupContext(target);
        change->global = JS_GetGlobalObject(target);
        change->previous.value = change->previous.getter = change->previous.setter = JS_UNDEFINED;
        int existed = JS_GetOwnProperty(target, &change->previous, change->global, binding->name);
        if (existed < 0) {
            JSValue error = JS_GetException(target);
            JS_Throw(ctx, error);
            goto fail_install;
        }
        change->existed = existed;
        if (existed && !(change->previous.flags & JS_PROP_CONFIGURABLE)) {
            JS_ThrowTypeError(ctx, "cannot install inspector binding on this global");
            goto fail_install;
        }
        if (!existed) {
            int extensible = JS_IsExtensible(target, change->global);
            if (extensible < 0) {
                JSValue error = JS_GetException(target);
                JS_Throw(ctx, error);
                goto fail_install;
            }
            if (!extensible) {
                JS_ThrowTypeError(ctx, "cannot install inspector binding on this global");
                goto fail_install;
            }
        }
    }
    for (size_t index = 0; index < count; index++) {
        if (!changes[index].ctx) continue;
        JSValue error = JS_UNDEFINED;
        if (tjs__install_binding_context(binding, changes[index].ctx, &error) < 0) {
            if (!JS_IsUndefined(error)) JS_Throw(ctx, error);
            else JS_ThrowInternalError(ctx, "failed to install inspector binding");
            goto fail_install;
        }
        changes[index].applied = true;
    }
    js_free(ctx, ids);
    tjs__release_binding_changes(trt, binding->name, changes, count, false);
    TJSBinding **cursor = &trt->debug.bindings;
    while (*cursor) {
        TJSBinding *previous = *cursor;
        if (previous->name == binding->name && previous->context_id == context_id) {
            *cursor = previous->next;
            tjs__free_binding(trt, previous);
            break;
        }
        cursor = &previous->next;
    }
    binding->next = trt->debug.bindings;
    trt->debug.bindings = binding;
    JS_SetRuntimeDebugTraceHandler(trt->rt, tjs__debug_trace_cb, trt);
    JS_SetRuntimeDebugScriptHook(trt->rt, debug_script_compiled, trt);
    return JS_UNDEFINED;
fail_install: {
        JSValue error = JS_GetException(ctx);
        tjs__release_binding_changes(trt, binding->name, changes, count, true);
        js_free(ctx, ids);
        tjs__free_binding(trt, binding);
        return JS_Throw(ctx, error);
    }
}

static JSValue tjs_debug_remove_binding(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1 || !JS_IsString(argv[0])) return JS_ThrowTypeError(ctx, "removeBinding requires (name[, contextId])");
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.removeBinding"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");
    uint64_t context_id;
    if (tjs__binding_context_arg(ctx, argc >= 2 ? argv[1] : JS_UNDEFINED, &context_id) < 0) return JS_EXCEPTION;
    JSAtom name = JS_ValueToAtom(ctx, argv[0]);
    if (name == JS_ATOM_NULL) return JS_EXCEPTION;
    tjs__remove_binding(trt, name, context_id);
    JS_FreeAtom(ctx, name);
    if (!trt->debug.active && !trt->debug.bindings) {
        JS_SetRuntimeDebugTraceHandler(trt->rt, NULL, NULL);
        JS_SetRuntimeDebugScriptHook(trt->rt, NULL, NULL);
    }
    return JS_UNDEFINED;
}

static int tjs__debug_trace_cb(JSContext *ctx, JSAtom filename, JSAtom funcname,
                                int line, int col, int flags, void *opaque) {
    TJSRuntime *trt = opaque;
    if (trt->freeing) return 0;
    tjs__install_pending_bindings(trt, ctx);
    if (!trt->debug.active) return 0;

    uint32_t step_mode_at_entry = trt->debug.step_mode;

    DebugControlBlock *cb = trt->debug.channel;
    bool interrupted = false;

    /* Hot path: all three loads are relaxed — `tail` is consumer-only, and late
     * observation of worker-written `head`/`interrupt` is harmless. */
    if (cb) {
        uint32_t h = atomic_load_explicit(&cb->to_main.head, memory_order_relaxed);
        uint32_t t = atomic_load_explicit(&cb->to_main.tail, memory_order_relaxed);
        if (DC_UNLIKELY(h != t)) dcb_drain_control(ctx, cb);
        if (DC_UNLIKELY(atomic_load_explicit(&cb->interrupt, memory_order_relaxed) &&
                        atomic_exchange(&cb->interrupt, 0u))) {
            interrupted = true;
            goto do_break;
        }
    }

    bool should_break = (flags & JS_DEBUG_TRACE_DEBUGGER_STMT) && trt->debug.breakpoints_active;

    /* Free-running fast path: no debugger statement, not stepping, and no
     * breakpoints installed ←?bail before hashing or any further work. */
    if (DC_LIKELY(!should_break && trt->debug.step_mode == 0 && (trt->debug.breakpoints == NULL || !trt->debug.breakpoints_active)))
        return 0;

    if (!should_break && trt->debug.step_mode != 0) {
        int depth = JS_GetStackDepth(ctx);
        switch (trt->debug.step_mode) {
            case 1:
                trt->debug.step_mode = 0;
                should_break = true;
                break;
            case 2:
                if (depth <= trt->debug.step_depth) {
                    trt->debug.step_mode = 0;
                    should_break = true;
                }
                break;
            case 3:
                if (depth < trt->debug.step_depth) {
                    trt->debug.step_mode = 0;
                    should_break = true;
                }
                break;
        }
    }

    if (!should_break && trt->debug.breakpoints != NULL && trt->debug.breakpoints_active) {
        TJSBreakpoint *found = NULL;
        for (TJSBreakpoint *bp = trt->debug.breakpoints; bp != NULL; bp = bp->hh.next) {
            if (debug_breakpoint_matches(ctx, bp, filename, line, col)) {
                found = bp;
                break;
            }
        }
        should_break = found != NULL;
    }

    if (DC_LIKELY(!should_break)) return 0;

do_break:;
    int reason;
    if (interrupted)
        reason = TJS_DEBUG_INTERRUPT;
    else if (trt->debug.step_mode == 0 && step_mode_at_entry != 0)
        reason = TJS_DEBUG_STEP;
    else
        reason = (flags & JS_DEBUG_TRACE_DEBUGGER_STMT)
                 ? TJS_DEBUG_DEBUGGER : TJS_DEBUG_BREAKPOINT;

    return tjs__debug_on_break(ctx, trt, reason, filename, funcname, line, col, JS_UNDEFINED);
}

static int tjs__debug_throw_cb(JSContext *ctx, JSValueConst exception, int throw_state, void *opaque) {
    TJSRuntime *trt = opaque;
    int mode = trt->debug.exception_break_mode;
    if (trt->freeing || !trt->debug.active || mode == TJS_DEBUG_EXCEPTION_NONE) return 0;

    bool should_break = false;
    switch (mode) {
        case TJS_DEBUG_EXCEPTION_ALL:
            should_break = (throw_state == JS_DEBUG_THROW_AT_THROW);
            break;
        case TJS_DEBUG_EXCEPTION_CAUGHT:
            should_break = (throw_state == JS_DEBUG_THROW_CAUGHT_IN_FRAME);
            break;
        case TJS_DEBUG_EXCEPTION_UNCAUGHT:
            should_break = (throw_state == JS_DEBUG_THROW_UNCAUGHT_IN_FRAME);
            break;
    }
    if (!should_break) return 0;

    JSFrameInfo frame = JS_GetStackFrame(ctx, 0);
    tjs__debug_on_break(ctx, trt, TJS_DEBUG_EXCEPTION, frame.func_path, JS_ATOM_NULL,
                        frame.line_num < 0 ? 0 : frame.line_num, frame.col_num, exception);
    JS_FreeValue(ctx, frame.func);
    return 0;
}

/* ---- JS bindings: existing debug primitives ------------------------------ */

typedef struct TJSDebugScript {
    struct TJSDebugScript *next;
    uint64_t context_id;
    size_t name_len;
    size_t length;
    bool module;
    char data[];
} TJSDebugScript;

static void debug_remove_script(TJSRuntime *trt, TJSDebugScript **link) {
    TJSDebugScript *script = *link;
    *link = script->next;
    trt->debug.script_bytes -= script->name_len + script->length;
    trt->debug.script_count--;
    tjs__free(script);
}

static void debug_script_compiled(JSContext *ctx, const char *filename, const char *source,
                                  size_t length, int flags, void *opaque) {
    TJSRuntime *trt = opaque;
    tjs__install_pending_bindings(trt, ctx);
    if (ctx == trt->main_ctx || !filename || !source || trt->freeing || !trt->debug.channel ||
        !strcmp(filename, "<devtools>") || !strcmp(filename, "<inspector>")) return;
    const size_t budget = 8 * 1024 * 1024;
    size_t name_len = strlen(filename);
    uint64_t context_id = JS_GetContextID(ctx);
    for (TJSDebugScript **link = &trt->debug.scripts; *link;) {
        TJSDebugScript *script = *link;
        if (script->context_id == context_id && script->name_len == name_len &&
            !memcmp(script->data, filename, name_len)) {
            debug_remove_script(trt, link);
        } else {
            link = &script->next;
        }
    }
    if (name_len > 65536 || length > budget || name_len > budget - length) {
        trt->debug.script_overflowed = true;
        return;
    }
    TJSDebugScript *script = tjs__malloc(sizeof(*script) + name_len + 1 + length);
    if (!script) {
        trt->debug.script_overflowed = true;
        return;
    }
    while (trt->debug.script_count >= 256 || trt->debug.script_bytes + name_len + length > budget) {
        TJSDebugScript **oldest = &trt->debug.scripts;
        while ((*oldest)->next) oldest = &(*oldest)->next;
        debug_remove_script(trt, oldest);
        trt->debug.script_overflowed = true;
    }
    script->context_id = context_id;
    script->name_len = name_len;
    script->length = length;
    script->module = (flags & JS_EVAL_TYPE_MASK) == JS_EVAL_TYPE_MODULE;
    memcpy(script->data, filename, name_len + 1);
    memcpy(script->data + name_len + 1, source, length);
    script->next = trt->debug.scripts;
    trt->debug.scripts = script;
    trt->debug.script_count++;
    trt->debug.script_bytes += name_len + length;
}

void tjs__debug_clear_scripts(TJSRuntime *trt) {
    while (trt->debug.scripts) {
        TJSDebugScript *script = trt->debug.scripts;
        trt->debug.scripts = script->next;
        tjs__free(script);
    }
    trt->debug.script_bytes = 0;
    trt->debug.script_count = 0;
    trt->debug.script_overflowed = false;
}

static JSValue tjs_debug_drain_scripts(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "debug.drainScripts"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");
    JSValue result = JS_NewObject(ctx);
    if (JS_IsException(result)) return result;
    JSValue array = JS_NewArray(ctx);
    if (JS_IsException(array)) {
        JS_FreeValue(ctx, result);
        return array;
    }
    unsigned index = trt->debug.script_count;
    for (TJSDebugScript *script = trt->debug.scripts; script; script = script->next) {
        JSValue item = JS_NewObject(ctx);
        if (JS_IsException(item)) goto fail;
        JSValue name = JS_NewStringLen(ctx, script->data, script->name_len);
        if (JS_IsException(name) || JS_DefinePropertyValueStr(ctx, item, "file", name, JS_PROP_C_W_E) < 0) {
            JS_FreeValue(ctx, item);
            goto fail;
        }
        JSValue source = JS_NewStringLen(ctx, script->data + script->name_len + 1, script->length);
        if (JS_IsException(source) || JS_DefinePropertyValueStr(ctx, item, "source", source, JS_PROP_C_W_E) < 0 ||
            JS_DefinePropertyValueStr(ctx, item, "contextId", JS_NewInt64(ctx, script->context_id), JS_PROP_C_W_E) < 0 ||
            JS_DefinePropertyValueStr(ctx, item, "isModule", JS_NewBool(ctx, script->module), JS_PROP_C_W_E) < 0) {
            JS_FreeValue(ctx, item);
            goto fail;
        }
        if (JS_DefinePropertyValueUint32(ctx, array, --index, item, JS_PROP_C_W_E) < 0) goto fail;
    }
    if (JS_DefinePropertyValueStr(ctx, result, "overflowed", JS_NewBool(ctx, trt->debug.script_overflowed), JS_PROP_C_W_E) < 0) goto fail;
    if (JS_DefinePropertyValueStr(ctx, result, "scripts", JS_DupValue(ctx, array), JS_PROP_C_W_E) < 0) goto fail;
    JS_FreeValue(ctx, array);
    tjs__debug_clear_scripts(trt);
    return result;
fail:
    JS_FreeValue(ctx, array);
    JS_FreeValue(ctx, result);
    tjs__debug_clear_scripts(trt);
    return JS_EXCEPTION;
}

static JSValue tjs_debug_start(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc == 0 || !JS_IsFunction(ctx, argv[0]))
        return JS_ThrowTypeError(ctx, "startDebug requires a callback function");
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.start"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");
    JS_FreeValue(ctx, trt->debug.onBreak);
    trt->debug.onBreak = JS_DupValue(ctx, argv[0]);
    if (!trt->debug.active) trt->debug.breakpoints_active = true;
    trt->debug.context_revision = JS_GetContextRevision(trt->rt);
    trt->debug.active  = true;
    JS_SetRuntimeDebugScriptHook(trt->rt, debug_script_compiled, trt);
    JS_SetRuntimeDebugTraceHandler(trt->rt, tjs__debug_trace_cb, trt);
    JS_SetRuntimeDebugThrowHook(trt->rt, tjs__debug_throw_cb, trt);
    return JS_UNDEFINED;
}

static JSValue tjs_debug_stop(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.stop"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");
    JS_SetRuntimeDebugTraceHandler(trt->rt, NULL, NULL);
    JS_SetRuntimeDebugThrowHook(trt->rt, NULL, NULL);
    JS_SetRuntimeDebugScriptHook(trt->rt, NULL, NULL);
    tjs__debug_clear_scripts(trt);
    JS_FreeValue(ctx, trt->debug.onBreak);
    trt->debug.onBreak = JS_UNDEFINED;
    trt->debug.active = false;
    trt->debug.exception_break_mode = TJS_DEBUG_EXCEPTION_NONE;
    trt->debug.step_mode = 0;
    trt->debug.step_depth = 0;
    trt->debug.pause_depth = 0;
    tjs__debug_clear_bindings(trt);
    TJSBreakpoint *bp, *tmp;
    HASH_ITER(hh, trt->debug.breakpoints, bp, tmp) {
        HASH_DEL(trt->debug.breakpoints, bp);
        JS_FreeAtom(ctx, bp->filename);
        js_free(ctx, bp);
    }
    /* The channel is owned by its DebugChannel/Worker handles; this is only
     * a weak pointer used by the trace hook, so just detach it (no decref). */
    trt->debug.channel = NULL;
    return JS_UNDEFINED;
}

static JSValue tjs_debug_add_breakpoint(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2 || !JS_IsString(argv[0]))
        return JS_ThrowTypeError(ctx, "addBreakpoint requires (filename: string, line: number)");
    const char *filename = JS_ToCString(ctx, argv[0]);
    if (!filename) return JS_EXCEPTION;
    int32_t line;
    if (JS_ToInt32(ctx, &line, argv[1])) { JS_FreeCString(ctx, filename); return JS_EXCEPTION; }
    int32_t col = -1;
    if (argc >= 3 && JS_IsNumber(argv[2]))
        if (JS_ToInt32(ctx, &col, argv[2])) { JS_FreeCString(ctx, filename); return JS_EXCEPTION; }
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "debug.addBreakpoint"), JS_FreeCString(ctx, filename));
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) { JS_FreeCString(ctx, filename); return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down"); }
    JSAtom filename_atom = JS_NewAtom(ctx, filename);
    JS_FreeCString(ctx, filename);
    if (filename_atom == JS_ATOM_NULL) return JS_EXCEPTION;
    TJSBreakpoint key = { .filename = filename_atom, .line = line };
    TJSBreakpoint *existing = NULL;
    HASH_FIND(hh, trt->debug.breakpoints, &key, sizeof(JSAtom)+sizeof(int), existing);
#ifdef _WIN32
    if (!existing) {
        const char *tmp = JS_AtomToCString(ctx, filename_atom);
        if (tmp) {
            char *normalized = strdup(tmp);
            if (normalized) {
                normalize_debug_path_inplace(normalized);
                JSAtom norm_atom = JS_NewAtom(ctx, normalized);
                if (norm_atom != JS_ATOM_NULL) {
                    TJSBreakpoint norm_key = { .filename = norm_atom, .line = line };
                    HASH_FIND(hh, trt->debug.breakpoints, &norm_key, sizeof(JSAtom)+sizeof(int), existing);
                    JS_FreeAtom(ctx, norm_atom);
                }
                free(normalized);
            }
            JS_FreeCString(ctx, tmp);
        }
    }
#endif
    if (existing) { existing->col = col; JS_FreeAtom(ctx, filename_atom); return JS_UNDEFINED; }
    TJSBreakpoint *bp = js_malloc(ctx, sizeof(TJSBreakpoint));
    if (!bp) { JS_FreeAtom(ctx, filename_atom); return JS_EXCEPTION; }
    bp->filename = filename_atom; bp->line = line; bp->col = col;
    HASH_ADD(hh, trt->debug.breakpoints, filename, sizeof(JSAtom)+sizeof(int), bp);
    return JS_UNDEFINED;
}

static JSValue tjs_debug_remove_breakpoint(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2 || !JS_IsString(argv[0]))
        return JS_ThrowTypeError(ctx, "removeBreakpoint requires (filename: string, line: number)");
    const char *filename = JS_ToCString(ctx, argv[0]);
    if (!filename) return JS_EXCEPTION;
    int32_t line;
    if (JS_ToInt32(ctx, &line, argv[1])) { JS_FreeCString(ctx, filename); return JS_EXCEPTION; }
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "debug.removeBreakpoint"), JS_FreeCString(ctx, filename));
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) { JS_FreeCString(ctx, filename); return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down"); }
    JSAtom filename_atom = JS_NewAtom(ctx, filename);
    JS_FreeCString(ctx, filename);
    if (filename_atom == JS_ATOM_NULL) return JS_EXCEPTION;
    TJSBreakpoint key = { .filename = filename_atom, .line = line };
    TJSBreakpoint *found = NULL;
    HASH_FIND(hh, trt->debug.breakpoints, &key, sizeof(JSAtom)+sizeof(int), found);
    JS_FreeAtom(ctx, filename_atom);
    if (found) { HASH_DEL(trt->debug.breakpoints, found); JS_FreeAtom(ctx, found->filename); js_free(ctx, found); }
    return JS_UNDEFINED;
}

static JSValue tjs_debug_clear_breakpoints(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "debug.clearBreakpoints"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");
    TJSBreakpoint *bp, *tmp;
    HASH_ITER(hh, trt->debug.breakpoints, bp, tmp) {
        HASH_DEL(trt->debug.breakpoints, bp);
        JS_FreeAtom(ctx, bp->filename);
        js_free(ctx, bp);
    }
    return JS_UNDEFINED;
}

static JSValue tjs_debug_get_stack_depth(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "debug.getStackDepth"), (void)0);
    return JS_NewInt32(ctx, JS_GetStackDepth(ctx));
}

static JSValue tjs_debug_get_context_id(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "debug.getContextId"), (void)0);
    uint64_t context_id = argc && !JS_IsUndefined(argv[0])
        ? JS_GetGlobalObjectContextID(JS_GetRuntime(ctx), argv[0]) : JS_GetContextID(ctx);
    if (!context_id) return JS_ThrowTypeError(ctx, "expected a live context global object");
    return JS_NewInt64(ctx, context_id);
}

static JSValue tjs_debug_get_context_ids(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "debug.getContextIds"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");
    JSValue arr = JS_NewArray(ctx);
    if (JS_IsException(arr)) return arr;
    size_t capacity = JS_GetContextIDs(trt->rt, NULL, 0);
    if (!capacity) return arr;
    if (capacity > UINT32_MAX || capacity > SIZE_MAX / sizeof(uint64_t)) {
        JS_FreeValue(ctx, arr);
        return JS_ThrowOutOfMemory(ctx);
    }
    uint64_t *ids = js_malloc(ctx, capacity * sizeof(*ids));
    if (!ids) {
        JS_FreeValue(ctx, arr);
        return JS_EXCEPTION;
    }
    size_t count = JS_GetContextIDs(trt->rt, ids, capacity);
    for (size_t index = 0; index < count && index < capacity; index++) {
        if (JS_DefinePropertyValueUint32(ctx, arr, (uint32_t)index,
                                         JS_NewInt64(ctx, ids[index]), JS_PROP_C_W_E) < 0) {
            JS_FreeValue(ctx, arr);
            js_free(ctx, ids);
            return JS_EXCEPTION;
        }
    }
    js_free(ctx, ids);
    return arr;
}

static int debug_frame_level(JSContext *ctx, JSValueConst value) {
    int32_t level;
    if (!JS_IsNumber(value) || JS_ToInt32(ctx, &level, value) < 0 || level < 0 ||
        !JS_IsStrictEqual(ctx, value, JS_NewInt32(ctx, level))) {
        JS_ThrowRangeError(ctx, "invalid stack frame level");
        return -1;
    }
    return level;
}

static JSContext *debug_frame_context(JSContext *ctx, int level) {
    JSContext *target = JS_GetStackFrameContext(ctx, level);
    if (!JS_GetContextID(target)) {
        JS_ThrowTypeError(ctx, "stack frame at level %i is not a live JS function", level);
        return NULL;
    }
    return target;
}

static JSValue tjs_debug_get_frame_info(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc == 0) return JS_ThrowTypeError(ctx, "getFrameInfo requires (level: number)");
    int level = debug_frame_level(ctx, argv[0]);
    if (level < 0) return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "debug.getFrameInfo"), (void)0);
    JSContext *frame_ctx = JS_GetStackFrameContext(ctx, level);
    if (!JS_GetContextID(frame_ctx)) return JS_NULL;
    JSFrameInfo frame = JS_GetStackFrame(ctx, level);
    if (frame.line_num == -1) {
        JS_FreeValue(ctx, frame.func);
        return JS_NULL;
    }
    JSValue info = JS_NewObject(ctx);
    if (JS_IsException(info)) {
        JS_FreeValue(ctx, frame.func);
        return JS_EXCEPTION;
    }
    if (JS_DefinePropertyValueStr(ctx, info, "func", frame.func, JS_PROP_C_W_E) < 0 ||
        JS_DefinePropertyValueStr(ctx, info, "line", JS_NewInt32(ctx, frame.line_num), JS_PROP_C_W_E) < 0 ||
        JS_DefinePropertyValueStr(ctx, info, "column", JS_NewInt32(ctx, frame.col_num), JS_PROP_C_W_E) < 0 ||
        JS_DefinePropertyValueStr(ctx, info, "contextId", JS_NewInt64(ctx, JS_GetContextID(frame_ctx)), JS_PROP_C_W_E) < 0 ||
        JS_DefinePropertyValueStr(ctx, info, "globalObject", JS_GetGlobalObject(frame_ctx), JS_PROP_CONFIGURABLE) < 0) {
        JS_FreeValue(ctx, info);
        return JS_EXCEPTION;
    }
    JSValue file = frame.func_path == JS_ATOM_NULL ? JS_NewString(ctx, "") : JS_AtomToString(ctx, frame.func_path);
    if (JS_IsException(file) || JS_DefinePropertyValueStr(ctx, info, "file", file, JS_PROP_C_W_E) < 0) {
        JS_FreeValue(ctx, info);
        return JS_EXCEPTION;
    }
    return info;
}

static JSValue tjs_debug_get_local_variables(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc == 0) return JS_ThrowTypeError(ctx, "getLocalVariables requires (level: number)");
    int level = debug_frame_level(ctx, argv[0]);
    if (level < 0) return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "debug.getLocalVariables"), (void)0);
    JSContext *frame_ctx = JS_GetStackFrameContext(ctx, level);
    if (!JS_GetContextID(frame_ctx)) return JS_NewArray(ctx);
    JSDebugLocalVar *vars = NULL;
    int count = 0;
    int rc = JS_GetLocalVariablesAtLevel(frame_ctx, level, &vars, &count);
    if (rc != 0) return JS_EXCEPTION;
    JSValue arr = JS_NewArray(ctx);
    if (JS_IsException(arr)) goto fail;
    for (int index = 0; index < count; index++) {
        const JSDebugLocalVar *local = &vars[index];
        JSValue obj = JS_NewObject(ctx);
        if (JS_IsException(obj)) goto fail;
        JSValue name = JS_NewString(ctx, local->name);
        if (JS_IsException(name) ||
            JS_DefinePropertyValue(ctx, obj, JS_ATOM_name, name, JS_PROP_C_W_E) < 0 ||
            JS_DefinePropertyValue(ctx, obj, JS_ATOM_value, JS_DupValue(ctx, local->value), JS_PROP_C_W_E) < 0 ||
            JS_DefinePropertyValueStr(ctx, obj, "isArg", JS_NewBool(ctx, local->is_arg), JS_PROP_C_W_E) < 0 ||
            JS_DefinePropertyValueStr(ctx, obj, "isClosure", JS_NewBool(ctx, local->is_closure), JS_PROP_C_W_E) < 0 ||
            JS_DefinePropertyValueStr(ctx, obj, "isUninitialized", JS_NewBool(ctx, local->is_uninitialized), JS_PROP_C_W_E) < 0 ||
            JS_DefinePropertyValueStr(ctx, obj, "scopeLevel", JS_NewInt32(ctx, local->scope_level), JS_PROP_C_W_E) < 0) {
            JS_FreeValue(ctx, obj);
            goto fail;
        }
        if (JS_DefinePropertyValueUint32(ctx, arr, index, obj, JS_PROP_C_W_E) < 0) goto fail;
    }
    JS_FreeLocalVariables(frame_ctx, vars, count);
    return arr;
fail:
    JS_FreeValue(ctx, arr);
    JS_FreeLocalVariables(frame_ctx, vars, count);
    return JS_EXCEPTION;
}

static JSValue tjs_debug_set_variable(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 3) return JS_ThrowTypeError(ctx, "setVariable requires (level, name, value[, scopeNumber])");
    int level = debug_frame_level(ctx, argv[0]);
    if (level < 0) return JS_EXCEPTION;
    if (!JS_IsString(argv[1])) return JS_ThrowTypeError(ctx, "name must be a string");
    int32_t scopeNumber = -1;
    if (argc >= 4 && !JS_IsUndefined(argv[3])) {
        if (!JS_IsNumber(argv[3]) || JS_ToInt32(ctx, &scopeNumber, argv[3]) < 0 ||
            scopeNumber < -1 || scopeNumber > 2 || !JS_IsStrictEqual(ctx, argv[3], JS_NewInt32(ctx, scopeNumber)))
            return JS_ThrowRangeError(ctx, "invalid scope number");
    }
    size_t name_len;
    const char *name = JS_ToCStringLen(ctx, &name_len, argv[1]);
    if (!name) return JS_EXCEPTION;
    if (memchr(name, 0, name_len)) {
        JS_FreeCString(ctx, name);
        return JS_ThrowTypeError(ctx, "invalid variable name");
    }
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "debug.setVariable"), JS_FreeCString(ctx, name));
    JSContext *frame_ctx = debug_frame_context(ctx, level);
    if (!frame_ctx) {
        JS_FreeCString(ctx, name);
        return JS_EXCEPTION;
    }
    if (scopeNumber == 2) {
        /* CDP global scope — set property on the global object. */
        JSValue global = JS_GetGlobalObject(frame_ctx);
        int ret = JS_SetPropertyStr(frame_ctx, global, name, JS_DupValue(ctx, argv[2]));
        JS_FreeValue(frame_ctx, global);
        JS_FreeCString(ctx, name);
        if (ret < 0) return JS_EXCEPTION;
        return JS_UNDEFINED;
    }
    int ret = JS_SetVariableAtLevel(frame_ctx, level, name, JS_DupValue(ctx, argv[2]), scopeNumber);
    JS_FreeCString(ctx, name);
    if (ret < 0) {
        if (ret == -1) return JS_ThrowTypeError(ctx, "variable not found");
        if (ret == -2) return JS_ThrowTypeError(ctx, "cannot set const binding");
        return JS_EXCEPTION;
    }
    return JS_UNDEFINED;
}

static JSValue tjs_debug_eval_in_frame(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2) return JS_ThrowTypeError(ctx, "evalInFrame requires (level, expr)");
    int level = debug_frame_level(ctx, argv[0]);
    if (level < 0) return JS_EXCEPTION;
    size_t len;
    const char *expr = JS_ToCStringLen(ctx, &len, argv[1]);
    if (!expr) return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.evalInFrame"), JS_FreeCString(ctx, expr));
    JSContext *frame_ctx = debug_frame_context(ctx, level);
    JSValue ret = frame_ctx ? JS_EvalInStackFrame(frame_ctx, level, expr, len, "<eval>") : JS_EXCEPTION;
    JS_FreeCString(ctx, expr);
    return ret;
}

static JSContext *debug_lookup_context(JSContext *ctx, JSValueConst value) {
    uint64_t context_id;
    if (!JS_IsNumber(value)) {
        JS_ThrowTypeError(ctx, "contextId must be a number");
        return NULL;
    }
    if (JS_ToIndex(ctx, &context_id, value)) return NULL;
    if (!context_id || !JS_IsStrictEqual(ctx, value, JS_NewInt64(ctx, context_id))) {
        JS_ThrowRangeError(ctx, "contextId must be a positive safe integer");
        return NULL;
    }
    JSContext *target = JS_GetContextByID(JS_GetRuntime(ctx), context_id);
    if (!target) JS_ThrowTypeError(ctx, "unknown native context: %" PRIu64, context_id);
    return target;
}

static JSValue tjs_debug_get_global_lex_var(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (!argc) return JS_ThrowTypeError(ctx, "getGlobalLexVar requires a contextId");
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "debug.getGlobalLexVar"), (void)0);
    JSContext *target = debug_lookup_context(ctx, argv[0]);
    return target ? JS_GetGlobalLexicalVariables(target) : JS_EXCEPTION;
}

static JSValue tjs_debug_run_compiled(JSContext *ctx, JSValueConst this_val, int argc,
                                       JSValueConst *argv, int magic, JSValueConst *data) {
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.compileInContext"), (void)0);
    JSContext *target = debug_lookup_context(ctx, data[0]);
    if (!target) return JS_EXCEPTION;
    JS_DupContext(target);
    JSValue result = JS_EvalFunction(target, JS_DupValue(ctx, data[1]));
    JS_FreeContext(target);
    return result;
}

static JSValue tjs_debug_eval_in_context(JSContext *ctx, JSValue this_val, int argc, JSValue *argv, int flags) {
    if (argc < 2) return JS_ThrowTypeError(ctx, "expected (contextId, expression[, filename])");
    if (!JS_IsString(argv[1])) return JS_ThrowTypeError(ctx, "expression must be a string");
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE,
                                 flags ? "debug.compileInContext" : "debug.evalInContext"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");

    size_t expression_len;
    const char *expression = JS_ToCStringLen(ctx, &expression_len, argv[1]);
    if (!expression) return JS_EXCEPTION;
    const char *filename = "<inspector>";
    if (argc >= 3 && JS_IsString(argv[2])) {
        filename = JS_ToCString(ctx, argv[2]);
        if (!filename) {
            JS_FreeCString(ctx, expression);
            return JS_EXCEPTION;
        }
    }
    JSContext *target = debug_lookup_context(ctx, argv[0]);
    JSValue result = JS_EXCEPTION;
    if (target) {
        JS_DupContext(target);
        result = JS_Eval(target, expression, expression_len, filename, JS_EVAL_TYPE_GLOBAL | flags);
        JS_FreeContext(target);
    }
    if (argc >= 3 && JS_IsString(argv[2])) JS_FreeCString(ctx, filename);
    JS_FreeCString(ctx, expression);
    if (flags && !JS_IsException(result)) {
        JSValue data[] = { argv[0], result };
        JSValue run = JS_NewCFunctionData(ctx, tjs_debug_run_compiled, 0, 0, countof(data), data);
        JS_FreeValue(ctx, result);
        return run;
    }
    return result;
}

static JSValue tjs_debug_parse_in_context(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2) return JS_ThrowTypeError(ctx, "parseInContext requires (contextId, json)");
    if (!JS_IsString(argv[1])) return JS_ThrowTypeError(ctx, "json must be a string");
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.parseInContext"), (void)0);
    size_t length;
    const char *json = JS_ToCStringLen(ctx, &length, argv[1]);
    if (!json) return JS_EXCEPTION;
    JSContext *target = debug_lookup_context(ctx, argv[0]);
    JSValue result = JS_EXCEPTION;
    if (target) {
        JS_DupContext(target);
        result = JS_ParseJSON(target, json, length, "<inspector argument>");
        JS_FreeContext(target);
    }
    JS_FreeCString(ctx, json);
    return result;
}

static JSValue tjs_debug_set_exception_breakpoint(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc == 0) return JS_ThrowTypeError(ctx, "setExceptionBreakpoint requires (mode: number | boolean)");
    uint32_t mode = TJS_DEBUG_EXCEPTION_NONE;
    if (tjs__debug_exception_mode_from_arg(ctx, argv[0], &mode))
        return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.setExceptionBreakpoint"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");
    trt->debug.exception_break_mode = (int)mode;
    return JS_UNDEFINED;
}

static JSValue tjs_debug_set_step_mode(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc == 0) return JS_ThrowTypeError(ctx, "step requires (mode: number)");
    int32_t mode;
    if (JS_ToInt32(ctx, &mode, argv[0])) return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.step"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");
    trt->debug.step_mode  = (int)mode;
    trt->debug.step_depth = tjs__debug_current_pause_depth(trt, ctx);
    return JS_UNDEFINED;
}

/* ---- DebugChannel JS object (main-thread handle) ------------------------- */

static JSClassID tjs_dc_main_class_id;

#ifdef _WIN32
static HANDLE tjs_dc_active_stop_event = NULL;

static BOOL WINAPI tjs_dc_ctrl_handler(DWORD type) {
    (void)type;
    if (tjs_dc_active_stop_event)
        SetEvent(tjs_dc_active_stop_event);
    return true;  /* handled -- don't let Windows terminate us */
}
#endif

typedef struct {
    DebugControlBlock *cb;
#ifdef _WIN32
    HANDLE stop_event;   /* manual-reset; SetEvent from dc.stop() wakes waitRequest */
#endif
} TJSDCMain;

static void tjs_dc_main_finalizer(JSRuntime *rt, JSValue val) {
    TJSDCMain *h = JS_GetOpaque(val, tjs_dc_main_class_id);
    if (h) {
#ifdef _WIN32
        if (h->stop_event) CloseHandle(h->stop_event);
#endif
        /* GC'd without stop(): must not leave trt->debug.channel dangling. */
        if (h->cb) {
            TJSRuntime *trt = JS_GetRuntimeOpaque(rt);
            if (trt && trt->debug.channel == h->cb) trt->debug.channel = NULL;
        }
        dcb_decref(h->cb);
        tjs__free(h);
    }
}

static JSClassDef tjs_dc_main_class = { "DebugChannel", .finalizer = tjs_dc_main_finalizer };

/* Fetch the main-thread handle; throws (and returns NULL) when `this` is not
 * a DebugChannel or the channel was already stopped. */
static TJSDCMain *tjs_dc_main_get(JSContext *ctx, JSValueConst this_val) {
    TJSDCMain *h = JS_GetOpaque2(ctx, this_val, tjs_dc_main_class_id);
    if (!h) return NULL;
    if (!h->cb) {
        JS_ThrowTypeError(ctx, "debug channel is closed");
        return NULL;
    }
    return h;
}

/* dc.notify(evType, payload) →main ←?worker; payload serialized with JS_WriteObject (true if enqueued) */
static JSValue tjs_dc_main_notify(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCMain *h = tjs_dc_main_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    if (argc < 2) return JS_ThrowTypeError(ctx, "missing arguments");
    int32_t ev_type;
    if (JS_ToInt32(ctx, &ev_type, argv[0])) return JS_EXCEPTION;
    size_t len;
    uint8_t *buf = dc_write(ctx, argv[1], &len);
    if (!buf) return JS_EXCEPTION;
    if (len > UINT32_MAX) { js_free(ctx, buf); return JS_ThrowRangeError(ctx, "debug channel payload is too large"); }
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.notify"), js_free(ctx, buf));
    h = tjs_dc_main_get(ctx, this_val);
    if (!h) { js_free(ctx, buf); return JS_EXCEPTION; }
    bool ok = ring_push(&h->cb->to_worker, (uint32_t)ev_type, 0, buf, (uint32_t)len);
    js_free(ctx, buf);
    if (ok) tjs_sem_post(&h->cb->worker_sem);
    return JS_NewBool(ctx, ok);
}

static JSValue tjs_dc_main_wait_request(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCMain *h = tjs_dc_main_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    TJS_CAPABILITY_REVALIDATE(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_READ | TJS_CAP_IO_WATCH, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.waitRequest"), (void)0, do { h = tjs_dc_main_get(ctx, this_val); if (!h) return JS_EXCEPTION; } while (0));
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    DebugControlBlock *cb = h->cb;
    for (;;) {
        RingMsg m;
        if (ring_pop(&cb->to_main, &m)) {
            tjs_sem_trywait(&cb->main_sem);          /* keep sem ~ queue length */
            if (dcb_apply_control(ctx, trt, &m)) {   /* breakpoint/step set while paused */
                ring_msg_free(&m);
                continue;
            }
            JSValue obj;
            if (m.type == MSG_RESUME) {
                uint32_t off = 0;
                uint32_t step = payload_u32(m.data, m.len, &off);
                obj = JS_NewObject(ctx);
                JS_SetPropertyStr(ctx, obj, "kind", JS_NewInt32(ctx, MSG_REQ_RESUME));
                JS_SetPropertyStr(ctx, obj, "step", JS_NewUint32(ctx, step));
            } else {
                /* params is binary (NULs): offset-delimited, not terminated. */
                const char *method = (const char *)m.data;
                uint32_t poff = 0;
                while (poff < m.len && m.data[poff] != '\0') poff++;
                if (poff < m.len) poff++;   /* skip the method's NUL terminator */
                JSValue params = dc_read(ctx, m.data + poff, m.len - poff);
                if (JS_IsException(params)) { ring_msg_free(&m); return params; }
                obj = JS_NewObject(ctx);
                JS_SetPropertyStr(ctx, obj, "kind",   JS_NewInt32(ctx, MSG_REQ_INSPECT));
                JS_SetPropertyStr(ctx, obj, "id",     JS_NewUint32(ctx, m.id));
                JS_SetPropertyStr(ctx, obj, "method", JS_NewString(ctx, method));
                JS_SetPropertyStr(ctx, obj, "params", params);
            }
            ring_msg_free(&m);
            return obj;
        }
        /* WaitForMultipleObjects waits on both: dc.stop() wakes this thread. */
#ifdef _WIN32
        /* Register Ctrl+C handler: libuv signals need the event loop to dispatch,
         * but we're blocked here →go direct via SetConsoleCtrlHandler. */
        tjs_dc_active_stop_event = h->stop_event;
        SetConsoleCtrlHandler(tjs_dc_ctrl_handler, true);

        HANDLE wait_hdls[2] = { cb->main_sem, h->stop_event };
        DWORD wr = WaitForMultipleObjects(2, wait_hdls, false, INFINITE);

        SetConsoleCtrlHandler(tjs_dc_ctrl_handler, false);
        tjs_dc_active_stop_event = NULL;

        if (wr == WAIT_OBJECT_0 + 1 || !h->cb)
            return tjs_throw_errno_msg(ctx, UV_EAGAIN, "EAGAIN: debug channel stopped");
        if (wr == WAIT_OBJECT_0)
            tjs_sem_trywait(&cb->main_sem);  /* keep sem count in sync */
#else
        tjs_sem_wait(&cb->main_sem);
        if (!h->cb)
            return tjs_throw_errno_msg(ctx, UV_EAGAIN, "EAGAIN: debug channel stopped");
#endif
    }
}

/* dc.reply(id, result) →main ←?worker; result serialized with JS_WriteObject */
static JSValue tjs_dc_main_reply(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCMain *h = tjs_dc_main_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    if (argc < 2) return JS_ThrowTypeError(ctx, "missing arguments");
    int32_t id;
    if (JS_ToInt32(ctx, &id, argv[0])) return JS_EXCEPTION;
    size_t len;
    uint8_t *buf = dc_write(ctx, argv[1], &len);
    if (!buf) return JS_EXCEPTION;
    if (len > UINT32_MAX) { js_free(ctx, buf); return JS_ThrowRangeError(ctx, "debug channel payload is too large"); }
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.reply"), js_free(ctx, buf));
    h = tjs_dc_main_get(ctx, this_val);
    if (!h) { js_free(ctx, buf); return JS_EXCEPTION; }
    bool ok = ring_push(&h->cb->to_worker, MSG_REPLY, (uint32_t)id, buf, (uint32_t)len);
    js_free(ctx, buf);
    if (ok) tjs_sem_post(&h->cb->worker_sem);
    return JS_NewBool(ctx, ok);
}

/* dc.stop() →detach weak pointer (if ours), wake blocked waitRequest, release refcount */
static JSValue tjs_dc_main_stop(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCMain *h = JS_GetOpaque(this_val, tjs_dc_main_class_id);
    if (!h || !h->cb) return JS_UNDEFINED;
    DebugControlBlock *cb = h->cb;
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (trt->debug.channel == cb) trt->debug.channel = NULL;
    h->cb = NULL;                     /* signal waitRequest to exit */
#ifdef _WIN32
    SetEvent(h->stop_event);          /* wake WaitForMultipleObjects in waitRequest */
#else
    tjs_sem_post(&cb->main_sem);      /* wake sem_wait in waitRequest */
#endif
    dcb_decref(cb);
    return JS_UNDEFINED;
}

static const JSCFunctionListEntry tjs_dc_main_proto_funcs[] = {
    TJS_CFUNC_DEF("notify",      2, tjs_dc_main_notify),
    TJS_CFUNC_DEF("waitRequest", 0, tjs_dc_main_wait_request),
    TJS_CFUNC_DEF("reply",       2, tjs_dc_main_reply),
    TJS_CFUNC_DEF("stop",        0, tjs_dc_main_stop),
};

/* ---- createDebugChannel() ------------------------------------------------ */
// Note: We should never bind the memory in ctx, which should be transferred and not stay in current ctx.
static JSValue tjs_debug_create_channel(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.createDebugChannel"), (void)0);
    TJSRuntime *trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");

    /* Old channel (if any) stays owned by its existing handles; just drop the
     * weak pointer so the trace hook starts using the new one. */
    trt->debug.channel = NULL;

    DebugControlBlock *cb = dcb_alloc();
    if (!cb) return JS_ThrowOutOfMemory(ctx);

    /* Build main-thread handle object (owns one of the two baked-in refs). */
    JSValue proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, proto, tjs_dc_main_proto_funcs, countof(tjs_dc_main_proto_funcs));

    TJSDCMain *h = tjs__malloc(sizeof(TJSDCMain));
    if (!h) {
        dcb_decref(cb); dcb_decref(cb);
        JS_FreeValue(ctx, proto);
        return JS_ThrowOutOfMemory(ctx);
    }
    h->cb = cb;
#ifdef _WIN32
    h->stop_event = CreateEventW(NULL, true /* manual-reset */, false /* initial */, NULL);
#endif

    JSValue handle_obj = JS_NewObjectClass(ctx, tjs_dc_main_class_id);
    if (JS_IsException(handle_obj)) { 
        tjs__free(h); dcb_decref(cb); dcb_decref(cb);
        JS_FreeValue(ctx, proto);
        return handle_obj;
    }

    JS_SetOpaque(handle_obj, h);
    JS_SetPrototype(ctx, handle_obj, proto);
    JS_FreeValue(ctx, proto);

    /* Publish the weak pointer used by the trace hook. */
    trt->debug.channel = cb;

    /* Pass the control block by POINTER VALUE (8 bytes) →never by embedding the struct.  */
    void *cbptr = cb;
    JSValue ab = JS_NewArrayBufferCopy(ctx, (const uint8_t *)&cbptr, sizeof cbptr);
    JSValue result = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, result, "handle", ab);
    JS_SetPropertyStr(ctx, result, "dc",     handle_obj);
    return result;
}

/* ---- DebugChannel JS object (worker-thread handle) ----------------------- */

static JSClassID tjs_dc_worker_class_id;

typedef struct {
    DebugControlBlock *cb;
} TJSDCWorker;

static void tjs_dc_worker_finalizer(JSRuntime *rt, JSValue val) {
    TJSDCWorker *h = JS_GetOpaque(val, tjs_dc_worker_class_id);
    if (h) {
        dcb_decref(h->cb);
        js_free_rt(rt, h);
    }
}

static JSClassDef tjs_dc_worker_class = { "DebugChannelWorker", .finalizer = tjs_dc_worker_finalizer };

static bool dc_push_control(DebugControlBlock *cb, uint32_t type, uint32_t id,
                             const uint8_t *payload, uint32_t len) {
    bool ok = ring_push(&cb->to_main, type, id, (uint8_t *)payload, len);
    if (ok) tjs_sem_post(&cb->main_sem);
    return ok;
}

/* Fetch the worker handle; throws (and returns NULL) when `this` is not a
 * DebugChannelWorker or the channel was already stopped. */
static TJSDCWorker *tjs_dc_worker_get(JSContext *ctx, JSValueConst this_val) {
    TJSDCWorker *h = JS_GetOpaque2(ctx, this_val, tjs_dc_worker_class_id);
    if (!h) return NULL;
    if (!h->cb) {
        JS_ThrowTypeError(ctx, "debug channel is closed");
        return NULL;
    }
    return h;
}

static JSValue tjs_dc_worker_interrupt(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    TJS_CAPABILITY_REVALIDATE(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.interrupt"), (void)0, do { h = tjs_dc_worker_get(ctx, this_val); if (!h) return JS_EXCEPTION; } while (0));
    atomic_store(&h->cb->interrupt, 1u);
    return JS_UNDEFINED;
}

static JSValue tjs_dc_worker_state(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    TJS_CAPABILITY_REVALIDATE(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.state"), (void)0, do { h = tjs_dc_worker_get(ctx, this_val); if (!h) return JS_EXCEPTION; } while (0));
    return JS_NewInt32(ctx, (int)atomic_load(&h->cb->state));
}

static JSValue tjs_dc_worker_add_breakpoint(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    if (argc < 2) return JS_ThrowTypeError(ctx, "missing arguments");
    const char *file = JS_ToCString(ctx, argv[0]);
    if (!file) return JS_EXCEPTION;
    uint32_t line = 0, col = (uint32_t)-1;
    if (JS_ToUint32(ctx, &line, argv[1])) { JS_FreeCString(ctx, file); return JS_EXCEPTION; }
    if (argc >= 3 && JS_IsNumber(argv[2]) && JS_ToUint32(ctx, &col, argv[2])) { JS_FreeCString(ctx, file); return JS_EXCEPTION; }
    size_t flen = strlen(file) + 1;
    if (flen > UINT32_MAX - 8) { JS_FreeCString(ctx, file); return JS_ThrowRangeError(ctx, "debug channel payload is too large"); }
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.addBreakpoint"), JS_FreeCString(ctx, file));
    h = tjs_dc_worker_get(ctx, this_val);
    if (!h) { JS_FreeCString(ctx, file); return JS_EXCEPTION; }
    uint32_t plen = (uint32_t)(flen + 8);
    uint8_t *buf = malloc(plen);
    if (!buf) { JS_FreeCString(ctx, file); return JS_ThrowOutOfMemory(ctx); }
    memcpy(buf, file, flen);
    memcpy(buf + flen, &line, 4);
    memcpy(buf + flen + 4, &col, 4);
    JS_FreeCString(ctx, file);
    bool ok = dc_push_control(h->cb, MSG_ADD_BP, 0, buf, plen);
    free(buf);
    if (!ok) return JS_ThrowTypeError(ctx, "debug channel full");
    return JS_UNDEFINED;
}

static JSValue tjs_dc_worker_remove_breakpoint(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    if (argc < 2) return JS_ThrowTypeError(ctx, "missing arguments");
    const char *file = JS_ToCString(ctx, argv[0]);
    if (!file) return JS_EXCEPTION;
    uint32_t line = 0;
    if (JS_ToUint32(ctx, &line, argv[1])) { JS_FreeCString(ctx, file); return JS_EXCEPTION; }
    size_t flen = strlen(file) + 1;
    if (flen > UINT32_MAX - 4) { JS_FreeCString(ctx, file); return JS_ThrowRangeError(ctx, "debug channel payload is too large"); }
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.removeBreakpoint"), JS_FreeCString(ctx, file));
    h = tjs_dc_worker_get(ctx, this_val);
    if (!h) { JS_FreeCString(ctx, file); return JS_EXCEPTION; }
    uint32_t plen = (uint32_t)(flen + 4);
    uint8_t *buf = malloc(plen);
    if (!buf) { JS_FreeCString(ctx, file); return JS_ThrowOutOfMemory(ctx); }
    memcpy(buf, file, flen);
    memcpy(buf + flen, &line, 4);
    JS_FreeCString(ctx, file);
    bool ok = dc_push_control(h->cb, MSG_REMOVE_BP, 0, buf, plen);
    free(buf);
    if (!ok) return JS_ThrowTypeError(ctx, "debug channel full");
    return JS_UNDEFINED;
}

static JSValue tjs_dc_worker_clear_breakpoints(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    TJS_CAPABILITY_REVALIDATE(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.clearBreakpoints"), (void)0, do { h = tjs_dc_worker_get(ctx, this_val); if (!h) return JS_EXCEPTION; } while (0));
    if (!dc_push_control(h->cb, MSG_CLEAR_BP, 0, NULL, 0))
        return JS_ThrowTypeError(ctx, "debug channel full");
    return JS_UNDEFINED;
}

static JSValue tjs_dc_worker_set_exception_bp(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    if (argc == 0) return JS_ThrowTypeError(ctx, "missing arguments");
    uint32_t mode = TJS_DEBUG_EXCEPTION_NONE;
    if (tjs__debug_exception_mode_from_arg(ctx, argv[0], &mode))
        return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.setExceptionBreakpoint"), (void)0);
    h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    if (!dc_push_control(h->cb, MSG_SET_EXC_BP, 0, (const uint8_t *)&mode, 4))
        return JS_ThrowTypeError(ctx, "debug channel full");
    return JS_UNDEFINED;
}

static JSValue tjs_dc_worker_set_step(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    if (argc == 0) return JS_ThrowTypeError(ctx, "missing arguments");
    uint32_t mode = 0;
    if (JS_ToUint32(ctx, &mode, argv[0])) return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.setStep"), (void)0);
    h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    if (!dc_push_control(h->cb, MSG_SET_STEP, 0, (const uint8_t *)&mode, 4))
        return JS_ThrowTypeError(ctx, "debug channel full");
    return JS_UNDEFINED;
}

static JSValue tjs_dc_worker_set_breakpoints_active(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    if (argc == 0) return JS_ThrowTypeError(ctx, "missing arguments");
    int active_value = JS_ToBool(ctx, argv[0]);
    if (active_value < 0) return JS_EXCEPTION;
    h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    uint32_t active = active_value ? 1 : 0;
    TJS_CAPABILITY_REVALIDATE(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.setBreakpointsActive"), (void)0, do { h = tjs_dc_worker_get(ctx, this_val); if (!h) return JS_EXCEPTION; } while (0));
    if (!dc_push_control(h->cb, MSG_SET_BP_ACTIVE, 0, (const uint8_t *)&active, 4))
        return JS_ThrowTypeError(ctx, "debug channel full");
    return JS_UNDEFINED;
}

/* dc.send(id, method, params) →inspect request: worker ←?main; params serialized with JS_WriteObject */
static JSValue tjs_dc_worker_send(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    if (argc < 3) return JS_ThrowTypeError(ctx, "missing arguments");
    uint32_t id = 0;
    if (JS_ToUint32(ctx, &id, argv[0])) return JS_EXCEPTION;
    const char *method = JS_ToCString(ctx, argv[1]);
    if (!method) return JS_EXCEPTION;
    size_t params_len;
    uint8_t *params = dc_write(ctx, argv[2], &params_len);
    if (!params) { JS_FreeCString(ctx, method); return JS_EXCEPTION; }
    /* carrier: method '\0' + JS_WriteObject(params) bytes (binary, may hold NULs) */
    size_t mlen = strlen(method) + 1;
    if (mlen > UINT32_MAX || params_len > UINT32_MAX - mlen) { JS_FreeCString(ctx, method); js_free(ctx, params); return JS_ThrowRangeError(ctx, "debug channel payload is too large"); }
    uint32_t plen = (uint32_t)(mlen + params_len);
    uint8_t *buf = malloc(plen);
    if (!buf) { JS_FreeCString(ctx, method); js_free(ctx, params); return JS_ThrowOutOfMemory(ctx); }
    memcpy(buf, method, mlen);
    memcpy(buf + mlen, params, params_len);
    JS_FreeCString(ctx, method);
    js_free(ctx, params);
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.send"), free(buf));
    h = tjs_dc_worker_get(ctx, this_val);
    if (!h) { free(buf); return JS_EXCEPTION; }
    bool ok = ring_push(&h->cb->to_main, MSG_INSPECT, id, buf, plen);
    free(buf);
    if (ok) tjs_sem_post(&h->cb->main_sem);
    return JS_NewBool(ctx, ok);
}

/* dc.recv() ←?{ kind, type, id, payload? } | null →non-blocking */
static JSValue tjs_dc_worker_recv(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    TJS_CAPABILITY_REVALIDATE(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.recv"), (void)0, do { h = tjs_dc_worker_get(ctx, this_val); if (!h) return JS_EXCEPTION; } while (0));
    RingMsg m;
    if (!ring_pop(&h->cb->to_worker, &m)) return JS_NULL;
    tjs_sem_trywait(&h->cb->worker_sem);   /* keep sem ~ queue length */
    int kind = (m.type == MSG_REPLY) ? MSG_RES_REPLY : MSG_RES_EVENT;
    JSValue payload = dc_read(ctx, m.data, m.len);
    if (JS_IsException(payload)) { ring_msg_free(&m); return payload; }
    JSValue obj = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, obj, "kind",    JS_NewInt32(ctx, kind));
    JS_SetPropertyStr(ctx, obj, "type",    JS_NewInt32(ctx, (int)m.type));
    JS_SetPropertyStr(ctx, obj, "id",      JS_NewUint32(ctx, m.id));
    JS_SetPropertyStr(ctx, obj, "payload", payload);
    ring_msg_free(&m);
    return obj;
}

/* dc.waitRecv(timeoutMs) ←?boolean →timed-wait on worker_sem */
static JSValue tjs_dc_worker_wait_recv(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    uint32_t ms = 1;
    if (argc > 0 && JS_ToUint32(ctx, &ms, argv[0])) return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_WATCH, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.waitRecv"), (void)0);
    h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    int ret = tjs_sem_timedwait(&h->cb->worker_sem, ms);
    return JS_NewBool(ctx, ret == 0);
}

/* dc.resume(step) →push MSG_RESUME into to_main + post main_sem */
static JSValue tjs_dc_worker_resume(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    uint32_t step = 0;
    if (argc > 0 && JS_ToUint32(ctx, &step, argv[0])) return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.channel.resume"), (void)0);
    h = tjs_dc_worker_get(ctx, this_val);
    if (!h) return JS_EXCEPTION;
    bool ok = ring_push(&h->cb->to_main, MSG_RESUME, 0, (uint8_t *)&step, 4);
    if (ok) tjs_sem_post(&h->cb->main_sem);
    return JS_NewBool(ctx, ok);
}

/* dc.stop() →release worker's refcount */
static JSValue tjs_dc_worker_stop(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDCWorker *h = JS_GetOpaque(this_val, tjs_dc_worker_class_id);
    if (!h || !h->cb) return JS_UNDEFINED;
    dcb_decref(h->cb);
    h->cb = NULL;
    return JS_UNDEFINED;
}

static const JSCFunctionListEntry tjs_dc_worker_proto_funcs[] = {
    TJS_CFUNC_DEF("interrupt",              0, tjs_dc_worker_interrupt),
    TJS_CFUNC_DEF("state",                  0, tjs_dc_worker_state),
    TJS_CFUNC_DEF("addBreakpoint",          3, tjs_dc_worker_add_breakpoint),
    TJS_CFUNC_DEF("removeBreakpoint",       2, tjs_dc_worker_remove_breakpoint),
    TJS_CFUNC_DEF("clearBreakpoints",       0, tjs_dc_worker_clear_breakpoints),
    TJS_CFUNC_DEF("setBreakpointsActive",   1, tjs_dc_worker_set_breakpoints_active),
    TJS_CFUNC_DEF("setExceptionBreakpoint", 1, tjs_dc_worker_set_exception_bp),
    TJS_CFUNC_DEF("setStep",                1, tjs_dc_worker_set_step),
    TJS_CFUNC_DEF("send",                   3, tjs_dc_worker_send),
    TJS_CFUNC_DEF("recv",                   0, tjs_dc_worker_recv),
    TJS_CFUNC_DEF("waitRecv",               1, tjs_dc_worker_wait_recv),
    TJS_CFUNC_DEF("resume",                 1, tjs_dc_worker_resume),
    TJS_CFUNC_DEF("stop",                   0, tjs_dc_worker_stop),
};

/* ---- getDebugChannel(handle: ArrayBuffer) -------------------------------- */

static JSValue tjs_debug_get_channel(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc == 0) return JS_ThrowTypeError(ctx, "getDebugChannel requires an ArrayBuffer");
    size_t byte_len;
    uint8_t *data = (uint8_t *)JS_GetArrayBuffer(ctx, &byte_len, argv[0]);
    if (!data || byte_len != sizeof(void *))
        return JS_ThrowTypeError(ctx, "invalid handle ArrayBuffer (expected an 8-byte channel pointer)");
    DebugControlBlock *cb;
    memcpy(&cb, data, sizeof cb);   /* read the shared control-block pointer */
    if (!cb)
        return JS_ThrowTypeError(ctx, "null debug channel pointer");
    TJS_CAPABILITY_REVALIDATE(tjs__capability(ctx, TJS_CAP_DEBUG | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "debug.getDebugChannel"), (void)0, do { data = (uint8_t *)JS_GetArrayBuffer(ctx, &byte_len, argv[0]); if (!data || byte_len != sizeof(void *)) return JS_ThrowTypeError(ctx, "invalid handle ArrayBuffer (expected an 8-byte channel pointer)"); memcpy(&cb, data, sizeof cb); if (!cb) return JS_ThrowTypeError(ctx, "null debug channel pointer"); } while (0));

    /* Worker claims the 2nd baked-in ref (count started at 2): no increment. */

    JSValue proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, proto, tjs_dc_worker_proto_funcs, countof(tjs_dc_worker_proto_funcs));

    TJSDCWorker *h = js_mallocz(ctx, sizeof(TJSDCWorker));
    if (!h) { JS_FreeValue(ctx, proto); return JS_ThrowOutOfMemory(ctx); }
    h->cb = cb;

    JSValue obj = JS_NewObjectClass(ctx, tjs_dc_worker_class_id);
    if (JS_IsException(obj)) { js_free(ctx, h); JS_FreeValue(ctx, proto); return obj; }
    JS_SetOpaque(obj, h);
    JS_SetPrototype(ctx, obj, proto);
    JS_FreeValue(ctx, proto);
    /* Zero the handle bytes so a second claim can't retake the baked-in ref. */
    data = (uint8_t *)JS_GetArrayBuffer(ctx, &byte_len, argv[0]);
    if (data && byte_len == sizeof(void *)) memset(data, 0, byte_len);
    return obj;
}

/* ---- Module export table ------------------------------------------------- */

static const JSCFunctionListEntry tjs_debug_funcs[] = {
    TJS_CFUNC_DEF("start",                  1, tjs_debug_start),
    TJS_CFUNC_DEF("stop",                   0, tjs_debug_stop),
    TJS_CFUNC_DEF("addBreakpoint",          3, tjs_debug_add_breakpoint),
    TJS_CFUNC_DEF("removeBreakpoint",       2, tjs_debug_remove_breakpoint),
    TJS_CFUNC_DEF("clearBreakpoints",       0, tjs_debug_clear_breakpoints),
    TJS_CFUNC_DEF("getStackDepth",          0, tjs_debug_get_stack_depth),
    TJS_CFUNC_DEF("getContextId",           1, tjs_debug_get_context_id),
    TJS_CFUNC_DEF("getContextIds",          0, tjs_debug_get_context_ids),
    TJS_CFUNC_DEF("drainScripts",           0, tjs_debug_drain_scripts),
    TJS_CFUNC_DEF("getGlobalLexVar",        1, tjs_debug_get_global_lex_var),
    TJS_CFUNC_DEF("getFrameInfo",           1, tjs_debug_get_frame_info),
    TJS_CFUNC_DEF("getLocalVariables",      1, tjs_debug_get_local_variables),
    TJS_CFUNC_DEF("setVariable",            4, tjs_debug_set_variable),
    TJS_CFUNC_DEF("evalInFrame",            2, tjs_debug_eval_in_frame),
    TJS_CFUNC_MAGIC_DEF("evalInContext",    3, tjs_debug_eval_in_context, 0),
    TJS_CFUNC_MAGIC_DEF("compileInContext", 3, tjs_debug_eval_in_context, JS_EVAL_FLAG_COMPILE_ONLY),
    TJS_CFUNC_DEF("parseInContext",         2, tjs_debug_parse_in_context),
    TJS_CFUNC_DEF("installBinding",         3, tjs_debug_install_binding),
    TJS_CFUNC_DEF("removeBinding",          2, tjs_debug_remove_binding),
    TJS_CFUNC_DEF("setExceptionBreakpoint", 1, tjs_debug_set_exception_breakpoint),
    TJS_CFUNC_DEF("step",                   1, tjs_debug_set_step_mode),
    TJS_CFUNC_DEF("createDebugChannel",     0, tjs_debug_create_channel),
    TJS_CFUNC_DEF("getDebugChannel",        1, tjs_debug_get_channel),

    TJS_CONST2("BREAKPOINT",     TJS_DEBUG_BREAKPOINT),
    TJS_CONST2("EXCEPTION",      TJS_DEBUG_EXCEPTION),
    TJS_CONST2("DEBUGGER",       TJS_DEBUG_DEBUGGER),
    TJS_CONST2("STEP",           TJS_DEBUG_STEP),
    TJS_CONST2("INTERRUPT",      TJS_DEBUG_INTERRUPT),
    TJS_CONST2("EXCEPTION_NONE", TJS_DEBUG_EXCEPTION_NONE),
    TJS_CONST2("EXCEPTION_CAUGHT", TJS_DEBUG_EXCEPTION_CAUGHT),
    TJS_CONST2("EXCEPTION_UNCAUGHT", TJS_DEBUG_EXCEPTION_UNCAUGHT),
    TJS_CONST2("EXCEPTION_ALL",  TJS_DEBUG_EXCEPTION_ALL),
    TJS_CONST2("DEBUGGER_STMT",  JS_DEBUG_TRACE_DEBUGGER_STMT),
    TJS_CONST2("STEP_NONE",      0),
    TJS_CONST2("STEP_INTO",      1),
    TJS_CONST2("STEP_OVER",      2),
    TJS_CONST2("STEP_OUT",       3),
    TJS_CONST2("STATE_IDLE",     DCB_STATE_IDLE),
    TJS_CONST2("STATE_RUNNING",  DCB_STATE_RUNNING),
    TJS_CONST2("STATE_PAUSED",   DCB_STATE_PAUSED),
    TJS_CONST2("EV_PAUSED",      MSG_EV_PAUSED),
    TJS_CONST2("EV_RESUMED",     MSG_EV_RESUMED),
    TJS_CONST2("REQ_INSPECT",    MSG_REQ_INSPECT),
    TJS_CONST2("REQ_RESUME",     MSG_REQ_RESUME),
    TJS_CONST2("RES_EVENT",      MSG_RES_EVENT),
    TJS_CONST2("RES_REPLY",      MSG_RES_REPLY),
};

void tjs__mod_debug_init(JSContext *ctx, JSValue ns) {
    JSRuntime* rt = JS_GetRuntime(ctx);

    /* Class IDs are shared; class definitions belong to this runtime. */
    if (JS_NewClassID(rt, &tjs_dc_main_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate DebugMain class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_dc_main_class_id) &&
        JS_NewClass(rt, tjs_dc_main_class_id, &tjs_dc_main_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register DebugMain class");
        return;
    }

    if (JS_NewClassID(rt, &tjs_dc_worker_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate DebugWorker class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_dc_worker_class_id) &&
        JS_NewClass(rt, tjs_dc_worker_class_id, &tjs_dc_worker_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register DebugWorker class");
        return;
    }

    JS_SetPropertyFunctionList(ctx, ns, tjs_debug_funcs, countof(tjs_debug_funcs));
}

#else
void tjs__debug_context_created(TJSRuntime *trt, JSContext *ctx) {
    (void)trt;
    (void)ctx;
}

void tjs__debug_clear_bindings(TJSRuntime *trt) {
    (void)trt;
}

void tjs__debug_clear_scripts(TJSRuntime *trt) {
    (void)trt;
}

void tjs__mod_debug_init(JSContext *ctx, JSValue ns) {
    (void)ctx; (void)ns;
}
#endif
