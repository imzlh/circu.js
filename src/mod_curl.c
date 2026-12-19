/*
 * txiki.js curl wrapper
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
#include "tjs.h"
#include "utils.h"
#include "mem.h"
#include "capability.h"

#include <curl/curl.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

/* Pool/socket-poll structs use tjs__malloc: shutdown frees them after the
 * JSContext is gone. Async IO runs on curl_multi; no uv_queue_work fallback. */

#pragma region Type Definitions

typedef struct TJSConnPool {
    CURLM *multi_handle;
    TJSRuntime *trt;
    TJSRuntimeCleanup *runtime_cleanup;
    uv_timer_t timer;
    uv_prepare_t prep;     /* one-shot "kick" so sync completions still drain */
    bool timer_initialized;
    bool prep_initialized;
    bool prep_active;

    JSContext *ctx;
    JSValue err_cb;

    struct list_head curls; /* live TJSCURL handles (TJSCURL.link) */

    int open_handles;       /* outstanding uv handles (timer, prep, socket polls) */
    int callback_depth;     /* JS calls currently running from libcurl callbacks */
    unsigned active_refs;
    bool teardown_active;   /* retains the pool across cascading JS finalizers */
    bool freeing;           /* finalizer ran; free the struct once open_handles == 0 */
} TJSConnPool;

typedef enum {
    TJS_CURL_IDLE,
    TJS_CURL_STARTING,
    TJS_CURL_ACTIVE,
    TJS_CURL_SYNC,
} TJSCURLState;

typedef struct {
    CURL *handle;
    JSValue self_obj;       /* keeps the JS wrapper alive while in-flight */
    JSValue pool_obj;
    TJSConnPool *pool;      /* NULL once detached by the pool teardown */
    struct list_head link;  /* node in pool->curls */
    JSContext *ctx;

    TJSPromise promise;
    TJSCURLState state;

    JSValue on_data;
    JSValue on_upload;
    bool stream_mode;

    /* Response data (raw bytes) */
    DynBuf response_body;
    DynBuf response_headers;

    /* Request-owned resources freed on reset()/finalize */
    struct curl_slist *request_headers;   /* CURLOPT_HTTPHEADER (setHeaders) */
    struct {
        CURLoption option;
        struct curl_slist *list;
    } *gen_slists;                         /* current slist per setOpt() option */
    size_t gen_slists_len;
    curl_mime *mime;                      /* setMimePost() */
    FILE *upload_fp;                      /* setUploadFile() */
    uint8_t *upload_data;                 /* setUploadData() copy */
    size_t upload_size;
    size_t upload_offset;

    JSValue share_obj;                    /* keeps a referenced Share alive */

    /* Callbacks */
    JSValue on_progress;
    JSValue on_header;
    JSValue on_headers_complete;  /* fired once with (status, headersString) when headers end */
    JSValue on_debug;

    /* Status / scratch */
    long response_code;
    char *request_url;
    long follow_redirects;
    uint64_t request_generation;
    char *effective_url;
    char error_buffer[CURL_ERROR_SIZE];
    bool in_callback;  /* true while inside a libcurl callback - prevent reentry */
    bool headers_complete_fired;  /* true after onHeadersComplete has been called */
    long header_status_code;  /* status line for the response block currently buffered */
    bool verbose;
    bool recv_paused;
    bool recv_pause_requested;
    bool send_paused;
} TJSCURL;

typedef struct {
    uv_poll_t poll;
    curl_socket_t sockfd;
    TJSConnPool *pool;
} TJSSocketPoll;

typedef struct {
    CURLSH *share;
} TJSShare;

#pragma endregion

#pragma region Forward Declarations

static JSClassID tjs_curl_class_id;
static JSClassID tjs_connpool_class_id;
static JSClassID tjs_share_class_id;

static void tjs_curl_finalizer(JSRuntime *rt, JSValue val);
static void tjs_curl_gc_mark(JSRuntime *rt, JSValueConst val, JS_MarkFunc *mark_func);
static JSClassDef tjs_curl_class = {
    "CURL",
    .finalizer = tjs_curl_finalizer,
    .gc_mark = tjs_curl_gc_mark
};

static void tjs_connpool_finalizer(JSRuntime *rt, JSValue val);
static void tjs_connpool_gc_mark(JSRuntime *rt, JSValueConst val, JS_MarkFunc *mark_func);
static JSClassDef tjs_connpool_class = {
    "ConnPool",
    .finalizer = tjs_connpool_finalizer,
    .gc_mark = tjs_connpool_gc_mark
};

static void tjs_share_finalizer(JSRuntime *rt, JSValue val);
static JSClassDef tjs_share_class = {
    "Share",
    .finalizer = tjs_share_finalizer,
};

static void kick_prep_once(TJSConnPool *pool);
static void check_multi_info(TJSConnPool *pool);
static void pool_maybe_free(TJSConnPool *pool);
static void timer_cb(uv_timer_t *handle);
static void curl_clear_request_resources(JSRuntime *rt, TJSCURL *curl);

static JSValue curl_take_self(TJSCURL *curl) {
    JSValue self = curl->self_obj;
    curl->self_obj = JS_UNDEFINED;
    return self;
}

static void curl_release_self(JSContext *ctx, TJSCURL *curl) {
    JS_FreeValue(ctx, curl_take_self(curl));
}

static void curl_detach_self(TJSCURL *curl) {
    curl->self_obj = JS_UNDEFINED;
}

/* libcurl rejects multi API calls made from inside its own callbacks. */
static void pool_enter_callback(TJSConnPool *pool) {
    if (pool) pool->callback_depth++;
}

static void pool_leave_callback(TJSConnPool *pool) {
    if (pool && pool->callback_depth > 0) pool->callback_depth--;
}

static bool pool_runtime_freeing(const TJSConnPool *pool) {
    return !pool || pool->freeing || pool->teardown_active || !pool->ctx || !pool->trt ||
           pool->trt->freeing;
}

static int connpool_require_open(JSContext *ctx, TJSConnPool *pool) {
    if (pool_runtime_freeing(pool) || !pool->multi_handle) {
        JS_ThrowTypeError(ctx, "ConnPool is closed");
        return -1;
    }
    return 0;
}

static void call_err_cb(TJSConnPool *pool, CURLMcode err) {
    if (pool_runtime_freeing(pool)) return;
    JSContext *ctx = pool->ctx;
    JSValue cb = JS_DupValue(ctx, pool->err_cb);
    if (JS_IsUndefined(cb)) return;
    pool->active_refs++;
    JS_ThrowPlainError(ctx, "CURL failed: %s", curl_multi_strerror(err));
    JSValue error = JS_GetException(ctx);
    JSValue ret = JS_Call(ctx, cb, JS_UNDEFINED, 1, (JSValueConst[]) { error });
    if (JS_IsException(ret)) {
        JSValue callback_error = JS_GetException(ctx);
        JS_FreeValue(ctx, callback_error);
    } else {
        JS_FreeValue(ctx, ret);
    }
    JS_FreeValue(ctx, error);
    JS_FreeValue(ctx, cb);
    pool->active_refs--;
    pool_maybe_free(pool);
}

#define MSACT(pool, ...) do { \
    __maybe_unused CURLMcode _ret = curl_multi_socket_action(__VA_ARGS__); \
    if (_ret != CURLM_OK) call_err_cb(pool, _ret); \
} while (0)

/* free an ArrayBuffer backing store that was js_malloc'd */
static void *free_js_malloc(JSRuntime *rt, void *opaque, void *ptr, size_t size) {
    if (size == 0) { js_free_rt(rt, ptr); return NULL; }
    return js_realloc_rt(rt, ptr, size);
}

#pragma endregion

#pragma region LibCURL Callbacks

static size_t write_callback(char *ptr, size_t size, size_t nmemb, void *userdata) {
    TJSCURL *curl = (TJSCURL *) userdata;
    size_t realsize = size * nmemb;

    if (!curl || pool_runtime_freeing(curl->pool)) return 0;

    if (curl->stream_mode) {
        if (JS_IsUndefined(curl->on_data)) return realsize;

        JSValue args[1];
        args[0] = JS_NewArrayBufferCopy(curl->ctx, (const uint8_t *) ptr, realsize);

        // Mark that we're inside a callback to prevent reentry destruction
        TJSConnPool *pool = curl->pool; /* may become NULL during the call */
        curl->in_callback = true;
        pool_enter_callback(pool);
        JSValue ret = JS_Call(curl->ctx, curl->on_data, JS_UNDEFINED, 1, args);
        pool_leave_callback(pool);
        curl->in_callback = false;
        JS_FreeValue(curl->ctx, args[0]);

        if (JS_IsException(ret)) {
            JS_FreeValue(curl->ctx, ret);
            JS_FreeValue(curl->ctx, JS_GetException(curl->ctx)); /* clear latched exception */
            return 0; /* abort transfer; perform() will reject */
        }

        bool should_abort = JS_ToBool(curl->ctx, ret);
        JS_FreeValue(curl->ctx, ret);
        if (curl->recv_pause_requested) {
            CURLcode rc;
            curl->recv_pause_requested = false;
            rc = curl_easy_pause(curl->handle, CURLPAUSE_RECV | (curl->send_paused ? CURLPAUSE_SEND : 0));
            if (rc != CURLE_OK) {
                return 0; /* abort transfer; perform() will reject */
            }
            curl->recv_paused = true;
        }
        return should_abort ? 0 : realsize;
    }

    if (dbuf_put(&curl->response_body, (const uint8_t *) ptr, realsize) < 0) {
        return 0;
    }
    return realsize;
}

static size_t header_callback(char *ptr, size_t size, size_t nmemb, void *userdata) {
    TJSCURL *curl = (TJSCURL *) userdata;
    size_t realsize = size * nmemb;

    if (!curl || pool_runtime_freeing(curl->pool)) return 0;

    /* New status line (redirect hop): reset so onHeadersComplete refires. */
    if (realsize >= 5 &&
            ptr[0] == 'H' && ptr[1] == 'T' && ptr[2] == 'T' && ptr[3] == 'P' && ptr[4] == '/') {
        dbuf_free(&curl->response_headers);
        tjs_dbuf_init(curl->ctx, &curl->response_headers);
        curl->headers_complete_fired = false;
        curl->header_status_code = 0;
        /* CURLINFO_RESPONSE_CODE only reflects the final hop. */
        size_t i = 5;
        while (i < realsize && ptr[i] != ' ') i++;
        while (i < realsize && ptr[i] == ' ') i++;
        long code = 0;
        while (i < realsize && ptr[i] >= '0' && ptr[i] <= '9') {
            code = code * 10 + (long) (ptr[i] - '0');
            i++;
        }
        curl->header_status_code = code;
    }

    if (dbuf_put(&curl->response_headers, (const uint8_t *) ptr, realsize) < 0) {
        return 0;
    }

    if (!JS_IsUndefined(curl->on_header)) {
        JSValue args[1];
        args[0] = JS_NewStringLen(curl->ctx, ptr, realsize);
        TJSConnPool *pool = curl->pool; /* may become NULL during the call */
        curl->in_callback = true;
        pool_enter_callback(pool);
        JSValue ret = JS_Call(curl->ctx, curl->on_header, JS_UNDEFINED, 1, args);
        pool_leave_callback(pool);
        curl->in_callback = false;
        JS_FreeValue(curl->ctx, args[0]);
        if (JS_IsException(ret)) {
            JS_FreeValue(curl->ctx, ret);
            JS_FreeValue(curl->ctx, JS_GetException(curl->ctx)); /* clear latched exception */
            return 0;
        }
        int32_t processed = 0;
        if (JS_IsNumber(ret)) {
            int conv = JS_ToInt32(curl->ctx, &processed, ret);
            if (conv < 0) {
                JS_FreeValue(curl->ctx, ret);
                JS_FreeValue(curl->ctx, JS_GetException(curl->ctx));
                return 0;
            }
            if (processed <= 0) {
                JS_FreeValue(curl->ctx, ret);
                return 0;
            }
        }
        JS_FreeValue(curl->ctx, ret);
    }

    /* Blank line signals end of headers (also handles HTTP/2 where status line
     * may repeat on redirects — fire only when we have a final 2xx/3xx/4xx/5xx). */
    if (!JS_IsUndefined(curl->on_headers_complete) &&
            curl->state == TJS_CURL_ACTIVE &&
            (realsize == 2 && ptr[0] == '\r' && ptr[1] == '\n')) {
        long status = curl->header_status_code;
        if (status == 0) curl_easy_getinfo(curl->handle, CURLINFO_RESPONSE_CODE, &status);
        /* 101 is a final response for protocol upgrades. Other 1xx responses
         * are informational and must not resolve the response headers yet. */
        if ((status == 101 || status >= 200) && !curl->headers_complete_fired) {
            curl->headers_complete_fired = true;
            JSValue args[2] = {
                JS_NewInt32(curl->ctx, (int32_t) status),
                curl->response_headers.size > 0
                    ? JS_NewStringLen(curl->ctx, (char *) curl->response_headers.buf,
                                      curl->response_headers.size)
                    : JS_NewString(curl->ctx, ""),
            };
            TJSConnPool *pool = curl->pool; /* may become NULL during the call */
            curl->in_callback = true;
            pool_enter_callback(pool);
            JSValue ret = JS_Call(curl->ctx, curl->on_headers_complete, JS_UNDEFINED, 2, args);
            pool_leave_callback(pool);
            curl->in_callback = false;
            JS_FreeValue(curl->ctx, args[0]);
            JS_FreeValue(curl->ctx, args[1]);
            if (JS_IsException(ret)) {
                JS_FreeValue(curl->ctx, ret);
                JS_FreeValue(curl->ctx, JS_GetException(curl->ctx));
                return 0;
            }
            JS_FreeValue(curl->ctx, ret);
        }
    }
    return realsize;
}

static int progress_callback(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
                             curl_off_t ultotal, curl_off_t ulnow) {
    TJSCURL *curl = (TJSCURL *) clientp;

    if (!curl || pool_runtime_freeing(curl->pool)) return 1;

    if (!JS_IsUndefined(curl->on_progress)) {
        JSValue args[4] = {
            JS_NewInt64(curl->ctx, dltotal),
            JS_NewInt64(curl->ctx, dlnow),
            JS_NewInt64(curl->ctx, ultotal),
            JS_NewInt64(curl->ctx, ulnow),
        };
        TJSConnPool *pool = curl->pool; /* may become NULL during the call */
        curl->in_callback = true;
        pool_enter_callback(pool);
        JSValue ret = JS_Call(curl->ctx, curl->on_progress, JS_UNDEFINED, 4, args);
        pool_leave_callback(pool);
        curl->in_callback = false;
        for (int i = 0; i < 4; i++) JS_FreeValue(curl->ctx, args[i]);

        if (JS_IsException(ret)) {
            JS_FreeValue(curl->ctx, ret);
            JS_FreeValue(curl->ctx, JS_GetException(curl->ctx)); /* clear latched exception */
            return 1; /* abort */
        }
        /* returning false from JS aborts the transfer */
        bool keep_going = JS_ToBool(curl->ctx, ret);
        JS_FreeValue(curl->ctx, ret);
        return keep_going ? 0 : 1;
    }
    return 0;
}

static int debug_callback(CURL *handle, curl_infotype type, char *data, size_t size, void *clientp) {
    (void) handle;
    TJSCURL *curl = (TJSCURL *) clientp;
    if (!curl || pool_runtime_freeing(curl->pool) ||
        JS_IsUndefined(curl->on_debug)) return 0;

    JSValue args[2] = {
        JS_NewInt32(curl->ctx, (int32_t) type),
        JS_NewArrayBufferCopy(curl->ctx, (const uint8_t *) data, size),
    };
    TJSConnPool *pool = curl->pool; /* may become NULL during the call */
    curl->in_callback = true;
    pool_enter_callback(pool);
    JSValue ret = JS_Call(curl->ctx, curl->on_debug, JS_UNDEFINED, 2, args);
    pool_leave_callback(pool);
    curl->in_callback = false;
    JS_FreeValue(curl->ctx, args[0]);
    JS_FreeValue(curl->ctx, args[1]);

    if (JS_IsException(ret)) {
        JS_FreeValue(curl->ctx, ret);
        JS_FreeValue(curl->ctx, JS_GetException(curl->ctx)); /* clear latched exception */
        return 0;
    }
    JS_FreeValue(curl->ctx, ret);
    return 0;
}

/* default CURLOPT_READFUNCTION replacement for in-memory uploads */
static size_t read_callback(char *buffer, size_t size, size_t nitems, void *userdata) {
    TJSCURL *curl = (TJSCURL *) userdata;
    if (!curl || pool_runtime_freeing(curl->pool)) return 0;
    size_t want = size * nitems;
    size_t left = curl->upload_size - curl->upload_offset;
    size_t n = want < left ? want : left;
    if (n) {
        memcpy(buffer, curl->upload_data + curl->upload_offset, n);
        curl->upload_offset += n;
    }
    return n;
}

static size_t stream_read_callback(char *buffer, size_t size, size_t nitems, void *userdata) {
    TJSCURL *curl = userdata;
    if (!curl || pool_runtime_freeing(curl->pool) || curl->state != TJS_CURL_ACTIVE) return CURL_READFUNC_ABORT;
    TJSConnPool *pool = curl->pool;
    JSContext *ctx = curl->ctx;
    size_t capacity = size * nitems;
    JSValue limit = JS_NewInt64(ctx, capacity);
    curl->in_callback = true;
    pool_enter_callback(pool);
    JSValue chunk = JS_Call(ctx, curl->on_upload, JS_UNDEFINED, 1, &limit);
    pool_leave_callback(pool);
    curl->in_callback = false;
    JS_FreeValue(ctx, limit);
    if (JS_IsUndefined(chunk)) {
        curl->send_paused = true;
        return CURL_READFUNC_PAUSE;
    }
    if (JS_IsNull(chunk)) return 0;
    size_t length = 0;
    const uint8_t *data = JS_IsException(chunk) ? NULL : JS_GetAnyBuffer(ctx, &length, chunk);
    if (!data || !length || length > capacity) {
        if (JS_HasException(ctx)) JS_FreeValue(ctx, JS_GetException(ctx));
        length = CURL_READFUNC_ABORT;
    } else {
        memcpy(buffer, data, length);
    }
    JS_FreeValue(ctx, chunk);
    return length;
}

#pragma endregion

#pragma region Pool teardown helpers

static void pool_maybe_free(TJSConnPool *pool) {
    if (pool && pool->freeing && !pool->teardown_active &&
        pool->active_refs == 0 && pool->open_handles == 0) {
        tjs__free(pool);
    }
}

static void uv_handle_closed_cb(uv_handle_t *handle) {
    TJSConnPool *pool = handle->data;
    if (!pool) return;
    if (pool->open_handles > 0) pool->open_handles--;
    pool_maybe_free(pool);
}

static void connpool_close_uv_handles(TJSConnPool *pool) {
    if (!pool) return;
    if (pool->timer_initialized) {
        uv_timer_stop(&pool->timer);
        if (!uv_is_closing((uv_handle_t *) &pool->timer))
            uv_close((uv_handle_t *) &pool->timer, uv_handle_closed_cb);
    }
    if (pool->prep_initialized) {
        uv_prepare_stop(&pool->prep);
        pool->prep_active = false;
        if (!uv_is_closing((uv_handle_t *) &pool->prep))
            uv_close((uv_handle_t *) &pool->prep, uv_handle_closed_cb);
    }
}

/* No JS calls: explicit close() detaches the promises it needs to reject. */
static void connpool_teardown(JSRuntime *rt, TJSConnPool *pool) {
    if (pool->teardown_active) return;
    pool->teardown_active = true;

    TJSRuntimeCleanup *cleanup = pool->runtime_cleanup;
    pool->runtime_cleanup = NULL;
    TJS_RemoveRuntimeCleanup(cleanup);

    while (!list_empty(&pool->curls)) {
        TJSCURL *c = list_entry(pool->curls.next, TJSCURL, link);
        list_del(&c->link);
        init_list_head(&c->link);
        c->pool = NULL;
        if (pool->multi_handle && c->state == TJS_CURL_ACTIVE) {
            curl_multi_remove_handle(pool->multi_handle, c->handle);
        }
        c->state = TJS_CURL_IDLE;

        TJSPromise promise = c->promise;
        TJS_ClearPromise(NULL, &c->promise);
        JSValue self = curl_take_self(c);
        /* Either release can finalize this CURL, its neighbors, and the pool. */
        TJS_FreePromiseRT(rt, &promise);
        JS_FreeValueRT(rt, self);
    }

    /* cleanup fires the socket callback with CURL_POLL_REMOVE for every active
     * socket, which uv_close()es the matching poll handle. */
    if (pool->multi_handle) {
        CURLM *multi = pool->multi_handle;
        curl_multi_cleanup(multi);
        pool->multi_handle = NULL;
    }

    connpool_close_uv_handles(pool);
    pool->teardown_active = false;
    pool_maybe_free(pool);
}

static void connpool_runtime_cleanup(void *opaque) {
    TJSConnPool *pool = opaque;
    /* The runtime removes the registration before invoking us. */
    pool->runtime_cleanup = NULL;
    connpool_teardown(pool->trt->rt, pool);
}

/* Constructor failures own the JS object but must not wait for its finalizer
 * to discover native resources. Detach the opaque first: close callbacks may
 * outlive the temporary JS object while the pool waits for uv handles. */
static void connpool_constructor_fail(JSContext *ctx, JSValue obj,
                                       TJSConnPool *pool) {
    JS_SetOpaque(obj, NULL);
    pool->ctx = NULL;
    pool->freeing = true;
    connpool_teardown(JS_GetRuntime(ctx), pool);
    JS_FreeValue(ctx, obj);
}

#pragma endregion

#pragma region Socket Poll Management

static void poll_close_cb(uv_handle_t *handle) {
    TJSSocketPoll *socket_poll = (TJSSocketPoll *) handle->data;
    if (!socket_poll) return;
    TJSConnPool *pool = socket_poll->pool;
    tjs__free(socket_poll);
    if (pool) {
        if (pool->open_handles > 0) pool->open_handles--;
        pool_maybe_free(pool);
    }
}

/* libcurl keeps this pointer in its per-socket entry until it forgets the
 * socket. Clear that association before a runtime-freeing path closes the
 * uv handle; otherwise a later multi teardown can pass back freed storage. */
static void socket_poll_clear_curl_association(TJSSocketPoll *socket_poll) {
    TJSConnPool *pool = socket_poll ? socket_poll->pool : NULL;
    if (pool && pool->multi_handle)
        curl_multi_assign(pool->multi_handle, socket_poll->sockfd, NULL);
}

static void poll_cb(uv_poll_t *handle, int status, int events) {
    TJSSocketPoll *socket_poll = (TJSSocketPoll *) handle->data;
    if (!socket_poll) return;
    TJSConnPool *pool = socket_poll->pool;
    if (pool_runtime_freeing(pool) || !pool->multi_handle) {
        socket_poll_clear_curl_association(socket_poll);
        uv_poll_stop(handle);
        if (!uv_is_closing((uv_handle_t *) handle))
            uv_close((uv_handle_t *) handle, poll_close_cb);
        return;
    }

    int ev_bitmask = 0;
    if (status < 0) {
        ev_bitmask = CURL_CSELECT_ERR;
    } else {
        if (events & UV_READABLE) ev_bitmask |= CURL_CSELECT_IN;
        if (events & UV_WRITABLE) ev_bitmask |= CURL_CSELECT_OUT;
    }

    int running_handles;
    pool->active_refs++;
    MSACT(pool, pool->multi_handle, socket_poll->sockfd, ev_bitmask, &running_handles);
    check_multi_info(pool);
    pool->active_refs--;
    pool_maybe_free(pool);
}

static int socket_callback(CURL *easy, curl_socket_t s, int what, void *userp, void *socketp) {
    TJSConnPool *pool = (TJSConnPool *) userp;
    TJSSocketPoll *socket_poll = (TJSSocketPoll *) socketp;

    (void) easy;
    if (!pool) return -1;
    if (pool_runtime_freeing(pool) || !pool->multi_handle) {
        if (socket_poll) {
            socket_poll_clear_curl_association(socket_poll);
            uv_poll_stop(&socket_poll->poll);
            if (!uv_is_closing((uv_handle_t *) &socket_poll->poll))
                uv_close((uv_handle_t *) &socket_poll->poll, poll_close_cb);
        }
        /* Teardown deliberately asks libcurl to remove sockets after the
         * native poll has been detached. This is a successful no-op, not a
         * socket callback failure. */
        return 0;
    }

    if (what == CURL_POLL_REMOVE) {
        if (socket_poll) {
            socket_poll_clear_curl_association(socket_poll);
            uv_poll_stop(&socket_poll->poll);
            if (!uv_is_closing((uv_handle_t *) &socket_poll->poll))
                uv_close((uv_handle_t *) &socket_poll->poll, poll_close_cb);
        }
    } else {
        int events = 0;
        if (what & CURL_POLL_IN) events |= UV_READABLE;
        if (what & CURL_POLL_OUT) events |= UV_WRITABLE;

        if (!socket_poll) {
            socket_poll = tjs__malloc(sizeof(TJSSocketPoll));
            if (!socket_poll) return -1;

            socket_poll->sockfd = s;
            socket_poll->pool = pool;
            socket_poll->poll.data = socket_poll;

            int r = uv_poll_init_socket(tjs_get_loop(pool->ctx), &socket_poll->poll, s);
            if (r != 0) {
                tjs__free(socket_poll);
                return -1;
            }
            pool->open_handles++;
            curl_multi_assign(pool->multi_handle, s, socket_poll);
        }

        int r = uv_poll_start(&socket_poll->poll, events, poll_cb);
        if (r != 0) {
            curl_multi_assign(pool->multi_handle, s, NULL);
            uv_poll_stop(&socket_poll->poll);
            if (!uv_is_closing((uv_handle_t *) &socket_poll->poll))
                uv_close((uv_handle_t *) &socket_poll->poll, poll_close_cb);
            return -1;
        }
    }

    return 0;
}

#pragma endregion

#pragma region Prep / Timer Management

static void once_prepare_cb(uv_prepare_t *handle) {
    TJSConnPool *pool = (TJSConnPool *) handle->data;
    int running;

    if (!pool) return;

    pool->prep_active = false;
    uv_prepare_stop(handle);

    if (pool_runtime_freeing(pool) || !pool->multi_handle) return;

    pool->active_refs++;
    MSACT(pool, pool->multi_handle, CURL_SOCKET_TIMEOUT, 0, &running);
    check_multi_info(pool);
    pool->active_refs--;
    pool_maybe_free(pool);
}

static void kick_prep_once(TJSConnPool *pool) {
    if (pool_runtime_freeing(pool) || !pool->prep_initialized ||
        !pool->multi_handle || pool->prep_active)
        return;
    if (uv_prepare_start(&pool->prep, once_prepare_cb) == 0)
        pool->prep_active = true;
}

static int timer_callback(CURLM *multi, long timeout_ms, void *userp) {
    TJSConnPool *pool = (TJSConnPool *) userp;

    (void) multi;
    if (pool_runtime_freeing(pool) || !pool->timer_initialized)
        return -1;

    if (timeout_ms < 0) {
        uv_timer_stop(&pool->timer);
    } else {
        if (timeout_ms == 0) timeout_ms = 1; /* avoid a 0ms busy spin */
        uv_timer_start(&pool->timer, timer_cb, timeout_ms, 0);
    }
    return 0;
}

static void timer_cb(uv_timer_t *handle) {
    TJSConnPool *pool = (TJSConnPool *) handle->data;
    if (pool_runtime_freeing(pool) || !pool->multi_handle) return;

    int running;
    pool->active_refs++;
    MSACT(pool, pool->multi_handle, CURL_SOCKET_TIMEOUT, 0, &running);
    check_multi_info(pool);
    pool->active_refs--;
    pool_maybe_free(pool);
}

#pragma endregion

#pragma region Response building

/* Hand the accumulated body bytes to an ArrayBuffer, transferring ownership of
 * the DynBuf storage (which is js_malloc'd via tjs_dbuf_init). */
static JSValue body_to_arraybuffer(JSContext *ctx, DynBuf *b) {
    if (b->size == 0) {
        /* A zero-length DynBuf can still own a small allocation (for example
         * after a failed append). Release it before returning the empty view. */
        dbuf_free(b);
        return JS_NewArrayBufferCopy(ctx, NULL, 0);
    }
    JSValue ab = JS_NewArrayBuffer(ctx, b->buf, b->size, 0, free_js_malloc, NULL, false);
    if (JS_IsException(ab)) return ab;
    /* ownership transferred; detach so dbuf_free()/reuse won't double free */
    b->buf = NULL;
    b->size = 0;
    b->allocated_size = 0;
    return ab;
}

static JSValue get_response_text(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    JSValue body = JS_GetPropertyStr(ctx, this_val, "body");
    if (JS_IsException(body)) return JS_EXCEPTION;
    if (JS_IsUndefined(body)) return JS_NewString(ctx, "");
    size_t len = 0;
    uint8_t *p = JS_GetArrayBuffer(ctx, &len, body);
    JSValue s = p ? JS_NewStringLen(ctx, (const char *) p, len) : JS_EXCEPTION;
    JS_FreeValue(ctx, body);
    return s;
}

static JSValue build_response(JSContext *ctx, TJSCURL *curl) {
    JSValue response = JS_NewObject(ctx);

    if (!curl->stream_mode) {
        JS_DefinePropertyValueStr(ctx, response, "body",
            body_to_arraybuffer(ctx, &curl->response_body), JS_PROP_C_W_E);
    }

    JS_DefinePropertyValueStr(ctx, response, "headers",
        curl->response_headers.size > 0
            ? JS_NewStringLen(ctx, (char *) curl->response_headers.buf, curl->response_headers.size)
            : JS_NewString(ctx, ""),
        JS_PROP_C_W_E);

    JS_DefinePropertyValueStr(ctx, response, "status",
        JS_NewInt32(ctx, curl->response_code), JS_PROP_C_W_E);

    if (curl->effective_url) {
        JS_DefinePropertyValueStr(ctx, response, "url",
            JS_NewString(ctx, curl->effective_url), JS_PROP_C_W_E);
    }

    JS_DefinePropertyValueStr(ctx, response, "streamed",
        JS_NewBool(ctx, curl->stream_mode), JS_PROP_C_W_E);

    /* lazy UTF-8 decode of body */
    JSAtom text_atom = JS_NewAtom(ctx, "text");
    JSValue getter = JS_NewCFunction(ctx, get_response_text, "text", 0);
    JS_DefinePropertyGetSet(ctx, response, text_atom, getter, JS_UNDEFINED,
                            JS_PROP_CONFIGURABLE | JS_PROP_ENUMERABLE);
    JS_FreeAtom(ctx, text_atom);

    return response;
}

static JSValue tjs__curl_new_os_string(JSContext *ctx, const char *s) {
    if (!s)
        return JS_NewString(ctx, "");
#ifdef _WIN32
    int wlen = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0);
    if (wlen <= 0)
        return JS_NewString(ctx, s);
    WCHAR *w = js_malloc(ctx, (size_t) wlen * sizeof(WCHAR));
    if (!w)
        return JS_NewString(ctx, s);
    MultiByteToWideChar(CP_ACP, 0, s, -1, w, wlen);
    int ulen = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (ulen <= 0) {
        js_free(ctx, w);
        return JS_NewString(ctx, s);
    }
    char *u = js_malloc(ctx, (size_t) ulen);
    if (!u) {
        js_free(ctx, w);
        return JS_NewString(ctx, s);
    }
    WideCharToMultiByte(CP_UTF8, 0, w, -1, u, ulen, NULL, NULL);
    js_free(ctx, w);
    JSValue v = JS_NewString(ctx, u);
    js_free(ctx, u);
    return v;
#else
    return JS_NewString(ctx, s);
#endif
}

static JSValue build_error(JSContext *ctx, const char *error_buffer, CURLcode code) {
    const char *msg = (error_buffer && error_buffer[0]) ? error_buffer : curl_easy_strerror(code);
    return tjs_new_coded_error(ctx, NULL, JS_NewInt32(ctx, code), tjs__curl_new_os_string(ctx, msg));
}

#pragma endregion

#pragma region Request Completion Handling

static void check_multi_info(TJSConnPool *pool) {
    pool->active_refs++;
    for (;;) {
        if (pool_runtime_freeing(pool) || !pool->multi_handle)
            break;

        int msgs_left;
        CURLMsg *msg = curl_multi_info_read(pool->multi_handle, &msgs_left);
        if (!msg)
            break;
        if (msg->msg != CURLMSG_DONE) continue;

        CURL *easy = msg->easy_handle;
        TJSCURL *curl = NULL;
        curl_easy_getinfo(easy, CURLINFO_PRIVATE, &curl);
        if (!curl || curl->state != TJS_CURL_ACTIVE) continue;

        curl->state = TJS_CURL_IDLE;

        curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &curl->response_code);

        char *url = NULL;
        curl_easy_getinfo(easy, CURLINFO_EFFECTIVE_URL, &url);
        if (url) {
            if (curl->effective_url) js_free(curl->ctx, curl->effective_url);
            curl->effective_url = js_strdup(curl->ctx, url);
        }

        /* msg points into multi-owned storage that removal invalidates. */
        CURLcode result = msg->data.result;
        curl_multi_remove_handle(pool->multi_handle, easy);

        JSValue arg;
        bool is_reject = (result != CURLE_OK);
        if (is_reject) {
            arg = build_error(curl->ctx, curl->error_buffer, result);
        } else {
            arg = build_response(curl->ctx, curl);
        }

        /* A synchronous promise hook can start another transfer. Keep the
         * completed transfer's pin separate from that new operation's pin. */
        JSContext *ctx = curl->ctx;
        JSValue self = curl_take_self(curl);
        if (TJS_IsPromisePending(ctx, &curl->promise)) {
            TJS_SettlePromise(ctx, &curl->promise, is_reject, 1, &arg);
        } else {
            JS_FreeValue(ctx, arg);
        }
        JS_FreeValue(ctx, self);
    }
    pool->active_refs--;
    pool_maybe_free(pool);
}

#pragma endregion

#pragma region Finalizers

static void curl_clear_request_resources(JSRuntime *rt, TJSCURL *curl) {
    JS_FreeValueRT(rt, curl->on_upload);
    curl->on_upload = JS_UNDEFINED;
    if (curl->request_headers) {
        curl_slist_free_all(curl->request_headers);
        curl->request_headers = NULL;
    }
    if (curl->gen_slists) {
        for (size_t i = 0; i < curl->gen_slists_len; i++) {
            curl_slist_free_all(curl->gen_slists[i].list);
        }
        js_free_rt(rt, curl->gen_slists);
        curl->gen_slists = NULL;
        curl->gen_slists_len = 0;
    }
    if (curl->mime) {
        curl_mime_free(curl->mime);
        curl->mime = NULL;
    }
    if (curl->upload_fp) {
        fclose(curl->upload_fp);
        curl->upload_fp = NULL;
    }
    if (curl->upload_data) {
        js_free_rt(rt, curl->upload_data);
        curl->upload_data = NULL;
        curl->upload_size = curl->upload_offset = 0;
    }
}

static void curl_forget_slist(TJSCURL *curl, CURLoption option) {
    for (size_t i = 0; i < curl->gen_slists_len; i++) {
        if (curl->gen_slists[i].option != option) continue;

        curl_slist_free_all(curl->gen_slists[i].list);
        if (i + 1 < curl->gen_slists_len) {
            memmove(&curl->gen_slists[i], &curl->gen_slists[i + 1],
                    (curl->gen_slists_len - i - 1) * sizeof(*curl->gen_slists));
        }
        curl->gen_slists_len--;
        return;
    }
}

static void curl_clear_body_resources(JSRuntime *rt, TJSCURL *curl) {
    JS_FreeValueRT(rt, curl->on_upload);
    curl->on_upload = JS_UNDEFINED;
    if (curl->mime) {
        curl_easy_setopt(curl->handle, CURLOPT_MIMEPOST, NULL);
        curl_mime_free(curl->mime);
        curl->mime = NULL;
    }
    if (curl->upload_fp) {
        fclose(curl->upload_fp);
        curl->upload_fp = NULL;
    }
    if (curl->upload_data) {
        js_free_rt(rt, curl->upload_data);
        curl->upload_data = NULL;
        curl->upload_size = curl->upload_offset = 0;
    }

    curl_easy_setopt(curl->handle, CURLOPT_UPLOAD, 0L);
    curl_easy_setopt(curl->handle, CURLOPT_READFUNCTION, NULL);
    curl_easy_setopt(curl->handle, CURLOPT_READDATA, NULL);
    curl_easy_setopt(curl->handle, CURLOPT_POSTFIELDS, NULL);
    curl_easy_setopt(curl->handle, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t) 0);
}

static void tjs_curl_finalizer(JSRuntime *rt, JSValue val) {
    TJSCURL *curl = JS_GetOpaque(val, tjs_curl_class_id);
    if (!curl) return;

    /* self_obj is a dup of this CURL wrapper kept only to pin it while a
     * request is in flight. The wrapper is already being finalized here. */
    curl_detach_self(curl);

    /* unlink from the pool's live list if still attached */
    if (curl->pool && !list_empty(&curl->link)) {
        if (curl->pool->multi_handle && curl->state == TJS_CURL_ACTIVE) {
            /* Removal can emit debug output; JS must not run from a finalizer. */
            if (curl->handle) {
                curl_easy_setopt(curl->handle, CURLOPT_VERBOSE, 0L);
                curl_easy_setopt(curl->handle, CURLOPT_DEBUGFUNCTION, NULL);
            }
            curl_multi_remove_handle(curl->pool->multi_handle, curl->handle);
        }
        curl->state = TJS_CURL_IDLE;
        list_del(&curl->link);
        init_list_head(&curl->link);
    }
    curl->pool = NULL;

    if (curl->handle) {
        curl_easy_setopt(curl->handle, CURLOPT_VERBOSE, 0L);
        curl_easy_setopt(curl->handle, CURLOPT_DEBUGFUNCTION, NULL);
        curl_easy_cleanup(curl->handle);
    }

    curl_clear_request_resources(rt, curl);

    dbuf_free(&curl->response_body);
    dbuf_free(&curl->response_headers);

    TJS_FreePromiseRT(rt, &curl->promise);
    JS_FreeValueRT(rt, curl->on_headers_complete);
    JS_FreeValueRT(rt, curl->on_progress);
    JS_FreeValueRT(rt, curl->on_header);
    JS_FreeValueRT(rt, curl->on_debug);
    JS_FreeValueRT(rt, curl->on_data);
    JS_FreeValueRT(rt, curl->pool_obj);
    JS_FreeValueRT(rt, curl->share_obj);

    if (curl->request_url) js_free_rt(rt, curl->request_url);
    if (curl->effective_url) js_free_rt(rt, curl->effective_url);

    js_free_rt(rt, curl);
}

static void tjs_connpool_finalizer(JSRuntime *rt, JSValue val) {
    TJSConnPool *pool = JS_GetOpaque(val, tjs_connpool_class_id);
    if (!pool) return;

    JSValue err_cb = pool->err_cb;
    pool->err_cb = JS_UNDEFINED;
    pool->ctx = NULL;
    pool->freeing = true;

    connpool_teardown(rt, pool);
    JS_FreeValueRT(rt, err_cb);
}

static void tjs_share_finalizer(JSRuntime *rt, JSValue val) {
    TJSShare *sh = JS_GetOpaque(val, tjs_share_class_id);
    if (!sh) return;
    if (sh->share) curl_share_cleanup(sh->share);
    js_free_rt(rt, sh);
}

#pragma endregion

#pragma region GC Mark Functions

static void tjs_curl_gc_mark(JSRuntime *rt, JSValueConst val, JS_MarkFunc *mark_func) {
    TJSCURL *curl = JS_GetOpaque(val, tjs_curl_class_id);
    if (!curl) return;
    TJS_MarkPromise(rt, &curl->promise, mark_func);
    JS_MarkValue(rt, curl->on_progress, mark_func);
    JS_MarkValue(rt, curl->on_header, mark_func);
    JS_MarkValue(rt, curl->on_headers_complete, mark_func);
    JS_MarkValue(rt, curl->on_debug, mark_func);
    JS_MarkValue(rt, curl->on_data, mark_func);
    JS_MarkValue(rt, curl->on_upload, mark_func);
    JS_MarkValue(rt, curl->pool_obj, mark_func);
    JS_MarkValue(rt, curl->share_obj, mark_func);
}

static void tjs_connpool_gc_mark(JSRuntime *rt, JSValueConst val, JS_MarkFunc *mark_func) {
    TJSConnPool *pool = JS_GetOpaque(val, tjs_connpool_class_id);
    if (!pool) return;

    JS_MarkValue(rt, pool->err_cb, mark_func);
    /* Do NOT mark in-flight self_obj here: curl holds pool_obj, so marking
     * builds an unrooted pool<->curl cycle that QuickJS reclaims -> SEGV. */
}

#pragma endregion

#pragma region ConnPool Constructor / Methods

static JSValue tjs_connpool_constructor(JSContext *ctx, JSValueConst new_target,
                                        int argc, JSValueConst *argv) {
    JSValue obj = JS_NewObjectClass(ctx, tjs_connpool_class_id);
    if (JS_IsException(obj)) return obj;

    TJSConnPool *pool = tjs__mallocz(sizeof(TJSConnPool));
    if (!pool) {
        JS_FreeValue(ctx, obj);
        return JS_ThrowOutOfMemory(ctx);
    }

    pool->ctx = ctx;
    pool->trt = TJS_GetRuntime(ctx);
    pool->err_cb = JS_UNDEFINED;
    init_list_head(&pool->curls);
    JS_SetOpaque(obj, pool);

    pool->multi_handle = curl_multi_init();
    if (!pool->multi_handle) {
        connpool_constructor_fail(ctx, obj, pool);
        return JS_ThrowOutOfMemory(ctx);
    }

    curl_multi_setopt(pool->multi_handle, CURLMOPT_SOCKETFUNCTION, socket_callback);
    curl_multi_setopt(pool->multi_handle, CURLMOPT_SOCKETDATA, pool);
    curl_multi_setopt(pool->multi_handle, CURLMOPT_TIMERFUNCTION, timer_callback);
    curl_multi_setopt(pool->multi_handle, CURLMOPT_TIMERDATA, pool);

    int uv_r = uv_timer_init(tjs_get_loop(ctx), &pool->timer);
    if (uv_r != 0) {
        connpool_constructor_fail(ctx, obj, pool);
        return tjs_throw_errno(ctx, uv_r);
    }
    pool->timer_initialized = true;
    pool->timer.data = pool;
    pool->open_handles++;

    uv_r = uv_prepare_init(tjs_get_loop(ctx), &pool->prep);
    if (uv_r != 0) {
        connpool_constructor_fail(ctx, obj, pool);
        return tjs_throw_errno(ctx, uv_r);
    }
    pool->prep_initialized = true;
    pool->prep.data = pool;
    pool->prep_active = false;
    pool->open_handles++;

    pool->runtime_cleanup = TJS_AddRuntimeCleanup(pool->trt, connpool_runtime_cleanup, pool);
    if (!pool->runtime_cleanup) {
        connpool_constructor_fail(ctx, obj, pool);
        return JS_ThrowOutOfMemory(ctx);
    }

    if (argc > 0 && JS_IsObject(argv[0])) {
        JSValue v;

        v = JS_GetPropertyStr(ctx, argv[0], "maxConnections");
        if (JS_IsException(v)) goto fail;
        if (JS_IsNumber(v)) {
            int32_t n; JS_ToInt32(ctx, &n, v);
            curl_multi_setopt(pool->multi_handle, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long) n);
        }
        JS_FreeValue(ctx, v);

        v = JS_GetPropertyStr(ctx, argv[0], "maxConnectionsPerHost");
        if (JS_IsException(v)) goto fail;
        if (JS_IsNumber(v)) {
            int32_t n; JS_ToInt32(ctx, &n, v);
            curl_multi_setopt(pool->multi_handle, CURLMOPT_MAX_HOST_CONNECTIONS, (long) n);
        }
        JS_FreeValue(ctx, v);

        v = JS_GetPropertyStr(ctx, argv[0], "pipelining");
        if (JS_IsException(v)) goto fail;
        if (JS_ToBool(ctx, v))
            curl_multi_setopt(pool->multi_handle, CURLMOPT_PIPELINING, CURLPIPE_MULTIPLEX);
        JS_FreeValue(ctx, v);
    }

    return obj;

fail:
    connpool_constructor_fail(ctx, obj, pool);
    return JS_EXCEPTION;
}

static JSValue tjs_connpool_get_active_count(JSContext *ctx, JSValueConst this_val,
                                             int argc, JSValueConst *argv) {
    TJSConnPool *pool = JS_GetOpaque2(ctx, this_val, tjs_connpool_class_id);
    if (!pool) return JS_EXCEPTION;
    if (pool_runtime_freeing(pool) || !pool->multi_handle) return JS_NewInt32(ctx, 0);

    /* Inside a libcurl callback the multi handle must not be re-entered. */
    if (pool->callback_depth > 0) {
        int32_t active = 0;
        struct list_head *el;
        list_for_each(el, &pool->curls) {
            if (list_entry(el, TJSCURL, link)->state == TJS_CURL_ACTIVE) active++;
        }
        return JS_NewInt32(ctx, active);
    }

    /* Read `running` before check_multi_info(): settling promises can run JS
     * that closes the pool. Then drain completions like the other drivers. */
    int running = 0;
    MSACT(pool, pool->multi_handle, CURL_SOCKET_TIMEOUT, 0, &running);
    if (pool->multi_handle) {
        check_multi_info(pool);
        if (pool->multi_handle) kick_prep_once(pool);
    }
    return JS_NewInt32(ctx, running);
}

static JSValue tjs_connpool_close(JSContext *ctx, JSValueConst this_val,
                                  int argc, JSValueConst *argv) {
    TJSConnPool *pool = JS_GetOpaque2(ctx, this_val, tjs_connpool_class_id);
    if (!pool) return JS_EXCEPTION;
    if (pool_runtime_freeing(pool) || !pool->multi_handle) return JS_UNDEFINED;
    if (pool->callback_depth > 0)
        return JS_ThrowTypeError(ctx, "Cannot close() a ConnPool from within a callback");

    typedef struct {
        TJSPromise promise;
        JSValue self;
    } PendingClose;
    size_t count = 0;
    struct list_head *el;
    list_for_each(el, &pool->curls) {
        TJSCURL *c = list_entry(el, TJSCURL, link);
        if (TJS_IsPromisePending(ctx, &c->promise)) count++;
    }
    if (count > SIZE_MAX / sizeof(PendingClose)) return JS_ThrowOutOfMemory(ctx);
    PendingClose *pending = count ? js_malloc(ctx, count * sizeof(*pending)) : NULL;
    if (count && !pending) return JS_EXCEPTION;

    /* Detach capabilities before teardown. Rejection hooks must observe a
     * closed pool and cannot mutate the native list while it is traversed. */
    size_t index = 0;
    list_for_each(el, &pool->curls) {
        TJSCURL *c = list_entry(el, TJSCURL, link);
        if (TJS_IsPromisePending(ctx, &c->promise)) {
            pending[index].promise = c->promise;
            pending[index].self = curl_take_self(c);
            TJS_ClearPromise(ctx, &c->promise);
            index++;
        }
    }

    connpool_teardown(JS_GetRuntime(ctx), pool);
    for (size_t i = 0; i < index; i++) {
        JSValue err = build_error(ctx, NULL, CURLE_ABORTED_BY_CALLBACK);
        TJS_SettlePromise(ctx, &pending[i].promise, true, 1, &err);
        JS_FreeValue(ctx, pending[i].self);
    }
    js_free(ctx, pending);
    return JS_UNDEFINED;
}

#if LIBCURL_VERSION_NUM >= 0x081000
static JSValue tjs_connpool_close_idle_connections(JSContext *ctx, JSValueConst this_val,
                                                  int argc, JSValueConst *argv) {
    TJSConnPool *pool = JS_GetOpaque2(ctx, this_val, tjs_connpool_class_id);
    if (!pool) return JS_EXCEPTION;
    if (pool_runtime_freeing(pool) || !pool->multi_handle) return JS_UNDEFINED;
    if (pool->callback_depth > 0)
        return JS_ThrowTypeError(ctx, "Cannot close idle connections from within a ConnPool callback");

    CURLMcode rc = curl_multi_setopt(pool->multi_handle, CURLMOPT_NETWORK_CHANGED,
                                      (long) CURLMNWC_CLEAR_CONNS);
    if (rc != CURLM_OK)
        return JS_ThrowPlainError(ctx, "closeIdleConnections failed: %s", curl_multi_strerror(rc));
    return JS_UNDEFINED;
}

static const JSCFunctionListEntry tjs_connpool_idle_proto_funcs[] = {
    TJS_CFUNC_DEF("closeIdleConnections", 0, tjs_connpool_close_idle_connections),
};
#endif

static JSValue tjs_connpool_process(JSContext *ctx, JSValueConst this_val,
                                    int argc, JSValueConst *argv) {
    TJSConnPool *pool = JS_GetOpaque2(ctx, this_val, tjs_connpool_class_id);
    if (!pool) return JS_EXCEPTION;
    if (connpool_require_open(ctx, pool) < 0) return JS_EXCEPTION;
    if (pool->callback_depth > 0)
        return JS_ThrowTypeError(ctx, "Cannot process a ConnPool from within a callback");

    int running;
    CURLMcode ret = curl_multi_socket_action(pool->multi_handle, CURL_SOCKET_TIMEOUT, 0, &running);
    check_multi_info(pool);
    if (ret != CURLM_OK) {
        return JS_ThrowPlainError(ctx, "perform failed: %s", curl_multi_strerror(ret));
    }
    return JS_UNDEFINED;
}

static JSValue tjs_connpool_set_max_pipeline_length(JSContext *ctx, JSValueConst this_val,
                                                    int argc, JSValueConst *argv) {
    TJSConnPool *pool = JS_GetOpaque2(ctx, this_val, tjs_connpool_class_id);
    if (!pool) return JS_EXCEPTION;
    if (connpool_require_open(ctx, pool) < 0) return JS_EXCEPTION;
    int32_t length;
    if (JS_ToInt32(ctx, &length, argv[0]) < 0) return JS_EXCEPTION;
    if (connpool_require_open(ctx, pool) < 0) return JS_EXCEPTION;
    CURLMcode rc = curl_multi_setopt(pool->multi_handle, CURLMOPT_MAX_PIPELINE_LENGTH, (long) length);
    if (rc != CURLM_OK)
        return JS_ThrowPlainError(ctx, "setMaxPipelineLength() failed: %s", curl_multi_strerror(rc));
    return JS_UNDEFINED;
}

static JSValue tjs_connpool_set_max_concurrent_streams(JSContext *ctx, JSValueConst this_val,
                                                       int argc, JSValueConst *argv) {
    TJSConnPool *pool = JS_GetOpaque2(ctx, this_val, tjs_connpool_class_id);
    if (!pool) return JS_EXCEPTION;
    if (connpool_require_open(ctx, pool) < 0) return JS_EXCEPTION;
    int32_t streams;
    if (JS_ToInt32(ctx, &streams, argv[0]) < 0) return JS_EXCEPTION;
    if (connpool_require_open(ctx, pool) < 0) return JS_EXCEPTION;
    CURLMcode rc = curl_multi_setopt(pool->multi_handle, CURLMOPT_MAX_CONCURRENT_STREAMS, (long) streams);
    if (rc != CURLM_OK)
        return JS_ThrowPlainError(ctx, "setMaxConcurrentStreams() failed: %s", curl_multi_strerror(rc));
    return JS_UNDEFINED;
}

static JSValue tjs_connpool_get_onerror(JSContext *ctx, JSValueConst this_val) {
    TJSConnPool *pool = JS_GetOpaque2(ctx, this_val, tjs_connpool_class_id);
    if (!pool) return JS_EXCEPTION;
    return JS_DupValue(ctx, pool->err_cb);
}

static JSValue tjs_connpool_set_onerror(JSContext *ctx, JSValueConst this_val, JSValueConst value) {
    TJSConnPool *pool = JS_GetOpaque2(ctx, this_val, tjs_connpool_class_id);
    if (!pool) return JS_EXCEPTION;
    JS_FreeValue(ctx, pool->err_cb);
    pool->err_cb = JS_DupValue(ctx, value);
    return JS_UNDEFINED;
}

#pragma endregion

#pragma region CURL Constructor

static void curl_apply_default_opts(TJSCURL *curl) {
    curl_easy_setopt(curl->handle, CURLOPT_PRIVATE, curl);
    curl_easy_setopt(curl->handle, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl->handle, CURLOPT_WRITEDATA, curl);
    curl_easy_setopt(curl->handle, CURLOPT_HEADERFUNCTION, header_callback);
    curl_easy_setopt(curl->handle, CURLOPT_HEADERDATA, curl);
    curl_easy_setopt(curl->handle, CURLOPT_XFERINFOFUNCTION, progress_callback);
    curl_easy_setopt(curl->handle, CURLOPT_XFERINFODATA, curl);
    curl_easy_setopt(curl->handle, CURLOPT_DEBUGFUNCTION, debug_callback);
    curl_easy_setopt(curl->handle, CURLOPT_DEBUGDATA, curl);
    curl_easy_setopt(curl->handle, CURLOPT_NOPROGRESS, 0L);
    /* Without it, a proxy CONNECT response also hits HEADERFUNCTION. */
#if LIBCURL_VERSION_NUM >= 0x073600
    curl_easy_setopt(curl->handle, CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
#endif
    curl_easy_setopt(curl->handle, CURLOPT_ERRORBUFFER, curl->error_buffer);
    curl_easy_setopt(curl->handle, CURLOPT_FOLLOWLOCATION, 1L);
    /* A network authorization must never silently turn into local file I/O on
     * a redirect. Generic setOpt cannot override this binding invariant. */
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(curl->handle, CURLOPT_REDIR_PROTOCOLS_STR,
                     "http,https,ftp,ftps");
#else
    curl_easy_setopt(curl->handle, CURLOPT_REDIR_PROTOCOLS,
                     (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS |
                            CURLPROTO_FTP | CURLPROTO_FTPS));
#endif
    curl->follow_redirects = 1L;
}

static JSValue tjs_curl_constructor(JSContext *ctx, JSValueConst new_target,
                                    int argc, JSValueConst *argv) {
    if (argc == 0 || !JS_GetOpaque(argv[0], tjs_connpool_class_id)) {
        return JS_ThrowTypeError(ctx, "Expect first argument to be a ConnPool");
    }
    TJSConnPool *pool = JS_GetOpaque(argv[0], tjs_connpool_class_id);
    if (connpool_require_open(ctx, pool) < 0) return JS_EXCEPTION;

    JSValue obj = JS_NewObjectClass(ctx, tjs_curl_class_id);
    if (JS_IsException(obj)) return obj;

    TJSCURL *curl = js_mallocz(ctx, sizeof(TJSCURL));
    if (!curl) {
        JS_FreeValue(ctx, obj);
        return JS_EXCEPTION;
    }

    curl->ctx = ctx;
    curl->handle = curl_easy_init();
    if (!curl->handle) {
        js_free(ctx, curl);
        JS_FreeValue(ctx, obj);
        return JS_ThrowOutOfMemory(ctx);
    }

    /* JS-runtime allocator so the body buffer can be handed to an ArrayBuffer
     * freed via js_free_rt (see body_to_arraybuffer / free_js_malloc). */
    tjs_dbuf_init(ctx, &curl->response_body);
    tjs_dbuf_init(ctx, &curl->response_headers);

    curl_apply_default_opts(curl);

    curl->on_progress = JS_UNDEFINED;
    curl->on_header = JS_UNDEFINED;
    curl->on_headers_complete = JS_UNDEFINED;
    curl->on_debug = JS_UNDEFINED;
    curl->on_data = JS_UNDEFINED;
    curl->on_upload = JS_UNDEFINED;
    curl->self_obj = JS_UNDEFINED;
    curl->share_obj = JS_UNDEFINED;
    TJS_ClearPromise(ctx, &curl->promise);
    curl->recv_paused = false;

    curl->pool_obj = JS_DupValue(ctx, argv[0]);
    curl->pool = pool;
    init_list_head(&curl->link);
    list_add_tail(&curl->link, &pool->curls);

    JS_SetOpaque(obj, curl);
    return obj;
}

#pragma endregion

#pragma region CURL Configuration Methods

#define CURL_THIS(ctx, this_val) \
    TJSCURL *curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id); \
    if (!curl) return JS_EXCEPTION

static TJSCapabilityMask curl_file_option_mask(CURLoption option) {
    switch (option) {
        case CURLOPT_COOKIEJAR:
            return TJS_CAP_IO | TJS_CAP_IO_WRITE;
        case CURLOPT_CAINFO:
        case CURLOPT_SSLCERT:
        case CURLOPT_SSLKEY:
        case CURLOPT_COOKIEFILE:
            return TJS_CAP_IO | TJS_CAP_IO_READ;
        default:
            return 0;
    }
}

static bool curl_is_file_url(const char *url) {
    return url && strlen(url) >= 5 &&
           (url[0] == 'f' || url[0] == 'F') &&
           (url[1] == 'i' || url[1] == 'I') &&
           (url[2] == 'l' || url[2] == 'L') &&
           (url[3] == 'e' || url[3] == 'E') &&
           url[4] == ':';
}

static JSValue curl_transfer_capability(JSContext *ctx,
                                        TJSCURL *curl,
                                        uint32_t flags,
                                        const char *api) {
    const char *url = curl->request_url;
    char *destination = url ? js_strdup(ctx, url) : NULL;
    if (url && !destination) return JS_EXCEPTION;

    JSValue result;
    if (curl_is_file_url(destination)) {
        /* libcurl may pick upload semantics via generic options, so both IO
         * directions are exposed; a file URL is not a native `path`. */
        result = tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ | TJS_CAP_IO_WRITE, flags, api, NULL);
    } else {
        /* Following redirects authorizes a response-selected destination. A
         * concrete initial URL would incorrectly imply a single-target check. */
        result = tjs__capability_network(ctx, TJS_CAP_NETWORK | TJS_CAP_IO_CONNECT | TJS_CAP_IO_READ | TJS_CAP_IO_WRITE, flags, api, curl->follow_redirects ? NULL : destination);
    }
    js_free(ctx, destination);
    return result;
}

static CURLcode curl_set_request_url(JSContext *ctx,
                                     TJSCURL *curl,
                                     const char *url) {
    char *request_url = url ? js_strdup(ctx, url) : NULL;
    if (url && !request_url) return CURLE_OUT_OF_MEMORY;

    CURLcode rc = curl_easy_setopt(curl->handle, CURLOPT_URL, url);
    if (rc != CURLE_OK) {
        js_free(ctx, request_url);
        return rc;
    }

    js_free(ctx, curl->request_url);
    curl->request_url = request_url;
    curl->request_generation++;
    return CURLE_OK;
}

static CURLcode curl_set_follow_redirects(TJSCURL *curl, long follow) {
    CURLcode rc = curl_easy_setopt(curl->handle, CURLOPT_FOLLOWLOCATION, follow);
    if (rc == CURLE_OK && curl->follow_redirects != follow) {
        curl->follow_redirects = follow;
        curl->request_generation++;
    }
    return rc;
}

static JSValue tjs_curl_set_url(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    const char *url = JS_ToCString(ctx, argv[0]);
    if (!url) return JS_EXCEPTION;
    CURLcode rc = curl_set_request_url(ctx, curl, url);
    JS_FreeCString(ctx, url);
    if (rc != CURLE_OK) {
        if (JS_HasException(ctx)) return JS_EXCEPTION;
        return JS_ThrowPlainError(ctx, "setUrl failed: %s", curl_easy_strerror(rc));
    }
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_method(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    const char *method = JS_ToCString(ctx, argv[0]);
    if (!method) return JS_EXCEPTION;

    curl_easy_setopt(curl->handle, CURLOPT_CUSTOMREQUEST, NULL);
    curl_easy_setopt(curl->handle, CURLOPT_NOBODY, 0L);
    curl_easy_setopt(curl->handle, CURLOPT_POST, 0L);

    if (strcmp(method, "GET") == 0) {
        curl_easy_setopt(curl->handle, CURLOPT_HTTPGET, 1L);
    } else if (strcmp(method, "POST") == 0) {
        curl_easy_setopt(curl->handle, CURLOPT_POST, 1L);
    } else if (strcmp(method, "HEAD") == 0) {
        curl_easy_setopt(curl->handle, CURLOPT_NOBODY, 1L);
    } else {
        /* CUSTOMREQUEST still sends an in-memory CURLOPT_POSTFIELDS body. */
        curl_easy_setopt(curl->handle, CURLOPT_CUSTOMREQUEST, method);
    }
    JS_FreeCString(ctx, method);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_headers(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);

    if (argc < 1 || !JS_IsObject(argv[0])) {
        CURLcode rc = curl_easy_setopt(curl->handle, CURLOPT_HTTPHEADER, NULL);
        if (rc != CURLE_OK) {
            return JS_ThrowPlainError(ctx, "setHeaders failed: %s", curl_easy_strerror(rc));
        }
        curl_forget_slist(curl, CURLOPT_HTTPHEADER);
        curl_slist_free_all(curl->request_headers);
        curl->request_headers = NULL;
        return JS_DupValue(ctx, this_val);
    }

    JSPropertyEnum *props = NULL;
    uint32_t prop_count = 0;
    if (JS_GetOwnPropertyNames(ctx, &props, &prop_count, argv[0],
                               JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) < 0) {
        return JS_EXCEPTION;
    }

    struct curl_slist *headers = NULL;
    for (uint32_t i = 0; i < prop_count; i++) {
        JSValue key = JS_AtomToString(ctx, props[i].atom);
        if (JS_IsException(key)) goto fail;

        JSValue val = JS_GetProperty(ctx, argv[0], props[i].atom);
        if (JS_IsException(val)) {
            JS_FreeValue(ctx, key);
            goto fail;
        }

        const char *key_str = JS_ToCString(ctx, key);
        const char *val_str = key_str ? JS_ToCString(ctx, val) : NULL;
        if (!key_str || !val_str) {
            JS_FreeCString(ctx, key_str);
            JS_FreeCString(ctx, val_str);
            JS_FreeValue(ctx, key);
            JS_FreeValue(ctx, val);
            goto fail;
        }

        size_t key_len = strlen(key_str);
        size_t val_len = strlen(val_str);
        if (key_len > SIZE_MAX - 3 || val_len > SIZE_MAX - key_len - 3) {
            JS_FreeCString(ctx, key_str);
            JS_FreeCString(ctx, val_str);
            JS_FreeValue(ctx, key);
            JS_FreeValue(ctx, val);
            JS_ThrowOutOfMemory(ctx);
            goto fail;
        }

        size_t header_len = key_len + val_len + 3;
        char *header = js_malloc(ctx, header_len);
        if (!header) {
            JS_FreeCString(ctx, key_str);
            JS_FreeCString(ctx, val_str);
            JS_FreeValue(ctx, key);
            JS_FreeValue(ctx, val);
            JS_ThrowOutOfMemory(ctx);
            goto fail;
        }
        snprintf(header, header_len, "%s: %s", key_str, val_str);
        struct curl_slist *grown = curl_slist_append(headers, header);
        js_free(ctx, header);
        JS_FreeCString(ctx, key_str);
        JS_FreeCString(ctx, val_str);
        JS_FreeValue(ctx, key);
        JS_FreeValue(ctx, val);
        if (!grown) {
            JS_ThrowOutOfMemory(ctx);
            goto fail;
        }
        headers = grown;
    }
    JS_FreePropertyEnum(ctx, props, prop_count);

    CURLcode rc = curl_easy_setopt(curl->handle, CURLOPT_HTTPHEADER, headers);
    if (rc != CURLE_OK) {
        curl_slist_free_all(headers);
        return JS_ThrowPlainError(ctx, "setHeaders failed: %s", curl_easy_strerror(rc));
    }

    curl_forget_slist(curl, CURLOPT_HTTPHEADER);
    curl_slist_free_all(curl->request_headers);
    curl->request_headers = headers;
    return JS_DupValue(ctx, this_val);

fail:
    JS_FreePropertyEnum(ctx, props, prop_count);
    curl_slist_free_all(headers);
    return JS_EXCEPTION;
}

static JSValue tjs_curl_get_headers(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    struct curl_slist *headers = curl->request_headers;
    if (!headers) {
        for (size_t i = 0; i < curl->gen_slists_len; i++) {
            if (curl->gen_slists[i].option == CURLOPT_HTTPHEADER) {
                headers = curl->gen_slists[i].list;
                break;
            }
        }
    }

    JSValue arr = JS_NewArray(ctx);
    uint32_t i = 0;
    for (struct curl_slist *p = headers; p; p = p->next)
        JS_SetPropertyUint32(ctx, arr, i++, JS_NewString(ctx, p->data));
    return arr;
}

static JSValue tjs_curl_set_body(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (curl->state != TJS_CURL_IDLE)
        return JS_ThrowTypeError(ctx, "Cannot change the request body while a request is in progress");

    size_t len = 0;
    const uint8_t *data = NULL;
    const char *cstr = NULL;

    if (JS_IsString(argv[0])) {
        cstr = JS_ToCStringLen(ctx, &len, argv[0]);
        if (!cstr) return JS_EXCEPTION;
        data = (const uint8_t *) cstr;
    } else {
        data = JS_GetAnyBuffer(ctx, &len, argv[0]);
        if (!data) {
            return JS_ThrowTypeError(ctx, "body must be a string, ArrayBuffer or TypedArray");
        }
    }

    curl_clear_body_resources(JS_GetRuntime(ctx), curl);

    /* COPYPOSTFIELDS makes libcurl strdup the buffer; size must be set first so
     * binary payloads with embedded NULs are sent verbatim. */
    CURLcode rc = curl_easy_setopt(curl->handle, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t) len);
    if (rc == CURLE_OK) {
        rc = curl_easy_setopt(curl->handle, CURLOPT_COPYPOSTFIELDS, data);
    }

    if (cstr) JS_FreeCString(ctx, cstr);
    if (rc != CURLE_OK) {
        curl_easy_setopt(curl->handle, CURLOPT_POSTFIELDS, NULL);
        curl_easy_setopt(curl->handle, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t) 0);
        return JS_ThrowPlainError(ctx, "setBody failed: %s", curl_easy_strerror(rc));
    }
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_timeout(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    int32_t timeout;
    if (JS_ToInt32(ctx, &timeout, argv[0]) < 0) return JS_EXCEPTION;
    curl_easy_setopt(curl->handle, CURLOPT_TIMEOUT_MS, (long) timeout);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_follow_redirects(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    CURLcode rc = curl_set_follow_redirects(curl, JS_ToBool(ctx, argv[0]) ? 1L : 0L);
    if (rc != CURLE_OK) return JS_ThrowPlainError(ctx, "setFollowRedirects failed: %s", curl_easy_strerror(rc));
    return JS_DupValue(ctx, this_val);
}

#pragma endregion

#pragma region CURL Callback Setters

static JSValue tjs_curl_on_progress(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    JS_FreeValue(ctx, curl->on_progress);
    curl->on_progress = JS_IsFunction(ctx, argv[0]) ? JS_DupValue(ctx, argv[0]) : JS_UNDEFINED;
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_on_header(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    JS_FreeValue(ctx, curl->on_header);
    curl->on_header = JS_IsFunction(ctx, argv[0]) ? JS_DupValue(ctx, argv[0]) : JS_UNDEFINED;
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_stream_mode(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    curl->stream_mode = JS_ToBool(ctx, argv[0]);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_on_data(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    JS_FreeValue(ctx, curl->on_data);
    if (JS_IsFunction(ctx, argv[0])) {
        curl->on_data = JS_DupValue(ctx, argv[0]);
        curl->stream_mode = true;
    } else {
        curl->on_data = JS_UNDEFINED;
    }
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_on_headers_complete(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    JS_FreeValue(ctx, curl->on_headers_complete);
    curl->on_headers_complete = JS_IsFunction(ctx, argv[0]) ? JS_DupValue(ctx, argv[0]) : JS_UNDEFINED;
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_on_debug(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    JS_FreeValue(ctx, curl->on_debug);
    if (JS_IsFunction(ctx, argv[0])) {
        curl->on_debug = JS_DupValue(ctx, argv[0]);
        curl_easy_setopt(curl->handle, CURLOPT_VERBOSE, 1L);
    } else {
        curl->on_debug = JS_UNDEFINED;
        curl_easy_setopt(curl->handle, CURLOPT_VERBOSE, curl->verbose ? 1L : 0L);
    }
    return JS_DupValue(ctx, this_val);
}

#pragma endregion

#pragma region Generic setOpt / getInfo

/* Resolve a JS value to a long for LONG / VALUES options. */
static int js_to_curl_long(JSContext *ctx, JSValueConst v, long *out) {
    if (JS_IsBool(v)) { *out = JS_ToBool(ctx, v) ? 1 : 0; return 0; }
    int64_t n;
    if (JS_ToInt64(ctx, &n, v) < 0) return -1;
    *out = (long) n;
    return 0;
}

static bool curl_option_is_reserved(CURLoption id) {
    /* The numeric option remains accepted by libcurl after deprecation. Check
     * it without naming the deprecated enum so -Werror builds stay clean. */
    if ((long)id == CURLOPTTYPE_LONG + 182) return true;
    switch (id) {
        case CURLOPT_PRIVATE:
        case CURLOPT_ERRORBUFFER:
        case CURLOPT_WRITEFUNCTION:
        case CURLOPT_WRITEDATA:
        case CURLOPT_HEADERFUNCTION:
        case CURLOPT_HEADERDATA:
        case CURLOPT_XFERINFOFUNCTION:
        case CURLOPT_XFERINFODATA:
        case CURLOPT_DEBUGFUNCTION:
        case CURLOPT_DEBUGDATA:
        case CURLOPT_READFUNCTION:
        case CURLOPT_READDATA:
#if LIBCURL_VERSION_NUM >= 0x075500
        case CURLOPT_REDIR_PROTOCOLS_STR:
#endif
            return true;
        default:
            return false;
    }
}

typedef enum {
    CURL_OBJECT_OPTION_UNSUPPORTED,
    CURL_OBJECT_OPTION_COPIED_STRING,
    CURL_OBJECT_OPTION_SLIST,
    CURL_OBJECT_OPTION_POSTFIELDS,
} CurlObjectOptionKind;

/* Object-pointer options have different ownership contracts in libcurl. */
static CurlObjectOptionKind curl_object_option_kind(CURLoption id) {
    switch (id) {
        case CURLOPT_URL:
        case CURLOPT_CUSTOMREQUEST:
        case CURLOPT_USERAGENT:
        case CURLOPT_ACCEPT_ENCODING:
        case CURLOPT_USERNAME:
        case CURLOPT_PASSWORD:
        case CURLOPT_PROXY:
        case CURLOPT_NOPROXY:
        case CURLOPT_PROXYUSERNAME:
        case CURLOPT_PROXYPASSWORD:
        case CURLOPT_CAINFO:
        case CURLOPT_SSLCERT:
        case CURLOPT_SSLKEY:
        case CURLOPT_KEYPASSWD:
        case CURLOPT_INTERFACE:
        case CURLOPT_COOKIEFILE:
        case CURLOPT_COOKIEJAR:
#if LIBCURL_VERSION_NUM >= 0x071800
        case CURLOPT_DNS_SERVERS:
#endif
            return CURL_OBJECT_OPTION_COPIED_STRING;
        case CURLOPT_HTTPHEADER:
            return CURL_OBJECT_OPTION_SLIST;
        case CURLOPT_POSTFIELDS:
            return CURL_OBJECT_OPTION_POSTFIELDS;
        default:
            return CURL_OBJECT_OPTION_UNSUPPORTED;
    }
}

static JSValue curl_set_slist_opt(JSContext *ctx, TJSCURL *curl, CURLoption id, JSValueConst arr) {
    struct curl_slist *slist = NULL;
    uint32_t len = 0;
    JSValue lenv = JS_GetPropertyStr(ctx, arr, "length");
    if (JS_IsException(lenv)) return JS_EXCEPTION;
    if (JS_ToUint32(ctx, &len, lenv) < 0) {
        JS_FreeValue(ctx, lenv);
        return JS_EXCEPTION;
    }
    JS_FreeValue(ctx, lenv);

    for (uint32_t i = 0; i < len; i++) {
        JSValue item = JS_GetPropertyUint32(ctx, arr, i);
        if (JS_IsException(item)) {
            curl_slist_free_all(slist);
            return JS_EXCEPTION;
        }
        const char *s = JS_ToCString(ctx, item);
        if (!s) {
            JS_FreeValue(ctx, item);
            curl_slist_free_all(slist);
            return JS_EXCEPTION;
        }
        struct curl_slist *new_slist = curl_slist_append(slist, s);
        JS_FreeCString(ctx, s);
        JS_FreeValue(ctx, item);
        if (!new_slist) {
            curl_slist_free_all(slist);
            return JS_ThrowOutOfMemory(ctx);
        }
        slist = new_slist;
    }

    size_t index = curl->gen_slists_len;
    for (size_t i = 0; i < curl->gen_slists_len; i++) {
        if (curl->gen_slists[i].option == id) {
            index = i;
            break;
        }
    }

    if (index == curl->gen_slists_len) {
        void *grown = js_realloc(ctx, curl->gen_slists,
                                 (curl->gen_slists_len + 1) * sizeof(*curl->gen_slists));
        if (!grown) {
            curl_slist_free_all(slist);
            return JS_EXCEPTION;
        }
        curl->gen_slists = grown;
    }

    CURLcode rc = curl_easy_setopt(curl->handle, id, slist);
    if (rc != CURLE_OK) {
        curl_slist_free_all(slist);
        return JS_ThrowPlainError(ctx, "setOpt(%d) failed: %s",
                                  (int) id, curl_easy_strerror(rc));
    }

    if (index == curl->gen_slists_len) {
        curl->gen_slists[index].option = id;
        curl->gen_slists[index].list = slist;
        curl->gen_slists_len++;
    } else {
        struct curl_slist *old = curl->gen_slists[index].list;
        curl->gen_slists[index].list = slist;
        curl_slist_free_all(old);
    }
    if (id == CURLOPT_HTTPHEADER) {
        curl_slist_free_all(curl->request_headers);
        curl->request_headers = NULL;
    }
    return JS_UNDEFINED;
}

/* setOpt(optId, value) — type dispatched by CURLOPTTYPE_* numeric range. */
static JSValue tjs_curl_set_opt(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (argc < 2) return JS_ThrowTypeError(ctx, "setOpt(optId, value) requires 2 arguments");

    int32_t id32;
    if (JS_ToInt32(ctx, &id32, argv[0]) < 0) return JS_EXCEPTION;
    CURLoption id = (CURLoption) id32;
    JSValueConst value = argv[1];

    if (curl_option_is_reserved(id)) {
        return JS_ThrowTypeError(ctx, "setOpt(%d) is reserved by the CURL binding", id32);
    }

    /* Classify option by its numeric type range (CURLOPTTYPE_*, stable since
       curl 7.x). */
    enum { T_LONG, T_OBJ, T_FUNC, T_OFFT, T_BLOB } kind =
#if LIBCURL_VERSION_NUM >= 0x074700
        id32 >= CURLOPTTYPE_BLOB          ? T_BLOB :
#endif
        id32 >= CURLOPTTYPE_OFF_T         ? T_OFFT :
        id32 >= CURLOPTTYPE_FUNCTIONPOINT ? T_FUNC :
        id32 >= CURLOPTTYPE_OBJECTPOINT   ? T_OBJ  : T_LONG;

    CURLcode rc = CURLE_OK;
    switch (kind) {
        case T_LONG: {
            long n;
            if (js_to_curl_long(ctx, value, &n) < 0) return JS_EXCEPTION;
            if (id == CURLOPT_NETRC && n != CURL_NETRC_IGNORED) {
                curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id);
                if (!curl) return JS_EXCEPTION;
                if (curl->state != TJS_CURL_IDLE) return JS_ThrowTypeError(ctx, "Cannot change a file option while a request is in progress");
                TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "curl.setOpt", NULL), (void)0, do { curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id); if (!curl) return (JS_EXCEPTION); if (curl->state != TJS_CURL_IDLE) return JS_ThrowTypeError(ctx, "Cannot change a file option while a request is in progress"); } while (0));
            }
            rc = id == CURLOPT_FOLLOWLOCATION
                ? curl_set_follow_redirects(curl, n)
                : curl_easy_setopt(curl->handle, id, n);
            break;
        }
        case T_OFFT: {
            int64_t n;
            if (JS_ToInt64(ctx, &n, value) < 0) return JS_EXCEPTION;
            rc = curl_easy_setopt(curl->handle, id, (curl_off_t) n);
            break;
        }
        case T_FUNC:
            return JS_ThrowTypeError(ctx, "option %d is a function pointer — not settable from JS", id32);
        case T_OBJ: {
            switch (curl_object_option_kind(id)) {
                case CURL_OBJECT_OPTION_COPIED_STRING: {
                    if (JS_IsNull(value) || JS_IsUndefined(value)) {
                        rc = id == CURLOPT_URL
                            ? curl_set_request_url(ctx, curl, NULL)
                            : curl_easy_setopt(curl->handle, id, NULL);
                        break;
                    }
                    if (!JS_IsString(value)) {
                        return JS_ThrowTypeError(ctx, "setOpt(%d) expects a string", id32);
                    }
                    const char *s = JS_ToCString(ctx, value);
                    if (!s) return JS_EXCEPTION;
                    TJSCapabilityMask file_mask = curl_file_option_mask(id);
                    if (file_mask) {
                        curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id);
                        if (!curl) {
                            JS_FreeCString(ctx, s);
                            return JS_EXCEPTION;
                        }
                        if (curl->state != TJS_CURL_IDLE) {
                            JS_FreeCString(ctx, s);
                            return JS_ThrowTypeError(ctx, "Cannot change a file option while a request is in progress");
                        }
                        TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, file_mask, TJS_CAP_FLAG_REPLACEABLE, "curl.setOpt", s), JS_FreeCString(ctx, s), do { curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id); if (!curl) { JS_FreeCString(ctx, s); return (JS_EXCEPTION); } if (curl->state != TJS_CURL_IDLE) { JS_FreeCString(ctx, s); return JS_ThrowTypeError(ctx, "Cannot change a file option while a request is in progress"); } } while (0));
                    }
                    rc = id == CURLOPT_URL
                        ? curl_set_request_url(ctx, curl, s)
                        : curl_easy_setopt(curl->handle, id, s);
                    JS_FreeCString(ctx, s);
                    break;
                }
                case CURL_OBJECT_OPTION_SLIST:
                    if (JS_IsNull(value) || JS_IsUndefined(value)) {
                        rc = curl_easy_setopt(curl->handle, id, NULL);
                        if (rc == CURLE_OK) {
                            curl_forget_slist(curl, id);
                            if (id == CURLOPT_HTTPHEADER) {
                                curl_slist_free_all(curl->request_headers);
                                curl->request_headers = NULL;
                            }
                        }
                        break;
                    }
                    if (!JS_IsArray(value)) {
                        return JS_ThrowTypeError(ctx, "setOpt(%d) expects an array of strings", id32);
                    }
                    {
                        JSValue result = curl_set_slist_opt(ctx, curl, id, value);
                        if (JS_IsException(result)) return result;
                    }
                    return JS_DupValue(ctx, this_val);
                case CURL_OBJECT_OPTION_POSTFIELDS:
                    if (JS_IsNull(value) || JS_IsUndefined(value)) {
                        rc = curl_easy_setopt(curl->handle, CURLOPT_POSTFIELDS, NULL);
                        break;
                    }
                    return tjs_curl_set_body(ctx, this_val, 1, argv + 1);
                case CURL_OBJECT_OPTION_UNSUPPORTED:
                default:
                    return JS_ThrowTypeError(ctx,
                                             "setOpt(%d) is not a supported object pointer option",
                                             id32);
            }
            break;
        }
#if LIBCURL_VERSION_NUM >= 0x074700
        case T_BLOB: {
            size_t len;
            uint8_t *data = JS_GetAnyBuffer(ctx, &len, value);
            if (!data) return JS_ThrowTypeError(ctx, "blob option expects an ArrayBuffer");
            struct curl_blob blob = { .data = data, .len = len, .flags = CURL_BLOB_COPY };
            rc = curl_easy_setopt(curl->handle, id, &blob);
            break;
        }
#endif
        default:
            return JS_ThrowTypeError(ctx, "option %d has an unsupported type for setOpt()", id32);
    }

    if (rc != CURLE_OK) {
        if (JS_HasException(ctx)) return JS_EXCEPTION;
        return JS_ThrowPlainError(ctx, "setOpt(%d) failed: %s", id32, curl_easy_strerror(rc));
    }
    return JS_DupValue(ctx, this_val);
}

static JSValue curl_info_value(JSContext *ctx, CURL *handle, CURLINFO info) {
    switch (info & CURLINFO_TYPEMASK) {
        case CURLINFO_STRING: {
            char *s = NULL;
            /* PRIVATE yields the TJSCURL pointer, not a C string. */
            if (info == CURLINFO_PRIVATE) return JS_NULL;
            if (curl_easy_getinfo(handle, info, &s) != CURLE_OK || !s) return JS_NULL;
            return JS_NewString(ctx, s);
        }
        case CURLINFO_LONG: {
            long v = 0;
            if (curl_easy_getinfo(handle, info, &v) != CURLE_OK) return JS_NULL;
            return JS_NewInt64(ctx, v);
        }
        case CURLINFO_DOUBLE: {
            double v = 0;
            if (curl_easy_getinfo(handle, info, &v) != CURLE_OK) return JS_NULL;
            return JS_NewFloat64(ctx, v);
        }
        case CURLINFO_OFF_T: {
            curl_off_t v = 0;
            if (curl_easy_getinfo(handle, info, &v) != CURLE_OK) return JS_NULL;
            return JS_NewInt64(ctx, (int64_t) v);
        }
        case CURLINFO_SLIST: {
            /* CURLINFO_PTR shares this bit; it yields no freeable slist. */
            if (info != CURLINFO_COOKIELIST && info != CURLINFO_SSL_ENGINES) return JS_NULL;
            struct curl_slist *list = NULL;
            if (curl_easy_getinfo(handle, info, &list) != CURLE_OK) return JS_NULL;
            JSValue arr = JS_NewArray(ctx);
            uint32_t i = 0;
            for (struct curl_slist *p = list; p; p = p->next)
                JS_SetPropertyUint32(ctx, arr, i++, JS_NewString(ctx, p->data));
            if (list) curl_slist_free_all(list);
            return arr;
        }
        default:
            return JS_NULL;
    }
}

static JSValue tjs_curl_get_info(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);

    if (argc >= 1 && JS_IsNumber(argv[0])) {
        int32_t id;
        if (JS_ToInt32(ctx, &id, argv[0]) < 0) return JS_EXCEPTION;
        return curl_info_value(ctx, curl->handle, (CURLINFO) id);
    }

    /* no-arg: friendly summary */
    JSValue info = JS_NewObject(ctx);
    long response_code = 0;
    curl_easy_getinfo(curl->handle, CURLINFO_RESPONSE_CODE, &response_code);
    JS_DefinePropertyValueStr(ctx, info, "status", JS_NewInt32(ctx, response_code), JS_PROP_C_W_E);

    char *url = NULL;
    curl_easy_getinfo(curl->handle, CURLINFO_EFFECTIVE_URL, &url);
    if (url) JS_DefinePropertyValueStr(ctx, info, "url", JS_NewString(ctx, url), JS_PROP_C_W_E);

    double total_time = 0;
    curl_easy_getinfo(curl->handle, CURLINFO_TOTAL_TIME, &total_time);
    JS_DefinePropertyValueStr(ctx, info, "totalTime", JS_NewFloat64(ctx, total_time), JS_PROP_C_W_E);

    curl_off_t dl = 0, ul = 0;
    curl_easy_getinfo(curl->handle, CURLINFO_SIZE_DOWNLOAD_T, &dl);
    curl_easy_getinfo(curl->handle, CURLINFO_SIZE_UPLOAD_T, &ul);
    JS_DefinePropertyValueStr(ctx, info, "downloadSize", JS_NewInt64(ctx, dl), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, info, "uploadSize", JS_NewInt64(ctx, ul), JS_PROP_C_W_E);

    curl_off_t speed = 0;
    curl_easy_getinfo(curl->handle, CURLINFO_SPEED_DOWNLOAD_T, &speed);
    JS_DefinePropertyValueStr(ctx, info, "downloadSpeed", JS_NewInt64(ctx, speed), JS_PROP_C_W_E);

    long http_version = 0;
    curl_easy_getinfo(curl->handle, CURLINFO_HTTP_VERSION, &http_version);
    JS_DefinePropertyValueStr(ctx, info, "httpVersion", JS_NewInt32(ctx, http_version), JS_PROP_C_W_E);

    return info;
}

#pragma endregion

#pragma region Typed sugar helpers

static JSValue tjs_curl_set_ssl_verify(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    bool verify_peer = JS_ToBool(ctx, argv[0]);
    bool verify_host = argc > 1 ? JS_ToBool(ctx, argv[1]) : verify_peer;
    curl_easy_setopt(curl->handle, CURLOPT_SSL_VERIFYPEER, verify_peer ? 1L : 0L);
    curl_easy_setopt(curl->handle, CURLOPT_SSL_VERIFYHOST, verify_host ? 2L : 0L);
    return JS_DupValue(ctx, this_val);
}

static JSValue curl_set_string_opt(JSContext *ctx, JSValueConst this_val, JSValueConst v, CURLoption opt, const char *api) {
    CURL_THIS(ctx, this_val);
    const char *s = JS_ToCString(ctx, v);
    if (!s) return JS_EXCEPTION;
    TJSCapabilityMask mask = curl_file_option_mask(opt);
    if (mask) {
        curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id);
        if (!curl) {
            JS_FreeCString(ctx, s);
            return JS_EXCEPTION;
        }
        if (curl->state != TJS_CURL_IDLE) {
            JS_FreeCString(ctx, s);
            return JS_ThrowTypeError(ctx, "Cannot change a file option while a request is in progress");
        }
        TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, mask, TJS_CAP_FLAG_REPLACEABLE, api, s), JS_FreeCString(ctx, s), do { curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id); if (!curl) { JS_FreeCString(ctx, s); return (JS_EXCEPTION); } if (curl->state != TJS_CURL_IDLE) { JS_FreeCString(ctx, s); return JS_ThrowTypeError(ctx, "Cannot change a file option while a request is in progress"); } } while (0));
    }
    curl_easy_setopt(curl->handle, opt, s);
    JS_FreeCString(ctx, s);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_ca_bundle(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    return curl_set_string_opt(ctx, this_val, argv[0], CURLOPT_CAINFO, "curl.setCABundle");
}
static JSValue tjs_curl_set_user_agent(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    return curl_set_string_opt(ctx, this_val, argv[0], CURLOPT_USERAGENT, "curl.setUserAgent");
}
static JSValue tjs_curl_set_cookie(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    return curl_set_string_opt(ctx, this_val, argv[0], CURLOPT_COOKIE, "curl.setCookie");
}
static JSValue tjs_curl_set_cookie_file(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    return curl_set_string_opt(ctx, this_val, argv[0], CURLOPT_COOKIEFILE, "curl.setCookieFile");
}
static JSValue tjs_curl_set_cookie_jar(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    return curl_set_string_opt(ctx, this_val, argv[0], CURLOPT_COOKIEJAR, "curl.setCookieJar");
}
static JSValue tjs_curl_set_referer(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    return curl_set_string_opt(ctx, this_val, argv[0], CURLOPT_REFERER, "curl.setReferer");
}
#if LIBCURL_VERSION_NUM >= 0x071800
static JSValue tjs_curl_set_dns_servers(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    return curl_set_string_opt(ctx, this_val, argv[0], CURLOPT_DNS_SERVERS, "curl.setDNSServers");
}
#endif
static JSValue tjs_curl_set_interface(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    return curl_set_string_opt(ctx, this_val, argv[0], CURLOPT_INTERFACE, "curl.setInterface");
}

static JSValue tjs_curl_set_accept_encoding(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    /* empty string => all encodings libcurl was built with */
    const char *enc = argc > 0 && JS_IsString(argv[0]) ? JS_ToCString(ctx, argv[0]) : NULL;
    curl_easy_setopt(curl->handle, CURLOPT_ACCEPT_ENCODING, enc ? enc : "");
    if (enc) JS_FreeCString(ctx, enc);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_basic_auth(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    const char *user = JS_ToCString(ctx, argv[0]);
    const char *pass = argc > 1 ? JS_ToCString(ctx, argv[1]) : NULL;
    if (user) {
        curl_easy_setopt(curl->handle, CURLOPT_HTTPAUTH, (long) CURLAUTH_BASIC);
        curl_easy_setopt(curl->handle, CURLOPT_USERNAME, user);
        if (pass) curl_easy_setopt(curl->handle, CURLOPT_PASSWORD, pass);
    }
    if (user) JS_FreeCString(ctx, user);
    if (pass) JS_FreeCString(ctx, pass);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_bearer(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    const char *token = JS_ToCString(ctx, argv[0]);
    if (!token) return JS_EXCEPTION;
    curl_easy_setopt(curl->handle, CURLOPT_HTTPAUTH, (long) CURLAUTH_BEARER);
    curl_easy_setopt(curl->handle, CURLOPT_XOAUTH2_BEARER, token);
    JS_FreeCString(ctx, token);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_proxy(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    const char *proxy = JS_ToCString(ctx, argv[0]);
    if (!proxy) return JS_EXCEPTION;
    curl_easy_setopt(curl->handle, CURLOPT_PROXY, proxy);
    JS_FreeCString(ctx, proxy);

    if (argc > 1 && JS_IsString(argv[1])) {
        const char *type = JS_ToCString(ctx, argv[1]);
        if (type) {
            long t = -1;
            if (strcmp(type, "http") == 0) t = CURLPROXY_HTTP;
            else if (strcmp(type, "https") == 0) t = CURLPROXY_HTTPS;
            else if (strcmp(type, "socks4") == 0) t = CURLPROXY_SOCKS4;
            else if (strcmp(type, "socks4a") == 0) t = CURLPROXY_SOCKS4A;
            else if (strcmp(type, "socks5") == 0) t = CURLPROXY_SOCKS5;
            else if (strcmp(type, "socks5h") == 0) t = CURLPROXY_SOCKS5_HOSTNAME;
            if (t >= 0) curl_easy_setopt(curl->handle, CURLOPT_PROXYTYPE, t);
            JS_FreeCString(ctx, type);
        }
    }
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_max_redirects(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    int32_t max;
    if (JS_ToInt32(ctx, &max, argv[0]) < 0) return JS_EXCEPTION;
    curl_easy_setopt(curl->handle, CURLOPT_MAXREDIRS, (long) max);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_connect_timeout(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    int32_t timeout;
    if (JS_ToInt32(ctx, &timeout, argv[0]) < 0) return JS_EXCEPTION;
    curl_easy_setopt(curl->handle, CURLOPT_CONNECTTIMEOUT_MS, (long) timeout);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_low_speed(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    int32_t limit = 0, time_s = 0;
    if (JS_ToInt32(ctx, &limit, argv[0]) < 0) return JS_EXCEPTION;
    if (argc > 1 && JS_ToInt32(ctx, &time_s, argv[1]) < 0) return JS_EXCEPTION;
    curl_easy_setopt(curl->handle, CURLOPT_LOW_SPEED_LIMIT, (long) limit);
    curl_easy_setopt(curl->handle, CURLOPT_LOW_SPEED_TIME, (long) time_s);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_keepalive(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    bool on = JS_ToBool(ctx, argv[0]);
    curl_easy_setopt(curl->handle, CURLOPT_TCP_KEEPALIVE, on ? 1L : 0L);
    if (argc > 1) {
        int32_t idle; if (JS_ToInt32(ctx, &idle, argv[1]) == 0)
            curl_easy_setopt(curl->handle, CURLOPT_TCP_KEEPIDLE, (long) idle);
    }
    if (argc > 2) {
        int32_t intvl; if (JS_ToInt32(ctx, &intvl, argv[2]) == 0)
            curl_easy_setopt(curl->handle, CURLOPT_TCP_KEEPINTVL, (long) intvl);
    }
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_verbose(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    curl->verbose = JS_ToBool(ctx, argv[0]);
    curl_easy_setopt(curl->handle, CURLOPT_VERBOSE,
                     (curl->verbose || !JS_IsUndefined(curl->on_debug)) ? 1L : 0L);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_http_version(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    const char *version = JS_ToCString(ctx, argv[0]);
    if (!version) return JS_EXCEPTION;
    long v = CURL_HTTP_VERSION_NONE;
    if (strcmp(version, "1.0") == 0) v = CURL_HTTP_VERSION_1_0;
    else if (strcmp(version, "1.1") == 0) v = CURL_HTTP_VERSION_1_1;
    else if (strcmp(version, "2") == 0 || strcmp(version, "2.0") == 0) v = CURL_HTTP_VERSION_2_0;
    else if (strcmp(version, "2TLS") == 0) v = CURL_HTTP_VERSION_2TLS;
#ifdef CURL_HTTP_VERSION_3
    else if (strcmp(version, "3") == 0) v = CURL_HTTP_VERSION_3;
#endif
    CURLcode rc = curl_easy_setopt(curl->handle, CURLOPT_HTTP_VERSION, v);
    JS_FreeCString(ctx, version);
    if (rc != CURLE_OK) {
        return JS_ThrowPlainError(ctx, "setHTTPVersion failed (CURLcode %d): %s",
                                  (int) rc, curl_easy_strerror(rc));
    }
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_range(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    int64_t start, end = -1;
    if (JS_ToInt64(ctx, &start, argv[0]) < 0) return JS_EXCEPTION;
    if (argc > 1 && !JS_IsUndefined(argv[1])) JS_ToInt64(ctx, &end, argv[1]);

    char range[64];
    if (end >= 0) snprintf(range, sizeof(range), "%lld-%lld", (long long) start, (long long) end);
    else snprintf(range, sizeof(range), "%lld-", (long long) start);
    curl_easy_setopt(curl->handle, CURLOPT_RANGE, range);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_share(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    TJSShare *sh = JS_GetOpaque2(ctx, argv[0], tjs_share_class_id);
    if (!sh) return JS_EXCEPTION;
    curl_easy_setopt(curl->handle, CURLOPT_SHARE, sh->share);
    JS_FreeValue(ctx, curl->share_obj);
    curl->share_obj = JS_DupValue(ctx, argv[0]); /* keep the Share alive */
    return JS_DupValue(ctx, this_val);
}

#pragma endregion

#pragma region Upload / mime

static JSValue tjs_curl_set_upload_stream(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (curl->state != TJS_CURL_IDLE)
        return JS_ThrowTypeError(ctx, "Cannot change the request body while a request is in progress");
    if (argc < 1 || !JS_IsFunction(ctx, argv[0]))
        return JS_ThrowTypeError(ctx, "setUploadStream requires a read callback");
    curl_clear_body_resources(JS_GetRuntime(ctx), curl);
    CURLcode rc = curl_easy_setopt(curl->handle, CURLOPT_POST, 1L);
    if (rc == CURLE_OK) rc = curl_easy_setopt(curl->handle, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t) -1);
    if (rc == CURLE_OK) rc = curl_easy_setopt(curl->handle, CURLOPT_READFUNCTION, stream_read_callback);
    if (rc == CURLE_OK) rc = curl_easy_setopt(curl->handle, CURLOPT_READDATA, curl);
    if (rc != CURLE_OK) {
        curl_clear_body_resources(JS_GetRuntime(ctx), curl);
        return JS_ThrowPlainError(ctx, "setUploadStream failed: %s", curl_easy_strerror(rc));
    }
    curl->on_upload = JS_DupValue(ctx, argv[0]);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_upload_data(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (curl->state != TJS_CURL_IDLE)
        return JS_ThrowTypeError(ctx, "Cannot change the request body while a request is in progress");

    size_t len = 0;
    const uint8_t *data;
    const char *cstr = NULL;
    if (JS_IsString(argv[0])) {
        cstr = JS_ToCStringLen(ctx, &len, argv[0]);
        if (!cstr) return JS_EXCEPTION;
        data = (const uint8_t *) cstr;
    } else {
        data = JS_GetAnyBuffer(ctx, &len, argv[0]);
        if (!data) return JS_ThrowTypeError(ctx, "upload data must be a string, ArrayBuffer or TypedArray");
    }

    curl_clear_body_resources(JS_GetRuntime(ctx), curl);

    curl->upload_data = js_malloc(ctx, len ? len : 1);
    if (!curl->upload_data) { if (cstr) JS_FreeCString(ctx, cstr); return JS_EXCEPTION; }
    memcpy(curl->upload_data, data, len);
    curl->upload_size = len;
    curl->upload_offset = 0;
    if (cstr) JS_FreeCString(ctx, cstr);

    curl_easy_setopt(curl->handle, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(curl->handle, CURLOPT_READFUNCTION, read_callback);
    curl_easy_setopt(curl->handle, CURLOPT_READDATA, curl);
    curl_easy_setopt(curl->handle, CURLOPT_INFILESIZE_LARGE, (curl_off_t) len);
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_set_upload_file(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (curl->state != TJS_CURL_IDLE)
        return JS_ThrowTypeError(ctx, "Cannot change the request body while a request is in progress");
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) return JS_EXCEPTION;

    curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id);
    if (!curl) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }
    if (curl->state != TJS_CURL_IDLE) {
        JS_FreeCString(ctx, path);
        return JS_ThrowTypeError(ctx, "Cannot change the request body while a request is in progress");
    }
    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "curl.setUploadFile", path), JS_FreeCString(ctx, path), do { curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id); if (!curl) { JS_FreeCString(ctx, path); return (JS_EXCEPTION); } if (curl->state != TJS_CURL_IDLE) { JS_FreeCString(ctx, path); return JS_ThrowTypeError(ctx, "Cannot change the request body while a request is in progress"); } } while (0));

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        JS_FreeCString(ctx, path);
        return JS_ThrowPlainError(ctx, "cannot open upload file");
    }
    JS_FreeCString(ctx, path);

    curl_clear_body_resources(JS_GetRuntime(ctx), curl);
    curl->upload_fp = fp;

    /* default READFUNCTION uses fread() on READDATA as a FILE* */
    curl_easy_setopt(curl->handle, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(curl->handle, CURLOPT_READFUNCTION, NULL);
    curl_easy_setopt(curl->handle, CURLOPT_READDATA, fp);

    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz >= 0) curl_easy_setopt(curl->handle, CURLOPT_INFILESIZE_LARGE, (curl_off_t) sz);
    return JS_DupValue(ctx, this_val);
}

/* setMimePost([{ name, data?|file?, filename?, type? }, ...]) */
static JSValue tjs_curl_set_mime_post(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (curl->state != TJS_CURL_IDLE)
        return JS_ThrowTypeError(ctx, "Cannot change the request body while a request is in progress");
    if (!JS_IsObject(argv[0])) return JS_ThrowTypeError(ctx, "setMimePost expects an array of parts");

    /* Property reads can run JS, so the existing body is replaced only after
     * the new mime tree is fully built. */
    uint32_t len = 0;
    char *file_path = NULL;
    size_t file_count = 0;
    JSValue lenv = JS_GetPropertyStr(ctx, argv[0], "length");
    if (JS_IsException(lenv)) return JS_EXCEPTION;
    if (JS_ToUint32(ctx, &len, lenv) < 0) {
        JS_FreeValue(ctx, lenv);
        return JS_EXCEPTION;
    }
    JS_FreeValue(ctx, lenv);

    curl_mime *mime = curl_mime_init(curl->handle);
    if (!mime) return JS_ThrowOutOfMemory(ctx);

    for (uint32_t i = 0; i < len; i++) {
        JSValue part = JS_GetPropertyUint32(ctx, argv[0], i);
        if (JS_IsException(part)) goto fail;
        if (!JS_IsObject(part)) {
            JS_FreeValue(ctx, part);
            JS_ThrowTypeError(ctx, "setMimePost parts must be objects");
            goto fail;
        }
        curl_mimepart *mp = curl_mime_addpart(mime);
        if (!mp) {
            JS_FreeValue(ctx, part);
            JS_ThrowOutOfMemory(ctx);
            goto fail;
        }

        JSValue jn = JS_GetPropertyStr(ctx, part, "name");
        JSValue jfile = JS_GetPropertyStr(ctx, part, "file");
        JSValue jdata = JS_GetPropertyStr(ctx, part, "data");
        JSValue jfn = JS_GetPropertyStr(ctx, part, "filename");
        JSValue jtype = JS_GetPropertyStr(ctx, part, "type");
        bool ok = !JS_IsException(jn) && !JS_IsException(jfile) && !JS_IsException(jdata) &&
                  !JS_IsException(jfn) && !JS_IsException(jtype);

        if (ok && JS_IsString(jn)) {
            const char *name = JS_ToCString(ctx, jn);
            if (name) { curl_mime_name(mp, name); JS_FreeCString(ctx, name); }
            else ok = false;
        }
        if (ok && JS_IsString(jfile)) {
            const char *f = JS_ToCString(ctx, jfile);
            if (f) {
                file_count++;
                if (file_count == 1) {
                    file_path = js_strdup(ctx, f);
                    if (!file_path) ok = false;
                } else if (file_count == 2) {
                    js_free(ctx, file_path);
                    file_path = NULL;
                }
                if (curl_mime_filedata(mp, f) != CURLE_OK) ok = false;
                JS_FreeCString(ctx, f);
            }
            else ok = false;
        } else if (ok && !JS_IsUndefined(jdata)) {
            size_t dlen = 0;
            const char *cstr = NULL;
            const uint8_t *data;
            if (JS_IsString(jdata)) { cstr = JS_ToCStringLen(ctx, &dlen, jdata); data = (const uint8_t *) cstr; }
            else data = JS_GetAnyBuffer(ctx, &dlen, jdata);
            if (data) {
                curl_mime_data(mp, (const char *) data, dlen);
            } else {
                if (!JS_HasException(ctx))
                    JS_ThrowTypeError(ctx, "mime part data must be a string, ArrayBuffer or TypedArray");
                ok = false;
            }
            if (cstr) JS_FreeCString(ctx, cstr);
        }
        if (ok && JS_IsString(jfn)) {
            const char *fn = JS_ToCString(ctx, jfn);
            if (fn) { curl_mime_filename(mp, fn); JS_FreeCString(ctx, fn); }
            else ok = false;
        }
        if (ok && JS_IsString(jtype)) {
            const char *t = JS_ToCString(ctx, jtype);
            if (t) { curl_mime_type(mp, t); JS_FreeCString(ctx, t); }
            else ok = false;
        }

        JS_FreeValue(ctx, jn);
        JS_FreeValue(ctx, jfile);
        JS_FreeValue(ctx, jdata);
        JS_FreeValue(ctx, jfn);
        JS_FreeValue(ctx, jtype);
        JS_FreeValue(ctx, part);
        if (!ok) goto fail;
    }

    curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id);
    if (!curl) goto fail;
    if (curl->state != TJS_CURL_IDLE) { /* a getter started a transfer */
        JS_ThrowTypeError(ctx, "Cannot change the request body while a request is in progress");
        goto fail;
    }
    if (file_count != 0) {
        TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE, "curl.setMimePost", file_count == 1 ? file_path : NULL), (js_free(ctx, file_path), curl_mime_free(mime)), do { curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id); if (!curl) { js_free(ctx, file_path); curl_mime_free(mime); return (JS_EXCEPTION); } if (curl->state != TJS_CURL_IDLE) { js_free(ctx, file_path); curl_mime_free(mime); return JS_ThrowTypeError(ctx, "Cannot change the request body while a request is in progress"); } } while (0));
        js_free(ctx, file_path);
        file_path = NULL;
    }
    curl_clear_body_resources(JS_GetRuntime(ctx), curl);
    curl->mime = mime;
    curl_easy_setopt(curl->handle, CURLOPT_MIMEPOST, mime);
    return JS_DupValue(ctx, this_val);

fail:
    js_free(ctx, file_path);
    curl_mime_free(mime);
    return JS_EXCEPTION;
}

#pragma endregion

#pragma region Execution

static void curl_reset_buffers(TJSCURL *curl) {
    dbuf_free(&curl->response_body);
    dbuf_free(&curl->response_headers);
    tjs_dbuf_init(curl->ctx, &curl->response_body);
    tjs_dbuf_init(curl->ctx, &curl->response_headers);
    curl->headers_complete_fired = false;
    curl->header_status_code = 0;
    curl->upload_offset = 0;
    curl->send_paused = false;
    curl->recv_paused = false;
    curl->recv_pause_requested = false;
    if (curl->upload_fp) fseek(curl->upload_fp, 0, SEEK_SET);
}

static JSValue tjs_curl_perform(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);

    TJSConnPool *pool = curl->pool;
    if (!pool) return JS_ThrowTypeError(ctx, "ConnPool is closed");
    if (connpool_require_open(ctx, pool) < 0)
        return JS_EXCEPTION;
    if (pool->callback_depth > 0)
        return JS_ThrowTypeError(ctx, "Cannot perform a CURL request from within a callback");
    if (curl->state != TJS_CURL_IDLE || TJS_IsPromisePending(ctx, &curl->promise))
        return JS_ThrowTypeError(ctx, "Request already in progress");

    uint64_t request_generation = curl->request_generation;
    TJS_CAPABILITY_REVALIDATE(
        curl_transfer_capability(ctx, curl, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "curl.perform"),
        (void)0, {
            curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id);
            if (!curl) return JS_EXCEPTION;
            pool = curl->pool;
            if (connpool_require_open(ctx, pool) < 0) return JS_EXCEPTION;
            if (curl->request_generation != request_generation)
                return JS_ThrowTypeError(ctx, "request authorization scope changed during capability check");
            if (curl->state != TJS_CURL_IDLE || TJS_IsPromisePending(ctx, &curl->promise))
                return JS_ThrowTypeError(ctx, "Request already in progress");
        });

    curl_reset_buffers(curl);

    /* INIT hooks can close/reset this request or attempt another perform().
     * Reserve its phase, but publish the capability only after revalidation. */
    curl->state = TJS_CURL_STARTING;
    TJSPromise pending;
    JSValue promise = TJS_InitPromise(ctx, &pending);
    if (JS_IsException(promise)) {
        if (curl->state == TJS_CURL_STARTING) curl->state = TJS_CURL_IDLE;
        return JS_EXCEPTION;
    }
    pool = curl->pool;
    if (connpool_require_open(ctx, pool) < 0)
        goto init_failed;
    if (curl->state != TJS_CURL_STARTING ||
        curl->request_generation != request_generation) {
        JS_ThrowTypeError(ctx, "Request changed during Promise initialization");
        goto init_failed;
    }

    curl->promise = pending;
    curl->self_obj = JS_DupValue(ctx, this_val);

    CURLMcode mc = curl_multi_add_handle(pool->multi_handle, curl->handle);
    if (mc != CURLM_OK) {
        curl->state = TJS_CURL_IDLE;
        TJS_FreePromise(ctx, &curl->promise);
        curl_release_self(ctx, curl);
        JS_FreeValue(ctx, promise);
        return JS_ThrowPlainError(ctx, "curl_multi_add_handle failed: %s", curl_multi_strerror(mc));
    }
    curl->state = TJS_CURL_ACTIVE;

    int running;
    MSACT(pool, pool->multi_handle, CURL_SOCKET_TIMEOUT, 0, &running);
    if (pool->multi_handle) {
        kick_prep_once(pool);
    }

    return promise;

init_failed:
    if (curl->state == TJS_CURL_STARTING) curl->state = TJS_CURL_IDLE;
    TJS_FreePromise(ctx, &pending);
    JS_FreeValue(ctx, promise);
    return JS_EXCEPTION;
}

static JSValue tjs_curl_abort(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (curl->state == TJS_CURL_STARTING) {
        curl->state = TJS_CURL_IDLE;
        return JS_UNDEFINED;
    }
    if (curl->state != TJS_CURL_ACTIVE) return JS_UNDEFINED;

    // Prevent abort while inside a callback - would cause UAF
    if (curl->in_callback) {
        return JS_ThrowTypeError(ctx, "Cannot abort() from within a callback");
    }
    if (curl->pool && curl->pool->callback_depth > 0) {
        return JS_ThrowTypeError(ctx, "Cannot abort() from within a ConnPool callback");
    }

    TJSConnPool *pool = curl->pool;
    TJSPromise promise = curl->promise;
    TJS_ClearPromise(ctx, &curl->promise);
    JSValue self = curl_take_self(curl);
    curl->state = TJS_CURL_IDLE;
    curl->headers_complete_fired = false;
    curl->header_status_code = 0;
    curl->send_paused = false;
    curl->recv_paused = false;
    curl->recv_pause_requested = false;

    if (pool && pool->multi_handle) {
        curl_multi_remove_handle(pool->multi_handle, curl->handle);
        int running = 0;
        MSACT(pool, pool->multi_handle, CURL_SOCKET_TIMEOUT, 0, &running);
        if (pool->multi_handle) check_multi_info(pool);
        if (pool->multi_handle) kick_prep_once(pool);
    }
    if (TJS_IsPromisePending(ctx, &promise)) {
        JSValue err = build_error(ctx, NULL, CURLE_ABORTED_BY_CALLBACK);
        TJS_SettlePromise(ctx, &promise, true, 1, &err);
    }
    JS_FreeValue(ctx, self);
    return JS_UNDEFINED;
}

static JSValue tjs_curl_pause_recv(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (curl->state != TJS_CURL_ACTIVE || curl->recv_paused) {
        return JS_DupValue(ctx, this_val);
    }
    if (curl->in_callback) {
        curl->recv_pause_requested = true;
        return JS_DupValue(ctx, this_val);
    }

    CURLcode rc = curl_easy_pause(curl->handle, CURLPAUSE_RECV | (curl->send_paused ? CURLPAUSE_SEND : 0));
    if (rc != CURLE_OK) {
        return JS_ThrowPlainError(ctx, "pauseRecv() failed: %s", curl_easy_strerror(rc));
    }
    curl->recv_paused = true;
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_resume_recv(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (curl->in_callback) {
        return JS_ThrowTypeError(ctx, "Cannot resumeRecv() from within a callback");
    }
    if (curl->state != TJS_CURL_ACTIVE || !curl->recv_paused) {
        return JS_DupValue(ctx, this_val);
    }

    curl->recv_paused = false;
    curl->recv_pause_requested = false;
    CURLcode rc = curl_easy_pause(curl->handle, curl->send_paused ? CURLPAUSE_SEND : CURLPAUSE_CONT);
    if (rc != CURLE_OK) {
        curl->recv_paused = true;
        return JS_ThrowPlainError(ctx, "resumeRecv() failed: %s", curl_easy_strerror(rc));
    }
    if (curl->pool && curl->pool->multi_handle) {
        kick_prep_once(curl->pool);
    }
    return JS_DupValue(ctx, this_val);
}

static JSValue tjs_curl_resume_send(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (curl->state != TJS_CURL_ACTIVE || !curl->send_paused) return JS_UNDEFINED;
    if (curl->in_callback || curl->pool->callback_depth > 0)
        return JS_ThrowTypeError(ctx, "Cannot resumeSend() from within a callback");
    curl->send_paused = false;
    CURLcode rc = curl_easy_pause(curl->handle, curl->recv_paused ? CURLPAUSE_RECV : CURLPAUSE_CONT);
    if (rc != CURLE_OK) {
        curl->send_paused = true;
        return JS_ThrowPlainError(ctx, "resumeSend() failed: %s", curl_easy_strerror(rc));
    }
    if (curl->pool && curl->pool->multi_handle) kick_prep_once(curl->pool);
    return JS_UNDEFINED;
}

static JSValue tjs_curl_perform_sync(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);
    if (connpool_require_open(ctx, curl->pool) < 0)
        return JS_EXCEPTION;
    if (curl->state != TJS_CURL_IDLE)
        return JS_ThrowTypeError(ctx, "Request already in progress");
    if (curl->pool->callback_depth > 0)
        return JS_ThrowTypeError(ctx, "Cannot perform a CURL request from within a callback");

    uint64_t request_generation = curl->request_generation;
    TJS_CAPABILITY_REVALIDATE(
        curl_transfer_capability(ctx, curl, TJS_CAP_FLAG_REPLACEABLE, "curl.performSync"),
        (void)0, {
            curl = JS_GetOpaque2(ctx, this_val, tjs_curl_class_id);
            if (!curl || connpool_require_open(ctx, curl->pool) < 0)
                return JS_EXCEPTION;
            if (curl->request_generation != request_generation)
                return JS_ThrowTypeError(ctx, "request authorization scope changed during capability check");
            if (curl->state != TJS_CURL_IDLE)
                return JS_ThrowTypeError(ctx, "Request already in progress");
        });

    if (!JS_IsUndefined(curl->on_upload))
        return JS_ThrowTypeError(ctx, "Streaming uploads require perform()");
    curl_reset_buffers(curl);

    /* curl_easy_perform on the handle directly; never touches the multi pool. */
    curl->state = TJS_CURL_SYNC;
    CURLcode res = curl_easy_perform(curl->handle);
    curl->state = TJS_CURL_IDLE;

    if (res != CURLE_OK) {
        return JS_Throw(ctx, build_error(ctx, curl->error_buffer, res));
    }

    curl_easy_getinfo(curl->handle, CURLINFO_RESPONSE_CODE, &curl->response_code);
    char *url = NULL;
    curl_easy_getinfo(curl->handle, CURLINFO_EFFECTIVE_URL, &url);
    if (url) {
        if (curl->effective_url) js_free(ctx, curl->effective_url);
        curl->effective_url = js_strdup(ctx, url);
    }
    return build_response(ctx, curl);
}

static JSValue tjs_curl_reset(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    CURL_THIS(ctx, this_val);

    // Prevent reset while inside a callback - would cause UAF
    if (curl->in_callback) {
        return JS_ThrowTypeError(ctx, "Cannot reset() from within a callback");
    }
    /* Only an in-flight reset calls curl_multi_remove_handle(). */
    if (curl->state == TJS_CURL_ACTIVE && curl->pool && curl->pool->callback_depth > 0) {
        return JS_ThrowTypeError(ctx, "Cannot reset() from within a ConnPool callback");
    }

    if (curl->state == TJS_CURL_ACTIVE && curl->pool && curl->pool->multi_handle) {
        curl_multi_remove_handle(curl->pool->multi_handle, curl->handle);
    }
    curl->state = TJS_CURL_IDLE;

    curl_easy_reset(curl->handle);
    curl_apply_default_opts(curl);
    curl_clear_request_resources(JS_GetRuntime(ctx), curl);
    js_free(ctx, curl->request_url);
    curl->request_url = NULL;
    curl->request_generation++;

    dbuf_free(&curl->response_body);
    dbuf_free(&curl->response_headers);
    tjs_dbuf_init(ctx, &curl->response_body);
    tjs_dbuf_init(ctx, &curl->response_headers);
    curl->headers_complete_fired = false;
    curl->header_status_code = 0;
    curl->stream_mode = false;
    curl->verbose = false;
    curl->send_paused = false;
    curl->recv_paused = false;
    curl->recv_pause_requested = false;

    JS_FreeValue(ctx, curl->on_data); curl->on_data = JS_UNDEFINED;
    JS_FreeValue(ctx, curl->on_progress); curl->on_progress = JS_UNDEFINED;
    JS_FreeValue(ctx, curl->on_header); curl->on_header = JS_UNDEFINED;
    JS_FreeValue(ctx, curl->on_headers_complete); curl->on_headers_complete = JS_UNDEFINED;
    JS_FreeValue(ctx, curl->on_debug); curl->on_debug = JS_UNDEFINED;
    JS_FreeValue(ctx, curl->share_obj); curl->share_obj = JS_UNDEFINED;

    JSValue self = curl_take_self(curl);
    if (TJS_IsPromisePending(ctx, &curl->promise)) {
        JSValue err = build_error(ctx, NULL, CURLE_ABORTED_BY_CALLBACK);
        TJS_SettlePromise(ctx, &curl->promise, true, 1, &err);
    }
    JS_FreeValue(ctx, self);

    return JS_UNDEFINED;
}

#pragma endregion

#pragma region Share class

static JSValue tjs_share_constructor(JSContext *ctx, JSValueConst new_target, int argc, JSValueConst *argv) {
    JSValue obj = JS_NewObjectClass(ctx, tjs_share_class_id);
    if (JS_IsException(obj)) return obj;

    TJSShare *sh = js_mallocz(ctx, sizeof(TJSShare));
    if (!sh) { JS_FreeValue(ctx, obj); return JS_EXCEPTION; }

    sh->share = curl_share_init();
    if (!sh->share) { js_free(ctx, sh); JS_FreeValue(ctx, obj); return JS_ThrowOutOfMemory(ctx); }

    /* single-threaded module: no lock callbacks needed */
    curl_share_setopt(sh->share, CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE);
    curl_share_setopt(sh->share, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
    curl_share_setopt(sh->share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
    curl_share_setopt(sh->share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);

    JS_SetOpaque(obj, sh);
    return obj;
}

#pragma endregion

#pragma region Module static functions

static JSValue tjs_curl_static_strerror(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    int32_t code;
    if (argc == 0 || JS_ToInt32(ctx, &code, argv[0]) < 0)
        return JS_ThrowTypeError(ctx, "strerror expects an integer code");
    return JS_NewString(ctx, curl_easy_strerror((CURLcode) code));
}

static JSValue tjs_curl_static_escape(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    size_t len;
    const char *s = JS_ToCStringLen(ctx, &len, argv[0]);
    if (!s) return JS_EXCEPTION;
    char *out = curl_easy_escape(NULL, s, (int) len);
    JS_FreeCString(ctx, s);
    JSValue r = out ? JS_NewString(ctx, out) : JS_NULL;
    if (out) curl_free(out);
    return r;
}

static JSValue tjs_curl_static_unescape(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    size_t len;
    const char *s = JS_ToCStringLen(ctx, &len, argv[0]);
    if (!s) return JS_EXCEPTION;
    int outlen = 0;
    char *out = curl_easy_unescape(NULL, s, (int) len, &outlen);
    JS_FreeCString(ctx, s);
    JSValue r = out ? JS_NewStringLen(ctx, out, outlen) : JS_NULL;
    if (out) curl_free(out);
    return r;
}

#pragma endregion

#pragma region Proto Tables

static const JSCFunctionListEntry tjs_curl_proto_funcs[] = {
    TJS_CFUNC_DEF("setUrl", 1, tjs_curl_set_url),
    TJS_CFUNC_DEF("setMethod", 1, tjs_curl_set_method),
    TJS_CFUNC_DEF("setHeaders", 1, tjs_curl_set_headers),
    TJS_CFUNC_DEF("getHeaders", 0, tjs_curl_get_headers),
    TJS_CFUNC_DEF("setBody", 1, tjs_curl_set_body),
    TJS_CFUNC_DEF("setTimeout", 1, tjs_curl_set_timeout),
    TJS_CFUNC_DEF("setFollowRedirects", 1, tjs_curl_set_follow_redirects),

    /* generic escape hatch: near-complete libcurl access */
    TJS_CFUNC_DEF("setOpt", 2, tjs_curl_set_opt),
    TJS_CFUNC_DEF("getInfo", 0, tjs_curl_get_info),

    /* callbacks */
    TJS_CFUNC_DEF("onProgress", 1, tjs_curl_on_progress),
    TJS_CFUNC_DEF("onHeader", 1, tjs_curl_on_header),
    TJS_CFUNC_DEF("onHeadersComplete", 1, tjs_curl_on_headers_complete),
    TJS_CFUNC_DEF("onDebug", 1, tjs_curl_on_debug),
    TJS_CFUNC_DEF("setStreamMode", 1, tjs_curl_set_stream_mode),
    TJS_CFUNC_DEF("onData", 1, tjs_curl_on_data),

    /* execution */
    TJS_CFUNC_DEF("perform", 0, tjs_curl_perform),
    TJS_CFUNC_DEF("performSync", 0, tjs_curl_perform_sync),
    TJS_CFUNC_DEF("abort", 0, tjs_curl_abort),
    TJS_CFUNC_DEF("pauseRecv", 0, tjs_curl_pause_recv),
    TJS_CFUNC_DEF("resumeRecv", 0, tjs_curl_resume_recv),
    TJS_CFUNC_DEF("resumeSend", 0, tjs_curl_resume_send),
    TJS_CFUNC_DEF("reset", 0, tjs_curl_reset),

    /* SSL/TLS */
    TJS_CFUNC_DEF("setSSLVerify", 1, tjs_curl_set_ssl_verify),
    TJS_CFUNC_DEF("setCABundle", 1, tjs_curl_set_ca_bundle),

    /* network */
    TJS_CFUNC_DEF("setProxy", 2, tjs_curl_set_proxy),
    TJS_CFUNC_DEF("setInterface", 1, tjs_curl_set_interface),
#if LIBCURL_VERSION_NUM >= 0x071800
    TJS_CFUNC_DEF("setDNSServers", 1, tjs_curl_set_dns_servers),
#endif
    TJS_CFUNC_DEF("setKeepAlive", 1, tjs_curl_set_keepalive),
    TJS_CFUNC_DEF("setLowSpeedLimit", 1, tjs_curl_set_low_speed),

    /* HTTP */
    TJS_CFUNC_DEF("setUserAgent", 1, tjs_curl_set_user_agent),
    TJS_CFUNC_DEF("setCookie", 1, tjs_curl_set_cookie),
    TJS_CFUNC_DEF("setCookieFile", 1, tjs_curl_set_cookie_file),
    TJS_CFUNC_DEF("setCookieJar", 1, tjs_curl_set_cookie_jar),
    TJS_CFUNC_DEF("setReferer", 1, tjs_curl_set_referer),
    TJS_CFUNC_DEF("setMaxRedirects", 1, tjs_curl_set_max_redirects),
    TJS_CFUNC_DEF("setHTTPVersion", 1, tjs_curl_set_http_version),
    TJS_CFUNC_DEF("setRange", 1, tjs_curl_set_range),
    TJS_CFUNC_DEF("setAcceptEncoding", 1, tjs_curl_set_accept_encoding),
    TJS_CFUNC_DEF("setBasicAuth", 1, tjs_curl_set_basic_auth),
    TJS_CFUNC_DEF("setBearerToken", 1, tjs_curl_set_bearer),

    /* upload / multipart */
    TJS_CFUNC_DEF("setUploadData", 1, tjs_curl_set_upload_data),
    TJS_CFUNC_DEF("setUploadStream", 1, tjs_curl_set_upload_stream),
    TJS_CFUNC_DEF("setUploadFile", 1, tjs_curl_set_upload_file),
    TJS_CFUNC_DEF("setMimePost", 1, tjs_curl_set_mime_post),

    /* sharing */
    TJS_CFUNC_DEF("setShare", 1, tjs_curl_set_share),

    /* timeouts / debug */
    TJS_CFUNC_DEF("setConnectTimeout", 1, tjs_curl_set_connect_timeout),
    TJS_CFUNC_DEF("setVerbose", 1, tjs_curl_set_verbose),
};

static const JSCFunctionListEntry tjs_connpool_proto_funcs[] = {
    TJS_CFUNC_DEF("getActiveCount", 0, tjs_connpool_get_active_count),
    TJS_CFUNC_DEF("close", 0, tjs_connpool_close),
    TJS_CFUNC_DEF("process", 0, tjs_connpool_process),
    TJS_CFUNC_DEF("setMaxPipelineLength", 1, tjs_connpool_set_max_pipeline_length),
    TJS_CFUNC_DEF("setMaxConcurrentStreams", 1, tjs_connpool_set_max_concurrent_streams),
    TJS_CGETSET_DEF("onerror", tjs_connpool_get_onerror, tjs_connpool_set_onerror),
};

#pragma endregion

#pragma region Module Initialization

/* Populate ns.CURLOPT with hardcoded commonly-used options.
   Avoids curl_easy_option_* which requires 7.73+. */
#define CURLOPT_ENTRY(name) { #name, name }
static void export_curlopt_table(JSContext *ctx, JSValue ns) {
    static const struct { const char *name; int id; } opts[] = {
        CURLOPT_ENTRY(CURLOPT_URL),
        CURLOPT_ENTRY(CURLOPT_PORT),
        CURLOPT_ENTRY(CURLOPT_TIMEOUT),
        CURLOPT_ENTRY(CURLOPT_CONNECTTIMEOUT),
        CURLOPT_ENTRY(CURLOPT_DNS_CACHE_TIMEOUT),
        CURLOPT_ENTRY(CURLOPT_LOW_SPEED_LIMIT),
        CURLOPT_ENTRY(CURLOPT_LOW_SPEED_TIME),
        CURLOPT_ENTRY(CURLOPT_MAXFILESIZE_LARGE),
        CURLOPT_ENTRY(CURLOPT_FOLLOWLOCATION),
        CURLOPT_ENTRY(CURLOPT_POSTREDIR),
        CURLOPT_ENTRY(CURLOPT_MAXREDIRS),
        CURLOPT_ENTRY(CURLOPT_POST),
        CURLOPT_ENTRY(CURLOPT_HTTPGET),
        CURLOPT_ENTRY(CURLOPT_UPLOAD),
        CURLOPT_ENTRY(CURLOPT_NOBODY),
        CURLOPT_ENTRY(CURLOPT_CUSTOMREQUEST),
        CURLOPT_ENTRY(CURLOPT_HTTPHEADER),
        CURLOPT_ENTRY(CURLOPT_POSTFIELDS),
        CURLOPT_ENTRY(CURLOPT_POSTFIELDSIZE_LARGE),
        CURLOPT_ENTRY(CURLOPT_READDATA),
        CURLOPT_ENTRY(CURLOPT_WRITEDATA),
        CURLOPT_ENTRY(CURLOPT_HEADERDATA),
        CURLOPT_ENTRY(CURLOPT_USERAGENT),
        CURLOPT_ENTRY(CURLOPT_ACCEPT_ENCODING),
        CURLOPT_ENTRY(CURLOPT_HTTP_VERSION),
        CURLOPT_ENTRY(CURLOPT_HTTPAUTH),
        CURLOPT_ENTRY(CURLOPT_USERNAME),
        CURLOPT_ENTRY(CURLOPT_PASSWORD),
        CURLOPT_ENTRY(CURLOPT_PROXY),
        CURLOPT_ENTRY(CURLOPT_FORBID_REUSE),
        CURLOPT_ENTRY(CURLOPT_PROXYPORT),
        CURLOPT_ENTRY(CURLOPT_PROXYTYPE),
        CURLOPT_ENTRY(CURLOPT_NOPROXY),
        CURLOPT_ENTRY(CURLOPT_PROXYUSERNAME),
        CURLOPT_ENTRY(CURLOPT_PROXYPASSWORD),
        CURLOPT_ENTRY(CURLOPT_CAINFO),
        CURLOPT_ENTRY(CURLOPT_SSLCERT),
        CURLOPT_ENTRY(CURLOPT_SSLKEY),
        CURLOPT_ENTRY(CURLOPT_KEYPASSWD),
        CURLOPT_ENTRY(CURLOPT_SSL_VERIFYPEER),
        CURLOPT_ENTRY(CURLOPT_SSL_VERIFYHOST),
        CURLOPT_ENTRY(CURLOPT_USE_SSL),
        CURLOPT_ENTRY(CURLOPT_IPRESOLVE),
        CURLOPT_ENTRY(CURLOPT_INTERFACE),
        CURLOPT_ENTRY(CURLOPT_LOCALPORT),
        CURLOPT_ENTRY(CURLOPT_TCP_KEEPALIVE),
        CURLOPT_ENTRY(CURLOPT_TCP_NODELAY),
        CURLOPT_ENTRY(CURLOPT_BUFFERSIZE),
        CURLOPT_ENTRY(CURLOPT_PRIVATE),
        CURLOPT_ENTRY(CURLOPT_VERBOSE),
        CURLOPT_ENTRY(CURLOPT_NOPROGRESS),
        CURLOPT_ENTRY(CURLOPT_NOSIGNAL),
        CURLOPT_ENTRY(CURLOPT_COOKIEFILE),
        CURLOPT_ENTRY(CURLOPT_COOKIEJAR),
        CURLOPT_ENTRY(CURLOPT_INFILESIZE_LARGE),
        CURLOPT_ENTRY(CURLOPT_RESUME_FROM_LARGE),
        CURLOPT_ENTRY(CURLOPT_AUTOREFERER),
#if LIBCURL_VERSION_NUM >= 0x071800
        CURLOPT_ENTRY(CURLOPT_DNS_SERVERS),
#endif
#if LIBCURL_VERSION_NUM >= 0x074D00
        CURLOPT_ENTRY(CURLOPT_CAINFO_BLOB),
        CURLOPT_ENTRY(CURLOPT_PROXY_CAINFO_BLOB),
#endif
#if LIBCURL_VERSION_NUM >= 0x074700
        CURLOPT_ENTRY(CURLOPT_SSLCERT_BLOB),
        CURLOPT_ENTRY(CURLOPT_SSLKEY_BLOB),
#endif
    };
    for (size_t i = 0; i < sizeof(opts)/sizeof(opts[0]); i++) {
        JS_DefinePropertyValueStr(ctx, ns, opts[i].name,
            JS_NewInt32(ctx, opts[i].id), JS_PROP_C_W_E);
    }
}
#undef CURLOPT_ENTRY

#define EXPORT_CONST(obj, name) \
    JS_DefinePropertyValueStr(ctx, obj, #name, JS_NewInt64(ctx, (int64_t) name), JS_PROP_C_W_E)

static void export_constants(JSContext *ctx, JSValue ns) {
    EXPORT_CONST(ns, CURLINFO_EFFECTIVE_URL);
    EXPORT_CONST(ns, CURLINFO_RESPONSE_CODE);
    EXPORT_CONST(ns, CURLINFO_HTTP_VERSION);
    EXPORT_CONST(ns, CURLINFO_TOTAL_TIME);
    EXPORT_CONST(ns, CURLINFO_NAMELOOKUP_TIME);
    EXPORT_CONST(ns, CURLINFO_CONNECT_TIME);
    EXPORT_CONST(ns, CURLINFO_APPCONNECT_TIME);
    EXPORT_CONST(ns, CURLINFO_PRETRANSFER_TIME);
    EXPORT_CONST(ns, CURLINFO_STARTTRANSFER_TIME);
    EXPORT_CONST(ns, CURLINFO_REDIRECT_TIME);
    EXPORT_CONST(ns, CURLINFO_REDIRECT_COUNT);
    EXPORT_CONST(ns, CURLINFO_REDIRECT_URL);
    EXPORT_CONST(ns, CURLINFO_SIZE_UPLOAD_T);
    EXPORT_CONST(ns, CURLINFO_SIZE_DOWNLOAD_T);
    EXPORT_CONST(ns, CURLINFO_SPEED_DOWNLOAD_T);
    EXPORT_CONST(ns, CURLINFO_SPEED_UPLOAD_T);
    EXPORT_CONST(ns, CURLINFO_CONTENT_TYPE);
    EXPORT_CONST(ns, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T);
    EXPORT_CONST(ns, CURLINFO_PRIMARY_IP);
    EXPORT_CONST(ns, CURLINFO_PRIMARY_PORT);
    EXPORT_CONST(ns, CURLINFO_LOCAL_IP);
    EXPORT_CONST(ns, CURLINFO_LOCAL_PORT);
    EXPORT_CONST(ns, CURLINFO_NUM_CONNECTS);
    EXPORT_CONST(ns, CURLINFO_COOKIELIST);
    EXPORT_CONST(ns, CURLINFO_SSL_VERIFYRESULT);
    EXPORT_CONST(ns, CURLINFO_OS_ERRNO);
    EXPORT_CONST(ns, CURLINFO_SCHEME);
    EXPORT_CONST(ns, CURLINFO_HEADER_SIZE);
    EXPORT_CONST(ns, CURLINFO_TEXT);
    EXPORT_CONST(ns, CURLINFO_HEADER_IN);
    EXPORT_CONST(ns, CURLINFO_HEADER_OUT);
    EXPORT_CONST(ns, CURLINFO_DATA_IN);
    EXPORT_CONST(ns, CURLINFO_DATA_OUT);
    EXPORT_CONST(ns, CURLINFO_SSL_DATA_IN);
    EXPORT_CONST(ns, CURLINFO_SSL_DATA_OUT);
    EXPORT_CONST(ns, CURLAUTH_BASIC);
    EXPORT_CONST(ns, CURLAUTH_DIGEST);
    EXPORT_CONST(ns, CURLAUTH_NTLM);
    EXPORT_CONST(ns, CURLAUTH_BEARER);
    EXPORT_CONST(ns, CURLAUTH_NEGOTIATE);
    EXPORT_CONST(ns, CURLAUTH_ANY);
    EXPORT_CONST(ns, CURLAUTH_ANYSAFE);
    EXPORT_CONST(ns, CURLPROXY_HTTP);
    EXPORT_CONST(ns, CURLPROXY_HTTPS);
    EXPORT_CONST(ns, CURLPROXY_SOCKS4);
    EXPORT_CONST(ns, CURLPROXY_SOCKS4A);
    EXPORT_CONST(ns, CURLPROXY_SOCKS5);
    EXPORT_CONST(ns, CURLPROXY_SOCKS5_HOSTNAME);
    EXPORT_CONST(ns, CURL_REDIR_POST_301);
    EXPORT_CONST(ns, CURL_REDIR_POST_302);
    EXPORT_CONST(ns, CURLOPT_CAINFO);
    EXPORT_CONST(ns, CURLOPT_SSLCERT);
    EXPORT_CONST(ns, CURLOPT_SSLKEY);
#if LIBCURL_VERSION_NUM >= 0x074D00
    EXPORT_CONST(ns, CURLOPT_CAINFO_BLOB);
#endif
#if LIBCURL_VERSION_NUM >= 0x074700
    EXPORT_CONST(ns, CURLOPT_SSLCERT_BLOB);
    EXPORT_CONST(ns, CURLOPT_SSLKEY_BLOB);
#endif
    EXPORT_CONST(ns, CURL_HTTP_VERSION_1_0);
    EXPORT_CONST(ns, CURL_HTTP_VERSION_1_1);
    EXPORT_CONST(ns, CURL_HTTP_VERSION_2_0);
    EXPORT_CONST(ns, CURL_HTTP_VERSION_2TLS);
#ifdef CURL_HTTP_VERSION_3
    EXPORT_CONST(ns, CURL_HTTP_VERSION_3);
#endif
    EXPORT_CONST(ns, CURLUSESSL_NONE);
    EXPORT_CONST(ns, CURLUSESSL_TRY);
    EXPORT_CONST(ns, CURLUSESSL_CONTROL);
    EXPORT_CONST(ns, CURLUSESSL_ALL);
    EXPORT_CONST(ns, CURLSSLOPT_ALLOW_BEAST);
    EXPORT_CONST(ns, CURLSSLOPT_NO_REVOKE);
    EXPORT_CONST(ns, CURL_IPRESOLVE_WHATEVER);
    EXPORT_CONST(ns, CURL_IPRESOLVE_V4);
    EXPORT_CONST(ns, CURL_IPRESOLVE_V6);
}

static uv_once_t tjs__curl_global_once = UV_ONCE_INIT;

static void tjs__curl_global_init_once(void) {
    /* curl_global_init is not thread-safe; this init runs per-context,
     * including from worker threads. */
    curl_global_init(CURL_GLOBAL_ALL);
}

void tjs__mod_curl_init(JSContext *ctx, JSValue ns) {
    uv_once(&tjs__curl_global_once, tjs__curl_global_init_once);
    JSRuntime *rt = JS_GetRuntime(ctx);

    /* ConnPool */
    if (JS_NewClassID(rt, &tjs_connpool_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate ConnPool class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_connpool_class_id) &&
        JS_NewClass(rt, tjs_connpool_class_id, &tjs_connpool_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register ConnPool class");
        return;
    }
    JSValue connpool_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, connpool_proto, tjs_connpool_proto_funcs, countof(tjs_connpool_proto_funcs));
#if LIBCURL_VERSION_NUM >= 0x081000
    if (curl_version_info(CURLVERSION_NOW)->version_num >= 0x081000)
        JS_SetPropertyFunctionList(ctx, connpool_proto, tjs_connpool_idle_proto_funcs,
                                   countof(tjs_connpool_idle_proto_funcs));
#endif
    JS_SetClassProto(ctx, tjs_connpool_class_id, connpool_proto);
    JSValue connpool_ctor = JS_NewCFunction2(ctx, tjs_connpool_constructor, "ConnPool", 1, JS_CFUNC_constructor, 0);
    JS_DefinePropertyValueStr(ctx, ns, "ConnPool", connpool_ctor, JS_PROP_C_W_E);

    /* CURL */
    if (JS_NewClassID(rt, &tjs_curl_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate CURL class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_curl_class_id) &&
        JS_NewClass(rt, tjs_curl_class_id, &tjs_curl_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register CURL class");
        return;
    }
    JSValue curl_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, curl_proto, tjs_curl_proto_funcs, countof(tjs_curl_proto_funcs));
    JS_SetClassProto(ctx, tjs_curl_class_id, curl_proto);
    JSValue curl_ctor = JS_NewCFunction2(ctx, tjs_curl_constructor, "CURL", 1, JS_CFUNC_constructor, 0);
    JS_DefinePropertyValueStr(ctx, ns, "CURL", curl_ctor, JS_PROP_C_W_E);

    /* Share */
    if (JS_NewClassID(rt, &tjs_share_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate Share class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_share_class_id) &&
        JS_NewClass(rt, tjs_share_class_id, &tjs_share_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register Share class");
        return;
    }
    JSValue share_proto = JS_NewObject(ctx);
    JS_SetClassProto(ctx, tjs_share_class_id, share_proto);
    JSValue share_ctor = JS_NewCFunction2(ctx, tjs_share_constructor, "Share", 0, JS_CFUNC_constructor, 0);
    JS_DefinePropertyValueStr(ctx, ns, "Share", share_ctor, JS_PROP_C_W_E);

    /* module static functions */
    JS_DefinePropertyValueStr(ctx, ns, "strerror",
        JS_NewCFunction(ctx, tjs_curl_static_strerror, "strerror", 1), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, ns, "escape",
        JS_NewCFunction(ctx, tjs_curl_static_escape, "escape", 1), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, ns, "unescape",
        JS_NewCFunction(ctx, tjs_curl_static_unescape, "unescape", 1), JS_PROP_C_W_E);

    /* constant tables */
    export_curlopt_table(ctx, ns);
    export_constants(ctx, ns);

    /* version info */
    JSValue version_info = JS_NewObject(ctx);
    JS_DefinePropertyValueStr(ctx, version_info, "curl", JS_NewString(ctx, curl_version()), JS_PROP_C_W_E);
    curl_version_info_data *ver = curl_version_info(CURLVERSION_NOW);
    if (ver) {
        DynBuf protocols;
        tjs_dbuf_init(ctx, &protocols);
        if (ver->protocols) {
            for (int i = 0; ver->protocols[i]; i++) {
                if (i > 0) dbuf_putc(&protocols, ',');
                dbuf_putstr(&protocols, ver->protocols[i]);
            }
        }
        dbuf_putc(&protocols, '\0');
        JS_DefinePropertyValueStr(ctx, version_info, "protocols",
            JS_NewString(ctx, protocols.buf ? (char *) protocols.buf : ""), JS_PROP_C_W_E);
        dbuf_free(&protocols);
        JS_DefinePropertyValueStr(ctx, version_info, "features",
            JS_NewInt64(ctx, ver->features), JS_PROP_C_W_E);
    }
    JS_DefinePropertyValueStr(ctx, ns, "version", version_info, JS_PROP_C_W_E);
}

void tjs_mod_curl_cleanup(JSContext *ctx) {
    curl_global_cleanup();
}

#pragma endregion
