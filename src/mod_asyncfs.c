/*
 * circu.js
 *
 * Copyright (c) 2025-present iz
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

#include "private.h"
#include "utils.h"
#include "mem.h"
#include "capability.h"

#include <string.h>
#include <uv.h>

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#ifndef F_DUPFD_QUERY
#define F_DUPFD_QUERY 1027 /* Linux UAPI, since 6.10. */
#endif
#ifndef KCMP_FILE
#define KCMP_FILE 0
#endif
#endif
#endif

#ifdef _WIN32
#include <windows.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <wchar.h>
#endif

#ifndef S_ISREG
#  ifdef _S_IFREG
#    define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)
#  else
#    define S_ISREG(m) 0
#  endif
#endif

#ifdef _WIN32
/* GetFileAttributesW does not open the data stream, unlike uv_fs_open().
 * Reject Windows namespaces which can name devices or named pipes before the
 * worker reaches the non-cancellable CreateFileW call. */
static int tjs_windows_readfile_path_check(const char *path) {
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                     path, -1, NULL, 0);
    if (length <= 0)
        return uv_translate_sys_error(GetLastError());

    WCHAR *wide = tjs__malloc((size_t)length * sizeof(*wide));
    if (!wide)
        return UV_ENOMEM;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                             path, -1, wide, length)) {
        int result = uv_translate_sys_error(GetLastError());
        tjs__free(wide);
        return result;
    }

    static const WCHAR device_prefix[] = L"\\\\.\\";
    static const WCHAR pipe_prefix[] = L"\\\\?\\pipe\\";
    static const WCHAR globalroot_device_prefix[] = L"\\\\?\\globalroot\\device\\";
    int result = 0;
    if (_wcsnicmp(wide, device_prefix, countof(device_prefix) - 1) == 0 ||
        _wcsnicmp(wide, pipe_prefix, countof(pipe_prefix) - 1) == 0 ||
        _wcsnicmp(wide, globalroot_device_prefix,
                  countof(globalroot_device_prefix) - 1) == 0) {
        result = UV_ENOTSUP;
    } else {
        DWORD attributes = GetFileAttributesW(wide);
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            result = uv_translate_sys_error(GetLastError());
        } else if (attributes & FILE_ATTRIBUTE_DIRECTORY) {
            result = UV_EISDIR;
        } else if (attributes & FILE_ATTRIBUTE_DEVICE) {
            result = UV_ENOTSUP;
        }
    }
    tjs__free(wide);
    return result;
}

static int tjs_windows_readfile_fd_check(uv_file fd) {
    return uv_guess_handle(fd) == UV_FILE ? 0 : UV_ENOTSUP;
}
#endif

static JSClassID tjs_file_class_id;

static void* tjs__buf_realloc_untracked(JSRuntime *rt, void *opaque, void *ptr, size_t size) {
    (void) rt; (void) opaque;
    if (size == 0) return tjs__free(ptr), NULL;
    else return tjs__realloc(ptr, size);
}

static void *tjs__dbuf_realloc(void *opaque, void *ptr, size_t size) {
    (void) opaque;
    return tjs__realloc(ptr, size);
}

typedef struct {
    JSContext *ctx;
    uv_file fd;
    JSValue path;
    bool closing;
    uint32_t pending;
    uint64_t read_cancel_generation;
} TJSFile;

static void tjs_file_finalizer(JSRuntime *rt, JSValue val) {
    TJSFile *f = JS_GetOpaque(val, tjs_file_class_id);
    if (f) {
        if (f->fd != -1) {
            uv_fs_t req;
            uv_fs_close(NULL, &req, f->fd, NULL);
            uv_fs_req_cleanup(&req);
        }
        JS_FreeValueRT(rt, f->path);
        js_free_rt(rt, f);
    }
}

static void tjs_file_gc_mark(JSRuntime *rt, JSValueConst val, JS_MarkFunc *mark_func) {
    TJSFile *f = JS_GetOpaque(val, tjs_file_class_id);
    if (f) {
        JS_MarkValue(rt, f->path, mark_func);
	}
}

static JSClassDef tjs_file_class = {
    "File",
    .finalizer = tjs_file_finalizer,
	.gc_mark = tjs_file_gc_mark,
};

static JSClassID tjs_dir_class_id;

typedef struct {
    JSContext *ctx;
    uv_dir_t *dir;
    uv_dirent_t dirent;
    JSValue path;
    bool done;
    bool closing;
    bool pending;
} TJSDir;

static void tjs_dir_finalizer(JSRuntime *rt, JSValue val) {
    TJSDir *d = JS_GetOpaque(val, tjs_dir_class_id);
    if (d) {
        if (d->dir) {
            uv_fs_t req;
            uv_fs_closedir(NULL, &req, d->dir, NULL);
            uv_fs_req_cleanup(&req);
        }
        JS_FreeValueRT(rt, d->path);
        js_free_rt(rt, d);
    }
}

static void tjs_dir_gc_mark(JSRuntime *rt, JSValueConst val, JS_MarkFunc *mark_func) {
    TJSDir *d = JS_GetOpaque(val, tjs_dir_class_id);
    if (d) {
        JS_MarkValue(rt, d->path, mark_func);
    }
}

static JSClassDef tjs_dir_class = { 
	"Directory", 
	.finalizer = tjs_dir_finalizer,
	.gc_mark = tjs_dir_gc_mark,
};

static JSClassID tjs_dirent_class_id;

typedef struct {
    JSValue name;
    uv_dirent_type_t type;
} TJSDirEnt;

static void tjs_dirent_finalizer(JSRuntime *rt, JSValue val) {
    TJSDirEnt *de = JS_GetOpaque(val, tjs_dirent_class_id);
    if (de) {
        JS_FreeValueRT(rt, de->name);
        js_free_rt(rt, de);
    }
}

static void tjs_dirent_gc_mark(JSRuntime *rt, JSValueConst val, JS_MarkFunc *mark_func) {
    TJSDirEnt *de = JS_GetOpaque(val, tjs_dirent_class_id);
    if (de) {
        JS_MarkValue(rt, de->name, mark_func);
    }
}

static JSClassDef tjs_dirent_class = { 
	"DirEnt", 
	.finalizer = tjs_dirent_finalizer, 
	.gc_mark = tjs_dirent_gc_mark 
};

static JSClassID tjs_stat_class_id;

typedef struct {
    uint64_t st_mode;
} TJSStatResult;

static void tjs_stat_finalizer(JSRuntime *rt, JSValue val) {
    TJSStatResult *sr = JS_GetOpaque(val, tjs_stat_class_id);
    if (sr) {
        js_free_rt(rt, sr);
    }
}

static JSClassDef tjs_stat_class = { 
	"StatResult", 
	.finalizer = tjs_stat_finalizer 
};

typedef struct TJSAsyncFsReq {
    struct list_head link;
    TJSRuntime *trt;
    uv_req_t *req;
    bool linked;
    _Atomic bool canceled;
} TJSAsyncFsReq;

static void tjs_file_io_cancel(TJSAsyncFsReq *base);
static void tjs_asyncfs_wake_fifo_open(TJSAsyncFsReq *base);

static void tjs_asyncfs_register(TJSAsyncFsReq *base, TJSRuntime *trt, uv_req_t *req) {
    base->trt = trt;
    base->req = req;
    init_list_head(&base->link);
    list_add_tail(&base->link, &trt->asyncfs_requests);
    base->linked = true;
}

static void tjs_asyncfs_unregister(TJSAsyncFsReq *base) {
    if (!base->linked) return;
    list_del(&base->link);
    base->linked = false;
}

static void tjs_asyncfs_cancel(TJSRuntime *trt) {
    struct list_head *pos;
    list_for_each(pos, &trt->asyncfs_requests) {
        TJSAsyncFsReq *base = list_entry(pos, TJSAsyncFsReq, link);
        atomic_store_explicit(&base->canceled, true, memory_order_release);
        if (base->req) {
            int cancel_status = uv_cancel(base->req);
            if (cancel_status == UV_EBUSY)
                tjs_asyncfs_wake_fifo_open(base);
        } else {
            tjs_file_io_cancel(base);
        }
    }
}

typedef struct {
    TJSAsyncFsReq base;
    uv_fs_t req;
    JSContext *ctx;
    JSValue obj;
    TJSPromise result;
    bool file_pending;
    bool open_nonblocking_fifo;
    int open_flags;
    int cancel_wake_fd;
    struct {
        JSValue tarray;
        uint8_t *data;
        size_t len;
        bool is_write;
    } rw;
} TJSFsReq;

static void tjs_fsreq_close_cancel_wake(TJSFsReq *fr) {
#ifndef _WIN32
    if (fr->cancel_wake_fd >= 0) {
        close(fr->cancel_wake_fd);
        fr->cancel_wake_fd = -1;
    }
#else
    (void)fr;
#endif
}

static void tjs_asyncfs_wake_fifo_open(TJSAsyncFsReq *base) {
#ifndef _WIN32
#ifndef O_CLOEXEC
    (void)base;
    return;
#else
    /* A running FIFO open cannot be interrupted by uv_cancel(). During
     * runtime teardown, briefly provide the opposite nonblocking endpoint so
     * the worker's original open returns normally; the existing teardown path
     * then closes that descriptor before releasing the request. Normal opens
     * never take this path, so their rendezvous semantics stay unchanged. */
    if (!base->req || base->req->type != UV_FS) return;
    TJSFsReq *fr = container_of(base, TJSFsReq, base);
    if (fr->req.fs_type != UV_FS_OPEN || fr->cancel_wake_fd >= 0 ||
        !fr->req.path || (fr->open_flags & O_NONBLOCK)) return;

    /* The thread pool clears work under wq_mutex on completion; io_uring has no done callback. */
    if (fr->req.work_req.done != NULL) {
        uv_mutex_lock(&base->trt->loop.wq_mutex);
        bool running = fr->req.work_req.work != NULL;
        uv_mutex_unlock(&base->trt->loop.wq_mutex);
        if (!running) return;
    }

    int access = fr->open_flags & O_ACCMODE;
    if (access == O_RDWR) return;

    struct stat statbuf;
    if (stat(fr->req.path, &statbuf) < 0 || !S_ISFIFO(statbuf.st_mode)) return;

    int wake_flags = (access == O_WRONLY ? O_RDONLY : O_WRONLY) | O_NONBLOCK | O_CLOEXEC;
    for (int attempt = 0; attempt < 2000; attempt++) {
        int wake_fd = open(fr->req.path, wake_flags);
        if (wake_fd >= 0) {
            struct stat wake_stat;
            if (fstat(wake_fd, &wake_stat) < 0 ||
                wake_stat.st_dev != statbuf.st_dev || wake_stat.st_ino != statbuf.st_ino) {
                close(wake_fd);
                return;
            }
            fr->cancel_wake_fd = wake_fd;
            return;
        }
        if (errno != ENXIO && errno != EAGAIN && errno != EINTR) return;
        usleep(1000);
    }
#endif
#else
    (void)base;
#endif
}

/* Special descriptors must not occupy an uncancellable libuv pool worker.
 * This thread owns only native I/O; the loop retains all JS state until join. */
typedef struct {
    TJSFsReq fs;
    uv_async_t completion;
    uv_thread_t thread;
    _Atomic bool done;
    uv_file fd;
    int64_t position;
    unsigned closing_handles;
    bool thread_started;
#ifdef _WIN32
    uv_timer_t cancel_timer;
    bool cancel_timer_initialized;
#endif
} TJSFileIOReq;

typedef struct {
    TJSAsyncFsReq base;
    uv_work_t req;
    DynBuf dbuf;
    JSContext *ctx;
    int r;
    char *filename;
    TJSPromise result;
} TJSReadFileReq;

typedef struct {
    TJSAsyncFsReq base;
    uv_work_t req;
    JSContext *ctx;
    JSValue obj;
    TJSPromise result;
    TJSFileTime times[2];
    char *path;
    uv_file fd;
    int status;
} TJSUtimeReq;

static void tjs_fsreq_release_js(JSContext *ctx, TJSFsReq *fr) {
    if (fr->file_pending) {
        TJSFile *f = JS_GetOpaque(fr->obj,
                                  tjs_file_class_id);
        CHECK_NOT_NULL(f);
        CHECK_GT(f->pending, 0);
        f->pending--;
        fr->file_pending = false;
    }
    JS_FreeValue(ctx, fr->obj);
    JS_FreeValue(ctx, fr->rw.tarray);
    TJS_FreePromise(ctx, &fr->result);
    js_free(ctx, fr->rw.data);
}

/* The request has not been handed to libuv, so no uv request cleanup is
 * needed. This is the abort path after Promise initialization fails. */
static void tjs_fsreq_abort(JSContext *ctx, TJSFsReq *fr) {
    tjs_fsreq_close_cancel_wake(fr);
    tjs_fsreq_release_js(ctx, fr);
    js_free(ctx, fr);
}

static void tjs_fsreq_cleanup_native(TJSFsReq *fr) {
    /* A canceled/unqueued closedir still borrows the Directory's uv_dir_t.
     * libuv's generic cleanup must not take ownership of that pointer. */
    if (fr->req.fs_type == UV_FS_CLOSEDIR && fr->req.result < 0)
        fr->req.ptr = NULL;
    uv_fs_req_cleanup(&fr->req);
}

static void tjs_fsreq_cleanup_immediate(JSContext *ctx, TJSFsReq *fr) {
    tjs_fsreq_close_cancel_wake(fr);
    tjs_fsreq_cleanup_native(fr);
    tjs_fsreq_release_js(ctx, fr);
    js_free(ctx, fr);
}

static void tjs_asyncfs_cleanup_fs_req(TJSFsReq *fr) {
    JSRuntime *rt = fr->base.trt->rt;

    tjs_fsreq_close_cancel_wake(fr);
    /* Reconcile wrapper state before dropping fr->obj: that release may run
     * the File/Directory finalizer synchronously. */
    TJSFile *f = JS_GetOpaque(fr->obj,
                              tjs_file_class_id);
    TJSDir *d = JS_GetOpaque(fr->obj,
                             tjs_dir_class_id);
    if (fr->file_pending && f) {
        if (f->pending > 0) f->pending--;
        fr->file_pending = false;
    }
    if (fr->req.fs_type == UV_FS_READDIR && d) {
        d->pending = false;
    }
    if (fr->req.fs_type == UV_FS_CLOSE && f) {
        f->closing = false;
        if (fr->req.result >= 0) {
            f->fd = -1;
            JS_FreeValueRT(rt, f->path);
            f->path = JS_UNDEFINED;
        }
    }
    if (fr->req.fs_type == UV_FS_CLOSEDIR && d) {
        d->closing = false;
        if (fr->req.result >= 0) {
            d->dir = NULL;
            JS_FreeValueRT(rt, d->path);
            d->path = JS_UNDEFINED;
        }
    }

    if (fr->req.result >= 0) {
        uv_fs_t close_req;
        switch (fr->req.fs_type) {
            case UV_FS_OPEN:
            case UV_FS_MKSTEMP:
                uv_fs_close(NULL, &close_req, (uv_file) fr->req.result, NULL);
                uv_fs_req_cleanup(&close_req);
                break;
            case UV_FS_OPENDIR:
                uv_fs_closedir(NULL, &close_req, fr->req.ptr, NULL);
                uv_fs_req_cleanup(&close_req);
                break;
            default:
                break;
        }
    }
    /* READDIR cleanup dereferences uv_dir_t and its wrapper-owned dirents.
     * Finish it before any JS release can finalize the Directory. */
    tjs_fsreq_cleanup_native(fr);
    JS_FreeValueRT(rt, fr->obj);
    JS_FreeValueRT(rt, fr->rw.tarray);
    TJS_FreePromiseRT(rt, &fr->result);
    js_free_rt(rt, fr->rw.data);
    js_free_rt(rt, fr);
}

static void tjs_asyncfs_cleanup_readfile(TJSReadFileReq *fr) {
    JSRuntime *rt = fr->base.trt->rt;
    dbuf_free(&fr->dbuf);
    TJS_FreePromiseRT(rt, &fr->result);
    js_free_rt(rt, fr->filename);
    js_free_rt(rt, fr);
}

void tjs__mod_asyncfs_cleanup_runtime(TJSRuntime *trt) {
    if (!trt) return;
    tjs_asyncfs_cancel(trt);
}

void tjs__mod_asyncfs_drain_runtime(TJSRuntime *trt) {
    if (!trt) return;
    while (!list_empty(&trt->asyncfs_requests)) {
#ifdef _WIN32
        /* CancelSynchronousIo can miss a thread between its canceled check
         * and ReadFile/WriteFile. Retry until that thread publishes completion. */
        struct list_head *pos;
        list_for_each(pos, &trt->asyncfs_requests) {
            TJSAsyncFsReq *base = list_entry(pos, TJSAsyncFsReq, link);
            if (!base->req)
                tjs_file_io_cancel(base);
        }
        uv_run(&trt->loop, UV_RUN_NOWAIT);
        if (!list_empty(&trt->asyncfs_requests))
            uv_sleep(1);
#else
        uv_run(&trt->loop, UV_RUN_ONCE);
#endif
    }
}

static JSValue tjs_new_file(JSContext *ctx, uv_file fd, const char *path) {
    TJSFile *f;
    JSValue obj;

    obj = JS_NewObjectClass(ctx, tjs_file_class_id);
    if (JS_IsException(obj)) {
        return obj;
    }

    f = js_malloc(ctx, sizeof(*f));
    if (!f) {
        JS_FreeValue(ctx, obj);
        return JS_EXCEPTION;
    }

    f->path = path ? JS_NewString(ctx, path) : JS_UNDEFINED;
    if (JS_IsException(f->path)) {
        js_free(ctx, f);
        JS_FreeValue(ctx, obj);
        return JS_EXCEPTION;
    }
    f->ctx = ctx;
    f->fd = fd;
    f->closing = false;
    f->pending = 0;
    f->read_cancel_generation = 0;

    JS_SetOpaque(obj, f);
    return obj;
}

static TJSFile *tjs_file_get(JSContext *ctx, JSValue obj) {
    return JS_GetOpaque2(ctx, obj, tjs_file_class_id);
}

static TJSFile *tjs_file_get_open(JSContext *ctx, JSValue obj) {
    TJSFile *f = tjs_file_get(ctx, obj);
    if (!f) return NULL;
    if (f->fd < 0 || f->closing) {
        tjs_throw_errno(ctx, UV_EBADF);
        return NULL;
    }
    return f;
}

static int tjs_file_needs_io_thread(JSContext *ctx, TJSFile *f) {
    uv_fs_t req;
    int r = uv_fs_fstat(NULL, &req, f->fd, NULL);
    if (r < 0) {
        uv_fs_req_cleanup(&req);
        tjs_throw_errno(ctx, r);
        return -1;
    }
    /* Directories must reach libuv too, preserving the platform's errno. */
    bool special = !S_ISREG(req.statbuf.st_mode) &&
                   (req.statbuf.st_mode & S_IFMT) != S_IFDIR;
    uv_fs_req_cleanup(&req);
    return special;
}

/* Whether two descriptors refer to the same open file description. A
 * capability hook can close a numeric descriptor and reuse its slot, so the
 * number and inode alone say nothing. Never mutate shared descriptor state
 * while answering this question: a duplicate shares O_NONBLOCK with the
 * caller's descriptor and a failed restore would permanently change it. */
static TJSObjectHandleIdentity tjs_fs_fd_identity(int first, int second) {
#ifdef _WIN32
    HANDLE first_handle = uv_get_osfhandle(first);
    HANDLE second_handle = uv_get_osfhandle(second);
    if (first_handle == INVALID_HANDLE_VALUE ||
        second_handle == INVALID_HANDLE_VALUE) {
        return TJS_OBJECT_HANDLE_IDENTITY_DIFFERENT;
    }
    return TJS_CompareObjectHandles(first_handle, second_handle);
#else
#ifdef __linux__
    int same = fcntl(first, F_DUPFD_QUERY, second);
    if (same >= 0)
        return same ? TJS_OBJECT_HANDLE_IDENTITY_SAME
                    : TJS_OBJECT_HANDLE_IDENTITY_DIFFERENT;
#ifdef SYS_kcmp
    long comparison = syscall(SYS_kcmp, getpid(), getpid(), KCMP_FILE,
                              first, second);
    if (comparison == 0)
        return TJS_OBJECT_HANDLE_IDENTITY_SAME;
    if (comparison > 0)
        return TJS_OBJECT_HANDLE_IDENTITY_DIFFERENT;
#endif
#endif

    int first_flags = fcntl(first, F_GETFL);
    int second_flags = fcntl(second, F_GETFL);
    if (first_flags >= 0 && second_flags >= 0 &&
        (first_flags & O_ACCMODE) != (second_flags & O_ACCMODE))
        return TJS_OBJECT_HANDLE_IDENTITY_DIFFERENT;

    struct stat first_stat;
    struct stat second_stat;
    if (fstat(first, &first_stat) != 0 || fstat(second, &second_stat) != 0)
        return TJS_OBJECT_HANDLE_IDENTITY_UNSUPPORTED;
    bool different = first_stat.st_dev != second_stat.st_dev ||
                     first_stat.st_ino != second_stat.st_ino ||
                     (first_stat.st_mode & S_IFMT) !=
                         (second_stat.st_mode & S_IFMT);
    return different ? TJS_OBJECT_HANDLE_IDENTITY_DIFFERENT
                     : TJS_OBJECT_HANDLE_IDENTITY_UNSUPPORTED;
#endif
}

static JSValue tjs_new_dir(JSContext *ctx, uv_dir_t *dir, const char *path) {
    TJSDir *d;
    JSValue obj;

    obj = JS_NewObjectClass(ctx, tjs_dir_class_id);
    if (JS_IsException(obj)) {
        return obj;
    }

    d = js_malloc(ctx, sizeof(*d));
    if (!d) {
        JS_FreeValue(ctx, obj);
        return JS_EXCEPTION;
    }

    d->path = JS_NewString(ctx, path);
    if (JS_IsException(d->path)) {
        js_free(ctx, d);
        JS_FreeValue(ctx, obj);
        return JS_EXCEPTION;
    }
    d->ctx = ctx;
    d->dir = dir;
    d->done = false;
    d->closing = false;
    d->pending = false;

    JS_SetOpaque(obj, d);
    return obj;
}

static TJSDir *tjs_dir_get(JSContext *ctx, JSValue obj) {
    return JS_GetOpaque2(ctx, obj, tjs_dir_class_id);
}

static JSValue tjs_new_dirent(JSContext *ctx, uv_dirent_t *dent) {
    JSValue obj = JS_NewObjectClass(ctx, tjs_dirent_class_id);
    if (JS_IsException(obj)) {
        return obj;
    }

    TJSDirEnt *de = js_malloc(ctx, sizeof(*de));
    if (!de) {
        JS_FreeValue(ctx, obj);
        return JS_EXCEPTION;
    }

    de->name = JS_NewString(ctx, dent->name);
    if (JS_IsException(de->name)) {
        js_free(ctx, de);
        JS_FreeValue(ctx, obj);
        return JS_EXCEPTION;
    }
    de->type = dent->type;

    JS_SetOpaque(obj, de);
    return obj;
}

static TJSDirEnt *tjs_dirent_get(JSContext *ctx, JSValue obj) {
    return JS_GetOpaque2(ctx, obj, tjs_dirent_class_id);
}

/* Windows: uv_stat_t's tv_sec is 32-bit, so the caller passes full 64-bit
 * FILETIME times; NULL/invalid falls back to libuv's truncated values. */
#ifdef _WIN32
static JSValue tjs_new_stat(JSContext *ctx, uv_stat_t *st, const tjs_win_stat_times_t *times) {
#else
static JSValue tjs_new_stat(JSContext *ctx, uv_stat_t *st) {
#endif
    JSValue obj = JS_NewObjectClass(ctx, tjs_stat_class_id);
    if (JS_IsException(obj)) {
        return obj;
    }

    TJSStatResult *sr = js_malloc(ctx, sizeof(*sr));
    if (!sr) {
        JS_FreeValue(ctx, obj);
        return JS_EXCEPTION;
    }

    sr->st_mode = st->st_mode;

#define SET_UINT64_FIELD(x)                                                                                            \
    JS_DefinePropertyValueStr(ctx, obj, STRINGIFY(x), JS_NewInt64(ctx, (int64_t) st->st_##x), JS_PROP_C_W_E);

    SET_UINT64_FIELD(dev);
    SET_UINT64_FIELD(mode);
    SET_UINT64_FIELD(nlink);
    SET_UINT64_FIELD(uid);
    SET_UINT64_FIELD(gid);
    SET_UINT64_FIELD(rdev);
    SET_UINT64_FIELD(ino);
    SET_UINT64_FIELD(size);
    SET_UINT64_FIELD(blksize);
    SET_UINT64_FIELD(blocks);
    SET_UINT64_FIELD(flags);
#undef SET_UINT64_FIELD

/* Keep this expression identical to build_uv_stat_obj() in mod_fs.c: sync and
 * async stat must report the same number for the same file. */
#ifdef _WIN32
#define SET_TIMESPEC_FIELD(x)                                                                                          \
    JS_DefinePropertyValueStr(ctx,                                                                                     \
                              obj,                                                                                     \
                              STRINGIFY(x),                                                                            \
                              JS_NewDate(ctx,                                                                          \
                                         (times && times->valid)                                                       \
                                             ? times->x##_ms                                                           \
                                             : (st->st_##x.tv_sec * 1e3 + st->st_##x.tv_nsec / 1e6)),                  \
                              JS_PROP_C_W_E);                                                                           \
    JS_DefinePropertyValueStr(ctx, obj, STRINGIFY(x) "Ms", \
                              JS_NewFloat64(ctx, (times && times->valid)                                               \
                                                    ? times->x##_raw_ms                                                 \
                                                    : (st->st_##x.tv_sec * 1e3 + st->st_##x.tv_nsec / 1e6)), 0);
#else
#define SET_TIMESPEC_FIELD(x)                                                                                          \
    JS_DefinePropertyValueStr(ctx,                                                                                     \
                              obj,                                                                                     \
                              STRINGIFY(x),                                                                            \
                              JS_NewDate(ctx, st->st_##x.tv_sec * 1e3 + st->st_##x.tv_nsec / 1e6),                     \
                              JS_PROP_C_W_E);                                                                           \
    JS_DefinePropertyValueStr(ctx, obj, STRINGIFY(x) "Ms", \
                              JS_NewFloat64(ctx, st->st_##x.tv_sec * 1e3 + st->st_##x.tv_nsec / 1e6), 0);
#endif
    SET_TIMESPEC_FIELD(atim);
    SET_TIMESPEC_FIELD(mtim);
    SET_TIMESPEC_FIELD(ctim);
    SET_TIMESPEC_FIELD(birthtim);
#undef SET_TIMESPEC_FIELD

    JS_SetOpaque(obj, sr);
    return obj;
}

static TJSStatResult *tjs_stat_get(JSContext *ctx, JSValue obj) {
    return JS_GetOpaque2(ctx, obj, tjs_stat_class_id);
}

static JSValue tjs_new_statfs(JSContext *ctx, uv_statfs_t *st) {
    JSValue obj = JS_NewObjectProto(ctx, JS_NULL);
    if (JS_IsException(obj)) {
        return obj;
    }

#define DEF_FIELD(x) JS_DefinePropertyValueStr(ctx, obj, STRINGIFY(x), JS_NewInt64(ctx, (int64_t) st->f_##x), JS_PROP_C_W_E);
    DEF_FIELD(type);
    DEF_FIELD(bsize);
    DEF_FIELD(frsize);
    DEF_FIELD(blocks);
    DEF_FIELD(bfree);
    DEF_FIELD(bavail);
    DEF_FIELD(files);
    DEF_FIELD(ffree);
#undef DEF_FIELD

    return obj;
}

static JSValue tjs_fsreq_init(JSContext *ctx, TJSFsReq *fr, JSValue obj) {
    JSValue promise;

    fr->ctx = ctx;
    fr->base.trt = TJS_GetRuntime(ctx);
    fr->req.data = fr;
    fr->obj = JS_DupValue(ctx, obj);
    fr->file_pending = false;
    fr->open_nonblocking_fifo = false;
    fr->open_flags = 0;
    fr->cancel_wake_fd = -1;
    fr->rw.tarray = JS_UNDEFINED;
    fr->rw.data = NULL;
    fr->rw.len = 0;
    fr->rw.is_write = false;
    fr->base.linked = false;
    atomic_init(&fr->base.canceled, false);
    promise = TJS_InitPromise(ctx, &fr->result);
    return promise;
}

static JSValue tjs_filereq_init(JSContext *ctx, TJSFsReq *fr,
                                JSValue obj, TJSFile *f) {
    /* Promise hooks run synchronously. Reserve the descriptor before creating
     * the Promise so a hook cannot close it while this request is prepared. */
    f->pending++;
    JSValue promise = tjs_fsreq_init(ctx, fr, obj);
    fr->file_pending = true;
    if (JS_IsException(promise)) {
        /* tjs_fsreq_init returns before the flag assignment above on Promise
         * allocation failure, so roll back the reservation here. */
        f->pending--;
        fr->file_pending = false;
    }
    return promise;
}

static void uv__fs_req_cb(uv_fs_t *req) {
    TJSFsReq *fr = req->data;
    if (!fr) {
        return;
    }

    tjs_asyncfs_unregister(&fr->base);
    if (fr->base.trt->freeing) {
        tjs_asyncfs_cleanup_fs_req(fr);
        return;
    }

    JSContext *ctx = fr->ctx;
    JSValue arg;
    TJSFile *f;
    TJSDir *d;
    bool is_reject = false;

    if (fr->file_pending) {
        f = tjs_file_get(ctx, fr->obj);
        CHECK_NOT_NULL(f);
        CHECK_GT(f->pending, 0);
        f->pending--;
        fr->file_pending = false;
    }

    if (req->fs_type == UV_FS_READ &&
        atomic_load_explicit(&fr->base.canceled, memory_order_acquire))
        req->result = UV_ECANCELED;

    if (req->result < 0) {
        switch (req->fs_type) {
            case UV_FS_CLOSE:
                f = tjs_file_get(ctx, fr->obj);
                CHECK_NOT_NULL(f);
                f->closing = false;
                break;
            case UV_FS_CLOSEDIR:
                d = tjs_dir_get(ctx, fr->obj);
                CHECK_NOT_NULL(d);
                d->closing = false;
                break;
            case UV_FS_READDIR:
                d = tjs_dir_get(ctx, fr->obj);
                CHECK_NOT_NULL(d);
                d->pending = false;
                break;
            default:
                break;
        }
        if (fr->req.path) {
            arg = tjs_new_error_path(ctx, fr->req.result, fr->req.path);
        } else {
            arg = tjs_new_error(ctx, fr->req.result);
        }
        is_reject = true;
        goto skip;
    }

    switch (req->fs_type) {
        case UV_FS_OPEN:
#ifndef _WIN32
            if (fr->open_nonblocking_fifo) {
                struct stat statbuf;
                int error = 0;
                if (fstat(fr->req.result, &statbuf) < 0) {
                    error = uv_translate_sys_error(errno);
                } else if (!S_ISFIFO(statbuf.st_mode)) {
                    int flags = fcntl(fr->req.result, F_GETFL);
                    if (flags < 0 ||
                        ((flags & O_NONBLOCK) &&
                         fcntl(fr->req.result, F_SETFL,
                               flags & ~O_NONBLOCK) < 0)) {
                        error = uv_translate_sys_error(errno);
                    }
                }
                if (error < 0) {
                    uv_fs_t close_req;
                    uv_fs_close(NULL, &close_req, fr->req.result, NULL);
                    uv_fs_req_cleanup(&close_req);
                    arg = tjs_new_error_path(ctx, error, fr->req.path);
                    is_reject = true;
                    break;
                }
            }
#endif
            arg = tjs_new_file(ctx, fr->req.result, fr->req.path);
            if (JS_IsException(arg)) {
                /* fd was opened but the JS wrapper allocation failed: close it
                 * to avoid leaking the file descriptor. */
                uv_fs_t close_req;
                uv_fs_close(NULL, &close_req, fr->req.result, NULL);
                uv_fs_req_cleanup(&close_req);
                is_reject = true;
            }
            break;
        case UV_FS_CLOSE:
            arg = JS_UNDEFINED;
            f = tjs_file_get(ctx, fr->obj);
            CHECK_NOT_NULL(f);
            f->fd = -1;
            f->closing = false;
            JS_FreeValue(ctx, f->path);
            f->path = JS_UNDEFINED;
            break;
        case UV_FS_READ:
            if (fr->req.result > 0) {
                size_t sz;
                uint8_t *target = JS_GetUint8Array(ctx, &sz, fr->rw.tarray);
                if (!target || sz < (size_t)fr->req.result) {
                    arg = tjs_new_plain_error(ctx, "fs read buffer became invalid");
                    is_reject = true;
                    break;
                }
                memcpy(target, fr->rw.data, (size_t)fr->req.result);
            }
            arg = fr->req.result == 0 ? JS_NULL : JS_NewInt32(ctx, fr->req.result);
            break;
        case UV_FS_WRITE:
            arg = JS_NewInt32(ctx, fr->req.result);
            break;

        case UV_FS_STAT:
        case UV_FS_LSTAT:
        case UV_FS_FSTAT:
#ifdef _WIN32
        {
            /* Re-read 64-bit FILETIMEs (uv_stat_t truncated to 32 bits); safe
             * because uv_fs_req_cleanup() runs at the end of this function. */
            tjs_win_stat_times_t wtimes;
            wtimes.valid = 0;
            if (req->fs_type == UV_FS_FSTAT) {
                if (fr->req.file.fd >= 0) {
                    tjs_win_stat_times_from_fd(fr->req.file.fd, &wtimes);
                }
            } else if (fr->req.path) {
                /* LSTAT must not follow the link. */
                tjs_win_stat_times_from_path(fr->req.path, req->fs_type == UV_FS_LSTAT ? 0 : 1, &wtimes);
            }
            arg = tjs_new_stat(ctx, &fr->req.statbuf, &wtimes);
        }
#else
            arg = tjs_new_stat(ctx, &fr->req.statbuf);
#endif
            break;

        case UV_FS_STATFS:
            arg = tjs_new_statfs(ctx, fr->req.ptr);
            break;

        case UV_FS_READLINK:
        case UV_FS_REALPATH:
            arg = JS_NewString(ctx, fr->req.ptr);
            break;

        case UV_FS_COPYFILE:
        case UV_FS_FDATASYNC:
        case UV_FS_FSYNC:
        case UV_FS_FTRUNCATE:
        case UV_FS_MKDIR:
        case UV_FS_RENAME:
        case UV_FS_RMDIR:
        case UV_FS_UNLINK:
        case UV_FS_CHOWN:
        case UV_FS_LCHOWN:
        case UV_FS_FCHOWN:
        case UV_FS_CHMOD:
        case UV_FS_FCHMOD:
        case UV_FS_UTIME:
        case UV_FS_LUTIME:
        case UV_FS_FUTIME:
        case UV_FS_LINK:
        case UV_FS_SYMLINK:
            arg = JS_UNDEFINED;
            break;

        case UV_FS_MKDTEMP:
            arg = JS_NewString(ctx, fr->req.path);
            break;

        case UV_FS_MKSTEMP:
            arg = tjs_new_file(ctx, fr->req.result, fr->req.path);
            if (JS_IsException(arg)) {
                uv_fs_t close_req;
                uv_fs_close(NULL, &close_req, fr->req.result, NULL);
                uv_fs_req_cleanup(&close_req);
                is_reject = true;
            }
            break;

        case UV_FS_OPENDIR:
            arg = tjs_new_dir(ctx, fr->req.ptr, fr->req.path);
            if (JS_IsException(arg)) {
                uv_fs_t close_req;
                uv_fs_closedir(NULL, &close_req, fr->req.ptr, NULL);
                uv_fs_req_cleanup(&close_req);
                is_reject = true;
            }
            break;

        case UV_FS_CLOSEDIR:
            arg = JS_UNDEFINED;
            d = tjs_dir_get(ctx, fr->obj);
            CHECK_NOT_NULL(d);
            d->dir = NULL;
            d->closing = false;
            JS_FreeValue(ctx, d->path);
            d->path = JS_UNDEFINED;
            break;

        case UV_FS_READDIR:
            d = tjs_dir_get(ctx, fr->obj);
            CHECK_NOT_NULL(d);
            d->pending = false;
            d->done = fr->req.result == 0;
            arg = JS_NewObjectProto(ctx, JS_NULL);
            JS_DefinePropertyValueStr(ctx, arg, "done", JS_NewBool(ctx, d->done), JS_PROP_C_W_E);
            if (fr->req.result != 0) {
                JSValue item = tjs_new_dirent(ctx, &d->dirent);
                JS_DefinePropertyValueStr(ctx, arg, "value", item, JS_PROP_C_W_E);
            }
            break;

        default:
            abort();
    }

skip:
    tjs_fsreq_cleanup_native(fr);
    TJS_SettlePromise(ctx, &fr->result, is_reject, 1, &arg);

    JS_FreeValue(ctx, fr->obj);
    JS_FreeValue(ctx, fr->rw.tarray);
    js_free(ctx, fr->rw.data);

    js_free(ctx, fr);
}

#ifdef _WIN32
static void tjs_file_io_cancel_retry(uv_timer_t *timer) {
    TJSFileIOReq *io = timer->data;
    if (atomic_load_explicit(&io->done, memory_order_acquire)) {
        uv_timer_stop(timer);
        return;
    }
    (void) CancelSynchronousIo(io->thread);
}
#endif

static void tjs_file_io_cancel(TJSAsyncFsReq *base) {
    TJSFileIOReq *io = container_of(base, TJSFileIOReq, fs.base);
    if (atomic_load_explicit(&io->done, memory_order_acquire))
        return;
#ifdef _WIN32
    (void) CancelSynchronousIo(io->thread);
    if (!uv_is_active((uv_handle_t *)&io->cancel_timer))
        CHECK_EQ(uv_timer_start(&io->cancel_timer, tjs_file_io_cancel_retry,
                                1, 1), 0);
#else
    /* Deferred cancellation is confined to read/write cancellation points in
     * our own thread, never libuv's shared worker pool or a JS call. */
    (void) pthread_cancel(io->thread);
#endif
}

static void tjs_file_io_done(void *opaque) {
    TJSFileIOReq *io = opaque;
    atomic_store_explicit(&io->done, true, memory_order_release);
    uv_async_send(&io->completion);
}

static void tjs_file_io_work(void *opaque) {
    TJSFileIOReq *io = opaque;
    TJSFsReq *fr = &io->fs;
    fr->req.result = UV_ECANCELED;
#ifdef _WIN32
    if (!atomic_load_explicit(&fr->base.canceled, memory_order_acquire)) {
        uv_buf_t buffer = uv_buf_init((char *)fr->rw.data, fr->rw.len);
        if (fr->rw.is_write)
            uv_fs_write(NULL, &fr->req, io->fd, &buffer, 1,
                         io->position, NULL);
        else
            uv_fs_read(NULL, &fr->req, io->fd, &buffer, 1,
                        io->position, NULL);
    }
    tjs_file_io_done(io);
#else
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
    pthread_cleanup_push(tjs_file_io_done, io);
    pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
    if (!atomic_load_explicit(&fr->base.canceled, memory_order_acquire)) {
        ssize_t count;
        size_t length = fr->rw.len > INT32_MAX ? INT32_MAX : fr->rw.len;
        do {
            if (io->position < 0) {
                count = fr->rw.is_write
                    ? write(io->fd, fr->rw.data, length)
                    : read(io->fd, fr->rw.data, length);
            } else {
                count = fr->rw.is_write
                    ? pwrite(io->fd, fr->rw.data, length, io->position)
                    : pread(io->fd, fr->rw.data, length, io->position);
            }
        } while (count < 0 && errno == EINTR &&
                 !atomic_load_explicit(&fr->base.canceled, memory_order_acquire));
        fr->req.result = count < 0 ? uv_translate_sys_error(errno) : count;
    }
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
    pthread_cleanup_pop(1);
#endif
}

static void tjs_file_io_close_cb(uv_handle_t *handle) {
    TJSFileIOReq *io = handle->data;
    CHECK_GT(io->closing_handles, 0);
    if (--io->closing_handles != 0) return;
    if (io->thread_started)
        uv__fs_req_cb(&io->fs.req);
    else
        js_free_rt(io->fs.base.trt->rt, io);
}

static void tjs_file_io_close_handles(TJSFileIOReq *io) {
    io->closing_handles = 1;
#ifdef _WIN32
    if (io->cancel_timer_initialized) {
        io->closing_handles++;
        uv_timer_stop(&io->cancel_timer);
        uv_close((uv_handle_t *)&io->cancel_timer, tjs_file_io_close_cb);
    }
#endif
    uv_close((uv_handle_t *)&io->completion, tjs_file_io_close_cb);
}

static void tjs_file_io_complete(uv_async_t *handle) {
    TJSFileIOReq *io = handle->data;
    CHECK_EQ(uv_thread_join(&io->thread), 0);
    /* The request allocation embeds the async handle. Release it only from
     * close_cb, after the I/O thread and libuv are both finished with it. */
    tjs_file_io_close_handles(io);
}

/* File functions */

static JSValue tjs_file_rw(JSContext *ctx, JSValue this_val, int argc, JSValue *argv, int magic) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "expected a Uint8Array");
    }
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) {
        return JS_EXCEPTION;
    }
    uint64_t cancel_generation = f->read_cancel_generation;

    /* Convert position BEFORE getting buffer pointer (JS_ToInt64 can detach buffer) */
    int64_t pos = -1;
    if (argc > 1 && !JS_IsUndefined(argv[1]) && JS_ToInt64(ctx, &pos, argv[1])) {
        return JS_EXCEPTION;
    }
    f = tjs_file_get_open(ctx, this_val);
    if (!f) return JS_EXCEPTION;

    /* Validate the view before entering the hook. Reacquire it only when this
     * invocation actually ran hook code that could detach the backing store. */
    size_t size;
    uint8_t *buf = JS_GetUint8Array(ctx, &size, argv[0]);
    if (!buf) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | (magic ? TJS_CAP_IO_WRITE : TJS_CAP_IO_READ), TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, magic ? "asyncfs.file.write" : "asyncfs.file.read", NULL), (void)0, do { f = tjs_file_get_open(ctx, this_val); if (!f) return (JS_EXCEPTION); buf = JS_GetUint8Array(ctx, &size, argv[0]); if (!buf) return (JS_EXCEPTION); } while (0));

    int threaded = tjs_file_needs_io_thread(ctx, f);
    if (threaded < 0)
        return JS_EXCEPTION;

    TJSFsReq *fr = js_mallocz(ctx, threaded ? sizeof(TJSFileIOReq) : sizeof(*fr));
    if (!fr) {
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_filereq_init(ctx, fr, this_val, f);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }
    if (!magic && f->read_cancel_generation != cancel_generation) {
        f->pending--;
        fr->file_pending = false;
        JSValue canceled = tjs_new_error(ctx, UV_ECANCELED);
        TJS_RejectPromise(ctx, &fr->result, 1, &canceled);
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }

    /* Promise initialization can detach or resize the view through a hook. */
    buf = JS_GetUint8Array(ctx, &size, argv[0]);
    if (!buf) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeValue(ctx, promise);
        return JS_EXCEPTION;
    }
    fr->rw.tarray = JS_DupValue(ctx, argv[0]);
    /* libuv accepts a zero-length buffer, but QuickJS allocators are allowed
     * to return NULL for js_malloc(ctx, 0). Keep one harmless sentinel byte so
     * an empty read/write is not mistaken for an allocation failure. */
    fr->rw.data = js_malloc(ctx, size ? size : 1);
    if (!fr->rw.data) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeValue(ctx, promise);
        return JS_ThrowOutOfMemory(ctx);
    }
    if (magic) {
        memcpy(fr->rw.data, buf, size);
    }
    fr->rw.len = size;
    fr->rw.is_write = magic != 0;

    if (threaded) {
        TJSFileIOReq *io = (TJSFileIOReq *)fr;
        io->fd = f->fd;
        io->position = pos;
        atomic_init(&io->done, false);
        fr->req.fs_type = magic ? UV_FS_WRITE : UV_FS_READ;
        int r = uv_async_init(tjs_get_loop(ctx), &io->completion,
                               tjs_file_io_complete);
        if (r != 0) {
            tjs_fsreq_abort(ctx, fr);
            JS_FreeValue(ctx, promise);
            return tjs_throw_errno(ctx, r);
        }
        io->completion.data = io;
#ifdef _WIN32
        r = uv_timer_init(tjs_get_loop(ctx), &io->cancel_timer);
        if (r != 0) {
            tjs_fsreq_release_js(ctx, fr);
            tjs_file_io_close_handles(io);
            JS_FreeValue(ctx, promise);
            return tjs_throw_errno(ctx, r);
        }
        io->cancel_timer_initialized = true;
        io->cancel_timer.data = io;
#endif
        r = uv_thread_create(&io->thread, tjs_file_io_work, io);
        if (r != 0) {
            /* No worker exists, but the initialized handle still needs its
             * close callback before the embedded storage can be freed. */
            tjs_fsreq_release_js(ctx, fr);
            tjs_file_io_close_handles(io);
            JS_FreeValue(ctx, promise);
            return tjs_throw_errno(ctx, r);
        }
        io->thread_started = true;
        tjs_asyncfs_register(&fr->base, fr->base.trt, NULL);
        return promise;
    }

    uv_buf_t b = uv_buf_init((char *) fr->rw.data, size);

    int r;
    if (magic) {
        r = uv_fs_write(tjs_get_loop(ctx), &fr->req, f->fd, &b, 1, pos, uv__fs_req_cb);
    } else {
        r = uv_fs_read(tjs_get_loop(ctx), &fr->req, f->fd, &b, 1, pos, uv__fs_req_cb);
    }
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        const char *path = JS_ToCString(ctx, f->path);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_file_cancel_read(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) return JS_EXCEPTION;
    f->read_cancel_generation++;

    TJSRuntime *trt = TJS_GetRuntime(ctx);
    struct list_head *pos;
    list_for_each(pos, &trt->asyncfs_requests) {
        TJSAsyncFsReq *base = list_entry(pos, TJSAsyncFsReq, link);
        if (base->req && base->req->type != UV_FS) continue;
        TJSFsReq *fr = container_of(base, TJSFsReq, base);
        if ((base->req ? fr->req.fs_type != UV_FS_READ : fr->rw.is_write) ||
            !JS_IsStrictEqual(ctx, fr->obj, this_val)) continue;
        atomic_store_explicit(&base->canceled, true, memory_order_release);
        if (base->req)
            (void) uv_cancel(base->req);
        else
            tjs_file_io_cancel(base);
    }
    return JS_UNDEFINED;
}

static JSValue tjs_file_close(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) {
        return JS_EXCEPTION;
    }
    if (f->pending != 0) {
        return tjs_throw_errno(ctx, UV_EBUSY);
    }

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        return JS_EXCEPTION;
    }

    f->closing = true;
    JSValue promise = tjs_fsreq_init(ctx, fr, this_val);
    if (JS_IsException(promise)) {
        f->closing = false;
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }
    int r = uv_fs_close(tjs_get_loop(ctx), &fr->req, f->fd, uv__fs_req_cb);
    if (r != 0) {
        f->closing = false;
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        const char *path = JS_ToCString(ctx, f->path);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_file_stat(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_ACCESS, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.file.stat", NULL), (void)0, do { f = tjs_file_get_open(ctx, this_val); if (!f) return (JS_EXCEPTION); } while (0));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_filereq_init(ctx, fr, this_val, f);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }
    int r = uv_fs_fstat(tjs_get_loop(ctx), &fr->req, f->fd, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        const char *path = JS_ToCString(ctx, f->path);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_file_truncate(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) {
        return JS_EXCEPTION;
    }

    int64_t offset = 0;
    if (argc > 0 && !JS_IsUndefined(argv[0]) && JS_ToInt64(ctx, &offset, argv[0])) {
        return JS_EXCEPTION;
    }
    f = tjs_file_get_open(ctx, this_val);
    if (!f) return JS_EXCEPTION;

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.file.truncate", NULL), (void)0, do { f = tjs_file_get_open(ctx, this_val); if (!f) return (JS_EXCEPTION); } while (0));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_filereq_init(ctx, fr, this_val, f);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }
    int r = uv_fs_ftruncate(tjs_get_loop(ctx), &fr->req, f->fd, offset, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        const char *path = JS_ToCString(ctx, f->path);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_file_sync(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) {
        return JS_EXCEPTION;
    }

    int exclude_metadata = argc != 0 ? JS_ToBool(ctx, argv[0]) : 0;
    if (exclude_metadata < 0) return JS_EXCEPTION;
    bool sync_metadata = !exclude_metadata;

    /* JS_ToBool can run user JS that closed the file; recheck unconditionally
     * like every other converting file method. */
    f = tjs_file_get_open(ctx, this_val);
    if (!f) return JS_EXCEPTION;

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.file.sync", NULL), (void)0, do { f = tjs_file_get_open(ctx, this_val); if (!f) return (JS_EXCEPTION); } while (0));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_filereq_init(ctx, fr, this_val, f);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }
    int r;
    if (sync_metadata)
        r = uv_fs_fsync(tjs_get_loop(ctx), &fr->req, f->fd, uv__fs_req_cb);
    else
        r = uv_fs_fdatasync(tjs_get_loop(ctx), &fr->req, f->fd, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        const char *path = JS_ToCString(ctx, f->path);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_file_chmod(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) {
        return JS_EXCEPTION;
    }

    int mode;
    if (argc < 1 || JS_IsUndefined(argv[0]) || JS_ToInt32(ctx, &mode, argv[0])) {
        return JS_ThrowTypeError(ctx, "expected a number for mode parameter");
    }
    f = tjs_file_get_open(ctx, this_val);
    if (!f) return JS_EXCEPTION;

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.file.chmod", NULL), (void)0, do { f = tjs_file_get_open(ctx, this_val); if (!f) return (JS_EXCEPTION); } while (0));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_filereq_init(ctx, fr, this_val, f);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }
    int r = uv_fs_fchmod(tjs_get_loop(ctx), &fr->req, f->fd, mode, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        const char *path = JS_ToCString(ctx, f->path);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_file_chown(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) {
        return JS_EXCEPTION;
    }

    int uid;
    if (argc < 2 || JS_IsUndefined(argv[0]) || JS_ToInt32(ctx, &uid, argv[0])) {
        return JS_ThrowTypeError(ctx, "expected a number for uid parameter");
    }

    int gid;
    if (JS_IsUndefined(argv[1]) || JS_ToInt32(ctx, &gid, argv[1])) {
        return JS_ThrowTypeError(ctx, "expected a number for gid parameter");
    }
    f = tjs_file_get_open(ctx, this_val);
    if (!f) return JS_EXCEPTION;

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.file.chown", NULL), (void)0, do { f = tjs_file_get_open(ctx, this_val); if (!f) return (JS_EXCEPTION); } while (0));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_filereq_init(ctx, fr, this_val, f);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }
    int r = uv_fs_fchown(tjs_get_loop(ctx), &fr->req, f->fd, uid, gid, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        const char *path = JS_ToCString(ctx, f->path);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_file_utime(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2) return JS_ThrowTypeError(ctx, "expected access and modification times");
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) {
        return JS_EXCEPTION;
    }

    double atime;
    if (JS_ToFloat64(ctx, &atime, argv[0])) {
        return JS_EXCEPTION;
    }

    double mtime;
    if (JS_ToFloat64(ctx, &mtime, argv[1])) {
        return JS_EXCEPTION;
    }
    f = tjs_file_get_open(ctx, this_val);
    if (!f) return JS_EXCEPTION;

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.file.utime", NULL), (void)0, do { f = tjs_file_get_open(ctx, this_val); if (!f) return (JS_EXCEPTION); } while (0));

    atime /= 1000;
    mtime /= 1000;
    if (!TJS_IsValidFileTime(atime) || !TJS_IsValidFileTime(mtime)) {
        return JS_ThrowRangeError(ctx, "atime or mtime is outside the platform timestamp range");
    }

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_filereq_init(ctx, fr, this_val, f);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }
    int r = uv_fs_futime(tjs_get_loop(ctx), &fr->req, f->fd, atime, mtime, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        const char *path = JS_ToCString(ctx, f->path);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static void tjs_utime_work(uv_work_t *req) {
    TJSUtimeReq *fr = req->data;
    if (atomic_load_explicit(&fr->base.canceled, memory_order_acquire)) {
        fr->status = UV_ECANCELED;
        return;
    }
    fr->status = fr->path ? TJS_Utime(fr->path, fr->times)
                          : TJS_Futime(fr->fd, fr->times);
}

static void tjs_utime_release_file(TJSUtimeReq *fr) {
    if (JS_IsUndefined(fr->obj)) return;
    TJSFile *f = JS_GetOpaque(fr->obj, tjs_file_class_id);
    CHECK_NOT_NULL(f);
    CHECK_GT(f->pending, 0);
    f->pending--;
}

static void tjs_utime_free(TJSUtimeReq *fr) {
    JSRuntime *rt = fr->base.trt->rt;
    JS_FreeValueRT(rt, fr->obj);
    TJS_FreePromiseRT(rt, &fr->result);
    js_free_rt(rt, fr->path);
    js_free_rt(rt, fr);
}

static void tjs_utime_after_work(uv_work_t *req, int status) {
    TJSUtimeReq *fr = req->data;
    tjs_asyncfs_unregister(&fr->base);
    tjs_utime_release_file(fr);
    if (!fr->base.trt->freeing) {
        if (status == 0) status = fr->status;
        JSValue arg = status < 0
            ? tjs_new_error_path(fr->ctx, status, fr->path)
            : JS_UNDEFINED;
        TJS_SettlePromise(fr->ctx, &fr->result, status < 0, 1, &arg);
    }
    tjs_utime_free(fr);
}

static JSValue tjs_utime_queue(JSContext *ctx, JSValue obj, TJSFile *f,
                                const char *path, const TJSFileTime times[2]) {
    TJSUtimeReq *fr = js_mallocz(ctx, sizeof(*fr));
    if (!fr) return JS_EXCEPTION;
    fr->ctx = ctx;
    fr->base.trt = TJS_GetRuntime(ctx);
    atomic_init(&fr->base.canceled, false);
    fr->obj = JS_DupValue(ctx, obj);
    fr->fd = f ? f->fd : -1;
    memcpy(fr->times, times, sizeof(fr->times));
    TJS_ClearPromise(ctx, &fr->result);
    if (path) {
        fr->path = js_strdup(ctx, path);
        if (!fr->path) {
            tjs_utime_free(fr);
            return JS_EXCEPTION;
        }
    }
    if (f) f->pending++;
    JSValue promise = TJS_InitPromise(ctx, &fr->result);
    if (JS_IsException(promise)) {
        tjs_utime_release_file(fr);
        tjs_utime_free(fr);
        return promise;
    }
    fr->req.data = fr;
    int status = uv_queue_work(tjs_get_loop(ctx), &fr->req,
                               tjs_utime_work, tjs_utime_after_work);
    if (status < 0) {
        tjs_utime_release_file(fr);
        JSValue error = tjs_throw_errno_path(ctx, status, path);
        JS_FreeValue(ctx, promise);
        tjs_utime_free(fr);
        return error;
    }
    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_file_utime_ns(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 4) return JS_ThrowTypeError(ctx, "expected seconds and nanoseconds for both timestamps");
    TJSFileTime times[2];
    if (TJS_ToFileTime(ctx, &times[0], argv[0], argv[1]) < 0 ||
        TJS_ToFileTime(ctx, &times[1], argv[2], argv[3]) < 0)
        return JS_EXCEPTION;
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) return JS_EXCEPTION;
    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.file.utimeNs", NULL), (void)0, do { f = tjs_file_get_open(ctx, this_val); if (!f) return JS_EXCEPTION; } while (0));
    return tjs_utime_queue(ctx, this_val, f, NULL, times);
}

static JSValue tjs_file_fileno(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_ACCESS, TJS_CAP_FLAG_REPLACEABLE, "asyncfs.file.fileno", NULL), (void)0, do { f = tjs_file_get_open(ctx, this_val); if (!f) return (JS_EXCEPTION); } while (0));

    return JS_NewInt32(ctx, f->fd);
}

static JSValue tjs_file_detach(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSFile *f = tjs_file_get_open(ctx, this_val);
    if (!f) return JS_EXCEPTION;

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "asyncfs.file.detach", NULL), (void)0, do { f = tjs_file_get_open(ctx, this_val); if (!f) return (JS_EXCEPTION); } while (0));

    if (f->pending != 0) return tjs_throw_errno(ctx, UV_EBUSY);
    JSValue result = JS_NewInt32(ctx, f->fd);
    f->fd = -1;
    JS_FreeValue(ctx, f->path);
    f->path = JS_UNDEFINED;
    return result;
}

static JSValue tjs_file_path_get(JSContext *ctx, JSValue this_val) {
    TJSFile *f = tjs_file_get(ctx, this_val);
    if (!f) {
        return JS_EXCEPTION;
    }
    return JS_DupValue(ctx, f->path);
}

/* Dir functions */

static JSValue tjs_dir_close(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDir *d = tjs_dir_get(ctx, this_val);
    if (!d) {
        return JS_EXCEPTION;
    }

    if (!d->dir || d->closing) {
        /* Already closed. Must still return a promise — this method is async
         * and callers do dir.close().then(...) / Promise.all([...]). */
        JSValue u = JS_UNDEFINED;
        return TJS_NewResolvedPromise(ctx, 1, &u);
    }

    if (d->pending) {
        return tjs_throw_errno(ctx, UV_EBUSY);
    }

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        return JS_EXCEPTION;
    }

    d->closing = true;
    JSValue promise = tjs_fsreq_init(ctx, fr, this_val);
    if (JS_IsException(promise)) {
        d->closing = false;
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }
    int r = uv_fs_closedir(tjs_get_loop(ctx), &fr->req, d->dir, uv__fs_req_cb);
    if (r != 0) {
        d->closing = false;
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        const char *path = JS_ToCString(ctx, d->path);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_dir_close_sync(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDir *directory = tjs_dir_get(ctx, this_val);
    if (!directory) {
        return JS_EXCEPTION;
    }
    if (!directory->dir) {
        return JS_UNDEFINED;
    }
    if (directory->pending || directory->closing) {
        return tjs_throw_errno(ctx, UV_EBUSY);
    }

    uv_fs_t request;
    int result = uv_fs_closedir(NULL, &request, directory->dir, NULL);
    if (result < 0) request.ptr = NULL;
    uv_fs_req_cleanup(&request);
    if (result < 0) {
        const char *path = JS_ToCString(ctx, directory->path);
        if (!path) return JS_EXCEPTION;
        JSValue error = tjs_throw_errno_path(ctx, result, path);
        JS_FreeCString(ctx, path);
        return error;
    }

    directory->dir = NULL;
    JS_FreeValue(ctx, directory->path);
    directory->path = JS_UNDEFINED;
    return JS_UNDEFINED;
}

static JSValue tjs_dir_path_get(JSContext *ctx, JSValue this_val) {
    TJSDir *d = tjs_dir_get(ctx, this_val);
    if (!d) {
        return JS_EXCEPTION;
    }
    return JS_DupValue(ctx, d->path);
}

static JSValue tjs_dir_next(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSDir *d = tjs_dir_get(ctx, this_val);
    if (!d) {
        return JS_EXCEPTION;
    }

    if (d->done || !d->dir || d->closing) {
        return JS_UNDEFINED;
    }

    if (d->pending) {
        return tjs_throw_errno(ctx, UV_EBUSY);
    }

    TJS_CAPABILITY_REVALIDATE(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.dir.next", NULL), (void)0, do { d = tjs_dir_get(ctx, this_val); if (!d) return (JS_EXCEPTION); if (d->done || !d->dir || d->closing) return (JS_UNDEFINED); if (d->pending) return tjs_throw_errno(ctx, UV_EBUSY); } while (0));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        return JS_EXCEPTION;
    }

    d->pending = true;
    JSValue promise = tjs_fsreq_init(ctx, fr, this_val);
    if (JS_IsException(promise)) {
        d->pending = false;
        tjs_fsreq_abort(ctx, fr);
        return promise;
    }
    d->dir->dirents = &d->dirent;
    d->dir->nentries = 1;

    int r = uv_fs_readdir(tjs_get_loop(ctx), &fr->req, d->dir, uv__fs_req_cb);
    if (r != 0) {
        d->pending = false;
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        const char *path = JS_ToCString(ctx, d->path);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_dir_iterator(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    return JS_DupValue(ctx, this_val);
}

/* DirEnt functions */

static JSValue tjs_dirent_name_get(JSContext *ctx, JSValue this_val) {
    TJSDirEnt *de = tjs_dirent_get(ctx, this_val);
    if (!de) {
        return JS_EXCEPTION;
    }
    return JS_DupValue(ctx, de->name);
}

static JSValue tjs_dirent_isblockdevice(JSContext *ctx, JSValue this_val) {
    TJSDirEnt *de = tjs_dirent_get(ctx, this_val);
    if (!de) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, de->type == UV_DIRENT_BLOCK);
}

static JSValue tjs_dirent_ischaracterdevice(JSContext *ctx, JSValue this_val) {
    TJSDirEnt *de = tjs_dirent_get(ctx, this_val);
    if (!de) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, de->type == UV_DIRENT_CHAR);
}

static JSValue tjs_dirent_isdirectory(JSContext *ctx, JSValue this_val) {
    TJSDirEnt *de = tjs_dirent_get(ctx, this_val);
    if (!de) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, de->type == UV_DIRENT_DIR);
}

static JSValue tjs_dirent_isfifo(JSContext *ctx, JSValue this_val) {
    TJSDirEnt *de = tjs_dirent_get(ctx, this_val);
    if (!de) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, de->type == UV_DIRENT_FIFO);
}

static JSValue tjs_dirent_isfile(JSContext *ctx, JSValue this_val) {
    TJSDirEnt *de = tjs_dirent_get(ctx, this_val);
    if (!de) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, de->type == UV_DIRENT_FILE);
}

static JSValue tjs_dirent_issocket(JSContext *ctx, JSValue this_val) {
    TJSDirEnt *de = tjs_dirent_get(ctx, this_val);
    if (!de) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, de->type == UV_DIRENT_SOCKET);
}

static JSValue tjs_dirent_issymlink(JSContext *ctx, JSValue this_val) {
    TJSDirEnt *de = tjs_dirent_get(ctx, this_val);
    if (!de) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, de->type == UV_DIRENT_LINK);
}

/* StatResult functions */

static JSValue tjs_stat_isblockdevice(JSContext *ctx, JSValue this_val) {
#ifdef _WIN32
    return JS_FALSE;
#else
    TJSStatResult *sr = tjs_stat_get(ctx, this_val);
    if (!sr) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, (sr->st_mode & S_IFMT) == S_IFBLK);
#endif
}

static JSValue tjs_stat_ischaracterdevice(JSContext *ctx, JSValue this_val) {
    TJSStatResult *sr = tjs_stat_get(ctx, this_val);
    if (!sr) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, (sr->st_mode & S_IFMT) == S_IFCHR);
}

static JSValue tjs_stat_isdirectory(JSContext *ctx, JSValue this_val) {
    TJSStatResult *sr = tjs_stat_get(ctx, this_val);
    if (!sr) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, (sr->st_mode & S_IFMT) == S_IFDIR);
}

static JSValue tjs_stat_isfifo(JSContext *ctx, JSValue this_val) {
    TJSStatResult *sr = tjs_stat_get(ctx, this_val);
    if (!sr) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, (sr->st_mode & S_IFMT) == S_IFIFO);
}

static JSValue tjs_stat_isfile(JSContext *ctx, JSValue this_val) {
    TJSStatResult *sr = tjs_stat_get(ctx, this_val);
    if (!sr) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, (sr->st_mode & S_IFMT) == S_IFREG);
}

static JSValue tjs_stat_issocket(JSContext *ctx, JSValue this_val) {
    TJSStatResult *sr = tjs_stat_get(ctx, this_val);
    if (!sr) {
        return JS_EXCEPTION;
    }

#if defined(S_IFSOCK)
    return JS_NewBool(ctx, (sr->st_mode & S_IFMT) == S_IFSOCK);
#else
    return JS_FALSE;
#endif
}

static JSValue tjs_stat_issymlink(JSContext *ctx, JSValue this_val) {
    TJSStatResult *sr = tjs_stat_get(ctx, this_val);
    if (!sr) {
        return JS_EXCEPTION;
    }

    return JS_NewBool(ctx, (sr->st_mode & S_IFMT) == S_IFLNK);
}

static TJSCapabilityMask tjs_asyncfs_open_capability_mask(int flags) {
    TJSCapabilityMask mask = TJS_CAP_IO;

    switch (flags & (O_RDONLY | O_WRONLY | O_RDWR)) {
        case O_WRONLY:
            mask |= TJS_CAP_IO_WRITE;
            break;
        case O_RDWR:
            mask |= TJS_CAP_IO_READ | TJS_CAP_IO_WRITE;
            break;
        default:
            mask |= TJS_CAP_IO_READ;
            break;
    }

    /* O_APPEND alone creates a writable fd even without an r/w bit. */
    if (flags & (O_CREAT | O_TRUNC | O_APPEND)) {
        mask |= TJS_CAP_IO_WRITE;
    }

    return mask;
}

static int tjs_asyncfs_parse_open_flags(JSContext *ctx, JSValueConst value,
                                        int *flags) {
    if (JS_IsNumber(value)) return JS_ToInt32(ctx, flags, value);

    size_t len;
    const char *strflags = JS_ToCStringLen(ctx, &len, value);
    if (!strflags) return -1;
    *flags = TJS_ParseOpenFlags(strflags, len);
    JS_FreeCString(ctx, strflags);
    return 0;
}

static int tjs_asyncfs_parse_open_options(JSContext *ctx, JSValueConst value,
                                          bool *nonblocking_fifo) {
    if (JS_IsUndefined(value)) return 0;
    if (!JS_IsObject(value)) {
        JS_ThrowTypeError(ctx, "open options must be an object");
        return -1;
    }

    JSValue option = JS_GetPropertyStr(ctx, value, "nonblockingFifo");
    if (JS_IsException(option)) return -1;
    if (!JS_IsUndefined(option)) {
        if (!JS_IsBool(option)) {
            JS_FreeValue(ctx, option);
            JS_ThrowTypeError(ctx, "open option nonblockingFifo must be a boolean");
            return -1;
        }
        *nonblocking_fifo = JS_ToBool(ctx, option);
    }
    JS_FreeValue(ctx, option);
    return 0;
}

static JSValue tjs_fs_open(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "expected path and flags");
    }
    const char *path;
    int flags;
    int32_t mode;
    bool nonblocking_fifo = false;

    path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    if (tjs_asyncfs_parse_open_flags(ctx, argv[1], &flags) < 0) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    mode = 0666;
    if (argc > 2 && !JS_IsUndefined(argv[2]) && JS_ToInt32(ctx, &mode, argv[2])) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    if (argc > 3 &&
        tjs_asyncfs_parse_open_options(ctx, argv[3], &nonblocking_fifo) < 0) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

#ifndef _WIN32
    if (nonblocking_fifo) flags |= O_NONBLOCK;
#endif

    TJS_CAPABILITY(tjs__capability_io(ctx, tjs_asyncfs_open_capability_mask(flags), TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.open", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    fr->open_nonblocking_fifo = nonblocking_fifo;
    fr->open_flags = flags;
    int r = uv_fs_open(tjs_get_loop(ctx), &fr->req, path, flags, mode, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_open_sync(JSContext *ctx, JSValue this_val,
                                int argc, JSValue *argv) {
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "expected path and flags");
    }

    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) return JS_EXCEPTION;

    int flags;
    if (tjs_asyncfs_parse_open_flags(ctx, argv[1], &flags) < 0) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    int32_t mode = 0666;
    if (argc > 2 && !JS_IsUndefined(argv[2]) &&
        JS_ToInt32(ctx, &mode, argv[2])) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

#ifdef _WIN32
    flags |= O_BINARY | O_NOINHERIT;
#else
    flags |= O_CLOEXEC;
#endif

    TJS_CAPABILITY(tjs__capability_io(ctx,
                                      tjs_asyncfs_open_capability_mask(flags),
                                      TJS_CAP_FLAG_REPLACEABLE,
                                      "asyncfs.openSync", path),
                   JS_FreeCString(ctx, path));

    uv_fs_t req;
    int fd = uv_fs_open(NULL, &req, path, flags, mode, NULL);
    uv_fs_req_cleanup(&req);
    if (fd < 0) {
        JSValue err = tjs_throw_errno_path(ctx, fd, path);
        JS_FreeCString(ctx, path);
        return err;
    }

    JSValue file = tjs_new_file(ctx, fd, path);
    JS_FreeCString(ctx, path);
    if (JS_IsException(file)) {
        uv_fs_t close_req;
        uv_fs_close(NULL, &close_req, fd, NULL);
        uv_fs_req_cleanup(&close_req);
    }
    return file;
}

static int tjs_fs_create_file_from_fd_options(JSContext *ctx, JSValueConst value,
                                              bool *close_on_close) {
    if (JS_IsUndefined(value)) return 0;
    if (!JS_IsObject(value))
        return JS_ThrowTypeError(ctx, "createFrom options must be an object"), -1;

    JSValue option = JS_GetPropertyStr(ctx, value, "closeOnClose");
    if (JS_IsException(option)) return -1;
    if (JS_IsUndefined(option)) {
        JS_FreeValue(ctx, option);
        return 0;
    }
    int enabled = JS_ToBool(ctx, option);
    JS_FreeValue(ctx, option);
    if (enabled < 0) return -1;
    *close_on_close = enabled != 0;
    return 0;
}

static JSValue tjs_fs_create_file_from_fd(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) return JS_ThrowTypeError(ctx, "expected file descriptor");

    const char *path = NULL;
    uv_file fd;
    bool close_on_close = false;

    if (JS_ToInt32(ctx, &fd, argv[0])) return JS_EXCEPTION;

    /* Path/options conversion and the capability hook can re-enter and reuse
     * fd's numeric slot. Pin so this call keeps referring to the file the
     * caller named. */
    TJSPinnedFd pin = TJS_PinFd(fd);
    if (pin.error)
        return tjs_throw_errno(ctx, uv_translate_sys_error(pin.error));

    if (argc > 2 &&
        tjs_fs_create_file_from_fd_options(ctx, argv[2], &close_on_close) < 0) {
        TJS_UnpinFd(&pin);
        return JS_EXCEPTION;
    }

    if (argc > 1 && !JS_IsUndefined(argv[1])) {
        path = JS_ToCString(ctx, argv[1]);
        if (!path) {
            TJS_UnpinFd(&pin);
            return JS_EXCEPTION;
        }
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_CONTROL, TJS_CAP_FLAG_REPLACEABLE, "asyncfs.createFrom", path), (TJS_UnpinFd(&pin), path ? JS_FreeCString(ctx, path) : (void)0));

    uv_fs_t req;
    int r = uv_fs_fstat(NULL, &req, pin.fd, NULL);
    uv_fs_req_cleanup(&req);
    if (r < 0) {
        TJS_UnpinFd(&pin);
        if (path) JS_FreeCString(ctx, path);
        return tjs_throw_errno(ctx, r);
    }

    /* Build around the pin first: allocation/GC may finalize another wrapper
     * that owned fd. Borrowed handles keep the duplicate, so closing them can
     * never touch the caller's descriptor. */
    JSValue obj = tjs_new_file(ctx, pin.fd, path);

    if (path) JS_FreeCString(ctx, path);

    if (JS_IsException(obj)) {
        TJS_UnpinFd(&pin);
        return obj;
    }

    if (!close_on_close) return obj;

    TJSObjectHandleIdentity identity = tjs_fs_fd_identity(pin.fd, fd);
    if (identity == TJS_OBJECT_HANDLE_IDENTITY_UNSUPPORTED) {
        JS_FreeValue(ctx, obj);
        return TJS_ThrowObjectHandleIdentityUnsupported(ctx);
    }
    if (identity == TJS_OBJECT_HANDLE_IDENTITY_SAME) {
        TJSFile *f = tjs_file_get(ctx, obj);
        CHECK_NOT_NULL(f);
        f->fd = fd;
        TJS_UnpinFd(&pin);
    }
    return obj;
}

static JSValue tjs_fs_stat(JSContext *ctx, JSValue this_val, int argc, JSValue *argv, int magic) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "expected path");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_ACCESS, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, magic ? "asyncfs.lstat" : "asyncfs.stat", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r;
    if (magic) {
        r = uv_fs_lstat(tjs_get_loop(ctx), &fr->req, path, uv__fs_req_cb);
    } else {
        r = uv_fs_stat(tjs_get_loop(ctx), &fr->req, path, uv__fs_req_cb);
    }
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_realpath(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "expected path");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_ACCESS, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.realPath", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r = uv_fs_realpath(tjs_get_loop(ctx), &fr->req, path, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_unlink(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "expected path");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.unlink", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r = uv_fs_unlink(tjs_get_loop(ctx), &fr->req, path, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_rename(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "expected path and new path");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    const char *new_path = JS_ToCString(ctx, argv[1]);
    if (!new_path) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.rename", path), (JS_FreeCString(ctx, path), JS_FreeCString(ctx, new_path)));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, new_path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, new_path);
        return promise;
    }
    int r = uv_fs_rename(tjs_get_loop(ctx), &fr->req, path, new_path, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, new_path);
        return err;
    }
    JS_FreeCString(ctx, path);
    JS_FreeCString(ctx, new_path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_mkdtemp(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "expected template");
    }
    const char *tpl = JS_ToCString(ctx, argv[0]);
    if (!tpl) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.makeTempDir", tpl), JS_FreeCString(ctx, tpl));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, tpl);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, tpl);
        return promise;
    }
    int r = uv_fs_mkdtemp(tjs_get_loop(ctx), &fr->req, tpl, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, tpl);
        JS_FreeCString(ctx, tpl);
        return err;
    }
    JS_FreeCString(ctx, tpl);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_mkstemp(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "expected template");
    }
    const char *tpl = JS_ToCString(ctx, argv[0]);
    if (!tpl) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.mkstemp", tpl), JS_FreeCString(ctx, tpl));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, tpl);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, tpl);
        return promise;
    }
    int r = uv_fs_mkstemp(tjs_get_loop(ctx), &fr->req, tpl, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, tpl);
        JS_FreeCString(ctx, tpl);
        return err;
    }
    JS_FreeCString(ctx, tpl);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_rmdir(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "expected path");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.rmdir", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r = uv_fs_rmdir(tjs_get_loop(ctx), &fr->req, path, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_mkdir(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "expected path");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    int32_t mode = 0777;
    if (argc >= 2 && !JS_IsUndefined(argv[1])) {
        if (JS_ToInt32(ctx, &mode, argv[1])) {
            JS_FreeCString(ctx, path);
            return JS_EXCEPTION;
        }
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.mkdir", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r = uv_fs_mkdir(tjs_get_loop(ctx), &fr->req, path, mode, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_copyfile(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "expected path and destination");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    const char *new_path = JS_ToCString(ctx, argv[1]);
    if (!new_path) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    int flags = 0;
    if (argc > 2 && JS_ToInt32(ctx, &flags, argv[2])) {
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, new_path);
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.copyFile", path), (JS_FreeCString(ctx, path), JS_FreeCString(ctx, new_path)));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, new_path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, new_path);
        return promise;
    }
    int r = uv_fs_copyfile(tjs_get_loop(ctx), &fr->req, path, new_path, flags, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, new_path);
        return err;
    }
    JS_FreeCString(ctx, path);
    JS_FreeCString(ctx, new_path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_readdir(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "expected path");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.readDir", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r = uv_fs_opendir(tjs_get_loop(ctx), &fr->req, path, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static void tjs__readfile_work_cb(uv_work_t *req) {
    TJSReadFileReq *fr = req->data;
    CHECK_NOT_NULL(fr);

    /* Keep the worker independent of QuickJS. A running uv_work_t cannot be
     * canceled by uv_cancel: check our flag between reads as well. On POSIX,
     * nonblocking open prevents a FIFO without a writer from trapping the
     * worker in open() before it can observe cancellation. */
    fr->r = UV_ECANCELED;
    if (atomic_load_explicit(&fr->base.canceled, memory_order_acquire)) return;
#ifdef _WIN32
    int path_result = tjs_windows_readfile_path_check(fr->filename);
    if (path_result < 0) {
        fr->r = path_result;
        return;
    }
#endif
    int flags = O_RDONLY;
#ifndef _WIN32
    flags |= O_NONBLOCK;
#endif
    uv_fs_t fsreq;
    int fd = uv_fs_open(NULL, &fsreq, fr->filename, flags, 0, NULL);
    uv_fs_req_cleanup(&fsreq);
    if (fd < 0) {
        fr->r = fd;
        return;
    }

    bool can_read = true;
#ifndef _WIN32
    struct stat st;
    int stat_result = fstat(fd, &st);
    can_read = stat_result == 0;
    bool is_fifo = can_read && S_ISFIFO(st.st_mode);
    bool is_regular = can_read && S_ISREG(st.st_mode);
    bool fifo_writer_seen = false;
    if (!can_read) {
        fr->r = uv_translate_sys_error(errno);
    }
    /* Switch only regular files back to blocking mode. Other file types stay
     * nonblocking so the worker can return to its cancellation check instead
     * of entering an uninterruptible read on a tty or device. */
    if (can_read && is_regular) {
        int status_flags = fcntl(fd, F_GETFL);
        if (status_flags < 0 ||
            ((status_flags & O_NONBLOCK) &&
             fcntl(fd, F_SETFL, status_flags & ~O_NONBLOCK) < 0)) {
            fr->r = uv_translate_sys_error(errno);
            can_read = false;
        }
    }
#else
    if (tjs_windows_readfile_fd_check((uv_file)fd) < 0) {
        fr->r = UV_ENOTSUP;
        can_read = false;
    }
#endif
    char storage[64 * 1024];
    uv_buf_t buffer = uv_buf_init(storage, sizeof(storage));
    for (;;) {
        if (!can_read) break;
        if (atomic_load_explicit(&fr->base.canceled, memory_order_acquire)) {
            fr->r = UV_ECANCELED;
            break;
        }
#ifndef _WIN32
        if (is_fifo) {
            struct pollfd pipe_poll = { .fd = fd, .events = POLLIN };
            int poll_result = poll(&pipe_poll, 1, 50);
            if (poll_result < 0) {
                if (errno == EINTR) continue;
                fr->r = uv_translate_sys_error(errno);
                break;
            }
#ifdef __linux__
            /* Linux reports HUP for a departed writer, even when it closed
             * before our first read. */
            if (pipe_poll.revents & POLLHUP)
                fifo_writer_seen = true;
#endif
        } else if (!is_regular) {
            /* Keep special files interruptible even when they do not report
             * readable data yet. The bounded wait gives teardown a chance to
             * set canceled before the next read attempt. */
            struct pollfd special_poll = { .fd = fd, .events = POLLIN };
            int poll_result = poll(&special_poll, 1, 50);
            if (poll_result < 0) {
                if (errno == EINTR) continue;
                fr->r = uv_translate_sys_error(errno);
                break;
            }
            if (poll_result == 0) continue;
        }
#endif
        int count = uv_fs_read(NULL, &fsreq, fd, &buffer, 1, -1, NULL);
        uv_fs_req_cleanup(&fsreq);
        if (count == 0) {
#ifndef _WIN32
            if (is_fifo && !fifo_writer_seen) {
                uv_sleep(10);
                continue;
            }
#endif
            fr->r = 0;
            break;
        }
        if (count < 0) {
#ifndef _WIN32
            if (is_fifo &&
                (count == UV_EAGAIN ||
                 count == uv_translate_sys_error(EWOULDBLOCK))) {
                /* A nonblocking FIFO read returns EAGAIN only while a writer
                 * is connected but has not produced data yet. */
                fifo_writer_seen = true;
                continue;
            }
#endif
            fr->r = count;
            break;
        }
#ifndef _WIN32
        if (is_fifo) fifo_writer_seen = true;
#endif
        if (dbuf_put(&fr->dbuf, storage, count) < 0) {
            fr->r = UV_ENOMEM;
            break;
        }
    }
    uv_fs_close(NULL, &fsreq, fd, NULL);
    uv_fs_req_cleanup(&fsreq);
}

static void tjs__readfile_after_work_cb(uv_work_t *req, int status) {
    TJSReadFileReq *fr = req->data;
    CHECK_NOT_NULL(fr);

    tjs_asyncfs_unregister(&fr->base);
    TJSRuntime *qrt = fr->base.trt;
    if (!qrt || qrt->freeing) {
        /* Runtime teardown drains queued work without entering JS. */
        tjs_asyncfs_cleanup_readfile(fr);
        return;
    }
    JSContext *ctx = fr->ctx;
    JSValue arg;
    bool is_reject = false;

    if (status != 0) {
        arg = tjs_new_error_path(ctx, status, fr->filename);
        is_reject = true;
        dbuf_free(&fr->dbuf);
    } else if (fr->r < 0) {
        arg = tjs_new_error_path(ctx, fr->r, fr->filename);
        is_reject = true;
        dbuf_free(&fr->dbuf);
    } else {
        /* JS_NewArrayBuffer takes ownership only after construction succeeds;
         * keep the DynBuf attached until that handoff is complete. */
        JSValue buffer = JS_NewArrayBuffer(ctx, fr->dbuf.buf, fr->dbuf.size, 0,
                                           tjs__buf_realloc_untracked, NULL, false);
        if (JS_IsException(buffer)) {
            dbuf_free(&fr->dbuf);
            arg = JS_EXCEPTION;
        } else {
            fr->dbuf.buf = NULL;
            fr->dbuf.size = fr->dbuf.allocated_size = 0;
            arg = JS_NewTypedArray(ctx, 1, &buffer, JS_TYPED_ARRAY_UINT8);
            JS_FreeValue(ctx, buffer);
        }
        if (JS_IsException(arg)) {
            arg = JS_GetException(ctx);
            is_reject = true;
        }
    }

    TJS_SettlePromise(ctx, &fr->result, is_reject, 1, &arg);

    js_free(ctx, fr->filename);
    js_free(ctx, fr);
}

static JSValue tjs_fs_readfile(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "expected path");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.readFile", path), JS_FreeCString(ctx, path));

    TJSReadFileReq *fr = js_mallocz(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    fr->ctx = ctx;
    fr->base.trt = TJS_GetRuntime(ctx);
    atomic_init(&fr->base.canceled, false);
    TJS_ClearPromise(ctx, &fr->result);
    
    dbuf_init2(&fr->dbuf, NULL, tjs__dbuf_realloc);
    fr->r = -1;
    fr->filename = js_strdup(ctx, path);
    if (!fr->filename) {
        /* tjs__load_file would strdup(NULL) → crash on the worker thread. */
        dbuf_free(&fr->dbuf);
        js_free(ctx, fr);
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }
    fr->req.data = fr;
    JS_FreeCString(ctx, path);

    /* Create the promise before queueing work: completion can arrive after
     * this function returns, even when Promise allocation fails. */
    JSValue promise = TJS_InitPromise(ctx, &fr->result);
    if (JS_IsException(promise)) {
        js_free(ctx, fr->filename);
        dbuf_free(&fr->dbuf);
        js_free(ctx, fr);
        return promise;
    }

    int r = uv_queue_work(tjs_get_loop(ctx), &fr->req, tjs__readfile_work_cb, tjs__readfile_after_work_cb);
    if (r != 0) {
        JSValue err = tjs_throw_errno_path(ctx, r, fr->filename);
        TJS_FreePromise(ctx, &fr->result);
        JS_FreeValue(ctx, promise);
        js_free(ctx, fr->filename);
        dbuf_free(&fr->dbuf);
        js_free(ctx, fr);
        return err;
    }

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *) &fr->req);

    return promise;
}

static JSValue tjs_fs_xchown(JSContext *ctx, JSValue this_val, int argc, JSValue *argv, int magic) {
    if (argc < 3 || !JS_IsString(argv[0])) {
        return JS_ThrowTypeError(ctx, "expected a string for path parameter");
    }

    int uid;
    if (JS_IsUndefined(argv[1]) || JS_ToInt32(ctx, &uid, argv[1])) {
        return JS_ThrowTypeError(ctx, "expected a number for uid parameter");
    }

    int gid;
    if (JS_IsUndefined(argv[2]) || JS_ToInt32(ctx, &gid, argv[2])) {
        return JS_ThrowTypeError(ctx, "expected a number for gid parameter");
    }

    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, magic ? "asyncfs.lchown" : "asyncfs.chown", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r = (magic == 1 ? uv_fs_lchown : uv_fs_chown)(tjs_get_loop(ctx), &fr->req, path, uid, gid, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_chmod(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2 || !JS_IsString(argv[0])) {
        return JS_ThrowTypeError(ctx, "expected a string for path parameter");
    }

    int mode;
    if (JS_IsUndefined(argv[1]) || JS_ToInt32(ctx, &mode, argv[1])) {
        return JS_ThrowTypeError(ctx, "expected a number for mode parameter");
    }

    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.chmod", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r = uv_fs_chmod(tjs_get_loop(ctx), &fr->req, path, mode, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_xutime(JSContext *ctx, JSValue this_val, int argc, JSValue *argv, int magic) {
    if (argc < 3 || !JS_IsString(argv[0])) {
        return JS_ThrowTypeError(ctx, "expected a string for path parameter");
    }

    double atime;
    if (JS_ToFloat64(ctx, &atime, argv[1])) {
        return JS_EXCEPTION;
    }

    double mtime;
    if (JS_ToFloat64(ctx, &mtime, argv[2])) {
        return JS_EXCEPTION;
    }

    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, magic ? "asyncfs.lutime" : "asyncfs.utime", path), JS_FreeCString(ctx, path));

    atime /= 1000;
    mtime /= 1000;
    if (!TJS_IsValidFileTime(atime) || !TJS_IsValidFileTime(mtime)) {
        JS_FreeCString(ctx, path);
        return JS_ThrowRangeError(ctx, "atime or mtime is outside the platform timestamp range");
    }

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r = (magic == 1 ? uv_fs_lutime
                        : uv_fs_utime)(tjs_get_loop(ctx), &fr->req, path, atime, mtime, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_utime_ns(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 5 || !JS_IsString(argv[0]))
        return JS_ThrowTypeError(ctx, "expected path and seconds and nanoseconds for both timestamps");
    TJSFileTime times[2];
    if (TJS_ToFileTime(ctx, &times[0], argv[1], argv[2]) < 0 ||
        TJS_ToFileTime(ctx, &times[1], argv[3], argv[4]) < 0)
        return JS_EXCEPTION;
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) return JS_EXCEPTION;
    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.utimeNs", path), JS_FreeCString(ctx, path));
    JSValue promise = tjs_utime_queue(ctx, JS_UNDEFINED, NULL, path, times);
    JS_FreeCString(ctx, path);
    return promise;
}

static JSValue tjs_fs_readlink(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1 || !JS_IsString(argv[0])) {
        return JS_ThrowTypeError(ctx, "expected a string for path parameter");
    }

    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_READ, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.readLink", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r = uv_fs_readlink(tjs_get_loop(ctx), &fr->req, path, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JS_FreeValue(ctx, promise);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_link(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 2 || !JS_IsString(argv[0])) {
        return JS_ThrowTypeError(ctx, "expected a string for path parameter");
    }
    if (!JS_IsString(argv[1])) {
        return JS_ThrowTypeError(ctx, "expected a string for path parameter");
    }

    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    const char *path2 = JS_ToCString(ctx, argv[1]);
    if (!path2) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.link", path), (JS_FreeCString(ctx, path), JS_FreeCString(ctx, path2)));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, path2);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, path2);
        return promise;
    }
    int r = uv_fs_link(tjs_get_loop(ctx), &fr->req, path, path2, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, path2);
        JS_FreeValue(ctx, promise);
        return err;
    }
    JS_FreeCString(ctx, path);
    JS_FreeCString(ctx, path2);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_symlink(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 3 || !JS_IsString(argv[0])) {
        return JS_ThrowTypeError(ctx, "expected a string for path parameter");
    }
    if (!JS_IsString(argv[1])) {
        return JS_ThrowTypeError(ctx, "expected a string for path parameter");
    }

    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    const char *path2 = JS_ToCString(ctx, argv[1]);
    if (!path2) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    int flags;
    if (JS_ToInt32(ctx, &flags, argv[2])) {
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, path2);
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_WRITE, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.symlink", path), (JS_FreeCString(ctx, path), JS_FreeCString(ctx, path2)));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, path2);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, path2);
        return promise;
    }
    int r = uv_fs_symlink(tjs_get_loop(ctx), &fr->req, path, path2, flags, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        JS_FreeCString(ctx, path2);
        JS_FreeValue(ctx, promise);
        return err;
    }
    JS_FreeCString(ctx, path);
    JS_FreeCString(ctx, path2);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static JSValue tjs_fs_statfs(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1 || !JS_IsString(argv[0])) {
        return JS_ThrowTypeError(ctx, "expected a string for path parameter");
    }

    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }

    TJS_CAPABILITY(tjs__capability_io(ctx, TJS_CAP_IO | TJS_CAP_IO_ACCESS, TJS_CAP_FLAG_REPLACEABLE | TJS_CAP_FLAG_ASYNC, "asyncfs.statFs", path), JS_FreeCString(ctx, path));

    TJSFsReq *fr = js_malloc(ctx, sizeof(*fr));
    if (!fr) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    JSValue promise = tjs_fsreq_init(ctx, fr, JS_UNDEFINED);
    if (JS_IsException(promise)) {
        tjs_fsreq_abort(ctx, fr);
        JS_FreeCString(ctx, path);
        return promise;
    }
    int r = uv_fs_statfs(tjs_get_loop(ctx), &fr->req, path, uv__fs_req_cb);
    if (r != 0) {
        tjs_fsreq_cleanup_immediate(ctx, fr);
        JSValue err = tjs_throw_errno_path(ctx, r, path);
        JS_FreeCString(ctx, path);
        JS_FreeValue(ctx, promise);
        return err;
    }
    JS_FreeCString(ctx, path);

    tjs_asyncfs_register(&fr->base, fr->base.trt, (uv_req_t *)&fr->req);
    return promise;
}

static const JSCFunctionListEntry tjs_file_proto_funcs[] = {
    TJS_CFUNC_MAGIC_DEF("read", 2, tjs_file_rw, 0),
    TJS_CFUNC_MAGIC_DEF("write", 2, tjs_file_rw, 1),
    TJS_CFUNC_DEF("cancelRead", 0, tjs_file_cancel_read),
    TJS_CFUNC_DEF("close", 0, tjs_file_close),
    TJS_CFUNC_DEF("fileno", 0, tjs_file_fileno),
    TJS_CFUNC_DEF("detach", 0, tjs_file_detach),
    TJS_CFUNC_DEF("stat", 0, tjs_file_stat),
    TJS_CFUNC_DEF("truncate", 1, tjs_file_truncate),
    TJS_CFUNC_DEF("sync", 1, tjs_file_sync),
    TJS_CFUNC_DEF("chmod", 1, tjs_file_chmod),
    TJS_CFUNC_DEF("chown", 2, tjs_file_chown),
    TJS_CFUNC_DEF("utime", 2, tjs_file_utime),
    TJS_CFUNC_DEF("utimeNs", 4, tjs_file_utime_ns),
    TJS_CGETSET_DEF("path", tjs_file_path_get, NULL),
    JS_PROP_STRING_DEF("[Symbol.toStringTag]", "FileHandle", JS_PROP_C_W_E),
};

static const JSCFunctionListEntry tjs_dir_proto_funcs[] = {
    TJS_CFUNC_DEF("close", 0, tjs_dir_close),
    TJS_CFUNC_DEF("closeSync", 0, tjs_dir_close_sync),
    JS_CGETSET_DEF("path", tjs_dir_path_get, NULL),
    TJS_CFUNC_DEF("next", 0, tjs_dir_next),
    JS_PROP_STRING_DEF("[Symbol.toStringTag]", "DirHandle", JS_PROP_C_W_E),
    TJS_CFUNC_DEF("[Symbol.asyncIterator]", 0, tjs_dir_iterator),
};

static const JSCFunctionListEntry tjs_dirent_proto_funcs[] = {
    TJS_CGETSET_DEF("isBlockDevice", tjs_dirent_isblockdevice, NULL),
    TJS_CGETSET_DEF("isCharacterDevice", tjs_dirent_ischaracterdevice, NULL),
    TJS_CGETSET_DEF("isDirectory", tjs_dirent_isdirectory, NULL),
    TJS_CGETSET_DEF("isFIFO", tjs_dirent_isfifo, NULL),
    TJS_CGETSET_DEF("isFile", tjs_dirent_isfile, NULL),
    TJS_CGETSET_DEF("isSocket", tjs_dirent_issocket, NULL),
    TJS_CGETSET_DEF("isSymbolicLink", tjs_dirent_issymlink, NULL),
    TJS_CGETSET_DEF("name", tjs_dirent_name_get, NULL),
    JS_PROP_STRING_DEF("[Symbol.toStringTag]", "DirEnt", JS_PROP_C_W_E),
};

static const JSCFunctionListEntry tjs_stat_proto_funcs[] = {
    TJS_CGETSET_DEF("isBlockDevice", tjs_stat_isblockdevice, NULL),
    TJS_CGETSET_DEF("isCharacterDevice", tjs_stat_ischaracterdevice, NULL),
    TJS_CGETSET_DEF("isDirectory", tjs_stat_isdirectory, NULL),
    TJS_CGETSET_DEF("isFIFO", tjs_stat_isfifo, NULL),
    TJS_CGETSET_DEF("isFile", tjs_stat_isfile, NULL),
    TJS_CGETSET_DEF("isSocket", tjs_stat_issocket, NULL),
    TJS_CGETSET_DEF("isSymbolicLink", tjs_stat_issymlink, NULL),
    JS_PROP_STRING_DEF("[Symbol.toStringTag]", "StatResult", JS_PROP_C_W_E),
};

static const JSCFunctionListEntry tjs_fs_funcs[] = {
    TJS_UVCONST(FS_SYMLINK_DIR),
    TJS_UVCONST(FS_SYMLINK_JUNCTION),
    TJS_UVCONST(FS_COPYFILE_EXCL),
    TJS_UVCONST(FS_COPYFILE_FICLONE),
    TJS_UVCONST(FS_COPYFILE_FICLONE_FORCE),
    TJS_CFUNC_DEF("open", 4, tjs_fs_open),
    TJS_CFUNC_DEF("openSync", 3, tjs_fs_open_sync),
    TJS_CFUNC_DEF("createFrom", 1, tjs_fs_create_file_from_fd),
    TJS_CFUNC_MAGIC_DEF("stat", 1, tjs_fs_stat, 0),
    TJS_CFUNC_MAGIC_DEF("lstat", 1, tjs_fs_stat, 1),
    TJS_CFUNC_DEF("realPath", 1, tjs_fs_realpath),
    TJS_CFUNC_DEF("unlink", 1, tjs_fs_unlink),
    TJS_CFUNC_DEF("rename", 2, tjs_fs_rename),
    TJS_CFUNC_DEF("makeTempDir", 1, tjs_fs_mkdtemp),
    TJS_CFUNC_DEF("mkstemp", 1, tjs_fs_mkstemp),
    TJS_CFUNC_DEF("rmdir", 1, tjs_fs_rmdir),
    TJS_CFUNC_DEF("mkdir", 2, tjs_fs_mkdir),
    TJS_CFUNC_DEF("copyFile", 2, tjs_fs_copyfile),
    TJS_CFUNC_DEF("readDir", 1, tjs_fs_readdir),
    TJS_CFUNC_DEF("readFile", 1, tjs_fs_readfile),
    TJS_CFUNC_MAGIC_DEF("chown", 3, tjs_fs_xchown, 0),
    TJS_CFUNC_MAGIC_DEF("lchown", 3, tjs_fs_xchown, 1),
    TJS_CFUNC_DEF("chmod", 2, tjs_fs_chmod),
    TJS_CFUNC_MAGIC_DEF("utime", 3, tjs_fs_xutime, 0),
    TJS_CFUNC_MAGIC_DEF("lutime", 3, tjs_fs_xutime, 1),
    TJS_CFUNC_DEF("utimeNs", 5, tjs_fs_utime_ns),
    TJS_CFUNC_DEF("readLink", 1, tjs_fs_readlink),
    TJS_CFUNC_DEF("link", 2, tjs_fs_link),
    TJS_CFUNC_DEF("symlink", 3, tjs_fs_symlink),
    TJS_CFUNC_DEF("statFs", 1, tjs_fs_statfs)
};

void tjs__mod_asyncfs_init(JSContext *ctx, JSValue ns) {
    JSRuntime *rt = JS_GetRuntime(ctx);
    JSValue proto;

    /* File object */
    if (JS_NewClassID(rt, &tjs_file_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate File class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_file_class_id) &&
        JS_NewClass(rt, tjs_file_class_id, &tjs_file_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register File class");
        return;
    }
    proto = JS_NewObject(ctx);
    if (JS_IsException(proto))
        return;
    JS_SetPropertyFunctionList(ctx, proto, tjs_file_proto_funcs, countof(tjs_file_proto_funcs));
    JS_SetClassProto(ctx, tjs_file_class_id, proto);

    /* Dir object */
    if (JS_NewClassID(rt, &tjs_dir_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate Dir class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_dir_class_id) &&
        JS_NewClass(rt, tjs_dir_class_id, &tjs_dir_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register Dir class");
        return;
    }
    proto = JS_NewObject(ctx);
    if (JS_IsException(proto))
        return;
    JS_SetPropertyFunctionList(ctx, proto, tjs_dir_proto_funcs, countof(tjs_dir_proto_funcs));
    JS_SetClassProto(ctx, tjs_dir_class_id, proto);

    /* DirEnt object */
    if (JS_NewClassID(rt, &tjs_dirent_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate DirEnt class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_dirent_class_id) &&
        JS_NewClass(rt, tjs_dirent_class_id, &tjs_dirent_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register DirEnt class");
        return;
    }
    proto = JS_NewObject(ctx);
    if (JS_IsException(proto))
        return;
    JS_SetPropertyFunctionList(ctx, proto, tjs_dirent_proto_funcs, countof(tjs_dirent_proto_funcs));
    JS_SetClassProto(ctx, tjs_dirent_class_id, proto);

    /* StatResult object */
    if (JS_NewClassID(rt, &tjs_stat_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate StatResult class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_stat_class_id) &&
        JS_NewClass(rt, tjs_stat_class_id, &tjs_stat_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register StatResult class");
        return;
    }
    proto = JS_NewObject(ctx);
    if (JS_IsException(proto))
        return;
    JS_SetPropertyFunctionList(ctx, proto, tjs_stat_proto_funcs, countof(tjs_stat_proto_funcs));
    JS_SetClassProto(ctx, tjs_stat_class_id, proto);

    JS_SetPropertyFunctionList(ctx, ns, tjs_fs_funcs, countof(tjs_fs_funcs));
}
