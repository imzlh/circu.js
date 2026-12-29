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

#ifndef TJS_UTILS_H
#define TJS_UTILS_H

#include "../deps/quickjs/cutils.h"

#ifdef FOREIGN_QJS
#include <quickjs.h>
#else
#include "../deps/quickjs/quickjs.h"
#endif

#include <stdbool.h>
#include <stdlib.h>
#include <uv.h>


#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

struct AssertionInfo {
    const char *file_line;  // filename:line
    const char *message;
    const char *function;
};

#define ERROR_AND_ABORT(expr)                                                                                          \
    do {                                                                                                               \
        static const struct AssertionInfo args = { __FILE__ ":" STRINGIFY(__LINE__), #expr, PRETTY_FUNCTION_NAME };    \
        tjs_assert(args);                                                                                              \
    } while (0)

#ifdef __GNUC__
#define TJS__LIKELY(expr)    __builtin_expect(!!(expr), 1)
#define TJS__UNLIKELY(expr)  __builtin_expect(!!(expr), 0)
#define TJS__ALWAYS_INLINE   inline __attribute__((always_inline))
#define TJS__HIDDEN          __attribute__((visibility("hidden")))
#define PRETTY_FUNCTION_NAME __PRETTY_FUNCTION__
#elif defined(_MSC_VER)
#define TJS__LIKELY(expr)    expr
#define TJS__UNLIKELY(expr)  expr
#define TJS__ALWAYS_INLINE   __forceinline
#define TJS__HIDDEN
#define PRETTY_FUNCTION_NAME __FUNCSIG__
#else
#define TJS__LIKELY(expr)    expr
#define TJS__UNLIKELY(expr)  expr
#define TJS__ALWAYS_INLINE   inline
#define TJS__HIDDEN
#define PRETTY_FUNCTION_NAME ""
#endif

#define STRINGIFY_(x) #x
#define STRINGIFY(x)  STRINGIFY_(x)

#define CHECK(expr)                                                                                                    \
    do {                                                                                                               \
        if (TJS__UNLIKELY(!(expr))) {                                                                                  \
            ERROR_AND_ABORT(expr);                                                                                     \
        }                                                                                                              \
    } while (0)

#define CHECK_EQ(a, b)      CHECK((a) == (b))
#define CHECK_GE(a, b)      CHECK((a) >= (b))
#define CHECK_GT(a, b)      CHECK((a) > (b))
#define CHECK_LE(a, b)      CHECK((a) <= (b))
#define CHECK_LT(a, b)      CHECK((a) < (b))
#define CHECK_NE(a, b)      CHECK((a) != (b))
#define CHECK_NULL(val)     CHECK((val) == NULL)
#define CHECK_NOT_NULL(val) CHECK((val) != NULL)

void tjs_assert(const struct AssertionInfo info);

#define TJS_UVCONST(x)        JS_PROP_INT32_DEF(#x, UV_##x, JS_PROP_ENUMERABLE)
#define TJS_CONST(x)          JS_PROP_INT32_DEF(#x, x, JS_PROP_ENUMERABLE)
#define TJS_CONST2(name, val) JS_PROP_INT32_DEF(name, val, JS_PROP_ENUMERABLE)
#define TJS_CFUNC_DEF(name, length, func1)                                                                             \
    {                                                                                                                  \
        name, JS_PROP_C_W_E, JS_DEF_CFUNC, 0, {                                                                        \
            .func = { length, JS_CFUNC_generic, { .generic = func1 } }                                                 \
        }                                                                                                              \
    }
#define TJS_CFUNC_MAGIC_DEF(name, length, func1, magic)                                                                \
    {                                                                                                                  \
        name, JS_PROP_C_W_E, JS_DEF_CFUNC, magic, {                                                                    \
            .func = { length, JS_CFUNC_generic_magic, { .generic_magic = func1 } }                                     \
        }                                                                                                              \
    }
#define TJS_CGETSET_DEF(name, fgetter, fsetter)                                                                        \
    {                                                                                                                  \
        name, JS_PROP_C_W_E, JS_DEF_CGETSET, 0, {                                                                      \
            .getset = {.get = { .getter = fgetter }, .set = { .setter = fsetter } }                                    \
        }                                                                                                              \
    }

uv_loop_t *tjs_get_loop(JSContext *ctx);
int tjs_obj2addr(JSContext *ctx, JSValue obj, struct sockaddr_storage *ss);
void tjs_addr2obj(JSContext *ctx, JSValue obj, const struct sockaddr *sa, bool skip_port);
void tjs_call_handler(JSContext *ctx, JSValue func, int argc, JSValue *argv);
void tjs_dump_error(JSContext *ctx, JSValue exception_val);

typedef struct {
    JSValue p;
    JSValue rfuncs[2];
} TJSPromise;

JSValue TJS_InitPromise(JSContext *ctx, TJSPromise *p);
bool TJS_IsPromisePending(JSContext *ctx, TJSPromise *p);
void TJS_FreePromise(JSContext *ctx, TJSPromise *p);
void TJS_FreePromiseRT(JSRuntime *rt, TJSPromise *p);
void TJS_ClearPromise(JSContext *ctx, TJSPromise *p);
void TJS_MarkPromise(JSRuntime *rt, TJSPromise *p, JS_MarkFunc *mark_func);
void TJS_SettlePromise(JSContext *ctx, TJSPromise *p, bool is_reject, int argc, JSValue *argv);
void TJS_ResolvePromise(JSContext *ctx, TJSPromise *p, int argc, JSValue *argv);
void TJS_RejectPromise(JSContext *ctx, TJSPromise *p, int argc, JSValue *argv);
JSValue TJS_NewResolvedPromise(JSContext *ctx, int argc, JSValue *argv);
JSValue TJS_NewRejectedPromise(JSContext *ctx, int argc, JSValue *argv);

/* Consumes js_malloc'd data on success and failure. */
JSValue TJS_NewUint8Array(JSContext *ctx, uint8_t *data, size_t size);
JSValue TJS_NewUntrackedUint8Array(JSContext *ctx, uint8_t *data, size_t size);

/* Accept libuv's NaN/Infinity sentinels; finite values must fit its native cast. */
bool TJS_IsValidFileTime(double seconds);

typedef struct {
    int64_t seconds;
    int32_t nanoseconds;
} TJSFileTime;

int TJS_ToFileTime(JSContext *ctx, TJSFileTime *result,
                   JSValueConst seconds, JSValueConst nanoseconds);
int TJS_Utime(const char *path, const TJSFileTime times[2]);
int TJS_Futime(uv_file fd, const TJSFileTime times[2]);

/* A capability hook may close an fd and reuse its numeric slot; pin with dup
 * and operate on the duplicate. */
typedef struct TJSPinnedFd {
    int fd;
    int error;
    bool owned;
} TJSPinnedFd;

TJSPinnedFd TJS_PinFd(int fd);
void TJS_UnpinFd(TJSPinnedFd *pin);

/* Compare Windows kernel-object identity without making the executable import
 * the Windows 10-only CompareObjectHandles entry point. The cache helper is
 * platform-independent so resolver success and negative caching can be tested
 * without an old Windows host. Its first use must be serialized by the caller;
 * the Windows wrapper below uses InitOnceExecuteOnce. */
typedef enum TJSObjectHandleIdentity {
    TJS_OBJECT_HANDLE_IDENTITY_UNSUPPORTED = -1,
    TJS_OBJECT_HANDLE_IDENTITY_DIFFERENT = 0,
    TJS_OBJECT_HANDLE_IDENTITY_SAME = 1,
} TJSObjectHandleIdentity;

#ifdef _WIN32
#define TJS_OBJECT_HANDLE_CALL WINAPI
#else
#define TJS_OBJECT_HANDLE_CALL
#endif

typedef int (TJS_OBJECT_HANDLE_CALL *TJSObjectHandleCompareFunction)(
    void *first, void *second);
typedef TJSObjectHandleCompareFunction (*TJSObjectHandleCompareResolver)(
    void *opaque);

typedef struct TJSObjectHandleCompareCache {
    TJSObjectHandleCompareFunction compare;
    bool initialized;
} TJSObjectHandleCompareCache;

TJSObjectHandleIdentity TJS_CompareObjectHandlesCached(
    TJSObjectHandleCompareCache *cache,
    TJSObjectHandleCompareResolver resolver,
    void *opaque,
    void *first,
    void *second);

#ifdef _WIN32
TJSObjectHandleIdentity TJS_CompareObjectHandles(void *first, void *second);
#endif
JSValue TJS_ThrowObjectHandleIdentityUnsupported(JSContext *ctx);

/* Signal enum shared by the signals and process modules. */
JSValue TJS_NewSignalEnum(JSContext *ctx);
int TJS_ToSignal(JSContext *ctx, JSValueConst value, int default_signal);

#define TJS_THROW_ARG_ERR(ctx, argno, expected)                                                                        \
    JS_ThrowTypeError(ctx, "expected argument %d to be %s", argno + 1, expected)
#define TJS_CHECK_ARG_RET(ctx, check, argno, expected)                                                                 \
    if (!(check)) {                                                                                                    \
        return TJS_THROW_ARG_ERR(ctx, argno, expected);                                                                \
    }

void tjs_dbuf_init(JSContext *ctx, DynBuf *s);

static inline uint8_t* JS_GetAnyBuffer(JSContext* ctx, size_t* psize, JSValueConst obj){
	*psize = 0;
	if (JS_GetTypedArrayType(obj) == JS_TYPED_ARRAY_UINT8)
		return JS_GetUint8Array(ctx, psize, obj);
	else if (JS_IsArrayBuffer(obj))
		return JS_GetArrayBuffer(ctx, psize, obj);

	size_t poffset = 0, plen = 0, pbytes_per_element = 0;
	JSValue arrbuf;
	if (JS_IsDataView(obj)) {
		arrbuf = JS_GetDataViewBuffer(ctx, obj, &poffset, &plen);
		if (JS_IsException(arrbuf))
			return NULL;
	} else {
		arrbuf = JS_GetTypedArrayBuffer(ctx, obj, &poffset, &plen, &pbytes_per_element);
		if (JS_IsException(arrbuf)){
			return NULL;
		}
	}
	size_t bufsz = 0;
	uint8_t* ret = JS_GetArrayBuffer(ctx, &bufsz, arrbuf);
	JS_FreeValue(ctx, arrbuf);
	if (!ret){
		/* backing buffer detached or unavailable */
		return NULL;
	}
	/* plen is the view byte length; guard against an out-of-range view */
	if (poffset > bufsz || plen > bufsz - poffset){
		return NULL;
	}
	*psize = plen;
	return ret + poffset;
}

static inline int TJS_ParseOpenFlags(const char *strflags, int len) {
    int flags = 0, read = 0, write = 0;

    for (int i = 0; i < len; i++) {
        switch (strflags[i]) {
            case 'r':
                read = 1;
                break;
            case 'w':
                write = 1;
                flags |= O_TRUNC | O_CREAT;
                break;
            case 'a':
                write = 1;
                flags |= O_APPEND | O_CREAT;
                break;
            case '+':
                read = 1;
                write = 1;
                break;
            case 'x':
                flags |= O_EXCL;
                break;
            default:
                break;
        }
    }

    flags |= read ? (write ? O_RDWR : O_RDONLY) : (write ? O_WRONLY : 0);

    return flags;
}

#endif
