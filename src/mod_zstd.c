#include "private.h"
#include "mem.h"
#include "utils.h"

#include <stdint.h>
#include <string.h>
#include <zstd.h>
#include <zstd_errors.h>

#define ZSTD_OUTPUT_LIMIT (256U * 1024U * 1024U)

static JSClassID zstd_class_id;

typedef enum {
    ZSTD_TRAILING_INVALID,
    ZSTD_TRAILING_IGNORE,
    ZSTD_TRAILING_REJECT,
} ZstdTrailing;

typedef struct {
    ZSTD_CCtx *encoder;
    ZSTD_DCtx *decoder;
    uint64_t pledged;
    uint64_t written;
    uint64_t frame_bytes;
    ZSTD_inBuffer pending;
    ZSTD_EndDirective pending_directive;
    size_t pending_limit;
    ZstdTrailing trailing;
    bool boundary;
    bool has_frame;
    bool stopped;
    bool failed;
    bool busy;
    bool closed;
} ZstdCodec;

typedef enum {
    ZSTD_RESULT_OK,
    ZSTD_RESULT_MORE,
    ZSTD_RESULT_INVALID,
    ZSTD_RESULT_TRAILING,
    ZSTD_RESULT_TRUNCATED,
    ZSTD_RESULT_LIMIT,
    ZSTD_RESULT_OOM,
} ZstdResult;

typedef struct {
    ZstdCodec *codec;
    ZSTD_EndDirective directive;
    ZSTD_inBuffer input;
    ZSTD_outBuffer output;
    size_t limit;
    size_t chunk_size;
    ZSTD_ErrorCode error;
} ZstdOperation;

typedef struct {
    struct list_head link;
    uv_work_t work;
    TJSRuntime *runtime;
    JSContext *ctx;
    JSValue owner;
    TJSPromise promise;
    ZstdOperation operation;
    ZstdResult result;
} ZstdRequest;

static void zstd_clear_pending(ZstdCodec *codec) {
    tjs__free((void *)codec->pending.src);
    codec->pending = (ZSTD_inBuffer){0};
    codec->pending_limit = 0;
}

static void zstd_release(ZstdCodec *codec) {
    zstd_clear_pending(codec);
    ZSTD_freeCCtx(codec->encoder);
    ZSTD_freeDCtx(codec->decoder);
    codec->encoder = NULL;
    codec->decoder = NULL;
}

static void zstd_finalizer(JSRuntime *runtime, JSValue value) {
    ZstdCodec *codec = JS_GetOpaque(value, zstd_class_id);
    if (!codec) return;
    zstd_release(codec);
    js_free_rt(runtime, codec);
}

static JSClassDef zstd_class = {
    .class_name = "ZstdCodec",
    .finalizer = zstd_finalizer,
};

static JSValue zstd_close(JSContext *ctx, JSValue owner, int argc, JSValue *argv) {
    ZstdCodec *codec = JS_GetOpaque2(ctx, owner, zstd_class_id);
    if (!codec) return JS_EXCEPTION;
    codec->closed = true;
    if (!codec->busy) zstd_release(codec);
    return JS_UNDEFINED;
}

static JSValue zstd_error(JSContext *ctx, const char *code, const char *message, ZSTD_ErrorCode number) {
    JSValue error = tjs_new_coded_error(ctx, "Error", JS_NewString(ctx, code), JS_NewString(ctx, message));
    if (JS_IsException(error)) return error;
    if (number != ZSTD_error_no_error &&
        JS_DefinePropertyValueStr(ctx, error, "errno", JS_NewInt32(ctx, (int)number), JS_PROP_C_W_E) < 0) {
        JS_FreeValue(ctx, error);
        return JS_EXCEPTION;
    }
    return JS_Throw(ctx, error);
}

static JSValue zstd_reset(JSContext *ctx, JSValue owner, int argc, JSValue *argv) {
    ZstdCodec *codec = JS_GetOpaque2(ctx, owner, zstd_class_id);
    if (!codec) return JS_EXCEPTION;
    if (codec->closed || codec->busy) return JS_ThrowTypeError(ctx, "Zstd codec is closed or busy");
    size_t status = codec->decoder ? ZSTD_DCtx_reset(codec->decoder, ZSTD_reset_session_only)
                                   : ZSTD_CCtx_reset(codec->encoder, ZSTD_reset_session_only);
    if (!ZSTD_isError(status) && codec->pledged != ZSTD_CONTENTSIZE_UNKNOWN)
        status = ZSTD_CCtx_setPledgedSrcSize(codec->encoder, codec->pledged);
    if (ZSTD_isError(status)) return zstd_error(ctx, "ERR_ZSTD", ZSTD_getErrorName(status), ZSTD_getErrorCode(status));
    zstd_clear_pending(codec);
    codec->frame_bytes = 0;
    codec->boundary = false;
    codec->has_frame = false;
    codec->stopped = false;
    codec->failed = false;
    return JS_UNDEFINED;
}

static JSValue zstd_total_input(JSContext *ctx, JSValue owner, int argc, JSValue *argv) {
    ZstdCodec *codec = JS_GetOpaque2(ctx, owner, zstd_class_id);
    if (!codec) return JS_EXCEPTION;
    if (codec->busy) return JS_ThrowTypeError(ctx, "Zstd codec is busy");
    return JS_NewFloat64(ctx, (double)codec->written);
}

static JSValue zstd_has_pending(JSContext *ctx, JSValue owner) {
    ZstdCodec *codec = JS_GetOpaque2(ctx, owner, zstd_class_id);
    if (!codec) return JS_EXCEPTION;
    if (codec->busy) return JS_ThrowTypeError(ctx, "Zstd codec is busy");
    return JS_NewBool(ctx, codec->pending.src != NULL);
}

static JSValue zstd_create(JSContext *ctx, JSValue receiver, int argc, JSValue *argv, int decompress) {
    uint64_t pledged = ZSTD_CONTENTSIZE_UNKNOWN;
    int32_t trailing = ZSTD_TRAILING_INVALID;
    if (argc > 2 && !JS_IsUndefined(argv[2])) {
        if (decompress) {
            if (JS_ToInt32(ctx, &trailing, argv[2]) < 0) return JS_EXCEPTION;
            if (trailing < ZSTD_TRAILING_INVALID || trailing > ZSTD_TRAILING_REJECT)
                return JS_ThrowRangeError(ctx, "Invalid Zstd trailing data policy");
        } else if (JS_ToIndex(ctx, &pledged, argv[2]) < 0) return JS_EXCEPTION;
    }
    ZstdCodec *codec = js_mallocz(ctx, sizeof(*codec));
    if (!codec) return JS_EXCEPTION;
    codec->pledged = pledged;
    codec->trailing = (ZstdTrailing)trailing;
    if (decompress) codec->decoder = ZSTD_createDCtx();
    else codec->encoder = ZSTD_createCCtx();
    if (!codec->encoder && !codec->decoder) {
        js_free(ctx, codec);
        return JS_ThrowOutOfMemory(ctx);
    }
    size_t status = 0;
    if (argc > 0 && !JS_IsUndefined(argv[0])) {
        if (JS_GetTypedArrayType(argv[0]) != JS_TYPED_ARRAY_INT32) {
            JS_ThrowTypeError(ctx, "Expected Int32Array parameter pairs");
            goto fail;
        }
        size_t length;
        const uint8_t *pairs = JS_GetAnyBuffer(ctx, &length, argv[0]);
        if (!pairs) goto fail;
        if (length % (2 * sizeof(int32_t)) != 0) {
            JS_ThrowRangeError(ctx, "Expected complete Zstd parameter pairs");
            goto fail;
        }
        for (size_t offset = 0; offset < length; offset += 2 * sizeof(int32_t)) {
            int32_t pair[2];
            memcpy(pair, pairs + offset, sizeof(pair));
            if (pair[0] < 0 || pair[0] > (decompress ? 100 : 402)) {
                zstd_error(ctx, "ERR_ZSTD_PARAMETER", "Invalid Zstd parameter", ZSTD_error_parameter_unsupported);
                goto fail;
            }
            status = decompress ? ZSTD_DCtx_setParameter(codec->decoder, (ZSTD_dParameter)pair[0], pair[1])
                                : ZSTD_CCtx_setParameter(codec->encoder, (ZSTD_cParameter)pair[0], pair[1]);
            if (ZSTD_isError(status)) goto invalid;
        }
    }
    if (argc > 1 && !JS_IsUndefined(argv[1])) {
        size_t length;
        const uint8_t *dictionary = JS_GetUint8Array(ctx, &length, argv[1]);
        if (!dictionary) goto fail;
        status = decompress ? ZSTD_DCtx_loadDictionary(codec->decoder, dictionary, length)
                            : ZSTD_CCtx_loadDictionary(codec->encoder, dictionary, length);
        if (ZSTD_isError(status)) goto invalid;
    }
    if (pledged != ZSTD_CONTENTSIZE_UNKNOWN) {
        status = ZSTD_CCtx_setPledgedSrcSize(codec->encoder, pledged);
        if (ZSTD_isError(status)) goto invalid;
    }
    JSValue owner = JS_NewObjectClass(ctx, zstd_class_id);
    if (JS_IsException(owner)) goto fail;
    JS_SetOpaque(owner, codec);
    return owner;
invalid:
    zstd_error(ctx, "ERR_ZSTD_PARAMETER", ZSTD_getErrorName(status), ZSTD_getErrorCode(status));
fail:
    zstd_release(codec);
    js_free(ctx, codec);
    return JS_EXCEPTION;
}

static ZstdResult zstd_trailing_data(ZstdCodec *codec) {
    codec->stopped = true;
    return codec->trailing == ZSTD_TRAILING_IGNORE ? ZSTD_RESULT_OK : ZSTD_RESULT_TRAILING;
}

static ZstdResult zstd_check_end(ZstdCodec *codec) {
    if (codec->boundary) return ZSTD_RESULT_OK;
    if (codec->has_frame && codec->frame_bytes < 4 && codec->trailing != ZSTD_TRAILING_INVALID)
        return zstd_trailing_data(codec);
    return ZSTD_RESULT_TRUNCATED;
}

static ZstdResult zstd_run(ZstdOperation *operation) {
    ZstdCodec *codec = operation->codec;
    ZSTD_inBuffer *input = &operation->input;
    ZSTD_outBuffer *output = &operation->output;
    bool finishing = operation->directive == ZSTD_e_end;
    if (codec->stopped) return ZSTD_RESULT_OK;
    if (codec->decoder && !input->size) return finishing ? zstd_check_end(codec) : ZSTD_RESULT_OK;
    if (codec->encoder && codec->boundary && input->pos == input->size) return ZSTD_RESULT_OK;
    if (codec->encoder) codec->boundary = false;
    if (codec->pledged != ZSTD_CONTENTSIZE_UNKNOWN) {
        uint64_t remaining = codec->pledged - codec->frame_bytes;
        size_t available = input->size - input->pos;
        if (available > remaining || (finishing && available != remaining)) {
            operation->error = ZSTD_error_srcSize_wrong;
            return ZSTD_RESULT_INVALID;
        }
    }
    size_t capacity = codec->encoder && finishing && !codec->frame_bytes && input->size < 128 * 1024
        ? ZSTD_compressBound(input->size) : 16384;
    if (capacity > operation->limit + 1) capacity = operation->limit + 1;
    for (;;) {
        if (output->pos == output->size) {
            if (operation->chunk_size) {
                if (output->pos == operation->chunk_size) return ZSTD_RESULT_MORE;
                if (capacity > operation->chunk_size) capacity = operation->chunk_size;
            }
            void *grown = tjs__realloc(output->dst, capacity);
            if (!grown) return ZSTD_RESULT_OOM;
            output->dst = grown;
            output->size = capacity;
            capacity = capacity > operation->limit / 2 ? operation->limit + 1 : capacity * 2;
        }
        const size_t previous_input = input->pos;
        const size_t previous_output = output->pos;
        size_t status = codec->decoder ? ZSTD_decompressStream(codec->decoder, output, input)
                                       : ZSTD_compressStream2(codec->encoder, output, input, operation->directive);
        if (ZSTD_isError(status)) {
            operation->error = ZSTD_getErrorCode(status);
            if (codec->has_frame && codec->trailing != ZSTD_TRAILING_INVALID &&
                operation->error == ZSTD_error_prefix_unknown) return zstd_trailing_data(codec);
            return ZSTD_RESULT_INVALID;
        }
        if (output->pos > operation->limit) return ZSTD_RESULT_LIMIT;
        codec->written += input->pos - previous_input;
        codec->frame_bytes += input->pos - previous_input;
        if (codec->decoder) {
            codec->boundary = status == 0;
            if (codec->boundary) {
                codec->has_frame = true;
                codec->frame_bytes = 0;
            }
            if (input->pos == input->size && (codec->boundary || output->pos < output->size)) {
                if (finishing && !codec->boundary) return zstd_check_end(codec);
                break;
            }
        } else if (input->pos == input->size &&
                   (status == 0 || (operation->directive == ZSTD_e_continue && output->pos < output->size))) {
            if (finishing) {
                codec->frame_bytes = 0;
                codec->pledged = ZSTD_CONTENTSIZE_UNKNOWN;
                codec->boundary = true;
            }
            break;
        }
        if (previous_input == input->pos && previous_output == output->pos) {
            operation->error = ZSTD_error_GENERIC;
            return ZSTD_RESULT_INVALID;
        }
    }
    if (output->pos && output->pos < output->size / 2) {
        void *trimmed = tjs__realloc(output->dst, output->pos);
        if (trimmed) output->dst = trimmed;
    }
    return ZSTD_RESULT_OK;
}

static void zstd_finish_operation(ZstdOperation *operation, ZstdResult result) {
    ZstdCodec *codec = operation->codec;
    codec->failed = result != ZSTD_RESULT_OK && result != ZSTD_RESULT_MORE;
    if (result == ZSTD_RESULT_MORE) {
        codec->pending = operation->input;
        codec->pending_directive = operation->directive;
        codec->pending_limit = operation->limit - operation->output.pos;
    } else {
        zstd_clear_pending(codec);
    }
}

static JSValue zstd_output(JSContext *ctx, ZstdOperation *operation, ZstdResult result) {
    if ((result == ZSTD_RESULT_OK || result == ZSTD_RESULT_MORE) && operation->output.pos) {
        return TJS_NewUntrackedUint8Array(ctx, operation->output.dst, operation->output.pos);
    }
    tjs__free(operation->output.dst);
    switch (result) {
        case ZSTD_RESULT_OK:
        case ZSTD_RESULT_MORE: return JS_NewUint8ArrayCopy(ctx, NULL, 0);
        case ZSTD_RESULT_TRUNCATED:
            return zstd_error(ctx, "ERR_ZSTD_TRUNCATED", "Unexpected end of Zstd frame", ZSTD_error_no_error);
        case ZSTD_RESULT_TRAILING:
            return zstd_error(ctx, "ERR_ZSTD_TRAILING", "Trailing junk found after the end of the compressed stream", ZSTD_error_no_error);
        case ZSTD_RESULT_LIMIT:
            return zstd_error(ctx, "ERR_ZSTD_OUTPUT_LIMIT", "Zstd output exceeds the configured limit", ZSTD_error_no_error);
        case ZSTD_RESULT_OOM: return JS_ThrowOutOfMemory(ctx);
        case ZSTD_RESULT_INVALID:
            return zstd_error(ctx, "ERR_ZSTD", ZSTD_getErrorString(operation->error), operation->error);
    }
    return JS_EXCEPTION;
}

static void zstd_work(uv_work_t *work) {
    ZstdRequest *request = work->data;
    request->result = zstd_run(&request->operation);
}

static void zstd_complete(uv_work_t *work, int status) {
    ZstdRequest *request = work->data;
    list_del(&request->link);
    ZstdCodec *codec = request->operation.codec;
    codec->busy = false;
    zstd_finish_operation(&request->operation, status < 0 ? ZSTD_RESULT_INVALID : request->result);
    if (codec->closed) zstd_release(codec);
    JSRuntime *runtime = request->runtime->rt;
    if (request->runtime->freeing) {
        tjs__free(request->operation.output.dst);
        TJS_FreePromiseRT(runtime, &request->promise);
    } else {
        JSContext *ctx = request->ctx;
        JSValue value = status < 0 ? tjs_new_error(ctx, status) : zstd_output(ctx, &request->operation, request->result);
        bool reject = status < 0 || JS_IsException(value);
        if (JS_IsException(value)) value = JS_GetException(ctx);
        TJS_SettlePromise(ctx, &request->promise, reject, 1, &value);
    }
    JS_FreeValueRT(runtime, request->owner);
    js_free_rt(runtime, request);
}

static JSValue zstd_process(JSContext *ctx, JSValue owner, int argc, JSValue *argv, int async) {
    int32_t directive;
    if (argc < 2) return JS_ThrowTypeError(ctx, "Expected input bytes and a Zstd directive");
    if (JS_ToInt32(ctx, &directive, argv[1]) < 0) return JS_EXCEPTION;
    if (directive < ZSTD_e_continue || directive > ZSTD_e_end) return JS_ThrowRangeError(ctx, "Invalid Zstd directive");
    uint64_t limit = ZSTD_OUTPUT_LIMIT;
    if (argc > 2 && !JS_IsUndefined(argv[2]) && JS_ToIndex(ctx, &limit, argv[2]) < 0) return JS_EXCEPTION;
    uint64_t chunk_size = 0;
    if (argc > 3 && !JS_IsUndefined(argv[3])) {
        if (JS_ToIndex(ctx, &chunk_size, argv[3]) < 0) return JS_EXCEPTION;
        if (!chunk_size) return JS_ThrowRangeError(ctx, "Zstd chunk size must be positive");
    }
    ZstdCodec *codec = JS_GetOpaque2(ctx, owner, zstd_class_id);
    if (!codec) return JS_EXCEPTION;
    if (codec->closed || codec->busy) return JS_ThrowTypeError(ctx, "Zstd codec is closed or busy");
    if (codec->failed) return JS_ThrowTypeError(ctx, "Reset the failed Zstd codec before reuse");
    ZstdOperation operation = {
        .codec = codec,
        .directive = (ZSTD_EndDirective)directive,
        .limit = limit > ZSTD_OUTPUT_LIMIT ? ZSTD_OUTPUT_LIMIT : (size_t)limit,
        .chunk_size = chunk_size > ZSTD_OUTPUT_LIMIT ? ZSTD_OUTPUT_LIMIT : (size_t)chunk_size,
    };
    bool resume = codec->pending.src != NULL;
    if (resume) {
        if (!JS_IsUndefined(argv[0]) || operation.directive != codec->pending_directive)
            return JS_ThrowTypeError(ctx, "Drain pending Zstd output before writing more data");
        operation.input = codec->pending;
        operation.limit = codec->pending_limit;
    } else {
        operation.input.src = JS_GetUint8Array(ctx, &operation.input.size, argv[0]);
        if (!operation.input.src) return JS_EXCEPTION;
        if (async || operation.chunk_size) {
            void *copy = tjs__malloc(operation.input.size ? operation.input.size : 1);
            if (!copy) return JS_ThrowOutOfMemory(ctx);
            memcpy(copy, operation.input.src, operation.input.size);
            operation.input.src = copy;
            codec->pending = operation.input;
        }
    }
    if (!async) {
        ZstdResult result = zstd_run(&operation);
        zstd_finish_operation(&operation, result);
        return zstd_output(ctx, &operation, result);
    }
    ZstdRequest *request = js_mallocz(ctx, sizeof(*request));
    if (!request) {
        if (!resume) zstd_clear_pending(codec);
        return JS_EXCEPTION;
    }
    request->runtime = TJS_GetRuntime(ctx);
    request->ctx = ctx;
    request->owner = JS_DupValue(ctx, owner);
    request->operation = operation;
    request->work.data = request;
    codec->busy = true;
    JSValue promise = TJS_InitPromise(ctx, &request->promise);
    if (!JS_IsException(promise)) {
        int status = uv_queue_work(tjs_get_loop(ctx), &request->work, zstd_work, zstd_complete);
        if (status == 0) {
            list_add_tail(&request->link, &request->runtime->zstd_requests);
            return promise;
        }
        JS_FreeValue(ctx, promise);
        TJS_FreePromise(ctx, &request->promise);
        tjs_throw_errno(ctx, status);
    }
    codec->busy = false;
    if (codec->closed) zstd_release(codec);
    else if (!resume) zstd_clear_pending(codec);
    JS_FreeValue(ctx, request->owner);
    js_free(ctx, request);
    return JS_EXCEPTION;
}

void tjs__mod_zstd_cleanup_runtime(TJSRuntime *runtime) {
    struct list_head *link;
    list_for_each(link, &runtime->zstd_requests) {
        ZstdRequest *request = list_entry(link, ZstdRequest, link);
        uv_cancel((uv_req_t *)&request->work);
    }
}

void tjs__mod_zstd_drain_runtime(TJSRuntime *runtime) {
    while (!list_empty(&runtime->zstd_requests)) uv_run(&runtime->loop, UV_RUN_ONCE);
}

static const JSCFunctionListEntry zstd_methods[] = {
    TJS_CFUNC_MAGIC_DEF("process", 4, zstd_process, 0),
    TJS_CFUNC_MAGIC_DEF("processAsync", 4, zstd_process, 1),
    TJS_CGETSET_DEF("hasPending", zstd_has_pending, NULL),
    TJS_CFUNC_DEF("getTotalIn", 0, zstd_total_input),
    TJS_CFUNC_DEF("reset", 0, zstd_reset),
    TJS_CFUNC_DEF("close", 0, zstd_close),
};

static const JSCFunctionListEntry zstd_functions[] = {
    TJS_CFUNC_MAGIC_DEF("createCompress", 3, zstd_create, 0),
    TJS_CFUNC_MAGIC_DEF("createDecompress", 3, zstd_create, 1),
};

void tjs__mod_zstd_init(JSContext *ctx, JSValue ns) {
    JSRuntime *runtime = JS_GetRuntime(ctx);
    if (JS_NewClassID(runtime, &zstd_class_id) == JS_INVALID_CLASS_ID ||
        (!JS_IsRegisteredClass(runtime, zstd_class_id) && JS_NewClass(runtime, zstd_class_id, &zstd_class) < 0)) {
        JS_ThrowInternalError(ctx, "Failed to register Zstd codec");
        return;
    }
    JSValue prototype = JS_NewObject(ctx);
    if (JS_IsException(prototype)) return;
    if (JS_SetPropertyFunctionList(ctx, prototype, zstd_methods, countof(zstd_methods)) < 0) {
        JS_FreeValue(ctx, prototype);
        return;
    }
    JS_SetClassProto(ctx, zstd_class_id, prototype);
    JS_SetPropertyFunctionList(ctx, ns, zstd_functions, countof(zstd_functions));
}
