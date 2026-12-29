/**
 * Circu.js Brotli compression/decompression module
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
#include "utils.h"

#ifdef CJS_HAVE_BROTLI
#include <brotli/encode.h>
#include <brotli/decode.h>
#include <string.h>
#include <stdint.h>

/* Decompression bomb guard: cap streamed output at 256MB */
#define BROTLI_MAX_OUTPUT (256 * 1024 * 1024)

static JSValue tjs_brotli_empty_buffer(JSContext *ctx) {
    return JS_NewUint8ArrayCopy(ctx, NULL, 0);
}

static JSValue tjs_brotli_output(JSContext *ctx, uint8_t *data, size_t length) {
    if (!length) {
        js_free(ctx, data);
        return tjs_brotli_empty_buffer(ctx);
    }
    uint8_t *result = js_realloc(ctx, data, length);
    if (!result) {
        js_free(ctx, data);
        return JS_EXCEPTION;
    }
    return TJS_NewUint8Array(ctx, result, length);
}

static JSValue tjs_brotli_decode_error(JSContext *ctx, BrotliDecoderErrorCode code) {
    const char *message = BrotliDecoderErrorString(code);
    JSValue error = JS_NewTypeError(ctx, "Brotli decompression failed: %s", message);
    if (JS_IsException(error)) return error;
    if (JS_DefinePropertyValueStr(ctx, error, "code", JS_NewString(ctx, message), JS_PROP_C_W_E) < 0 ||
        JS_DefinePropertyValueStr(ctx, error, "errno", JS_NewInt32(ctx, code), JS_PROP_C_W_E) < 0) {
        JS_FreeValue(ctx, error);
        return JS_EXCEPTION;
    }
    return JS_Throw(ctx, error);
}

/* Encoder settings parsed from the options object */
typedef struct {
    int quality;
    int lgwin;
    int mode;
    int lgblock;       /* 0 = encoder default */
    int large_window;  /* bool */
    int64_t size_hint; /* -1 = auto (use input length) */
} TJSBrotliOpts;

static void tjs_brotli_opts_default(TJSBrotliOpts *o) {
    o->quality = BROTLI_DEFAULT_QUALITY;
    o->lgwin = BROTLI_DEFAULT_WINDOW;
    o->mode = BROTLI_MODE_GENERIC;
    o->lgblock = 0;
    o->large_window = 0;
    o->size_hint = -1;
}

static int tjs_brotli_get_int(JSContext *ctx, JSValueConst obj, const char *key, int *out, int *present) {
    JSValue v = JS_GetPropertyStr(ctx, obj, key);
    if (JS_IsException(v))
        return -1;
    if (JS_IsUndefined(v)) {
        JS_FreeValue(ctx, v);
        *present = 0;
        return 0;
    }
    int r = JS_ToInt32(ctx, out, v);
    JS_FreeValue(ctx, v);
    if (r < 0)
        return -1;
    *present = 1;
    return 0;
}

/* Parse the {quality, lgwin, mode, lgblock, sizeHint, largeWindow} options.
 * A bare number is accepted as shorthand for quality (back-compat). */
static int tjs_brotli_parse_opts(JSContext *ctx, JSValueConst arg, TJSBrotliOpts *o) {
    if (JS_IsUndefined(arg) || JS_IsNull(arg))
        return 0;

    if (JS_IsNumber(arg)) {
        if (JS_ToInt32(ctx, &o->quality, arg) < 0)
            return -1;
        if (o->quality < BROTLI_MIN_QUALITY || o->quality > BROTLI_MAX_QUALITY) {
            JS_ThrowRangeError(ctx, "quality must be between 0 and 11");
            return -1;
        }
        return 0;
    }

    if (!JS_IsObject(arg)) {
        JS_ThrowTypeError(ctx, "brotli options must be a number or an object");
        return -1;
    }

    int present;
    int large = 0;

    JSValue lw = JS_GetPropertyStr(ctx, arg, "largeWindow");
    if (JS_IsException(lw))
        return -1;
    if (!JS_IsUndefined(lw))
        large = JS_ToBool(ctx, lw);
    JS_FreeValue(ctx, lw);
    o->large_window = large;

    if (tjs_brotli_get_int(ctx, arg, "quality", &o->quality, &present) < 0)
        return -1;
    if (present && (o->quality < BROTLI_MIN_QUALITY || o->quality > BROTLI_MAX_QUALITY)) {
        JS_ThrowRangeError(ctx, "quality must be between 0 and 11");
        return -1;
    }

    if (tjs_brotli_get_int(ctx, arg, "lgwin", &o->lgwin, &present) < 0)
        return -1;
    if (present) {
        int max = large ? BROTLI_LARGE_MAX_WINDOW_BITS : BROTLI_MAX_WINDOW_BITS;
        if (o->lgwin < BROTLI_MIN_WINDOW_BITS || o->lgwin > max) {
            JS_ThrowRangeError(ctx, "lgwin must be between 10 and %d", max);
            return -1;
        }
    }

    if (tjs_brotli_get_int(ctx, arg, "mode", &o->mode, &present) < 0)
        return -1;
    if (present && (o->mode < BROTLI_MODE_GENERIC || o->mode > BROTLI_MODE_FONT)) {
        JS_ThrowRangeError(ctx, "mode must be 0 (generic), 1 (text), or 2 (font)");
        return -1;
    }

    if (tjs_brotli_get_int(ctx, arg, "lgblock", &o->lgblock, &present) < 0)
        return -1;
    if (present && o->lgblock != 0 &&
        (o->lgblock < BROTLI_MIN_INPUT_BLOCK_BITS || o->lgblock > BROTLI_MAX_INPUT_BLOCK_BITS)) {
        JS_ThrowRangeError(ctx, "lgblock must be 0 or between %d and %d",
                           BROTLI_MIN_INPUT_BLOCK_BITS, BROTLI_MAX_INPUT_BLOCK_BITS);
        return -1;
    }

    JSValue sh = JS_GetPropertyStr(ctx, arg, "sizeHint");
    if (JS_IsException(sh))
        return -1;
    if (!JS_IsUndefined(sh)) {
        int64_t hint;
        int r = JS_ToInt64(ctx, &hint, sh);
        JS_FreeValue(ctx, sh);
        if (r < 0)
            return -1;
        if (hint < 0) {
            JS_ThrowRangeError(ctx, "sizeHint must be non-negative");
            return -1;
        }
        o->size_hint = hint;
    } else {
        JS_FreeValue(ctx, sh);
    }

    return 0;
}

/* Create and configure an encoder from parsed options. size_hint, when auto
 * (-1), is filled from data_len so one-shot compression gets the hint too. */
static BrotliEncoderState *tjs_brotli_make_encoder(const TJSBrotliOpts *o, size_t data_len) {
    BrotliEncoderState *s = BrotliEncoderCreateInstance(NULL, NULL, NULL);
    if (!s)
        return NULL;

    BrotliEncoderSetParameter(s, BROTLI_PARAM_QUALITY, (uint32_t)o->quality);
    BrotliEncoderSetParameter(s, BROTLI_PARAM_MODE, (uint32_t)o->mode);
    if (o->large_window)
        BrotliEncoderSetParameter(s, BROTLI_PARAM_LARGE_WINDOW, 1);
    BrotliEncoderSetParameter(s, BROTLI_PARAM_LGWIN, (uint32_t)o->lgwin);
    if (o->lgblock)
        BrotliEncoderSetParameter(s, BROTLI_PARAM_LGBLOCK, (uint32_t)o->lgblock);

    int64_t hint = o->size_hint >= 0 ? o->size_hint : (int64_t)data_len;
    if (hint > UINT32_MAX)
        hint = UINT32_MAX;
    BrotliEncoderSetParameter(s, BROTLI_PARAM_SIZE_HINT, (uint32_t)hint);

    return s;
}

static JSClassID tjs_brotli_compress_class_id;
static JSClassID tjs_brotli_decompress_class_id;

typedef struct {
    BrotliEncoderState *encoder;
    BrotliDecoderState *decoder;
#ifdef BROTLI_COMMON_SHARED_DICTIONARY_H_
    BrotliEncoderPreparedDictionary *prepared;
    uint8_t *dictionary;
#endif
    uint64_t total_in;
    uint64_t total_out;
    bool finished;
} TJSBrotliStream;

static void tjs_brotli_release(JSRuntime *runtime, TJSBrotliStream *stream) {
    if (stream->encoder) {
        BrotliEncoderDestroyInstance(stream->encoder);
        stream->encoder = NULL;
    }
    if (stream->decoder) {
        BrotliDecoderDestroyInstance(stream->decoder);
        stream->decoder = NULL;
    }
#ifdef BROTLI_COMMON_SHARED_DICTIONARY_H_
    if (stream->prepared) {
        BrotliEncoderDestroyPreparedDictionary(stream->prepared);
        stream->prepared = NULL;
    }
    js_free_rt(runtime, stream->dictionary);
    stream->dictionary = NULL;
#endif
}

static void tjs_brotli_finalizer(JSRuntime *runtime, JSValueConst value) {
    TJSBrotliStream *stream = JS_GetOpaque(value, JS_GetClassID(value));
    if (!stream) return;
    tjs_brotli_release(runtime, stream);
    js_free_rt(runtime, stream);
}

static JSClassDef tjs_brotli_compress_class = {
    .class_name = "BrotliCompress",
    .finalizer = tjs_brotli_finalizer,
};

static JSClassDef tjs_brotli_decompress_class = {
    .class_name = "BrotliDecompress",
    .finalizer = tjs_brotli_finalizer,
};

static int tjs_brotli_configure_stream(JSContext *ctx, TJSBrotliStream *stream, JSValueConst options, JSValueConst data) {
    if (JS_GetTypedArrayType(options) == JS_TYPED_ARRAY_UINT32) {
        size_t length;
        const uint8_t *params = JS_GetAnyBuffer(ctx, &length, options);
        if (!params) return -1;
        if (length > (BROTLI_PARAM_NDIRECT + 1) * sizeof(uint32_t)) goto invalid;
        for (size_t index = 0; index < length / sizeof(uint32_t); index++) {
            uint32_t value;
            memcpy(&value, params + index * sizeof(value), sizeof(value));
            if (value == UINT32_MAX) continue;
            BROTLI_BOOL ok = stream->encoder
                ? BrotliEncoderSetParameter(stream->encoder, (BrotliEncoderParameter)index, value)
                : BrotliDecoderSetParameter(stream->decoder, (BrotliDecoderParameter)index, value);
            if (!ok) goto invalid;
        }
    }
    if (JS_IsUndefined(data)) return 0;
    size_t length;
    const uint8_t *bytes = JS_GetAnyBuffer(ctx, &length, data);
    if (!bytes) return -1;
    if (!length) return 0;
#ifdef BROTLI_COMMON_SHARED_DICTIONARY_H_
    stream->dictionary = js_malloc(ctx, length);
    if (!stream->dictionary) return -1;
    memcpy(stream->dictionary, bytes, length);
    if (stream->encoder) {
        stream->prepared = BrotliEncoderPrepareDictionary(BROTLI_SHARED_DICTIONARY_RAW, length, stream->dictionary,
                                                          BROTLI_MAX_QUALITY, NULL, NULL, NULL);
        if (!stream->prepared || !BrotliEncoderAttachPreparedDictionary(stream->encoder, stream->prepared)) goto invalid;
    } else if (!BrotliDecoderAttachDictionary(stream->decoder, BROTLI_SHARED_DICTIONARY_RAW, length, stream->dictionary)) {
        goto invalid;
    }
    return 0;
#else
    JS_ThrowTypeError(ctx, "Brotli dictionaries are not supported by this build");
    return -1;
#endif
invalid:
    tjs_throw_coded_error(ctx, "Error", JS_NewString(ctx, "ERR_BROTLI_PARAMETER"), JS_NewString(ctx, "Invalid Brotli parameters"));
    return -1;
}

static int tjs_brotli_parse_stream_options(JSContext *ctx, JSValueConst options, bool decompress, TJSBrotliOpts *settings) {
    tjs_brotli_opts_default(settings);
    if (JS_GetTypedArrayType(options) == JS_TYPED_ARRAY_UINT32) return 0;
    if (!decompress) return tjs_brotli_parse_opts(ctx, options, settings);
    if (JS_IsObject(options)) {
        JSValue large_window = JS_GetPropertyStr(ctx, options, "largeWindow");
        if (JS_IsException(large_window)) return -1;
        settings->large_window = JS_ToBool(ctx, large_window);
        JS_FreeValue(ctx, large_window);
    }
    return 0;
}

static int tjs_brotli_init_stream(JSContext *ctx, TJSBrotliStream *stream, bool decompress,
                                  const TJSBrotliOpts *settings, size_t size_hint) {
    if (decompress) {
        stream->decoder = BrotliDecoderCreateInstance(NULL, NULL, NULL);
        if (stream->decoder && settings->large_window)
            BrotliDecoderSetParameter(stream->decoder, BROTLI_DECODER_PARAM_LARGE_WINDOW, 1);
    } else {
        stream->encoder = tjs_brotli_make_encoder(settings, size_hint);
    }
    if (stream->encoder || stream->decoder) return 0;
    tjs_throw_plain_error(ctx, decompress ? "Failed to create Brotli decoder" : "Failed to create Brotli encoder");
    return -1;
}

static JSValue tjs_brotli_create(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv, int decompress) {
    JSValueConst options = argc > 0 ? argv[0] : JS_UNDEFINED;
    TJSBrotliOpts settings;
    if (tjs_brotli_parse_stream_options(ctx, options, decompress, &settings) < 0) return JS_EXCEPTION;
    TJSBrotliStream *stream = js_mallocz(ctx, sizeof(*stream));
    if (!stream) return JS_EXCEPTION;
    JSClassID class_id = decompress ? tjs_brotli_decompress_class_id : tjs_brotli_compress_class_id;
    JSValue owner = JS_NewObjectClass(ctx, class_id);
    if (JS_IsException(owner)) {
        js_free(ctx, stream);
        return JS_EXCEPTION;
    }
    JS_SetOpaque(owner, stream);
    if (tjs_brotli_init_stream(ctx, stream, decompress, &settings, 0) < 0 ||
        tjs_brotli_configure_stream(ctx, stream, options, argc > 1 ? argv[1] : JS_UNDEFINED) < 0) {
        JS_FreeValue(ctx, owner);
        return JS_EXCEPTION;
    }
    return owner;
}

static JSValue tjs_brotli_run(JSContext *ctx, TJSBrotliStream *stream, BrotliEncoderOperation operation,
                               const uint8_t *data, size_t length) {
    size_t capacity;
    size_t limit;
    if (stream->encoder) {
        capacity = BrotliEncoderMaxCompressedSize(length);
        if (capacity < 1024) capacity = 1024;
        limit = SIZE_MAX;
    } else {
        capacity = length > BROTLI_MAX_OUTPUT / 4 ? BROTLI_MAX_OUTPUT : length * 4;
        if (capacity < 4096) capacity = 4096;
        limit = BROTLI_MAX_OUTPUT;
    }
    uint8_t *output = js_malloc(ctx, capacity);
    if (!output) goto failed;
    const uint8_t *next_in = data ? data : (const uint8_t *)"";
    size_t available_in = length;
    size_t produced = 0;
    for (;;) {
        uint8_t *next_out = output + produced;
        size_t available_out = capacity - produced;
        if (stream->encoder) {
            if (!BrotliEncoderCompressStream(stream->encoder, operation, &available_in, &next_in,
                                             &available_out, &next_out, NULL)) {
                tjs_throw_plain_error(ctx, "Brotli compression failed");
                goto failed;
            }
            produced = capacity - available_out;
            if (operation == BROTLI_OPERATION_FINISH) {
                if (BrotliEncoderIsFinished(stream->encoder)) {
                    stream->finished = true;
                    break;
                }
            } else if (!available_in && !BrotliEncoderHasMoreOutput(stream->encoder)) {
                break;
            }
        } else {
            BrotliDecoderResult result = BrotliDecoderDecompressStream(stream->decoder, &available_in, &next_in,
                                                                       &available_out, &next_out, NULL);
            produced = capacity - available_out;
            if (result == BROTLI_DECODER_RESULT_SUCCESS) {
                stream->finished = true;
                break;
            }
            if (result == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT) {
                if (operation != BROTLI_OPERATION_FINISH) break;
                JS_ThrowTypeError(ctx, "Brotli decompression incomplete input");
                goto failed;
            }
            if (result == BROTLI_DECODER_RESULT_ERROR) {
                tjs_brotli_decode_error(ctx, BrotliDecoderGetErrorCode(stream->decoder));
                goto failed;
            }
        }
        if (produced < capacity) continue;
        if (capacity == limit) {
            if (stream->encoder) tjs_throw_plain_error(ctx, "Brotli compressed output too large");
            else JS_ThrowRangeError(ctx, "Brotli decompressed output exceeds maximum size (256MB)");
            goto failed;
        }
        capacity = capacity > limit / 2 ? limit : capacity * 2;
        uint8_t *grown = js_realloc(ctx, output, capacity);
        if (!grown) goto failed;
        output = grown;
    }
    stream->total_in += length - available_in;
    stream->total_out += produced;
    JSValue result = tjs_brotli_output(ctx, output, produced);
    if (stream->finished || JS_IsException(result)) tjs_brotli_release(JS_GetRuntime(ctx), stream);
    return result;
failed:
    js_free(ctx, output);
    tjs_brotli_release(JS_GetRuntime(ctx), stream);
    return JS_EXCEPTION;
}

static JSValue tjs_brotli_one_shot(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv, int decompress) {
    if (argc < 1) return JS_ThrowTypeError(ctx, "%s() requires 1 argument: data", decompress ? "decompress" : "compress");
    TJSBrotliOpts settings;
    if (tjs_brotli_parse_stream_options(ctx, argc > 1 ? argv[1] : JS_UNDEFINED, decompress, &settings) < 0)
        return JS_EXCEPTION;
    size_t length;
    const uint8_t *bytes = JS_GetAnyBuffer(ctx, &length, argv[0]);
    if (!bytes) return JS_EXCEPTION;
    TJSBrotliStream stream = { 0 };
    if (tjs_brotli_init_stream(ctx, &stream, decompress, &settings, length) < 0) return JS_EXCEPTION;
    return tjs_brotli_run(ctx, &stream, BROTLI_OPERATION_FINISH, bytes, length);
}

static JSValue tjs_brotli_compress_process(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv, int magic) {
    TJSBrotliStream *stream = JS_GetOpaque2(ctx, this_val, tjs_brotli_compress_class_id);
    if (!stream) return JS_EXCEPTION;
    if (stream->finished) return JS_ThrowTypeError(ctx, "Brotli compress stream already finished");
    if (!stream->encoder) return JS_ThrowTypeError(ctx, "Brotli compress stream is closed");
    size_t length = 0;
    const uint8_t *bytes = NULL;
    if (magic != BROTLI_OPERATION_FLUSH && argc > 0 && !JS_IsUndefined(argv[0])) {
        bytes = JS_GetAnyBuffer(ctx, &length, argv[0]);
        if (!bytes) return JS_EXCEPTION;
    }
    return tjs_brotli_run(ctx, stream, (BrotliEncoderOperation)magic, bytes, length);
}

static JSValue tjs_brotli_decompress_process(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv, int magic) {
    TJSBrotliStream *stream = JS_GetOpaque2(ctx, this_val, tjs_brotli_decompress_class_id);
    if (!stream) return JS_EXCEPTION;
    if (stream->finished) {
        if (magic == BROTLI_OPERATION_FINISH) return tjs_brotli_empty_buffer(ctx);
        return JS_ThrowTypeError(ctx, "Brotli decompress stream already finished");
    }
    if (!stream->decoder) return JS_ThrowTypeError(ctx, "Brotli decompress stream is closed");
    size_t length = 0;
    const uint8_t *bytes = NULL;
    if (magic == BROTLI_OPERATION_PROCESS) {
        if (!argc) return JS_ThrowTypeError(ctx, "decompress() requires 1 argument: data");
        bytes = JS_GetAnyBuffer(ctx, &length, argv[0]);
        if (!bytes) return JS_EXCEPTION;
    }
    return tjs_brotli_run(ctx, stream, (BrotliEncoderOperation)magic, bytes, length);
}

static JSValue tjs_brotli_close(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    JSClassID class_id = JS_GetClassID(this_val);
    if (class_id != tjs_brotli_compress_class_id && class_id != tjs_brotli_decompress_class_id)
        return JS_ThrowTypeError(ctx, "Expected a Brotli stream");
    TJSBrotliStream *stream = JS_GetOpaque2(ctx, this_val, class_id);
    if (!stream) return JS_EXCEPTION;
    tjs_brotli_release(JS_GetRuntime(ctx), stream);
    stream->finished = false;
    return JS_UNDEFINED;
}

static JSValue tjs_brotli_total(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv, int output) {
    JSClassID class_id = JS_GetClassID(this_val);
    if (class_id != tjs_brotli_compress_class_id && class_id != tjs_brotli_decompress_class_id)
        return JS_ThrowTypeError(ctx, "Expected a Brotli stream");
    TJSBrotliStream *stream = JS_GetOpaque2(ctx, this_val, class_id);
    if (!stream) return JS_EXCEPTION;
    return JS_NewInt64(ctx, (int64_t)(output ? stream->total_out : stream->total_in));
}

static JSValue tjs_brotli_max_compressed_size(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    int64_t length;
    if (!argc) return JS_ThrowTypeError(ctx, "maxCompressedSize() requires 1 argument: length");
    if (JS_ToInt64(ctx, &length, argv[0]) < 0) return JS_EXCEPTION;
    if (length < 0 || (uint64_t)length > SIZE_MAX) return JS_ThrowRangeError(ctx, "Invalid Brotli input length");
    return JS_NewInt64(ctx, (int64_t)BrotliEncoderMaxCompressedSize((size_t)length));
}

static const JSCFunctionListEntry tjs_brotli_compress_proto_funcs[] = {
    JS_CFUNC_MAGIC_DEF("compress", 1, tjs_brotli_compress_process, BROTLI_OPERATION_PROCESS),
    JS_CFUNC_MAGIC_DEF("flush", 0, tjs_brotli_compress_process, BROTLI_OPERATION_FLUSH),
    JS_CFUNC_MAGIC_DEF("finish", 1, tjs_brotli_compress_process, BROTLI_OPERATION_FINISH),
    JS_CFUNC_MAGIC_DEF("getTotalIn", 0, tjs_brotli_total, 0),
    JS_CFUNC_MAGIC_DEF("getTotalOut", 0, tjs_brotli_total, 1),
    JS_CFUNC_DEF("close", 0, tjs_brotli_close),
};

static const JSCFunctionListEntry tjs_brotli_decompress_proto_funcs[] = {
    JS_CFUNC_MAGIC_DEF("decompress", 1, tjs_brotli_decompress_process, BROTLI_OPERATION_PROCESS),
    JS_CFUNC_MAGIC_DEF("finish", 0, tjs_brotli_decompress_process, BROTLI_OPERATION_FINISH),
    JS_CFUNC_MAGIC_DEF("getTotalIn", 0, tjs_brotli_total, 0),
    JS_CFUNC_MAGIC_DEF("getTotalOut", 0, tjs_brotli_total, 1),
    JS_CFUNC_DEF("close", 0, tjs_brotli_close),
};

static const JSCFunctionListEntry tjs_brotli_funcs[] = {
    JS_CFUNC_MAGIC_DEF("compress", 2, tjs_brotli_one_shot, 0),
    JS_CFUNC_MAGIC_DEF("decompress", 2, tjs_brotli_one_shot, 1),
    JS_CFUNC_MAGIC_DEF("createCompress", 2, tjs_brotli_create, 0),
    JS_CFUNC_MAGIC_DEF("createDecompress", 2, tjs_brotli_create, 1),

#ifdef BROTLI_COMMON_SHARED_DICTIONARY_H_
    JS_PROP_BOOL_DEF("sharedDictionary", true, JS_PROP_CONFIGURABLE),
#else
    JS_PROP_BOOL_DEF("sharedDictionary", false, JS_PROP_CONFIGURABLE),
#endif

    /* Utility */
    JS_CFUNC_DEF("maxCompressedSize", 1, tjs_brotli_max_compressed_size),

    JS_PROP_INT32_DEF("available", 1, JS_PROP_CONFIGURABLE),

    /* Quality */
    JS_PROP_INT32_DEF("MIN_QUALITY", BROTLI_MIN_QUALITY, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("MAX_QUALITY", BROTLI_MAX_QUALITY, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("DEFAULT_QUALITY", BROTLI_DEFAULT_QUALITY, JS_PROP_CONFIGURABLE),

    /* Window bits */
    JS_PROP_INT32_DEF("MIN_WINDOW_BITS", BROTLI_MIN_WINDOW_BITS, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("MAX_WINDOW_BITS", BROTLI_MAX_WINDOW_BITS, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("LARGE_MAX_WINDOW_BITS", BROTLI_LARGE_MAX_WINDOW_BITS, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("DEFAULT_WINDOW", BROTLI_DEFAULT_WINDOW, JS_PROP_CONFIGURABLE),

    /* Input block bits (lgblock) */
    JS_PROP_INT32_DEF("MIN_INPUT_BLOCK_BITS", BROTLI_MIN_INPUT_BLOCK_BITS, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("MAX_INPUT_BLOCK_BITS", BROTLI_MAX_INPUT_BLOCK_BITS, JS_PROP_CONFIGURABLE),

    /* Mode */
    JS_PROP_INT32_DEF("MODE_GENERIC", BROTLI_MODE_GENERIC, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("MODE_TEXT", BROTLI_MODE_TEXT, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("MODE_FONT", BROTLI_MODE_FONT, JS_PROP_CONFIGURABLE),

    /* Stream operations */
    JS_PROP_INT32_DEF("OPERATION_PROCESS", BROTLI_OPERATION_PROCESS, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("OPERATION_FLUSH", BROTLI_OPERATION_FLUSH, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("OPERATION_FINISH", BROTLI_OPERATION_FINISH, JS_PROP_CONFIGURABLE),
};

void tjs__mod_brotli_init(JSContext *ctx, JSValue ns) {
    JSRuntime *rt = JS_GetRuntime(ctx);

    /* BrotliCompress class */
    if (JS_NewClassID(rt, &tjs_brotli_compress_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate BrotliCompress class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_brotli_compress_class_id) &&
        JS_NewClass(rt, tjs_brotli_compress_class_id, &tjs_brotli_compress_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register BrotliCompress class");
        return;
    }
    JSValue compress_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, compress_proto, tjs_brotli_compress_proto_funcs,
                               countof(tjs_brotli_compress_proto_funcs));
    JS_SetClassProto(ctx, tjs_brotli_compress_class_id, compress_proto);

    /* BrotliDecompress class */
    if (JS_NewClassID(rt, &tjs_brotli_decompress_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate BrotliDecompress class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_brotli_decompress_class_id) &&
        JS_NewClass(rt, tjs_brotli_decompress_class_id, &tjs_brotli_decompress_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register BrotliDecompress class");
        return;
    }
    JSValue decompress_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, decompress_proto, tjs_brotli_decompress_proto_funcs,
                               countof(tjs_brotli_decompress_proto_funcs));
    JS_SetClassProto(ctx, tjs_brotli_decompress_class_id, decompress_proto);

    JS_SetPropertyFunctionList(ctx, ns, tjs_brotli_funcs, countof(tjs_brotli_funcs));
}

#endif /* CJS_HAVE_BROTLI */
