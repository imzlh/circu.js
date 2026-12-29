/**
 * Circu.js zlib compression/decompression module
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
#include <zlib.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

/* Magic values for compression methods */
enum {
    METHOD_DEFLATE = 0,
    METHOD_GZIP,
    METHOD_RAW_DEFLATE,
    METHOD_UNZIP,
    STREAM_INFLATE = 1 << 8,
};

/* Magic values for compression levels */
enum {
    LEVEL_DEFAULT = Z_DEFAULT_COMPRESSION,
    LEVEL_NO = Z_NO_COMPRESSION,
    LEVEL_BEST_SPEED = Z_BEST_SPEED,
    LEVEL_BEST = Z_BEST_COMPRESSION,
};

/* Magic values for strategy */
enum {
    STRATEGY_DEFAULT = Z_DEFAULT_STRATEGY,
    STRATEGY_FILTERED = Z_FILTERED,
    STRATEGY_HUFFMAN_ONLY = Z_HUFFMAN_ONLY,
    STRATEGY_RLE = Z_RLE,
    STRATEGY_FIXED = Z_FIXED,
};

/* Magic values for flush modes */
enum {
    FLUSH_NO = Z_NO_FLUSH,
    FLUSH_PARTIAL = Z_PARTIAL_FLUSH,
    FLUSH_SYNC = Z_SYNC_FLUSH,
    FLUSH_FULL = Z_FULL_FLUSH,
    FLUSH_FINISH = Z_FINISH,
    FLUSH_BLOCK = Z_BLOCK,
    FLUSH_TREES = Z_TREES,
};

/* Get window bits from method magic */
static int get_window_bits(int method, int bits) {
    switch (method) {
        case METHOD_GZIP:
            return bits + 16;
        case METHOD_RAW_DEFLATE:
            return -bits;
        case METHOD_UNZIP:
            return bits + 32;
        default:
            return bits;
    }
}

static JSValue tjs_zlib_empty_buffer(JSContext *ctx) {
    return JS_NewUint8ArrayCopy(ctx, NULL, 0);
}

/* One-shot compression */
static JSValue tjs_zlib_compress(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv, int magic) {
    size_t data_len;
    const uint8_t* data;
    int level = Z_DEFAULT_COMPRESSION;
    int strategy = Z_DEFAULT_STRATEGY;
    int mem_level = 8;

    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "compress() requires at least 1 argument: data");
    }

    // Convert level parameter BEFORE getting buffer pointer
    if (argc >= 2 && !JS_IsUndefined(argv[1])) {
        if (JS_ToInt32(ctx, &level, argv[1]) < 0) {
            return JS_EXCEPTION;
        }
        if (level < -1 || level > 9) {
            return JS_ThrowRangeError(ctx, "Level must be between -1 and 9");
        }
    }

    if (argc >= 3 && !JS_IsUndefined(argv[2])) {
        if (JS_ToInt32(ctx, &strategy, argv[2]) < 0) return JS_EXCEPTION;
        if (strategy < Z_DEFAULT_STRATEGY || strategy > Z_FIXED) {
            return JS_ThrowRangeError(ctx, "Strategy is out of range");
        }
    }
    if (argc >= 4 && !JS_IsUndefined(argv[3])) {
        if (JS_ToInt32(ctx, &mem_level, argv[3]) < 0) return JS_EXCEPTION;
        if (mem_level < 1 || mem_level > 9) {
            return JS_ThrowRangeError(ctx, "Memory level must be between 1 and 9");
        }
    }

    // Now safe to get buffer pointer (after conversion callbacks)
    data = JS_GetAnyBuffer(ctx, &data_len, argv[0]);
    if (!data) {
        return JS_EXCEPTION;
    }
    
    int method = magic & 0xFF;
    int window_bits = get_window_bits(method, 15);
    
    /* Calculate maximum output size */
    uLong bound = deflateBound(NULL, data_len);
    if (method == METHOD_GZIP) {
        bound += 18;  /* Extra space for gzip header/footer */
    }
    
    uint8_t* out = js_malloc(ctx, bound);
    if (!out) {
        return JS_EXCEPTION;
    }
    
    z_stream strm = {0};
    strm.next_in = (Bytef*)data;
    strm.avail_in = data_len;
    strm.next_out = out;
    strm.avail_out = bound;
    
    int ret = deflateInit2(&strm, level, Z_DEFLATED, window_bits, mem_level, strategy);
    if (ret != Z_OK) {
        js_free(ctx, out);
        return tjs_throw_plain_error(ctx, "Failed to initialize compression");
    }
    
    ret = deflate(&strm, Z_FINISH);
    deflateEnd(&strm);
    
    if (ret != Z_STREAM_END) {
        js_free(ctx, out);
        return tjs_throw_plain_error(ctx, "Compression failed");
    }
    
    size_t out_len = strm.total_out;
    if (out_len == 0) {
        js_free(ctx, out);
        return tjs_zlib_empty_buffer(ctx);
    }
    uint8_t* out_copy = js_malloc(ctx, out_len);
    if (!out_copy) {
        js_free(ctx, out);
        return JS_EXCEPTION;
    }
    memcpy(out_copy, out, out_len);
    js_free(ctx, out);
    
    return TJS_NewUint8Array(ctx, out_copy, out_len);
}

/* One-shot decompression */
static JSValue tjs_zlib_decompress(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv, int magic) {
    size_t data_len;
    const uint8_t* data;
    
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "decompress() requires 1 argument: data");
    }
    
    data = JS_GetAnyBuffer(ctx, &data_len, argv[0]);
    if (!data) {
        return JS_EXCEPTION;
    }
    
    int method = magic & 0xFF;
    int window_bits = get_window_bits(method, 15);
    
    /* Initial output buffer size (will grow if needed) */
    if (data_len > SIZE_MAX / 4) {
        return tjs_throw_plain_error(ctx, "Decompressed output too large");
    }
    size_t out_size = data_len * 4;
    if (out_size < 4096) out_size = 4096;
    
    uint8_t* out = js_malloc(ctx, out_size);
    if (!out) {
        return JS_EXCEPTION;
    }
    
    z_stream strm = {0};
    strm.next_in = (Bytef*)data;
    strm.avail_in = data_len;
    strm.next_out = out;
    strm.avail_out = out_size;
    
    int ret = inflateInit2(&strm, window_bits);
    if (ret != Z_OK) {
        js_free(ctx, out);
        return tjs_throw_plain_error(ctx, "Failed to initialize decompression");
    }
    
    /* Decompress with automatic buffer growth */
    while (1) {
        ret = inflate(&strm, Z_NO_FLUSH);
        
        if (ret == Z_STREAM_END) {
            break;
        }
        
        if (ret != Z_OK && ret != Z_BUF_ERROR) {
            /* Corrupt input is catchable (an InternalError is not); copy
             * strm.msg before inflateEnd frees the state that owns it. */
            char msg[96];
            snprintf(msg, sizeof(msg), "%s", strm.msg ? strm.msg : "zlib error");
            inflateEnd(&strm);
            js_free(ctx, out);
            if (ret == Z_STREAM_ERROR || ret == Z_MEM_ERROR)
                return tjs_throw_plain_error(ctx, "Decompression failed");
            return JS_ThrowTypeError(ctx, "Decompression failed: %s", msg);
        }

        if (strm.avail_out == 0) {
            /* Need more output space */
            /* Limit max decompressed size to prevent decompression bombs (256MB) */
            if (out_size > 256 * 1024 * 1024) {
                inflateEnd(&strm);
                js_free(ctx, out);
                return JS_ThrowRangeError(ctx, "Decompressed output exceeds maximum size (256MB)");
            }
            size_t new_size = out_size * 2;
            if (new_size < out_size) {  /* size_t overflow guard */
                inflateEnd(&strm);
                js_free(ctx, out);
                return tjs_throw_plain_error(ctx, "Decompressed output too large");
            }
            uint8_t* new_out = js_realloc(ctx, out, new_size);
            if (!new_out) {
                inflateEnd(&strm);
                js_free(ctx, out);
                return JS_EXCEPTION;
            }
            out = new_out;
            strm.next_out = out + out_size;
            strm.avail_out = out_size;
            out_size = new_size;
        } else {
            /* Z_BUF_ERROR with room = input truncated before Z_STREAM_END. */
            inflateEnd(&strm);
            js_free(ctx, out);
            return JS_ThrowTypeError(ctx, "Unexpected end of compressed data");
        }
    }

    inflateEnd(&strm);
    
    size_t out_len = strm.total_out;
    if (out_len == 0) {
        js_free(ctx, out);
        return tjs_zlib_empty_buffer(ctx);
    }
    uint8_t* out_copy = js_malloc(ctx, out_len);
    if (!out_copy) {
        js_free(ctx, out);
        return JS_EXCEPTION;
    }
    memcpy(out_copy, out, out_len);
    js_free(ctx, out);
    
    return TJS_NewUint8Array(ctx, out_copy, out_len);
}

/* CRC32 computation */
static JSValue tjs_zlib_crc32(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv) {
    size_t data_len;
    const uint8_t* data;
    uint32_t crc = 0;
    
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "crc32() requires at least 1 argument: data");
    }
    
    /* Optional initial CRC value */
    if (argc >= 2 && !JS_IsUndefined(argv[1])) {
        if (JS_ToUint32(ctx, &crc, argv[1]) < 0) {
            return JS_EXCEPTION;
        }
    }
    
    data = JS_GetAnyBuffer(ctx, &data_len, argv[0]);
    if (!data) {
        return JS_EXCEPTION;
    }
    
    crc = crc32(crc, data, data_len);
    
    return JS_NewUint32(ctx, crc);
}

/* Adler32 computation */
static JSValue tjs_zlib_adler32(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv) {
    size_t data_len;
    const uint8_t* data;
    uint32_t adler = 1;
    
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "adler32() requires at least 1 argument: data");
    }
    
    /* Optional initial Adler32 value */
    if (argc >= 2 && !JS_IsUndefined(argv[1])) {
        if (JS_ToUint32(ctx, &adler, argv[1]) < 0) {
            return JS_EXCEPTION;
        }
    }
    
    data = JS_GetAnyBuffer(ctx, &data_len, argv[0]);
    if (!data) {
        return JS_EXCEPTION;
    }
    
    adler = adler32(adler, data, data_len);
    
    return JS_NewUint32(ctx, adler);
}

/* Class IDs */
static JSClassID tjs_deflate_class_id;
static JSClassID tjs_inflate_class_id;

typedef struct {
    z_stream strm;
    bool finished;
    int window_bits;
    uInt dictionary_len;
    uint8_t dictionary[];
} TJSZlibStream;

static void tjs_zlib_release(JSRuntime* runtime, JSValue value) {
    JSClassID class_id = JS_GetClassID(value);
    TJSZlibStream* stream = JS_GetOpaque(value, class_id);
    if (!stream) return;
    JS_SetOpaque(value, NULL);
    if (class_id == tjs_inflate_class_id) inflateEnd(&stream->strm);
    else deflateEnd(&stream->strm);
    js_free_rt(runtime, stream);
}

static JSValue tjs_zlib_close(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv) {
    JSClassID class_id = JS_GetClassID(this_val);
    if (class_id != tjs_deflate_class_id && class_id != tjs_inflate_class_id) {
        return JS_ThrowTypeError(ctx, "Expected a zlib stream");
    }
    tjs_zlib_release(JS_GetRuntime(ctx), this_val);
    return JS_UNDEFINED;
}

static JSClassDef tjs_deflate_class = {
    "Deflate",
    .finalizer = tjs_zlib_release,
};

static JSClassDef tjs_inflate_class = {
    "Inflate",
    .finalizer = tjs_zlib_release,
};

static JSValue tjs_zlib_error(JSContext* ctx, int status, const char* code, const char* message) {
    JSValue error = tjs_new_coded_error(ctx, "Error", JS_NewString(ctx, code), JS_NewString(ctx, message));
    if (JS_IsException(error)) return error;
    if (JS_DefinePropertyValueStr(ctx, error, "errno", JS_NewInt32(ctx, status), JS_PROP_C_W_E) < 0) {
        JS_FreeValue(ctx, error);
        return JS_EXCEPTION;
    }
    return JS_Throw(ctx, error);
}

static int tjs_zlib_preset(TJSZlibStream* stream, bool decompress) {
    if (!stream->dictionary_len) return Z_OK;
    if (decompress) {
        if (stream->window_bits >= 0) return Z_OK;
        return inflateSetDictionary(&stream->strm, stream->dictionary, stream->dictionary_len);
    }
    int status = deflateSetDictionary(&stream->strm, stream->dictionary, stream->dictionary_len);
    stream->strm.total_in = 0;
    return status;
}

static JSValue tjs_zlib_constructor(JSContext* ctx, JSValueConst new_target, int argc, JSValueConst* argv, int magic) {
    bool decompress = (magic & STREAM_INFLATE) != 0;
    int method = magic & 0xff;
    int level = Z_DEFAULT_COMPRESSION;
    int strategy = Z_DEFAULT_STRATEGY;
    int mem_level = 8;
    int bits = 15;
    int window_arg = decompress ? 0 : 3;
    int dictionary_arg = window_arg + 1;

    if (!decompress) {
        if (argc > 0 && !JS_IsUndefined(argv[0]) && JS_ToInt32(ctx, &level, argv[0]) < 0) return JS_EXCEPTION;
        if (level < -1 || level > 9) return JS_ThrowRangeError(ctx, "Level must be between -1 and 9");
        if (argc > 1 && !JS_IsUndefined(argv[1]) && JS_ToInt32(ctx, &strategy, argv[1]) < 0) return JS_EXCEPTION;
        if (strategy < Z_DEFAULT_STRATEGY || strategy > Z_FIXED) return JS_ThrowRangeError(ctx, "Strategy is out of range");
        if (argc > 2 && !JS_IsUndefined(argv[2]) && JS_ToInt32(ctx, &mem_level, argv[2]) < 0) return JS_EXCEPTION;
        if (mem_level < 1 || mem_level > 9) return JS_ThrowRangeError(ctx, "Memory level must be between 1 and 9");
    }
    if (argc > window_arg && !JS_IsUndefined(argv[window_arg]) && JS_ToInt32(ctx, &bits, argv[window_arg]) < 0) {
        return JS_EXCEPTION;
    }
    if ((bits < 8 || bits > 15) && !(decompress && method != METHOD_RAW_DEFLATE && bits == 0)) {
        return JS_ThrowRangeError(ctx, "Window bits out of range");
    }
    if (!decompress && method == METHOD_RAW_DEFLATE && bits == 8) bits = 9;
    int window_bits = get_window_bits(method, bits);
    JSClassID class_id = decompress ? tjs_inflate_class_id : tjs_deflate_class_id;
    JSValue proto = JS_GetPropertyStr(ctx, new_target, "prototype");
    if (JS_IsException(proto)) return proto;
    JSValue object = JS_NewObjectProtoClass(ctx, proto, class_id);
    JS_FreeValue(ctx, proto);
    if (JS_IsException(object)) return object;

    size_t length = 0;
    const uint8_t* dictionary = NULL;
    if (argc > dictionary_arg && !JS_IsUndefined(argv[dictionary_arg])) {
        dictionary = JS_GetUint8Array(ctx, &length, argv[dictionary_arg]);
        if (!dictionary) goto fail;
        if (method == METHOD_GZIP) length = 0;
        if (length > UINT_MAX || length > SIZE_MAX - sizeof(TJSZlibStream)) {
            JS_ThrowRangeError(ctx, "Dictionary too large");
            goto fail;
        }
    }
    TJSZlibStream* stream = js_mallocz(ctx, sizeof(*stream) + length);
    if (!stream) goto fail;
    stream->window_bits = window_bits;
    stream->dictionary_len = (uInt)length;
    if (length) memcpy(stream->dictionary, dictionary, length);

    int status = decompress ? inflateInit2(&stream->strm, window_bits)
                            : deflateInit2(&stream->strm, level, Z_DEFLATED, window_bits, mem_level, strategy);
    if (status != Z_OK) {
        js_free(ctx, stream);
    } else {
        JS_SetOpaque(object, stream);
        status = tjs_zlib_preset(stream, decompress);
        if (status == Z_OK) return object;
    }
    if (status == Z_MEM_ERROR) JS_ThrowOutOfMemory(ctx);
    else tjs_zlib_error(ctx, status, "Z_STREAM_ERROR", "Zlib error");
fail:
    JS_FreeValue(ctx, object);
    return JS_EXCEPTION;
}

/* Drop the stream's references to caller/output memory between calls. */
static void tjs_zlib_detach(z_stream* strm) {
    strm->next_in = Z_NULL;
    strm->avail_in = 0;
    strm->next_out = Z_NULL;
    strm->avail_out = 0;
}

static JSValue tjs_zlib_output(JSContext* ctx, uint8_t* data, size_t size) {
    if (!size) {
        js_free(ctx, data);
        return tjs_zlib_empty_buffer(ctx);
    }
    uint8_t* result = js_realloc(ctx, data, size);
    if (!result) {
        js_free(ctx, data);
        return JS_EXCEPTION;
    }
    return TJS_NewUint8Array(ctx, result, size);
}

/* Deflate.deflate() - process data */
static JSValue tjs_deflate_process(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv, int magic) {
    size_t data_len = 0;
    const uint8_t* data = NULL;

    /* Convert scalars first: that may run user code which detaches buffers. */
    bool is_flush_method = magic == Z_SYNC_FLUSH;
    int flush = magic;
    int flush_arg = is_flush_method ? 0 : 1;
    if (magic != Z_FINISH && argc > flush_arg && !JS_IsUndefined(argv[flush_arg])) {
        if (JS_ToInt32(ctx, &flush, argv[flush_arg]) < 0) {
            return JS_EXCEPTION;
        }
    }

    TJSZlibStream* stream = JS_GetOpaque2(ctx, this_val, tjs_deflate_class_id);
    if (!stream) return JS_EXCEPTION;
    if (stream->finished) return JS_ThrowTypeError(ctx, "Deflate stream already finished");

    /* The data argument is optional for finish(). */
    if (!is_flush_method && argc >= 1 && !JS_IsUndefined(argv[0])) {
        data = JS_GetAnyBuffer(ctx, &data_len, argv[0]);
        if (!data) {
            return JS_EXCEPTION;
        }
    }
    if (data_len > UINT_MAX) return JS_ThrowRangeError(ctx, "Deflate input too large");
    
    /* Allocate output buffer */
    size_t out_size = data_len ? deflateBound(&stream->strm, data_len) : 65536;
    if (out_size > UINT_MAX || out_size < data_len) return JS_ThrowRangeError(ctx, "Deflated output too large");
    if (out_size < 1024) out_size = 1024;
    
    uint8_t* out = js_malloc(ctx, out_size);
    if (!out) {
        return JS_EXCEPTION;
    }
    
    stream->strm.next_in = (Bytef*)(data ? data : (const uint8_t*)"");
    stream->strm.avail_in = (uInt)data_len;
    
    int ret;
    size_t produced = 0;
    while (1) {
        stream->strm.next_out = out + produced;
        stream->strm.avail_out = (uInt)(out_size - produced);

        ret = deflate(&stream->strm, flush);

        if (ret != Z_OK && ret != Z_STREAM_END && ret != Z_BUF_ERROR) {
            tjs_zlib_detach(&stream->strm);
            js_free(ctx, out);
            return tjs_throw_plain_error(ctx, "Deflate failed");
        }

        produced = out_size - stream->strm.avail_out;

        if (ret == Z_STREAM_END) {
            stream->finished = true;
            break;
        }

        if (stream->strm.avail_out != 0) {
            break;
        }

        if (out_size > UINT_MAX / 2) {
            tjs_zlib_detach(&stream->strm);
            js_free(ctx, out);
            return JS_ThrowRangeError(ctx, "Deflated output too large");
        }
        size_t new_size = out_size * 2;
        uint8_t* new_out = js_realloc(ctx, out, new_size);
        if (!new_out) {
            tjs_zlib_detach(&stream->strm);
            js_free(ctx, out);
            return JS_EXCEPTION;
        }
        out = new_out;
        out_size = new_size;
    }
    /* The stream must not keep pointers into `out` (freed below) or into the
     * caller's JS buffer: deflateParams() may run deflate() again later. */
    tjs_zlib_detach(&stream->strm);

    return tjs_zlib_output(ctx, out, produced);
}

static JSValue tjs_zlib_reset(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv, int decompress) {
    JSClassID class_id = decompress ? tjs_inflate_class_id : tjs_deflate_class_id;
    TJSZlibStream* stream = JS_GetOpaque2(ctx, this_val, class_id);
    if (!stream) return JS_EXCEPTION;
    int status = decompress ? inflateReset2(&stream->strm, stream->window_bits) : deflateReset(&stream->strm);
    if (status == Z_OK) status = tjs_zlib_preset(stream, decompress);
    if (status == Z_MEM_ERROR) return JS_ThrowOutOfMemory(ctx);
    if (status != Z_OK) return tjs_zlib_error(ctx, status, "Z_STREAM_ERROR", "Zlib reset failed");
    stream->finished = false;
    return JS_UNDEFINED;
}

/* Deflate.params() - change compression parameters */
static JSValue tjs_deflate_params(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv) {
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "params() requires 2 arguments: level and strategy");
    }
    
    int level, strategy;
    if (JS_ToInt32(ctx, &level, argv[0]) < 0) {
        return JS_EXCEPTION;
    }
    if (JS_ToInt32(ctx, &strategy, argv[1]) < 0) {
        return JS_EXCEPTION;
    }
    TJSZlibStream* stream = JS_GetOpaque2(ctx, this_val, tjs_deflate_class_id);
    if (!stream) return JS_EXCEPTION;

    /* deflateParams may emit Z_BLOCK needing output room; retry Z_BUF_ERROR. */
    size_t out_size = 1024;
    size_t produced = 0;
    uint8_t* out = js_malloc(ctx, out_size);
    if (!out) {
        return JS_EXCEPTION;
    }

    int ret;
    while (1) {
        stream->strm.next_in = (Bytef*)"";
        stream->strm.avail_in = 0;
        stream->strm.next_out = out + produced;
        stream->strm.avail_out = (uInt)(out_size - produced);

        ret = deflateParams(&stream->strm, level, strategy);
        produced = out_size - stream->strm.avail_out;

        if (ret == Z_OK) {
            break;
        }
        if (ret != Z_BUF_ERROR || stream->strm.avail_out != 0 || out_size > UINT_MAX / 2) {
            break;
        }
        uint8_t* new_out = js_realloc(ctx, out, out_size * 2);
        if (!new_out) {
            tjs_zlib_detach(&stream->strm);
            js_free(ctx, out);
            return JS_EXCEPTION;
        }
        out = new_out;
        out_size *= 2;
    }
    tjs_zlib_detach(&stream->strm);

    if (ret != Z_OK) {
        js_free(ctx, out);
        return tjs_throw_plain_error(ctx, "Failed to change deflate parameters");
    }

    return tjs_zlib_output(ctx, out, produced);
}

static JSValue tjs_zlib_total(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv, int magic) {
    JSClassID class_id = magic & STREAM_INFLATE ? tjs_inflate_class_id : tjs_deflate_class_id;
    TJSZlibStream* stream = JS_GetOpaque2(ctx, this_val, class_id);
    if (!stream) return JS_EXCEPTION;
    return JS_NewInt64(ctx, magic & 1 ? stream->strm.total_out : stream->strm.total_in);
}

static const JSCFunctionListEntry tjs_deflate_proto_funcs[] = {
    JS_CFUNC_MAGIC_DEF("deflate", 2, tjs_deflate_process, Z_NO_FLUSH),
    JS_CFUNC_MAGIC_DEF("flush", 1, tjs_deflate_process, Z_SYNC_FLUSH),
    JS_CFUNC_MAGIC_DEF("finish", 1, tjs_deflate_process, Z_FINISH),
    JS_CFUNC_MAGIC_DEF("reset", 0, tjs_zlib_reset, 0),
    JS_CFUNC_DEF("close", 0, tjs_zlib_close),
    JS_CFUNC_DEF("params", 2, tjs_deflate_params),
    JS_CFUNC_MAGIC_DEF("getTotalIn", 0, tjs_zlib_total, 0),
    JS_CFUNC_MAGIC_DEF("getTotalOut", 0, tjs_zlib_total, 1),
};

/* Inflate.inflate() - process data */
static JSValue tjs_inflate_process(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv, int magic) {
    if (argc < 1 && magic == Z_NO_FLUSH) {
        return JS_ThrowTypeError(ctx, "inflate() requires 1 argument: data");
    }

    int flush = magic;
    if (magic == Z_NO_FLUSH && argc >= 2 && !JS_IsUndefined(argv[1]) && JS_ToInt32(ctx, &flush, argv[1]) < 0) {
        return JS_EXCEPTION;
    }

    TJSZlibStream* stream = JS_GetOpaque2(ctx, this_val, tjs_inflate_class_id);
    if (!stream) return JS_EXCEPTION;
    if (stream->finished) return JS_ThrowTypeError(ctx, "Inflate stream already finished");
    size_t data_len = 0;
    const uint8_t* data = NULL;
    if (magic == Z_NO_FLUSH && argc >= 1 && !JS_IsUndefined(argv[0])) {
        data = JS_GetAnyBuffer(ctx, &data_len, argv[0]);
        if (!data) {
            return JS_EXCEPTION;
        }
    }
    
    if (data_len > UINT_MAX) return JS_ThrowRangeError(ctx, "Inflate input too large");
    const size_t limit = 256U * 1024U * 1024U;
    size_t capacity = data_len > limit / 4 ? limit : data_len * 4;
    if (capacity < 4096) capacity = 4096;
    uint8_t* output = js_malloc(ctx, capacity);
    if (!output) return JS_EXCEPTION;

    z_stream* state = &stream->strm;
    state->next_in = (Bytef*)data;
    state->avail_in = (uInt)data_len;
    state->next_out = output;
    state->avail_out = (uInt)capacity;
    int status;
    while (true) {
        uLong total_in = state->total_in;
        uInt available = state->avail_in;
        status = inflate(state, flush);
        if (status == Z_NEED_DICT) {
            state->total_in = total_in + (available - state->avail_in);
            if (!stream->dictionary_len) break;
            status = inflateSetDictionary(state, stream->dictionary, stream->dictionary_len);
            if (status == Z_DATA_ERROR) status = Z_NEED_DICT;
            if (status != Z_OK) break;
            status = inflate(state, flush);
        }
        if (status != Z_OK && status != Z_BUF_ERROR) break;
        if (state->avail_out != 0) break;
        if (capacity == limit) {
            tjs_zlib_detach(state);
            js_free(ctx, output);
            return JS_ThrowRangeError(ctx, "Decompressed output exceeds maximum size (256MB)");
        }
        size_t next = capacity > limit / 2 ? limit : capacity * 2;
        uint8_t* grown = js_realloc(ctx, output, next);
        if (!grown) {
            tjs_zlib_detach(state);
            js_free(ctx, output);
            return JS_EXCEPTION;
        }
        output = grown;
        state->next_out = output + capacity;
        state->avail_out = (uInt)(next - capacity);
        capacity = next;
    }

    size_t produced = capacity - state->avail_out;
    tjs_zlib_detach(state);
    if (status == Z_STREAM_END) {
        stream->finished = true;
    } else if (flush == Z_FINISH || (status != Z_OK && status != Z_BUF_ERROR)) {
        js_free(ctx, output);
        if (status == Z_NEED_DICT) {
            return tjs_zlib_error(ctx, status, "Z_NEED_DICT", stream->dictionary_len ? "Bad dictionary" : "Missing dictionary");
        }
        if (status == Z_MEM_ERROR) return JS_ThrowOutOfMemory(ctx);
        if (status == Z_STREAM_ERROR) return tjs_zlib_error(ctx, status, "Z_STREAM_ERROR", "Inflate failed");
        return JS_ThrowTypeError(ctx, "Inflate failed: %s", state->msg ? state->msg : "zlib error");
    }
    return tjs_zlib_output(ctx, output, produced);
}

static JSValue tjs_inflate_finished(JSContext* ctx, JSValue this_val) {
    TJSZlibStream* stream = JS_GetOpaque2(ctx, this_val, tjs_inflate_class_id);
    if (!stream) {
        return JS_EXCEPTION;
    }
    return JS_NewBool(ctx, stream->finished);
}

static const JSCFunctionListEntry tjs_inflate_proto_funcs[] = {
    JS_CFUNC_MAGIC_DEF("inflate", 2, tjs_inflate_process, Z_NO_FLUSH),
    JS_CFUNC_MAGIC_DEF("flush", 0, tjs_inflate_process, Z_SYNC_FLUSH),
    JS_CFUNC_MAGIC_DEF("finish", 0, tjs_inflate_process, Z_FINISH),
    JS_CFUNC_MAGIC_DEF("reset", 0, tjs_zlib_reset, STREAM_INFLATE),
    JS_CFUNC_DEF("close", 0, tjs_zlib_close),
    JS_CFUNC_MAGIC_DEF("getTotalIn", 0, tjs_zlib_total, STREAM_INFLATE),
    JS_CFUNC_MAGIC_DEF("getTotalOut", 0, tjs_zlib_total, STREAM_INFLATE | 1),
    JS_CGETSET_DEF("finished", tjs_inflate_finished, NULL),
};

/* Module function list */
static const JSCFunctionListEntry tjs_zlib_funcs[] = {
    /* One-shot compression */
    JS_CFUNC_MAGIC_DEF("deflate", 4, tjs_zlib_compress, METHOD_DEFLATE),
    JS_CFUNC_MAGIC_DEF("gzip", 4, tjs_zlib_compress, METHOD_GZIP),
    JS_CFUNC_MAGIC_DEF("deflateRaw", 4, tjs_zlib_compress, METHOD_RAW_DEFLATE),
    
    /* One-shot decompression */
    JS_CFUNC_MAGIC_DEF("inflate", 1, tjs_zlib_decompress, METHOD_DEFLATE),
    JS_CFUNC_MAGIC_DEF("gunzip", 1, tjs_zlib_decompress, METHOD_GZIP),
    JS_CFUNC_MAGIC_DEF("inflateRaw", 1, tjs_zlib_decompress, METHOD_RAW_DEFLATE),
    JS_CFUNC_MAGIC_DEF("unzip", 1, tjs_zlib_decompress, METHOD_UNZIP),

    /* Checksums */
    JS_CFUNC_DEF("crc32", 2, tjs_zlib_crc32),
    JS_CFUNC_DEF("adler32", 2, tjs_zlib_adler32),
    
    /* Constants */
    JS_PROP_INT32_DEF("NO_COMPRESSION", Z_NO_COMPRESSION, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("BEST_SPEED", Z_BEST_SPEED, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("BEST_COMPRESSION", Z_BEST_COMPRESSION, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("DEFAULT_COMPRESSION", Z_DEFAULT_COMPRESSION, JS_PROP_CONFIGURABLE),
    
    JS_PROP_INT32_DEF("FILTERED", Z_FILTERED, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("HUFFMAN_ONLY", Z_HUFFMAN_ONLY, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("RLE", Z_RLE, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("FIXED", Z_FIXED, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("DEFAULT_STRATEGY", Z_DEFAULT_STRATEGY, JS_PROP_CONFIGURABLE),
    
    JS_PROP_INT32_DEF("NO_FLUSH", Z_NO_FLUSH, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("PARTIAL_FLUSH", Z_PARTIAL_FLUSH, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("SYNC_FLUSH", Z_SYNC_FLUSH, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("FULL_FLUSH", Z_FULL_FLUSH, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("FINISH", Z_FINISH, JS_PROP_CONFIGURABLE),
    JS_PROP_INT32_DEF("BLOCK", Z_BLOCK, JS_PROP_CONFIGURABLE),
};

static JSValue tjs_zlib_new_constructor(JSContext* ctx, const char* name, int length,
                                        JSCFunctionMagic* constructor, int magic,
                                        JSValueConst proto, JSValueConst parent) {
    JSValue ctor = JS_NewCFunctionMagic(ctx, constructor, name, length,
                                        JS_CFUNC_constructor_magic, magic);
    if (JS_IsException(ctor)) {
        return ctor;
    }
    if (JS_SetConstructor(ctx, ctor, proto) < 0 ||
        (!JS_IsUndefined(parent) && JS_SetPrototype(ctx, ctor, parent) < 0)) {
        JS_FreeValue(ctx, ctor);
        return JS_EXCEPTION;
    }
    return ctor;
}

static int tjs_zlib_export_subclass(JSContext* ctx, JSValueConst ns,
                                    const char* name, int length,
                                    JSCFunctionMagic* constructor, int magic,
                                    JSValueConst parent_proto, JSValueConst parent_ctor) {
    JSValue proto = JS_NewObjectProto(ctx, parent_proto);
    if (JS_IsException(proto)) {
        return -1;
    }
    JSValue ctor = tjs_zlib_new_constructor(ctx, name, length, constructor, magic,
                                            proto, parent_ctor);
    JS_FreeValue(ctx, proto);
    if (JS_IsException(ctor)) {
        return -1;
    }
    return JS_DefinePropertyValueStr(ctx, ns, name, ctor, JS_PROP_C_W_E);
}

void tjs__mod_zlib_init(JSContext* ctx, JSValue ns) {
    JSRuntime *rt = JS_GetRuntime(ctx);

    /* Initialize Deflate class */
    if (JS_NewClassID(rt, &tjs_deflate_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate Deflate class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_deflate_class_id) &&
        JS_NewClass(rt, tjs_deflate_class_id, &tjs_deflate_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register Deflate class");
        return;
    }
    JSValue deflate_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, deflate_proto, tjs_deflate_proto_funcs, countof(tjs_deflate_proto_funcs));
    JS_SetClassProto(ctx, tjs_deflate_class_id, JS_DupValue(ctx, deflate_proto));

    JSValue deflate_ctor = tjs_zlib_new_constructor(
        ctx, "Deflate", 5, tjs_zlib_constructor, METHOD_DEFLATE,
        deflate_proto, JS_UNDEFINED);
    if (JS_IsException(deflate_ctor)) {
        JS_FreeValue(ctx, deflate_proto);
        return;
    }
    if (JS_DefinePropertyValueStr(ctx, ns, "Deflate", JS_DupValue(ctx, deflate_ctor), JS_PROP_C_W_E) < 0 ||
        tjs_zlib_export_subclass(ctx, ns, "Gzip", 5, tjs_zlib_constructor,
                                 METHOD_GZIP, deflate_proto, deflate_ctor) < 0 ||
        tjs_zlib_export_subclass(ctx, ns, "DeflateRaw", 5, tjs_zlib_constructor,
                                 METHOD_RAW_DEFLATE, deflate_proto, deflate_ctor) < 0) {
        JS_FreeValue(ctx, deflate_ctor);
        JS_FreeValue(ctx, deflate_proto);
        return;
    }
    JS_FreeValue(ctx, deflate_ctor);
    JS_FreeValue(ctx, deflate_proto);
    
    /* Initialize Inflate class */
    if (JS_NewClassID(rt, &tjs_inflate_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate Inflate class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_inflate_class_id) &&
        JS_NewClass(rt, tjs_inflate_class_id, &tjs_inflate_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register Inflate class");
        return;
    }
    JSValue inflate_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, inflate_proto, tjs_inflate_proto_funcs, countof(tjs_inflate_proto_funcs));
    JS_SetClassProto(ctx, tjs_inflate_class_id, JS_DupValue(ctx, inflate_proto));

    JSValue inflate_ctor = tjs_zlib_new_constructor(
        ctx, "Inflate", 2, tjs_zlib_constructor, STREAM_INFLATE | METHOD_DEFLATE,
        inflate_proto, JS_UNDEFINED);
    if (JS_IsException(inflate_ctor)) {
        JS_FreeValue(ctx, inflate_proto);
        return;
    }
    if (JS_DefinePropertyValueStr(ctx, ns, "Inflate", JS_DupValue(ctx, inflate_ctor), JS_PROP_C_W_E) < 0 ||
        tjs_zlib_export_subclass(ctx, ns, "Gunzip", 2, tjs_zlib_constructor,
                                 STREAM_INFLATE | METHOD_GZIP, inflate_proto, inflate_ctor) < 0 ||
        tjs_zlib_export_subclass(ctx, ns, "InflateRaw", 2, tjs_zlib_constructor,
                                 STREAM_INFLATE | METHOD_RAW_DEFLATE, inflate_proto, inflate_ctor) < 0 ||
        tjs_zlib_export_subclass(ctx, ns, "Unzip", 2, tjs_zlib_constructor,
                                 STREAM_INFLATE | METHOD_UNZIP, inflate_proto, inflate_ctor) < 0) {
        JS_FreeValue(ctx, inflate_ctor);
        JS_FreeValue(ctx, inflate_proto);
        return;
    }
    JS_FreeValue(ctx, inflate_ctor);
    JS_FreeValue(ctx, inflate_proto);
    
    /* Set zlib functions and constants */
    JS_SetPropertyFunctionList(ctx, ns, tjs_zlib_funcs, countof(tjs_zlib_funcs));
}
