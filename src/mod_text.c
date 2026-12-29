/*
 * circu.js
 *
 * Copyright (c) 2025-2026 iz <himzlh@163.com>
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
#include <iconv.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <zlib.h>

#ifdef _WIN32
#include <ctype.h>
/* Windows doesn't have strings.h, use _stricmp instead of strcasecmp */
#define strcasecmp _stricmp
#else
#include <strings.h>
#endif

#include "private.h"
#include "tjs.h"

/* ===== Tunables ===== */
#define INITIAL_BUFFER_SIZE 1024
/* Headroom kept before each iconv() call; must be >= 4 so one multi-byte code
 * unit always fits and a no-progress E2BIG cannot livelock. */
#define MIN_OUT_HEADROOM    64
/* Max bytes held back for an incomplete sequence while streaming; 8 covers
 * every encoding iconv supports (UTF-32 = 4), with slack. */
#define MAX_PENDING_BUFFER  16

/* UTF-8 encoding of U+FFFD REPLACEMENT CHARACTER. */
static const uint8_t kUtf8Replacement[3] = { 0xEF, 0xBF, 0xBD };

/* ===== Instance state ===== */

/* TextDecoder instance state; https://encoding.spec.whatwg.org/#textdecoder */
typedef struct {
    iconv_t cd;                          /* iconv conversion descriptor      */
    char *encoding;                      /* normalized encoding name         */
    bool fatal;                          /* throw on encoding errors         */
    bool ignore_bom;                     /* skip BOM detection               */
    bool bom_seen;                       /* BOM already handled this stream  */
    uint8_t pending[MAX_PENDING_BUFFER]; /* buffered incomplete sequence     */
    size_t pending_len;
} decoder_t;

/* TextEncoder instance state; https://encoding.spec.whatwg.org/#textencoder */
typedef enum {
    ENCODE_ICONV,
    ENCODE_ICONV_GBK,
    ENCODE_UTF8,
    ENCODE_ASCII,
    ENCODE_GBK,
} encoder_kind_t;

typedef struct {
    iconv_t cd;
    encoder_kind_t kind;
} encoder_t;

/* Class IDs for QuickJS finalizers */
static JSClassID tjs_text_decoder_class_id;
static JSClassID tjs_text_encoder_class_id;

/* ===== Growable output buffer ===== */
typedef struct {
    char *buf;
    size_t size; /* allocated capacity   */
    size_t len;  /* bytes used           */
} growbuf_t;

/* Ensure at least `extra` free bytes are available. Returns 0 on success,
 * -1 on allocation failure (no exception thrown here; caller decides). */
static int gb_ensure(JSContext *ctx, growbuf_t *gb, size_t extra) {
    if (extra > SIZE_MAX - gb->len)
        return -1;
    if (gb->buf && extra <= gb->size - gb->len)
        return 0;
    size_t need = gb->len + extra;
    size_t new_size = gb->size ? gb->size : INITIAL_BUFFER_SIZE;
    while (new_size < need) {
        size_t grown = new_size + (new_size >> 1); /* *1.5 */
        if (grown <= new_size) {                    /* overflow / no growth */
            new_size = need;
            break;
        }
        new_size = grown;
    }

    char *nb = js_realloc(ctx, gb->buf, new_size);
    if (!nb)
        return -1;
    gb->buf = nb;
    gb->size = new_size;
    return 0;
}

static void gb_free(JSContext *ctx, growbuf_t *gb) {
    if (gb->buf) {
        js_free(ctx, gb->buf);
        gb->buf = NULL;
    }
    gb->size = gb->len = 0;
}

static inline int gb_put(JSContext *ctx, growbuf_t *gb, const uint8_t *src, size_t n) {
    if (gb_ensure(ctx, gb, n) < 0)
        return -1;
    memcpy(gb->buf + gb->len, src, n);
    gb->len += n;
    return 0;
}

/* ===== Utility Functions ===== */

/* BOM byte sequence for an encoding into out[0..3]; comparing the assembled
 * input recognizes a BOM split across streamed chunks. */
static size_t bom_bytes(const char *encoding, uint8_t out[4]) {
    if (strcasecmp(encoding, "UTF-8") == 0) {
        out[0] = 0xEF; out[1] = 0xBB; out[2] = 0xBF;
        return 3;
    } else if (strcasecmp(encoding, "UTF-16BE") == 0) {
        out[0] = 0xFE; out[1] = 0xFF;
        return 2;
    } else if (strcasecmp(encoding, "UTF-16LE") == 0) {
        out[0] = 0xFF; out[1] = 0xFE;
        return 2;
    } else if (strcasecmp(encoding, "UTF-32BE") == 0) {
        out[0] = 0x00; out[1] = 0x00; out[2] = 0xFE; out[3] = 0xFF;
        return 4;
    } else if (strcasecmp(encoding, "UTF-32LE") == 0) {
        out[0] = 0xFF; out[1] = 0xFE; out[2] = 0x00; out[3] = 0x00;
        return 4;
    }
    return 0;
}

/* Returns a static literal or the input pointer; js_strdup it to own a copy. */
static const char *normalize_encoding_name(const char *enc) {
    if (!enc || enc[0] == '\0')
        return "UTF-8";
    if (strcasecmp(enc, "utf8") == 0 || strcasecmp(enc, "utf-8") == 0 ||
        strcasecmp(enc, "unicode-1-1-utf-8") == 0)
        return "UTF-8";
    if (strcasecmp(enc, "utf-16") == 0 || strcasecmp(enc, "utf16") == 0 ||
        strcasecmp(enc, "utf-16le") == 0)
        return "UTF-16LE";
    if (strcasecmp(enc, "utf-16be") == 0)
        return "UTF-16BE";
    if (strcasecmp(enc, "utf-32") == 0 || strcasecmp(enc, "utf32") == 0 ||
        strcasecmp(enc, "utf-32le") == 0)
        return "UTF-32LE";
    if (strcasecmp(enc, "utf-32be") == 0)
        return "UTF-32BE";
    if (strcasecmp(enc, "latin1") == 0 || strcasecmp(enc, "iso-8859-1") == 0 ||
        strcasecmp(enc, "l1") == 0)
        return "ISO-8859-1";
    if (strcasecmp(enc, "us-ascii") == 0 || strcasecmp(enc, "ascii") == 0)
        return "ASCII";
    if (strcasecmp(enc, "gbk") == 0 || strcasecmp(enc, "x-gbk") == 0)
        return "GBK";
    if (strcasecmp(enc, "cp936") == 0 || strcasecmp(enc, "ms936") == 0 ||
        strcasecmp(enc, "windows-936") == 0)
        return "CP936";
    return enc;
}

static bool encoding_is_gbk(const char *enc) {
    return enc && (strcasecmp(enc, "GBK") == 0 || strcasecmp(enc, "CP936") == 0);
}

static bool encoding_is_cp936(const char *enc) {
    return enc && strcasecmp(enc, "CP936") == 0;
}

static iconv_t open_iconv(const char *to, const char *from) {
    iconv_t cd = iconv_open(to, from);
    if (cd == (iconv_t)-1 && encoding_is_cp936(from) && errno == EINVAL)
        cd = iconv_open(to, "GBK");
    return cd;
}

/* EILSEQ resync width of a *source* encoding: splitting a UTF-16/32 unit
 * misaligns the rest, so only fixed-width families widen; unknown stays 1. */
static size_t encoding_unit_width(const char *enc) {
    if (!enc)
        return 1;
    if (strcasecmp(enc, "UTF-16LE") == 0 || strcasecmp(enc, "UTF-16BE") == 0 ||
        strcasecmp(enc, "UTF-16") == 0 || strcasecmp(enc, "UCS-2") == 0 ||
        strcasecmp(enc, "UCS-2LE") == 0 || strcasecmp(enc, "UCS-2BE") == 0)
        return 2;
    if (strcasecmp(enc, "UTF-32LE") == 0 || strcasecmp(enc, "UTF-32BE") == 0 ||
        strcasecmp(enc, "UTF-32") == 0 || strcasecmp(enc, "UCS-4") == 0 ||
        strcasecmp(enc, "UCS-4LE") == 0 || strcasecmp(enc, "UCS-4BE") == 0)
        return 4;
    return 1;
}

static bool encoding_is_utf8(const char *enc) {
    return enc && strcasecmp(enc, "UTF-8") == 0;
}

/* Returns 0 for a well-formed scalar; *width is its byte count, or the
 * maximal valid prefix (WHATWG "maximal subpart") for EILSEQ/EINVAL. */
static int utf8_failure_kind(const uint8_t *p, size_t len, size_t *width) {
    const uint8_t lead = p[0];
    size_t need;
    if (lead < 0x80) {
        if (width)
            *width = 1;
        return 0;
    }
    if (lead >= 0xC2 && lead <= 0xDF)
        need = 2;
    else if (lead >= 0xE0 && lead <= 0xEF)
        need = 3;
    else if (lead >= 0xF0 && lead <= 0xF4)
        need = 4;
    else {
        if (width)
            *width = 1;
        return EILSEQ;
    }

    size_t available = len < need ? len : need;
    size_t valid = 1;
    for (size_t i = 1; i < available; i++) {
        uint8_t lo = 0x80, hi = 0xBF;
        if (i == 1) {
            if (lead == 0xE0) lo = 0xA0;
            else if (lead == 0xED) hi = 0x9F;
            else if (lead == 0xF0) lo = 0x90;
            else if (lead == 0xF4) hi = 0x8F;
        }
        if (p[i] < lo || p[i] > hi)
            break;
        valid++;
    }
    if (valid < available) {
        if (width)
            *width = valid;
        return EILSEQ;
    }
    if (len < need) {
        if (width)
            *width = valid;
        return EINVAL;
    }
    if (width)
        *width = need;
    return 0;
}

/* UTF-16 code units in the first n bytes, for encodeInto()'s WHATWG `read`. */
static size_t utf8_prefix_utf16_units(const char *s, size_t n) {
    size_t units = 0, i = 0;
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        size_t adv;
        if (c < 0x80)            adv = 1;
        else if ((c >> 5) == 0x6)  adv = 2;
        else if ((c >> 4) == 0xE)  adv = 3;
        else if ((c >> 3) == 0x1E) adv = 4;
        else                       adv = 1; /* stray byte: treat as 1 */
        if (i + adv > n)
            break;
        units += (adv == 4) ? 2 : 1; /* supplementary plane -> surrogate pair */
        i += adv;
    }
    return units;
}

/* Core driver: E2BIG grows gb; EILSEQ throws (fatal) or emits one replacement
 * and resyncs by a source code unit; EINVAL reports *trailing_out. */
static int iconv_drive(JSContext *ctx, iconv_t cd,
                       const char *inbuf, size_t inlen,
                       bool fatal, bool to_utf8, bool source_is_utf8, size_t unit,
                       bool whole_surrogate,
                       growbuf_t *gb, size_t *trailing_out) {
    char *inptr = (char *)inbuf;
    size_t inleft = inlen;
    if (trailing_out)
        *trailing_out = 0;
    while (inleft > 0) {
        if (gb_ensure(ctx, gb, MIN_OUT_HEADROOM) < 0) {
            JS_ThrowOutOfMemory(ctx);
            return -1;
        }

        char *outptr = gb->buf + gb->len;
        size_t outleft = gb->size - gb->len;
        errno = 0;
        size_t ret = iconv(cd, &inptr, &inleft, &outptr, &outleft);
        int e = errno;
        gb->len = gb->size - outleft; /* commit whatever iconv produced */

#ifdef _WIN32
        /* Some libiconv builds keep errno in another CRT, so e == 0 means
         * retry below headroom or classify the UTF-8 input ourselves. */
        if (ret == (size_t)-1 && e == 0) {
            if (outleft < MIN_OUT_HEADROOM) {
                e = E2BIG;
            } else if (source_is_utf8 && inleft > 0) {
                e = utf8_failure_kind((const uint8_t *)inptr, inleft, NULL);
                if (e == 0)
                    e = EILSEQ;
            }
        }
#endif

        if (ret != (size_t)-1)
            break; /* all input consumed */

        /* GNU libiconv reports EINVAL for a prefix whose next byte is already
         * an invalid continuation; treat that as EILSEQ to resync now. */
        if (e == EINVAL && source_is_utf8 && inleft > 0 &&
            utf8_failure_kind((const uint8_t *)inptr, inleft, NULL) == EILSEQ)
            e = EILSEQ;

        if (e == E2BIG) {
            /* Output full: force real growth before retrying. */
            if (gb_ensure(ctx, gb, gb->size ? gb->size : INITIAL_BUFFER_SIZE) < 0) {
                JS_ThrowOutOfMemory(ctx);
                return -1;
            }
            continue;
        }
        if (e == EINVAL) {
            if (trailing_out)
                *trailing_out = inleft;
            return 0; /* incomplete trailing sequence: defer to caller */
        }
        if (e == EILSEQ) {
            if (fatal) {
                JS_ThrowTypeError(ctx, "The encoded data was not valid");
                return -1;
            }
            /* Skip a whole source code unit; a single byte would misalign a
             * UTF-16/32 stream. unit >= 1 and inleft > 0 guarantee progress. */
            size_t skip = (inleft < unit) ? inleft : unit;
            if (source_is_utf8) {
                const uint8_t *ip = (const uint8_t *)inptr;
                size_t utf8_width = 0;
                int kind = utf8_failure_kind(ip, inleft, &utf8_width);
                if (kind == EILSEQ || (kind == 0 && !to_utf8))
                    skip = utf8_width;
                if (whole_surrogate && inleft >= 3 && ip[0] == 0xED &&
                    ip[1] >= 0xA0 && ip[1] <= 0xBF && (ip[2] & 0xC0) == 0x80)
                    skip = 3; /* lone surrogate: one replacement, not three */
            }
            inptr += skip;
            inleft -= skip;
            if (to_utf8) {
                if (gb_put(ctx, gb, kUtf8Replacement, sizeof kUtf8Replacement) < 0) {
                    JS_ThrowOutOfMemory(ctx);
                    return -1;
                }
            } else {
                static const uint8_t q = (uint8_t)'?';
                if (gb_put(ctx, gb, &q, 1) < 0) {
                    JS_ThrowOutOfMemory(ctx);
                    return -1;
                }
            }
            continue;
        }
        /* Unexpected errno (e.g. EBADF): surface a clear error. */
        JS_ThrowTypeError(ctx, "Encoding conversion error: %s", strerror(e));
        return -1;
    }
    return 0;
}

/* ===== TextDecoder ===== */
static void tjs_text_decoder_finalizer(JSRuntime *rt, JSValue val) {
    decoder_t *dec = JS_GetOpaque(val, tjs_text_decoder_class_id);
    if (!dec)
        return;
    if (dec->cd != (iconv_t)-1)
        iconv_close(dec->cd);
    if (dec->encoding)
        js_free_rt(rt, dec->encoding);
    js_free_rt(rt, dec);
}

static JSClassDef tjs_text_decoder_class = {
    "TextDecoder",
    .finalizer = tjs_text_decoder_finalizer,
};

static JSValue tjs_text_decoder_constructor(JSContext *ctx, JSValueConst new_target,
                                            int argc, JSValueConst *argv) {
    JSValue obj = JS_NewObjectClass(ctx, tjs_text_decoder_class_id);
    if (JS_IsException(obj))
        return obj;

    decoder_t *dec = js_mallocz(ctx, sizeof(*dec));
    if (!dec) {
        JS_FreeValue(ctx, obj);
        return JS_ThrowOutOfMemory(ctx);
    }
    dec->cd = (iconv_t)-1;

    /* Read the encoding label (defaults to "utf-8"). */
    if (argc > 0 && !JS_IsUndefined(argv[0])) {
        const char *label = JS_ToCString(ctx, argv[0]);
        if (!label)
            goto fail;
        dec->encoding = js_strdup(ctx, normalize_encoding_name(label));
        JS_FreeCString(ctx, label);
    } else {
        dec->encoding = js_strdup(ctx, "UTF-8");
    }
    if (!dec->encoding) {
        JS_ThrowOutOfMemory(ctx);
        goto fail;
    }

    /* Options: { fatal, ignoreBOM }. Read these (which may invoke getters)
     * before touching any raw buffers elsewhere. */
    if (argc > 1 && JS_IsObject(argv[1])) {
        JSValue v;
        v = JS_GetPropertyStr(ctx, argv[1], "fatal");
        if (JS_IsException(v))
            goto fail;
        dec->fatal = JS_ToBool(ctx, v);
        JS_FreeValue(ctx, v);

        v = JS_GetPropertyStr(ctx, argv[1], "ignoreBOM");
        if (JS_IsException(v))
            goto fail;
        dec->ignore_bom = JS_ToBool(ctx, v);
        JS_FreeValue(ctx, v);
    }

    dec->cd = open_iconv("UTF-8", dec->encoding);
    if (dec->cd == (iconv_t)-1) {
        JS_ThrowTypeError(ctx, "Unsupported encoding: %s", dec->encoding);
        goto fail;
    }

    JS_SetOpaque(obj, dec);
    return obj;

fail:
    /* Opaque was never set, so the finalizer will not run: clean up by hand. */
    if (dec->encoding)
        js_free(ctx, dec->encoding);
    js_free(ctx, dec);
    JS_FreeValue(ctx, obj);
    return JS_EXCEPTION;
}

/* Read the boolean `stream` option from an optional options object.
 * Returns 0 on success (sets *out), -1 with a pending exception. */
static int read_stream_option(JSContext *ctx, int argc, JSValueConst *argv, bool *out) {
    *out = false;
    if (argc > 1 && JS_IsObject(argv[1])) {
        JSValue v = JS_GetPropertyStr(ctx, argv[1], "stream");
        if (JS_IsException(v))
            return -1;
        *out = JS_ToBool(ctx, v);
        JS_FreeValue(ctx, v);
    }
    return 0;
}

static JSValue tjs_text_decoder_decode(JSContext *ctx, JSValueConst this_val,
                                       int argc, JSValueConst *argv) {
    decoder_t *dec = JS_GetOpaque2(ctx, this_val, tjs_text_decoder_class_id);
    if (!dec)
        return JS_EXCEPTION;

    /* Parse options (may run user getters) before taking any raw buffer. */
    bool stream;
    if (read_stream_option(ctx, argc, argv, &stream) < 0)
        return JS_EXCEPTION;

    /* Acquire input view (if any). After this point we make no calls that can
     * run JS or trigger GC relocation until we are done reading `inbuf`. */
    size_t inlen = 0;
    uint8_t *inbuf = NULL;
    if (argc > 0 && !JS_IsUndefined(argv[0]) && !JS_IsNull(argv[0])) {
        inbuf = JS_GetAnyBuffer(ctx, &inlen, argv[0]);
        if (!inbuf)
            return JS_ThrowTypeError(ctx, "Argument must be an ArrayBuffer or ArrayBufferView");
    }

    /* No input: end-of-stream / flush handling. */
    if (!inbuf || inlen == 0) {
        if (!stream) {
            bool had_pending = dec->pending_len > 0;
            dec->pending_len = 0;
            dec->bom_seen = false;
            iconv(dec->cd, NULL, NULL, NULL, NULL); /* reset shift state */
            if (had_pending && dec->fatal)
                return JS_ThrowTypeError(ctx, "Incomplete character sequence at end of stream");
            if (had_pending)
                return JS_NewStringLen(ctx, (const char *)kUtf8Replacement,
                                       sizeof kUtf8Replacement);
        }
        return JS_NewStringLen(ctx, "", 0);
    }

    /* Merge pending+new so split sequences/BOMs work; always copy into a
     * QJS-managed buffer as `inbuf` may alias WASM memory (memory.grow). */
    const char *conv_in;
    size_t conv_len = dec->pending_len + inlen;
    char *merged = js_malloc(ctx, conv_len ? conv_len : 1);
    if (!merged)
        return JS_ThrowOutOfMemory(ctx);
    if (dec->pending_len > 0) {
        memcpy(merged, dec->pending, dec->pending_len);
        memcpy(merged + dec->pending_len, inbuf, inlen);
        dec->pending_len = 0;
    } else {
        memcpy(merged, inbuf, inlen);
    }
    conv_in = merged;

    /* BOM handling, evaluated on the assembled bytes (so a BOM straddling a
     * chunk boundary is still recognized). Only at the very start of a stream. */
    if (!dec->ignore_bom && !dec->bom_seen) {
        uint8_t bom[4];
        size_t bomlen = bom_bytes(dec->encoding, bom);
        if (bomlen == 0) {
            dec->bom_seen = true;
        } else if (conv_len > 0) {
            size_t cmp = conv_len < bomlen ? conv_len : bomlen;
            if (memcmp(conv_in, bom, cmp) == 0) {
                if (conv_len >= bomlen) {
                    conv_in += bomlen;
                    conv_len -= bomlen;
                    dec->bom_seen = true;
                } else if (stream) {
                    /* Partial BOM prefix: hold the bytes until more arrive. */
                    memcpy(dec->pending, conv_in, conv_len);
                    dec->pending_len = conv_len;
                    if (merged)
                        js_free(ctx, merged);
                    return JS_NewStringLen(ctx, "", 0);
                }
                /* else: non-stream partial match -> treat as ordinary data. */
            } else {
                dec->bom_seen = true; /* definitively not a BOM */
            }
        }
    }

    /* For one-shot decoding, reset iconv shift state up front. */
    if (!stream)
        iconv(dec->cd, NULL, NULL, NULL, NULL);

    growbuf_t gb = {0};
    size_t trailing = 0;
    int rc = iconv_drive(ctx, dec->cd, conv_in, conv_len,
                         dec->fatal, /*to_utf8=*/true,
                         encoding_is_utf8(dec->encoding),
                         encoding_unit_width(dec->encoding),
                         /*whole_surrogate=*/false, &gb, &trailing);

    if (rc == 0 && trailing > 0) {
        /* Incomplete sequence at the end of input. */
        const char *tail = conv_in + (conv_len - trailing);
        if (stream && trailing <= MAX_PENDING_BUFFER) {
            memcpy(dec->pending, tail, trailing);
            dec->pending_len = trailing;
        } else if (dec->fatal) {
            gb_free(ctx, &gb);
            if (merged)
                js_free(ctx, merged);
            return JS_ThrowTypeError(ctx, "Incomplete character sequence");
        } else {
            /* One replacement char stands in for the dropped tail. */
            if (gb_put(ctx, &gb, kUtf8Replacement, sizeof kUtf8Replacement) < 0) {
                gb_free(ctx, &gb);
                if (merged)
                    js_free(ctx, merged);
                return JS_ThrowOutOfMemory(ctx);
            }
        }
    }

    if (merged)
        js_free(ctx, merged);

    if (rc != 0) {
        gb_free(ctx, &gb);
        return JS_EXCEPTION;
    }

    if (!stream) {
        dec->pending_len = 0;
        dec->bom_seen = false;
    }

    JSValue result = JS_NewStringLen(ctx, gb.buf ? gb.buf : "", gb.len);
    gb_free(ctx, &gb);
    return result;
}

static JSValue tjs_text_decoder_get_encoding(JSContext *ctx, JSValueConst this_val) {
    decoder_t *dec = JS_GetOpaque2(ctx, this_val, tjs_text_decoder_class_id);
    if (!dec)
        return JS_EXCEPTION;
    return JS_NewString(ctx, encoding_is_utf8(dec->encoding) ? "utf-8" : dec->encoding);
}

static JSValue tjs_text_decoder_get_fatal(JSContext *ctx, JSValueConst this_val) {
    decoder_t *dec = JS_GetOpaque2(ctx, this_val, tjs_text_decoder_class_id);
    if (!dec)
        return JS_EXCEPTION;
    return JS_NewBool(ctx, dec->fatal);
}

static JSValue tjs_text_decoder_get_ignore_bom(JSContext *ctx, JSValueConst this_val) {
    decoder_t *dec = JS_GetOpaque2(ctx, this_val, tjs_text_decoder_class_id);
    if (!dec)
        return JS_EXCEPTION;
    return JS_NewBool(ctx, dec->ignore_bom);
}

static const JSCFunctionListEntry tjs_text_decoder_proto_funcs[] = {
    JS_CFUNC_DEF("decode", 2, tjs_text_decoder_decode),
    JS_CGETSET_DEF("encoding", tjs_text_decoder_get_encoding, NULL),
    JS_CGETSET_DEF("fatal", tjs_text_decoder_get_fatal, NULL),
    JS_CGETSET_DEF("ignoreBOM", tjs_text_decoder_get_ignore_bom, NULL),
};

/* ===== TextEncoder ===== */
#define WHATWG_GBK_20240918_CRC32 0x48ff1189u

typedef struct {
    uint8_t lead;
    uint8_t trail;
} gbk_bytes_t;

static gbk_bytes_t gbk_output[UINT16_MAX + 1];
static uv_once_t gbk_once = UV_ONCE_INIT;
static bool gbk_ready;

static void init_gbk_output(void) {
    iconv_t decoder = iconv_open("UTF-16LE", "GBK");
    if (decoder == (iconv_t)-1)
        return;

    for (unsigned lead = 0x81; lead <= 0xfe; lead++) {
        uint8_t row[190 * 2], decoded[sizeof row];
        for (unsigned col = 0; col < 190; col++) {
            row[2 * col] = lead;
            row[2 * col + 1] = col + (col < 63 ? 0x40 : 0x41);
        }
        char *input = (char *)row, *output = (char *)decoded;
        size_t inleft = sizeof row, outleft = sizeof decoded;
        if (iconv(decoder, &input, &inleft, &output, &outleft) != 0 || inleft || outleft) {
            iconv_close(decoder);
            return;
        }
        for (size_t offset = 0; offset < sizeof row; offset += 2) {
            unsigned scalar = decoded[offset] | (decoded[offset + 1] << 8);
            if (!gbk_output[scalar].lead)
                gbk_output[scalar] = (gbk_bytes_t){lead, row[offset + 1]};
        }
    }
    iconv_close(decoder);

    static const struct {
        uint16_t scalar, legacy;
        gbk_bytes_t bytes;
    } aliases[] = {
        {0xfe10, 0xe78d, {0xa6, 0xd9}}, {0xfe12, 0xe78e, {0xa6, 0xda}},
        {0xfe11, 0xe78f, {0xa6, 0xdb}}, {0xfe13, 0xe790, {0xa6, 0xdc}},
        {0xfe14, 0xe791, {0xa6, 0xdd}}, {0xfe15, 0xe792, {0xa6, 0xde}},
        {0xfe16, 0xe793, {0xa6, 0xdf}}, {0xfe17, 0xe794, {0xa6, 0xec}},
        {0xfe18, 0xe795, {0xa6, 0xed}}, {0xfe19, 0xe796, {0xa6, 0xf3}},
        {0x9fb4, 0xe81e, {0xfe, 0x59}}, {0x9fb5, 0xe826, {0xfe, 0x61}},
        {0x9fb6, 0xe82b, {0xfe, 0x66}}, {0x9fb7, 0xe82c, {0xfe, 0x67}},
        {0x9fb8, 0xe832, {0xfe, 0x6d}}, {0x9fb9, 0xe843, {0xfe, 0x7e}},
        {0x9fba, 0xe854, {0xfe, 0x90}}, {0x9fbb, 0xe864, {0xfe, 0xa0}},
    };
    for (size_t index = 0; index < sizeof aliases / sizeof aliases[0]; index++) {
        gbk_output[aliases[index].scalar] = aliases[index].bytes;
        gbk_output[aliases[index].legacy] = aliases[index].bytes;
    }
    gbk_output[0x20ac] = (gbk_bytes_t){0, 0x80};
    gbk_output[0xe5e5] = gbk_output[0xe7c7] = (gbk_bytes_t){0, 0};
    gbk_output[0x1e3f] = (gbk_bytes_t){0xa8, 0xbc};
    gbk_ready = crc32(0, (const Bytef *)gbk_output, sizeof gbk_output) == WHATWG_GBK_20240918_CRC32;
}

static bool init_encoder(encoder_t *enc, const char *target, const char *source) {
    if (strcmp(target, "ASCII") == 0) {
        enc->kind = ENCODE_ASCII;
    } else {
        enc->cd = open_iconv(target, source ? source : "UTF-8");
        if (enc->cd != (iconv_t)-1) {
            enc->kind = encoding_is_utf8(target) ? ENCODE_UTF8
                : encoding_is_gbk(target) ? ENCODE_ICONV_GBK : ENCODE_ICONV;
            return true;
        }
        if (!encoding_is_gbk(target) || errno != EINVAL)
            return false;
        uv_once(&gbk_once, init_gbk_output);
        if (!gbk_ready)
            return false;
        enc->kind = ENCODE_GBK;
    }
    enc->cd = source ? open_iconv("UTF-8", source) : (iconv_t)-1;
    return !source || enc->cd != (iconv_t)-1;
}

static size_t encode_iconv_gbk_into(encoder_t *enc, const char *input, size_t length,
                                    uint8_t *output, size_t capacity, size_t *read_units,
                                    int *error_out) {
    char *cursor = (char *)input;
    size_t consumed = 0, written = 0;
    *error_out = 0;
    iconv(enc->cd, NULL, NULL, NULL, NULL);

    while (consumed < length) {
        size_t scalar_len;
        int source_error = utf8_failure_kind((const uint8_t *)cursor, length - consumed, &scalar_len);
        if (length - consumed >= 3 && (uint8_t)cursor[0] == 0xed &&
            (uint8_t)cursor[1] >= 0xa0 && (uint8_t)cursor[1] <= 0xbf &&
            ((uint8_t)cursor[2] & 0xc0) == 0x80) {
            source_error = EILSEQ;
            scalar_len = 3;
        }
        if (source_error == EINVAL)
            break;
        if (source_error == EILSEQ) {
            if (capacity - written < 1)
                break;
            output[written++] = '?';
            cursor += scalar_len;
            consumed += scalar_len;
            continue;
        }

        const uint8_t *next;
        utf8_decode_len((const uint8_t *)cursor, length - consumed, &next);
        scalar_len = next - (const uint8_t *)cursor;
        uint8_t encoded[MIN_OUT_HEADROOM];
        char *source = cursor, *destination = (char *)encoded;
        size_t source_left = scalar_len, destination_left = sizeof encoded;
        errno = 0;
        size_t result = iconv(enc->cd, &source, &source_left, &destination, &destination_left);
        int error = errno;
#ifdef _WIN32
        if (result == (size_t)-1 && error == 0)
            error = source_left ? EILSEQ : E2BIG;
#endif
        if (result == (size_t)-1 || source_left != 0) {
            if (error == EILSEQ) {
                if (capacity - written < 1)
                    break;
                output[written++] = '?';
                cursor += scalar_len;
                consumed += scalar_len;
                continue;
            }
            if (error != EINVAL) *error_out = error ? error : EIO;
            break;
        }

        size_t encoded_len = sizeof encoded - destination_left;
        if (capacity - written < encoded_len)
            break;
        memcpy(output + written, encoded, encoded_len);
        written += encoded_len;
        cursor += scalar_len;
        consumed += scalar_len;
    }

    if (read_units)
        *read_units = utf8_prefix_utf16_units(input, consumed);
    return written;
}

static size_t encode_builtin(encoder_kind_t kind, const char *input, size_t length,
                             uint8_t *output, size_t capacity, size_t *read_units) {
    const uint8_t *cursor = (const uint8_t *)input;
    size_t written = 0, units = 0;
    while (length && written < capacity) {
        const uint8_t *next;
        uint32_t scalar = utf8_decode_len(cursor, length, &next);
        uint8_t byte = scalar < 0x80 ? (uint8_t)scalar : '?';
        if (kind == ENCODE_GBK && scalar >= 0x80 && scalar <= UINT16_MAX) {
            gbk_bytes_t pair = gbk_output[scalar];
            if (pair.lead) {
                if (capacity - written < 2)
                    break;
                output[written++] = pair.lead;
            }
            if (pair.trail)
                byte = pair.trail;
        }
        output[written++] = byte;
        units += scalar > 0xffff ? 2 : 1;
        length -= next - cursor;
        cursor = next;
    }
    if (read_units)
        *read_units = units;
    return written;
}

static void tjs_text_encoder_finalizer(JSRuntime *rt, JSValue val) {
    encoder_t *enc = JS_GetOpaque(val, tjs_text_encoder_class_id);
    if (!enc)
        return;
    if (enc->cd != (iconv_t)-1)
        iconv_close(enc->cd);
    js_free_rt(rt, enc);
}

static JSClassDef tjs_text_encoder_class = {
    "TextEncoder",
    .finalizer = tjs_text_encoder_finalizer,
};

static JSValue tjs_text_encoder_constructor(JSContext *ctx, JSValueConst new_target,
                                            int argc, JSValueConst *argv) {
    JSValue obj = JS_NewObjectClass(ctx, tjs_text_encoder_class_id);
    if (JS_IsException(obj))
        return obj;

    encoder_t *enc = js_mallocz(ctx, sizeof(*enc));
    if (!enc) {
        JS_FreeValue(ctx, obj);
        return JS_ThrowOutOfMemory(ctx);
    }
    const char *label = NULL;
    if (argc > 0 && !JS_IsUndefined(argv[0])) {
        label = JS_ToCString(ctx, argv[0]);
        if (!label)
            goto fail;
    }
    const char *encoding = normalize_encoding_name(label);
    if (!init_encoder(enc, encoding, NULL)) {
        JS_ThrowTypeError(ctx, "Unsupported encoding for TextEncoder: %s", encoding);
        goto fail;
    }
    JS_FreeCString(ctx, label);
    JS_SetOpaque(obj, enc);
    return obj;

fail:
    JS_FreeCString(ctx, label);
    js_free(ctx, enc);
    JS_FreeValue(ctx, obj);
    return JS_EXCEPTION;
}

/* encoder.encode(string) -> Uint8Array */
static JSValue tjs_text_encoder_encode(JSContext *ctx, JSValueConst this_val,
                                       int argc, JSValueConst *argv) {
    encoder_t *enc = JS_GetOpaque2(ctx, this_val, tjs_text_encoder_class_id);
    if (!enc)
        return JS_EXCEPTION;

    /* encode() with no argument is defined as encoding the empty string. */
    if (argc < 1 || JS_IsUndefined(argv[0]))
        return JS_NewUint8ArrayCopy(ctx, (const uint8_t *)"", 0);

    size_t str_len = 0;
    const char *str = JS_ToCStringLen(ctx, &str_len, argv[0]);
    if (!str)
        return JS_EXCEPTION;

    if (enc->cd == (iconv_t)-1) {
        uint8_t *output = js_malloc(ctx, str_len ? str_len : 1);
        if (!output) {
            JS_FreeCString(ctx, str);
            return JS_ThrowOutOfMemory(ctx);
        }
        size_t written = encode_builtin(enc->kind, str, str_len, output, str_len, NULL);
        JS_FreeCString(ctx, str);
        return TJS_NewUint8Array(ctx, output, written);
    }

    iconv(enc->cd, NULL, NULL, NULL, NULL); /* reset shift state */

    growbuf_t gb = {0};
    /* Never throws: unrepresentable chars in a custom target become '?'. The
     * source is always the UTF-8 C-string from JS, so resyncs are by byte. */
    int rc = iconv_drive(ctx, enc->cd, str, str_len,
                         /*fatal=*/false, /*to_utf8=*/enc->kind == ENCODE_UTF8,
                         /*source_is_utf8=*/true, /*unit=*/1,
                         /*whole_surrogate=*/true, &gb, NULL);
    JS_FreeCString(ctx, str);

    if (rc != 0) {
        gb_free(ctx, &gb);
        return JS_EXCEPTION;
    }

    JSValue result = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)(gb.buf ? gb.buf : ""), gb.len);
    gb_free(ctx, &gb);
    return result;
}

static JSValue encode_into_result(JSContext *ctx, size_t read_units, size_t written) {
    JSValue result = JS_NewObject(ctx);
    if (JS_IsException(result))
        return result;
    JS_SetPropertyStr(ctx, result, "read", JS_NewInt64(ctx, (int64_t)read_units));
    JS_SetPropertyStr(ctx, result, "written", JS_NewInt64(ctx, (int64_t)written));
    return result;
}

/* encoder.encodeInto(string, uint8Array) -> { read, written } */
static JSValue tjs_text_encoder_encode_into(JSContext *ctx, JSValueConst this_val,
                                            int argc, JSValueConst *argv) {
    encoder_t *enc = JS_GetOpaque2(ctx, this_val, tjs_text_encoder_class_id);
    if (!enc)
        return JS_EXCEPTION;

    if (argc < 2)
        return JS_ThrowTypeError(ctx, "encodeInto requires (string, Uint8Array)");

    size_t str_len = 0;
    const char *str = JS_ToCStringLen(ctx, &str_len, argv[0]);
    if (!str)
        return JS_EXCEPTION;

    /* Acquire the destination buffer last and touch no JS afterwards, so a
     * getter cannot detach it under us. */
    size_t buf_len = 0;
    uint8_t *buf = JS_GetAnyBuffer(ctx, &buf_len, argv[1]);
    if (!buf) {
        JS_FreeCString(ctx, str);
        return JS_ThrowTypeError(ctx, "Second argument must be an ArrayBufferView");
    }

    if (enc->cd == (iconv_t)-1) {
        size_t read_units;
        size_t written = encode_builtin(enc->kind, str, str_len, buf, buf_len, &read_units);
        JS_FreeCString(ctx, str);
        return encode_into_result(ctx, read_units, written);
    }

    if (enc->kind == ENCODE_ICONV_GBK) {
        size_t read_units;
        int error;
        size_t written = encode_iconv_gbk_into(enc, str, str_len, buf, buf_len,
                                               &read_units, &error);
        JS_FreeCString(ctx, str);
        if (error)
            return JS_ThrowTypeError(ctx, "Encoding conversion failed: %s", strerror(error));
        return encode_into_result(ctx, read_units, written);
    }

    iconv(enc->cd, NULL, NULL, NULL, NULL);

    char *inptr = (char *)str;
    char *outptr = (char *)buf;
    size_t inleft = str_len;
    size_t outleft = buf_len;
    bool hard_error = false;

    while (inleft > 0 && outleft > 0) {
        errno = 0;
        size_t ret = iconv(enc->cd, &inptr, &inleft, &outptr, &outleft);
        if (ret != (size_t)-1)
            break; /* fully consumed */
        int e = errno;
#ifdef _WIN32
        if (e == 0) {
            if (outleft == 0) {
                e = E2BIG;
            } else if (inleft > 0) {
                e = utf8_failure_kind((const uint8_t *)inptr, inleft, NULL);
                if (e == 0)
                    e = EILSEQ;
            }
        }
#endif
        if (e == E2BIG)
            break; /* destination full: stop without overflowing */
        if (e == EINVAL)
            break; /* incomplete trailing unit: leave it unread */
        if (e == EILSEQ) {
            /* Lone surrogate (UTF-8 target: U+FFFD) or a char the custom
             * target encoding cannot represent ('?'). */
            size_t rlen = enc->kind == ENCODE_UTF8 ? sizeof kUtf8Replacement : 1;
            if (outleft < rlen)
                break;
            if (enc->kind == ENCODE_UTF8) {
                memcpy(outptr, kUtf8Replacement, rlen);
                outptr += rlen;
            } else {
                *outptr++ = '?';
            }
            outleft -= rlen;
            /* Skip one whole UTF-8 code point in the source. */
            unsigned char c = (unsigned char)*inptr;
            size_t adv = (c < 0x80) ? 1 : (c >> 5) == 0x6 ? 2 : (c >> 4) == 0xE ? 3 : (c >> 3) == 0x1E ? 4 : 1;
            if (adv > inleft)
                adv = inleft;
            inptr += adv;
            inleft -= adv;
            continue;
        }
        hard_error = true;
        break;
    }

    size_t consumed_bytes = str_len - inleft;
    size_t written = buf_len - outleft;
    size_t read_units = utf8_prefix_utf16_units(str, consumed_bytes);

    JS_FreeCString(ctx, str);

    if (hard_error)
        return JS_ThrowTypeError(ctx, "Encoding conversion failed: %s", strerror(errno));

    return encode_into_result(ctx, read_units, written);
}

static JSValue tjs_text_encoder_get_encoding(JSContext *ctx, JSValueConst this_val) {
    encoder_t *enc = JS_GetOpaque2(ctx, this_val, tjs_text_encoder_class_id);
    if (!enc)
        return JS_EXCEPTION;
    /* Per the Web API, TextEncoder always reports "utf-8". */
    return JS_NewString(ctx, "utf-8");
}

static const JSCFunctionListEntry tjs_text_encoder_proto_funcs[] = {
    JS_CFUNC_DEF("encode", 1, tjs_text_encoder_encode),
    JS_CFUNC_DEF("encodeInto", 2, tjs_text_encoder_encode_into),
    JS_CGETSET_DEF("encoding", tjs_text_encoder_get_encoding, NULL),
};

/* ===== Standalone conversion helpers ===== */

/* convert(fromEncoding, toEncoding, data) -> string | Uint8Array */
static JSValue tjs_text_convert(JSContext *ctx, JSValueConst this_val,
                                int argc, JSValueConst *argv) {
    if (argc < 3)
        return JS_ThrowTypeError(ctx, "convert requires 3 arguments: from, to, data");

    const char *from = JS_ToCString(ctx, argv[0]);
    if (!from)
        return JS_EXCEPTION;
    const char *to = JS_ToCString(ctx, argv[1]);
    if (!to) {
        JS_FreeCString(ctx, from);
        return JS_EXCEPTION;
    }

    const char *from_n = normalize_encoding_name(from);
    const char *to_n = normalize_encoding_name(to);

    encoder_t enc;
    if (!init_encoder(&enc, to_n, from_n)) {
        JSValue err = JS_ThrowTypeError(ctx, "Conversion from %s to %s not supported", from, to);
        JS_FreeCString(ctx, from);
        JS_FreeCString(ctx, to);
        return err;
    }

    /* Computed BEFORE JS_FreeCString(): for labels the normalizer does not
     * rewrite, from_n aliases `from`; reading it after the free is a UAF. */
    size_t from_unit = encoding_unit_width(from_n);
    bool from_is_utf8 = encoding_is_utf8(from_n);

    /* from/to C strings are no longer needed for formatting; the data buffer is
     * acquired last and used without any further JS calls. */
    JS_FreeCString(ctx, from);
    JS_FreeCString(ctx, to);

    size_t inlen = 0;
    uint8_t *inbuf = JS_GetAnyBuffer(ctx, &inlen, argv[2]);
    if (!inbuf) {
        iconv_close(enc.cd);
        return JS_ThrowTypeError(ctx, "Third argument must be an ArrayBuffer or ArrayBufferView");
    }

    growbuf_t gb = {0};
    size_t trailing = 0;
    int rc = iconv_drive(ctx, enc.cd, (const char *)inbuf, inlen,
                         /*fatal=*/false, enc.kind == ENCODE_UTF8 || enc.kind == ENCODE_ASCII || enc.kind == ENCODE_GBK,
                         from_is_utf8, from_unit,
                         /*whole_surrogate=*/false, &gb, &trailing);

    if (rc == 0 && trailing > 0) {
        /* Best-effort: stand in one replacement for the incomplete tail. */
        if (enc.kind == ENCODE_UTF8)
            rc = gb_put(ctx, &gb, kUtf8Replacement, sizeof kUtf8Replacement);
        else {
            static const uint8_t q = (uint8_t)'?';
            rc = gb_put(ctx, &gb, &q, 1);
        }
        if (rc < 0)
            JS_ThrowOutOfMemory(ctx);
    }

    iconv_close(enc.cd);

    if (rc != 0) {
        gb_free(ctx, &gb);
        return JS_EXCEPTION;
    }

    JSValue result;
    if (enc.kind == ENCODE_UTF8)
        result = JS_NewStringLen(ctx, gb.buf ? gb.buf : "", gb.len);
    else {
        if (enc.kind == ENCODE_ASCII || enc.kind == ENCODE_GBK)
            gb.len = encode_builtin(enc.kind, gb.buf, gb.len, (uint8_t *)gb.buf, gb.len, NULL);
        result = JS_NewUint8ArrayCopy(ctx, (const uint8_t *)(gb.buf ? gb.buf : ""), gb.len);
    }
    gb_free(ctx, &gb);
    return result;
}

static JSValue tjs_text_list_encodings(JSContext *ctx, JSValueConst this_val,
                                       int argc, JSValueConst *argv) {
    static const char *encodings[] = {
        "UTF-8",
        "UTF-16LE", "UTF-16BE",
        "UTF-32LE", "UTF-32BE",
        "ASCII", "ISO-8859-1", "ISO-8859-15",
        "Windows-1252", "Windows-1251",
        "GBK", "GB18030", "Big5",
        "EUC-JP", "Shift_JIS", "ISO-2022-JP",
        "EUC-KR",
        "KOI8-R", "KOI8-U",
        "macintosh",
        "IBM866"
    };

    JSValue arr = JS_NewArray(ctx);
    if (JS_IsException(arr))
        return arr;

    for (size_t i = 0; i < sizeof(encodings) / sizeof(encodings[0]); i++) {
        JSValue str = JS_NewString(ctx, encodings[i]);
        if (JS_IsException(str)) {
            JS_FreeValue(ctx, arr);
            return JS_EXCEPTION;
        }
        if (JS_SetPropertyUint32(ctx, arr, i, str) < 0) {
            JS_FreeValue(ctx, arr);
            return JS_EXCEPTION;
        }
    }
    return arr;
}

static const JSCFunctionListEntry tjs_text_funcs[] = {
    JS_CFUNC_DEF("convert", 3, tjs_text_convert),
    JS_CFUNC_DEF("listEncodings", 0, tjs_text_list_encodings),
};

/* ===== Module init ===== */
void tjs__mod_text_init(JSContext *ctx, JSValue ns) {
    JSRuntime *rt = JS_GetRuntime(ctx);

    /* TextDecoder */
    if (JS_NewClassID(rt, &tjs_text_decoder_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate TextDecoder class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_text_decoder_class_id) &&
        JS_NewClass(rt, tjs_text_decoder_class_id, &tjs_text_decoder_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register TextDecoder class");
        return;
    }

    JSValue decoder_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, decoder_proto, tjs_text_decoder_proto_funcs,
                               sizeof(tjs_text_decoder_proto_funcs) / sizeof(JSCFunctionListEntry));
    JS_SetClassProto(ctx, tjs_text_decoder_class_id, decoder_proto);

    JSValue decoder_ctor = JS_NewCFunction2(ctx, tjs_text_decoder_constructor,
                                            "TextDecoder", 2, JS_CFUNC_constructor, 0);
    JS_SetConstructor(ctx, decoder_ctor, decoder_proto);
    JS_SetPropertyStr(ctx, ns, "Decoder", decoder_ctor);

    /* TextEncoder */
    if (JS_NewClassID(rt, &tjs_text_encoder_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate TextEncoder class ID");
        return;
    }
    if (!JS_IsRegisteredClass(rt, tjs_text_encoder_class_id) &&
        JS_NewClass(rt, tjs_text_encoder_class_id, &tjs_text_encoder_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register TextEncoder class");
        return;
    }

    JSValue encoder_proto = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, encoder_proto, tjs_text_encoder_proto_funcs,
                               sizeof(tjs_text_encoder_proto_funcs) / sizeof(JSCFunctionListEntry));
    JS_SetClassProto(ctx, tjs_text_encoder_class_id, encoder_proto);

    JSValue encoder_ctor = JS_NewCFunction2(ctx, tjs_text_encoder_constructor,
                                            "TextEncoder", 1, JS_CFUNC_constructor, 0);
    JS_SetConstructor(ctx, encoder_ctor, encoder_proto);
    JS_SetPropertyStr(ctx, ns, "Encoder", encoder_ctor);

    /* Utility functions */
    JS_SetPropertyFunctionList(ctx, ns, tjs_text_funcs,
                               sizeof(tjs_text_funcs) / sizeof(JSCFunctionListEntry));
}
