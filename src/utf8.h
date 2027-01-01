#ifndef TJS_UTF8_H
#define TJS_UTF8_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

/* Returns 0 for a well-formed scalar; *width is its byte count, or the
 * maximal valid prefix (WHATWG "maximal subpart") for EILSEQ/EINVAL. */
static inline int utf8_failure_kind(const uint8_t *bytes, size_t len, size_t *width) {
    const uint8_t lead = bytes[0];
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
    for (size_t index = 1; index < available; index++) {
        uint8_t lo = 0x80, hi = 0xBF;
        if (index == 1) {
            if (lead == 0xE0) lo = 0xA0;
            else if (lead == 0xED) hi = 0x9F;
            else if (lead == 0xF0) lo = 0x90;
            else if (lead == 0xF4) hi = 0x8F;
        }
        if (bytes[index] < lo || bytes[index] > hi)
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

#endif
