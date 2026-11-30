#include "tjs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do {                                                \
    if (!(condition)) {                                                       \
        fprintf(stderr, "check failed at %s:%d: %s\n", __FILE__, __LINE__, \
                #condition);                                                 \
        abort();                                                              \
    }                                                                         \
} while (0)

static JSValue eval(JSContext *ctx, const char *source) {
    return JS_Eval(ctx, source, strlen(source), "<own-property-names-test>",
                   JS_EVAL_TYPE_GLOBAL);
}

static void clear_exception(JSContext *ctx) {
    CHECK(JS_HasException(ctx));
    JS_FreeValue(ctx, JS_GetException(ctx));
}

static void check_failure(JSContext *ctx, JSValueConst value, int flags,
                          uint32_t max_count) {
    JSPropertyEnum *properties = (JSPropertyEnum *)(uintptr_t)1;
    uint32_t count = UINT32_MAX;
    CHECK(JS_GetOwnPropertyNamesLimited(ctx, &properties, &count, value,
                                        flags, max_count) < 0);
    CHECK(properties == NULL);
    CHECK(count == 0);
    CHECK(JS_HasException(ctx));
    clear_exception(ctx);
}

int main(void) {
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime != NULL);
    JSContext *ctx = TJS_GetMainContext(runtime);
    CHECK(ctx != NULL);

    JSValue object = JS_NewObject(ctx);
    CHECK(!JS_IsException(object));
    CHECK(JS_DefinePropertyValueStr(ctx, object, "visible",
        JS_NewInt32(ctx, 1), JS_PROP_C_W_E) >= 0);
    CHECK(JS_DefinePropertyValueStr(ctx, object, "hidden",
        JS_NewInt32(ctx, 2), JS_PROP_CONFIGURABLE | JS_PROP_WRITABLE) >= 0);
    JSValue symbol = JS_NewSymbol(ctx, "native", false);
    CHECK(!JS_IsException(symbol));
    JSAtom symbol_atom = JS_ValueToAtom(ctx, symbol);
    CHECK(symbol_atom != JS_ATOM_NULL);
    CHECK(JS_DefinePropertyValue(ctx, object, symbol_atom, JS_NewInt32(ctx, 3),
        JS_PROP_C_W_E) >= 0);
    JS_FreeAtom(ctx, symbol_atom);

    JSPropertyEnum *properties = NULL;
    uint32_t count = 0;
    CHECK(JS_GetOwnPropertyNamesLimited(ctx, &properties, &count, object,
        JS_GPN_STRING_MASK | JS_GPN_SYMBOL_MASK | JS_GPN_SET_ENUM, 3) == 0);
    CHECK(count == 3);
    bool saw_visible = false;
    bool saw_hidden = false;
    bool saw_symbol = false;
    for (uint32_t index = 0; index < count; ++index) {
        JSValue key = JS_AtomToValue(ctx, properties[index].atom);
        CHECK(!JS_IsException(key));
        if (JS_IsSymbol(key)) {
            saw_symbol = true;
            CHECK(properties[index].is_enumerable);
        } else {
            const char *text = JS_ToCString(ctx, key);
            CHECK(text != NULL);
            if (strcmp(text, "visible") == 0) {
                saw_visible = true;
                CHECK(properties[index].is_enumerable);
            } else if (strcmp(text, "hidden") == 0) {
                saw_hidden = true;
                CHECK(!properties[index].is_enumerable);
            } else {
                CHECK(false);
            }
            JS_FreeCString(ctx, text);
        }
        JS_FreeValue(ctx, key);
    }
    CHECK(saw_visible && saw_hidden && saw_symbol);
    JS_FreePropertyEnum(ctx, properties, count);

    CHECK(JS_GetOwnPropertyNamesLimited(ctx, &properties, &count, object,
        JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY, 1) == 0);
    CHECK(count == 1);
    JS_FreePropertyEnum(ctx, properties, count);
    check_failure(ctx, object, JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY, 0);

    JSValue array = JS_NewArray(ctx);
    CHECK(!JS_IsException(array));
    CHECK(JS_SetPropertyUint32(ctx, array, 0, JS_NewInt32(ctx, 1)) >= 0);
    CHECK(JS_SetPropertyUint32(ctx, array, 1, JS_NewInt32(ctx, 2)) >= 0);
    CHECK(JS_GetOwnPropertyNamesLimited(ctx, &properties, &count, array,
        JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY, 2) == 0);
    CHECK(count == 2);
    JS_FreePropertyEnum(ctx, properties, count);
    check_failure(ctx, array, JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY, 1);

    JSValue boxed_string = eval(ctx, "Object('ab')");
    CHECK(!JS_IsException(boxed_string));
    CHECK(JS_GetOwnPropertyNamesLimited(ctx, &properties, &count,
        boxed_string, JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY, 2) == 0);
    CHECK(count == 2);
    JS_FreePropertyEnum(ctx, properties, count);
    check_failure(ctx, boxed_string,
        JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY, 1);

    JSValue proxy = eval(ctx,
        "globalThis.ownKeysCalls = 0;"
        "new Proxy({}, { ownKeys() { ownKeysCalls++; return []; } })");
    CHECK(!JS_IsException(proxy));
    check_failure(ctx, proxy, JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY, 4);
    JSValue trap_count = eval(ctx, "ownKeysCalls");
    int32_t trap_count_number = -1;
    CHECK(JS_ToInt32(ctx, &trap_count_number, trap_count) == 0);
    CHECK(trap_count_number == 0);
    JS_FreeValue(ctx, trap_count);

    JSValue non_object = JS_NewInt32(ctx, 1);
    check_failure(ctx, non_object, JS_GPN_STRING_MASK, 4);

    JSValue large_object = eval(ctx,
        "(() => { const value = {};"
        "for (let index = 0; index < 20000; ++index)"
        "value['key-' + index] = index; return value; })()");
    CHECK(!JS_IsException(large_object));
    JSMemoryUsage usage;
    JS_ComputeMemoryUsage(JS_GetRuntime(ctx), &usage);
    JS_SetMemoryLimit(JS_GetRuntime(ctx),
                      (size_t)usage.malloc_size + 64 * 1024);
    properties = (JSPropertyEnum *)(uintptr_t)1;
    count = UINT32_MAX;
    CHECK(JS_GetOwnPropertyNamesLimited(ctx, &properties, &count,
        large_object, JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY, 64) < 0);
    CHECK(properties == NULL);
    CHECK(count == 0);
    CHECK(JS_HasException(ctx));
    JSValue range_error = JS_GetException(ctx);
    JSValue range_message = JS_GetPropertyStr(ctx, range_error, "message");
    const char *range_text = JS_ToCString(ctx, range_message);
    CHECK(range_text != NULL);
    CHECK(strcmp(range_text, "too many own properties") == 0);
    JS_FreeCString(ctx, range_text);
    JS_FreeValue(ctx, range_message);
    JS_FreeValue(ctx, range_error);
    JS_SetMemoryLimit(JS_GetRuntime(ctx), 0);

    CHECK(JS_GetOwnPropertyNames(ctx, &properties, &count, object,
        JS_GPN_STRING_MASK) == 0);
    CHECK(count == 2);
    JS_FreePropertyEnum(ctx, properties, count);
    CHECK(JS_GetOwnPropertyNames(ctx, &properties, &count, large_object,
        JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) == 0);
    CHECK(count == 20000);
    JS_FreePropertyEnum(ctx, properties, count);

    JS_FreeValue(ctx, large_object);
    JS_FreeValue(ctx, non_object);
    JS_FreeValue(ctx, proxy);
    JS_FreeValue(ctx, boxed_string);
    JS_FreeValue(ctx, array);
    JS_FreeValue(ctx, symbol);
    JS_FreeValue(ctx, object);
    TJS_FreeRuntime(runtime);
    return 0;
}
