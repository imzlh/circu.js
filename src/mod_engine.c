/*
 * circu.js
 *
 * Copyright (c) 2024-present Saúl Ibarra Corretgé <s@saghul.net>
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
#include "version.h"
#include "bytecode-abi.h"
#include "mem.h"

#include <string.h>
#include <stdlib.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#include <assert.h>

#include <uv.h>
#include <curl/curl.h>
#include <openssl/opensslv.h>
#include <expat.h>
#include <zlib.h>
#ifdef CJS_HAVE_ZSTD
#include <zstd.h>
#endif

#ifdef CJS_HAVE_BROTLI
#include <brotli/encode.h>
#endif

#include "../deps/quickjs/list.h"

#ifdef CJS__HAS_MIMALLOC
#include <mimalloc.h>
#endif

#ifdef CJS__HAS_WASM
#include <wasm_export.h>
#endif

#include <llhttp.h>
#define LLHTTP_VERSION STRINGIFY(LLHTTP_VERSION_MAJOR) "." STRINGIFY(LLHTTP_VERSION_MINOR) "." STRINGIFY(LLHTTP_VERSION_PATCH)
#define CHECK_IF_IN_SANDBOX() do {\
    App* app = TJS_GetApp(ctx); \
    if (app->is_sandbox) { \
        return JS_ThrowTypeError(ctx, "cannot call in sandbox mode"); \
    } \
} while(0)

/* Implemented in utils.c. */
size_t tjs__clamp_stack_size(size_t requested, bool *was_clamped);
size_t tjs__native_stack_total_size(void);

/* PromiseHook: called synchronously, matching V8; events describe a moment. */
static thread_local bool tjs__in_promise_hook = false;

static void tjs__promise_hook(JSContext* ctx, JSPromiseHookType type,
    JSValueConst promise, JSValueConst parent_promise, void* opaque) {
    (void) opaque;

    TJSRuntime* trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing || tjs__in_promise_hook) {
        return;
    }
    if (!JS_IsFunction(ctx, trt->builtins.promise_hook_fn)) {
        return;
    }

    /* Preserve any exception the engine is already carrying. */
    JSValue pending = JS_UNDEFINED;
    bool had_pending = JS_HasException(ctx);
    if (had_pending) {
        pending = JS_GetException(ctx);
    }

    JSValue argv[3] = {
        JS_NewUint32(ctx, type),
        JS_DupValue(ctx, promise),
        JS_DupValue(ctx, parent_promise),
    };

    tjs__in_promise_hook = true;
    JSValue ret = JS_Call(ctx, trt->builtins.promise_hook_fn, JS_UNDEFINED, 3, (JSValueConst*) argv);
    tjs__in_promise_hook = false;

    for (int i = 0; i < 3; i++) {
        JS_FreeValue(ctx, argv[i]);
    }

    if (JS_IsException(ret)) {
        /* The hook threw. Report it here -- there is no caller that could. */
        TJS_DumpException(ctx);
    }
    JS_FreeValue(ctx, ret);

    if (had_pending) {
        JS_Throw(ctx, pending);
    }
}

static JSValue tjs_gc_run(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    JS_RunGC(JS_GetRuntime(ctx));
    tjs__mod_ffi_drain_runtime(TJS_GetRuntime(ctx));
    return JS_UNDEFINED;
}

static JSValue tjs_gc_setThreshold(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    int64_t value;

    if (JS_ToInt64(ctx, &value, argv[0])) {
        return JS_EXCEPTION;
    }

    JS_SetGCThreshold(JS_GetRuntime(ctx), value);

    return JS_UNDEFINED;
}

static JSValue tjs_gc_getThreshold(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    return JS_NewNumber(ctx, JS_GetGCThreshold(JS_GetRuntime(ctx)));
}


static JSClassID js_module_class_id;
static JSClassID js_module_transaction_class_id;
static JSClassID js_module_hooks_class_id;
typedef struct {
    struct list_head local_def;
    JSModuleDef* def;
    JSValue handle;
    JSValue transaction;
} tjs_module_t;

typedef struct {
    JSModuleTransaction *txn;
    JSContext *ctx;
} tjs_module_transaction_t;

typedef struct {
    uint64_t generation;
} tjs_module_hooks_t;

static void tjs__clear_module_hooks(TJSRuntime *trt, JSContext *ctx)
{
    JSValue *slots[] = { &trt->module.loader, &trt->module.resolver,
                         &trt->module.metaloader, &trt->module.attrchecker };
    for (size_t hook_index = 0; hook_index < countof(slots); hook_index++) {
        JS_FreeValue(ctx, *slots[hook_index]);
        *slots[hook_index] = JS_UNDEFINED;
    }
    JS_FreeValue(ctx, trt->module.dynamic_importer);
    trt->module.dynamic_importer = JS_UNDEFINED;
    JS_SetDynamicImportFunc(trt->rt, NULL, NULL);
}

static tjs_module_transaction_t *js_module_transaction_get(JSContext *ctx,
                                                            JSValueConst value)
{
    tjs_module_transaction_t *transaction =
        JS_GetOpaque2(ctx, value, js_module_transaction_class_id);
    if (!transaction)
        return NULL;
    if (transaction->ctx != ctx) {
        JS_ThrowTypeError(ctx, "module transaction belongs to another context");
        return NULL;
    }
    return transaction;
}

typedef struct {
    void* var;
    JSAtom atom;
    struct list_head list;
} tjs_module_export_t;

static inline JSValue module_new(JSContext* ctx, JSModuleDef* def,
                                 JSValueConst transaction){
    JSValue obj = JS_NewObjectClass(ctx, js_module_class_id);
    if (JS_IsException(obj)) return obj;
    tjs_module_t* mt = js_malloc(ctx, sizeof(tjs_module_t));
    if (!mt) {
        JS_FreeValue(ctx, obj);
        return JS_ThrowOutOfMemory(ctx);
    }
    init_list_head(&mt->local_def);
    mt->def = def;
    mt->handle = JS_DupValue(ctx, JS_MKPTR(JS_TAG_MODULE, def));
    mt->transaction = JS_DupValue(ctx, transaction);
    JS_SetOpaque(obj, mt);
    return obj;
}

static void js_module_finalizer(JSRuntime *rt, JSValueConst obj){
    tjs_module_t* mt = JS_GetOpaque(obj, js_module_class_id);
    if(!mt) return;

    // QuickJS owns the module export var_refs and frees them with JSModuleDef.
    // The wrapper only owns this bookkeeping list and its atom references.
    if(mt->local_def.next) {
        struct list_head *pos, *tmp;
        list_for_each_safe(pos, tmp, &mt->local_def){
            tjs_module_export_t* me = list_entry(pos, tjs_module_export_t, list);
            JS_FreeAtomRT(rt, me->atom);
            js_free_rt(rt, me);
        }
    }

    JS_FreeValueRT(rt, mt->transaction);
    JS_FreeValueRT(rt, mt->handle);
    js_free_rt(rt, mt);
}

static void js_module_transaction_finalizer(JSRuntime *rt, JSValueConst obj)
{
    tjs_module_transaction_t *transaction =
        JS_GetOpaque(obj, js_module_transaction_class_id);
    if (!transaction)
        return;
    JS_FreeModuleTransaction(rt, transaction->txn);
    js_free_rt(rt, transaction);
}

static void js_module_hooks_finalizer(JSRuntime *rt, JSValueConst obj)
{
    tjs_module_hooks_t *hooks = JS_GetOpaque(obj, js_module_hooks_class_id);
    if (hooks)
        js_free_rt(rt, hooks);
}

static JSValue js_module_hooks_dispose(JSContext *ctx, JSValueConst this_val,
                                       int argc, JSValueConst *argv)
{
    tjs_module_hooks_t *hooks = JS_GetOpaque2(ctx, this_val,
                                               js_module_hooks_class_id);
    TJSRuntime *runtime = TJS_GetRuntime(ctx);
    (void) argc;
    (void) argv;
    if (!hooks)
        return JS_EXCEPTION;
    if (!runtime || runtime->freeing ||
        hooks->generation == 0 ||
        runtime->module.hook_owner != hooks->generation) {
        return JS_NewBool(ctx, false);
    }
    runtime->module.hook_owner = 0;
    hooks->generation = 0;
    tjs__clear_module_hooks(runtime, ctx);
    return JS_NewBool(ctx, true);
}

static void js_module_gc_mark(JSRuntime *rt, JSValueConst obj,
                              JS_MarkFunc *mark_func)
{
    tjs_module_t *module = JS_GetOpaque(obj, js_module_class_id);
    if (module)
        JS_MarkValue(rt, module->transaction, mark_func);
}

static JSValue js_module_static_create(JSContext *ctx, JSValueConst new_target, int argc, JSValueConst *argv) {
    if (argc == 0 || !JS_IsString(argv[0])){
        return JS_ThrowTypeError(ctx, "createModule() requires 1 argument");
    }

    const char* name = JS_ToCString(ctx, argv[0]);
    if(!name) return JS_EXCEPTION;
    JSModuleDef* m = JS_NewCModule2(ctx, name);
    JS_FreeCString(ctx, name);
    if(!m) return JS_EXCEPTION;
    return module_new(ctx, m, JS_UNDEFINED);
}

// callback to export all private value
static int js_module_init_fn(JSContext *ctx, JSModuleDef *m) {
    JSPropertyEnum *ep;
    uint32_t len;
    JSValue raw_object = JS_GetModulePrivateValue(ctx, m);
    if (JS_GetOwnPropertyNames(ctx, &ep, &len, raw_object,
                               JS_GPN_STRING_MASK) < 0) {
        JS_FreeValue(ctx, raw_object);
        return -1;
    }
    for (uint32_t i = 0; i < len; i++) {
        const char* name = JS_AtomToCString(ctx, ep[i].atom);
        if (!name) {
            JS_FreePropertyEnum(ctx, ep, len);
            JS_FreeValue(ctx, raw_object);
            return -1;
        }
        JSValue val = JS_GetProperty(ctx, raw_object, ep[i].atom);
        if (JS_IsException(val)) {
            JS_FreeCString(ctx, name);
            JS_FreePropertyEnum(ctx, ep, len);
            JS_FreeValue(ctx, raw_object);
            return -1;
        }
        if (JS_SetModuleExport(ctx, m, name, val) < 0) {
            JS_FreeCString(ctx, name);
            JS_FreePropertyEnum(ctx, ep, len);
            JS_FreeValue(ctx, raw_object);
            return -1;
        }
        JS_FreeCString(ctx, name);
    }
    JS_FreePropertyEnum(ctx, ep, len);
    JS_FreeValue(ctx, raw_object);
    return 0;
}

static JSValue js_module_static_from(JSContext *ctx, JSValueConst new_target, int argc, JSValueConst *argv){
    if (argc < 2){
        return JS_ThrowTypeError(ctx, "Module.from() requires 2 arguements");
    }

    if (!JS_IsString(argv[0]) || !JS_IsObject(argv[1])) {
        return JS_ThrowTypeError(ctx, "invalid arguments to Module.from()");
    }

    const char* name = JS_ToCString(ctx, argv[0]);
    if (!name) return JS_EXCEPTION;
    JSValue raw_object = JS_DupValue(ctx, argv[1]);
    JSModuleDef* m = JS_NewCModule(ctx, name, js_module_init_fn);
    JS_FreeCString(ctx, name);
    if (!m) {
        JS_FreeValue(ctx, raw_object);
        return JS_EXCEPTION;
    }

    // export all keys
    JSPropertyEnum *ep;
    uint32_t len;
    if (JS_GetOwnPropertyNames(ctx, &ep, &len, raw_object,
                               JS_GPN_STRING_MASK) < 0) {
        JS_FreeValue(ctx, raw_object);
        return JS_EXCEPTION;
    }
    for (uint32_t i = 0; i < len; i++) {
        const char* ename = JS_AtomToCString(ctx, ep[i].atom);
        if (!ename || JS_AddModuleExport(ctx, m, ename) < 0) {
            if (ename)
                JS_FreeCString(ctx, ename);
            JS_FreePropertyEnum(ctx, ep, len);
            JS_FreeValue(ctx, raw_object);
            return JS_EXCEPTION;
        }
        JS_FreeCString(ctx, ename);
    }
    JS_FreePropertyEnum(ctx, ep, len);

    JS_SetModulePrivateValue(ctx, m, raw_object);
    return module_new(ctx, m, JS_UNDEFINED);
}

static JSValue js_module_constructor(JSContext *ctx, JSValueConst new_target, int argc, JSValueConst *argv) {
	if(argc < 2){
		return JS_ThrowTypeError(ctx, "new Module() requires 2 argument");
	}

	/* Convert argv[1] first: its toString() can detach argv[0], whose buffer
	 * the zero-copy path reads -- JS_Eval would compile freed heap. */
	const char *_mname = JS_ToCString(ctx, argv[1]);
	/* Propagate: argv[1] may be any object whose toString() can throw;
	 * nothing is allocated yet, so a bare return needs no cleanup. */
	if (!_mname) return JS_EXCEPTION;
	const char *module_name = _mname;
	bool deferred = argc >= 3 && !JS_IsUndefined(argv[2]);
	const char **host_names = NULL;
	size_t host_name_count = 0;
	if (deferred) {
		if (!JS_IsArray(argv[2])) {
			JS_FreeCString(ctx, _mname);
			return JS_ThrowTypeError(ctx, "new Module() hostNames must be an array of strings");
		}
		int64_t array_length;
		if (JS_GetLength(ctx, argv[2], &array_length) < 0) {
			JS_FreeCString(ctx, _mname);
			return JS_EXCEPTION;
		}
		if (array_length < 0 || (uint64_t)array_length > UINT16_MAX) {
			JS_FreeCString(ctx, _mname);
			return JS_ThrowRangeError(ctx, "too many module host bindings");
		}
		if ((uint64_t)array_length > SIZE_MAX / sizeof(*host_names)) {
			JS_FreeCString(ctx, _mname);
			return JS_ThrowRangeError(ctx, "too many module host bindings");
		}
		if (array_length != 0) {
			host_names = malloc((size_t)array_length * sizeof(*host_names));
			if (!host_names) {
				JS_FreeCString(ctx, _mname);
				return JS_ThrowOutOfMemory(ctx);
			}
			memset(host_names, 0, (size_t)array_length * sizeof(*host_names));
		}
		for (int64_t i = 0; i < array_length; i++) {
			JSValue name_value = JS_GetPropertyUint32(ctx, argv[2], (uint32_t)i);
			if (JS_IsException(name_value)) goto fail_host_names;
			if (!JS_IsString(name_value)) {
				JS_FreeValue(ctx, name_value);
				JS_ThrowTypeError(ctx, "new Module() hostNames entries must be strings");
				goto fail_host_names;
			}
			size_t name_length;
			const char *host_name = JS_ToCStringLen(ctx, &name_length, name_value);
			JS_FreeValue(ctx, name_value);
			if (!host_name) goto fail_host_names;
			if (memchr(host_name, '\0', name_length)) {
				JS_FreeCString(ctx, host_name);
				JS_ThrowTypeError(ctx, "module host binding names cannot contain NUL");
				goto fail_host_names;
			}
			host_names[host_name_count++] = host_name;
		}
	}

	size_t len = 0;
	const char *source = NULL;
	char *source_copy = NULL;
	bool source_is_string = JS_IsString(argv[0]);
	if (source_is_string) {
		source = JS_ToCStringLen(ctx, &len, argv[0]);
		if (!source) goto fail_host_names;
	} else {
		source = (const char *)JS_GetAnyBuffer(ctx, &len, argv[0]);
		if (!source) {
			JS_ThrowTypeError(ctx, "new Module() source must be a string or UTF-8 bytes");
			goto fail_host_names;
		}

		/* JS_Eval needs a NUL at source[len]; not every buffer has one,
		 * copy+terminate otherwise rather than overread 1 byte. */
		bool guarded = false;
		if (JS_GetTypedArrayType(argv[0]) == JS_TYPED_ARRAY_UINT8) {
			size_t offset = 0, view_len = 0, bytes_per_element = 0, buffer_len = 0;
			JSValue buffer = JS_GetTypedArrayBuffer(ctx, argv[0], &offset, &view_len, &bytes_per_element);
			if (!JS_IsException(buffer)) {
				uint8_t *base = JS_GetArrayBuffer(ctx, &buffer_len, buffer);
				guarded = base && view_len == len && offset <= buffer_len && len < buffer_len - offset
					&& base[offset + len] == 0;
				JS_FreeValue(ctx, buffer);
			}
		}
		if (!guarded) {
			if (len == SIZE_MAX) {
				JS_ThrowRangeError(ctx, "source too large");
				goto fail_source;
			}
			source_copy = malloc(len + 1);
			if (!source_copy) {
				JS_ThrowOutOfMemory(ctx);
				goto fail_source;
			}
			if (len) memcpy(source_copy, source, len);
			source_copy[len] = 0;
			source = source_copy;
		}
	}
	JSValue compiled = deferred
		? JS_EvalModuleDeferred(ctx, source, len, module_name, host_names, host_name_count)
		: JS_Eval(ctx, source, len, module_name, JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY | JS_EVAL_FLAG_BACKTRACE_BARRIER);
    if(JS_IsException(compiled)) goto fail;

	if (source_is_string) JS_FreeCString(ctx, source);
	free(source_copy);
	for (size_t i = 0; i < host_name_count; i++) JS_FreeCString(ctx, host_names[i]);
	free(host_names);
	if(_mname) JS_FreeCString(ctx, _mname);
    JSModuleDef* def = (JSModuleDef*)JS_VALUE_GET_PTR(compiled);
    JSValue result = module_new(ctx, def, JS_UNDEFINED);
    JS_FreeValue(ctx, compiled);  // Release the compiled JSValue; module_new now owns the def
    return result;
fail:
	if (source_is_string) JS_FreeCString(ctx, source);
	free(source_copy);
	fail_host_names:
	for (size_t i = 0; i < host_name_count; i++) JS_FreeCString(ctx, host_names[i]);
	free(host_names);
	if(_mname) JS_FreeCString(ctx, _mname);
	return JS_EXCEPTION;
	fail_source:
	free(source_copy);
	goto fail_host_names;
}

static JSValue js_module_eval(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    tjs_module_t* mt = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if(!mt) return JS_EXCEPTION;
    JSValue mod_val = JS_MKPTR(JS_TAG_MODULE, mt->def);
    /* Resolve and set import.meta before evaluating, mirroring the standard
     * QuickJS eval path; skipping either skips the init hook. */
    if (JS_ResolveModule(ctx, mod_val) < 0)
        return JS_EXCEPTION;
    if (js_module_set_import_meta(ctx, mod_val, false, false) < 0)
        return JS_EXCEPTION;
    /* JS_EvalFunction expects the module value to have ref_count >= 2,
     * as it will JS_FreeValue it internally */
    return JS_EvalFunction(ctx, JS_DupValue(ctx, mod_val));
}

static JSValue js_module_observe_evaluation(JSContext *ctx, JSValueConst this_val,
                                            int argc, JSValueConst *argv)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    int state;
    (void) argc;
    (void) argv;
    if (!module)
        return JS_EXCEPTION;
    state = JS_GetModuleState(ctx, module->def);
    if (state < 0)
        return JS_EXCEPTION;
    switch (state) {
    case JS_MODULE_STATE_EVALUATING_ASYNC:
    case JS_MODULE_STATE_EVALUATED:
    case JS_MODULE_STATE_FAILED:
        return JS_EvalFunction(ctx,
                               JS_DupValue(ctx, JS_MKPTR(JS_TAG_MODULE, module->def)));
    case JS_MODULE_STATE_EVALUATING:
        return JS_ThrowTypeError(ctx, "cannot observe synchronous module evaluation");
    default:
        return JS_ThrowTypeError(ctx, "module evaluation is not observable");
    }
}

static JSValue js_module_resolve(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    tjs_module_t* mt = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if(!mt) return JS_EXCEPTION;
    int res = JS_ResolveModule(ctx, JS_MKPTR(JS_TAG_MODULE, mt->def));
    if (res != 0) {
        return JS_EXCEPTION;
    }

    return JS_UNDEFINED;
}

static JSValue js_module_export(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv){
    tjs_module_t* mt = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if(!mt) return JS_EXCEPTION;
    if(argc < 2 || !JS_IsString(argv[0])){
        return JS_ThrowTypeError(ctx, "export() requires 2 arguments: export_name string and value");
    }

    JSAtom name = JS_ValueToAtom(ctx, argv[0]);
    if (name == JS_ATOM_NULL)
        return JS_EXCEPTION;

    // find whether export exists
    struct list_head* pos;
    list_for_each(pos, &mt->local_def){
        tjs_module_export_t* me = list_entry(pos, tjs_module_export_t, list);
        if(name == me->atom){
            /* var_ref is module-owned; JS_DefineModuleExport reuses it. */
            void *def = JS_DefineModuleExport(ctx, mt->def, name,
                                              JS_DupValue(ctx, argv[1]));
            JS_FreeAtom(ctx, name);
            if (!def)
                return JS_EXCEPTION;
            goto end;
        }
    }

    tjs_module_export_t* me = js_malloc(ctx, sizeof(tjs_module_export_t));
    if (!me) {
        JS_FreeAtom(ctx, name);
        return JS_ThrowOutOfMemory(ctx);
    }
    void* def = JS_DefineModuleExport(ctx, mt->def, name,
                                      JS_DupValue(ctx, argv[1]));
    if (!def) {
        js_free(ctx, me);
        JS_FreeAtom(ctx, name);
        return JS_EXCEPTION;
    }
    me->atom = name;
    me->var = def;
    list_add_tail(&me->list, &mt->local_def);

end:
    return JS_UNDEFINED;
}

static JSValue js_module_bind(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    tjs_module_t* mt = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if (!mt) return JS_EXCEPTION;
    if (argc < 2 || !JS_IsString(argv[0])) {
        return JS_ThrowTypeError(ctx, "bind() requires 2 arguments: name string and value");
    }

    size_t name_length;
    const char *name = JS_ToCStringLen(ctx, &name_length, argv[0]);
    if (!name) return JS_EXCEPTION;
    if (memchr(name, '\0', name_length)) {
        JS_FreeCString(ctx, name);
        return JS_ThrowTypeError(ctx, "module host binding names cannot contain NUL");
    }
    int result = JS_SetModuleHostBinding(ctx, JS_MKPTR(JS_TAG_MODULE, mt->def),
                                         name, JS_DupValue(ctx, argv[1]));
    JS_FreeCString(ctx, name);
    return result < 0 ? JS_EXCEPTION : JS_UNDEFINED;
}

static JSValue js_module_unref(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv){
    tjs_module_t* mt = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if(!mt) return JS_EXCEPTION;
    if (argc == 0 || !JS_IsString(argv[0]))
        return JS_ThrowTypeError(ctx, "unref() requires 1 argument: name");

    const char* name = JS_ToCString(ctx, argv[0]);
    if(!name) return JS_EXCEPTION;
    JSAtom name_atom = JS_NewAtom(ctx, name);
    JS_FreeCString(ctx, name);

    // find in exports
    struct list_head* pos;
    list_for_each(pos, &mt->local_def){
        tjs_module_export_t* me = list_entry(pos, tjs_module_export_t, list);
        if(name_atom == me->atom){
            // QuickJS keeps owning the export var_ref through JSModuleDef.
            JS_FreeAtom(ctx, me->atom);
            list_del(&me->list);
            js_free(ctx, me);
            JS_FreeAtom(ctx, name_atom);
            return JS_UNDEFINED;
        }
    }

    JSValue err = JS_ThrowTypeError(ctx, "export not found");
    JS_FreeAtom(ctx, name_atom);
    return err;
}

static JSValue js_module_get_ptr(JSContext *ctx, JSValueConst this_val){
    tjs_module_t* mt = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    JSAtom name;
    if(!mt) return JS_EXCEPTION;
    name = JS_GetModuleName(ctx, mt->def);
    if (name == JS_ATOM_NULL)
        return JS_EXCEPTION;
    JS_FreeAtom(ctx, name);
    return 
#if __SIZEOF_POINTER__ == 8
    JS_NewInt64
#else
    JS_NewInt32
#endif
    (ctx, (uintptr_t)mt->def);
}

static JSValue js_module_get_namespace(JSContext *ctx, JSValueConst this_val){
    tjs_module_t* mt = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if(!mt) return JS_EXCEPTION;

    return JS_GetModuleNamespace(ctx, mt->def);
}

static JSValue js_module_requests(JSContext *ctx, JSValueConst this_val)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    JSValue requests, request, attributes, specifier;
    JSModuleDef *def;
    int count, index;
    if (!module)
        return JS_EXCEPTION;
    def = module->def;
    count = JS_GetModuleRequestCount(ctx, def);
    if (count < 0)
        return JS_EXCEPTION;
    requests = JS_NewArray(ctx);
    if (JS_IsException(requests))
        return requests;
    for (index = 0; index < count; index++) {
        JSAtom name = JS_GetModuleRequestName(ctx, def, index);
        if (name == JS_ATOM_NULL)
            goto fail;
        specifier = JS_AtomToString(ctx, name);
        JS_FreeAtom(ctx, name);
        if (JS_IsException(specifier))
            goto fail;
        request = JS_NewObjectProto(ctx, JS_NULL);
        if (JS_IsException(request)) {
            JS_FreeValue(ctx, specifier);
            goto fail;
        }
        if (JS_DefinePropertyValueStr(ctx, request, "specifier", specifier,
                                      JS_PROP_C_W_E) < 0) {
            JS_FreeValue(ctx, request);
            goto fail;
        }
        attributes = JS_GetModuleRequestAttributes(ctx, def, index);
        if (JS_IsException(attributes)) {
            JS_FreeValue(ctx, request);
            goto fail;
        }
        if (!JS_IsUndefined(attributes) &&
            JS_DefinePropertyValueStr(ctx, request, "attributes", attributes,
                                      JS_PROP_C_W_E) < 0) {
            JS_FreeValue(ctx, request);
            goto fail;
        }
        if (JS_SetPropertyUint32(ctx, requests, (uint32_t)index, request) < 0)
            goto fail;
    }
    return requests;
fail:
    JS_FreeValue(ctx, requests);
    return JS_EXCEPTION;
}

static JSValue js_module_set_dependency(JSContext *ctx, JSValueConst this_val,
                                        int argc, JSValueConst *argv)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    tjs_module_t *target;
    int32_t index;
    if (!module)
        return JS_EXCEPTION;
    if (argc < 2)
        return JS_ThrowTypeError(ctx, "setDependency() requires an index and Module");
    if (JS_ToInt32(ctx, &index, argv[0]) < 0)
        return JS_EXCEPTION;
    target = JS_GetOpaque2(ctx, argv[1], js_module_class_id);
    if (!target)
        return JS_EXCEPTION;
    if (JS_SetModuleDependency(ctx, module->def, index, target->def) < 0)
        return JS_EXCEPTION;
    return JS_UNDEFINED;
}

static JSValue js_module_get_async(JSContext *ctx, JSValueConst this_val)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    int result;
    if (!module)
        return JS_EXCEPTION;
    result = JS_IsModuleAsync(ctx, module->def);
    if (result < 0)
        return JS_EXCEPTION;
    return JS_NewBool(ctx, result != 0);
}

static JSValue js_module_get_state(JSContext *ctx, JSValueConst this_val)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    int state;
    if (!module)
        return JS_EXCEPTION;
    state = JS_GetModuleState(ctx, module->def);
    if (state < 0)
        return JS_EXCEPTION;
    return JS_NewInt32(ctx, state);
}

static JSValue js_module_get_result(JSContext *ctx, JSValueConst this_val)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if (!module)
        return JS_EXCEPTION;
    return JS_GetModuleResult(ctx, module->def);
}

static JSValue js_module_get_has_result(JSContext *ctx, JSValueConst this_val)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    int has_result;
    if (!module)
        return JS_EXCEPTION;
    has_result = JS_ModuleHasResult(ctx, module->def);
    if (has_result < 0)
        return JS_EXCEPTION;
    return JS_NewBool(ctx, has_result != 0);
}

static JSValue js_module_set_result(JSContext *ctx, JSValueConst this_val,
                                    int argc, JSValueConst *argv)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if (!module)
        return JS_EXCEPTION;
    if (argc < 1)
        return JS_ThrowTypeError(ctx, "setResult() requires a value");
    if (JS_SetModuleResult(ctx, module->def, argv[0]) < 0)
        return JS_EXCEPTION;
    return JS_UNDEFINED;
}

static JSValue js_module_set_export(JSContext *ctx, JSValueConst this_val,
                                    int argc, JSValueConst *argv, int accessor)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    JSAtom name;
    int result;
    if (!module)
        return JS_EXCEPTION;
    if (argc < 2 || !JS_IsString(argv[0]))
        return JS_ThrowTypeError(ctx, "%s() requires a name and %s",
            accessor ? "setExportGetter" : "setExport", accessor ? "getter" : "value");
    name = JS_ValueToAtom(ctx, argv[0]);
    if (name == JS_ATOM_NULL)
        return JS_EXCEPTION;
    result = accessor
        ? JS_SetModuleRuntimeExportGetter(ctx, module->def, name, JS_DupValue(ctx, argv[1]))
        : JS_SetModuleRuntimeExport(ctx, module->def, name, JS_DupValue(ctx, argv[1]));
    JS_FreeAtom(ctx, name);
    if (result < 0)
        return JS_EXCEPTION;
    return JS_NewBool(ctx, result != 0);
}

static JSValue js_module_enable_open_exports(JSContext *ctx,
                                             JSValueConst this_val,
                                             int argc, JSValueConst *argv)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    (void) argc;
    (void) argv;
    if (!module)
        return JS_EXCEPTION;
    if (JS_SetModuleOpenExports(ctx, module->def, true) < 0)
        return JS_EXCEPTION;
    return JS_UNDEFINED;
}

static JSValue js_module_hide_namespace_export(JSContext *ctx,
                                               JSValueConst this_val,
                                               int argc, JSValueConst *argv)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    JSAtom name;
    int result;
    if (!module)
        return JS_EXCEPTION;
    if (argc < 1 || !JS_IsString(argv[0]))
        return JS_ThrowTypeError(ctx, "hideNamespaceExport() requires a name");
    name = JS_ValueToAtom(ctx, argv[0]);
    if (name == JS_ATOM_NULL)
        return JS_EXCEPTION;
    result = JS_HideModuleNamespaceExport(ctx, module->def, name);
    JS_FreeAtom(ctx, name);
    return result < 0 ? JS_EXCEPTION : JS_UNDEFINED;
}

static JSValue js_module_eval_sync(JSContext *ctx, JSValueConst this_val,
                                   int argc, JSValueConst *argv)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if (!module)
        return JS_EXCEPTION;
    if (JS_EvalModuleSync(ctx,
                          JS_DupValue(ctx, JS_MKPTR(JS_TAG_MODULE, module->def))) < 0)
        return JS_EXCEPTION;
    return JS_UNDEFINED;
}

static JSValue js_module_transaction_prepare(JSContext *ctx,
                                             JSValueConst this_val,
                                             int argc, JSValueConst *argv,
                                             int restore)
{
    tjs_module_transaction_t *transaction = js_module_transaction_get(ctx, this_val);
    const char **host_names = NULL;
    size_t host_count = 0, length = 0, filename_length;
    const char *source = NULL;
    char *source_copy = NULL;
    JSValue compiled, result;
    const char *filename = NULL;
    const char *operation = restore ? "restore" : "compile";
    bool source_is_string = false;
    int64_t array_length, index;
    if (!transaction)
        return JS_EXCEPTION;
    if (argc < 2 || !JS_IsString(argv[1]))
        goto invalid_arguments;
    filename = JS_ToCStringLen(ctx, &filename_length, argv[1]);
    if (!filename)
        goto fail;
    if (memchr(filename, '\0', filename_length)) {
        JS_ThrowTypeError(ctx, "%s() module id cannot contain NUL", operation);
        goto fail;
    }
    if (argc >= 3 && !JS_IsUndefined(argv[2])) {
        if (!JS_IsArray(argv[2]))
            goto invalid_hosts;
        if (JS_GetLength(ctx, argv[2], &array_length) < 0)
            goto fail;
        if (array_length < 0 || (uint64_t)array_length > UINT16_MAX ||
            (uint64_t)array_length > SIZE_MAX / sizeof(*host_names))
            goto too_many_hosts;
        if (array_length != 0) {
            host_names = malloc((size_t)array_length * sizeof(*host_names));
            if (!host_names)
                goto oom;
        }
        for (index = 0; index < array_length; index++) {
            JSValue name = JS_GetPropertyUint32(ctx, argv[2], (uint32_t)index);
            const char *host_name;
            size_t name_length;
            if (JS_IsException(name))
                goto fail;
            if (!JS_IsString(name)) {
                JS_FreeValue(ctx, name);
                goto invalid_hosts;
            }
            host_name = JS_ToCStringLen(ctx, &name_length, name);
            JS_FreeValue(ctx, name);
            if (!host_name)
                goto fail;
            if (memchr(host_name, '\0', name_length)) {
                JS_FreeCString(ctx, host_name);
                goto invalid_hosts;
            }
            host_names[host_count++] = host_name;
        }
    }
    if (restore) {
        if (!JS_IsArrayBuffer(argv[0]) &&
            JS_GetTypedArrayType(argv[0]) != JS_TYPED_ARRAY_UINT8)
            goto invalid_source;
        source = (const char *)JS_GetAnyBuffer(ctx, &length, argv[0]);
        if (!source && JS_HasException(ctx))
            goto fail;
        if (length == SIZE_MAX)
            goto too_large;
        source_copy = malloc(length ? length : 1);
        if (!source_copy)
            goto oom;
        if (length)
            memcpy(source_copy, source, length);
        source = source_copy;
    } else if (JS_IsString(argv[0])) {
        source_is_string = true;
        source = JS_ToCStringLen(ctx, &length, argv[0]);
        if (!source)
            goto fail;
    } else {
        source = (const char *)JS_GetAnyBuffer(ctx, &length, argv[0]);
        if (!source && JS_HasException(ctx))
            goto fail;
        if (!source)
            goto invalid_source;
        if (length == SIZE_MAX)
            goto too_large;
        source_copy = malloc(length + 1);
        if (!source_copy)
            goto oom;
        if (length)
            memcpy(source_copy, source, length);
        source_copy[length] = 0;
        source = source_copy;
    }
    compiled = restore
        ? JS_ReadModuleStaged(ctx, transaction->txn, (const uint8_t *)source,
                              length, filename, host_names, host_count)
        : JS_EvalModuleStaged(ctx, transaction->txn, source, length,
                              filename, host_names, host_count);
    if (JS_IsException(compiled))
        goto fail;
    result = module_new(ctx, (JSModuleDef *)JS_VALUE_GET_PTR(compiled), this_val);
    JS_FreeValue(ctx, compiled);
    if (JS_IsException(result))
        goto fail;
    if (source_is_string)
        JS_FreeCString(ctx, source);
    free(source_copy);
    for (size_t i = 0; i < host_count; i++)
        JS_FreeCString(ctx, host_names[i]);
    free(host_names);
    JS_FreeCString(ctx, filename);
    return result;
invalid_arguments:
    JS_ThrowTypeError(ctx, "%s() requires content and module id", operation);
    goto fail;
too_many_hosts:
    JS_ThrowRangeError(ctx, "%s() too many module host bindings", operation);
    goto fail;
invalid_hosts:
    JS_ThrowTypeError(ctx, "%s() hostNames must be an array of strings", operation);
    goto fail;
invalid_source:
    JS_ThrowTypeError(ctx, "%s() content must be %s", operation,
                      restore ? "a Uint8Array or ArrayBuffer" :
                                "a string or UTF-8 bytes");
    goto fail;
too_large:
    JS_ThrowRangeError(ctx, "%s() content too large", operation);
    goto fail;
oom:
    JS_ThrowOutOfMemory(ctx);
fail: {
    JSValue exception = JS_GetException(ctx);
    if (source_is_string && source)
        JS_FreeCString(ctx, source);
    free(source_copy);
    for (size_t i = 0; i < host_count; i++)
        JS_FreeCString(ctx, host_names[i]);
    free(host_names);
    if (filename)
        JS_FreeCString(ctx, filename);
    if (JS_RollbackModuleTransaction(ctx, transaction->txn) < 0)
        JS_FreeValue(ctx, JS_GetException(ctx));
    return JS_Throw(ctx, exception);
}
}

static JSValue js_module_transaction_commit(JSContext *ctx,
                                            JSValueConst this_val,
                                            int argc, JSValueConst *argv)
{
    tjs_module_transaction_t *transaction = js_module_transaction_get(ctx, this_val);
    if (!transaction)
        return JS_EXCEPTION;
    if (JS_CommitModuleTransaction(ctx, transaction->txn) < 0)
        return JS_EXCEPTION;
    return JS_UNDEFINED;
}

static JSValue js_module_transaction_rollback(JSContext *ctx,
                                              JSValueConst this_val,
                                              int argc, JSValueConst *argv)
{
    tjs_module_transaction_t *transaction = js_module_transaction_get(ctx, this_val);
    if (!transaction)
        return JS_EXCEPTION;
    if (JS_RollbackModuleTransaction(ctx, transaction->txn) < 0)
        return JS_EXCEPTION;
    return JS_UNDEFINED;
}

static JSValue js_engine_create_module_transaction(JSContext *ctx,
                                                   JSValueConst this_val,
                                                   int argc, JSValueConst *argv)
{
    JSModuleTransaction *native_transaction = JS_NewModuleTransaction(ctx);
    JSValue object;
    tjs_module_transaction_t *transaction;
    if (!native_transaction)
        return JS_EXCEPTION;
    object = JS_NewObjectClass(ctx, js_module_transaction_class_id);
    if (JS_IsException(object)) {
        JS_FreeModuleTransaction(JS_GetRuntime(ctx), native_transaction);
        return object;
    }
    transaction = js_malloc(ctx, sizeof(*transaction));
    if (!transaction) {
        JS_FreeValue(ctx, object);
        JS_FreeModuleTransaction(JS_GetRuntime(ctx), native_transaction);
        return JS_ThrowOutOfMemory(ctx);
    }
    transaction->txn = native_transaction;
    transaction->ctx = ctx;
    JS_SetOpaque(object, transaction);
    return object;
}

static void *free_js_malloc(JSRuntime *rt, void *opaque, void *ptr, size_t size) {
    if (size == 0) { js_free_rt(rt, ptr); return NULL; }
    return js_realloc_rt(rt, ptr, size);
}

static JSValue js_module_dump(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv){
    tjs_module_t* mt = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if(!mt) return JS_EXCEPTION;

    int flags = JS_WRITE_OBJ_BYTECODE | JS_WRITE_OBJ_REFERENCE;
    if (argc != 0 && -1 == JS_ToInt32(ctx, &flags, argv[0])) {
        return JS_ThrowTypeError(ctx, "invalid flags. expect number mask or undefined");
    }

    size_t len = 0;
    uint8_t *data = JS_WriteObject(ctx, &len, JS_MKPTR(JS_TAG_MODULE, mt->def), flags);
    if(!data) return JS_EXCEPTION;

    JSValue buffer = JS_NewArrayBuffer(ctx, data, len, 0, free_js_malloc, NULL, false);
    if (JS_IsException(buffer))
        js_free(ctx, data);
    return buffer;
}

static JSValue js_module_get_meta(JSContext* ctx, JSValueConst this_val){
    tjs_module_t* mt = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if(!mt) return JS_EXCEPTION;
    return JS_GetImportMeta(ctx, mt->def);
}

static JSValue js_module_mark_meta_initialized(JSContext *ctx,
                                              JSValueConst this_val,
                                              int argc, JSValueConst *argv)
{
    tjs_module_t *module = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    (void) argc;
    (void) argv;
    if (!module)
        return JS_EXCEPTION;
    if (JS_MarkModuleImportMetaInitialized(ctx, module->def) < 0)
        return JS_EXCEPTION;
    return JS_UNDEFINED;
}

JSModuleDef* tjs__module_getdef(JSContext* ctx, JSValueConst this_val){
    tjs_module_t* mt = JS_GetOpaque2(ctx, this_val, js_module_class_id);
    if (!mt) return NULL;
    return mt->def;
}

JSValue tjs__new_module(JSContext* ctx, JSModuleDef* mt){
    return module_new(ctx, mt, JS_UNDEFINED);
}

static const JSClassDef js_module_class = {
    "Module",
    .finalizer = js_module_finalizer,
    .gc_mark = js_module_gc_mark,
};

static const JSClassDef js_module_transaction_class = {
    "ModuleTransaction",
    .finalizer = js_module_transaction_finalizer,
};

static const JSClassDef js_module_hooks_class = {
    "ModuleHooks",
    .finalizer = js_module_hooks_finalizer,
};

static const JSCFunctionListEntry js_module_proto_funcs[] = {
    JS_CGETSET_DEF("ptr", js_module_get_ptr, NULL),
    JS_CFUNC_DEF("dump", 0, js_module_dump),
    JS_CGETSET_DEF("meta", js_module_get_meta, NULL),
    JS_CFUNC_DEF("markMetaInitialized", 0, js_module_mark_meta_initialized),
    JS_CGETSET_DEF("namespace", js_module_get_namespace, NULL),
    JS_CGETSET_DEF("requests", js_module_requests, NULL),
    JS_CGETSET_DEF("isAsync", js_module_get_async, NULL),
    JS_CGETSET_DEF("state", js_module_get_state, NULL),
    JS_CGETSET_DEF("result", js_module_get_result, NULL),
    JS_CGETSET_DEF("hasResult", js_module_get_has_result, NULL),
    JS_CFUNC_DEF("eval", 0, js_module_eval),
    JS_CFUNC_DEF("observeEvaluation", 0, js_module_observe_evaluation),
    JS_CFUNC_DEF("evalSync", 0, js_module_eval_sync),
    JS_CFUNC_DEF("resolve", 0, js_module_resolve),
    JS_CFUNC_DEF("bind", 2, js_module_bind),
    JS_CFUNC_DEF("setDependency", 2, js_module_set_dependency),
    JS_CFUNC_DEF("setResult", 1, js_module_set_result),
    JS_CFUNC_MAGIC_DEF("setExport", 2, js_module_set_export, 0),
    JS_CFUNC_MAGIC_DEF("setExportGetter", 2, js_module_set_export, 1),
    JS_CFUNC_DEF("enableOpenExports", 0, js_module_enable_open_exports),
    JS_CFUNC_DEF("hideNamespaceExport", 1, js_module_hide_namespace_export),
    JS_CFUNC_DEF("export", 0, js_module_export),
    JS_CFUNC_DEF("unref", 0, js_module_unref),
};

static const JSCFunctionListEntry js_module_transaction_proto_funcs[] = {
    JS_CFUNC_MAGIC_DEF("compile", 3, js_module_transaction_prepare, 0),
    JS_CFUNC_MAGIC_DEF("restore", 3, js_module_transaction_prepare, 1),
    JS_CFUNC_DEF("commit", 0, js_module_transaction_commit),
    JS_CFUNC_DEF("rollback", 0, js_module_transaction_rollback),
};

static const JSCFunctionListEntry js_module_hooks_proto_funcs[] = {
    JS_CFUNC_DEF("dispose", 0, js_module_hooks_dispose),
};

/* ── Sandbox class ─────────────────────────────────────────────────────── */

static JSClassID js_sandbox_class_id;

static JSValue js_sandbox_ctor(JSContext *ctx, JSValueConst new_target, int argc, JSValueConst *argv) {
    TJSRuntime *trt = TJS_GetRuntime(ctx);

    if (!trt || trt->freeing)
        return tjs_throw_errno_msg(ctx, UV_ESHUTDOWN, "runtime is shutting down");

    App *app = TJS_NewAppInternal(trt, true);
    if (!app)
        return JS_ThrowOutOfMemory(ctx);
    JS_AddIntrinsicBaseObjects(app->ctx);    // should before any intrinsic
    JS_AddIntrinsicEval(app->ctx);

    /* Create the Sandbox JS object */
    JSValue obj = JS_NewObjectClass(ctx, js_sandbox_class_id);
    if (JS_IsException(obj)) {
        JS_InvalidateDebugContext(app->ctx);
        JS_FreeContext(app->ctx);
        list_del(&app->link);
        tjs__free(app);
        return obj;
    }

    TJSSandbox *sb = tjs__mallocz(sizeof(*sb));
    if (!sb) {
        JS_FreeValue(ctx, obj);
        JS_InvalidateDebugContext(app->ctx);
        JS_FreeContext(app->ctx);
        list_del(&app->link);
        tjs__free(app);
        return JS_ThrowOutOfMemory(ctx);
    }
    sb->app = app;
    sb->global = JS_GetGlobalObject(app->ctx);
    sb->trt = trt;

    JS_SetOpaque(obj, sb);
    return obj;
}

static void js_sandbox_finalizer(JSRuntime *rt, JSValueConst val) {
    TJSSandbox *sb = JS_GetOpaque(val, js_sandbox_class_id);
    if (!sb) return;

    JS_FreeValueRT(rt, sb->global);
    sb->global = JS_UNDEFINED;

    App *app = sb->app;
    if (app) {
        /* Logical disposal is separate from JS_FreeContext(): escaped
         * functions must stop creating new evbus ownership immediately, while
         * native callbacks may still retain this raw context pointer. */
        app->context_invalid = true;
        if (!sb->trt->freeing) {
            JS_InvalidateDebugContext(app->ctx);
            /* Native callbacks retain raw context pointers. Keep the context
             * until runtime shutdown has stopped and drained their sources. */
            tjs__evbus_cleanup(app);
            tjs__cancel_timers_for_context(app->trt, app->ctx);
        }
        sb->app = NULL;
    }

    tjs__free(sb);
}

static void js_sandbox_mark(JSRuntime *rt, JSValueConst val, JS_MarkFunc *mark_func) {
    TJSSandbox *sb = JS_GetOpaque(val, js_sandbox_class_id);
    if (sb)
        JS_MarkValue(rt, sb->global, mark_func);
}

static JSClassDef js_sandbox_class = {
    "Sandbox",
    .finalizer = js_sandbox_finalizer,
    .gc_mark = js_sandbox_mark,
};

enum {
    SANDBOX_INTRINSIC_DATE         = 1u << 0,
    SANDBOX_INTRINSIC_REGEXP       = 1u << 1,
    SANDBOX_INTRINSIC_JSON         = 1u << 2,
    SANDBOX_INTRINSIC_PROXY        = 1u << 3,
    SANDBOX_INTRINSIC_MAP          = 1u << 4,
    SANDBOX_INTRINSIC_TYPEDARRAYS  = 1u << 5,
    SANDBOX_INTRINSIC_PROMISE      = 1u << 6,
    SANDBOX_INTRINSIC_BIGINT       = 1u << 7,
    SANDBOX_INTRINSIC_WEAKREF      = 1u << 8,
    SANDBOX_INTRINSIC_ATOB         = 1u << 9,
    SANDBOX_INTRINSIC_DOMEXCEPTION = 1u << 10,
    SANDBOX_INTRINSIC_PERFORMANCE  = 1u << 11,
    SANDBOX_INTRINSIC_ALL          = (1u << 12) - 1,
};

static uint32_t sandbox_intrinsic_flag(const char *name, size_t len) {
    static const struct {
        const char *name;
        uint32_t flag;
    } intrinsics[] = {
        {"date",         SANDBOX_INTRINSIC_DATE},
        {"regexp",       SANDBOX_INTRINSIC_REGEXP},
        {"json",         SANDBOX_INTRINSIC_JSON},
        {"proxy",        SANDBOX_INTRINSIC_PROXY},
        {"map",          SANDBOX_INTRINSIC_MAP},
        {"typedarrays",  SANDBOX_INTRINSIC_TYPEDARRAYS},
        {"promise",      SANDBOX_INTRINSIC_PROMISE},
        {"bigint",       SANDBOX_INTRINSIC_BIGINT},
        {"weakref",      SANDBOX_INTRINSIC_WEAKREF},
        {"atob",         SANDBOX_INTRINSIC_ATOB},
        {"domexception", SANDBOX_INTRINSIC_DOMEXCEPTION},
        {"performance",  SANDBOX_INTRINSIC_PERFORMANCE},
    };

    for (size_t i = 0; i < countof(intrinsics); i++) {
        if (strlen(intrinsics[i].name) == len &&
            strncmp(name, intrinsics[i].name, len) == 0) {
            return intrinsics[i].flag;
        }
    }
    return 0;
}

static int sandbox_add_intrinsics(JSContext *ctx, uint32_t flags) {
    /* BaseObjects installs BigInt and the Sandbox constructor installs eval.
     * Reinstalling either intrinsic corrupts an already initialized context. */
    if ((flags & SANDBOX_INTRINSIC_DATE) && JS_AddIntrinsicDate(ctx)) return -1;
    if ((flags & SANDBOX_INTRINSIC_REGEXP) && JS_AddIntrinsicRegExp(ctx)) return -1;
    if ((flags & SANDBOX_INTRINSIC_JSON) && JS_AddIntrinsicJSON(ctx)) return -1;
    if ((flags & SANDBOX_INTRINSIC_PROXY) && JS_AddIntrinsicProxy(ctx)) return -1;
    if ((flags & SANDBOX_INTRINSIC_MAP) && JS_AddIntrinsicMapSet(ctx)) return -1;
    if ((flags & SANDBOX_INTRINSIC_TYPEDARRAYS) && JS_AddIntrinsicTypedArrays(ctx)) return -1;
    if ((flags & SANDBOX_INTRINSIC_PROMISE) && JS_AddIntrinsicPromise(ctx)) return -1;
    if ((flags & SANDBOX_INTRINSIC_WEAKREF) && JS_AddIntrinsicWeakRef(ctx)) return -1;

    /* AToB requires a DOMException prototype in this context. The QuickJS
     * helper only installs it when the runtime class is still unregistered,
     * which is false after the main context has initialized. */
    if ((flags & (SANDBOX_INTRINSIC_ATOB | SANDBOX_INTRINSIC_DOMEXCEPTION)) &&
        JS_AddIntrinsicDOMException(ctx)) return -1;
    if ((flags & SANDBOX_INTRINSIC_ATOB) && JS_AddIntrinsicAToB(ctx)) return -1;
    if ((flags & SANDBOX_INTRINSIC_PERFORMANCE) && JS_AddPerformance(ctx)) return -1;
    return 0;
}

static JSValue sandbox_init_exception(JSContext *ctx, JSContext *sandbox_ctx) {
    if (JS_HasException(sandbox_ctx)) {
        return JS_Throw(ctx, JS_GetException(sandbox_ctx));
    }
    return JS_ThrowInternalError(ctx, "failed to initialize sandbox global");
}

static JSValue js_sandbox_init_global(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    TJSSandbox *sb = JS_GetOpaque2(ctx, this_val, js_sandbox_class_id);
    if (!sb) return JS_EXCEPTION;
    if (sb->g_inited) return JS_ThrowTypeError(ctx, "global already initialized");

    /* Reading the feature array can run getters or string coercion. Mark the
     * operation before any such callback so a reentrant call cannot install
     * intrinsics twice. A failed initializer can leave a partially populated
     * context, so retries would be unsafe too. */
    sb->g_inited = true;
    uint32_t flags = SANDBOX_INTRINSIC_ALL;
    if (argc != 0 && JS_IsArray(argv[0])) {
        flags = 0;
        int64_t arrlen;
        if (JS_GetLength(ctx, argv[0], &arrlen) < 0)
            return JS_EXCEPTION;
        for (int64_t i = 0; i < arrlen; i++) {
            JSValue obj = JS_GetPropertyUint32(ctx, argv[0], i);
            if (JS_IsException(obj))
                return JS_EXCEPTION;
            size_t len;
            const char *name = JS_ToCStringLen(ctx, &len, obj);
            JS_FreeValue(ctx, obj);
            if (!name)
                return JS_EXCEPTION;
            flags |= sandbox_intrinsic_flag(name, len);
            JS_FreeCString(ctx, name);
        }
    }

    if (sandbox_add_intrinsics(sb->app->ctx, flags))
        return sandbox_init_exception(ctx, sb->app->ctx);

    return JS_UNDEFINED;
}

static JSValue js_sandbox_call(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    TJSSandbox *sb = JS_GetOpaque2(ctx, this_val, js_sandbox_class_id);
    if (!sb) return JS_EXCEPTION;

    if (argc < 1 || !JS_IsString(argv[0]))
        return JS_ThrowTypeError(ctx, "call(code: string, name?: string)");

    size_t len;
    const char *code = JS_ToCStringLen(ctx, &len, argv[0]);
    if (!code) return JS_EXCEPTION;

    const char *name = "<sandbox>";
    if (argc >= 2 && JS_IsString(argv[1])) {
        name = JS_ToCString(ctx, argv[1]);
        if (!name) {
            JS_FreeCString(ctx, code);
            return JS_EXCEPTION;
        }
    }

    JSValue ret = JS_Eval(sb->app->ctx, code, len, name,
        JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_BACKTRACE_BARRIER);

    if (argc >= 2 && JS_IsString(argv[1]))
        JS_FreeCString(ctx, name);
    JS_FreeCString(ctx, code);

    return ret;
}

static JSValue js_sandbox_get_global(JSContext *ctx, JSValueConst this_val) {
    TJSSandbox *sb = JS_GetOpaque2(ctx, this_val, js_sandbox_class_id);
    if (!sb) return JS_EXCEPTION;
    return JS_DupValue(ctx, sb->global);
}

static JSValue js_sandbox_loadModule(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    TJSSandbox *sb = JS_GetOpaque2(ctx, this_val, js_sandbox_class_id);
    if (!sb) return JS_EXCEPTION;

    if (argc < 1 || !JS_IsString(argv[0]))
        return JS_ThrowTypeError(ctx, "loadModule(code: string, name: string)");

    size_t len;
    const char *code = JS_ToCStringLen(ctx, &len, argv[0]);
    if (!code) return JS_EXCEPTION;

    const char *name = "<sandbox-module>";
    if (argc >= 2 && JS_IsString(argv[1])) {
        name = JS_ToCString(ctx, argv[1]);
        if (!name) {
            JS_FreeCString(ctx, code);
            return JS_EXCEPTION;
        }
    }

    JSValue ret = JS_Eval(sb->app->ctx, code, len, name,
        JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY | JS_EVAL_FLAG_BACKTRACE_BARRIER);

    if (argc >= 2 && JS_IsString(argv[1]))
        JS_FreeCString(ctx, name);
    JS_FreeCString(ctx, code);

    if (JS_IsException(ret))
        return ret;

    /* Resolve and eval the module */
    if (JS_ResolveModule(sb->app->ctx, ret) < 0) {
        JS_FreeValue(sb->app->ctx, ret);
        return JS_EXCEPTION;
    }

    JSValue eval_ret = JS_EvalFunction(sb->app->ctx, JS_DupValue(sb->app->ctx, ret));
    JSModuleDef *m = (JSModuleDef *)JS_VALUE_GET_PTR(ret);
    JS_FreeValue(sb->app->ctx, ret);

    if (JS_IsException(eval_ret)) {
        JS_FreeValue(sb->app->ctx, eval_ret);
        return JS_EXCEPTION;
    }
    JS_FreeValue(sb->app->ctx, eval_ret);

    return JS_GetModuleNamespace(sb->app->ctx, m);
}

static const JSCFunctionListEntry js_sandbox_proto_funcs[] = {
    JS_CFUNC_DEF("call", 2, js_sandbox_call),
    JS_CFUNC_DEF("loadModule", 2, js_sandbox_loadModule),
    JS_CFUNC_DEF("initGlobal", 1, js_sandbox_init_global),
    JS_CGETSET_DEF("global", js_sandbox_get_global, NULL),
};

static JSValue tjs_setCanBlock(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    CHECK_IF_IN_SANDBOX();
    JSRuntime *rt = JS_GetRuntime(ctx);
    JS_SetCanBlock(rt, argc > 0 && JS_ToBool(ctx, argv[0]) ? true : false);
    return JS_UNDEFINED;
}

static JSValue tjs_setMemoryLimit(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    uint32_t v;
    CHECK_IF_IN_SANDBOX();

    if (JS_ToUint32(ctx, &v, argv[0])) {
        return JS_EXCEPTION;
    }
    JS_SetMemoryLimit(JS_GetRuntime(ctx), v);
    return JS_UNDEFINED;
}

static JSValue tjs_setMaxStackSize(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    uint32_t v;
    CHECK_IF_IN_SANDBOX();

    if (JS_ToUint32(ctx, &v, argv[0])) {
        return JS_EXCEPTION;
    }
    /* Unchecked, a limit >= the real stack dies on the guard page silently;
     * clamped throws catchable RangeError. Bounds are OS-derived, not sp. */
    bool clamped = false;
    size_t limit = tjs__clamp_stack_size((size_t) v, &clamped);
    if (clamped) {
        /* Report the clamp -- no resource flag may fail silently. Prints the
         * thread's total stack, not the ceiling (= limit). */
        fprintf(stderr,
                "cno: --max-stack-size=%zu does not fit in this thread's %zu-byte stack; "
                "using %zu instead\n",
                (size_t) v,
                tjs__native_stack_total_size(),
                limit);
        fflush(stderr);
    }
    JS_SetMaxStackSize(JS_GetRuntime(ctx), limit);
    return JS_UNDEFINED;
}

/* Return the source/module name at a caller stack level.  QuickJS owns the
 * returned atom, so convert and release it before returning to JavaScript. */
static JSValue tjs_get_script_or_module_name(JSContext *ctx, JSValue this_val,
                                              int argc, JSValue *argv) {
    (void)this_val;
    CHECK_IF_IN_SANDBOX();

    int32_t level = 0;
    if (argc > 0 && !JS_IsUndefined(argv[0]) && JS_ToInt32(ctx, &level, argv[0]) < 0)
        return JS_EXCEPTION;
    if (level < 0)
        return JS_ThrowRangeError(ctx, "stack level must be non-negative");

    JSAtom atom = JS_GetScriptOrModuleName(ctx, level);
    if (atom == JS_ATOM_NULL)
        return JS_NULL;
    const char *name = JS_AtomToCString(ctx, atom);
    if (!name) {
        JS_FreeAtom(ctx, atom);
        return JS_EXCEPTION;
    }
    JSValue result = JS_NewString(ctx, name);
    JS_FreeCString(ctx, name);
    JS_FreeAtom(ctx, atom);
    return result;
}

static JSValue tjs_eval(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    size_t len = 0;
    const char *buf = JS_ToCStringLen(ctx, &len, argv[0]);
    if (!buf) {
        return JS_EXCEPTION;
    }

    // use custom eval flag
    int eval_flags = JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_BACKTRACE_BARRIER;
    if (argc >= 3 && JS_IsNumber(argv[2]))
        JS_ToInt32(ctx, &eval_flags, argv[2]);

    const char *module_name = JS_ToCString(ctx, argv[1]);
    if (!module_name) {
        JS_FreeCString(ctx, buf);
        return JS_EXCEPTION;
    }
    
    JSValue obj = JS_Eval(ctx, buf, len, module_name, eval_flags);
    JS_FreeCString(ctx, module_name);
    JS_FreeCString(ctx, buf);
    return obj;
}

static JSValue tjs_run_outside_evaluation(JSContext *ctx, JSValue this_val,
                                          int argc, JSValue *argv) {
    if (argc < 1 || !JS_IsFunction(ctx, argv[0]))
        return JS_ThrowTypeError(ctx, "runOutsideEvaluation requires a callback");

    JSRuntime *rt = JS_GetRuntime(ctx);
    JSExecutionScope *previous = JS_SetExecutionScope(rt, NULL);
    JSValue result = JS_Call(ctx, argv[0], JS_UNDEFINED, 0, NULL);
    JS_SetExecutionScope(rt, previous);
    return result;
}

static JSValue tjs_serialize(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    size_t len = 0;
    int flags = JS_WRITE_OBJ_BYTECODE | JS_WRITE_OBJ_REFERENCE;

    if (argc == 0) return JS_ThrowTypeError(ctx, "missing argument");

    if (argc >= 2 && -1 == JS_ToInt32(ctx, &flags, argv[1])) {
        return JS_ThrowTypeError(ctx, "invalid flags. expect number mask or undefined");
    }

    uint8_t *buf = JS_WriteObject(ctx, &len, argv[0], flags);
    if (!buf) {
        return JS_EXCEPTION;
    }
    /* TJS_NewUint8Array takes ownership of buf and frees it (via tjs__buf_realloc)
     * on every path, including failure. No manual js_free here. */
    return TJS_NewUint8Array(ctx, buf, len);
}

static JSValue tjs_deserialize(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    size_t len = 0;
    int flags = JS_READ_OBJ_BYTECODE | JS_READ_OBJ_REFERENCE | JS_READ_OBJ_SAB;
    if (argc == 0) return JS_ThrowTypeError(ctx, "deserialize() requires bytecode");
    if (argc >= 2 && !JS_IsUndefined(argv[1])) {
        int extra_flags;
        if (-1 == JS_ToInt32(ctx, &extra_flags, argv[1])) {
            return JS_ThrowTypeError(ctx, "invalid flags. expect number mask or undefined");
        }
        flags |= extra_flags;
    }
    const uint8_t *buf = JS_GetUint8Array(ctx, &len, argv[0]);
    if (!buf) {
        return JS_EXCEPTION;
    }
    JSValue ret = JS_ReadObject(ctx, buf, len, flags);
    if (JS_IsException(ret)) {
        return ret;
    }
    switch (JS_VALUE_GET_NORM_TAG(ret)){
        case JS_TAG_MODULE: {
            JSValue result = module_new(ctx, (JSModuleDef*)JS_VALUE_GET_PTR(ret), JS_UNDEFINED);
            JS_FreeValue(ctx, ret);  // Release the module JSValue wrapper
            return result;
        }
        case JS_TAG_FUNCTION_BYTECODE:
            // Explicit handling (was fallthrough to default)
            return ret;
        default:
            return ret;
    }
}

/* Runs a JS_Eval(COMPILE_ONLY) value (script or module): js_module_eval's
 * counterpart, for values round-tripped through serialize/deserialize. */
static JSValue tjs_eval_compiled(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc < 1) return JS_ThrowTypeError(ctx, "evalCompiled(compiledValue) requires 1 argument");
    return JS_EvalFunction(ctx, JS_DupValue(ctx, argv[0]));
}

static void tjs__module_dynamic_import(JSContext *ctx, const char *basename,
                                       const char *filename, JSValue token,
                                       JSValueConst attributes, void *opaque) {
    TJSRuntime *trt = opaque;
    JSValue callback = JS_DupValue(ctx, trt->module.dynamic_importer);
    JSValue args[] = { JS_UNDEFINED, JS_UNDEFINED, JS_UNDEFINED };
    JSValue promise = JS_EXCEPTION;
    JSValue exception = JS_UNDEFINED;

    args[0] = JS_NewString(ctx, filename);
    if (JS_IsException(args[0])) goto done;
    args[1] = basename ? JS_NewString(ctx, basename) : JS_NULL;
    if (JS_IsException(args[1])) goto done;
    args[2] = JS_IsUndefined(attributes)
        ? JS_NewObjectProto(ctx, JS_NULL) : JS_DupValue(ctx, attributes);
    if (JS_IsException(args[2])) goto done;

    promise = JS_Call(ctx, callback, JS_UNDEFINED, countof(args), args);
    if (!JS_IsException(promise) && !JS_IsPromise(promise)) {
        JS_FreeValue(ctx, promise);
        promise = JS_ThrowTypeError(ctx, "dynamicImport hook must return a Promise");
    }

done:
    if (JS_IsException(promise)) exception = JS_GetException(ctx);
    for (int argument_index = 0; argument_index < countof(args); argument_index++)
        JS_FreeValue(ctx, args[argument_index]);
    JS_FreeValue(ctx, callback);
    JS_FinishDynamicImport(ctx, token, promise, exception);
}

static JSValue tjs__override_module_options(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if(argc == 0 || !JS_IsObject(argv[0])){
        return JS_ThrowTypeError(ctx, "options must be an object");
    }

    CHECK_IF_IN_SANDBOX();

    TJSRuntime* trt = TJS_GetRuntime(ctx);
    assert(trt != NULL);
    const char *names[] = { "load", "resolve", "init", "attrchk" };
    JSValue *slots[] = { &trt->module.loader, &trt->module.resolver,
                        &trt->module.metaloader, &trt->module.attrchecker };
    JSValue hooks[] = { JS_UNDEFINED, JS_UNDEFINED, JS_UNDEFINED, JS_UNDEFINED };
    JSValue old_hooks[] = { JS_UNDEFINED, JS_UNDEFINED,
                            JS_UNDEFINED, JS_UNDEFINED };
    JSValue handle = JS_UNDEFINED;
    tjs_module_hooks_t *lease;
    uint64_t generation;
    JSValue dynamic_importer = JS_GetPropertyStr(ctx, argv[0], "dynamicImport");
    if (JS_IsException(dynamic_importer)) goto fail;
    if (!JS_IsUndefined(dynamic_importer) && !JS_IsFunction(ctx, dynamic_importer)) {
        JS_ThrowTypeError(ctx, "dynamicImport hook must be a function or undefined");
        goto fail;
    }
    for (int hook_index = 0; hook_index < countof(hooks); hook_index++) {
        hooks[hook_index] = JS_GetPropertyStr(ctx, argv[0], names[hook_index]);
        if (JS_IsException(hooks[hook_index])) goto fail;
    }

    if (trt->module.hook_generation == UINT64_MAX) {
        JS_ThrowInternalError(ctx, "module hook generation exhausted");
        goto fail;
    }

    handle = JS_NewObjectClass(ctx, js_module_hooks_class_id);
    if (JS_IsException(handle)) goto fail;
    lease = js_malloc(ctx, sizeof(*lease));
    if (!lease) {
        JS_FreeValue(ctx, handle);
        handle = JS_UNDEFINED;
        JS_ThrowOutOfMemory(ctx);
        goto fail;
    }
    generation = trt->module.hook_generation + 1;
    lease->generation = generation;
    JS_SetOpaque(handle, lease);

    for (int hook_index = 0; hook_index < countof(hooks); hook_index++) {
        if (JS_IsFunction(ctx, hooks[hook_index])) {
            old_hooks[hook_index] = *slots[hook_index];
            *slots[hook_index] = hooks[hook_index];
            hooks[hook_index] = JS_UNDEFINED;
        } else if (slots[hook_index] == &trt->module.metaloader &&
                   JS_IsNull(hooks[hook_index])) {
            old_hooks[hook_index] = *slots[hook_index];
            *slots[hook_index] = JS_UNDEFINED;
        }
    }

    JSValue old_dynamic_importer = trt->module.dynamic_importer;
    trt->module.dynamic_importer = dynamic_importer;
    JS_SetDynamicImportFunc(trt->rt,
        JS_IsUndefined(dynamic_importer) ? NULL : tjs__module_dynamic_import, trt);
    for (int hook_index = 0; hook_index < countof(hooks); hook_index++) {
        JS_FreeValue(ctx, hooks[hook_index]);
        JS_FreeValue(ctx, old_hooks[hook_index]);
    }
    JS_FreeValue(ctx, old_dynamic_importer);
    trt->module.hook_generation = generation;
    trt->module.hook_owner = generation;

    return handle;
fail: {
    JSValue exception = JS_GetException(ctx);
    for (int hook_index = 0; hook_index < countof(hooks); hook_index++)
        JS_FreeValue(ctx, hooks[hook_index]);
    JS_FreeValue(ctx, dynamic_importer);
    JS_FreeValue(ctx, handle);
    return JS_Throw(ctx, exception);
}
}

static JSValue tjs__getset_promise_hook(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    CHECK_IF_IN_SANDBOX();
    TJSRuntime* trt = TJS_GetRuntime(ctx);

    if (argc == 0) return JS_DupValue(ctx, trt->builtins.promise_hook_fn);

    if (JS_IsUndefined(trt->builtins.promise_hook_fn)) {
        JS_SetPromiseHook(JS_GetRuntime(ctx), tjs__promise_hook, trt);
    } else {
        JS_FreeValue(ctx, trt->builtins.promise_hook_fn);
    }

    if (JS_IsFunction(ctx, argv[0])) {
        trt->builtins.promise_hook_fn = JS_DupValue(ctx, argv[0]);
    } else {
        JS_SetPromiseHook(JS_GetRuntime(ctx), NULL, NULL);
        trt->builtins.promise_hook_fn = JS_UNDEFINED;
    }
    return JS_UNDEFINED;
}

/* process.nextTick checkpoint */
static JSValue tjs__set_nexttick_drain(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    CHECK_IF_IN_SANDBOX();
    TJSRuntime* trt = TJS_GetRuntime(ctx);

    JS_FreeValue(ctx, trt->builtins.nexttick_drain_fn);
    if (argc > 0 && JS_IsFunction(ctx, argv[0])) {
        trt->builtins.nexttick_drain_fn = JS_DupValue(ctx, argv[0]);
    } else {
        /* Unregistering: drop any pending flag too, or the checkpoint would
         * keep looping on a drain that no longer exists. */
        trt->builtins.nexttick_drain_fn = JS_UNDEFINED;
        trt->jobs.ticks_pending = false;
    }
    return JS_UNDEFINED;
}

static JSValue tjs__notify_nexttick(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    TJSRuntime* trt = TJS_GetRuntime(ctx);
    if (!trt || trt->freeing) return JS_UNDEFINED;
    trt->jobs.ticks_pending = true;
    return JS_UNDEFINED;
}

void tjs__run_next_ticks(TJSRuntime* trt) {
    if (!trt->jobs.ticks_pending || trt->jobs.ticks_draining || trt->jobs.paused) {
        return;
    }
    if (JS_IsUndefined(trt->builtins.nexttick_drain_fn)) {
        /* No drain registered: DROP the flag rather than leave it set. */
        trt->jobs.ticks_pending = false;
        return;
    }

    JSContext* ctx = trt->main_ctx;

    /* Cleared before the call so a tick callback can re-raise it. */
    trt->jobs.ticks_pending = false;
    trt->jobs.ticks_draining = true;
    JSValue ret = JS_Call(ctx, trt->builtins.nexttick_drain_fn, JS_UNDEFINED, 0, NULL);
    trt->jobs.ticks_draining = false;

    if (JS_IsException(ret)) {
        /* The drain rethrows only without an 'uncaughtException' listener;
         * route that like a failed promise job (same path, same exit code). */
        JSValue js_err = JS_GetException(ctx);
        if (JS_IsUncatchableError(js_err)) {
            tjs__stop_uncatchable_error(ctx, js_err);
        } else {
            JSValue retv = tjs__dispatch_event(ctx, EV_JOB_EXCEPTION, js_err);
            if (JS_IsException(retv)) {
                TJS_DumpException(ctx);
            }
            if (JS_IsException(retv) || (JS_IsBool(retv) && !JS_VALUE_GET_BOOL(retv))) {
                TJS_Stop(trt);
            }
            JS_FreeValue(ctx, retv);
        }
        JS_FreeValue(ctx, js_err);
    } else {
        JS_FreeValue(ctx, ret);
    }
}

static JSValue tjs_encodeString(JSContext *ctx, JSValue this_val, int argc, JSValue *argv){
    if(argc == 0 || !JS_IsString(argv[0])){
        return JS_ThrowTypeError(ctx, "argument must be a string");
    }

    size_t slen;
    const char* str = JS_ToCStringLen(ctx, &slen, argv[0]);
    if (!str) {
        return JS_EXCEPTION;
    }
    JSValue buffer = JS_NewUint8ArrayCopy(ctx, (uint8_t*)str, slen);
    JS_FreeCString(ctx, str);
    return buffer;
}

static JSValue tjs_new_shared_bytes_copy(JSContext *ctx, const uint8_t *src, size_t len) {
	if (len >= INT32_MAX)
		return JS_ThrowRangeError(ctx, "buffer too large");

	uint8_t *data = tjs__sab_alloc(NULL, len + 1);
	if (!data)
		return JS_ThrowOutOfMemory(ctx);
	if (len)
		memcpy(data, src, len);
	data[len] = 0;

	JSValue buffer = JS_NewArrayBuffer(ctx, data, len + 1, 0, NULL, NULL, true);
	tjs__sab_free(NULL, data);
	if (JS_IsException(buffer))
		return buffer;

	JSValue args[] = { buffer, JS_NewInt64(ctx, 0), JS_NewInt64(ctx, len) };
	JSValue bytes = JS_NewTypedArray(ctx, 3, args, JS_TYPED_ARRAY_UINT8);
	JS_FreeValue(ctx, buffer);
	return bytes;
}

static JSValue tjs_toSharedBytes(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
	if (argc == 0)
		return JS_ThrowTypeError(ctx, "argument must be a string or byte buffer");

	if (JS_IsString(argv[0])) {
		size_t len = 0;
		const char *str = JS_ToCStringLen(ctx, &len, argv[0]);
		if (!str)
			return JS_EXCEPTION;
		JSValue bytes = tjs_new_shared_bytes_copy(ctx, (const uint8_t *)str, len);
		JS_FreeCString(ctx, str);
		return bytes;
	}

	size_t len = 0;
	uint8_t *data = JS_GetAnyBuffer(ctx, &len, argv[0]);
	if (!data)
		return JS_ThrowTypeError(ctx, "argument must be a string or byte buffer");
	return tjs_new_shared_bytes_copy(ctx, data, len);
}

static JSValue tjs_decodeString(JSContext *ctx, JSValue this_val, int argc, JSValue *argv){
    if(argc == 0){
typerr:
        return JS_ThrowTypeError(ctx, "argument must be an ArrayBuffer or Uint8Array");
    }

    uint8_t* buf = NULL;
    size_t buflen = 0;
    if (JS_GetTypedArrayType(argv[0]) != -1){
        buf = JS_GetUint8Array(ctx, &buflen, argv[0]);
    } else if (JS_IsArrayBuffer(argv[0])) {
        buf = JS_GetArrayBuffer(ctx, &buflen, argv[0]);
    }

    if (!buf){
        goto typerr;
    }

    JSValue str = JS_NewStringLen(ctx, (char*)buf, buflen);
    return str;
}

static JSValue tjs_encodeU16String(JSContext* ctx, JSValue this_val, int argc, JSValue* argv){
    if(argc == 0 || !JS_IsString(argv[0])){
        return JS_ThrowTypeError(ctx, "argument must be a string");
    }

    size_t slen;
    const uint16_t* str = JS_ToCStringLenUTF16(ctx, &slen, argv[0]);
    if (!str) {
        return JS_EXCEPTION;
    }
    JSValue buffer = JS_NewArrayBufferCopy(ctx, (const uint8_t*)str, slen *2);
    JS_FreeCStringUTF16(ctx, str);

    // to Uint16Array
    JSValue global = JS_GetGlobalObject(ctx);
    JSValue u16arrctor = JS_GetPropertyStr(ctx, global, "Uint16Array");
    if (!JS_IsFunction(ctx, u16arrctor)) {
        JS_FreeValue(ctx, u16arrctor);
        JS_FreeValue(ctx, global);
        JS_FreeValue(ctx, buffer);
        return JS_ThrowTypeError(ctx, "Uint16Array constructor not found");
    }
    JSValue u16arr = JS_CallConstructor(ctx, u16arrctor, 1, (JSValueConst[]) { buffer });
    JS_FreeValue(ctx, buffer);
    JS_FreeValue(ctx, u16arrctor);
    JS_FreeValue(ctx, global);

    return u16arr;
}

static JSValue tjs_decodeU16String(JSContext *ctx, JSValue this_val, int argc, JSValue *argv){
    if(argc == 0){
typerr:
        return JS_ThrowTypeError(ctx, "argument must be an ArrayBuffer or Uint16Array");
    }

    size_t buflen;
    uint8_t* u8 = JS_GetAnyBuffer(ctx, &buflen, argv[0]);
    if (!u8){
        goto typerr;
    }

    size_t u16len = buflen /2;
    JSValue str = JS_NewStringUTF16(ctx, (uint16_t*)u8, u16len);
    return str;
}


static JSValue tjs_proimise_result(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv) {
    if (argc == 0 || !JS_IsPromise(argv[0])) {
        return JS_ThrowTypeError(ctx, "argument must be a Promise");
    }

    JSPromiseStateEnum state = JS_PromiseState(ctx, argv[0]);
    JSValue err;
    switch (state) {
        case JS_PROMISE_PENDING:
        return JS_NULL;

        case JS_PROMISE_FULFILLED:
        return JS_PromiseResult(ctx, argv[0]);

        case JS_PROMISE_REJECTED:
            err = JS_PromiseResult(ctx, argv[0]);
        return JS_Throw(ctx, err);

        default: abort();
    }
}


static JSValue tjs_isArrayBuffer(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    return JS_NewBool(ctx, argc >= 1 && JS_IsArrayBuffer(argv[0]));
}

static JSValue tjs_isProxy(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    return JS_NewBool(ctx, argc >= 1 && JS_IsProxy(argv[0]));
}

#define TJS_ENGINE_PREDICATE(name, predicate) \
    static JSValue tjs_##name(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) { \
        return JS_NewBool(ctx, argc >= 1 && predicate(argv[0])); \
    }

TJS_ENGINE_PREDICATE(isDataView, JS_IsDataView)
TJS_ENGINE_PREDICATE(isAsyncFunction, JS_IsAsyncFunction)
TJS_ENGINE_PREDICATE(isArgumentsObject, JS_IsArgumentsObject)
TJS_ENGINE_PREDICATE(isGeneratorFunction, JS_IsGeneratorFunction)
TJS_ENGINE_PREDICATE(isGeneratorObject, JS_IsGeneratorObject)
TJS_ENGINE_PREDICATE(isMapIterator, JS_IsMapIterator)
TJS_ENGINE_PREDICATE(isSetIterator, JS_IsSetIterator)
TJS_ENGINE_PREDICATE(isModuleNamespaceObject, JS_IsModuleNamespaceObject)
TJS_ENGINE_PREDICATE(isDate, JS_IsDate)
TJS_ENGINE_PREDICATE(isError, JS_IsError)
TJS_ENGINE_PREDICATE(isMap, JS_IsMap)
TJS_ENGINE_PREDICATE(isPromise, JS_IsPromise)
TJS_ENGINE_PREDICATE(isRegExp, JS_IsRegExp)
TJS_ENGINE_PREDICATE(isSet, JS_IsSet)
TJS_ENGINE_PREDICATE(isWeakMap, JS_IsWeakMap)
TJS_ENGINE_PREDICATE(isWeakRef, JS_IsWeakRef)
TJS_ENGINE_PREDICATE(isWeakSet, JS_IsWeakSet)

#undef TJS_ENGINE_PREDICATE

static JSValue tjs_getModuleNamespaceExportDescriptor(JSContext *ctx, JSValue this_val,
                                                       int argc, JSValue *argv) {
    JSPropertyDescriptor descriptor;
    JSAtom name;
    JSValue object;
    int found, result = 0;
    if (argc < 2 || !JS_IsString(argv[1]))
        return JS_ThrowTypeError(ctx, "getModuleNamespaceExportDescriptor() requires a namespace and name");
    name = JS_ValueToAtom(ctx, argv[1]);
    if (name == JS_ATOM_NULL)
        return JS_EXCEPTION;
    found = JS_GetModuleNamespaceExportDescriptor(ctx, &descriptor, argv[0], name);
    JS_FreeAtom(ctx, name);
    if (found < 0)
        return JS_EXCEPTION;
    if (!found)
        return JS_UNDEFINED;
    object = JS_NewObject(ctx);
    if (!JS_IsException(object)) {
        if (descriptor.flags & JS_PROP_GETSET) {
            result = JS_DefinePropertyValueStr(ctx, object, "get",
                JS_DupValue(ctx, descriptor.getter), JS_PROP_C_W_E);
            if (result >= 0)
                result = JS_DefinePropertyValueStr(ctx, object, "set",
                    JS_DupValue(ctx, descriptor.setter), JS_PROP_C_W_E);
        } else {
            result = JS_DefinePropertyValueStr(ctx, object, "value",
                JS_DupValue(ctx, descriptor.value), JS_PROP_C_W_E);
            if (result >= 0)
                result = JS_DefinePropertyValueStr(ctx, object, "writable",
                    JS_NewBool(ctx, descriptor.flags & JS_PROP_WRITABLE), JS_PROP_C_W_E);
        }
        if (result >= 0)
            result = JS_DefinePropertyValueStr(ctx, object, "enumerable",
                JS_NewBool(ctx, descriptor.flags & JS_PROP_ENUMERABLE), JS_PROP_C_W_E);
        if (result >= 0)
            result = JS_DefinePropertyValueStr(ctx, object, "configurable",
                JS_NewBool(ctx, descriptor.flags & JS_PROP_CONFIGURABLE), JS_PROP_C_W_E);
        if (result < 0) {
            JS_FreeValue(ctx, object);
            object = JS_EXCEPTION;
        }
    }
    JS_FreeValue(ctx, descriptor.value);
    JS_FreeValue(ctx, descriptor.getter);
    JS_FreeValue(ctx, descriptor.setter);
    return object;
}

static JSValue tjs_detachArrayBuffer(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if(argc == 0 || !JS_IsArrayBuffer(argv[0]))
        return JS_ThrowTypeError(ctx, "first argument is not an ArrayBuffer");
    if (JS_IsImmutableArrayBuffer(argv[0]) > 0)
        return JS_ThrowTypeError(ctx, "ArrayBuffer is immutable");
    if (JS_DetachArrayBuffer(ctx, argv[0]) < 0)
        return JS_EXCEPTION;

    return JS_UNDEFINED;
}


static JSValue tjs_immutArrayBuffer(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
    if(argc == 0 || !JS_IsArrayBuffer(argv[0]))
        return JS_ThrowTypeError(ctx, "first argument is not an ArrayBuffer");
    bool immut = argc >= 2 ? JS_ToBool(ctx, argv[1]) : true;
    int ret = JS_SetImmutableArrayBuffer(argv[0], immut);

    return ret == 0 ? JS_UNDEFINED : JS_EXCEPTION;
}

static JSValue tjs_waitIO(JSContext* ctx, JSValue this_val, int argc, JSValue *argv) {
    if (argc == 0 || !JS_IsPromise(argv[0]))
        return JS_ThrowTypeError(ctx, "not a Promise.");

    JSValue abort_check = argc >= 2 && JS_IsFunction(ctx, argv[1]) ? JS_DupValue(ctx, argv[1]) : JS_UNDEFINED;

    TJSRuntime* trt = TJS_GetRuntime(ctx);
    uv_loop_t* loop = TJS_GetLoop(trt);

    // Track nested waitIO depth
    int prev_depth = trt->jobs.waitio_depth++;

    bool aborted = false;
    JSValue abort_exception = JS_UNDEFINED;
    int loop_iterations = 0;
    const int MAX_ITERATIONS = 1000;

    while (JS_PromiseState(ctx, argv[0]) == JS_PROMISE_PENDING) {
        if (JS_IsException(tjs__evaluation_check_interrupt(ctx))) {
            abort_exception = JS_EXCEPTION;
            break;
        }
        // Safety: prevent infinite loops
        if (++loop_iterations > MAX_ITERATIONS) {
            abort_exception = JS_ThrowInternalError(ctx, "waitIO: too many iterations");
            aborted = true;
            break;
        }

        // Run event loop to process I/O
        JSExecutionScope *scope = JS_SetExecutionScope(trt->rt, NULL);
        int uv_result = uv_run(loop, UV_RUN_ONCE);
        JS_SetExecutionScope(trt->rt, scope);
        if (JS_IsException(tjs__evaluation_check_interrupt(ctx))) {
            abort_exception = JS_EXCEPTION;
            break;
        }

        // Check if loop is dead and no pending jobs
        if (uv_result == 0 && uv_loop_alive(loop) == 0 && !JS_IsJobPending(JS_GetRuntime(ctx))) {
            break;
        }

        // Check abort condition if provided
        if (!JS_IsUndefined(abort_check)) {
            JSValue ret = JS_Call(ctx, abort_check, this_val, 0, NULL);
            if (JS_IsException(ret)) {
                abort_exception = JS_EXCEPTION;
                aborted = true;
                break;
            }

            int is_true = JS_IsEqual(ctx, ret, JS_TRUE);
            JS_FreeValue(ctx, ret);

            if (is_true == -1) {
                abort_exception = JS_EXCEPTION;
                aborted = true;
                break;
            }

            if (is_true == 1) {
                aborted = true;
                break;
            }
        }
    }

    // Restore state
    trt->jobs.waitio_depth = prev_depth;
    tjs__notify_work(trt);

    JS_FreeValue(ctx, abort_check);

    // Handle abort exception
    if (!JS_IsUndefined(abort_exception)) {
        return abort_exception;
    }

    // Get final promise state
    JSPromiseStateEnum state = JS_PromiseState(ctx, argv[0]);

    switch (state) {
        case JS_PROMISE_FULFILLED: {
            JSValue result = JS_PromiseResult(ctx, argv[0]);
            return result;  // Already owned reference, don't dup
        }
        case JS_PROMISE_REJECTED: {
            JSValue error = JS_PromiseResult(ctx, argv[0]);
            return JS_Throw(ctx, error);  // Throw consumes the error, don't dup
        }
        case JS_PROMISE_PENDING:
            if (aborted) {
                return JS_ThrowInternalError(ctx, "waitIO aborted");
            }
            return JS_ThrowInternalError(ctx, "waitIO: promise did not settle");
        default:
            abort();
    }
}

static JSValue tjs_get_global_lexvar(JSContext *ctx, JSValue this_val, int argc, JSValue *argv) {
#ifdef CJS_DISABLE_DEBUG
    return JS_ThrowTypeError(ctx, "Debug features are disabled. Please rebuild cjs");
#else
    return JS_GetGlobalLexicalVariables(ctx);
#endif
}

static const JSCFunctionListEntry tjs_engine_funcs[] = {
    TJS_CFUNC_DEF("setCanBlock", 1, tjs_setCanBlock),
    TJS_CFUNC_DEF("setMemoryLimit", 1, tjs_setMemoryLimit),
    TJS_CFUNC_DEF("setMaxStackSize", 1, tjs_setMaxStackSize),
    TJS_CFUNC_DEF("getScriptOrModuleName", 1, tjs_get_script_or_module_name),
    TJS_CFUNC_DEF("eval", 3, tjs_eval),
    TJS_CFUNC_DEF("runOutsideEvaluation", 1, tjs_run_outside_evaluation),
    TJS_CFUNC_DEF("serialize", 2, tjs_serialize),
    TJS_CFUNC_DEF("deserialize", 1, tjs_deserialize),
    TJS_CFUNC_DEF("evalCompiled", 1, tjs_eval_compiled),
    TJS_CFUNC_DEF("onModule", 1, tjs__override_module_options),
	TJS_CFUNC_DEF("promiseHook", 2, tjs__getset_promise_hook),
    TJS_CFUNC_DEF("setNextTickDrain", 1, tjs__set_nexttick_drain),
    TJS_CFUNC_DEF("notifyNextTick", 0, tjs__notify_nexttick),
	TJS_CFUNC_DEF("encodeString", 1, tjs_encodeString),
	TJS_CFUNC_DEF("toSharedBytes", 1, tjs_toSharedBytes),
	TJS_CFUNC_DEF("encodeU16String", 1, tjs_encodeU16String),
    TJS_CFUNC_DEF("decodeString", 1, tjs_decodeString),
    TJS_CFUNC_DEF("decodeU16String", 1, tjs_decodeU16String),
    TJS_CFUNC_DEF("promiseResult", 1, tjs_proimise_result),
    TJS_CFUNC_DEF("isArrayBuffer", 1, tjs_isArrayBuffer),
    TJS_CFUNC_DEF("isProxy", 1, tjs_isProxy),
    TJS_CFUNC_DEF("isDataView", 1, tjs_isDataView),
    TJS_CFUNC_DEF("isAsyncFunction", 1, tjs_isAsyncFunction),
    TJS_CFUNC_DEF("isArgumentsObject", 1, tjs_isArgumentsObject),
    TJS_CFUNC_DEF("isGeneratorFunction", 1, tjs_isGeneratorFunction),
    TJS_CFUNC_DEF("isGeneratorObject", 1, tjs_isGeneratorObject),
    TJS_CFUNC_DEF("isMapIterator", 1, tjs_isMapIterator),
    TJS_CFUNC_DEF("isSetIterator", 1, tjs_isSetIterator),
    TJS_CFUNC_DEF("isModuleNamespaceObject", 1, tjs_isModuleNamespaceObject),
    TJS_CFUNC_DEF("getModuleNamespaceExportDescriptor", 2, tjs_getModuleNamespaceExportDescriptor),
    TJS_CFUNC_DEF("isDate", 1, tjs_isDate),
    TJS_CFUNC_DEF("isError", 1, tjs_isError),
    TJS_CFUNC_DEF("isMap", 1, tjs_isMap),
    TJS_CFUNC_DEF("isPromise", 1, tjs_isPromise),
    TJS_CFUNC_DEF("isRegExp", 1, tjs_isRegExp),
    TJS_CFUNC_DEF("isSet", 1, tjs_isSet),
    TJS_CFUNC_DEF("isWeakMap", 1, tjs_isWeakMap),
    TJS_CFUNC_DEF("isWeakRef", 1, tjs_isWeakRef),
    TJS_CFUNC_DEF("isWeakSet", 1, tjs_isWeakSet),
    TJS_CFUNC_DEF("detachArrayBuffer", 1, tjs_detachArrayBuffer),
    TJS_CFUNC_DEF("setImmutableArrayBuffer", 2, tjs_immutArrayBuffer),
    TJS_CFUNC_DEF("getGlobalLexVar", 0, tjs_get_global_lexvar),
    TJS_CFUNC_DEF("waitIO", 2, tjs_waitIO),
    TJS_CFUNC_DEF("createModuleTransaction", 0, js_engine_create_module_transaction),

    TJS_CONST2("DUMP_BYTECODE", JS_WRITE_OBJ_BYTECODE),
    TJS_CONST2("DUMP_NODEBUG", JS_WRITE_OBJ_STRIP_DEBUG),
    TJS_CONST2("DUMP_RAW_DEBUG", JS_WRITE_OBJ_RAW_DEBUG),
    TJS_CONST2("DUMP_NOSOURCE", JS_WRITE_OBJ_STRIP_SOURCE),
    TJS_CONST2("DUMP_DEEP", JS_WRITE_OBJ_REFERENCE),
    TJS_CONST2("DUMP_LOCAL", JS_WRITE_OBJ_SAB),
    TJS_CONST2("DUMP_DEFAULT", JS_WRITE_OBJ_BYTECODE | JS_WRITE_OBJ_REFERENCE),
    TJS_CONST2("READ_DEFERRED_MODULE", JS_READ_OBJ_DEFERRED_MODULE),

    TJS_CONST2("EVAL_MODULE", JS_EVAL_TYPE_MODULE),
    TJS_CONST2("EVAL_GLOBAL", JS_EVAL_TYPE_GLOBAL),
    TJS_CONST2("EVAL_ASYNC", JS_EVAL_FLAG_ASYNC),
    TJS_CONST2("EVAL_STRICT", JS_EVAL_FLAG_STRICT),
    TJS_CONST2("EVAL_NEW_BACKTRACE", JS_EVAL_FLAG_BACKTRACE_BARRIER),
    TJS_CONST2("EVAL_COMPILE_ONLY", JS_EVAL_FLAG_COMPILE_ONLY),
};

/* clang-format off */
static const JSCFunctionListEntry tjs_gc_funcs[] = {
    TJS_CFUNC_DEF("run", 0, tjs_gc_run),
    TJS_CFUNC_DEF("setThreshold", 1, tjs_gc_setThreshold),
    TJS_CFUNC_DEF("getThreshold", 0, tjs_gc_getThreshold)
};
/* clang-format on */

static const JSCFunctionListEntry tjs_promise_enum[] = {
    TJS_CONST2("CONSTRUCT", JS_PROMISE_HOOK_INIT),
    TJS_CONST2("FULFILLED", JS_PROMISE_HOOK_RESOLVE),
    TJS_CONST2("BEFORE_THEN", JS_PROMISE_HOOK_BEFORE),
    TJS_CONST2("AFTER_THEN", JS_PROMISE_HOOK_AFTER)
};

static const JSCFunctionListEntry tjs_event_enum[] = {
    TJS_CONST2("LOAD", EV_LOAD),
    TJS_CONST2("EXIT", EV_EXIT),
    TJS_CONST2("UNHANDLED_REJECTION", EV_UNHANDLED_REJECTION),
    TJS_CONST2("JOB_EXCEPTION", EV_JOB_EXCEPTION),
    TJS_CONST2("BEFORE_UNLOAD", EV_BEFORE_UNLOAD),
    TJS_CONST2("BEFORE_EXIT", EV_BEFORE_EXIT),
};

static const JSCFunctionListEntry tjs_module_enum[] = {
    TJS_CONST2("Unlinked", JS_MODULE_STATE_UNLINKED),
    TJS_CONST2("Linking", JS_MODULE_STATE_LINKING),
    TJS_CONST2("Linked", JS_MODULE_STATE_LINKED),
    TJS_CONST2("Evaluating", JS_MODULE_STATE_EVALUATING),
    TJS_CONST2("EvaluatingAsync", JS_MODULE_STATE_EVALUATING_ASYNC),
    TJS_CONST2("Evaluated", JS_MODULE_STATE_EVALUATED),
    TJS_CONST2("Failed", JS_MODULE_STATE_FAILED),
    TJS_CONST2("Disposed", JS_MODULE_STATE_DISPOSED),
};

static const JSCFunctionListEntry tjs_module_operation_enum[] = {
    TJS_CONST2("StaticImport", 0),
    TJS_CONST2("DynamicImport", 1),
    TJS_CONST2("Require", 2),
};

void tjs__mod_engine_init(JSContext *ctx, JSValue ns) {
    JS_SetPropertyFunctionList(ctx, ns, tjs_engine_funcs, countof(tjs_engine_funcs));
    tjs__evaluation_init(ctx, ns);

    JSValue versions = JS_NewObjectProto(ctx, JS_NULL);
    JS_DefinePropertyValueStr(ctx, versions, "quickjs", JS_NewString(ctx, JS_GetVersion()), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, versions, "napi", JS_NewString(ctx, STRINGIFY(TJS_NAPI_VERSION)), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, versions, "bytecodeAbi", JS_NewString(ctx, CJS_BYTECODE_ABI), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, versions, "tjs", JS_NewString(ctx, tjs_version()), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, versions, "uv", JS_NewString(ctx, uv_version_string()), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, versions, "sqlite3", JS_NewString(ctx, sqlite3_libversion()), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, versions, "zlib", JS_NewString(ctx, zlibVersion()), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, versions, "openssl", JS_NewString(ctx, OpenSSL_version(OPENSSL_VERSION)), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, versions, "curl", JS_NewString(ctx, curl_version()), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, versions, "core", JS_NewString(ctx, tjs_version()), JS_PROP_C_W_E);

    JS_DefinePropertyValueStr(ctx, versions, "llhttp", JS_NewString(ctx, LLHTTP_VERSION), JS_PROP_C_W_E);
#ifdef CJS__HAS_WASM
    char wasm_version[128] = {0};
    wasm_runtime_get_file_package_version((uint8_t*)wasm_version, sizeof(wasm_version));
    JS_DefinePropertyValueStr(ctx, versions, "wasm3", JS_NewString(ctx, wasm_version), JS_PROP_C_W_E);
#endif
#ifdef CJS__HAS_MIMALLOC
    JS_DefinePropertyValueStr(ctx, versions, "mimalloc", JS_NewInt32(ctx, mi_version()), JS_PROP_C_W_E);
#endif

    const char* expat_version =
#ifdef HAVE_XML_EXPAT_VERSION
        XML_ExpatVersion()
#else
        STRINGIFY(XML_MAJOR_VERSION) "." STRINGIFY(XML_MINOR_VERSION) "." STRINGIFY(XML_MICRO_VERSION)
#endif
    ;
    JS_DefinePropertyValueStr(ctx, versions, "expat", JS_NewString(ctx, expat_version), JS_PROP_C_W_E);
#ifdef CJS_HAVE_ZSTD
    JS_DefinePropertyValueStr(ctx, versions, "zstd", JS_NewString(ctx, ZSTD_versionString()), JS_PROP_C_W_E);
#endif
#ifdef CJS_HAVE_BROTLI
    /* Runtime version string, e.g. "1.1.0" */
    uint32_t v = BrotliEncoderVersion();
    char ver[32];
    snprintf(ver, sizeof(ver), "%u.%u.%u", (v >> 24) & 0xFFF, (v >> 12) & 0xFFF, v & 0xFFF);
    JS_DefinePropertyValueStr(ctx, versions, "brotli", JS_NewString(ctx, ver), JS_PROP_C_W_E);
#endif

    JSValue gc = JS_NewObjectProto(ctx, JS_NULL);
    JS_SetPropertyFunctionList(ctx, gc, tjs_gc_funcs, countof(tjs_gc_funcs));
    JS_DefinePropertyValueStr(ctx, ns, "gc", gc, JS_PROP_C_W_E);

    JS_DefinePropertyValueStr(ctx, ns, "versions", versions, JS_PROP_C_W_E);

    // enum PromiseState
    JSValue promise_enum = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, promise_enum, tjs_promise_enum, countof(tjs_promise_enum));
    JS_DefinePropertyValueStr(ctx, ns, "PromiseState", promise_enum, JS_PROP_C_W_E);
    
    // enum EventType
    JSValue event_enum = JS_NewObject(ctx);
    JS_SetPropertyFunctionList(ctx, event_enum, tjs_event_enum, countof(tjs_event_enum));
    JS_DefinePropertyValueStr(ctx, ns, "EventType", event_enum, JS_PROP_C_W_E);

    JSValue module_enum = JS_NewObjectProto(ctx, JS_NULL);
    JS_SetPropertyFunctionList(ctx, module_enum, tjs_module_enum, countof(tjs_module_enum));
    JS_DefinePropertyValueStr(ctx, ns, "ModuleState", module_enum, JS_PROP_C_W_E);

    JSValue module_operation_enum = JS_NewObjectProto(ctx, JS_NULL);
    JS_SetPropertyFunctionList(ctx, module_operation_enum,
                               tjs_module_operation_enum, countof(tjs_module_operation_enum));
    JS_DefinePropertyValueStr(ctx, ns, "ModuleOperation", module_operation_enum, JS_PROP_C_W_E);

    // class Module
    if (JS_NewClassID(JS_GetRuntime(ctx), &js_module_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate Module class ID");
        return;
    }
    if (!JS_IsRegisteredClass(JS_GetRuntime(ctx), js_module_class_id) &&
        JS_NewClass(JS_GetRuntime(ctx), js_module_class_id, &js_module_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register Module class");
        return;
    }
    if (JS_NewClassID(JS_GetRuntime(ctx), &js_module_transaction_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate ModuleTransaction class ID");
        return;
    }
    if (!JS_IsRegisteredClass(JS_GetRuntime(ctx), js_module_transaction_class_id) &&
        JS_NewClass(JS_GetRuntime(ctx), js_module_transaction_class_id,
                    &js_module_transaction_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register ModuleTransaction class");
        return;
    }
    if (JS_NewClassID(JS_GetRuntime(ctx), &js_module_hooks_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate ModuleHooks class ID");
        return;
    }
    if (!JS_IsRegisteredClass(JS_GetRuntime(ctx), js_module_hooks_class_id) &&
        JS_NewClass(JS_GetRuntime(ctx), js_module_hooks_class_id,
                    &js_module_hooks_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register ModuleHooks class");
        return;
    }
    JSValue proto = JS_NewObjectProto(ctx, JS_NULL);
    JS_SetPropertyFunctionList(ctx, proto, js_module_proto_funcs, countof(js_module_proto_funcs));
    JS_SetClassProto(ctx, js_module_class_id, proto);
    JSValue ctor = JS_NewCFunction2(ctx, js_module_constructor, "Module", 2, JS_CFUNC_constructor, 0);
    JS_SetConstructor(ctx, ctor, proto);
    JS_DefinePropertyValue(ctx, ns, JS_ATOM_Module, ctor, JS_PROP_C_W_E);

    JSValue transaction_proto = JS_NewObjectProto(ctx, JS_NULL);
    JS_SetPropertyFunctionList(ctx, transaction_proto,
                               js_module_transaction_proto_funcs,
                               countof(js_module_transaction_proto_funcs));
    JS_SetClassProto(ctx, js_module_transaction_class_id, transaction_proto);

    JSValue hooks_proto = JS_NewObjectProto(ctx, JS_NULL);
    JS_SetPropertyFunctionList(ctx, hooks_proto,
                               js_module_hooks_proto_funcs,
                               countof(js_module_hooks_proto_funcs));
    JS_SetClassProto(ctx, js_module_hooks_class_id, hooks_proto);

    // Module.create
    JSValue mcreate = JS_NewCFunction(ctx, js_module_static_create, "create", 1);
    JS_DefinePropertyValueStr(ctx, ctor, "create", mcreate, JS_PROP_C_W_E);

    // Module.from
    JSValue mfrom = JS_NewCFunction(ctx, js_module_static_from, "from", 1);
    JS_DefinePropertyValueStr(ctx, ctor, "from", mfrom, JS_PROP_C_W_E);

    // class Sandbox
    if (JS_NewClassID(JS_GetRuntime(ctx), &js_sandbox_class_id) == JS_INVALID_CLASS_ID) {
        JS_ThrowInternalError(ctx, "failed to allocate Sandbox class ID");
        return;
    }
    if (!JS_IsRegisteredClass(JS_GetRuntime(ctx), js_sandbox_class_id) &&
        JS_NewClass(JS_GetRuntime(ctx), js_sandbox_class_id, &js_sandbox_class) < 0) {
        JS_ThrowInternalError(ctx, "failed to register Sandbox class");
        return;
    }
    JSValue sb_proto = JS_NewObjectProto(ctx, JS_NULL);
    JS_SetPropertyFunctionList(ctx, sb_proto, js_sandbox_proto_funcs, countof(js_sandbox_proto_funcs));
    JS_SetClassProto(ctx, js_sandbox_class_id, sb_proto);
    JSValue sb_ctor = JS_NewCFunction2(ctx, js_sandbox_ctor, "Sandbox", 0, JS_CFUNC_constructor, 0);
    JS_SetConstructor(ctx, sb_ctor, sb_proto);
    JS_DefinePropertyValueStr(ctx, ns, "Sandbox", sb_ctor, JS_PROP_C_W_E);
}
