/*
 * txiki.js llhttp thin wrapper module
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

#include <llhttp.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>

 /* ----------------------------- event ids ----------------------------- */

typedef enum {
	EV_MESSAGE_BEGIN = 0,
	EV_URL,
	EV_STATUS,
	EV_HEADER_FIELD,
	EV_HEADER_VALUE,
	EV_HEADER_VALUE_COMPLETE,
	EV_HEADER,
	EV_HEADERS_COMPLETE,
	EV_BODY,
	EV_MESSAGE_COMPLETE,
	EV_CHUNK_HEADER,
	EV_CHUNK_COMPLETE,

	EV_MAX
} TJSLlhttpEvent;

/* ----------------------------- class data ---------------------------- */

typedef struct {
	JSContext* ctx;

	llhttp_t parser;
	llhttp_settings_t settings;

	llhttp_type_t type;

	/* JS callback */
	JSValue events[EV_MAX];

	/* During execute(): current buffer kept alive */
	JSValue current_buf;      /* dup of execute() argument */
	const uint8_t* cur_base;  /* raw bytes for offset computation */

	/* If callback throws, we store the exception and stop parsing */
	JSValue pending_exc;
	DynBuf header;
	size_t name_length;
	uint64_t max_header_bytes;
	uint64_t remaining_bytes;
	uint64_t max_fields;
	uint64_t field_count;
	bool reading_headers;
	llhttp_errno_t header_error;
	bool transfer_encoding;
	bool in_field;
	bool next_block;
	bool running;
	bool pause_requested;
} TJSLlhttpParser;

static JSClassID tjs_llhttp_parser_class_id;

static bool matches_token(const char* cursor, const char* end, const char* name);

/* ----------------------------- helpers ------------------------------ */

static inline void tjs_llhttp_set_ref(JSContext* ctx, JSValue* slot, JSValue v) {
	JS_FreeValue(ctx, *slot);
	*slot = v;
}

static inline void tjs_llhttp_init_ref(JSValue* slot) {
	*slot = JS_UNDEFINED;
}

static void tjs_llhttp_start_headers(TJSLlhttpParser* parser) {
	parser->transfer_encoding = false;
	parser->next_block = false;
	parser->field_count = 0;
	parser->remaining_bytes = parser->max_header_bytes;
	parser->reading_headers = parser->max_header_bytes != 0;
}

static inline const char* tjs_llhttp_event_name(TJSLlhttpEvent ev) {
	switch (ev){
		case EV_MESSAGE_BEGIN: return "messageBegin";
		case EV_URL: return "url";
		case EV_STATUS: return "status";
		case EV_HEADER_FIELD: return "headerField";
		case EV_HEADER_VALUE: return "headerValue";
		case EV_HEADER_VALUE_COMPLETE: return "headerValueComplete";
		case EV_HEADER: return "header";
		case EV_HEADERS_COMPLETE: return "headersComplete";
		case EV_BODY: return "body";
		case EV_MESSAGE_COMPLETE: return "messageComplete";
		case EV_CHUNK_HEADER: return "chunkHeader";
		case EV_CHUNK_COMPLETE: return "chunkComplete";
		default: return "unknown";
	}
}

static inline bool tjs_llhttp_requires_handler(TJSLlhttpEvent ev) {
	switch (ev) {
		case EV_URL:
		case EV_STATUS:
		case EV_HEADER_FIELD:
		case EV_HEADER_VALUE:
		case EV_BODY:
			return true;
		default:
			return false;
	}
}

static int tjs_llhttp_call(TJSLlhttpParser* parser, TJSLlhttpEvent event, JSValue* args) {
	JSContext* ctx = parser->ctx;
	JSValue callback = JS_DupValue(ctx, parser->events[event]);
	JSValue result = JS_Call(ctx, callback, JS_UNDEFINED, 3, args);
	JS_FreeValue(ctx, callback);
	if (JS_IsException(result)) {
		parser->pending_exc = JS_GetException(ctx);
		return HPE_USER;
	}
	int skip_body = event == EV_HEADERS_COMPLETE && JS_IsStrictEqual(ctx, result, JS_NewInt32(ctx, 1));
	JS_FreeValue(ctx, result);
	return parser->pause_requested ? HPE_PAUSED : skip_body;
}

static int tjs_llhttp_emit(TJSLlhttpParser* parser, TJSLlhttpEvent event, const char* at, size_t length) {
	if (JS_IsUndefined(parser->events[event])) {
		if (!tjs_llhttp_requires_handler(event)) return 0;
		JS_ThrowTypeError(parser->ctx, "no event handler for %s", tjs_llhttp_event_name(event));
		parser->pending_exc = JS_GetException(parser->ctx);
		return HPE_USER;
	}
	size_t offset = at ? (const uint8_t*)at - parser->cur_base : 0;
	JSValue args[] = {
		parser->current_buf,
		JS_NewUint32(parser->ctx, (uint32_t)offset),
		JS_NewUint32(parser->ctx, (uint32_t)length),
	};
	return tjs_llhttp_call(parser, event, args);
}
/* ------------------------- llhttp callbacks -------------------------- */

static int cb_message_begin(llhttp_t* parser) {
	TJSLlhttpParser* p = (TJSLlhttpParser*) parser->data;
	return tjs_llhttp_emit(p, EV_MESSAGE_BEGIN, NULL, 0);
}

static int cb_url(llhttp_t* parser, const char* at, size_t length) {
	TJSLlhttpParser* p = (TJSLlhttpParser*) parser->data;
	return tjs_llhttp_emit(p, EV_URL, at, length);
}

static int cb_status(llhttp_t* parser, const char* at, size_t length) {
	TJSLlhttpParser* p = (TJSLlhttpParser*) parser->data;
	return tjs_llhttp_emit(p, EV_STATUS, at, length);
}

static int tjs_llhttp_header_span(TJSLlhttpParser* parser, TJSLlhttpEvent event, const char* at, size_t length) {
	if (JS_IsUndefined(parser->events[EV_HEADER])) return tjs_llhttp_emit(parser, event, at, length);
	if (length > INT32_MAX - parser->header.size || dbuf_put(&parser->header, at, length)) {
		JS_ThrowOutOfMemory(parser->ctx);
		parser->pending_exc = JS_GetException(parser->ctx);
		return HPE_USER;
	}
	if (event == EV_HEADER_FIELD) parser->name_length = parser->header.size;
	return 0;
}

static int cb_header_field(llhttp_t* parser, const char* at, size_t length) {
	TJSLlhttpParser* state = parser->data;
	state->in_field = true;
	return tjs_llhttp_header_span(state, EV_HEADER_FIELD, at, length);
}

static int cb_header_value(llhttp_t* parser, const char* at, size_t length) {
	return tjs_llhttp_header_span(parser->data, EV_HEADER_VALUE, at, length);
}

static int cb_header_value_complete(llhttp_t* parser) {
	TJSLlhttpParser* state = parser->data;
	state->in_field = false;
	if (state->max_fields && ++state->field_count > state->max_fields) {
		state->header_error = HPE_USER;
		return HPE_USER;
	}
	if (JS_IsUndefined(state->events[EV_HEADER])) {
		return tjs_llhttp_emit(state, EV_HEADER_VALUE_COMPLETE, NULL, 0);
	}
	JSContext* ctx = state->ctx;
	const char* bytes = (const char*)state->header.buf;
	size_t split = state->name_length;
	if (parser->type == HTTP_REQUEST && !(parser->flags & F_TRAILING) &&
		split == sizeof("transfer-encoding") - 1 && matches_token(bytes, bytes + split, "transfer-encoding")) {
		const char* end = bytes + state->header.size;
		while (end > bytes + split && (end[-1] == ' ' || end[-1] == '\t')) end--;
		if (state->transfer_encoding || !matches_token(bytes + split, end, "chunked")) {
			state->header_error = HPE_INVALID_TRANSFER_ENCODING;
			return HPE_USER;
		}
		state->transfer_encoding = true;
	}
	JSValue args[3];
	args[0] = JS_NewStringLen(ctx, bytes, split);
	if (JS_IsException(args[0])) goto fail;
	args[1] = JS_NewStringLen(ctx, bytes + split, state->header.size - split);
	if (JS_IsException(args[1])) {
		JS_FreeValue(ctx, args[0]);
		goto fail;
	}
	args[2] = JS_NewBool(ctx, parser->flags & F_TRAILING);
	state->header.size = state->name_length = 0;
	int result = tjs_llhttp_call(state, EV_HEADER, args);
	JS_FreeValue(ctx, args[0]);
	JS_FreeValue(ctx, args[1]);
	return result;
fail:
	state->pending_exc = JS_GetException(ctx);
	return HPE_USER;
}

static int cb_headers_complete(llhttp_t* parser) {
	TJSLlhttpParser* p = (TJSLlhttpParser*) parser->data;
	if (parser->type == HTTP_REQUEST && (parser->flags & F_CONTENT_LENGTH) &&
		parser->content_length > UINT64_C(9007199254740991)) {
		p->header_error = HPE_INVALID_CONTENT_LENGTH;
		return HPE_USER;
	}
	p->reading_headers = false;
	return tjs_llhttp_emit(p, EV_HEADERS_COMPLETE, NULL, 0);
}

static int cb_body(llhttp_t* parser, const char* at, size_t length) {
	TJSLlhttpParser* p = (TJSLlhttpParser*) parser->data;
	return tjs_llhttp_emit(p, EV_BODY, at, length);
}

static int tjs_llhttp_next_block(TJSLlhttpParser* parser, int result) {
	if (parser->max_header_bytes && parser->cur_base) {
		parser->next_block = true;
		if (!result) return HPE_PAUSED;
	} else {
		tjs_llhttp_start_headers(parser);
	}
	return result;
}

static int cb_message_complete(llhttp_t* parser) {
	TJSLlhttpParser* state = parser->data;
	return tjs_llhttp_next_block(state, tjs_llhttp_emit(state, EV_MESSAGE_COMPLETE, NULL, 0));
}

static int cb_chunk_header(llhttp_t* parser) {
	TJSLlhttpParser* state = parser->data;
	int result = tjs_llhttp_emit(state, EV_CHUNK_HEADER, NULL, 0);
	return parser->content_length == 0 ? tjs_llhttp_next_block(state, result) : result;
}

static int cb_chunk_complete(llhttp_t* parser) {
	TJSLlhttpParser* p = (TJSLlhttpParser*) parser->data;
	return tjs_llhttp_emit(p, EV_CHUNK_COMPLETE, NULL, 0);
}

/* --------------------------- lifecycle ------------------------------ */

static int tjs_llhttp_parse_type(JSContext* ctx, int argc, JSValueConst* argv, llhttp_type_t* type) {
	if (argc == 0 || JS_IsUndefined(argv[0])) return 0;
	int32_t value;
	if (JS_ToInt32(ctx, &value, argv[0]) < 0) return -1;
	if (value != HTTP_BOTH && value != HTTP_REQUEST && value != HTTP_RESPONSE) {
		JS_ThrowRangeError(ctx, "invalid parser type");
		return -1;
	}
	*type = (llhttp_type_t) value;
	return 0;
}

static void tjs_llhttp_parser_init_llhttp(TJSLlhttpParser* p, llhttp_type_t type) {
	memset(&p->settings, 0, sizeof(p->settings));
	tjs_llhttp_start_headers(p);
	p->header.size = p->name_length = 0;
	p->header_error = HPE_OK;
	p->in_field = false;

	p->settings.on_message_begin = cb_message_begin;
	p->settings.on_url = cb_url;
	p->settings.on_status = cb_status;
	p->settings.on_header_field = cb_header_field;
	p->settings.on_header_value = cb_header_value;
	p->settings.on_header_value_complete = cb_header_value_complete;
	p->settings.on_headers_complete = cb_headers_complete;
	p->settings.on_body = cb_body;
	p->settings.on_message_complete = cb_message_complete;
	p->settings.on_chunk_header = cb_chunk_header;
	p->settings.on_chunk_complete = cb_chunk_complete;

	llhttp_init(&p->parser, type, &p->settings);
	p->parser.data = p;

	p->type = type;
}

static void tjs_llhttp_parser_finalizer(JSRuntime* rt, JSValue val) {
	TJSLlhttpParser* p = JS_GetOpaque(val, tjs_llhttp_parser_class_id);
	if (!p) return;

	for (int i = 0; i < EV_MAX; i++)
		JS_FreeValueRT(rt, p->events[i]);
	JS_FreeValueRT(rt, p->current_buf);
	JS_FreeValueRT(rt, p->pending_exc);
	dbuf_free(&p->header);

	js_free_rt(rt, p);
}

static void tjs_llhttp_parser_mark(JSRuntime* rt, JSValueConst val, JS_MarkFunc* mark_func) {
	TJSLlhttpParser* p = JS_GetOpaque(val, tjs_llhttp_parser_class_id);
	if (!p) return;

	for (int i = 0; i < EV_MAX; i++)
		JS_MarkValue(rt, p->events[i], mark_func);
	JS_MarkValue(rt, p->current_buf, mark_func);
	JS_MarkValue(rt, p->pending_exc, mark_func);
}

static JSClassDef tjs_llhttp_parser_class = {
  "HTTPParser",
  .finalizer = tjs_llhttp_parser_finalizer,
  .gc_mark = tjs_llhttp_parser_mark,
};

/* ----------------------------- ctor --------------------------------- */

static JSValue tjs_llhttp_parser_ctor(JSContext* ctx, JSValueConst new_target,
	int argc, JSValueConst* argv) {
	llhttp_type_t type = HTTP_BOTH;
	if (tjs_llhttp_parse_type(ctx, argc, argv, &type) < 0) return JS_EXCEPTION;
	uint64_t max_header_bytes = 0, max_fields = 0;
	if (argc > 1 && JS_ToIndex(ctx, &max_header_bytes, argv[1]) < 0) return JS_EXCEPTION;
	if (argc > 2 && JS_ToIndex(ctx, &max_fields, argv[2]) < 0) return JS_EXCEPTION;

	JSValue obj = JS_NewObjectClass(ctx, tjs_llhttp_parser_class_id);
	if (JS_IsException(obj)) return obj;

	TJSLlhttpParser* p = js_mallocz(ctx, sizeof(*p));
	if (!p) {
		JS_FreeValue(ctx, obj);
		return JS_ThrowOutOfMemory(ctx);
	}

	p->ctx = ctx;
	p->max_header_bytes = max_header_bytes;
	p->max_fields = max_fields;
	tjs_dbuf_init(ctx, &p->header);
	for (int i = 0; i < EV_MAX; i++)
		tjs_llhttp_init_ref(&p->events[i]);
	tjs_llhttp_init_ref(&p->current_buf);
	p->pending_exc = JS_UNINITIALIZED;
	p->cur_base = NULL;
	p->running = false;
	p->pause_requested = false;

	tjs_llhttp_parser_init_llhttp(p, type);

	JS_SetOpaque(obj, p);
	(void) new_target;
	return obj;
}

/* ---------------------------- methods -------------------------------- */

static TJSLlhttpParser* tjs_llhttp_parser_get(JSContext* ctx, JSValueConst this_val) {
	return JS_GetOpaque2(ctx, this_val, tjs_llhttp_parser_class_id);
}

static JSValue tjs_llhttp_set_on_event(JSContext* ctx, JSValueConst this_val, JSValue set_value, int magic) {
	TJSLlhttpParser* p = tjs_llhttp_parser_get(ctx, this_val);
	if (!p) return JS_EXCEPTION;

	assert(magic >= 0 && magic < EV_MAX);

	if (!JS_IsFunction(ctx, set_value) && !JS_IsUndefined(set_value)) {
		return JS_ThrowTypeError(ctx, "callback must be a function");
	}
	if (magic == EV_HEADER && p->in_field && JS_IsUndefined(set_value) != JS_IsUndefined(p->events[magic])) {
		return JS_ThrowTypeError(ctx, "cannot switch header mode inside a field");
	}

	tjs_llhttp_set_ref(ctx, &p->events[magic], JS_DupValue(ctx, set_value));
	return JS_UNDEFINED;
}

static JSValue tjs_llhttp_get_on_event(JSContext* ctx, JSValueConst this_val, int magic) {
	TJSLlhttpParser* p = tjs_llhttp_parser_get(ctx, this_val);
	if (!p) return JS_EXCEPTION;

	assert(magic >= 0 && magic < EV_MAX);

	return JS_DupValue(ctx, p->events[magic]);
}

static JSValue tjs_llhttp_rethrow(JSContext* ctx, TJSLlhttpParser* parser) {
	JSValue exception = parser->pending_exc;
	parser->pending_exc = JS_UNINITIALIZED;
	return JS_Throw(ctx, exception);
}

static JSValue tjs_llhttp_execute(JSContext* ctx, JSValueConst this_val,
	int argc, JSValueConst* argv) {
	TJSLlhttpParser* p = tjs_llhttp_parser_get(ctx, this_val);
	if (!p) return JS_EXCEPTION;
	if (p->running) {
		return tjs_throw_errno_msg(ctx, UV_EBUSY, "parser is already executing");
	}
	if (argc == 0) {
		return JS_ThrowTypeError(ctx, "execute expects a buffer");
	}

	size_t len = 0;
	uint8_t* data = JS_GetAnyBuffer(ctx, &len, argv[0]);
	if (!data) return JS_EXCEPTION;
	uint8_t* parse_data = js_malloc(ctx, len ? len : 1);
	if (!parse_data) return JS_ThrowOutOfMemory(ctx);
	memcpy(parse_data, data, len);

	tjs_llhttp_set_ref(ctx, &p->current_buf, JS_DupValue(ctx, argv[0]));

	p->cur_base = (const uint8_t*) parse_data;
	p->running = true;
	p->pause_requested = false;
	const char* cursor = (const char*)parse_data;
	const char* end = cursor + len;
	llhttp_errno_t err = llhttp_get_errno(&p->parser);
	while (err == HPE_OK && !p->header_error) {
		size_t available = end - cursor;
		if (p->reading_headers && available > p->remaining_bytes) {
			if (!p->remaining_bytes) {
				p->header_error = HPE_USER;
				break;
			}
			available = (size_t)p->remaining_bytes;
		}
		const char* start = cursor;
		err = llhttp_execute(&p->parser, start, available);
		cursor = err == HPE_OK ? start + available : llhttp_get_error_pos(&p->parser);
		if (p->next_block) {
			tjs_llhttp_start_headers(p);
			if (err != HPE_PAUSED || p->pause_requested) break;
			llhttp_resume(&p->parser);
			err = HPE_OK;
			continue;
		}
		if (p->reading_headers) p->remaining_bytes -= cursor - start;
		if (cursor == end) break;
	}
	if (p->header_error) err = p->header_error;
	size_t consumed = cursor - (const char*)parse_data;

	/* release current buffer ref */
	p->running = false;
	tjs_llhttp_set_ref(ctx, &p->current_buf, JS_UNDEFINED);
	p->cur_base = NULL;

	/* If callback threw, rethrow that exception */
	if (!JS_IsUninitialized(p->pending_exc)) {
		js_free(ctx, parse_data);
		return tjs_llhttp_rethrow(ctx, p);
	}

	/* Return result object (even on error) so JS can decide */
	JSValue res = JS_NewObject(ctx);

	JS_SetPropertyStr(ctx, res, "errno", JS_NewInt32(ctx, (int32_t) err));
	const char* name = p->header_error == HPE_USER ? "HPE_HEADER_OVERFLOW" : llhttp_errno_name(err);
	JS_SetPropertyStr(ctx, res, "name", JS_NewString(ctx, name));
	const char* reason = p->header_error ? name : err ? llhttp_get_error_reason(&p->parser) : NULL;
	if (reason) {
		JS_SetPropertyStr(ctx, res, "reason", JS_NewString(ctx, reason));
	} else {
		JS_SetPropertyStr(ctx, res, "reason", JS_NULL);
	}

	JS_SetPropertyStr(ctx, res, "bytesConsumed", JS_NewUint32(ctx, (uint32_t)consumed));

	js_free(ctx, parse_data);
	return res;
}

static JSValue tjs_llhttp_pause(JSContext* ctx, JSValueConst this_val,
	int argc, JSValueConst* argv) {
	(void) argc; (void) argv;
	TJSLlhttpParser* p = tjs_llhttp_parser_get(ctx, this_val);
	if (!p) return JS_EXCEPTION;
	if (p->running) {
		p->pause_requested = true;
		return JS_UNDEFINED;
	}
	llhttp_pause(&p->parser);
	return JS_UNDEFINED;
}

static JSValue tjs_llhttp_resume(JSContext* ctx, JSValueConst this_val,
	int argc, JSValueConst* argv) {
	(void) argc; (void) argv;
	TJSLlhttpParser* p = tjs_llhttp_parser_get(ctx, this_val);
	if (!p) return JS_EXCEPTION;
	if (p->running) return tjs_throw_errno_msg(ctx, UV_EBUSY, "parser is executing");
	llhttp_resume(&p->parser);
	return JS_UNDEFINED;
}

static JSValue tjs_llhttp_reset(JSContext* ctx, JSValueConst this_val,
	int argc, JSValueConst* argv) {
	TJSLlhttpParser* p = tjs_llhttp_parser_get(ctx, this_val);
	if (!p) return JS_EXCEPTION;
	if (p->running) return tjs_throw_errno_msg(ctx, UV_EBUSY, "parser is executing");

	llhttp_type_t type = p->type;
	if (tjs_llhttp_parse_type(ctx, argc, argv, &type) < 0) return JS_EXCEPTION;

	tjs_llhttp_parser_init_llhttp(p, type);

	return JS_UNDEFINED;
}

static JSValue tjs_llhttp_finish(JSContext* ctx, JSValueConst this_val,
	int argc, JSValueConst* argv) {
	(void) argc; (void) argv;
	TJSLlhttpParser* p = tjs_llhttp_parser_get(ctx, this_val);
	if (!p) return JS_EXCEPTION;
	if (p->running) return tjs_throw_errno_msg(ctx, UV_EBUSY, "parser is executing");

	p->running = true;
	p->pause_requested = false;
	/* Do not turn an earlier parse failure or pause into HPE_OK at EOF. */
	llhttp_errno_t err = p->header_error ? p->header_error : llhttp_get_errno(&p->parser);
	if (err == HPE_OK) err = llhttp_finish(&p->parser);
	p->running = false;
	if (!JS_IsUninitialized(p->pending_exc)) return tjs_llhttp_rethrow(ctx, p);

	JSValue res = JS_NewObject(ctx);
	JS_SetPropertyStr(ctx, res, "errno", JS_NewInt32(ctx, (int32_t) err));
	JS_SetPropertyStr(ctx, res, "name", JS_NewString(ctx, llhttp_errno_name(err)));

	const char* reason = llhttp_get_error_reason(&p->parser);
	JS_SetPropertyStr(ctx, res, "reason", reason ? JS_NewString(ctx, reason) : JS_NULL);
	return res;
}

static JSValue tjs_llhttp_get_state(JSContext* ctx, JSValueConst this_val) {
	TJSLlhttpParser* p = tjs_llhttp_parser_get(ctx, this_val);
	if (!p) return JS_EXCEPTION;

	JSValue st = JS_NewObject(ctx);
	JS_SetPropertyStr(ctx, st, "type", JS_NewInt32(ctx, p->type));
	JS_SetPropertyStr(ctx, st, "httpMajor", JS_NewInt32(ctx, p->parser.http_major));
	JS_SetPropertyStr(ctx, st, "httpMinor", JS_NewInt32(ctx, p->parser.http_minor));
	JS_SetPropertyStr(ctx, st, "status", JS_NewInt32(ctx, p->parser.status_code));
	JS_SetPropertyStr(ctx, st, "method", JS_NewInt32(ctx, p->parser.method));
	if (p->parser.type == HTTP_REQUEST) {
		JS_SetPropertyStr(ctx, st, "methodName", JS_NewString(ctx, llhttp_method_name(p->parser.method)));
		JS_SetPropertyStr(ctx, st, "contentLength", (p->parser.flags & F_CONTENT_LENGTH)
			? JS_NewFloat64(ctx, (double) p->parser.content_length) : JS_NULL);
		JS_SetPropertyStr(ctx, st, "chunked", JS_NewBool(ctx, p->parser.flags & F_CHUNKED));
		JS_SetPropertyStr(ctx, st, "transferEncoding", JS_NewBool(ctx, p->parser.flags & F_TRANSFER_ENCODING));
	}
	JS_SetPropertyStr(ctx, st, "upgrade", JS_NewBool(ctx, p->parser.upgrade));
	JS_SetPropertyStr(ctx, st, "keepAlive", JS_NewBool(ctx,
		!(p->parser.flags & F_CONNECTION_CLOSE) && llhttp_should_keep_alive(&p->parser)));

	JS_SetPropertyStr(ctx, st, "errno", JS_NewInt32(ctx, p->header_error ? p->header_error : llhttp_get_errno(&p->parser)));
	JS_SetPropertyStr(ctx, st, "eof", JS_NewBool(ctx, llhttp_message_needs_eof(&p->parser)));
	return st;
}

static const JSCFunctionListEntry tjs_llhttp_parser_proto_funcs[] = {
	TJS_CFUNC_DEF("execute", 1, tjs_llhttp_execute),
	TJS_CFUNC_DEF("pause", 0, tjs_llhttp_pause),
	TJS_CFUNC_DEF("resume", 0, tjs_llhttp_resume),
	TJS_CFUNC_DEF("reset", 0, tjs_llhttp_reset),
	TJS_CFUNC_DEF("finish", 0, tjs_llhttp_finish),
	JS_CGETSET_DEF("state", tjs_llhttp_get_state, NULL),

	// callbacks
#define TJS_LLHTTP_CB(name, magic) JS_CGETSET_MAGIC_DEF(name, tjs_llhttp_get_on_event, tjs_llhttp_set_on_event, magic),
	TJS_LLHTTP_CB("onMessageBegin", EV_MESSAGE_BEGIN)
	TJS_LLHTTP_CB("onUrl", EV_URL)
	TJS_LLHTTP_CB("onStatus", EV_STATUS)
	TJS_LLHTTP_CB("onHeaderField", EV_HEADER_FIELD)
	TJS_LLHTTP_CB("onHeaderValue", EV_HEADER_VALUE)
	TJS_LLHTTP_CB("onHeaderValueComplete", EV_HEADER_VALUE_COMPLETE)
	TJS_LLHTTP_CB("onHeader", EV_HEADER)
	TJS_LLHTTP_CB("onHeadersComplete", EV_HEADERS_COMPLETE)
	TJS_LLHTTP_CB("onBody", EV_BODY)
	TJS_LLHTTP_CB("onMessageComplete", EV_MESSAGE_COMPLETE)
	TJS_LLHTTP_CB("onChunkHeader", EV_CHUNK_HEADER)
	TJS_LLHTTP_CB("onChunkComplete", EV_CHUNK_COMPLETE)
#undef TJS_LLHTTP_CB
};

static JSValue tjs_llhttp_static_strerr(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv){
	if (argc == 0 || !JS_IsNumber(argv[0])) {
		return JS_ThrowTypeError(ctx, "strerr expects an integer error code");
	}

	int32_t err = 0;
	JS_ToInt32(ctx, &err, argv[0]);
	const char* name = llhttp_errno_name((llhttp_errno_t) err);
	return name ? JS_NewString(ctx, name) : JS_NULL;
}

static JSValue tjs_llhttp_static_status_text(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv) {
	if (argc == 0 || !JS_IsNumber(argv[0])) {
		return JS_ThrowTypeError(ctx, "statusText expects an integer status code");
	}

	int32_t status;
	if (-1 == JS_ToInt32(ctx, &status, argv[0]) || status < 100 || status >= 600) {
		return JS_ThrowTypeError(ctx, "status code invalid. expects an integer between 100 and 599");
	}
	
	const char* name = llhttp_status_name((llhttp_status_t ) status);
	return name ? JS_NewString(ctx, name) : JS_NULL;
}

static bool http_invalid_start_line(const char* text, size_t length) {
	return memchr(text, '\r', length) || memchr(text, '\n', length) || memchr(text, 0, length);
}

static bool http_invalid_field_name(const char* text, size_t length) {
	for (size_t i = 0; i < length; i++) {
		unsigned char c = (unsigned char)text[i];
		if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z')) continue;
		switch (c) {
		case '!': case '#': case '$': case '%': case '&': case '\'':
		case '*': case '+': case '-': case '.': case '^': case '_':
		case '`': case '|': case '~':
			continue;
		default:
			return true;
		}
	}
	return false;
}

static bool http_invalid_field_value(const char* text, size_t length) {
	for (size_t i = 0; i < length; i++) {
		unsigned char c = (unsigned char)text[i];
		if ((c < 0x20 && c != '\t') || c == 0x7f) return true;
	}
	return false;
}

static void http_invalid_char(JSContext* ctx, DynBuf* out, const char* prefix, JSValueConst label) {
	JSValue quoted = JS_JSONStringify(ctx, label, JS_UNDEFINED, JS_UNDEFINED);
	if (JS_IsException(quoted)) return;
	const char* detail = JS_ToCString(ctx, quoted);
	JS_FreeValue(ctx, quoted);
	if (!detail) return;
	out->size = 0;
	int failed = dbuf_putstr(out, prefix) || dbuf_putstr(out, detail);
	JS_FreeCString(ctx, detail);
	if (failed) {
		JS_ThrowOutOfMemory(ctx);
		return;
	}
	tjs_throw_coded_error(ctx, "Error", JS_NewString(ctx, "ERR_INVALID_CHAR"),
		JS_NewStringLen(ctx, (const char*)out->buf, out->size));
}

static int http_put_line(JSContext* ctx, DynBuf* out, JSValueConst name, JSValueConst value) {
	size_t name_len = 0, value_len;
	const char* field = NULL;
	if (!JS_IsUndefined(name)) {
		field = JS_ToCStringLen(ctx, &name_len, name);
		if (!field) return -1;
	}
	const char* text = JS_ToCStringLen(ctx, &value_len, value);
	int result = -1;
	if (!text) goto done;
	if ((field && name_len && http_invalid_field_name(field, name_len)) ||
		(field ? http_invalid_field_value(text, value_len)
			: http_invalid_start_line(text, value_len))) {
		if (field) http_invalid_char(ctx, out, "invalid header: ", name);
		else http_invalid_char(ctx, out, "Invalid character in HTTP start line: ", value);
		goto done;
	}
	if (!field || name_len) {
		if ((uint64_t)out->size + name_len + value_len + 6 > INT32_MAX) {
			JS_ThrowRangeError(ctx, "HTTP head too large");
			goto done;
		}
		if ((field && (dbuf_put(out, field, name_len) || dbuf_putstr(out, ": "))) ||
			dbuf_put(out, text, value_len) || dbuf_putstr(out, "\r\n")) {
			JS_ThrowOutOfMemory(ctx);
			goto done;
		}
	}
	result = 0;
done:
	JS_FreeCString(ctx, text);
	JS_FreeCString(ctx, field);
	return result;
}

static JSValue tjs_http_encode_head(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv) {
	(void) this_val;
	if (argc < 2 || !JS_IsString(argv[0]) || !JS_IsArray(argv[1])) {
		return JS_ThrowTypeError(ctx, "encodeHead expects a start line and header pairs");
	}
	int64_t count;
	if (JS_GetLength(ctx, argv[1], &count) < 0) return JS_EXCEPTION;
	if (count < 0 || count > UINT32_MAX) return JS_ThrowRangeError(ctx, "Too many HTTP header pairs");
	DynBuf out;
	tjs_dbuf_init(ctx, &out);
	if (dbuf_claim(&out, 128)) return JS_ThrowOutOfMemory(ctx);
	if (http_put_line(ctx, &out, JS_UNDEFINED, argv[0])) goto fail;
	for (uint32_t index = 0; index < count; index++) {
		JSValue pair = JS_GetPropertyUint32(ctx, argv[1], index);
		if (JS_IsException(pair)) goto fail;
		JSValue name = JS_GetPropertyUint32(ctx, pair, 0);
		JSValue value = JS_IsException(name) ? JS_EXCEPTION : JS_GetPropertyUint32(ctx, pair, 1);
		JS_FreeValue(ctx, pair);
		int result = -1;
		if (!JS_IsException(value)) {
			if (JS_IsString(name) && JS_IsString(value)) result = http_put_line(ctx, &out, name, value);
			else JS_ThrowTypeError(ctx, "HTTP headers must be string pairs");
		}
		JS_FreeValue(ctx, name);
		JS_FreeValue(ctx, value);
		if (result) goto fail;
	}
	if (dbuf_putstr(&out, "\r\n")) {
		JS_ThrowOutOfMemory(ctx);
		goto fail;
	}
	return TJS_NewUint8Array(ctx, out.buf, out.size);
fail:
	dbuf_free(&out);
	return JS_EXCEPTION;
}

static JSValue tjs_http_chunk_frame(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv) {
	(void) this_val;
	if (argc < 1 || JS_GetTypedArrayType(argv[0]) != JS_TYPED_ARRAY_UINT8) {
		return JS_ThrowTypeError(ctx, "encodeChunkedFrame expects a Uint8Array");
	}
	size_t length;
	const uint8_t* bytes = JS_GetUint8Array(ctx, &length, argv[0]);
	if (!bytes && JS_HasException(ctx)) return JS_EXCEPTION;

	char hex[sizeof(size_t) * 2];
	size_t start = sizeof(hex);
	size_t value = length;
	do {
		hex[--start] = "0123456789abcdef"[value & 15];
		value >>= 4;
	} while (value);
	size_t digits = sizeof(hex) - start;
	if (length > SIZE_MAX - digits - 4) return JS_ThrowRangeError(ctx, "HTTP chunk too large");
	size_t total = digits + 4 + length;
	uint8_t* frame = js_malloc(ctx, total);
	if (!frame) return JS_EXCEPTION;
	memcpy(frame, hex + start, digits);
	memcpy(frame + digits, "\r\n", 2);
	if (length) memcpy(frame + digits + 2, bytes, length);
	memcpy(frame + total - 2, "\r\n", 2);
	return TJS_NewUint8Array(ctx, frame, total);
}

enum { CODING_GZIP, CODING_DEFLATE, CODING_BR, CODING_ZSTD, CODING_IDENTITY, CODING_ANY, CODING_COUNT };
static const char* const coding_names[CODING_COUNT] = { "gzip", "deflate", "br", "zstd", "identity", "*" };

static const char* skip_ows(const char* cursor, const char* end) {
	while (cursor < end && (*cursor == ' ' || *cursor == '\t')) cursor++;
	return cursor;
}

static bool matches_token(const char* cursor, const char* end, const char* name) {
	while (cursor < end && *name) {
		char letter = *cursor++;
		if (letter >= 'A' && letter <= 'Z') letter += 'a' - 'A';
		if (letter != *name++) return false;
	}
	return cursor == end && !*name;
}

static int coding_quality(const char* cursor, const char* end) {
	cursor = skip_ows(cursor, end);
	if (cursor == end) return 1000;
	if (*cursor != ';') return 0;
	cursor = skip_ows(cursor + 1, end);
	if (cursor == end || (*cursor != 'q' && *cursor != 'Q')) return 0;
	cursor = skip_ows(cursor + 1, end);
	if (cursor == end || *cursor != '=') return 0;
	cursor = skip_ows(cursor + 1, end);
	if (cursor == end || (*cursor != '0' && *cursor != '1')) return 0;
	int quality = (*cursor++ - '0') * 1000;
	if (cursor < end && *cursor == '.') {
		cursor++;
		for (int place = 100; place && cursor < end && *cursor >= '0' && *cursor <= '9'; place /= 10) {
			quality += (*cursor++ - '0') * place;
		}
	}
	return quality <= 1000 && skip_ows(cursor, end) == end ? quality : 0;
}

static JSValue tjs_http_accept_encoding(JSContext* ctx, JSValueConst this_val, int argc, JSValueConst* argv) {
	(void) this_val;
	if (argc < 2 || !JS_IsString(argv[0]) || !JS_IsNumber(argv[1])) {
		return JS_ThrowTypeError(ctx, "parseAcceptEncoding expects a string and a codec mask");
	}
	uint32_t available;
	if (JS_ToUint32(ctx, &available, argv[1]) < 0) return JS_EXCEPTION;
	size_t length;
	const char* header = JS_ToCStringLen(ctx, &length, argv[0]);
	if (!header) return JS_EXCEPTION;
	int quality[CODING_COUNT];
	for (int code = 0; code < CODING_COUNT; code++) quality[code] = -1;
	const char* end = header + length;
	for (const char* cursor = header; cursor < end;) {
		const char* comma = memchr(cursor, ',', end - cursor);
		const char* limit = comma ? comma : end;
		const char* name = skip_ows(cursor, limit);
		const char* tail = name;
		while (tail < limit && *tail != ';') tail++;
		const char* coding_end = tail;
		while (coding_end > name && (coding_end[-1] == ' ' || coding_end[-1] == '\t')) coding_end--;
		for (int code = 0; code < CODING_COUNT; code++) {
			if (!matches_token(name, coding_end, coding_names[code])) continue;
			int weight = coding_quality(tail, limit);
			if (weight > quality[code]) quality[code] = weight;
			break;
		}
		cursor = comma ? comma + 1 : end;
	}
	JS_FreeCString(ctx, header);
	if (quality[CODING_IDENTITY] < 0) {
		quality[CODING_IDENTITY] = quality[CODING_ANY] == 0 ? 0 : 1000;
	}

	static const int preference[] = { CODING_ZSTD, CODING_BR, CODING_GZIP, CODING_DEFLATE };
	int order[countof(preference)];
	int count = 0;
	for (size_t index = 0; index < countof(preference); index++) {
		int code = preference[index];
		if (!(available & (1u << code))) continue;
		if (quality[code] < 0) quality[code] = quality[CODING_ANY];
		if (quality[code] <= 0 || quality[code] < quality[CODING_IDENTITY]) continue;
		int position = count++;
		while (position && quality[order[position - 1]] < quality[code]) {
			order[position] = order[position - 1];
			position--;
		}
		order[position] = code;
	}
	JSValue values[countof(preference)];
	for (int index = 0; index < count; index++) {
		values[index] = JS_NewString(ctx, coding_names[order[index]]);
		if (JS_IsException(values[index])) {
			while (index) JS_FreeValue(ctx, values[--index]);
			return JS_EXCEPTION;
		}
	}
	return JS_NewArrayFrom(ctx, count, values);
}

static const JSCFunctionListEntry tjs_module_consts[] = {
	TJS_CONST2("BOTH", HTTP_BOTH),
	TJS_CONST2("REQUEST", HTTP_REQUEST),
	TJS_CONST2("RESPONSE", HTTP_RESPONSE),

	TJS_CFUNC_DEF("strerr", 1, tjs_llhttp_static_strerr),
	TJS_CFUNC_DEF("strstatus", 1, tjs_llhttp_static_status_text),
	TJS_CFUNC_DEF("encodeHead", 2, tjs_http_encode_head),
	TJS_CFUNC_DEF("encodeChunkedFrame", 1, tjs_http_chunk_frame),
	TJS_CFUNC_DEF("parseAcceptEncoding", 2, tjs_http_accept_encoding),
};

/* ------------------------ module init -------------------------------- */

void tjs__mod_http_init(JSContext* ctx, JSValue ns) {
	JSRuntime* rt = JS_GetRuntime(ctx);

	if (JS_NewClassID(rt, &tjs_llhttp_parser_class_id) == JS_INVALID_CLASS_ID) {
		JS_ThrowInternalError(ctx, "failed to allocate HTTP parser class ID");
		return;
	}
	if (!JS_IsRegisteredClass(rt, tjs_llhttp_parser_class_id) &&
		JS_NewClass(rt, tjs_llhttp_parser_class_id, &tjs_llhttp_parser_class) < 0) {
		JS_ThrowInternalError(ctx, "failed to register HTTP parser class");
		return;
	}

	/* prototype */
	JSValue proto = JS_NewObject(ctx);
	JS_SetPropertyFunctionList(ctx, proto, tjs_llhttp_parser_proto_funcs,
		countof(tjs_llhttp_parser_proto_funcs));
	JS_SetClassProto(ctx, tjs_llhttp_parser_class_id, proto);

	/* constructor */
	JSValue ctor = JS_NewCFunction2(ctx, tjs_llhttp_parser_ctor, "Parser", 3,
		JS_CFUNC_constructor, 0);
	JS_SetConstructor(ctx, ctor, proto);

	/* export constants */
	JS_SetPropertyFunctionList(ctx, ns, tjs_module_consts, countof(tjs_module_consts));

	JS_SetPropertyStr(ctx, ns, "Parser", ctor);
}
