/**
 * txiki.js HTTP Parser Module - TypeScript Definitions
 * 
 * A thin wrapper around llhttp for high-performance, event-driven HTTP parsing.
 * Supports both request and response parsing with streaming capabilities.
 * 
 * Complete example: Parsing a chunked response
 * 
 * @example
 * ```typescript
 * const { Parser, RESPONSE } = import.meta.use('http');
 * const { Encoder, Decoder } = import.meta.use('text');
 * const encoder = new Encoder();
 * const decoder = new Decoder();
 * 
 * const parser = new Parser(RESPONSE);
 * const chunks: string[] = [];
 * const headers: Record<string, string> = {};
 * let currentHeader = '';
 * 
 * parser.onHeaderField = (buf, off, len) => {
 *   currentHeader = decoder.decode(
 *     buf.slice(off, off + len)
 *   ).toLowerCase();
 * };
 * 
 * parser.onHeaderValue = (buf, off, len) => {
 *   headers[currentHeader] = decoder.decode(
 *     buf.slice(off, off + len)
 *   );
 * };
 * 
 * parser.onChunkHeader = () => {
 *   console.log('New chunk detected');
 * };
 * 
 * parser.onBody = (buf, off, len) => {
 *   chunks.push(decoder.decode(
 *     buf.slice(off, off + len)
 *   ));
 * };
 * 
 * parser.onMessageComplete = () => {
 *   console.log('Message complete!');
 * };
 * 
 * // Simulated chunked HTTP response
 * const data = encoder.encode(
 *   'HTTP/1.1 200 OK\r\n' +
 *   'Transfer-Encoding: chunked\r\n' +
 *   'Content-Type: text/plain\r\n' +
 *   '\r\n' +
 *   '5\r\n' +
 *   'Hello\r\n' +
 *   '6\r\n' +
 *   ' World\r\n' +
 *   '0\r\n' +
 *   '\r\n'
 * );
 * 
 * const result = parser.execute(data);
 * if (result.errno === 0) {
 *   console.log('Body:', chunks.join('')); // "Hello World"
 *   console.log('Headers:', headers);
 * }
 * ```
 */
declare namespace CModuleHTTP {
    export const BOTH: 0;
    export const REQUEST: 1;
    export const RESPONSE: 2;
    export type ParserType = typeof BOTH | typeof REQUEST | typeof RESPONSE;

    /**
     * Result from {@link Parser.execute}
     */
    export interface ParserExecuteResult {
        /** Parser error number (0 = success) */
        errno: number;
        /** Error name string (e.g., "HPE_OK") */
        name: string;
        /** Human-readable error reason or null */
        reason: string | null;
        /** Bytes consumed from input buffer */
        bytesConsumed: number;
    }

    /**
     * Result from {@link Parser.finish}
     */
    export interface ParserFinishResult {
        errno: number;
        name: string;
        reason: string | null;
    }

    /**
     * Current parser state snapshot
     */
    export interface ParserState {
        /** Configured parser mode. */
        type: ParserType;
        /** HTTP major version (e.g., 1 for HTTP/1.1) */
        httpMajor: number;
        /** HTTP minor version (e.g., 1 for HTTP/1.1) */
        httpMinor: number;
        /** HTTP status code (responses only) */
        status: number;
        /** HTTP method enum (requests only) */
        method: number;
        methodName?: string;
        /** Bytes remaining when Content-Length is set; read the original size at onHeadersComplete. */
        contentLength?: number | null;
        chunked?: boolean;
        transferEncoding?: boolean;
        /** Whether this is an upgrade request (e.g., WebSocket) */
        upgrade: boolean;
        /** Whether connection should be kept alive */
        keepAlive: boolean;
        /** Current error number */
        errno: number;
        /** Whether message needs EOF to complete */
        eof: boolean;
    }

    /** 
     * All TypedArray types that can be passed to the parser
     */
    export type TypedArray =
        | Uint8Array
        | Int8Array
        | Uint16Array
        | Int16Array
        | Uint32Array
        | Int32Array
        | Float32Array
        | Float64Array
        | BigUint64Array
        | BigInt64Array;

    /**
     * Buffer types accepted by the parser
     */
    export type BufferSource = ArrayBuffer | TypedArray | DataView;

    export function encodeHead(startLine: string, headers: Array<[string, string]>): Uint8Array<ArrayBuffer>;

    export function encodeChunkedFrame(data: Uint8Array): Uint8Array<ArrayBuffer>;

    export function parseAcceptEncoding(header: string, available: number): ('gzip' | 'deflate' | 'br' | 'zstd')[];

    /**
     * Event callback signature
     * 
     * @param buffer - Original buffer passed to execute()
     * @param offset - Byte offset into buffer
     * @param length - Byte length of data
     */
    export type HttpCallback = (
        buffer: BufferSource,
        offset: number,
        length: number
    ) => void;

    /** Return 1 synchronously to complete the message without a body. */
    export type HeadersCompleteCallback = (
        buffer: BufferSource,
        offset: number,
        length: number
    ) => void | 1;

    /**
     * HTTP Parser for requests and responses
     * 
     * @example
     * ```typescript
     * const { Parser, REQUEST } = import.meta.use('http');
     * const { Encoder } = import.meta.use('text');
     * const encoder = new Encoder();
     * 
     * // Parse a simple HTTP request
     * const parser = new Parser(REQUEST);
     * const buf = encoder.encode(
     *   'GET /api/data HTTP/1.1\r\n' +
     *   'Host: example.com\r\n' +
     *   '\r\n'
     * );
     * 
     * const result = parser.execute(buf);
     * console.log(`Consumed ${result.bytesConsumed} bytes`);
     * ```
     */
    export class Parser {
        /**
         * @param type - REQUEST, RESPONSE, or BOTH. Defaults to BOTH.
         * @param maxHeaderSize - Wire byte limit per head or trailer block; zero disables it.
         * @param maxHeadersCount - Field count limit per block; zero disables it.
         */
        constructor(type?: ParserType, maxHeaderSize?: number, maxHeadersCount?: number);

        /**
         * Process a buffer of HTTP data
         * 
         * @example
         * ```typescript
         * const { Parser, RESPONSE } = import.meta.use('http');
         * const { Encoder, Decoder } = import.meta.use('text');
         * const encoder = new Encoder();
         * const decoder = new Decoder();
         * 
         * const parser = new Parser(RESPONSE);
         * let body = '';
         * 
         * parser.onBody = (buf, off, len) => {
         *   body += decoder.decode(
         *     buf.slice(off, off + len)
         *   );
         * };
         * 
         * const data = encoder.encode(
         *   'HTTP/1.1 200 OK\r\n' +
         *   'Content-Length: 5\r\n\r\n' +
         *   'hello'
         * );
         * 
         * const res = parser.execute(data);
         * console.log(body); // "hello"
         * ```
         */
        execute(buffer: BufferSource): ParserExecuteResult;

        /** Pause parsing (useful for backpressure) */
        pause(): void;

        /** Resume a paused parser */
        resume(): void;

        /**
         * Reset parser state for a new message
         * @param type - Optionally change parser type
         */
        reset(type?: ParserType): void;

        /** Signal EOF to the parser */
        finish(): ParserFinishResult;

        /** Get current parser state */
        get state(): ParserState;

        // Event callbacks
        onMessageBegin: HttpCallback | undefined;
        onUrl: HttpCallback | undefined;
        onStatus: HttpCallback | undefined;
        onHeaderField: HttpCallback | undefined;
        onHeaderValue: HttpCallback | undefined;
        /** Fired once after each header value, including an empty value. */
        onHeaderValueComplete: (() => void) | undefined;
        /** Receive complete fields instead of field, value, and value-complete fragments. */
        onHeader: ((name: string, value: string, trailer: boolean) => void) | undefined;
        onHeadersComplete: HeadersCompleteCallback | undefined;
        onBody: HttpCallback | undefined;
        onMessageComplete: HttpCallback | undefined;
        onChunkHeader: HttpCallback | undefined;
        onChunkComplete: HttpCallback | undefined;
    }

    /**
     * Get error name from error number
     * 
     * @example
     * ```typescript
     * const { strerr } = import.meta.use('http');
     * 
     * console.log(strerr(0)); // "HPE_OK"
     * console.log(strerr(-10)); // "HPE_CLOSED_CONNECTION"
     * ```
     */
    export function strerr(errno: number): string;

    /**
     * Get standard HTTP status text
     * 
     * @example
     * ```typescript
     * const { strstatus } = import.meta.use('http');
     * 
     * console.log(strstatus(200)); // "OK"
     * console.log(strstatus(404)); // "Not Found"
     * ```
     */
    export function strstatus(statusCode: number): string;
}
