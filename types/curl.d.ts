// curl.d.ts
declare namespace CModuleCURL {
    /**
     * CURL module version information
     */
    export interface VersionInfo {
        /** LibCURL version string */
        curl: string;
        /** Supported protocols list (comma-separated) */
        protocols: string;
        /** Feature flags bitmask */
        features: number;
    }

    /**
     * HTTP response object
     */
    export interface Response {
        /** Raw response body bytes. Omitted in streaming mode. */
        body?: ArrayBuffer;
        /** UTF-8 decoded body text. Empty in streaming mode. */
        readonly text: string;
        /** Raw response headers */
        headers: string;
        /** HTTP status code */
        status: number;
        /** Final request URL (may differ after redirects) */
        url?: string;
        /** Whether streaming mode (body is empty when true) */
        streamed: boolean;
    }

    /**
     * HTTP request error object
     */
    export interface CURLException {
        /** Error message */
        message: string;
        /** LibCURL error code */
        code: number;
    }

    /**
     * Progress callback function
     * @param dltotal Total download bytes (0 if unknown)
     * @param dlnow Downloaded bytes
     * @param ultotal Total upload bytes (0 if unknown)
     * @param ulnow Uploaded bytes
     * @returns Return true to continue, false to abort
     */
    export type ProgressCallback = (dltotal: number, dlnow: number, ultotal: number, ulnow: number) => boolean;

    /**
     * HTTP header callback function
     * @param header Single HTTP header line (includes trailing CRLF)
     * @returns Bytes processed, return 0 to abort
     */
    export type HeaderCallback = (header: string) => number | void;

    /**
     * Connection pool configuration options
     */
    export interface ConnPoolOptions {
        /** Maximum total connections */
        maxConnections?: number;
        /** Maximum connections per host */
        maxConnectionsPerHost?: number;
        /** Enable HTTP/2 multiplexed pipelining */
        pipelining?: boolean;
    }

    /**
     * HTTP request options (for convenience methods)
     */
    export interface RequestOptions {
        /** HTTP request headers */
        headers?: Record<string, string>;
        /** Timeout (milliseconds) */
        timeout?: number;
    }

    /**
     * CURL request statistics
     */
    export interface RequestInfo {
        /** HTTP status code */
        status: number;
        /** Final request URL */
        url?: string;
        /** Total request time (seconds) */
        totalTime: number;
        /** Downloaded data size (bytes) */
        downloadSize: number;
        /** Uploaded data size (bytes) */
        uploadSize: number;
        /** Download speed (bytes/second) */
        downloadSpeed: number;
        /** HTTP version reported by libcurl */
        httpVersion: number;
    }

    export interface MimePart {
        name: string;
        data?: string | ArrayBuffer | ArrayBufferView;
        file?: string;
        filename?: string;
        type?: string;
    }

    /**
     * Values accepted by {@link CURL.setOpt}. Object-pointer options are selected
     * by option id: copied strings, `CURLOPT_HTTPHEADER` string lists, and
     * `CURLOPT_POSTFIELDS` bodies are supported; native pointers and callbacks
     * are rejected.
     */
    export type CurlOptionValue =
        | string
        | number
        | boolean
        | null
        | undefined
        | string[]
        | ArrayBuffer
        | ArrayBufferView;

    /**
     * Connection pool - Manages multiple CURL connections for reuse
     * 
     * @example
     * const { ConnPool, CURL } = import.meta.use('curl');
     * 
     * const pool = new ConnPool({ maxConnections: 10 });
     * const curl = new CURL(pool);
     * 
     * const res = await curl.setUrl('https://example.com')
     *                      .setMethod('GET')
     *                      .perform();
     */
    export class ConnPool {
        /**
         * Create new connection pool
         * @param options Connection pool configuration options
         */
        constructor(options?: ConnPoolOptions);

        /**
         * Get current active connection count
         */
        getActiveCount(): number;

        /**
         * Process all pending async operations
         * Should be called periodically in event loop to ensure callbacks are executed
         */
        process(): void;

        /**
         * Close connection pool and release all resources
         */
        close(): void;

        /** Close idle connections without interrupting transfers. Available with libcurl >= 8.16. */
        closeIdleConnections?(): void;

        /**
         * Set HTTP pipeline maximum length (HTTP/2 only)
         * @param length Maximum pipeline length
         */
        setMaxPipelineLength(length: number): void;

        /**
         * Set HTTP/2 maximum concurrent streams
         * @param streams Maximum concurrent streams
         */
        setMaxConcurrentStreams(streams: number): void;

        onerror: ((error: Error) => void) | undefined;
    }

    export class Share {
        constructor();
    }

    /**
     * CURL class - Represents a single HTTP request
     * 
     * @example
     * const { ConnPool, CURL } = import.meta.use('curl');
     * 
     * const pool = new ConnPool();
     * const curl = new CURL(pool);
     * 
     * // GET request
     * const res = await curl.setUrl('https://api.example.com/data')
     *                      .setHeaders({ 'Authorization': 'Bearer token' })
     *                      .perform();
     * 
     * // POST request
     * const postRes = await curl.setUrl('https://api.example.com/submit')
     *                         .setMethod('POST')
     *                         .setHeaders({ 'Content-Type': 'application/json' })
     *                         .setBody(JSON.stringify({ key: 'value' }))
     *                         .perform();
     */
    export class CURL {
        /**
         * Create new CURL instance
         * @param pool Connection pool (required)
         */
        constructor(pool: ConnPool);

        /**
         * Set request URL
         * @param url Request URL
         * @returns Current CURL instance (supports chaining)
         */
        setUrl(url: string): this;

        /**
         * Set HTTP method
         * @param method HTTP method (GET, POST, PUT, HEAD, DELETE, etc.)
         * @returns Current CURL instance (supports chaining)
         */
        setMethod(method: string): this;

        /**
         * Set HTTP request headers
         * @param headers Headers object
         * @returns Current CURL instance (supports chaining)
         */
        setHeaders(headers: Record<string, string>): this;

        /**
         * Get the current request headers as an array of "Name: Value" strings.
         */
        getHeaders(): string[];

        /**
         * Observe libcurl debug events. Passing a function enables CURLOPT_VERBOSE
         * internally but does not write verbose output to stderr. The data argument
         * is raw bytes; HEADER_* events can be decoded as UTF-8, DATA_* and
         * SSL_DATA_* may be binary.
         */
        onDebug(callback: ((type: number, data: ArrayBuffer) => void) | null | undefined): this;

        /**
         * Set request body (for POST/PUT, etc.)
         * @param body Request body string
         * @returns Current CURL instance (supports chaining)
         */
        setBody(body: string | ArrayBuffer | ArrayBufferView): this;

        /**
         * Set timeout (milliseconds)
         * @param timeout Timeout in milliseconds
         * @returns Current CURL instance (supports chaining)
         */
        setTimeout(timeout: number): this;

        /**
         * Set whether to follow redirects
         * @param follow Whether to follow redirects
         * @returns Current CURL instance (supports chaining)
         */
        setFollowRedirects(follow: boolean): this;

        /**
         * Set SSL/TLS verification
         * @param verifyPeer Whether to verify peer certificate
         * @param verifyHost Whether to verify hostname (defaults to verifyPeer)
         * @returns Current CURL instance (supports chaining)
         */
        setSSLVerify(verifyPeer: boolean, verifyHost?: boolean): this;

        /**
         * Set CA certificate bundle path
         * @param path CA certificate file path
         * @returns Current CURL instance (supports chaining)
         */
        setCABundle(path: string): this;

        /**
         * Set proxy server
         * @param proxy Proxy server address (e.g., http://proxy.example.com:8080)
         * @param type Proxy type (http, https, socks4, socks5)
         * @returns Current CURL instance (supports chaining)
         */
        setProxy(proxy: string, type?: 'http' | 'https' | 'socks4' | 'socks4a' | 'socks5' | 'socks5h'): this;

        /**
         * Set user agent string
         * @param userAgent User agent string
         * @returns Current CURL instance (supports chaining)
         */
        setUserAgent(userAgent: string): this;

        /**
         * Set cookie string
         * @param cookie Cookie string
         * @returns Current CURL instance (supports chaining)
         */
        setCookie(cookie: string): this;

        /**
         * Set cookie file path
         * @param path Cookie file path
         * @returns Current CURL instance (supports chaining)
         */
        setCookieFile(path: string): this;

        /**
         * Set cookie jar output path.
         */
        setCookieJar(path: string): this;

        /**
         * Set referer header
         * @param referer Referer value
         * @returns Current CURL instance (supports chaining)
         */
        setReferer(referer: string): this;

        /**
         * Set maximum redirect count
         * @param max Maximum redirects
         * @returns Current CURL instance (supports chaining)
         */
        setMaxRedirects(max: number): this;

        /**
         * Set connection timeout (milliseconds)
         * @param timeout Connection timeout in milliseconds
         * @returns Current CURL instance (supports chaining)
         */
        setConnectTimeout(timeout: number): this;

        /**
         * Set whether to enable verbose output
         * @param verbose Whether to enable verbose output
         * @returns Current CURL instance (supports chaining)
         */
        setVerbose(verbose: boolean): this;

        /**
         * Set HTTP protocol version
         * @param version HTTP version (1.0, 1.1, 2, 2TLS, 3)
         * @returns Current CURL instance (supports chaining)
         */
        setHTTPVersion(version: '1.0' | '1.1' | '2' | '2.0' | '2TLS' | '3'): this;

        /**
         * Set request range (for resumable downloads)
         * @param start Start byte position
         * @param end End byte position (optional, defaults to end of file)
         * @returns Current CURL instance (supports chaining)
         */
        setRange(start: number, end?: number): this;

        /**
         * Enable or set accepted compressed response encodings.
         */
        setAcceptEncoding(encoding?: string): this;

        /**
         * Set HTTP Basic authentication credentials.
         */
        setBasicAuth(username: string, password?: string): this;

        /**
         * Set bearer token authentication.
         */
        setBearerToken(token: string): this;

        /**
         * Set DNS server list (comma-separated; available with libcurl >= 7.24.0)
         * @param servers DNS server list (e.g., "8.8.8.8,1.1.1.1")
         * @returns Current CURL instance (supports chaining)
         */
        setDNSServers(servers: string): this;

        /**
         * Set network interface
         * @param interfaceName Network interface name or IP address
         * @returns Current CURL instance (supports chaining)
         */
        setInterface(interfaceName: string): this;

        /**
         * Enable TCP keepalive, optionally setting idle and interval seconds.
         */
        setKeepAlive(enabled: boolean, idle?: number, interval?: number): this;

        /**
         * Abort transfers slower than limit bytes/sec for time seconds.
         */
        setLowSpeedLimit(limit: number, time?: number): this;

        /** Set a supported libcurl easy option by numeric id. */
        setOpt(option: number, value: CurlOptionValue): this;

        /**
         * Set progress callback function
         * @param callback Progress callback function
         * @returns Current CURL instance (supports chaining)
         */
        onProgress(callback: ProgressCallback | null | undefined): this;

        /**
         * Set header callback function
         * @param callback Header callback function
         * @returns Current CURL instance (supports chaining)
         */
        onHeader(callback: HeaderCallback | null | undefined): this;

        /**
         * Set callback fired once when response headers are complete.
         * Receives (status: number, headersRaw: string).
         * Enables streaming: set this + onData to get body chunks before perform() resolves.
         */
        onHeadersComplete(callback: ((status: number, headers: string) => void) | null | undefined): this;

        /**
         * Execute HTTP request asynchronously
         * @returns Promise<Response> HTTP response
         * @throws CURLException Throws on request failure
         */
        perform(): Promise<Response>;

        /**
         * Execute HTTP request synchronously
         * @returns Response HTTP response
         * @throws CURLException Throws on request failure
         */
        performSync(): Response;

        /**
         * Get request statistics
         * @returns RequestInfo Request statistics
         */
        getInfo(): RequestInfo;
        getInfo(info: number): string | number | string[] | null;

        /**
         * Abort an in-flight asynchronous request.
         */
        abort(): void;

        /**
         * Reset CURL instance to initial state
         */
        reset(): void;

        /**
         * Resume receive stream
         */
        resumeRecv(): void;
        resumeSend(): void;

        /**
         * Pause receive stream
         */
        pauseRecv(): void;

        /**
         * Set streaming mode. Don't save body, trigger `ondata` instead
         * @param mode Streaming mode
         */
        setStreamMode(mode: boolean): this;

        /**
         * Stream callback. Return `true` to abort reading.
         */
        onData(cb: ((buf: ArrayBuffer) => boolean) | null | undefined): this;

        /**
         * Upload raw data using libcurl's read callback.
         */
        setUploadData(data: string | ArrayBuffer | ArrayBufferView): this;

        /** Return up to capacity bytes, undefined to pause until resumeSend(), or null for EOF. */
        setUploadStream(read: (capacity: number) => Uint8Array | null | undefined): this;

        /**
         * Upload a file path using libcurl's file reader.
         */
        setUploadFile(path: string): this;

        /**
         * Configure multipart/form-data POST parts.
         */
        setMimePost(parts: MimePart[]): this;

        /**
         * Attach a libcurl share handle for cookies, DNS, SSL sessions, and connections.
         */
        setShare(share: Share): this;
    }
    
    /**
     * Get module version information
     */
    export const version: VersionInfo;

    /* ---- getInfo() constants (CURLINFO_*) ---- */
    export const CURLINFO_EFFECTIVE_URL: number;
    export const CURLINFO_RESPONSE_CODE: number;
    export const CURLINFO_HTTP_VERSION: number;
    export const CURLINFO_TOTAL_TIME: number;
    export const CURLINFO_NAMELOOKUP_TIME: number;
    export const CURLINFO_CONNECT_TIME: number;
    export const CURLINFO_APPCONNECT_TIME: number;
    export const CURLINFO_PRETRANSFER_TIME: number;
    export const CURLINFO_STARTTRANSFER_TIME: number;
    export const CURLINFO_REDIRECT_TIME: number;
    export const CURLINFO_REDIRECT_COUNT: number;
    export const CURLINFO_REDIRECT_URL: number;
    export const CURLINFO_SIZE_UPLOAD_T: number;
    export const CURLINFO_SIZE_DOWNLOAD_T: number;
    export const CURLINFO_SPEED_DOWNLOAD_T: number;
    export const CURLINFO_SPEED_UPLOAD_T: number;
    export const CURLINFO_CONTENT_TYPE: number;
    export const CURLINFO_CONTENT_LENGTH_DOWNLOAD_T: number;
    export const CURLINFO_PRIMARY_IP: number;
    export const CURLINFO_PRIMARY_PORT: number;
    export const CURLINFO_LOCAL_IP: number;
    export const CURLINFO_LOCAL_PORT: number;
    export const CURLINFO_NUM_CONNECTS: number;
    export const CURLINFO_COOKIELIST: number;
    export const CURLINFO_SSL_VERIFYRESULT: number;
    export const CURLINFO_OS_ERRNO: number;
    export const CURLINFO_SCHEME: number;
    export const CURLINFO_HEADER_SIZE: number;
    export const CURLINFO_TEXT: number;
    export const CURLINFO_HEADER_IN: number;
    export const CURLINFO_HEADER_OUT: number;
    export const CURLINFO_DATA_IN: number;
    export const CURLINFO_DATA_OUT: number;
    export const CURLINFO_SSL_DATA_IN: number;
    export const CURLINFO_SSL_DATA_OUT: number;
    /** @deprecated Use CURLINFO_SIZE_DOWNLOAD_T */
    export const CURLINFO_SIZE_DOWNLOAD: number;
    /** @deprecated Use CURLINFO_CONTENT_LENGTH_DOWNLOAD_T */
    export const CURLINFO_CONTENT_LENGTH_DOWNLOAD: number;

    /* ---- setOpt() constants ---- */
    export const CURLOPT_URL: number;
    export const CURLOPT_PORT: number;
    export const CURLOPT_TIMEOUT: number;
    export const CURLOPT_CONNECTTIMEOUT: number;
    export const CURLOPT_FOLLOWLOCATION: number;
    export const CURLOPT_POSTREDIR: number;
    export const CURL_REDIR_POST_301: number;
    export const CURL_REDIR_POST_302: number;
    export const CURLOPT_MAXREDIRS: number;
    export const CURLOPT_POST: number;
    export const CURLOPT_HTTPGET: number;
    export const CURLOPT_UPLOAD: number;
    export const CURLOPT_NOBODY: number;
    export const CURLOPT_CUSTOMREQUEST: number;
    export const CURLOPT_HTTPHEADER: number;
    export const CURLOPT_POSTFIELDS: number;
    export const CURLOPT_POSTFIELDSIZE_LARGE: number;
    export const CURLOPT_USERAGENT: number;
    export const CURLOPT_ACCEPT_ENCODING: number;
    export const CURLOPT_HTTP_VERSION: number;
    export const CURLOPT_HTTPAUTH: number;
    export const CURLOPT_USERNAME: number;
    export const CURLOPT_PASSWORD: number;
    export const CURLOPT_PROXY: number;
    export const CURLOPT_FORBID_REUSE: number;
    export const CURLOPT_PROXYPORT: number;
    export const CURLOPT_PROXYTYPE: number;
    export const CURLOPT_NOPROXY: number;
    export const CURLOPT_PROXYUSERNAME: number;
    export const CURLOPT_PROXYPASSWORD: number;
    export const CURLOPT_CAINFO: number;
    export const CURLOPT_SSLCERT: number;
    export const CURLOPT_SSLKEY: number;
    export const CURLOPT_KEYPASSWD: number;
    export const CURLOPT_SSL_VERIFYPEER: number;
    export const CURLOPT_SSL_VERIFYHOST: number;
    export const CURLOPT_USE_SSL: number;
    export const CURLOPT_IPRESOLVE: number;
    export const CURLOPT_INTERFACE: number;
    export const CURLOPT_TCP_KEEPALIVE: number;
    export const CURLOPT_TCP_NODELAY: number;
    export const CURLOPT_BUFFERSIZE: number;
    export const CURLOPT_PRIVATE: number;
    export const CURLOPT_VERBOSE: number;
    export const CURLOPT_NOPROGRESS: number;
    export const CURLOPT_NOSIGNAL: number;
    export const CURLOPT_COOKIEFILE: number;
    export const CURLOPT_COOKIEJAR: number;
    export const CURLOPT_AUTOREFERER: number;
    export const CURLOPT_DNS_CACHE_TIMEOUT: number;
    export const CURLOPT_LOW_SPEED_LIMIT: number;
    export const CURLOPT_LOW_SPEED_TIME: number;
    export const CURLOPT_MAXFILESIZE_LARGE: number;
    export const CURLOPT_HEADERDATA: number;
    export const CURLOPT_READDATA: number;
    export const CURLOPT_WRITEDATA: number;
    export const CURLOPT_INFILESIZE_LARGE: number;
    export const CURLOPT_RESUME_FROM_LARGE: number;
    export const CURLOPT_LOCALPORT: number;
    /** Available with libcurl >= 7.24.0. */
    export const CURLOPT_DNS_SERVERS: number;
    /** Available with libcurl >= 7.77.0. */
    export const CURLOPT_CAINFO_BLOB: number;
    export const CURLOPT_PROXY_CAINFO_BLOB: number;
    /** Available with libcurl >= 7.71.0. */
    export const CURLOPT_SSLCERT_BLOB: number;
    /** Available with libcurl >= 7.71.0. */
    export const CURLOPT_SSLKEY_BLOB: number;
    export const CURLAUTH_BASIC: number;
    export const CURLAUTH_DIGEST: number;
    export const CURLAUTH_NTLM: number;
    export const CURLAUTH_BEARER: number;
    export const CURLAUTH_NEGOTIATE: number;
    export const CURLAUTH_ANY: number;
    export const CURLAUTH_ANYSAFE: number;
    export const CURLPROXY_HTTP: number;
    export const CURLPROXY_HTTPS: number;
    export const CURLPROXY_SOCKS4: number;
    export const CURLPROXY_SOCKS4A: number;
    export const CURLPROXY_SOCKS5: number;
    export const CURLPROXY_SOCKS5_HOSTNAME: number;
    export const CURL_HTTP_VERSION_1_0: number;
    export const CURL_HTTP_VERSION_1_1: number;
    export const CURL_HTTP_VERSION_2_0: number;
    export const CURL_HTTP_VERSION_2TLS: number;
    export const CURL_HTTP_VERSION_3: number;
    export const CURLUSESSL_NONE: number;
    export const CURLUSESSL_TRY: number;
    export const CURLUSESSL_CONTROL: number;
    export const CURLUSESSL_ALL: number;
    export const CURLSSLOPT_ALLOW_BEAST: number;
    export const CURLSSLOPT_NO_REVOKE: number;
    export const CURL_IPRESOLVE_WHATEVER: number;
    export const CURL_IPRESOLVE_V4: number;
    export const CURL_IPRESOLVE_V6: number;

    export function strerror(code: number): string;
    export function escape(value: string): string | null;
    export function unescape(value: string): string | null;
}
