const { Parser, BOTH, REQUEST, RESPONSE, strerr, encodeHead, encodeChunkedFrame, parseAcceptEncoding } = import.meta.use('http');
const engine = import.meta.use('engine');

const encode = engine.encodeString;
const decode = engine.decodeString;

function createParser(type) {
    const parser = new Parser(type);
    for (const name of ['onBody', 'onHeaderField', 'onHeaderValue', 'onHeadersComplete', 'onMessageBegin',
        'onMessageComplete', 'onMethod', 'onStatus', 'onUrl', 'onVersion', 'onChunkHeader', 'onChunkComplete']) {
        parser[name] = () => {};
    }
    return parser;
}

await test('HTTP head preserves ordered fields, snapshots accessors and rejects line breaks', () => {
    const start = 'HTTP/1.1 200 OK';
    const pair = ['X-Value', ''];
    let reads = 0;
    Object.defineProperty(pair, 1, { get() { return ++reads === 1 ? 'café' : 'stale'; } });
    const result = encodeHead(start, [pair, ['', 'ignored'], ['X-Value', '']]);
    assertEquals(decode(result), start + '\r\nX-Value: café\r\nX-Value: \r\n\r\n');
    assertEquals(reads, 1);
    for (const [line, headers] of [[start + '\r', []], [start, [['X-Field', 'x\n']]], [start, [['X\0Y', '']]]]) {
        let failure;
        try { encodeHead(line, headers); } catch (error) { failure = error; }
        assertEquals(failure?.code, 'ERR_INVALID_CHAR');
    }
    for (const [name, value] of [['X Name', 'x'], ['X:Name', 'x'], ['X-Field', 'x\x01'], ['X-Field', 'x\x7f']]) {
        let failure;
        try { encodeHead(start, [[name, value]]); } catch (error) { failure = error; }
        assertEquals(failure?.code, 'ERR_INVALID_CHAR');
    }
});

await test('HTTP chunk framing owns offset input and handles hex boundaries', () => {
    for (const size of [0, 15, 16, 255, 256, 65536]) {
        const storage = new Uint8Array(size + 4).fill(120, 2, size + 2);
        const frame = encodeChunkedFrame(storage.subarray(2, size + 2));
        storage.fill(0);
        assertEquals(decode(frame), size.toString(16) + '\r\n' + 'x'.repeat(size) + '\r\n');
    }
});

await test('HTTP encoding weights, wildcard, and disabled codecs', () => {
    assertEquals(parseAcceptEncoding('*', 15).join(), 'zstd,br,gzip,deflate');
    assertEquals(parseAcceptEncoding('gzip;q=0, *;q=0.3, GZIP; Q=0.8, br;q=0', 7).join(), '');
    assertEquals(parseAcceptEncoding('zstd;q=0.2, *;q=0.6, identity;q=0.5', 15).join(), 'br,gzip,deflate');
    assertEquals(parseAcceptEncoding('gzip;q=0.3333, br;q=1.01, deflate;q=1x, zstd;q=bad', 15).length, 0);
    assertEquals(parseAcceptEncoding('gzip\0a, br;q=0.5\0a, deflate', 15).join(), 'deflate');
});

await test('HTTP request state and callback windows survive byte-split headers and bodies', () => {
    for (const method of ['GET', 'POST', 'PROPFIND', 'M-SEARCH']) {
        const parser = createParser(REQUEST);
        let url = '', field = '', value = '', body = '';
        let completed = 0;
        parser.onUrl = (bytes, offset, length) => { url += decode(bytes.subarray(offset, offset + length)); };
        parser.onHeaderField = (bytes, offset, length) => { field += decode(bytes.subarray(offset, offset + length)); };
        parser.onHeaderValue = (bytes, offset, length) => { value += decode(bytes.subarray(offset, offset + length)); };
        parser.onBody = (bytes, offset, length) => { body += decode(bytes.subarray(offset, offset + length)); };
        parser.onHeadersComplete = () => {
            const state = parser.state;
            assertEquals(state.methodName, method);
            assertEquals(state.httpMajor, 1);
            assertEquals(state.httpMinor, 1);
            assertEquals(state.contentLength, 4);
            assertEquals(state.chunked, false);
        };
        parser.onMessageComplete = () => { completed++; };
        const input = encode(method + ' /path?query=value HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody');
        const storage = new Uint8Array(input.length + 4);
        storage.set(input, 2);
        for (let index = 0; index < input.length; index++) {
            const result = parser.execute(storage.subarray(index + 2, index + 3));
            assertEquals(result.errno, 0, result.name);
            assertEquals(result.bytesConsumed, 1);
        }
        assertEquals(url, '/path?query=value');
        assertEquals(field, 'Content-Length');
        assertEquals(value, '4');
        assertEquals(body, 'body');
        assertEquals(completed, 1);
    }
});

await test('HTTP header limits follow message and trailer boundaries across arbitrary splits', () => {
    const head = 'POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n';
    const body = '40\r\n' + 'a'.repeat(64) + '\r\n0;end=yes\r\n';
    const trailer = 'X:\t \r\nY: café  \r\n\r\n';
    const input = encode(head + body + trailer + head + body + trailer);
    const parser = new Parser(REQUEST, head.length, 2);
    parser.onUrl = () => {};
    parser.onBody = () => {};
    const fields = [];
    parser.onHeader = (name, value, trailing) => { fields.push([name, value, trailing]); };
    const expected = [['Transfer-Encoding', 'chunked', false], ['X', '', true], ['Y', 'café  ', true]];
    for (const size of [1, 7, head.length, input.length]) {
        parser.reset();
        fields.length = 0;
        for (let offset = 0; offset < input.length; offset += size) {
            const part = input.subarray(offset, offset + size);
            const result = parser.execute(part);
            assertEquals(result.name, 'HPE_OK');
            assertEquals(result.bytesConsumed, part.length);
        }
        assertEquals(JSON.stringify(fields), JSON.stringify([...expected, ...expected]));
    }
    for (const wire of ['\r\n' + head, head + body + 'X:' + ' '.repeat(head.length), head + body + 'A:\r\nB:\r\nC:\r\n\r\n']) {
        parser.reset();
        assertEquals(parser.execute(encode(wire)).name, 'HPE_HEADER_OVERFLOW');
    }
});
await test('HTTP parser callback can replace itself and collect during dispatch', () => {
    const parser = createParser(REQUEST);
    let url = '';
    parser.onUrl = (buffer, offset, length) => {
        parser.onUrl = undefined;
        engine.gc.run();
        url = decode(buffer.subarray(offset, offset + length));
    };
    const result = parser.execute(encode('GET /safe HTTP/1.1\r\nHost: local\r\n\r\n'));
    assertEquals(result.errno, 0);
    assertEquals(url, '/safe');
});

await test('HTTP header value completion includes empty and whitespace-only values', () => {
    const parser = createParser(REQUEST);
    let field = '';
    let value = null;
    const headers = [];
    parser.onHeaderField = (buffer, offset, length) => {
        field += decode(buffer.subarray(offset, offset + length));
    };
    parser.onHeaderValue = (buffer, offset, length) => {
        value = (value ?? '') + decode(buffer.subarray(offset, offset + length));
    };
    parser.onHeaderValueComplete = () => {
        headers.push([field, value ?? '']);
        field = '';
        value = null;
    };
    const wire = encode('GET / HTTP/1.1\r\nX-Empty:\r\nX-OWS: \t \r\nX-Value:  data \r\n\r\n');
    for (const byte of wire) {
        const result = parser.execute(new Uint8Array([byte]));
        assertEquals(result.errno, 0, result.name);
    }
    assertEquals(JSON.stringify(headers), JSON.stringify([
        ['X-Empty', ''],
        ['X-OWS', ''],
        ['X-Value', 'data '],
    ]));
    const failure = new Error('header completion failed');
    parser.reset();
    parser.onHeaderValueComplete = () => { throw failure; };
    let thrown;
    try { parser.execute(wire); } catch (error) { thrown = error; }
    assertEquals(thrown, failure);
});

await test('HTTP pause, upgrade and reset retain exact boundaries without replaying input', () => {
    const parser = createParser(REQUEST);
    parser.onMessageComplete = () => parser.pause();
    const first = 'GET /first HTTP/1.1\r\n\r\n';
    const second = 'POST /second HTTP/1.1\r\nContent-Length: 0\r\n\r\n';
    const input = encode(first + second);
    const initial = parser.execute(input);
    assertEquals(initial.name, 'HPE_PAUSED');
    assertEquals(initial.bytesConsumed, first.length);
    parser.resume();
    const next = parser.execute(input.subarray(initial.bytesConsumed));
    assertEquals(next.name, 'HPE_PAUSED');
    assertEquals(next.bytesConsumed, second.length);
    assertEquals(parser.state.methodName, 'POST');
    parser.reset(REQUEST);
    const connect = 'CONNECT local:443 HTTP/1.1\r\nHost: local\r\n\r\n';
    const upgraded = parser.execute(encode(connect + 'head'));
    assertEquals(parser.state.methodName, 'CONNECT');
    assertEquals(parser.state.upgrade, true);
    assertEquals(upgraded.bytesConsumed, connect.length);
    parser.reset(BOTH);
    parser.onMessageComplete = () => {};
    assertEquals(parser.execute(encode('HTTP/1.1 204 No Content\r\n\r\n')).errno, 0);
    assertEquals(parser.state.methodName, undefined);
    parser.reset(REQUEST);
    const invalid = parser.execute(encode('INVALID HTTP FORMAT\r\n\r\n'));
    assert(invalid.errno !== 0);
    assertEquals(strerr(invalid.errno), 'HPE_INVALID_METHOD');
});

await test('HTTP finish preserves a prior parser error or pause', () => {
    const paused = createParser(REQUEST);
    paused.onMessageComplete = () => paused.pause();
    const pauseResult = paused.execute(encode('GET / HTTP/1.1\r\n\r\n'));
    assertEquals(pauseResult.name, 'HPE_PAUSED');
    assertEquals(paused.finish().name, 'HPE_PAUSED');

    const invalid = createParser(REQUEST);
    const invalidResult = invalid.execute(encode('GET / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n'));
    assertEquals(invalidResult.name, 'HPE_INVALID_TRANSFER_ENCODING');
    assertEquals(invalid.finish().name, 'HPE_INVALID_TRANSFER_ENCODING');
});

await test('HTTP completion errors propagate at the message boundary and at EOF', () => {
    const failure = new Error('invalid compressed trailer');
    const parser = createParser(RESPONSE);
    parser.onMessageComplete = () => { throw failure; };
    for (const head of ['Content-Length: 1\r\n', '']) {
        parser.reset();
        let thrown;
        try {
            parser.execute(encode('HTTP/1.1 200 OK\r\n' + head + '\r\nx'));
            if (!head) parser.finish();
        } catch (error) {
            thrown = error;
        }
        assertEquals(thrown, failure);
    }
});
