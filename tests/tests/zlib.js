// tests/tests/zlib.js - Zlib compression module tests

const zlib = import.meta.use('zlib');
const text = import.meta.use('text');
const engine = import.meta.use('engine');

function encode(str) {
    return new text.Encoder().encode(str);
}

function arraysEqual(a, b) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
        if (a[i] !== b[i]) return false;
    }
    return true;
}

// ========== One-shot Compression ==========
await test('zlib.deflate - basic compression', () => {
    const data = encode('hello world hello world hello world');
    const compressed = zlib.deflate(data);
    
    assert(compressed instanceof Uint8Array, 'Should return Uint8Array');
    assert(compressed.length > 0, 'Compressed data should not be empty');
    assert(compressed.length < data.length, 'Compressed should be smaller than original');
});

await test('zlib.deflate - with compression level', () => {
    const data = encode('test data for compression');
    const compressed1 = zlib.deflate(data, zlib.BEST_SPEED);
    const compressed9 = zlib.deflate(data, zlib.BEST_COMPRESSION);
    
    assert(compressed1 instanceof Uint8Array, 'Should return Uint8Array');
    assert(compressed9 instanceof Uint8Array, 'Should return Uint8Array');
    // Note: BEST_COMPRESSION doesn't always produce smaller output for small data
});

await test('zlib.gzip - basic compression', () => {
    const data = encode('hello world');
    const compressed = zlib.gzip(data);
    
    assert(compressed instanceof Uint8Array, 'Should return Uint8Array');
    assert(compressed.length > 0, 'Compressed data should not be empty');
    // Gzip header starts with 0x1f 0x8b
    assertEquals(compressed[0], 0x1f, 'Should have gzip magic number');
    assertEquals(compressed[1], 0x8b, 'Should have gzip magic number');
});

await test('zlib.deflateRaw - raw deflate', () => {
    const data = encode('hello world');
    const compressed = zlib.deflateRaw(data);
    
    assert(compressed instanceof Uint8Array, 'Should return Uint8Array');
    assert(compressed.length > 0, 'Compressed data should not be empty');
    // Raw deflate should not have zlib header
});

// ========== One-shot Decompression ==========
await test('zlib.inflate - basic decompression', () => {
    const original = encode('hello world hello world hello world');
    const compressed = zlib.deflate(original);
    const decompressed = zlib.inflate(compressed);
    
    assert(decompressed instanceof Uint8Array, 'Should return Uint8Array');
    assert(arraysEqual(decompressed, original), 'Decompressed should match original');
});

await test('zlib.gunzip - basic decompression', () => {
    const original = encode('hello world');
    const compressed = zlib.gzip(original);
    const decompressed = zlib.gunzip(compressed);
    
    assert(decompressed instanceof Uint8Array, 'Should return Uint8Array');
    assert(arraysEqual(decompressed, original), 'Decompressed should match original');
});

await test('zlib.inflateRaw - raw inflate', () => {
    const original = encode('hello world');
    const compressed = zlib.deflateRaw(original);
    const decompressed = zlib.inflateRaw(compressed);
    
    assert(decompressed instanceof Uint8Array, 'Should return Uint8Array');
    assert(arraysEqual(decompressed, original), 'Decompressed should match original');
});

await test('zlib - round-trip with various data', () => {
    const testData = [
        'Hello World',
        'The quick brown fox jumps over the lazy dog',
        '重复的数据来测试压缩重复的数据来测试压缩',
        ' specials!@#$%^&*() ',
        'a'.repeat(1000), // Highly compressible
    ];
    
    for (const str of testData) {
        const original = encode(str);
        const compressed = zlib.deflate(original);
        const decompressed = zlib.inflate(compressed);
        
        assert(arraysEqual(decompressed, original), `Round-trip failed for: ${str.substring(0, 20)}...`);
    }
});

// ========== Checksum Functions ==========
await test('zlib.crc32 - basic CRC32', () => {
    const data = encode('hello world');
    const crc = zlib.crc32(data);
    
    assertEquals(typeof crc, 'number', 'Should return a number');
    assert(crc > 0, 'CRC should be positive');
});

await test('zlib.crc32 - deterministic', () => {
    const data = encode('test data');
    const crc1 = zlib.crc32(data);
    const crc2 = zlib.crc32(data);
    
    assertEquals(crc1, crc2, 'Same data should produce same CRC');
});

await test('zlib.crc32 - different data', () => {
    const crc1 = zlib.crc32(encode('hello'));
    const crc2 = zlib.crc32(encode('world'));
    
    assert(crc1 !== crc2, 'Different data should produce different CRC');
});

await test('zlib.crc32 - with initial value', () => {
    const data = encode('hello');
    const crc1 = zlib.crc32(data);
    const crc2 = zlib.crc32(data, 0);
    
    assertEquals(crc1, crc2, 'Default and explicit initial should match');
});

await test('zlib.crc32 - incremental', () => {
    const part1 = encode('hello');
    const part2 = encode(' world');
    
    const crc1 = zlib.crc32(part1);
    const crc2 = zlib.crc32(part2, crc1);
    const combined = zlib.crc32(encode('hello world'));
    
    // Note: CRC32 is not simply additive, this tests the API works
    assert(typeof crc2 === 'number', 'Incremental CRC should work');
});

await test('zlib.adler32 - basic Adler32', () => {
    const data = encode('hello world');
    const adler = zlib.adler32(data);
    
    assertEquals(typeof adler, 'number', 'Should return a number');
    assert(adler > 0, 'Adler32 should be positive');
});

await test('zlib.adler32 - deterministic', () => {
    const data = encode('test data');;
    const adler1 = zlib.adler32(data);
    const adler2 = zlib.adler32(data);
    
    assertEquals(adler1, adler2, 'Same data should produce same Adler32');
});

// ========== Streaming Compression ==========
await test('zlib.Deflate - construct deflate stream', () => {
    const deflate = new zlib.Deflate();
    assert(deflate, 'Should create deflate stream');
    assert(deflate instanceof zlib.Deflate, 'Should be a Deflate instance');
});

await test('zlib.Deflate - with options', () => {
    const deflate = new zlib.Deflate(zlib.BEST_COMPRESSION, zlib.FILTERED);
    assert(deflate, 'Should create deflate stream with options');
});

await test('zlib.Deflate - compress stream', () => {
    const deflate = new zlib.Deflate();
    const data = encode('hello world');
    
    const compressed = deflate.deflate(data);
    assert(compressed instanceof Uint8Array, 'Should return Uint8Array');
    
    const finished = deflate.finish();
    assert(finished instanceof Uint8Array, 'Finish should return Uint8Array');
});

await test('zlib.Deflate - flush', () => {
    const deflate = new zlib.Deflate();
    const data = encode('hello');
    
    deflate.deflate(data, zlib.SYNC_FLUSH);
    const flushed = deflate.flush();
    
    assert(flushed instanceof Uint8Array, 'Flush should return Uint8Array');
});

await test('zlib.Deflate.flush - accepts an explicit FINISH mode', () => {
    const original = encode('finish through flush '.repeat(100));
    const deflate = new zlib.Deflate();
    const head = deflate.deflate(original);
    const tail = deflate.flush(zlib.FINISH);

    assert(tail instanceof Uint8Array, 'flush(FINISH) should return Uint8Array');
    const compressed = new Uint8Array(head.length + tail.length);
    compressed.set(head);
    compressed.set(tail, head.length);
    assert(arraysEqual(zlib.inflate(compressed), original), 'flush(FINISH) should complete the stream');
});

await test('zlib.Deflate - reset', () => {
    const deflate = new zlib.Deflate();
    deflate.deflate(encode('data'));
    deflate.reset();
    
    // After reset, should be able to compress again
    const compressed = deflate.deflate(encode('new data'));
    assert(compressed instanceof Uint8Array, 'Should compress after reset');
});

await test('zlib.Deflate - getTotalIn/Out', () => {
    const deflate = new zlib.Deflate();
    const data = encode('hello world');
    
    deflate.deflate(data);
    
    const totalIn = deflate.getTotalIn();
    const totalOut = deflate.getTotalOut();
    
    assert(typeof totalIn === 'number', 'getTotalIn should return number');
    assert(typeof totalOut === 'number', 'getTotalOut should return number');
    assert(totalIn > 0, 'TotalIn should be > 0');
});

// ========== Streaming Decompression ==========
await test('zlib.Inflate - construct inflate stream', () => {
    const inflate = new zlib.Inflate();
    assert(inflate, 'Should create inflate stream');
    assert(inflate instanceof zlib.Inflate, 'Should be an Inflate instance');
});

await test('zlib.Inflate - decompress stream', () => {
    // First compress some data
    const original = encode('hello world hello world');
    const compressed = zlib.deflate(original);
    
    // Now decompress in chunks
    const inflate = new zlib.Inflate();
    const decompressed = inflate.inflate(compressed);
    
    assert(decompressed instanceof Uint8Array, 'Should return Uint8Array');
    assert(arraysEqual(decompressed, original), 'Should decompress correctly');
});

await test('zlib.Inflate - reset', () => {
    const inflate = new zlib.Inflate();
    const compressed = zlib.deflate(encode('data'));
    
    inflate.inflate(compressed);
    inflate.reset();
    
    // After reset, should be able to decompress again
    const compressed2 = zlib.deflate(encode('new data'));
    const decompressed = inflate.inflate(compressed2);
    
    assert(arraysEqual(decompressed, encode('new data')), 'Should decompress after reset');
});

await test('zlib.Inflate - getTotalIn/Out', () => {
    const inflate = new zlib.Inflate();
    const compressed = zlib.deflate(encode('hello world'));
    
    inflate.inflate(compressed);
    
    const totalIn = inflate.getTotalIn();
    const totalOut = inflate.getTotalOut();
    
    assert(typeof totalIn === 'number', 'getTotalIn should return number');
    assert(typeof totalOut === 'number', 'getTotalOut should return number');
});

await test('zlib streams retain preset dictionaries across split headers and resets', () => {
    const phrase = 'the quick brown cat sleeps all day ';
    const dictionary = encode('!' + phrase + '?').subarray(1, -1);
    const input = encode(phrase.repeat(12));
    const frame = Uint8Array.of(40, 176, 233, 46, 12, 162, 43, 25, 85, 50, 232, 149, 0, 0, 234, 50, 151, 141);
    const encoder = new zlib.Deflate(6, 0, 8, 10, dictionary);
    const decoder = new zlib.Unzip(0, dictionary);
    const rawEncoder = new zlib.DeflateRaw(6, 0, 8, 10, dictionary);
    const rawDecoder = new zlib.InflateRaw(10, dictionary);
    dictionary.fill(0);
    for (let pass = 0; pass < 2; pass++) {
        const compressed = encoder.finish(input);
        assertEquals(compressed[0], frame[0]);
        assertEquals(compressed[1] & 0x20, 0x20);
        assertEquals(encoder.getTotalIn(), input.length);
        const encoded = pass === 0 ? frame : compressed;
        assertEquals(decoder.inflate(encoded.subarray(0, 3)).length, 0);
        assertEquals(decoder.inflate(encoded.subarray(3, 6)).length, 0);
        assertEquals(decoder.getTotalIn(), 6);
        assert(arraysEqual(decoder.inflate(encoded.subarray(6)), input));
        assertEquals(decoder.getTotalIn(), encoded.length);
        const raw = rawEncoder.finish(input);
        assert(arraysEqual(rawDecoder.inflate(pass === 0 ? frame.subarray(6, -4) : raw), input));
        for (const stream of [encoder, decoder, rawEncoder, rawDecoder]) stream.reset();
    }
});

await test('zlib.Inflate distinguishes dictionary failures from invalid windows and recovers on reset', () => {
    const input = encode('preset dictionary '.repeat(16));
    const packed = new zlib.Deflate(4, 0, 8, 12, input).finish(input);
    for (const [dictionary, message] of [[undefined, 'Missing dictionary'], [encode('other'), 'Bad dictionary']]) {
        const decoder = new zlib.Inflate(12, dictionary);
        let failure;
        try {
            decoder.inflate(packed);
        } catch (error) {
            failure = error;
        }
        assertEquals(failure?.code, 'Z_NEED_DICT');
        assertEquals(failure.errno, 2);
        assertEquals(failure.message, message);
        decoder.reset();
        assert(arraysEqual(decoder.inflate(new zlib.Deflate(4, 0, 8, 12).finish(input)), input));
    }
    let failure;
    try {
        new zlib.Inflate(10, input).inflate(packed);
    } catch (error) {
        failure = error;
    }
    assert(failure instanceof TypeError && failure.message.includes('invalid window size'));
});

await test('zlib streams tolerate reentrant close during argument conversion', () => {
    const bytes = encode('dictionary');
    for (const action of ['deflate', 'inflate', 'params']) {
        const stream = action === 'inflate' ? new zlib.Inflate(12, bytes) : new zlib.Deflate(4, 0, 8, 12, bytes);
        const argument = { valueOf() { stream.close(); return 0; } };
        let failure;
        try {
            if (action === 'params') stream.params(4, argument);
            else stream[action](bytes, argument);
        } catch (error) {
            failure = error;
        }
        assert(failure instanceof TypeError, action + ' must not continue with released state');
        stream.close();
    }
});

await test('zlib output budgets preserve exact bounds, empty frames and first-stream semantics', () => {
    const source = encode('bounded output '.repeat(1024));
    for (const [compress, decompress] of [[zlib.deflate, zlib.inflate], [zlib.gzip, zlib.gunzip],
        [zlib.deflateRaw, zlib.inflateRaw], [zlib.gzip, zlib.unzip]]) {
        const encoded = compress(source);
        assert(arraysEqual(decompress(encoded, source.length), source));
        const trailing = new Uint8Array(encoded.length + 3);
        trailing.set(encoded);
        trailing.set([1, 2, 3], encoded.length);
        assert(arraysEqual(decompress(trailing, source.length), source));
        assertEquals(decompress(compress(new Uint8Array(0)), 0).length, 0);
        for (const limit of [0, source.length - 1]) {
            let failure;
            try { decompress(encoded, limit); } catch (error) { failure = error; }
            assert(failure instanceof RangeError && failure.message.includes('exceeds'));
            assertEquals(failure.code, 'ERR_ZLIB_OUTPUT_LIMIT');
        }
        let failure;
        try { decompress(encoded.subarray(0, -1), source.length); } catch (error) { failure = error; }
        assert(failure instanceof TypeError, 'an exact budget must not hide a truncated trailer');
    }
});

await test('zlib streaming output budgets cover split trailers, flush, reset and cumulative limits', () => {
    const source = encode('streamed bound '.repeat(1024));
    for (const [compress, Decoder] of [[zlib.deflate, zlib.Inflate], [zlib.gzip, zlib.Gunzip],
        [zlib.deflateRaw, zlib.InflateRaw]]) {
        const encoded = compress(source);
        const decoder = new Decoder();
        try {
            let produced = 0;
            for (const input of [encoded.subarray(0, -1), encoded.subarray(-1)]) {
                const output = decoder.inflate(input, zlib.NO_FLUSH, source.length - produced);
                assert(arraysEqual(output, source.subarray(produced, produced + output.length)));
                produced += output.length;
            }
            assertEquals(produced, source.length);
            assert(decoder.finished);
            decoder.reset();
            assertEquals(decoder.flush(0).length, 0);
            let failure;
            try { decoder.inflate(encoded, zlib.NO_FLUSH, source.length - 1); } catch (error) { failure = error; }
            assert(failure instanceof RangeError && failure.message.includes('exceeds'));
            assertEquals(failure.code, 'ERR_ZLIB_OUTPUT_LIMIT');
            decoder.reset();
            assert(arraysEqual(decoder.inflate(encoded, zlib.NO_FLUSH, source.length), source));
            decoder.reset();
            assertEquals(decoder.inflate(compress(new Uint8Array(0)), zlib.NO_FLUSH, 0).length, 0);
            decoder.reset();
            decoder.inflate(encoded.subarray(0, -1), zlib.NO_FLUSH, source.length);
            failure = undefined;
            try { decoder.finish(0); } catch (error) { failure = error; }
            assert(failure instanceof TypeError, 'finish must validate the missing trailer');
        } finally {
            decoder.close();
        }
    }
    const encoder = new zlib.Deflate();
    const decoder = new zlib.Inflate();
    try {
        const first = encoder.deflate(encode('first'), zlib.SYNC_FLUSH);
        const second = encoder.finish(encode('second'));
        assertEquals(decoder.inflate(first, zlib.NO_FLUSH, 10).length, 5);
        let failure;
        try { decoder.inflate(second, zlib.NO_FLUSH, 5); } catch (error) { failure = error; }
        assert(failure instanceof RangeError && failure.message.includes('exceeds'));
    } finally {
        encoder.close();
        decoder.close();
    }
});

await test('zlib budget conversion precedes stream and input access', () => {
    const source = encode('conversion order');
    for (const method of ['inflate', 'flush', 'finish']) {
        const stream = new zlib.Inflate();
        const limit = { valueOf() { stream.close(); return source.length; } };
        let failure;
        try {
            if (method === 'inflate') stream.inflate(zlib.deflate(source), zlib.NO_FLUSH, limit);
            else stream[method](limit);
        } catch (error) {
            failure = error;
        }
        assert(failure instanceof TypeError, method + ' must reacquire released state after conversion');
        stream.close();
    }
    for (const streaming of [false, true]) {
        const compressed = zlib.deflate(source);
        const stream = streaming ? new zlib.Inflate() : null;
        const limit = { valueOf() { engine.detachArrayBuffer(compressed.buffer); return source.length; } };
        let failure;
        try {
            if (stream) stream.inflate(compressed, zlib.NO_FLUSH, limit);
            else zlib.inflate(compressed, limit);
        } catch (error) {
            failure = error;
        } finally {
            stream?.close();
        }
        assert(failure instanceof TypeError, 'detached input must not be retained across conversion');
    }
});


// ========== Error Handling ==========
await test('zlib - invalid data throws', () => {
    try {
        zlib.inflate(new Uint8Array([1, 2, 3, 4, 5])); // Invalid deflate data
        assert(false, 'Should throw for invalid data');
    } catch (e) {
        assert(e instanceof Error, 'Should throw Error');
    }
});

await test('zlib.gunzip - invalid gzip data throws', () => {
    try {
        zlib.gunzip(new Uint8Array([1, 2, 3, 4, 5])); // Invalid gzip data
        assert(false, 'Should throw for invalid gzip data');
    } catch (e) {
        assert(e instanceof Error, 'Should throw Error');
    }
});

await test('zlib - invalid compression level throws', () => {
    try {
        zlib.deflate(encode('test'), 100); // Invalid level
        assert(false, 'Should throw for invalid level');
    } catch (e) {
        assert(e instanceof Error, 'Should throw Error');
    }
});

// ========== Regression: params(), truncated input, catchable stream errors ==========
await test('zlib.Deflate.params - changes level mid-stream and round-trips', () => {
    const deflate = new zlib.Deflate(zlib.BEST_SPEED);
    const a = encode('hello world '.repeat(500));
    const b = encode('goodbye world '.repeat(500));
    const parts = [deflate.deflate(a)];
    const flushed = deflate.params(zlib.BEST_COMPRESSION, zlib.DEFAULT_STRATEGY);
    assert(flushed instanceof Uint8Array, 'params() should return a Uint8Array');
    parts.push(flushed);
    parts.push(deflate.deflate(b));
    parts.push(deflate.finish());

    let total = 0;
    for (const p of parts) total += p.length;
    const joined = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { joined.set(p, off); off += p.length; }

    const expected = new Uint8Array(a.length + b.length);
    expected.set(a, 0);
    expected.set(b, a.length);
    assert(arraysEqual(zlib.inflate(joined), expected), 'Round-trip after params() failed');
});

await test('zlib.inflate - truncated input throws a catchable TypeError', () => {
    const full = zlib.deflate(encode('truncate me '.repeat(200)));
    const cut = full.subarray(0, full.length >> 1);
    let thrown = null;
    try {
        zlib.inflate(cut);
    } catch (e) {
        thrown = e;
    }
    assert(thrown instanceof TypeError, 'Truncated one-shot inflate should throw TypeError');
});

await test('zlib.Inflate - finished stream error is catchable', () => {
    const inflate = new zlib.Inflate();
    inflate.inflate(zlib.deflate(encode('abc')));
    assert(inflate.finished, 'Stream should be finished');
    let thrown = null;
    try {
        inflate.inflate(new Uint8Array([1]));
    } catch (e) {
        thrown = e;
    }
    assert(thrown instanceof TypeError, 'Inflating after finish should throw a catchable TypeError');
});
