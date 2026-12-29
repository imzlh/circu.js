const algorithm = import.meta.use('algorithm');
const engine = import.meta.use('engine');
const zstd = import.meta.use('zstd');

function expectFailure(operation, expected) {
    let failure;
    try {
        operation();
    } catch (error) {
        failure = error;
    }
    assertEquals(failure?.code ?? failure?.name, expected);
}

if (zstd) {
    await test('Zstd keeps queued input alive and bounds output across resumes', async () => {
        const original = engine.encodeString('test payload '.repeat(10000));
        const source = original.slice();
        const encoder = zstd.createCompress(new Int32Array([201, 1]), undefined, source.length);
        const pending = encoder.processAsync(source, 2);
        source.fill(0);
        expectFailure(() => encoder.reset(), 'TypeError');
        expectFailure(() => encoder.process(source, 2), 'TypeError');
        encoder.close();
        encoder.close();
        const packed = await pending;
        assertEquals(encoder.getTotalIn(), original.length);
        expectFailure(() => encoder.process(source, 2), 'TypeError');
        const decoder = zstd.createDecompress();
        const parts = [decoder.process(packed, 2, undefined, 4096)];
        assert(decoder.hasPending);
        expectFailure(() => decoder.process(packed, 2), 'TypeError');
        expectFailure(() => decoder.process(undefined, 0), 'TypeError');
        const size = packed.length;
        packed.fill(0);
        while (decoder.hasPending) {
            assert(parts.length <= Math.ceil(original.length / 4096));
            parts.push(await decoder.processAsync(undefined, 2, undefined, 4096));
        }
        assert(parts.every(part => part.length <= 4096));
        assertEquals(decoder.getTotalIn(), size);
        assert(algorithm.bytesEqual(algorithm.bytesConcat(parts), original));
        decoder.close();
    });

    await test('Zstd requires reset on errors and discards suspended work on reset or close', () => {
        const input = engine.encodeString('a'.repeat(65536));
        const encoder = zstd.createCompress(undefined, undefined, input.length);
        encoder.reset();
        expectFailure(() => encoder.process(input.subarray(1), 2), 'ERR_ZSTD');
        expectFailure(() => encoder.process(input, 2), 'TypeError');
        encoder.reset();
        const packed = encoder.process(input, 2);
        encoder.close();
        const decoder = zstd.createDecompress();
        expectFailure(() => decoder.process(packed, 2, input.length - 1), 'ERR_ZSTD_OUTPUT_LIMIT');
        decoder.reset();
        assertEquals(decoder.process(packed, 2, input.length).length, input.length);
        assertEquals(decoder.process(packed, 2, undefined, 128).length, 128);
        decoder.reset();
        assert(!decoder.hasPending);
        assertEquals(decoder.process(packed, 2, undefined, 64).length, 64);
        decoder.close();
        assert(!decoder.hasPending);
    });

    await test('Zstd drains full streaming output and preserves completed frame boundaries', async () => {
        const input = new Uint8Array(131072);
        let state = 42;
        for (let index = 0; index < input.length; index++) {
            state = (Math.imul(1664525, state) + 1013904223) >>> 0;
            input[index] = state >>> 24;
        }
        for (const asynchronous of [false, true]) {
            const encoder = zstd.createCompress();
            const pieces = [];
            let data = input;
            do {
                const piece = asynchronous
                    ? await encoder.processAsync(data, 0, undefined, 64)
                    : encoder.process(data, 0, undefined, 64);
                assert(piece.length <= 64);
                pieces.push(piece);
                data = undefined;
            } while (encoder.hasPending);
            assert(algorithm.bytesConcat(pieces).length > input.length);
            pieces.push(encoder.process(new Uint8Array(), 2));
            for (const directive of [0, 1, 2, 2]) {
                assertEquals(encoder.process(new Uint8Array(), directive).length, 0);
            }
            const decoder = zstd.createDecompress();
            assert(algorithm.bytesEqual(decoder.process(algorithm.bytesConcat(pieces), 2), input));
            assert(encoder.process(Uint8Array.of(42), 2).length > 0);
            encoder.close();
            decoder.close();
        }
    });

    await test('Zstd output limits cover all continuation chunks without rejecting exact limits', async () => {
        const input = engine.encodeString('bounded output '.repeat(4096));
        const encoder = zstd.createCompress();
        const packed = encoder.process(input, 2);
        encoder.close();
        for (const asynchronous of [false, true]) {
            const decoder = zstd.createDecompress();
            const limit = 20000;
            let data = packed;
            let emitted = 0;
            let failure;
            try {
                do {
                    const piece = asynchronous
                        ? await decoder.processAsync(data, 2, limit, 4096)
                        : decoder.process(data, 2, limit, 4096);
                    emitted += piece.length;
                    assert(emitted <= limit);
                    data = undefined;
                } while (decoder.hasPending);
            } catch (error) {
                failure = error;
            }
            assertEquals(failure?.code, 'ERR_ZSTD_OUTPUT_LIMIT');
            decoder.reset();
            const pieces = [];
            data = packed;
            do {
                pieces.push(asynchronous
                    ? await decoder.processAsync(data, 2, input.length, 4096)
                    : decoder.process(data, 2, input.length, 4096));
                data = undefined;
            } while (decoder.hasPending);
            assert(algorithm.bytesEqual(algorithm.bytesConcat(pieces), input));
            decoder.close();
        }
    });
}
