const algorithm = import.meta.use('algorithm');
const brotli = import.meta.use('brotli');
const engine = import.meta.use('engine');
const timers = import.meta.use('timers');

function expectFailure(operation, pattern) {
    let failure;
    try {
        operation();
    } catch (error) {
        failure = error;
    }
    assert(failure instanceof TypeError && pattern.test(failure.message), String(failure));
}

if (brotli) {
    await test('Brotli asynchronous operations own input and keep the event loop responsive', async () => {
        const original = engine.encodeString('asynchronous native Brotli payload '.repeat(8192));
        const source = original.slice();
        const encoder = brotli.createCompress({ quality: 6 });
        let completed = false;
        let timerRanBeforeCompletion = false;
        const turn = new Promise(resolve => timers.setTimeout(() => {
            timerRanBeforeCompletion = !completed;
            resolve();
        }, 0));
        const pending = encoder.processAsync(source, 2).then(output => {
            completed = true;
            return output;
        });
        expectFailure(() => encoder.process(source, 2), /busy/);
        expectFailure(() => encoder.processAsync(source, 2), /busy/);
        expectFailure(() => encoder.finish(), /busy/);
        expectFailure(() => encoder.getTotalIn(), /busy/);
        expectFailure(() => encoder.getTotalOut(), /busy/);
        expectFailure(() => encoder.hasPending, /busy/);
        expectFailure(() => encoder.finished, /busy/);
        source.fill(0);
        engine.detachArrayBuffer(source.buffer);
        encoder.close();
        encoder.close();
        assert(!completed);
        const packed = await pending;
        await turn;
        assert(timerRanBeforeCompletion);
        assertEquals(encoder.getTotalIn(), original.length);
        assert(!encoder.hasPending);
        expectFailure(() => encoder.process(undefined, 2), /closed/);
        assert(algorithm.bytesEqual(brotli.decompress(packed), original));
        const decoder = brotli.createDecompress();
        const parts = [await decoder.processAsync(packed, 2, original.length, 4096)];
        packed.fill(0);
        engine.detachArrayBuffer(packed.buffer);
        while (decoder.hasPending) parts.push(await decoder.processAsync(undefined, 2, undefined, 4096));
        assert(parts.every(part => part.length <= 4096));
        assert(algorithm.bytesEqual(algorithm.bytesConcat(parts), original));
        decoder.close();
    });

    await test('Brotli asynchronous continuations retain limits and release failed or abandoned work', async () => {
        const input = engine.encodeString('bounded async output '.repeat(4096));
        const packed = brotli.compress(input);
        const decoder = brotli.createDecompress();
        let failure;
        try {
            await decoder.processAsync(packed, 2, 4097, 1024);
            while (decoder.hasPending) await decoder.processAsync(undefined, 2, undefined, 1024);
        } catch (error) {
            failure = error;
        }
        assertEquals(failure?.code, 'ERR_BROTLI_OUTPUT_LIMIT');
        assert(!decoder.hasPending);
        expectFailure(() => decoder.process(packed, 2), /closed/);
        decoder.close();
        const cancelled = brotli.createDecompress();
        const pending = cancelled.processAsync(packed, 2, undefined, 64);
        cancelled.close();
        assertEquals((await pending).length, 64);
        assert(!cancelled.hasPending);
        expectFailure(() => cancelled.process(undefined, 2), /closed/);
    });

    await test('Brotli bounds encoder and decoder continuations while owning pending input', () => {
        const original = new Uint8Array(131072);
        let state = 1;
        for (let index = 0; index < original.length; index++) {
            state = (Math.imul(1664525, state) + 1013904223) >>> 0;
            original[index] = state >>> 24;
        }
        const source = original.slice();
        const encoder = brotli.createCompress({ quality: 0 });
        const compressed = [encoder.process(source, 2, undefined, 127)];
        assert(encoder.hasPending);
        expectFailure(() => encoder.process(source, 2), /pending/);
        expectFailure(() => encoder.process(undefined, 0), /pending/);
        expectFailure(() => encoder.finish(), /pending/);
        source.fill(0);
        while (encoder.hasPending) {
            assert(compressed.length <= 2 * Math.ceil(original.length / 127));
            compressed.push(encoder.process(undefined, 2, undefined, 127));
        }
        assert(encoder.finished);
        assert(compressed.every(part => part.length <= 127));
        assertEquals(encoder.getTotalIn(), original.length);
        const packed = algorithm.bytesConcat(compressed);
        const decoder = brotli.createDecompress();
        const input = algorithm.bytesConcat([packed, new Uint8Array([1, 2, 3])]);
        const decoded = [decoder.process(input, 2, undefined, 193)];
        assert(decoder.hasPending);
        input.fill(0);
        while (decoder.hasPending) {
            assert(decoded.length <= Math.ceil(original.length / 193));
            decoded.push(decoder.process(undefined, 2, undefined, 193));
        }
        assert(decoder.finished);
        assert(decoded.every(part => part.length <= 193));
        assertEquals(decoder.getTotalIn(), packed.length);
        assertEquals(decoder.getTotalOut(), original.length);
        assert(algorithm.bytesEqual(algorithm.bytesConcat(decoded), original));
        for (const handle of [encoder, decoder]) {
            handle.close();
            handle.close();
            assert(!handle.hasPending);
            expectFailure(() => handle.process(undefined, 2), /closed/);
        }
    });

    await test('Brotli applies operation output limits across bounded continuations', () => {
        const input = engine.encodeString('bounded output '.repeat(10000));
        const packed = brotli.compress(input);
        const decoder = brotli.createDecompress();
        let failure;
        try {
            decoder.process(packed, 2, 4097, 1024);
            while (decoder.hasPending) decoder.process(undefined, 2, undefined, 1024);
        } catch (error) {
            failure = error;
        }
        assertEquals(failure?.code, 'ERR_BROTLI_OUTPUT_LIMIT');
        assert(!decoder.hasPending);
        expectFailure(() => decoder.process(packed, 2), /closed/);
        const unbounded = brotli.createDecompress();
        try {
            unbounded.process(packed, 2, input.length - 1);
        } catch (error) {
            assertEquals(error.code, 'ERR_BROTLI_OUTPUT_LIMIT');
        }
        expectFailure(() => unbounded.process(packed, 2), /closed/);
        const exact = brotli.createDecompress();
        const parts = [exact.process(packed, 2, input.length, 512)];
        while (exact.hasPending) parts.push(exact.process(undefined, 2, undefined, 512));
        assertEquals(algorithm.bytesConcat(parts).length, input.length);
        exact.close();
        const cancelled = brotli.createDecompress();
        cancelled.process(packed, 2, undefined, 64);
        assert(cancelled.hasPending);
        cancelled.close();
        assert(!cancelled.hasPending);
        expectFailure(() => cancelled.process(undefined, 2), /closed/);
    });

    await test('Brotli metadata and flush operations preserve the following data frame', () => {
        const encoder = brotli.createCompress({ quality: 4 });
        const prefix = engine.encodeString('before metadata ');
        const suffix = engine.encodeString('after metadata');
        const parts = [encoder.process(prefix, 0), encoder.process(engine.encodeString('opaque'), 3, undefined, 2)];
        while (encoder.hasPending) parts.push(encoder.process(undefined, 3, undefined, 2));
        parts.push(encoder.process(undefined, 1, undefined, 2));
        while (encoder.hasPending) parts.push(encoder.process(undefined, 1, undefined, 2));
        parts.push(encoder.process(suffix, 2, undefined, 2));
        while (encoder.hasPending) parts.push(encoder.process(undefined, 2, undefined, 2));
        const packed = algorithm.bytesConcat(parts);
        assertEquals(engine.decodeString(brotli.decompress(packed)), 'before metadata after metadata');
        assertEquals(encoder.getTotalIn(), prefix.length + suffix.length + 6);
        encoder.close();
    });

    await test('Brotli streams own dictionary bytes and preserve counters after release', () => {
        const text = 'shared dictionary for a streaming Brotli payload '.repeat(10);
        const input = engine.encodeString(text);
        const dictionary = brotli.sharedDictionary ? engine.encodeString('!' + text + '?').subarray(1, -1) : undefined;
        const encoder = brotli.createCompress({ quality: 6 }, dictionary);
        const decoder = brotli.createDecompress(undefined, dictionary);
        dictionary?.fill(0);
        const pieces = [encoder.compress(input.subarray(0, 31)), encoder.flush(), encoder.finish(input.subarray(31))];
        const packed = algorithm.bytesConcat(pieces);
        const output = [decoder.decompress(packed.subarray(0, 2)), decoder.decompress(packed.subarray(2)), decoder.finish()];
        assertEquals(engine.decodeString(algorithm.bytesConcat(output)), text);
        expectFailure(() => encoder.finish(), /already finished/);
        expectFailure(() => decoder.decompress(packed), /already finished/);
        for (const handle of [encoder, decoder]) {
            handle.close();
            handle.close();
            expectFailure(() => handle.finish(), /closed/);
        }
        assertEquals(encoder.getTotalIn(), input.length);
        assertEquals(encoder.getTotalOut(), packed.length);
        assertEquals(decoder.getTotalIn(), packed.length);
        assertEquals(decoder.getTotalOut(), input.length);
    });

    await test('Brotli closes incomplete, invalid and cancelled streams independently', () => {
        const input = engine.encodeString('unfinished stream');
        const packed = brotli.compress(input);
        const cancelled = brotli.createCompress();
        cancelled.compress(input);
        cancelled.close();
        expectFailure(() => cancelled.flush(), /closed/);
        const truncated = brotli.createDecompress();
        truncated.decompress(packed.subarray(0, -1));
        expectFailure(() => truncated.finish(), /incomplete input/);
        const corrupt = brotli.createDecompress();
        expectFailure(() => corrupt.decompress(Uint8Array.of(255)), /decompression failed/);
        for (const handle of [truncated, corrupt]) {
            expectFailure(() => handle.decompress(packed), /closed/);
            handle.close();
        }
        assertEquals(engine.decodeString(brotli.decompress(packed)), 'unfinished stream');
    });
}
