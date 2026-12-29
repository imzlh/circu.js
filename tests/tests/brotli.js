const algorithm = import.meta.use('algorithm');
const brotli = import.meta.use('brotli');
const engine = import.meta.use('engine');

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
