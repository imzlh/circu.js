const ffi = import.meta.use('ffi');
const engine = import.meta.use('engine');
const os = import.meta.use('os');
const types = ffi.types;

function fixturePath() {
    const slash = Math.max(os.exePath.lastIndexOf('/'), os.exePath.lastIndexOf('\\'));
    const directory = slash < 0 ? '.' : os.exePath.slice(0, slash);
    const filename = os.platform === 'windows'
        ? 'ffi_fixture.dll'
        : os.platform === 'darwin'
            ? 'libffi_fixture.dylib'
            : 'libffi_fixture.so';
    return directory + (os.platform === 'windows' ? '\\' : '/') + filename;
}

function storeUnreachableCallback(store) {
    let callback = ffi.callback(
        [types.i32, types.i32, types.i32],
        (left, right) => left * 10 + right,
    );
    const weak = new WeakRef(callback);
    store(callback.pointer);
    callback = null;
    return weak;
}

function assertEqual(actual, expected, message) {
    if (actual !== expected) {
        throw new Error(`${message}: expected ${expected}, got ${actual}`);
    }
}

const library = ffi.open(fixturePath());
const store = library.bind([
    types.void,
    'ffi_fixture_store_callback',
    types.function,
]);
const invoke = library.bind([
    types.i32,
    'ffi_fixture_invoke_callback_once',
    types.i32,
    types.i32,
]);
const call = library.bind([
    types.i32,
    'ffi_fixture_call_callback',
    types.function,
    types.i32,
    types.i32,
]);
const callOnThread = library.bind([
    types.i32,
    'ffi_fixture_call_callback_on_thread',
    types.function,
    types.i32,
    types.i32,
]);
try {
    const live = ffi.callback(
        [types.i32, types.i32, types.i32],
        (left, right) => left * 10 + right,
    );
    assertEqual(call(live.pointer, 4, 2), 42, 'a live callback should execute');
    let threadError;
    try {
        callOnThread(live.pointer, 4, 2);
    } catch (error) {
        threadError = error;
    }
    if (!threadError || !String(threadError).includes('thread')) {
        throw new Error('foreign-thread callback invocation should be rejected');
    }
    const weak = storeUnreachableCallback(store);
    for (let attempt = 0; attempt < 10 && weak.deref(); attempt++) {
        engine.gc.run();
        await Promise.resolve();
    }
    assertEqual(weak.deref(), undefined, 'callback owner should be collected');
    assertEqual(invoke(4, 2), 0, 'a stale native callback should return ABI zero');
    console.log('ffi callback lifetime test passed');
} finally {
    library.close();
}
