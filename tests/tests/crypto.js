// tests/tests/crypto.js - Crypto module tests

const crypto = import.meta.use('crypto');
const text = import.meta.use('text');

function encode(str) {
    return new text.Encoder().encode(str);
}

function bufToHex(buf) {
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ========== Hash Functions ==========
await test('crypto.md5 - basic hash', () => {
    const data = encode('hello');
    const hash = crypto.md5(data);
    
    assertEquals(hash.byteLength, 16, 'MD5 should be 16 bytes');
});

await test('crypto.sha1 - basic hash', () => {
    const data = encode('hello');
    const hash = crypto.sha1(data);
    
    assertEquals(hash.byteLength, 20, 'SHA1 should be 20 bytes');
});

await test('crypto.sha256 - basic hash', () => {
    const data = encode('hello');
    const hash = crypto.sha256(data);
    
    assertEquals(hash.byteLength, 32, 'SHA256 should be 32 bytes');
});

await test('crypto.sha384 - basic hash', () => {
    const data = encode('hello');
    const hash = crypto.sha384(data);
    
    assertEquals(hash.byteLength, 48, 'SHA384 should be 48 bytes');
});

await test('crypto.sha512 - basic hash', () => {
    const data = encode('hello');
    const hash = crypto.sha512(data);
    
    assertEquals(hash.byteLength, 64, 'SHA512 should be 64 bytes');
});

await test('crypto.sha3_256 - basic hash', () => {
    const data = encode('hello');
    const hash = crypto.sha3_256(data);
    
    assertEquals(hash.byteLength, 32, 'SHA3-256 should be 32 bytes');
});

await test('crypto.sha3_512 - basic hash', () => {
    const data = encode('hello');
    const hash = crypto.sha3_512(data);
    
    assertEquals(hash.byteLength, 64, 'SHA3-512 should be 64 bytes');
});

await test('crypto hashes - deterministic', () => {
    const data = encode('deterministic test');
    const hash1 = crypto.sha256(data);
    const hash2 = crypto.sha256(data);
    
    assertEquals(bufToHex(hash1), bufToHex(hash2), 'Same input should produce same hash');
});

await test('crypto.blake2b - keyed streaming branches and resets preserve fixed state', () => {
    const key = Uint8Array.from({ length: 64 }, (_, index) => index);
    const empty = new Uint8Array(0);
    for (const width of [1, 32, 64]) {
        for (const length of [0, 1, 127, 128, 129, 256]) {
            const input = Uint8Array.from({ length }, (_, index) => (index * 7 + 13) % 251);
            const expected = bufToHex(crypto.blake2b(width, input, key));
            const keyBacking = new Uint8Array(66);
            keyBacking.set(key, 1);
            const hash = crypto.createBlake2b(width, new DataView(keyBacking.buffer, 1, 64));
            keyBacking.fill(0);
            const split = Math.min(128, length);
            const prefix = input.slice(0, split);
            assertEquals(hash.update(new DataView(prefix.buffer)), hash);
            prefix.fill(0);
            const branch = hash.copy();
            const untouched = branch.copy();
            assertEquals(bufToHex(hash.update(input.subarray(split)).digest()), expected, `${width}/${length}`);
            assertEquals(bufToHex(branch.update(input.subarray(split)).digest()), expected, `${width}/${length} copy`);
            assertEquals(bufToHex(untouched.digest()), bufToHex(crypto.blake2b(width, input.subarray(0, split), key)));
            assertEquals(bufToHex(hash.digest()), bufToHex(crypto.blake2b(width, empty, key)));
            assertEquals(bufToHex(hash.update(input).digest()), expected, `${width}/${length} reset`);
        }
    }
    assertEquals(bufToHex(crypto.blake2b(64, empty, key)),
        '10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786'
        + 'b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568');
    assertEquals(bufToHex(crypto.blake2b(32, encode('abc'))),
        'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319');
});

await test('crypto.blake2b - invalid calls do not corrupt native state', () => {
    const empty = new Uint8Array(0);
    const calls = [
        () => crypto.blake2b(),
        () => crypto.blake2b(32),
        () => crypto.createBlake2b(),
        () => crypto.blake2b(32, 'invalid'),
        () => crypto.createBlake2b(32, 'invalid'),
        ...[0, 65, 1.5, NaN, Infinity, 2 ** 32].flatMap(width => [
            () => crypto.blake2b(width, empty),
            () => crypto.createBlake2b(width),
        ]),
        () => crypto.blake2b(32, empty, new Uint8Array(65)),
        () => crypto.createBlake2b(32, new Uint8Array(65)),
    ];
    const hash = crypto.createBlake2b(32).update(encode('a'));
    const prototype = Object.getPrototypeOf(hash);
    calls.push(() => hash.update(), () => hash.update('invalid'));
    for (const operation of ['update', 'digest', 'copy']) {
        calls.push(() => Reflect.apply(prototype[operation], {}, [empty]));
    }
    for (const call of calls) {
        let caught = false;
        try {
            call();
        } catch (error) {
            caught = true;
            assert(error instanceof Error, 'Invalid native hash calls must throw errors');
        }
        assert(caught, 'Invalid native hash call did not throw');
    }
    assertEquals(bufToHex(hash.update(encode('bc')).digest()),
        'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319');
});

await test('crypto.md4 - native padding, copies and resets match fixed vectors', () => {
    for (const [text, expected] of [
        ['', '31d6cfe0d16ae931b73c59d7e0c089c0'],
        ['a', 'bde52cb31de33e46245e05fbdbd6fb24'],
        ['abc', 'a448017aaf21d8525fc10ae87aa6729d'],
        ['message digest', 'd9130a8164549fe818874806e1c7014b'],
        ['abcdefghijklmnopqrstuvwxyz', 'd79e1c308aa5bbcdeea8ed63df412da9'],
    ]) {
        const bytes = encode(text);
        assertEquals(bufToHex(crypto.md4(bytes)), expected);
        const hash = crypto.createMd4().update(bytes.subarray(0, 1));
        const branch = hash.copy();
        assertEquals(bufToHex(hash.update(bytes.subarray(1)).digest()), expected);
        assertEquals(bufToHex(branch.update(bytes.subarray(1)).digest()), expected);
        assertEquals(bufToHex(hash.digest()), '31d6cfe0d16ae931b73c59d7e0c089c0');
    }
    assertEquals(bufToHex(crypto.md4(new Uint8Array(1000000).fill(97))), 'bbce80cc6bb65e5c6745e30d4eeca9a4');
});

await test('crypto SHAKE - XOF state copies retain configured lengths', () => {
    const data = encode('abc');
    for (const [create, oneShot] of [
        [crypto.createShake128, crypto.shake128],
        [crypto.createShake256, crypto.shake256],
    ]) {
        for (const length of [0, 1, 16, 32, 65, 200]) {
            const hash = create(length).update(data.subarray(0, 1));
            const branch = hash.copy();
            const expected = bufToHex(oneShot(data, length));
            assertEquals(bufToHex(hash.update(data.subarray(1)).digest()), expected);
            assertEquals(bufToHex(branch.update(data.subarray(1)).digest()), expected);
            assertEquals(hash.digest().byteLength, length);
        }
        for (const length of [-1, 1.5, Infinity, NaN, 2 ** 31, 2 ** 32 - 1, 2 ** 32]) {
            for (const call of [() => create(length), () => oneShot(data, length)]) {
                let caught = false;
                try { call(); } catch (error) { caught = error instanceof RangeError; }
                assert(caught);
            }
        }
        const failure = {};
        const length = { valueOf() { throw failure; } };
        for (const call of [() => create(length), () => oneShot(data, length)]) {
            let caught;
            try { call(); } catch (error) { caught = error; }
            assertEquals(caught, failure);
        }
    }
});

// ========== HMAC ==========
await test('crypto.hmacSha256 - basic HMAC', () => {
    const key = encode('secret key');
    const data = encode('message');
    const hmac = crypto.hmacSha256(key, data);
    
    assertEquals(hmac.byteLength, 32, 'HMAC-SHA256 should be 32 bytes');
});

await test('crypto.hmacSha512 - basic HMAC', () => {
    const key = encode('secret key');
    const data = encode('message');
    const hmac = crypto.hmacSha512(key, data);
    
    assertEquals(hmac.byteLength, 64, 'HMAC-SHA512 should be 64 bytes');
});

await test('crypto.hmac - different keys produce different results', () => {
    const data = encode('message');
    const hmac1 = crypto.hmacSha256(encode('key1'), data);
    const hmac2 = crypto.hmacSha256(encode('key2'), data);
    
    assert(bufToHex(hmac1) !== bufToHex(hmac2), 'Different keys should produce different HMACs');
});

// ========== HKDF ==========
await test('crypto.hkdfSha256 - basic key derivation', () => {
    const ikm = encode('input key material');
    const keylen = 32;
    const derived = crypto.hkdfSha256(ikm, keylen);
    
    assertEquals(derived.byteLength, keylen, 'Derived key byteLength should match requested');
});

await test('crypto.hkdfSha256 - with salt and info', () => {
    const ikm = encode('input key material');
    const salt = encode('salt');
    const info = encode('context info');
    const keylen = 32;
    
    const derived = crypto.hkdfSha256(ikm, keylen, salt, info);
    
    assertEquals(derived.byteLength, keylen, 'Derived key byteLength should match requested');
});

await test('crypto.hkdfSha256 - different salts produce different keys', () => {
    const ikm = encode('input key material');
    const key1 = crypto.hkdfSha256(ikm, 32, encode('salt1'));
    const key2 = crypto.hkdfSha256(ikm, 32, encode('salt2'));
    
    assert(bufToHex(key1) !== bufToHex(key2), 'Different salts should produce different keys');
});

// ========== ECC (P-256) ==========
await test('crypto.generateEcKeyP256 - key generation', () => {
    const keypair = crypto.generateEcKeyP256();
    
    assert(keypair.publicKey instanceof ArrayBuffer, 'Should have publicKey');
    assert(keypair.privateKey instanceof ArrayBuffer, 'Should have privateKey');
    assert(keypair.publicKey.byteLength > 0, 'Public key should not be empty');
    assert(keypair.privateKey.byteLength > 0, 'Private key should not be empty');
});

await test('crypto.ecdsaSignP256 - signing and verification', () => {
    const keypair = crypto.generateEcKeyP256();
    const data = encode('message to sign');
    
    const signature = crypto.ecdsaSignP256(keypair.privateKey, data);
    assert(signature instanceof ArrayBuffer, 'Signature should be ArrayBuffer');
    assert(signature.byteLength > 0, 'Signature should not be empty');
    
    const valid = crypto.ecdsaVerifyP256(keypair.publicKey, data, signature);
    assertEquals(valid, true, 'Signature should be valid');
});

await test('crypto.ecdsaVerifyP256 - invalid signature', () => {
    const keypair = crypto.generateEcKeyP256();
    const data = encode('message to sign');
    const wrongData = encode('wrong message');
    
    const signature = crypto.ecdsaSignP256(keypair.privateKey, data);
    const valid = crypto.ecdsaVerifyP256(keypair.publicKey, wrongData, signature);
    
    assertEquals(valid, false, 'Signature should be invalid for wrong data');
});

await test('crypto.ecdhDeriveP256 - key agreement', () => {
    const alice = crypto.generateEcKeyP256();
    const bob = crypto.generateEcKeyP256();
    
    const secret1 = crypto.ecdhDeriveP256(alice.privateKey, bob.publicKey);
    const secret2 = crypto.ecdhDeriveP256(bob.privateKey, alice.publicKey);
    
    assert(secret1 instanceof ArrayBuffer, 'Secret should be ArrayBuffer');
    assert(secret2 instanceof ArrayBuffer, 'Secret should be ArrayBuffer');
    assertEquals(bufToHex(secret1), bufToHex(secret2), 'Both parties should derive same secret');
});

// ========== ECC (P-384) ==========
await test('crypto.generateEcKeyP384 - key generation', () => {
    const keypair = crypto.generateEcKeyP384();
    
    assert(keypair.publicKey instanceof ArrayBuffer, 'Should have publicKey');
    assert(keypair.privateKey instanceof ArrayBuffer, 'Should have privateKey');
});

await test('crypto.ecdsaSignP384 - signing and verification', () => {
    const keypair = crypto.generateEcKeyP384();
    const data = encode('message to sign');
    
    const signature = crypto.ecdsaSignP384(keypair.privateKey, data);
    const valid = crypto.ecdsaVerifyP384(keypair.publicKey, data, signature);
    
    assertEquals(valid, true, 'Signature should be valid');
});

// ========== ECC (P-521) ==========
await test('crypto.generateEcKeyP521 - key generation', () => {
    const keypair = crypto.generateEcKeyP521();
    
    assert(keypair.publicKey instanceof ArrayBuffer, 'Should have publicKey');
    assert(keypair.privateKey instanceof ArrayBuffer, 'Should have privateKey');
});

await test('crypto.ecdsaSignP521 - signing and verification', () => {
    const keypair = crypto.generateEcKeyP521();
    const data = encode('message to sign');
    
    const signature = crypto.ecdsaSignP521(keypair.privateKey, data);
    const valid = crypto.ecdsaVerifyP521(keypair.publicKey, data, signature);
    
    assertEquals(valid, true, 'Signature should be valid');
});

// ========== Error handling ==========
await test('crypto - invalid input handling', () => {
    try {
        crypto.sha256('not a buffer');
        assert(false, 'Should throw for non-buffer input');
    } catch (e) {
        console.log(e);
        assert(e instanceof Error, 'Should throw Error for invalid input');
    }
});

await test('crypto.hmacSha256 - invalid input handling', () => {
    try {
        crypto.hmacSha256('not a buffer', encode('data'));
        assert(false, 'Should throw for non-buffer key');
    } catch (e) {
        assert(e instanceof Error, 'Should throw Error');
    }
});
