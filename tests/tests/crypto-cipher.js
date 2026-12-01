const crypto = import.meta.use('crypto');

function bytes(length, value = 0) {
    return new Uint8Array(length).fill(value);
}

function concat(...parts) {
    const result = new Uint8Array(parts.reduce((total, part) => total + part.byteLength, 0));
    let offset = 0;
    for (const part of parts) {
        result.set(new Uint8Array(part), offset);
        offset += part.byteLength;
    }
    return result;
}

function expectTypeError(fn, message) {
    try {
        fn();
        assert(false, message);
    } catch (error) {
        assert(error instanceof TypeError, `${message}: ${error}`);
    }
}

const variants = [
    ['AES-192', 24, 'createCipherAes192Cbc', 'createDecipherAes192Cbc', 'createCipherAes192CbcRaw', 'createDecipherAes192CbcRaw'],
    ['AES-256', 32, 'createCipherAes256Cbc', 'createDecipherAes256Cbc', 'createCipherAes256CbcRaw', 'createDecipherAes256CbcRaw'],
];

for (const [name, keyLength, encryptName, decryptName, encryptRawName, decryptRawName] of variants) {
    await test(`${name} streaming ciphers validate key and IV lengths`, () => {
        const iv = bytes(16, 0x5a);
        const constructors = [encryptName, decryptName, encryptRawName, decryptRawName];

        for (const constructorName of constructors) {
            const create = crypto[constructorName];
            expectTypeError(() => create(), `${constructorName} should require key and IV`);
            expectTypeError(() => create(bytes(keyLength), undefined), `${constructorName} should reject undefined IV`);
            expectTypeError(() => create(bytes(keyLength), null), `${constructorName} should reject null IV`);
            expectTypeError(() => create(bytes(keyLength - 1), iv), `${constructorName} should reject short key`);
            expectTypeError(() => create(bytes(keyLength + 1), iv), `${constructorName} should reject long key`);
            expectTypeError(() => create(bytes(keyLength), bytes(15)), `${constructorName} should reject short IV`);
            expectTypeError(() => create(bytes(keyLength), bytes(17)), `${constructorName} should reject long IV`);

            const keyBacking = bytes(keyLength + 2, 0xa5);
            const key = keyBacking.subarray(1, keyLength + 1);
            const ivBacking = bytes(18, 0x3c);
            const viewIv = ivBacking.subarray(1, 17);
            const cipher = create(key, viewIv);
            assert(cipher, `${constructorName} should accept exact-sized views`);
        }
    });

    await test(`${name} padded streaming round trip`, () => {
        const key = bytes(keyLength, 0x11);
        const iv = bytes(16, 0x22);
        const plaintext = bytes(31, 0x33);
        const cipher = crypto[encryptName](key, iv);
        const ciphertext = concat(cipher.update(plaintext.subarray(0, 16)), cipher.update(plaintext.subarray(16)), cipher.final());
        const decipher = crypto[decryptName](key, iv);
        const recovered = concat(decipher.update(ciphertext.subarray(0, 16)), decipher.update(ciphertext.subarray(16)), decipher.final());
        assertEquals(Array.from(recovered).join(','), Array.from(plaintext).join(','), `${name} padded round trip`);
    });

    await test(`${name} raw streaming round trip`, () => {
        const key = bytes(keyLength, 0x44);
        const iv = bytes(16, 0x55);
        const plaintext = bytes(32, 0x66);
        const cipher = crypto[encryptRawName](key, iv);
        const ciphertext = concat(cipher.update(plaintext.subarray(0, 16)), cipher.update(plaintext.subarray(16)), cipher.final());
        const decipher = crypto[decryptRawName](key, iv);
        const recovered = concat(decipher.update(ciphertext.subarray(0, 16)), decipher.update(ciphertext.subarray(16)), decipher.final());
        assertEquals(Array.from(recovered).join(','), Array.from(plaintext).join(','), `${name} raw round trip`);
    });
}
