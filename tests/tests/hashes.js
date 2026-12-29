const algorithm = import.meta.use('algorithm');
const zlib = import.meta.use('zlib');

const vectors = {
    wyhash: [
        [0, "290873116282709081", "10554359555411758265"],
        [3, "12707251810896041482", "6097723703734350923"],
        [16, "9596187337276730530", "6972767446960149408"],
        [33, "8538603489192548107", "7549469471308311002"],
        [65, "4125511417004266586", "15371238021740542828"],
        [129, "2086020914004188382", "9074355679644290454"],
    ],
    adler32: [
        [0, "1", "1"],
        [3, "60228080", "60228080"],
        [16, "1230506073", "1230506073"],
        [33, "747639249", "747639249"],
        [65, "1757225249", "1757225249"],
        [129, "3127984577", "3127984577"],
    ],
    crc32: [
        [0, "0", "123456"],
        [3, "3065356688", "3714092456"],
        [16, "4184229313", "3995620996"],
        [33, "828002398", "1940563694"],
        [65, "3544425069", "3357613709"],
        [129, "2177074179", "2653856460"],
    ],
    cityHash32: [
        [0, "3696677242", "3696677242"],
        [3, "1557246270", "1557246270"],
        [16, "1511054377", "1511054377"],
        [33, "113723733", "113723733"],
        [65, "345145526", "345145526"],
        [129, "2843734516", "2843734516"],
    ],
    cityHash64: [
        [0, "0", "2622991264075586404"],
        [3, "16976495270931353165", "9594744038749531271"],
        [16, "9085395217545622528", "993043783568017643"],
        [33, "11394003346765960225", "3413744487982254882"],
        [65, "10081490080855457882", "4435974627007354107"],
        [129, "9816740276566165357", "7196584604246853622"],
    ],
    xxHash32: [
        [0, "46947589", "2249533708"],
        [3, "1047081942", "3375397817"],
        [16, "414211937", "3880780367"],
        [33, "1359941874", "1629377369"],
        [65, "285001732", "2213608876"],
        [129, "1620029072", "678716520"],
    ],
    xxHash64: [
        [0, "17241709254077376921", "17586581551997997898"],
        [3, "9568752790060189458", "4286445199872952057"],
        [16, "11555270759556775899", "4259216097195603204"],
        [33, "12250113901613710945", "8326970242894357057"],
        [65, "6991706220707514124", "6119308130017849179"],
        [129, "10494544716208942210", "41805090847122910"],
    ],
    xxHash3: [
        [0, "3244421341483603138", "13199119555255906111"],
        [3, "12690074971202346896", "9996115278821260410"],
        [4, "3655015996513432278", "7521077807408321497"],
        [9, "15062314338817856886", "2698392296521107519"],
        [17, "706009976152237749", "2720116724175028024"],
        [128, "16424706568946857634", "2766422533549746305"],
        [129, "10361220399684726137", "10968831504900065496"],
        [240, "8764252415803554342", "12935238976372406455"],
        [241, "11211704422010494642", "8032610563883704750"],
        [1024, "3203036871705699864", "5917564970776102201"],
        [1025, "11330440530074714295", "17585755595793312550"],
    ],
    murmur32v2: [
        [0, "0", "2408612312"],
        [3, "3716362986", "1860291060"],
        [16, "3731294972", "1479093862"],
        [33, "761481976", "2769377141"],
        [65, "3874849173", "408790814"],
        [129, "4149824758", "819932294"],
    ],
    murmur32v3: [
        [0, "0", "2524076747"],
        [3, "1782009257", "802422650"],
        [16, "3524684315", "219403819"],
        [33, "1567523854", "2793068641"],
        [65, "2242147030", "3247355004"],
        [129, "712747270", "608910373"],
    ],
    murmur64v2: [
        [0, "0", "12442697794056467994"],
        [3, "8168666686736940631", "6230645971550477498"],
        [16, "17036926767778633713", "12529044061747819847"],
        [33, "7550158365771679695", "8888551547903656390"],
        [65, "18069011209404581744", "2281336119240230585"],
        [129, "2085529410406000967", "9638922630744481846"],
    ],
    rapidhash: [
        [0, "10602188539874428322", "3459602962244078831"],
        [3, "17628434498953354029", "7207620826846676802"],
        [4, "1415726233024963065", "10459627872313424920"],
        [16, "8140417842704433035", "8656171411722186684"],
        [17, "3770386121618645922", "2734783644762541042"],
        [33, "3126302538890121348", "3709529363964236753"],
        [48, "14684283522905376189", "8983376613717580328"],
        [49, "9791309156043942069", "166818726519465768"],
        [96, "7976890878945543644", "5661789252571069466"],
        [1025, "210460244874487443", "6871081663055608018"],
    ],
};

await test('Non-cryptographic hashes preserve unaligned byte windows and seeded length boundaries', () => {
    for (const [name, cases] of Object.entries(vectors)) {
        const binding = name === 'adler32' || name === 'crc32' ? zlib : algorithm;
        const operation = name === 'murmur32v3' ? 'murmur3' : name;
        const wide = !['adler32', 'crc32', 'cityHash32', 'xxHash32', 'murmur32v2', 'murmur32v3'].includes(name);
        for (const [length, expected, seeded] of cases) {
            const backing = Uint8Array.from({ length: length + 5 }, (_, index) => ((index - 3) * 37 + 128) & 255);
            const bytes = backing.subarray(3, 3 + length);
            assertEquals(String(binding[operation](bytes)), expected, name + ' length ' + length);
            const result = name === 'adler32' ? binding[operation](bytes) : binding[operation](bytes, wide ? 123456n : 123456);
            assertEquals(String(result), seeded, name + ' seeded length ' + length);
        }
    }
});

function digestHex(buffer) {
    return Array.from(new Uint8Array(buffer), byte => byte.toString(16).padStart(2, '0')).join('');
}

await test('algorithm.blake2b - keyed streaming branches and resets preserve fixed state', () => {
    const key = Uint8Array.from({ length: 64 }, (_, index) => index);
    const empty = new Uint8Array(0);
    for (const width of [1, 32, 64]) {
        for (const length of [0, 1, 127, 128, 129, 256]) {
            const input = Uint8Array.from({ length }, (_, index) => (index * 7 + 13) % 251);
            const expected = digestHex(algorithm.blake2b(width, input, key));
            const keyBacking = new Uint8Array(66);
            keyBacking.set(key, 1);
            const hash = algorithm.createBlake2b(width, new DataView(keyBacking.buffer, 1, 64));
            keyBacking.fill(0);
            const split = Math.min(128, length);
            const prefix = input.slice(0, split);
            assertEquals(hash.update(new DataView(prefix.buffer)), hash);
            prefix.fill(0);
            const branch = hash.copy();
            const untouched = branch.copy();
            assertEquals(digestHex(hash.update(input.subarray(split)).digest()), expected, `${width}/${length}`);
            assertEquals(digestHex(branch.update(input.subarray(split)).digest()), expected, `${width}/${length} copy`);
            assertEquals(digestHex(untouched.digest()), digestHex(algorithm.blake2b(width, input.subarray(0, split), key)));
            assertEquals(digestHex(hash.digest()), digestHex(algorithm.blake2b(width, empty, key)));
            assertEquals(digestHex(hash.update(input).digest()), expected, `${width}/${length} reset`);
        }
    }
    assertEquals(digestHex(algorithm.blake2b(64, empty, key)),
        '10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786'
        + 'b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568');
    assertEquals(digestHex(algorithm.blake2b(32, Uint8Array.of(97, 98, 99))),
        'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319');
});

await test('algorithm.blake2b - invalid calls do not corrupt native state', () => {
    const empty = new Uint8Array(0);
    const calls = [
        () => algorithm.blake2b(),
        () => algorithm.blake2b(32),
        () => algorithm.createBlake2b(),
        () => algorithm.blake2b(32, 'invalid'),
        () => algorithm.createBlake2b(32, 'invalid'),
        ...[0, 65, 1.5, NaN, Infinity, 2 ** 32].flatMap(width => [
            () => algorithm.blake2b(width, empty),
            () => algorithm.createBlake2b(width),
        ]),
        () => algorithm.blake2b(32, empty, new Uint8Array(65)),
        () => algorithm.createBlake2b(32, new Uint8Array(65)),
    ];
    const hash = algorithm.createBlake2b(32).update(Uint8Array.of(97));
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
    assertEquals(digestHex(hash.update(Uint8Array.of(98, 99)).digest()),
        'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319');
});

await test('Non-cryptographic hash seeds are captured before buffer access', () => {
    const engine = import.meta.use('engine');
    for (const name of ['xxHash3', 'rapidhash', 'wyhash', 'xxHash64', 'cityHash64', 'murmur64v2']) {
        const bytes = Uint8Array.of(1, 2, 3);
        let failure;
        try {
            algorithm[name](bytes, {
                valueOf() {
                    engine.detachArrayBuffer(bytes.buffer);
                    return 1n;
                },
            });
        } catch (error) {
            failure = error;
        }
        assert(failure instanceof TypeError, name + ' must reject detached input');
    }
});
