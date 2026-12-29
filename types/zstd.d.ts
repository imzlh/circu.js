declare namespace CModuleZstd {
    export interface Codec {
        readonly hasPending: boolean;
        process(data: Uint8Array | undefined, directive: number, maxOutputLength?: number, chunkSize?: number): Uint8Array<ArrayBuffer>;
        processAsync(data: Uint8Array | undefined, directive: number, maxOutputLength?: number, chunkSize?: number): Promise<Uint8Array<ArrayBuffer>>;
        getTotalIn(): number;
        reset(): void;
        close(): void;
    }

    export function createCompress(params?: Int32Array, dictionary?: Uint8Array, pledgedSrcSize?: number): Codec;
    export function createDecompress(params?: Int32Array, dictionary?: Uint8Array, trailing?: 0 | 1 | 2): Codec;
}
