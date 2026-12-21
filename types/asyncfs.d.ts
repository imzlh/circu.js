declare namespace CModuleAsyncFS {
    export type Uint8Array = globalThis.Uint8Array<ArrayBuffer>;

    export interface CreateFromOptions {
        /**
         * Close the wrapped descriptor when the returned handle closes.
         *
         * Defaults to `false`; the caller keeps ownership unless this is set.
         * With `false`, the handle operates on a duplicate so the caller's
         * descriptor remains valid for its entire lifetime.
         * Setting this to `true` can throw if the platform cannot prove that
         * the pinned descriptor and `fd` refer to the same open file description.
         */
        closeOnClose?: boolean;
    }

    /**
     * File open mode shortcuts.
     *
     * The native parser accepts string flags made from `r`, `w`, `a`, `+`,
     * and `x`; invalid characters are ignored rather than rejected.
     */
    export const enum OpenMode {
        /** Read-only */
        READ = 'r',
        /** Write-only (create or truncate) */
        WRITE = 'w',
        /** Read-write without creating or truncating */
        READ_WRITE = 'r+',
        /** Write-only (append) */
        APPEND = 'a',
        /** Read-write (append) */
        READ_APPEND = 'a+',
        /** Write-only (exclusive create) */
        EXCLUSIVE = 'wx',
        /** Read-write (exclusive create) */
        READ_EXCLUSIVE = 'wx+'
    }

    /** Directory symlink flag, mainly used on Windows. */
    export const FS_SYMLINK_DIR: number;
    /** Windows junction flag. */
    export const FS_SYMLINK_JUNCTION: number;

    /** Fail atomically if the copy destination exists. */
    export const FS_COPYFILE_EXCL: number;
    /** Attempt a copy-on-write clone, falling back to a byte copy. */
    export const FS_COPYFILE_FICLONE: number;
    /** Require a copy-on-write clone; fail if unsupported. */
    export const FS_COPYFILE_FICLONE_FORCE: number;

    /** Symlink flags accepted by `symlink()`. */
    export type SymlinkType = number;

    /**
     * File type enumeration
     */
    export const enum FileType {
        BLOCK = 'block',
        CHAR = 'char',
        DIRECTORY = 'directory',
        FIFO = 'fifo',
        FILE = 'file',
        SOCKET = 'socket',
        SYMLINK = 'symlink'
    }

    /**
     * File handle object (based on file descriptor)
     * @warning **Resource management warning**:
     * - Must call `close()` explicitly, otherwise file descriptor will leak
     * - Unclosed files are closed synchronously during GC, which may block the event loop
     */
    export class FileHandle {
        /**
         * Read data from the descriptor (async).
         * @param buffer Buffer to write data into (will be modified)
         * @param position File read position; omit it to use the current offset
         * @returns Actual bytes read, or `null` on EOF
         */
        read(buffer: Uint8Array, position?: number): Promise<number | null>;

        /** Cancel this handle's pending reads; await them before closing or detaching. */
        cancelRead(): void;

        /**
         * Write data to the descriptor (async).
         * @param buffer Data to write
         * @param position File write position; omit it to use the current offset
         * @returns Actual bytes written
         * @throws {RangeError} position < 0
         */
        write(buffer: Uint8Array, position?: number): Promise<number>;

        /** Close file asynchronously. Await this before reusing the fd externally. */
        close(): Promise<void>;

        /** Get underlying file descriptor (for debugging) */
        fileno(): number;

        /** Transfer the descriptor to the caller; fails while I/O is pending and invalidates this handle. */
        detach(): number;

        /** Get file metadata (async) */
        stat(): Promise<StatResult>;

        /** Truncate file to specified size */
        truncate(offset?: number): Promise<void>;

        /** Sync file data to disk (including metadata by default) */
        sync(excludeMetadata?: boolean): Promise<void>;

        /** Change file permissions (e.g., 0o644) */
        chmod(mode: number): Promise<void>;

        /** Change file owner and group */
        chown(uid: number, gid: number): Promise<void>;

        /** Change timestamps in milliseconds since epoch; NaN preserves a time, ±Infinity uses now. */
        utime(atime: number, mtime: number): Promise<void>;

        /** Change timestamps using integer seconds and non-negative nanoseconds. */
        utimeNs(atimeSeconds: number, atimeNanoseconds: number, mtimeSeconds: number, mtimeNanoseconds: number): Promise<void>;

        /** File path when one was passed during creation. */
        readonly path: string | undefined;

        readonly [Symbol.toStringTag]: 'FileHandle';
    }

    /**
     * Directory handle object (supports async iteration)
     * @example
     * for await (const ent of dir) {
     *   console.log(ent.name);
     * }
     */
    export class DirHandle {
        /** Close directory */
        close(): Promise<void>;
        closeSync(): void;

        /** Directory path */
        readonly path: string;

        /** Read next directory entry (internal use) */
        next(): Promise<{ value: DirEnt, done: false } | { done: true, value: undefined }>;

        /** Get async iterator */
        [Symbol.asyncIterator](): AsyncIterableIterator<DirEnt>;

        readonly [Symbol.toStringTag]: 'DirHandle';
    }

    /**
     * Directory entry object (readdir result)
     */
    export interface DirEnt {
        readonly name: string;
        readonly isBlockDevice: boolean;
        readonly isCharacterDevice: boolean;
        readonly isDirectory: boolean;
        readonly isFIFO: boolean;
        readonly isFile: boolean;
        readonly isSocket: boolean;
        readonly isSymbolicLink: boolean;
        readonly [Symbol.toStringTag]: 'DirEnt';
    }

    /**
     * File statistics (stat result)
     */
    export interface StatResult {
        readonly isBlockDevice: boolean;
        readonly isCharacterDevice: boolean;
        readonly isDirectory: boolean;
        readonly isFIFO: boolean;
        readonly isFile: boolean;
        readonly isSocket: boolean;
        readonly isSymbolicLink: boolean;
        readonly dev: number;
        readonly mode: number;
        readonly nlink: number;
        readonly uid: number;
        readonly gid: number;
        readonly rdev: number;
        readonly ino: number;
        readonly size: number;
        readonly blksize: number;
        readonly blocks: number;
        readonly flags: number;
        readonly atim: Date;
        readonly mtim: Date;
        readonly ctim: Date;
        readonly birthtim: Date;
        /** Raw Unix milliseconds before Date's integer-millisecond clipping. */
        readonly atimMs?: number;
        /** Raw Unix milliseconds before Date's integer-millisecond clipping. */
        readonly mtimMs?: number;
        /** Raw Unix milliseconds before Date's integer-millisecond clipping. */
        readonly ctimMs?: number;
        /** Raw Unix milliseconds before Date's integer-millisecond clipping. */
        readonly birthtimMs?: number;
        readonly [Symbol.toStringTag]: 'StatResult';
    }

    /**
     * Filesystem statistics
     */
    export interface StatFsResult {
        readonly type: number;
        readonly bsize: number;
        readonly frsize: number;
        readonly blocks: number;
        readonly bfree: number;
        readonly bavail: number;
        readonly files: number;
        readonly ffree: number;
    }

    /* ==================== File Operations ==================== */

    /**
     * Open file (async)
     * @param path File path
     * @param flags Open mode (e.g., OpenMode.READ)
     * @param mode Permissions (default 0o666)
     */
    export function open(
        path: string,
        flags: OpenMode | string | number,
        mode?: number,
        options?: { nonblockingFifo?: boolean },
    ): Promise<FileHandle>;

    /** Open file synchronously and return an owning FileHandle. */
    export function openSync(path: string, flags: OpenMode | string | number, mode?: number): FileHandle;

    /** Get file metadata (async) */
    export function stat(path: string): Promise<StatResult>;

    /** Get symlink itself metadata (async) */
    export function lstat(path: string): Promise<StatResult>;

    /** 
     * Get file absolute path (async)
     * @throws {Error} Path does not exist or permission denied
     */
    export function realPath(path: string): Promise<string>;

    /** Delete file (async) */
    export function unlink(path: string): Promise<void>;

    /** Rename file (async) */
    export function rename(path: string, newPath: string): Promise<void>;

    /** Copy a file, overwriting by default. Accepts bitwise OR of FS_COPYFILE_* flags. */
    export function copyFile(path: string, newPath: string, flags?: number): Promise<void>;

    /** 
     * Read entire file into memory (async)
     * @warning **Memory warning**: Large files consume significant memory
     * @param path File path
     * @returns Uint8Array view of file contents
     */
    export function readFile(path: string): Promise<Uint8Array>;

    /* ==================== Directory Operations ==================== */

    /** Create directory (async) */
    export function mkdir(path: string, mode?: number): Promise<void>;

    /** Remove empty directory (async) */
    export function rmdir(path: string): Promise<void>;

    /** Open directory (supports iteration) */
    export function readDir(path: string): Promise<DirHandle>;

    /** Create temporary directory (async) */
    export function makeTempDir(template: string): Promise<string>;

    /**
     * Create and open a temporary file (async).
     *
     * The template must contain six trailing `X` characters. The resolved
     * handle owns the created file descriptor.
     */
    export function mkstemp(template: string): Promise<FileHandle>;

    /* ==================== Link Operations ==================== */

    /** Read symlink target (async) */
    export function readLink(path: string): Promise<string>;

    /** Create hard link (async) */
    export function link(path: string, newPath: string): Promise<void>;

    /** Create symbolic link (async). Pass `FS_SYMLINK_DIR` or `FS_SYMLINK_JUNCTION` when needed. */
    export function symlink(path: string, newPath: string, type: SymlinkType): Promise<void>;

    /* ==================== Permission Operations ==================== */

    /** Change file permissions (async) */
    export function chmod(path: string, mode: number): Promise<void>;

    /** Change file owner and group (async) */
    export function chown(path: string, uid: number, gid: number): Promise<void>;

    /** Change symlink itself owner and group (async) */
    export function lchown(path: string, uid: number, gid: number): Promise<void>;

    /** Change timestamps in milliseconds since epoch; NaN preserves a time, ±Infinity uses now. */
    export function utime(path: string, atime: number, mtime: number): Promise<void>;

    /** Change timestamps using integer seconds and non-negative nanoseconds. */
    export function utimeNs(path: string, atimeSeconds: number, atimeNanoseconds: number, mtimeSeconds: number, mtimeNanoseconds: number): Promise<void>;

    /** Change symlink timestamps in milliseconds since epoch; NaN preserves a time, ±Infinity uses now. */
    export function lutime(path: string, atime: number, mtime: number): Promise<void>;

    /* ==================== Filesystem Information ==================== */

    /** Get filesystem statistics (async) */
    export function statFs(path: string): Promise<StatFsResult>;

    /* ==================== Internal API (not recommended) ==================== */

    /**
     * Create FileHandle from an opened file descriptor (internal use).
     *
     * By default the descriptor is borrowed: the handle wraps a duplicate and
     * closing it never closes `fd`. Pass `{ closeOnClose: true }` to transfer
     * ownership; the handle then wraps `fd` itself and closes it on close.
     * Ownership transfer may throw when the platform cannot safely compare
     * open file descriptions; inode equality alone is not sufficient.
     *
     * When ownership transfers, it happens only after the handle is fully
     * constructed. If construction throws, the caller still owns `fd`.
     *
     * @internal
     * @param path - (Only used for FileHandle.path) mark up fd path
     */
    export function createFrom(
        fd: number,
        path?: string,
        options?: CreateFromOptions,
    ): FileHandle;
}
