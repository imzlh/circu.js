/**
 * FSWatch module - File system event monitoring
 * 
 * @example
 * const fswatch = import.meta.use('fswatch');
 * 
 * const watcher = fswatch.watch('./src', (filename, event) => {
 *   console.log(`${filename ?? '<unknown>'}: ${event}`);
 * });
 */
declare namespace CModuleFSWatch {
    /**
     * File system event types
     */
    export type FsEvent = 'rename' | 'change'; 

    export const CREATE: 0x100;
    export const REMOVE: 0x200;
    export const MOVE_FROM: 0x400;
    export const MOVE_TO: 0x800;
    export const MOVE_SELF: 0x1000;
    export const MODIFY: 0x2000;
    export const DIRECTORY: 0x4000;
    export const SELF: 0x8000;
    export const OVERFLOW: 0x10000;

    /**
     * File system watcher object
     */
    export interface FsWatcher {
        /**
         * Close file system watcher
         */
        close(): void;

        ref(): this;
        unref(): this;

        /**
         * Watched file or directory path
         */
        readonly path: string;

        readonly [Symbol.toStringTag]: 'FsWatcher';
    }

    /**
     * Start file system watcher
     * @param path File or directory path to watch
     * @param callback Event handler callback
     * @param recursive Whether to request platform recursive watching
     * @param errorCallback Handler for terminal watcher failures
     * @param detailed Include native event detail flags; zero means unavailable
     * @returns FsWatcher object
     */
    export function watch(
        path: string,
        callback: (filename: string | null, event: FsEvent, detail?: number) => void,
        recursive?: boolean,
        errorCallback?: (error: CModuleError.Error) => void,
        detailed?: boolean,
    ): FsWatcher;
}
