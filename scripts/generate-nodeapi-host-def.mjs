import { spawnSync } from 'node:child_process';
import { readFile, writeFile } from 'node:fs/promises';

const [uvArchive, nodeApiSource, hostDef, shimDef, bindingsHeader, asmSource, architecture] = process.argv.slice(2);
if (!uvArchive || !nodeApiSource || !hostDef || !shimDef || !bindingsHeader || !asmSource
    || !['x64', 'arm64'].includes(architecture)) {
    throw new Error('usage: generate-nodeapi-host-def.mjs <uv archive> <mod_nodeapi.c> <host.def> <shim.def> <bindings.h> <proxy.asm> <x64|arm64>');
}

const dumpbin = spawnSync('dumpbin.exe', ['/nologo', '/linkermember:2', uvArchive], { encoding: 'utf8' });
if (dumpbin.error || dumpbin.status !== 0) {
    throw new Error('dumpbin failed for ' + uvArchive + ': ' + (dumpbin.error?.message ?? dumpbin.stderr ?? dumpbin.status));
}

const uvSymbols = [...new Set(dumpbin.stdout.match(/\buv_[A-Za-z0-9_]+\b/g) ?? [])]
    .filter(name => !name.startsWith('uv__'))
    .sort();
if (uvSymbols.length === 0) throw new Error('no public libuv symbols found in ' + uvArchive);

const source = await readFile(nodeApiSource, 'utf8');
const napiSymbols = [...new Set([...source.matchAll(/NAPI_EXTERN[\s\S]{0,256}?\bNAPI_CDECL\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)]
    .map(match => match[1]))].sort();
if (napiSymbols.length === 0) throw new Error('no N-API symbols found in ' + nodeApiSource);

const symbols = [...new Set([...napiSymbols, ...uvSymbols])].sort();
const bindings = symbols.map((name, index) => ({
    name,
    target: `cno_nodeapi_host_target_${index}`,
    proxy: `cno_nodeapi_host_proxy_${index}`,
}));

const hostLines = ['EXPORTS', ...uvSymbols.map(name => `    ${name}`), ''];
const shimLines = [
    'LIBRARY node.exe',
    'EXPORTS',
    ...bindings.map(({ name, proxy }) => `    ${name}=${proxy}`),
    '',
];
const bindingLines = [
    '#pragma once',
    '#include <windows.h>',
    'typedef struct { const char *name; FARPROC *target; } CnoNodeApiHostBinding;',
    ...bindings.map(({ target }) => `FARPROC ${target};`),
    'static const CnoNodeApiHostBinding cno_nodeapi_host_bindings[] = {',
    ...bindings.map(({ name, target }) => `    {"${name}", &${target}},`),
    '};',
    `#define CNO_NODEAPI_HOST_BINDING_COUNT ${bindings.length}`,
    '',
];

let asmLines;
if (architecture === 'x64') {
    asmLines = ['.code'];
    for (const { target, proxy } of bindings) {
        asmLines.push(
            `EXTERN ${target}:QWORD`,
            `PUBLIC ${proxy}`,
            `${proxy} PROC`,
            `    jmp QWORD PTR [${target}]`,
            `${proxy} ENDP`,
        );
    }
    asmLines.push('END', '');
} else {
    asmLines = ['        AREA    |.text|, CODE, READONLY, ALIGN=2'];
    for (const { target, proxy } of bindings) {
        asmLines.push(
            `        IMPORT  ${target}`,
            `        EXPORT  ${proxy}`,
            `${proxy}`,
            `        LDR     x16, =${target}`,
            '        LDR     x16, [x16]',
            '        BR      x16',
        );
    }
    asmLines.push('        END', '');
}

await Promise.all([
    writeFile(hostDef, hostLines.join('\n')),
    writeFile(shimDef, shimLines.join('\n')),
    writeFile(bindingsHeader, bindingLines.join('\n')),
    writeFile(asmSource, asmLines.join('\n')),
]);
