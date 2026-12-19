import { spawnSync } from 'node:child_process';
import { readFile, writeFile } from 'node:fs/promises';

const [uvArchive, nodeApiSource, output, hostModule] = process.argv.slice(2);
if (!uvArchive || !nodeApiSource || !output || !hostModule) {
    throw new Error('usage: generate-nodeapi-host-def.mjs <uv archive> <mod_nodeapi.c> <output.def> <host module>');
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

const lines = [
    'LIBRARY node.exe',
    'EXPORTS',
    ...[...napiSymbols, ...uvSymbols].map(name => '    ' + name + '=' + hostModule + '.' + name),
    '',
];
await writeFile(output, lines.join('\n'));
