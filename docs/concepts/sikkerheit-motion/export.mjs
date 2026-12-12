// From the repository root: node docs/concepts/sikkerheit-motion/export.mjs
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const source = dirname(fileURLToPath(import.meta.url));
const output = resolve(source, '../../../.dev/sikkerheit-motion/Sikkerheit-Motion.html');
const read = name => readFile(resolve(source, name), 'utf8');
let html = await read('index.html');
for (const [tag, filename] of html.matchAll(/<script src="([\w.-]+)"><\/script>/g)) {
  const body = await read(filename);
  html = html.replace(tag, () => '<script>\n' + body + '</script>');
}
for (const [token, filename] of html.matchAll(/url\(([^)]+\.woff2)\)/g)) {
  const bytes = await readFile(resolve(source, filename));
  html = html.replace(token, 'url(data:font/woff2;base64,' + bytes.toString('base64') + ')');
}
const licenses = await Promise.all(['Manrope', 'IBMPlexMono'].map(name =>
  read('../../../src/Portal/src/assets/fonts/OFL-' + name + '.txt')));
html = html.replace('</head>', () => '<!--\n' + licenses.join('\n') + '\n-->\n</head>');
await mkdir(dirname(output), {recursive:true});
await writeFile(output, html);
console.log(output);
