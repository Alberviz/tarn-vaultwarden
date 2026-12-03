import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const tag = process.argv[2];
if (!tag) {
  console.error('usage: release-notes.mjs <tag>');
  process.exit(1);
}
const version = tag.replace(/^v/, '');
const lines = (await readFile(join(root, 'CHANGELOG.md'), 'utf8')).split(/\r?\n/);
const heading = /^## \[([^\]]+)\]/;
const start = lines.findIndex((line) => heading.exec(line)?.[1] === version);
if (start === -1) {
  console.error(`CHANGELOG.md has no section for ${version}`);
  process.exit(1);
}
let end = lines.findIndex((line, i) => i > start && (heading.test(line) || /^\[[^\]]+\]:\s/.test(line)));
if (end === -1) {
  end = lines.length;
}
const body = lines
  .slice(start + 1, end)
  .join('\n')
  .trim();
if (!body) {
  console.error(`CHANGELOG.md section for ${version} is empty`);
  process.exit(1);
}
console.log(body);
