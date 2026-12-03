import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const tag = process.argv[2];
if (!tag) {
  console.error('usage: check-version.mjs <tag>');
  process.exit(1);
}
const manifest = JSON.parse(await readFile(join(root, 'src', 'manifest.json'), 'utf8'));
const pkg = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
const changelog = await readFile(join(root, 'CHANGELOG.md'), 'utf8');
const expected = `v${manifest.version}`;
const problems = [];
if (tag !== expected) {
  problems.push(`tag ${tag} does not match src/manifest.json version ${manifest.version} (expected ${expected})`);
}
if (pkg.version !== manifest.version) {
  problems.push(`package.json version ${pkg.version} does not match src/manifest.json version ${manifest.version}`);
}
const escaped = manifest.version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
if (!new RegExp(`^## \\[${escaped}\\] - \\d{4}-\\d{2}-\\d{2}\\s*$`, 'm').test(changelog)) {
  problems.push(`CHANGELOG.md has no heading "## [${manifest.version}] - YYYY-MM-DD"`);
}
if (problems.length > 0) {
  for (const problem of problems) {
    console.error(problem);
  }
  process.exit(1);
}
console.log(`${tag} matches src/manifest.json, package.json and CHANGELOG.md`);
