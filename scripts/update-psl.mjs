#!/usr/bin/env node
import { writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const SOURCE = 'https://publicsuffix.org/list/public_suffix_list.dat';
const target = fileURLToPath(new URL('../src/lib/public-suffix-list.js', import.meta.url));

const response = await fetch(SOURCE);
if (!response.ok) throw new Error(`Download failed: ${response.status} ${response.statusText}`);
const text = await response.text();
const version = text.match(/^\/\/ VERSION: (.+)$/m)?.[1]?.trim() ?? 'unknown';
const toAscii = (rule) => {
  const prefix = rule.match(/^(!|\*\.)/)?.[0] ?? '';
  return prefix + new URL(`http://${rule.slice(prefix.length)}`).hostname;
};
const rules = [
  ...new Set(
    text
      .split('\n')
      .map((line) => line.trim().split(/\s/)[0])
      .filter((line) => line && !line.startsWith('//'))
      .map(toAscii),
  ),
].sort();
if (rules.length < 5000) throw new Error(`Suspiciously short list: ${rules.length} rules`);

const body = `export const PSL_VERSION = ${JSON.stringify(version)};

export const PSL_RULES = ${JSON.stringify(rules.join(' '))};
`;
await writeFile(target, body);
console.log(`Wrote ${rules.length} rules (${version}) to ${target}`);
