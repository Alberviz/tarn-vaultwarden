#!/usr/bin/env node
import { writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const SOURCE = 'https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt';
const target = fileURLToPath(new URL('../src/lib/eff-wordlist.js', import.meta.url));

const response = await fetch(SOURCE);
if (!response.ok) throw new Error(`Download failed: ${response.status} ${response.statusText}`);
const text = await response.text();
const words = text
  .split('\n')
  .map((line) => line.trim())
  .filter(Boolean)
  .map((line) => line.split(/\s+/)[1])
  .filter(Boolean);

if (words.length !== 7776) throw new Error(`Expected 7776 words, got ${words.length}`);

const body = `export const EFF_WORDS = ${JSON.stringify(words.join(' '))}.split(' ');\n`;
await writeFile(target, body);
console.log(`Wrote ${words.length} words to ${target}`);
