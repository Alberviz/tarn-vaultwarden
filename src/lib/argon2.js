const IV = new Uint32Array([
  0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85, 0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a, 0xade682d1, 0x510e527f, 0x2b3e6c1f,
  0x9b05688c, 0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19,
]);

const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const TWO_32 = 4294967296;

function add64(v, a, b) {
  const lo = v[a] + v[b];
  v[a + 1] = v[a + 1] + v[b + 1] + (lo >= TWO_32 ? 1 : 0);
  v[a] = lo;
}

function addMessage(v, a, m, i) {
  const lo = v[a] + m[i];
  v[a + 1] = v[a + 1] + m[i + 1] + (lo >= TWO_32 ? 1 : 0);
  v[a] = lo;
}

function xorRotate(v, d, a, bits) {
  const lo = v[d] ^ v[a];
  const hi = v[d + 1] ^ v[a + 1];
  if (bits === 32) {
    v[d] = hi;
    v[d + 1] = lo;
  } else if (bits === 63) {
    v[d] = (lo << 1) | (hi >>> 31);
    v[d + 1] = (hi << 1) | (lo >>> 31);
  } else {
    v[d] = (lo >>> bits) | (hi << (32 - bits));
    v[d + 1] = (hi >>> bits) | (lo << (32 - bits));
  }
}

function blake2bMix(v, m, a, b, c, d, x, y) {
  add64(v, a, b);
  addMessage(v, a, m, x);
  xorRotate(v, d, a, 32);
  add64(v, c, d);
  xorRotate(v, b, c, 24);
  add64(v, a, b);
  addMessage(v, a, m, y);
  xorRotate(v, d, a, 16);
  add64(v, c, d);
  xorRotate(v, b, c, 63);
}

function blake2bCompress(h, block, bytes, last) {
  const v = new Uint32Array(32);
  v.set(h);
  v.set(IV, 16);
  v[24] ^= bytes % TWO_32;
  v[25] ^= Math.floor(bytes / TWO_32);
  if (last) {
    v[28] = ~v[28];
    v[29] = ~v[29];
  }
  const m = new Uint32Array(block.buffer, block.byteOffset, 32);
  for (let round = 0; round < 12; round++) {
    const s = SIGMA[round % 10];
    blake2bMix(v, m, 0, 8, 16, 24, s[0] * 2, s[1] * 2);
    blake2bMix(v, m, 2, 10, 18, 26, s[2] * 2, s[3] * 2);
    blake2bMix(v, m, 4, 12, 20, 28, s[4] * 2, s[5] * 2);
    blake2bMix(v, m, 6, 14, 22, 30, s[6] * 2, s[7] * 2);
    blake2bMix(v, m, 0, 10, 20, 30, s[8] * 2, s[9] * 2);
    blake2bMix(v, m, 2, 12, 22, 24, s[10] * 2, s[11] * 2);
    blake2bMix(v, m, 4, 14, 16, 26, s[12] * 2, s[13] * 2);
    blake2bMix(v, m, 6, 8, 18, 28, s[14] * 2, s[15] * 2);
  }
  for (let i = 0; i < 16; i++) h[i] ^= v[i] ^ v[i + 16];
}

export function blake2b(input, outputLength) {
  if (!Number.isInteger(outputLength) || outputLength < 1 || outputLength > 64) {
    throw new RangeError('BLAKE2b output length must be 1 to 64 bytes');
  }
  const h = new Uint32Array(IV);
  h[0] ^= 0x01010000 ^ outputLength;
  const block = new Uint8Array(128);
  let offset = 0;
  while (input.length - offset > 128) {
    block.set(input.subarray(offset, offset + 128));
    offset += 128;
    blake2bCompress(h, block, offset, false);
  }
  block.fill(0);
  block.set(input.subarray(offset));
  blake2bCompress(h, block, input.length, true);
  return new Uint8Array(h.buffer).slice(0, outputLength);
}

function le32(value) {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, true);
  return bytes;
}

function concat(parts) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function variableHash(input, length) {
  const prefixed = concat([le32(length), input]);
  if (length <= 64) return blake2b(prefixed, length);
  const out = new Uint8Array(length);
  let v = blake2b(prefixed, 64);
  out.set(v.subarray(0, 32));
  let offset = 32;
  while (length - offset > 64) {
    v = blake2b(v, 64);
    out.set(v.subarray(0, 32), offset);
    offset += 32;
  }
  out.set(blake2b(v, length - offset), offset);
  return out;
}

const BLOCK_WORDS = 256;

function blaMka(v, x, y) {
  const xl = v[x];
  const yl = v[y];
  const x0 = xl & 0xffff;
  const x1 = xl >>> 16;
  const y0 = yl & 0xffff;
  const y1 = yl >>> 16;
  const low = x0 * y0;
  const cross1 = x1 * y0 + (low >>> 16);
  const cross2 = x0 * y1 + (cross1 & 0xffff);
  const productHigh = x1 * y1 + (cross1 >>> 16) + (cross2 >>> 16);
  const productLow = Math.imul(xl, yl) >>> 0;
  const lo = xl + yl + ((productLow << 1) >>> 0);
  v[x + 1] = v[x + 1] + v[y + 1] + (((productHigh << 1) | (productLow >>> 31)) >>> 0) + Math.floor(lo / TWO_32);
  v[x] = lo;
}

function argon2Mix(v, a, b, c, d) {
  blaMka(v, a, b);
  xorRotate(v, d, a, 32);
  blaMka(v, c, d);
  xorRotate(v, b, c, 24);
  blaMka(v, a, b);
  xorRotate(v, d, a, 16);
  blaMka(v, c, d);
  xorRotate(v, b, c, 63);
}

const PERMUTATIONS = (() => {
  const table = new Int32Array(256);
  for (let i = 0; i < 8; i++) {
    for (let k = 0; k < 16; k++) table[i * 16 + k] = (16 * i + k) * 2;
    for (let k = 0; k < 8; k++) {
      table[128 + i * 16 + 2 * k] = (2 * i + 16 * k) * 2;
      table[128 + i * 16 + 2 * k + 1] = (2 * i + 16 * k + 1) * 2;
    }
  }
  return table;
})();

function permute(v) {
  const t = PERMUTATIONS;
  for (let o = 0; o < 256; o += 16) {
    argon2Mix(v, t[o], t[o + 4], t[o + 8], t[o + 12]);
    argon2Mix(v, t[o + 1], t[o + 5], t[o + 9], t[o + 13]);
    argon2Mix(v, t[o + 2], t[o + 6], t[o + 10], t[o + 14]);
    argon2Mix(v, t[o + 3], t[o + 7], t[o + 11], t[o + 15]);
    argon2Mix(v, t[o], t[o + 5], t[o + 10], t[o + 15]);
    argon2Mix(v, t[o + 1], t[o + 6], t[o + 11], t[o + 12]);
    argon2Mix(v, t[o + 2], t[o + 7], t[o + 8], t[o + 13]);
    argon2Mix(v, t[o + 3], t[o + 4], t[o + 9], t[o + 14]);
  }
}

function compress(memory, x, y, out, xorInto, r, z) {
  for (let i = 0; i < BLOCK_WORDS; i++) r[i] = memory[x + i] ^ memory[y + i];
  z.set(r);
  permute(z);
  if (xorInto) {
    for (let i = 0; i < BLOCK_WORDS; i++) memory[out + i] ^= z[i] ^ r[i];
  } else {
    for (let i = 0; i < BLOCK_WORDS; i++) memory[out + i] = z[i] ^ r[i];
  }
}

function multiplyHigh(a, b) {
  const a0 = a & 0xffff;
  const a1 = a >>> 16;
  const b0 = b & 0xffff;
  const b1 = b >>> 16;
  const cross1 = a1 * b0 + ((a0 * b0) >>> 16);
  const cross2 = a0 * b1 + (cross1 & 0xffff);
  return a1 * b1 + (cross1 >>> 16) + (cross2 >>> 16);
}

export function argon2id({ password, salt, iterations, memoryKiB, parallelism, hashLength = 32 }) {
  if (!Number.isInteger(parallelism) || parallelism < 1 || parallelism > 16) throw new RangeError('Argon2 parallelism must be 1 to 16');
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > 10) throw new RangeError('Argon2 iterations must be 1 to 10');
  if (!Number.isInteger(memoryKiB) || memoryKiB < 8 * parallelism || memoryKiB > 1048576) {
    throw new RangeError('Argon2 memory must be 8 KiB per lane to 1 GiB');
  }
  const segmentLength = Math.floor(memoryKiB / (4 * parallelism));
  const laneLength = segmentLength * 4;
  const blockCount = laneLength * parallelism;
  const h0 = blake2b(
    concat([
      le32(parallelism),
      le32(hashLength),
      le32(memoryKiB),
      le32(iterations),
      le32(0x13),
      le32(2),
      le32(password.length),
      password,
      le32(salt.length),
      salt,
      le32(0),
      le32(0),
    ]),
    64,
  );
  const memory = new Uint32Array(blockCount * BLOCK_WORDS);
  const r = new Uint32Array(BLOCK_WORDS);
  const z = new Uint32Array(BLOCK_WORDS);
  const zero = new Uint32Array(BLOCK_WORDS);
  const input = new Uint32Array(BLOCK_WORDS);
  const addresses = new Uint32Array(BLOCK_WORDS * 2);
  const scratch = new Uint32Array(BLOCK_WORDS * 2);
  for (let lane = 0; lane < parallelism; lane++) {
    for (let index = 0; index < 2; index++) {
      const block = variableHash(concat([h0, le32(index), le32(lane)]), 1024);
      memory.set(new Uint32Array(block.buffer), (lane * laneLength + index) * BLOCK_WORDS);
    }
  }
  const nextAddresses = () => {
    input[12]++;
    scratch.set(zero);
    scratch.set(input, BLOCK_WORDS);
    compress(scratch, 0, BLOCK_WORDS, 0, false, r, z);
    addresses.set(zero);
    addresses.set(scratch.subarray(0, BLOCK_WORDS), BLOCK_WORDS);
    compress(addresses, 0, BLOCK_WORDS, 0, false, r, z);
  };
  for (let pass = 0; pass < iterations; pass++) {
    for (let slice = 0; slice < 4; slice++) {
      const independent = pass === 0 && slice < 2;
      for (let lane = 0; lane < parallelism; lane++) {
        if (independent) {
          input.fill(0);
          input[0] = pass;
          input[2] = lane;
          input[4] = slice;
          input[6] = blockCount;
          input[8] = iterations;
          input[10] = 2;
        }
        const first = pass === 0 && slice === 0 ? 2 : 0;
        if (independent && first === 2) nextAddresses();
        for (let index = first; index < segmentLength; index++) {
          const column = slice * segmentLength + index;
          const current = (lane * laneLength + column) * BLOCK_WORDS;
          const previous = (lane * laneLength + (column === 0 ? laneLength - 1 : column - 1)) * BLOCK_WORDS;
          let j1;
          let j2;
          if (independent) {
            if (index % 128 === 0) nextAddresses();
            j1 = addresses[(index % 128) * 2];
            j2 = addresses[(index % 128) * 2 + 1];
          } else {
            j1 = memory[previous];
            j2 = memory[previous + 1];
          }
          const refLane = pass === 0 && slice === 0 ? lane : j2 % parallelism;
          const sameLane = refLane === lane;
          let area;
          if (pass === 0) area = sameLane ? column - 1 : slice * segmentLength - (index === 0 ? 1 : 0);
          else area = sameLane ? laneLength - segmentLength + index - 1 : laneLength - segmentLength - (index === 0 ? 1 : 0);
          const x = multiplyHigh(j1, j1);
          const relative = area - 1 - multiplyHigh(area, x);
          const start = pass === 0 || slice === 3 ? 0 : (slice + 1) * segmentLength;
          const refColumn = (start + relative) % laneLength;
          compress(memory, previous, (refLane * laneLength + refColumn) * BLOCK_WORDS, current, pass > 0, r, z);
        }
      }
    }
  }
  const final = memory.slice((laneLength - 1) * BLOCK_WORDS, laneLength * BLOCK_WORDS);
  for (let lane = 1; lane < parallelism; lane++) {
    const last = (lane * laneLength + laneLength - 1) * BLOCK_WORDS;
    for (let i = 0; i < BLOCK_WORDS; i++) final[i] ^= memory[last + i];
  }
  memory.fill(0);
  return variableHash(new Uint8Array(final.buffer), hashLength);
}
