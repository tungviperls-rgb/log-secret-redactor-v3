// Fastest Log Secret Redactor: mask keys, emails, then cards, in that order.
// Byte-level passes anchored on native memchr searches (Buffer.indexOf) for
// '_' and '@', plus a SWAR scan for 4-digit words for cards. Each pass copies
// untouched spans with native memcpy into one preallocated output buffer, so
// dense inputs pay per-match work only, never per-byte JS copying.

import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

// Character-class tables (ASCII only; bytes >= 128 never match any pattern).
const TOKEN_CHAR = new Uint8Array(256); // [A-Za-z0-9_-]
const LOCAL_CHAR = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN_CHAR = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256);
const DIGIT = new Uint8Array(256);
const WORD_CHAR = new Uint8Array(256); // [A-Za-z0-9_]
for (let c = 0; c < 256; c++) {
  const digit = c >= 48 && c <= 57;
  const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  DIGIT[c] = digit ? 1 : 0;
  LETTER[c] = letter ? 1 : 0;
  WORD_CHAR[c] = digit || letter || c === 95 ? 1 : 0;
  TOKEN_CHAR[c] = digit || letter || c === 95 || c === 45 ? 1 : 0;
  LOCAL_CHAR[c] = digit || letter || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 1 : 0;
  DOMAIN_CHAR[c] = digit || letter || c === 46 || c === 45 ? 1 : 0;
}

// Copy an untouched span; a hand loop beats Buffer.copy call overhead on the
// short spans that dominate dense inputs, native memcpy wins on long spans.
function copySpan(buf, out, outLen, from, to) {
  const len = to - from;
  if (len < 64) {
    for (let k = 0; k < len; k++) out[outLen + k] = buf[from + k];
    return outLen + len;
  }
  return outLen + buf.copy(out, outLen, from, to);
}

// Pass 1: (sk|pk|mfk)_[A-Za-z0-9_-]{12,} -> [KEY]
function tokenPass(buf) {
  const n = buf.length;
  let out = null;
  let outLen = 0;
  let copyFrom = 0;
  let i = 0;
  for (;;) {
    const u = buf.indexOf(95, i); // '_'
    if (u < 0) break;
    let start = -1;
    if (u >= 2 && buf[u - 1] === 107) { // 'k'
      const a = buf[u - 2];
      if (a === 115 || a === 112) start = u - 2; // sk_ / pk_
      else if (a === 102 && u >= 3 && buf[u - 3] === 109) start = u - 3; // mfk_
    }
    if (start < copyFrom) { i = u + 1; continue; }
    let j = u + 1;
    while (j + 4 <= n && TOKEN_CHAR[buf[j]] && TOKEN_CHAR[buf[j + 1]] &&
           TOKEN_CHAR[buf[j + 2]] && TOKEN_CHAR[buf[j + 3]]) j += 4;
    while (j < n && TOKEN_CHAR[buf[j]]) j++;
    if (j - u < 13) { i = u + 1; continue; } // body shorter than 12
    if (out === null) out = Buffer.allocUnsafe(n);
    outLen = copySpan(buf, out, outLen, copyFrom, start);
    out[outLen] = 91; out[outLen + 1] = 75; out[outLen + 2] = 69;
    out[outLen + 3] = 89; out[outLen + 4] = 93; // [KEY]
    outLen += 5;
    copyFrom = j;
    i = j;
  }
  if (out === null) return buf;
  outLen = copySpan(buf, out, outLen, copyFrom, n);
  return out.subarray(0, outLen);
}

// Pass 2: [A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,} -> [EMAIL]
// Anchored on '@': expand the local run left and the domain run right.
// Regex backtracking prefers the longest domain part, i.e. the rightmost dot
// that still has >= 1 domain char before it and >= 2 letters after it.
function emailPass(buf) {
  const n = buf.length;
  let out = null;
  let outLen = 0;
  let copyFrom = 0;
  let i = 0;
  for (;;) {
    const at = buf.indexOf(64, i); // '@'
    if (at < 0) break;
    let start = at;
    while (start > copyFrom && LOCAL_CHAR[buf[start - 1]]) start--;
    if (start === at) { i = at + 1; continue; }
    let j = at + 1;
    let dot = -1;
    while (j < n && DOMAIN_CHAR[buf[j]]) {
      if (buf[j] === 46 && j > at + 1 && j + 2 < n &&
          LETTER[buf[j + 1]] && LETTER[buf[j + 2]]) dot = j;
      j++;
    }
    if (dot < 0) { i = at + 1; continue; }
    let end = dot + 1;
    while (end < n && LETTER[buf[end]]) end++;
    if (out === null) out = Buffer.allocUnsafe(n + (n >> 3) + 64);
    const span = start - copyFrom;
    if (outLen + span + 7 > out.length) { // shortest email grows output by 1
      const bigger = Buffer.allocUnsafe(out.length * 2 + span + 64);
      out.copy(bigger, 0, 0, outLen);
      out = bigger;
    }
    outLen += buf.copy(out, outLen, copyFrom, start);
    out[outLen] = 91; out[outLen + 1] = 69; out[outLen + 2] = 77;
    out[outLen + 3] = 65; out[outLen + 4] = 73; out[outLen + 5] = 76;
    out[outLen + 6] = 93; // [EMAIL]
    outLen += 7;
    copyFrom = end;
    i = end;
  }
  if (out === null) return buf;
  outLen += buf.copy(out, outLen, copyFrom, n);
  return out.subarray(0, outLen);
}

// Card match test at s: \b(?:\d{4}[- ]?){3}\d{4}\b ; returns end or -1.
// A start exactly at copyFrom (right after a replacement) sees ']' before it,
// which is a non-word byte, so the leading boundary always holds there.
function cardEnd(buf, s, n, copyFrom) {
  if (s > copyFrom && WORD_CHAR[buf[s - 1]]) return -1;
  let p = s;
  for (let g = 0; g < 4; g++) {
    if (p + 4 > n) return -1;
    if (!DIGIT[buf[p]] || !DIGIT[buf[p + 1]] ||
        !DIGIT[buf[p + 2]] || !DIGIT[buf[p + 3]]) return -1;
    p += 4;
    if (g < 3 && p < n && (buf[p] === 45 || buf[p] === 32)) p++;
  }
  if (p < n && WORD_CHAR[buf[p]]) return -1;
  return p;
}

// Pass 3: cards -> [CARD]. Every card (16 digits, up to 3 separators) contains
// at least one aligned 4-byte word of pure digits, so a SWAR scan over
// Uint32 words finds all candidates; each candidate word only needs its
// possible starts (16 positions) checked, in increasing order, once each.
function cardPass(buf) {
  const n = buf.length;
  if (n < 16) return buf;
  let out = null;
  let outLen = 0;
  let copyFrom = 0;
  const emit = (start, end) => {
    if (out === null) out = Buffer.allocUnsafe(n);
    outLen += buf.copy(out, outLen, copyFrom, start);
    out[outLen] = 91; out[outLen + 1] = 67; out[outLen + 2] = 65;
    out[outLen + 3] = 82; out[outLen + 4] = 68; out[outLen + 5] = 93; // [CARD]
    outLen += 6;
    copyFrom = end;
  };
  if ((buf.byteOffset & 3) === 0 && n >= 65536) {
    const words = new Uint32Array(buf.buffer, buf.byteOffset, n >> 2);
    let testedFloor = 0; // starts below this are already decided
    for (let w = 0; w < words.length; w++) {
      const x = words[w];
      // All four bytes in 0x30..0x39: high nibbles 3 and low nibbles <= 9.
      if ((x & 0xf0f0f0f0) !== 0x30303030) continue;
      if (((x + 0x06060606) & 0xf0f0f0f0) !== 0x30303030) continue;
      const p = w << 2;
      if (p + 4 <= copyFrom) continue;
      let lo = p - 15;
      if (lo < copyFrom) lo = copyFrom;
      if (lo < testedFloor) lo = testedFloor;
      for (let s = lo; s <= p; s++) {
        if (!DIGIT[buf[s]]) continue;
        const end = cardEnd(buf, s, n, copyFrom);
        if (end > 0) { emit(s, end); break; }
      }
      if (testedFloor < p + 1) testedFloor = p + 1;
      if (testedFloor < copyFrom) testedFloor = copyFrom;
    }
  } else {
    // Small or unaligned input: try every digit start after a non-word byte.
    let s = 0;
    while (s + 16 <= n) {
      if (DIGIT[buf[s]] && (s === copyFrom || !WORD_CHAR[buf[s - 1]])) {
        const end = cardEnd(buf, s, n, copyFrom);
        if (end > 0) { emit(s, end); s = end; continue; }
      }
      s++;
    }
  }
  if (out === null) return buf;
  outLen += buf.copy(out, outLen, copyFrom, n);
  return out.subarray(0, outLen);
}

export function redact(buf) {
  return cardPass(emailPass(tokenPass(buf)));
}

function main() {
  const envIn = process.env.MAKEFUN_INPUT_DIR;
  const envOut = process.env.MAKEFUN_OUTPUT_DIR;
  let inputDir = envIn || '/input';
  let files = null;
  if (envIn || existsSync(inputDir)) {
    try {
      files = readdirSync(inputDir).filter((f) => f.endsWith('.in'));
    } catch {
      files = null;
    }
  }
  if (files !== null && (envIn || files.length > 0)) {
    const outputDir = envOut || '/output';
    mkdirSync(outputDir, { recursive: true });
    for (const f of files) {
      const data = readFileSync(join(inputDir, f));
      writeFileSync(join(outputDir, f.slice(0, -3) + '.out'), redact(data));
    }
    return;
  }
  const chunks = [];
  process.stdin.on('data', (c) => chunks.push(c));
  process.stdin.on('end', () => {
    process.stdout.write(redact(Buffer.concat(chunks)));
  });
}

// Run when executed directly or via the main.ts shim, not when imported.
const entry = process.argv[1] || '';
if (entry.endsWith('main.mjs') || entry.endsWith('main.ts')) main();
