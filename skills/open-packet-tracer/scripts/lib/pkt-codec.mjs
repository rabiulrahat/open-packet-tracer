// Pure-JS Cisco Packet Tracer (.pkt) & ZIP (.pkz) codec using Node built-in node:zlib.
// Ports Twofish-128 + CMAC + CTR + Crypto++ EAX + Qt qCompress encoding/decoding from OpenPacketTracer.

import zlib from 'node:zlib';

const Q_TABLES = [
  [
    [0x8,0x1,0x7,0xD,0x6,0xF,0x3,0x2,0x0,0xB,0x5,0x9,0xE,0xC,0xA,0x4],
    [0xE,0xC,0xB,0x8,0x1,0x2,0x3,0x5,0xF,0x4,0xA,0x6,0x7,0x0,0x9,0xD],
    [0xB,0xA,0x5,0xE,0x6,0xD,0x9,0x0,0xC,0x8,0xF,0x3,0x2,0x4,0x7,0x1],
    [0xD,0x7,0xF,0x4,0x1,0x2,0x6,0xE,0x9,0xB,0x3,0x0,0x8,0x5,0xC,0xA]
  ],
  [
    [0x2,0x8,0xB,0xD,0xF,0x7,0x6,0xE,0x3,0x1,0x9,0x4,0x0,0xA,0xC,0x5],
    [0x1,0xE,0x2,0xB,0x4,0xC,0x3,0x7,0x6,0xD,0xA,0x5,0xF,0x9,0x0,0x8],
    [0x4,0xC,0x7,0x5,0x1,0x6,0x9,0xA,0x0,0xE,0xD,0x8,0x2,0xB,0x3,0xF],
    [0xB,0x9,0x5,0x1,0xC,0x3,0xD,0xE,0x6,0x4,0x7,0xF,0x2,0x0,0x8,0xA]
  ]
];

const MDS_MATRIX = [
  [0x01, 0xEF, 0x5B, 0x5B],
  [0x5B, 0xEF, 0xEF, 0x01],
  [0xEF, 0x5B, 0x01, 0xEF],
  [0xEF, 0x01, 0xEF, 0x5B]
];

const RS_MATRIX = [
  [0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E],
  [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
  [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19],
  [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03]
];

function ror4(x, n) { return ((x >>> n) | (x << (4 - n))) & 0xF; }
function rol32(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
function ror32(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
function gfMul(a, b, poly) {
  let res = 0;
  while (b) {
    if (b & 1) res ^= a;
    a <<= 1;
    if (a & 0x100) a ^= poly;
    b >>>= 1;
  }
  return res & 0xFF;
}

function buildQ(which) {
  const [t0, t1, t2, t3] = Q_TABLES[which];
  const out = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    const a0 = (x >>> 4) & 0xF, b0 = x & 0xF;
    const a1 = a0 ^ b0;
    const b1 = a0 ^ ror4(b0, 1) ^ ((8 * a0) & 0xF);
    const a2 = t0[a1], b2 = t1[b1];
    const a3 = a2 ^ b2;
    const b3 = a2 ^ ror4(b2, 1) ^ ((8 * a2) & 0xF);
    const a4 = t2[a3], b4 = t3[b3];
    out[x] = (b4 << 4) | a4;
  }
  return out;
}

const Q0 = buildQ(0);
const Q1 = buildQ(1);
const MDS_T = Array.from({ length: 4 }, (_, col) => {
  const tbl = new Uint32Array(256);
  for (let x = 0; x < 256; x++) {
    tbl[x] = (
      gfMul(MDS_MATRIX[0][col], x, 0x169) |
      (gfMul(MDS_MATRIX[1][col], x, 0x169) << 8) |
      (gfMul(MDS_MATRIX[2][col], x, 0x169) << 16) |
      (gfMul(MDS_MATRIX[3][col], x, 0x169) << 24)
    ) >>> 0;
  }
  return tbl;
});

function readU32LE(buf, off) {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}
function writeU32LE(buf, off, val) {
  buf[off] = val & 0xFF;
  buf[off + 1] = (val >>> 8) & 0xFF;
  buf[off + 2] = (val >>> 16) & 0xFF;
  buf[off + 3] = (val >>> 24) & 0xFF;
}

export class Twofish128 {
  constructor(key) {
    if (key.length !== 16) throw new Error('Twofish128 requires a 16-byte key');
    const m0 = readU32LE(key, 0), m1 = readU32LE(key, 4);
    const m2 = readU32LE(key, 8), m3 = readU32LE(key, 12);
    const mE = [m0, m2], mO = [m1, m3];

    const sWords = [0, 0];
    for (let i = 0; i < 2; i++) {
      let word = 0;
      for (let row = 0; row < 4; row++) {
        let acc = 0;
        for (let col = 0; col < 8; col++) {
          acc ^= gfMul(RS_MATRIX[row][col], key[8 * i + col], 0x14D);
        }
        word = (word | (acc << (8 * row))) >>> 0;
      }
      sWords[i] = word;
    }
    const s0w = sWords[1], s1w = sWords[0];
    const s0b = [s0w & 0xFF, (s0w >>> 8) & 0xFF, (s0w >>> 16) & 0xFF, (s0w >>> 24) & 0xFF];
    const s1b = [s1w & 0xFF, (s1w >>> 8) & 0xFF, (s1w >>> 16) & 0xFF, (s1w >>> 24) & 0xFF];

    const rho = 0x01010101;
    this.k = new Uint32Array(40);
    for (let i = 0; i < 20; i++) {
      const a = Twofish128.h((2 * i * rho) >>> 0, mE);
      const b = rol32(Twofish128.h(((2 * i + 1) * rho) >>> 0, mO), 8);
      this.k[2 * i] = (a + b) >>> 0;
      this.k[2 * i + 1] = rol32((a + 2 * b) >>> 0, 9);
    }

    this.s0 = new Uint32Array(256);
    this.s1 = new Uint32Array(256);
    this.s2 = new Uint32Array(256);
    this.s3 = new Uint32Array(256);
    for (let x = 0; x < 256; x++) {
      this.s0[x] = MDS_T[0][Q1[Q0[Q0[x] ^ s1b[0]] ^ s0b[0]]];
      this.s1[x] = MDS_T[1][Q0[Q0[Q1[x] ^ s1b[1]] ^ s0b[1]]];
      this.s2[x] = MDS_T[2][Q1[Q1[Q0[x] ^ s1b[2]] ^ s0b[2]]];
      this.s3[x] = MDS_T[3][Q0[Q1[Q1[x] ^ s1b[3]] ^ s0b[3]]];
    }
  }

  static h(x, lWords) {
    let b0 = x & 0xFF, b1 = (x >>> 8) & 0xFF, b2 = (x >>> 16) & 0xFF, b3 = (x >>> 24) & 0xFF;
    const [l0, l1] = lWords;
    b0 = Q0[b0] ^ (l1 & 0xFF);
    b1 = Q1[b1] ^ ((l1 >>> 8) & 0xFF);
    b2 = Q0[b2] ^ ((l1 >>> 16) & 0xFF);
    b3 = Q1[b3] ^ ((l1 >>> 24) & 0xFF);

    b0 = Q0[b0] ^ (l0 & 0xFF);
    b1 = Q0[b1] ^ ((l0 >>> 8) & 0xFF);
    b2 = Q1[b2] ^ ((l0 >>> 16) & 0xFF);
    b3 = Q1[b3] ^ ((l0 >>> 24) & 0xFF);

    return (MDS_T[0][Q1[b0]] ^ MDS_T[1][Q0[b1]] ^ MDS_T[2][Q1[b2]] ^ MDS_T[3][Q0[b3]]) >>> 0;
  }

  encryptBlock(block) {
    const k = this.k, s0 = this.s0, s1 = this.s1, s2 = this.s2, s3 = this.s3;
    let r0 = (readU32LE(block, 0) ^ k[0]) >>> 0;
    let r1 = (readU32LE(block, 4) ^ k[1]) >>> 0;
    let r2 = (readU32LE(block, 8) ^ k[2]) >>> 0;
    let r3 = (readU32LE(block, 12) ^ k[3]) >>> 0;

    for (let r = 0; r < 16; r++) {
      const t0 = (s0[r0 & 0xFF] ^ s1[(r0 >>> 8) & 0xFF] ^ s2[(r0 >>> 16) & 0xFF] ^ s3[(r0 >>> 24) & 0xFF]) >>> 0;
      const r1rot = rol32(r1, 8);
      const t1 = (s0[r1rot & 0xFF] ^ s1[(r1rot >>> 8) & 0xFF] ^ s2[(r1rot >>> 16) & 0xFF] ^ s3[(r1rot >>> 24) & 0xFF]) >>> 0;
      const f0 = (t0 + t1 + k[2 * r + 8]) >>> 0;
      const f1 = (t0 + 2 * t1 + k[2 * r + 9]) >>> 0;
      const r2n = ror32((r2 ^ f0) >>> 0, 1);
      const r3n = (rol32(r3, 1) ^ f1) >>> 0;
      r2 = r0; r3 = r1; r0 = r2n; r1 = r3n;
    }
    const out = new Uint8Array(16);
    writeU32LE(out, 0, (r2 ^ k[4]) >>> 0);
    writeU32LE(out, 4, (r3 ^ k[5]) >>> 0);
    writeU32LE(out, 8, (r0 ^ k[6]) >>> 0);
    writeU32LE(out, 12, (r1 ^ k[7]) >>> 0);
    return out;
  }
}

function xorBytes(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function leftShiftOne(block) {
  const out = new Uint8Array(16);
  let carry = 0;
  for (let i = 15; i >= 0; i--) {
    const nextCarry = (block[i] & 0x80) ? 1 : 0;
    out[i] = ((block[i] << 1) | carry) & 0xFF;
    carry = nextCarry;
  }
  if (carry) out[15] ^= 0x87;
  return out;
}

function cmac(cipher, data) {
  const lBlock = cipher.encryptBlock(new Uint8Array(16));
  const k1 = leftShiftOne(lBlock);
  const k2 = leftShiftOne(k1);
  let nBlocks = Math.ceil(data.length / 16);
  let complete = (data.length > 0) && (data.length % 16 === 0);
  if (nBlocks === 0) { nBlocks = 1; complete = false; }

  let lastBlock;
  if (complete) {
    lastBlock = xorBytes(data.subarray((nBlocks - 1) * 16), k1);
  } else {
    const rem = data.subarray((nBlocks - 1) * 16);
    const padded = new Uint8Array(16);
    padded.set(rem, 0);
    padded[rem.length] = 0x80;
    lastBlock = xorBytes(padded, k2);
  }

  let x = new Uint8Array(16);
  for (let i = 0; i < nBlocks - 1; i++) {
    x = cipher.encryptBlock(xorBytes(x, data.subarray(i * 16, (i + 1) * 16)));
  }
  return cipher.encryptBlock(xorBytes(x, lastBlock));
}

function omacT(cipher, tagByte, data) {
  const buf = new Uint8Array(16 + data.length);
  buf[15] = tagByte;
  buf.set(data, 16);
  return cmac(cipher, buf);
}

function ctrCrypt(cipher, initialCounter, data) {
  const ctr = new Uint8Array(initialCounter);
  const out = new Uint8Array(data.length);
  for (let offset = 0; offset < data.length; offset += 16) {
    const ks = cipher.encryptBlock(ctr);
    const end = Math.min(16, data.length - offset);
    for (let j = 0; j < end; j++) out[offset + j] = data[offset + j] ^ ks[j];
    for (let b = 15; b >= 0; b--) {
      ctr[b] = (ctr[b] + 1) & 0xFF;
      if (ctr[b] !== 0) break;
    }
  }
  return out;
}

export function eaxEncrypt(cipher, nonce, plaintext) {
  const nMac = omacT(cipher, 0, nonce);
  const hMac = omacT(cipher, 1, new Uint8Array(0));
  const ciphertext = ctrCrypt(cipher, nMac, plaintext);
  const cMac = omacT(cipher, 2, ciphertext);
  const tag = xorBytes(xorBytes(nMac, cMac), hMac);
  return { ciphertext, tag };
}

export function eaxDecrypt(cipher, nonce, ciphertext, tag) {
  const nMac = omacT(cipher, 0, nonce);
  const hMac = omacT(cipher, 1, new Uint8Array(0));
  const cMac = omacT(cipher, 2, ciphertext);
  const expected = xorBytes(xorBytes(nMac, cMac), hMac);
  for (let i = 0; i < 16; i++) {
    if (expected[i] !== tag[i]) throw new Error('EAX authentication tag mismatch');
  }
  return ctrCrypt(cipher, nMac, ciphertext);
}

export async function zlibCompress(data) {
  return new Uint8Array(zlib.deflateSync(data));
}

export async function zlibDecompress(data) {
  return new Uint8Array(zlib.inflateSync(data));
}

const PT_KEY = new Uint8Array(16).fill(0x89);
const PT_IV = new Uint8Array(16).fill(0x10);

function layerAEncode(data) {
  const n = data.length;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    out[n - 1 - i] = data[i] ^ ((n * (1 - i)) & 0xFF);
  }
  return out;
}

function layerADecode(data) {
  const n = data.length;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    out[i] = data[n - 1 - i] ^ ((n * (1 - i)) & 0xFF);
  }
  return out;
}

function layerBXor(data) {
  const n = data.length;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = data[i] ^ ((n - i) & 0xFF);
  return out;
}

export async function encodePkt(xmlBytes) {
  const bytes = xmlBytes instanceof Uint8Array ? xmlBytes : Buffer.from(String(xmlBytes), 'utf8');
  const z = await zlibCompress(bytes);
  const q = new Uint8Array(4 + z.length);
  const len = bytes.length;
  q[0] = (len >>> 24) & 0xFF; q[1] = (len >>> 16) & 0xFF;
  q[2] = (len >>> 8) & 0xFF; q[3] = len & 0xFF;
  q.set(z, 4);
  const stage2 = layerBXor(q);
  const cipher = new Twofish128(PT_KEY);
  const { ciphertext, tag } = eaxEncrypt(cipher, PT_IV, stage2);
  const combined = new Uint8Array(ciphertext.length + 16);
  combined.set(ciphertext, 0);
  combined.set(tag, ciphertext.length);
  return layerAEncode(combined);
}

export async function decodePkt(pktBytes) {
  const bytes = pktBytes instanceof Uint8Array ? pktBytes : new Uint8Array(pktBytes);
  if (bytes.length < 17) throw new Error('File too small to be a valid .pkt');
  const stage1 = layerADecode(bytes);
  const ct = stage1.subarray(0, stage1.length - 16);
  const tag = stage1.subarray(stage1.length - 16);
  const cipher = new Twofish128(PT_KEY);
  const stage2 = eaxDecrypt(cipher, PT_IV, ct, tag);
  const q = layerBXor(stage2);
  const expectedLen = ((q[0] << 24) | (q[1] << 16) | (q[2] << 8) | q[3]) >>> 0;
  const raw = await zlibDecompress(q.subarray(4));
  if (raw.length !== expectedLen) {
    throw new Error(`Size mismatch: expected ${expectedLen}, got ${raw.length}`);
  }
  return raw;
}

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < bytes.length; i++) c = CRC32_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

export function createZipArchive(entries) {
  const enc = new TextEncoder();
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = enc.encode(entry.name);
    const data = entry.data instanceof Uint8Array ? entry.data : enc.encode(String(entry.data));
    const crc = crc32(data);
    const sz = data.length;

    const lh = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(lh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0, true);
    lv.setUint16(8, 0, true);
    lv.setUint16(10, 0, true);
    lv.setUint16(12, 0x5421, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, sz, true);
    lv.setUint32(22, sz, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    lh.set(nameBytes, 30);

    localParts.push(lh, data);

    const ch = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(ch.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 0x5421, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, sz, true);
    cv.setUint32(24, sz, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    ch.set(nameBytes, 46);
    centralParts.push(ch);

    offset += lh.length + data.length;
  }

  const cdSize = centralParts.reduce((s, p) => s + p.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  const out = new Uint8Array(offset + cdSize + eocd.length);
  let pos = 0;
  for (const p of localParts) { out.set(p, pos); pos += p.length; }
  for (const p of centralParts) { out.set(p, pos); pos += p.length; }
  out.set(eocd, pos);
  return out;
}

export function extractZipEntries(zipBytes) {
  const bytes = zipBytes instanceof Uint8Array ? zipBytes : new Uint8Array(zipBytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocdOffset = -1;
  const minOff = Math.max(0, bytes.length - 65558);
  for (let i = bytes.length - 22; i >= minOff; i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) throw new Error('Invalid ZIP/.pkz archive: missing EOCD signature');

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);
  const entries = [];
  let pos = cdOffset;
  const dec = new TextDecoder();

  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > bytes.length || view.getUint32(pos, true) !== 0x02014b50) {
      throw new Error('Invalid ZIP/.pkz central directory entry');
    }
    const method = view.getUint16(pos + 10, true);
    const expectedCrc = view.getUint32(pos + 16, true);
    const compSize = view.getUint32(pos + 20, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const localHeaderOff = view.getUint32(pos + 42, true);
    const name = dec.decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
    pos += 46 + nameLen + extraLen + commentLen;

    if (localHeaderOff + 30 > bytes.length || view.getUint32(localHeaderOff, true) !== 0x04034b50) {
      throw new Error(`Invalid ZIP local header for "${name}"`);
    }
    const lhNameLen = view.getUint16(localHeaderOff + 26, true);
    const lhExtraLen = view.getUint16(localHeaderOff + 28, true);
    const dataStart = localHeaderOff + 30 + lhNameLen + lhExtraLen;
    const rawSlice = bytes.subarray(dataStart, dataStart + compSize);

    let data;
    if (method === 0) {
      data = new Uint8Array(rawSlice);
    } else if (method === 8) {
      data = new Uint8Array(zlib.inflateRawSync(rawSlice));
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for "${name}"`);
    }
    const actualCrc = crc32(data);
    if (actualCrc !== expectedCrc) {
      throw new Error(`ZIP CRC32 mismatch for "${name}"`);
    }
    entries.push({ name, data });
  }
  return entries;
}
