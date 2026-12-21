namespace crypto_ed25519;

import std;

let K512: u64[80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817];

inline fn ld_be64(b: const u8[:], o: i64) -> u64 {
    return ((b[o] as u64) << 56) | ((b[o + 1] as u64) << 48) | ((b[o + 2] as u64) << 40) | ((b[o + 3] as u64) << 32)
         | ((b[o + 4] as u64) << 24) | ((b[o + 5] as u64) << 16) | ((b[o + 6] as u64) << 8) | (b[o + 7] as u64);
}

inline fn sha512_block(h: u64[8]&, blk_in: const u8[:]) {
    let blk = blk_in[0..128];
    var w: u64[80] = [0; 80];
    for i in 16 { w[i] = ld_be64(blk, i * 8); }
    for i in 16..80 {
        let x = w[i - 15]; let y = w[i - 2];
        w[i] = w[i - 16] + (rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7)) + w[i - 7] + (rotr(y, 19) ^ rotr(y, 61) ^ (y >> 6));
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
    for i in 80 {
        let t = hh + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + ((e & f) ^ ((~e) & g)) + K512[i] + w[i];
        let u = (rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t; d = c; c = b; b = a; a = t + u;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

fn sha512(data: const u8[:]) -> u8[64] {
    var h: u64[8] = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
       0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179];
    var pos: i64 = 0;
    let n = data.len;
    while pos >= 0 && pos + 128 <= n { sha512_block(h, data[pos..pos + 128]); pos += 128; }
    var buf: u8[128] = [0; 128];
    let rem = n - pos;
    if pos >= 0 && pos < n {
        let src = data[pos..n];
        for i in rem { buf[i & 127] = src[i]; }
    }
    buf[rem & 127] = 128;
    if rem >= 112 {
        sha512_block(h, buf[..]);
        for i in 128 { buf[i] = 0; }
    }
    let bits = (n as u64) << 3;
    for j in 8 { buf[120 + j] = ((bits >> ((7 - j) << 3)) & 255) as! u8; }
    sha512_block(h, buf[..]);
    var out: u8[64] = [0; 64];
    for i in 8 {
        let v = h[i];
        out[i * 8] = (v >> 56) as! u8; out[i * 8 + 1] = ((v >> 48) & 255) as! u8;
        out[i * 8 + 2] = ((v >> 40) & 255) as! u8; out[i * 8 + 3] = ((v >> 32) & 255) as! u8;
        out[i * 8 + 4] = ((v >> 24) & 255) as! u8; out[i * 8 + 5] = ((v >> 16) & 255) as! u8;
        out[i * 8 + 6] = ((v >> 8) & 255) as! u8; out[i * 8 + 7] = (v & 255) as! u8;
    }
    return out;
}

struct Field { a: i64[10] = [0; 10] }
struct Point { x: Field, y: Field, z: Field, t: Field }
let ZERO = Field { .. };
let ONE = Field { a: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
let D = Field { a: [56195235, 13857412, 51736253, 6949390, 114729, 24766616, 60832955, 30306712, 48412415, 21499315] };
let D2 = Field { a: [45281625, 27714825, 36363642, 13898781, 229458, 15978800, 54557047, 27058993, 29715967, 9444199] };
let SQRT_M1 = Field { a: [34513072, 25610706, 9377949, 3500415, 12389472, 33281959, 41962654, 31548777, 326685, 11406482] };
let BASE_PT = Point {
    x: Field { a: [52811034, 25909283, 16144682, 17082669, 27570973, 30858332, 40966398, 8378388, 20764389, 8758491] },
    y: Field { a: [40265304, 26843545, 13421772, 20132659, 26843545, 6710886, 53687091, 13421772, 40265318, 26843545] },
    z: Field { a: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0] },
    t: Field { a: [28827043, 27438313, 39759291, 244362, 8635006, 11264893, 19351346, 13413597, 16611511, 27139452] },
};
let ORDER: u8[32] = [237, 211, 245, 92, 26, 99, 18, 88, 214, 156, 247, 162, 222, 249, 222, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16];

inline fn fe_carry(
    h0_in: i64, h1_in: i64, h2_in: i64, h3_in: i64, h4_in: i64,
    h5_in: i64, h6_in: i64, h7_in: i64, h8_in: i64, h9_in: i64,
) -> Field {
    var h0 = h0_in; var h1 = h1_in; var h2 = h2_in; var h3 = h3_in; var h4 = h4_in;
    var h5 = h5_in; var h6 = h6_in; var h7 = h7_in; var h8 = h8_in; var h9 = h9_in;
    var c: i64 = 0;
    c = (h0 + (1 << 25)) >> 26; h1 += c; h0 -= c << 26;
    c = (h4 + (1 << 25)) >> 26; h5 += c; h4 -= c << 26;
    c = (h1 + (1 << 24)) >> 25; h2 += c; h1 -= c << 25;
    c = (h5 + (1 << 24)) >> 25; h6 += c; h5 -= c << 25;
    c = (h2 + (1 << 25)) >> 26; h3 += c; h2 -= c << 26;
    c = (h6 + (1 << 25)) >> 26; h7 += c; h6 -= c << 26;
    c = (h3 + (1 << 24)) >> 25; h4 += c; h3 -= c << 25;
    c = (h7 + (1 << 24)) >> 25; h8 += c; h7 -= c << 25;
    c = (h4 + (1 << 25)) >> 26; h5 += c; h4 -= c << 26;
    c = (h8 + (1 << 25)) >> 26; h9 += c; h8 -= c << 26;
    c = (h9 + (1 << 24)) >> 25; h0 += c * 19; h9 -= c << 25;
    c = (h0 + (1 << 25)) >> 26; h1 += c; h0 -= c << 26;
    return Field { a: [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9] };
}

inline fn fe_canonical(v: Field) -> Field {
    let t = fe_carry(v.a[0], v.a[1], v.a[2], v.a[3], v.a[4], v.a[5], v.a[6], v.a[7], v.a[8], v.a[9]);
    var h0 = t.a[0]; var h1 = t.a[1]; var h2 = t.a[2]; var h3 = t.a[3]; var h4 = t.a[4];
    var h5 = t.a[5]; var h6 = t.a[6]; var h7 = t.a[7]; var h8 = t.a[8]; var h9 = t.a[9];
    var q = (19 * h9 + (1 << 24)) >> 25;
    q = (h0 + q) >> 26; q = (h1 + q) >> 25; q = (h2 + q) >> 26; q = (h3 + q) >> 25;
    q = (h4 + q) >> 26; q = (h5 + q) >> 25; q = (h6 + q) >> 26; q = (h7 + q) >> 25;
    q = (h8 + q) >> 26; q = (h9 + q) >> 25;
    h0 += 19 * q;
    var c = h0 >> 26; h1 += c; h0 &= 0x3ffffff;
    c = h1 >> 25; h2 += c; h1 &= 0x1ffffff;
    c = h2 >> 26; h3 += c; h2 &= 0x3ffffff;
    c = h3 >> 25; h4 += c; h3 &= 0x1ffffff;
    c = h4 >> 26; h5 += c; h4 &= 0x3ffffff;
    c = h5 >> 25; h6 += c; h5 &= 0x1ffffff;
    c = h6 >> 26; h7 += c; h6 &= 0x3ffffff;
    c = h7 >> 25; h8 += c; h7 &= 0x1ffffff;
    c = h8 >> 26; h9 += c; h8 &= 0x3ffffff;
    h9 &= 0x1ffffff;
    var g0 = h0 + 19; c = g0 >> 26; g0 &= 0x3ffffff;
    var g1 = h1 + c; c = g1 >> 25; g1 &= 0x1ffffff;
    var g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    var g3 = h3 + c; c = g3 >> 25; g3 &= 0x1ffffff;
    var g4 = h4 + c; c = g4 >> 26; g4 &= 0x3ffffff;
    var g5 = h5 + c; c = g5 >> 25; g5 &= 0x1ffffff;
    var g6 = h6 + c; c = g6 >> 26; g6 &= 0x3ffffff;
    var g7 = h7 + c; c = g7 >> 25; g7 &= 0x1ffffff;
    var g8 = h8 + c; c = g8 >> 26; g8 &= 0x3ffffff;
    let g9 = h9 + c;
    if g9 >= (1 << 25) { return Field { a: [g0, g1, g2, g3, g4, g5, g6, g7, g8, g9 & 0x1ffffff] }; }
    return Field { a: [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9] };
}

inline fn plus(a: Field, b: Field) -> Field {
    return Field { a: [
        a.a[0] + b.a[0], a.a[1] + b.a[1], a.a[2] + b.a[2], a.a[3] + b.a[3], a.a[4] + b.a[4],
        a.a[5] + b.a[5], a.a[6] + b.a[6], a.a[7] + b.a[7], a.a[8] + b.a[8], a.a[9] + b.a[9],
    ] };
}

inline fn sub(a: Field, b: Field) -> Field {
    return Field { a: [
        a.a[0] - b.a[0], a.a[1] - b.a[1], a.a[2] - b.a[2], a.a[3] - b.a[3], a.a[4] - b.a[4],
        a.a[5] - b.a[5], a.a[6] - b.a[6], a.a[7] - b.a[7], a.a[8] - b.a[8], a.a[9] - b.a[9],
    ] };
}

inline fn mul(a: Field, b: Field) -> Field {
    let f0 = a.a[0]; let f1 = a.a[1]; let f2 = a.a[2]; let f3 = a.a[3]; let f4 = a.a[4];
    let f5 = a.a[5]; let f6 = a.a[6]; let f7 = a.a[7]; let f8 = a.a[8]; let f9 = a.a[9];
    let g0 = b.a[0]; let g1 = b.a[1]; let g2 = b.a[2]; let g3 = b.a[3]; let g4 = b.a[4];
    let g5 = b.a[5]; let g6 = b.a[6]; let g7 = b.a[7]; let g8 = b.a[8]; let g9 = b.a[9];
    let g1_19 = 19 * g1; let g2_19 = 19 * g2; let g3_19 = 19 * g3; let g4_19 = 19 * g4;
    let g5_19 = 19 * g5; let g6_19 = 19 * g6; let g7_19 = 19 * g7; let g8_19 = 19 * g8; let g9_19 = 19 * g9;
    let f1_2 = 2 * f1; let f3_2 = 2 * f3; let f5_2 = 2 * f5; let f7_2 = 2 * f7; let f9_2 = 2 * f9;
    let h0 = f0 * g0 + f1_2 * g9_19 + f2 * g8_19 + f3_2 * g7_19 + f4 * g6_19 + f5_2 * g5_19 + f6 * g4_19 + f7_2 * g3_19 + f8 * g2_19 + f9_2 * g1_19;
    let h1 = f0 * g1 + f1 * g0 + f2 * g9_19 + f3 * g8_19 + f4 * g7_19 + f5 * g6_19 + f6 * g5_19 + f7 * g4_19 + f8 * g3_19 + f9 * g2_19;
    let h2 = f0 * g2 + f1_2 * g1 + f2 * g0 + f3_2 * g9_19 + f4 * g8_19 + f5_2 * g7_19 + f6 * g6_19 + f7_2 * g5_19 + f8 * g4_19 + f9_2 * g3_19;
    let h3 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g9_19 + f5 * g8_19 + f6 * g7_19 + f7 * g6_19 + f8 * g5_19 + f9 * g4_19;
    let h4 = f0 * g4 + f1_2 * g3 + f2 * g2 + f3_2 * g1 + f4 * g0 + f5_2 * g9_19 + f6 * g8_19 + f7_2 * g7_19 + f8 * g6_19 + f9_2 * g5_19;
    let h5 = f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1 + f5 * g0 + f6 * g9_19 + f7 * g8_19 + f8 * g7_19 + f9 * g6_19;
    let h6 = f0 * g6 + f1_2 * g5 + f2 * g4 + f3_2 * g3 + f4 * g2 + f5_2 * g1 + f6 * g0 + f7_2 * g9_19 + f8 * g8_19 + f9_2 * g7_19;
    let h7 = f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3 + f5 * g2 + f6 * g1 + f7 * g0 + f8 * g9_19 + f9 * g8_19;
    let h8 = f0 * g8 + f1_2 * g7 + f2 * g6 + f3_2 * g5 + f4 * g4 + f5_2 * g3 + f6 * g2 + f7_2 * g1 + f8 * g0 + f9_2 * g9_19;
    let h9 = f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5 + f5 * g4 + f6 * g3 + f7 * g2 + f8 * g1 + f9 * g0;
    return fe_carry(h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}

inline fn sq(a: Field) -> Field {
    let f0 = a.a[0]; let f1 = a.a[1]; let f2 = a.a[2]; let f3 = a.a[3]; let f4 = a.a[4];
    let f5 = a.a[5]; let f6 = a.a[6]; let f7 = a.a[7]; let f8 = a.a[8]; let f9 = a.a[9];
    let f0_2 = 2 * f0; let f1_2 = 2 * f1; let f2_2 = 2 * f2; let f3_2 = 2 * f3; let f4_2 = 2 * f4;
    let f5_2 = 2 * f5; let f6_2 = 2 * f6; let f7_2 = 2 * f7;
    let f5_38 = 38 * f5; let f6_19 = 19 * f6; let f7_38 = 38 * f7; let f8_19 = 19 * f8; let f9_38 = 38 * f9;
    let h0 = f0 * f0 + f1_2 * f9_38 + f2_2 * f8_19 + f3_2 * f7_38 + f4_2 * f6_19 + f5 * f5_38;
    let h1 = f0_2 * f1 + f2 * f9_38 + f3_2 * f8_19 + f4 * f7_38 + f5_2 * f6_19;
    let h2 = f0_2 * f2 + f1_2 * f1 + f3_2 * f9_38 + f4_2 * f8_19 + f5_2 * f7_38 + f6 * f6_19;
    let h3 = f0_2 * f3 + f1_2 * f2 + f4 * f9_38 + f5_2 * f8_19 + f6 * f7_38;
    let h4 = f0_2 * f4 + f1_2 * f3_2 + f2 * f2 + f5_2 * f9_38 + f6_2 * f8_19 + f7 * f7_38;
    let h5 = f0_2 * f5 + f1_2 * f4 + f2_2 * f3 + f6 * f9_38 + f7_2 * f8_19;
    let h6 = f0_2 * f6 + f1_2 * f5_2 + f2_2 * f4 + f3_2 * f3 + f7_2 * f9_38 + f8 * f8_19;
    let h7 = f0_2 * f7 + f1_2 * f6 + f2_2 * f5 + f3_2 * f4 + f8 * f9_38;
    let h8 = f0_2 * f8 + f1_2 * f7_2 + f2_2 * f6 + f3_2 * f5_2 + f4 * f4 + f9 * f9_38;
    let h9 = f0_2 * f9 + f1_2 * f8 + f2_2 * f7 + f3_2 * f6 + f4_2 * f5;
    return fe_carry(h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}

inline fn equal(a: Field, b: Field) -> bool {
    let d = fe_canonical(sub(a, b));
    var nz: i64 = 0; for i in 10 { nz |= d.a[i]; } return nz == 0;
}

fn pow22523(z: Field) -> Field {
    var t0 = sq(z);
    var t1 = sq(t0); t1 = sq(t1);
    t1 = mul(z, t1);
    t0 = mul(t0, t1);
    t0 = sq(t0);
    t0 = mul(t1, t0);
    t1 = sq(t0); for i in 4 { t1 = sq(t1); }
    t0 = mul(t1, t0);
    t1 = sq(t0); for i in 9 { t1 = sq(t1); }
    t1 = mul(t1, t0);
    var t2 = sq(t1); for i in 19 { t2 = sq(t2); }
    t1 = mul(t2, t1);
    t1 = sq(t1); for i in 9 { t1 = sq(t1); }
    t0 = mul(t1, t0);
    t1 = sq(t0); for i in 49 { t1 = sq(t1); }
    t1 = mul(t1, t0);
    t2 = sq(t1); for i in 99 { t2 = sq(t2); }
    t1 = mul(t2, t1);
    t1 = sq(t1); for i in 49 { t1 = sq(t1); }
    t0 = mul(t1, t0);
    t0 = sq(t0); t0 = sq(t0);
    return mul(t0, z);
}

inline fn identity() -> Point { return Point { ZERO, ONE, ONE, ZERO }; }

inline fn ld_u64_le(b: const u8[:], o: i64) -> u64 {
    return (b[o] as u64) | ((b[o + 1] as u64) << 8) | ((b[o + 2] as u64) << 16) | ((b[o + 3] as u64) << 24)
         | ((b[o + 4] as u64) << 32) | ((b[o + 5] as u64) << 40) | ((b[o + 6] as u64) << 48) | ((b[o + 7] as u64) << 56);
}

fn unpack(s: const u8[:]) -> Point, bool {
    if s.len != 32 { return identity(), false; }
    let b = s[0..32];
    let q0 = ld_u64_le(b, 0); let q1 = ld_u64_le(b, 8); let q2 = ld_u64_le(b, 16);
    let q3 = ld_u64_le(b, 24) & 0x7fffffffffffffff;
    let y = Field { a: [
        (q0 & 0x3ffffff) as i64,
        ((q0 >> 26) & 0x1ffffff) as i64,
        (((q0 >> 51) | (q1 << 13)) & 0x3ffffff) as i64,
        ((q1 >> 13) & 0x1ffffff) as i64,
        ((q1 >> 38) & 0x3ffffff) as i64,
        (q2 & 0x1ffffff) as i64,
        ((q2 >> 25) & 0x3ffffff) as i64,
        (((q2 >> 51) | (q3 << 13)) & 0x1ffffff) as i64,
        ((q3 >> 12) & 0x3ffffff) as i64,
        ((q3 >> 38) & 0x1ffffff) as i64,
    ] };
    let yc = fe_canonical(y);
    var bad_y = false; for i in 10 { if y.a[i] != yc.a[i] { bad_y = true; } }
    if bad_y { return identity(), false; }
    let yy = sq(y);
    let u = sub(yy, ONE);
    let v = plus(mul(D, yy), ONE);
    let v3 = mul(sq(v), v);
    let v7 = mul(sq(v3), v);
    var x = mul(mul(u, v3), pow22523(mul(u, v7)));
    let vx2 = mul(v, sq(x));
    if !equal(vx2, u) { x = mul(x, SQRT_M1); }
    let vx2b = mul(v, sq(x));
    let sign = (b[31] >> 7) as i64;
    let xc = fe_canonical(x);
    if !equal(vx2b, u) || (sign == 1 && equal(xc, ZERO)) { return identity(), false; }
    if (xc.a[0] & 1) != sign { x = sub(ZERO, xc); } else { x = xc; }
    return Point { x, y, ONE, mul(x, y) }, true;
}

inline fn double_point(p: Point) -> Point {
    let a = sq(p.x); let b = sq(p.y); let c = sq(p.z); let c2 = plus(c, c);
    let d = sub(ZERO, a);
    let e = sub(sub(sq(plus(p.x, p.y)), a), b);
    let g = plus(d, b);
    let f = sub(g, c2);
    let h = sub(d, b);
    return Point { mul(e, f), mul(g, h), mul(f, g), mul(e, h) };
}

inline fn add_point(p: Point, q: Point) -> Point {
    let a = mul(sub(p.y, p.x), sub(q.y, q.x)); let b = mul(plus(p.y, p.x), plus(q.y, q.x));
    let c = mul(D2, mul(p.t, q.t)); let z = mul(p.z, q.z); let d = plus(z, z);
    let e = sub(b, a); let f = sub(d, c); let g = plus(d, c); let h = plus(b, a);
    return Point { mul(e, f), mul(g, h), mul(f, g), mul(e, h) };
}

fn scale(p: Point, s: const u8[:]) -> Point {
    var r = identity();
    var started = false;
    var i = s.len;
    while i > 0 {
        i -= 1;
        let byte = s[i];
        var bit: i64 = 8;
        while bit > 0 {
            bit -= 1;
            if started { r = double_point(r); }
            if ((byte >> bit) & 1) != 0 {
                if started { r = add_point(r, p); } else { r = p; started = true; }
            }
        }
    }
    return r;
}

inline fn same(p: Point, q: Point) -> bool {
    return equal(mul(p.x, q.z), mul(p.z, q.x)) && equal(mul(p.y, q.z), mul(p.z, q.y));
}

inline fn canonical(s: const u8[:]) -> bool {
    let b = s[0..32];
    for j in 32 { let k = 31 - j; if b[k] != ORDER[k] { return b[k] < ORDER[k]; } } return false;
}

fn verify_signature(key: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool {
    if sig.len != 64 || key.len != 32 || !canonical(sig[32..]) { return false; }
    let a, valid = unpack(key); if !valid || same(a, identity()) || !same(scale(a, ORDER), identity()) { return false; }
    let r, ok = unpack(sig[..32]); if !ok { return false; }
    let base = BASE_PT;
    var input = str(sig[..32]); input.append(key); input.append(msg);
    let h = sha512(input);
    return same(scale(base, sig[32..]), add_point(r, scale(a, h)));
}
