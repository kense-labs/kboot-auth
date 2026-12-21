// KBoot Auth & Security — Pure-K SHA-256, HMAC-SHA256, PBKDF2-SHA256,
// Base64URL, HS256 JWT, OAuth 2.1 PKCE, secure token generation, and
// DDD resource-centric Access Policy Gate (owner ∪ grants ∪ public + agent inheritance).

namespace kboot_auth;

import std;
import os;
import ffi;
import base64;
import json;
import crypto;
import crypto.ed25519;
import kboot_ddd;
import crypto.argon2;
import crypto.otp;
import encoding.base32;
// Constant-Time Comparison & Hex Helpers

checkfree fn ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    guard a.len == b.len else { return false; }
    var diff: u8 = 0;
    for i in 0..a.len {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

fn hex_encode(data: const u8[:], out: u8[>..]&) {
    let digits = "0123456789abcdef";
    for b in data {
        out.push(digits[(b >> 4) as i64]);
        out.push(digits[(b & 0x0F) as i64]);
    }
}

checkfree fn hex_nibble(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as i32; }
    if c >= 'a' && c <= 'f' { return (c - 'a' + 10) as i32; }
    if c >= 'A' && c <= 'F' { return (c - 'A' + 10) as i32; }
    return -1;
}

fn hex_decode(src: const u8[:], out: u8[>..]&) -> bool {
    if src.len % 2 != 0 { return false; }
    var i: i64 = 0;
    while i < src.len {
        let hi = hex_nibble(src[i]);
        let lo = hex_nibble(src[i + 1]);
        if hi < 0 || lo < 0 { return false; }
        out.push(((hi << 4) | lo) as! u8);
        i += 2;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Pure-K SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

let SHA256_K: u32[64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ],
    buf: u8[64] = [0; 64],
    buf_len: i64 = 0,
    total_bytes: u64 = 0,
}

// 16-word sliding-window Pure-K SHA-256 compression (zero w[64] array, in-register state).
fn sha256_compress_words(st_h: u32[8]&, w: u32[16]&) {
    var a = st_h[0];
    var b = st_h[1];
    var c = st_h[2];
    var d = st_h[3];
    var e = st_h[4];
    var f = st_h[5];
    var g = st_h[6];
    var h = st_h[7];
    var i: i64 = 0;
    while i < 16 {
        let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        let ch = (e & f) ^ ((~e) & g);
        let t1 = h + s1 + ch + SHA256_K[i] + w[i];
        let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + s0 + maj;
        i += 1;
    }
    while i < 64 {
        let idx = i & 15;
        let w15 = w[(i + 1) & 15];
        let w2  = w[(i + 14) & 15];
        let sig0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >> 3);
        let sig1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >> 10);
        let wi = w[idx] + sig0 + w[(i + 9) & 15] + sig1;
        w[idx] = wi;
        let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        let ch = (e & f) ^ ((~e) & g);
        let t1 = h + s1 + ch + SHA256_K[i] + wi;
        let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + s0 + maj;
        i += 1;
    }
    st_h[0] = st_h[0] + a; st_h[1] = st_h[1] + b;
    st_h[2] = st_h[2] + c; st_h[3] = st_h[3] + d;
    st_h[4] = st_h[4] + e; st_h[5] = st_h[5] + f;
    st_h[6] = st_h[6] + g; st_h[7] = st_h[7] + h;
}

fn sha256_block(st: Sha256&, blk: const u8[:]) {
    if blk.len < 64 { return; }
    var w: u32[16] = [0; 16];
    for i in 16 {
        let j = i * 4;
        w[i] = ((blk[j] as u32) << 24) | ((blk[j + 1] as u32) << 16) |
               ((blk[j + 2] as u32) << 8) | blk[j + 3];
    }
    sha256_compress_words(st.h, w);
}

fn sha256_update(st: Sha256&, data: const u8[:]) {
    var pos: i64 = 0;
    st.total_bytes = st.total_bytes + (data.len as u64);
    if st.buf_len > 0 {
        let need = 64 - st.buf_len;
        let take = if data.len < need { data.len } else { need };
        for i in take { st.buf[st.buf_len + i] = data[i]; }
        st.buf_len += take;
        pos += take;
        if st.buf_len == 64 {
            sha256_block(st, st.buf[..]);
            st.buf_len = 0;
        }
    }
    while pos + 64 <= data.len {
        sha256_block(st, data[pos..pos + 64]);
        pos += 64;
    }
    while pos < data.len {
        st.buf[st.buf_len] = data[pos];
        st.buf_len += 1;
        pos += 1;
    }
}

fn sha256_final(st: Sha256&) -> u8[32] {
    let bits = st.total_bytes * 8;
    st.buf[st.buf_len] = 0x80;
    st.buf_len += 1;
    if st.buf_len > 56 {
        while st.buf_len < 64 { st.buf[st.buf_len] = 0; st.buf_len += 1; }
        sha256_block(st, st.buf[..]);
        st.buf_len = 0;
    }
    while st.buf_len < 56 { st.buf[st.buf_len] = 0; st.buf_len += 1; }
    for i in 8 {
        let shift = (7 - i) * 8;
        st.buf[56 + i] = ((bits >> (shift as u64)) & 0xFF) as! u8;
    }
    sha256_block(st, st.buf[..]);
    var out: u8[32] = [0; 32];
    for i in 8 {
        let v = st.h[i];
        out[i * 4]     = ((v >> 24) & 0xFF) as! u8;
        out[i * 4 + 1] = ((v >> 16) & 0xFF) as! u8;
        out[i * 4 + 2] = ((v >> 8) & 0xFF) as! u8;
        out[i * 4 + 3] = (v & 0xFF) as! u8;
    }
    return out;
}

// Zero-byte-pack 32-byte (8-word) padded compression from precomputed HMAC midstate (768 total bits).
fn sha256_compress_mid_u32x8(mid_h: const u32[8]&, msg_w: const u32[8]&) -> u32[8] {
    var h = mid_h;
    var w: u32[16] = [
        msg_w[0], msg_w[1], msg_w[2], msg_w[3],
        msg_w[4], msg_w[5], msg_w[6], msg_w[7],
        0x80000000, 0, 0, 0, 0, 0, 0, 768,
    ];
    sha256_compress_words(h, w);
    return h;
}

fn u32x8_to_be32(words: const u32[8]&) -> u8[32] {
    var out: u8[32] = [0; 32];
    for i in 8 {
        let v = words[i];
        out[i * 4]     = ((v >> 24) & 0xFF) as! u8;
        out[i * 4 + 1] = ((v >> 16) & 0xFF) as! u8;
        out[i * 4 + 2] = ((v >> 8) & 0xFF) as! u8;
        out[i * 4 + 3] = (v & 0xFF) as! u8;
    }
    return out;
}

fn sha256(data: const u8[:]) -> u8[32] {
    var st = Sha256 { .. };
    sha256_update(st, data);
    return sha256_final(st);
}

fn sha256_hex(data: const u8[:], out: u8[>..]&) {
    let d = sha256(data);
    hex_encode(d[..], out);
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 & PBKDF2-HMAC-SHA256
// ---------------------------------------------------------------------------

// Precomputed HMAC-SHA256 key context (absorbs ipad/opad SHA-256 midstate once).
struct HmacSha256Ctx {
    inner_mid: Sha256 = Sha256 { .. },
    outer_mid: Sha256 = Sha256 { .. },
}

fn hmac_sha256_init(key: const u8[:]) -> HmacSha256Ctx {
    var kblock: u8[64] = [0; 64];
    if key.len > 64 {
        let kh = sha256(key);
        for i in 32 { kblock[i] = kh[i]; }
    } else {
        for i in key.len { kblock[i] = key[i]; }
    }
    var ipad: u8[64] = [0; 64];
    var opad: u8[64] = [0; 64];
    for i in 64 {
        ipad[i] = kblock[i] ^ 0x36;
        opad[i] = kblock[i] ^ 0x5c;
    }
    var inner = Sha256 { .. };
    sha256_update(inner, ipad[..]);
    var outer = Sha256 { .. };
    sha256_update(outer, opad[..]);
    return HmacSha256Ctx { inner_mid: inner, outer_mid: outer };
}

fn hmac_sha256_with_ctx(ctx: const HmacSha256Ctx&, msg: const u8[:]) -> u8[32] {
    var inner = ctx.inner_mid;
    sha256_update(inner, msg);
    let inner_dig = sha256_final(inner);

    var outer = ctx.outer_mid;
    sha256_update(outer, inner_dig[..]);
    return sha256_final(outer);
}

// Thread-safe 8-slot Pure-K HMAC key midstate cache (skips 2 of 4 SHA-256 blocks per JWT/HMAC call).
struct HmacCacheSlot {
    active: bool = false,
    hash: u64 = 0,
    key: u8[..64] = "",
    ctx: HmacSha256Ctx = HmacSha256Ctx { .. },
}

var g_hmac_cache: HmacCacheSlot[8] = [HmacCacheSlot { .. }; 8];
var g_hmac_next: i32 = 0;
var g_hmac_lock_buf: u8[16] = [0; 16];

fn hmac_lock_ptr() -> u64 {
    return (ffi::slice_ptr(g_hmac_lock_buf[..]) + 7) & 0xFFFFFFFFFFFFFFF8;
}

fn hmac_lock_acquire() {
    let p = hmac_lock_ptr();
    while !ffi::atomic_cas_i64(p, 0, 1) {}
}

fn hmac_lock_release() {
    ffi::atomic_store_i64(hmac_lock_ptr(), 0);
}

fn fill_secure_random(out: u8[:]) {
    if !random_bytes(out) {
        abort("kboot_auth: OS CSPRNG random_bytes failed");
    }
}

fn auth_fnv1a(s: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for b in s {
        h ^= b;
        h = h * 1099511628211;
    }
    return if h == 0 { 1 } else { h };
}

var g_hmac_evict_epoch: u64 = 0;

fn hmac_sha256_cached_ctx(key: const u8[:]) -> HmacSha256Ctx {
    if key.len <= 64 {
        let kh = auth_fnv1a(key);
        hmac_lock_acquire();
        for i in 8 {
            if g_hmac_cache[i].active && g_hmac_cache[i].hash == kh && ct_eq(g_hmac_cache[i].key[..], key) {
                let hit = g_hmac_cache[i].ctx;
                hmac_lock_release();
                return hit;
            }
        }
        let ep = g_hmac_evict_epoch;
        hmac_lock_release();
        let fresh = hmac_sha256_init(key);
        hmac_lock_acquire();
        if g_hmac_evict_epoch == ep {
            let slot = g_hmac_next & 7;
            g_hmac_next = (g_hmac_next + 1) & 7;
            g_hmac_cache[slot] = HmacCacheSlot {
                active: true,
                hash: kh,
                key: kboot_ddd::clip(key, 64),
                ctx: fresh,
            };
        }
        hmac_lock_release();
        return fresh;
    }
    return hmac_sha256_init(key);
}

fn hmac_cache_evict(key: const u8[:]) {
    hmac_lock_acquire();
    g_hmac_evict_epoch += 1;
    for i in 8 {
        if g_hmac_cache[i].active && ct_eq(g_hmac_cache[i].key[..], key) {
            g_hmac_cache[i] = HmacCacheSlot { .. };
        }
    }
    hmac_lock_release();
}

fn hmac_sha256(key: const u8[:], msg: const u8[:]) -> u8[32] {
    let ctx = hmac_sha256_cached_ctx(key);
    return hmac_sha256_with_ctx(ctx, msg);
}

fn hmac_sha256_hex(key: const u8[:], msg: const u8[:], out: u8[>..]&) {
    let d = hmac_sha256(key, msg);
    hex_encode(d[..], out);
}

// Pure-K PBKDF2-HMAC-SHA256 single 32-byte block (RFC 2898) keeping U/T in u32[8] words (zero byte-pack per iter).
fn pbkdf2_sha256_block1(password: const u8[:], salt: const u8[:], iterations: i64) -> u8[32] {
    let ctx = hmac_sha256_init(password);
    var inner = ctx.inner_mid;
    sha256_update(inner, salt);
    let blk_idx: u8[4] = [0, 0, 0, 1];
    sha256_update(inner, blk_idx[..]);
    let u1_in = sha256_final(inner);
    var u1_w: u32[8] = [0; 8];
    for i in 8 {
        let j = i * 4;
        u1_w[i] = ((u1_in[j] as u32) << 24) | ((u1_in[j + 1] as u32) << 16) |
                  ((u1_in[j + 2] as u32) << 8) | u1_in[j + 3];
    }
    var u = sha256_compress_mid_u32x8(ctx.outer_mid.h, u1_w);
    var t = u;
    var iter: i64 = 1;
    while iter < iterations {
        let in_w = sha256_compress_mid_u32x8(ctx.inner_mid.h, u);
        u = sha256_compress_mid_u32x8(ctx.outer_mid.h, in_w);
        t[0] ^= u[0]; t[1] ^= u[1]; t[2] ^= u[2]; t[3] ^= u[3];
        t[4] ^= u[4]; t[5] ^= u[5]; t[6] ^= u[6]; t[7] ^= u[7];
        iter += 1;
    }
    return u32x8_to_be32(t);
}

fn password_hash(password: const u8[:], iterations: i64, out: u8[>..]&) {
    let iters = clamp(iterations, 1, 1000000);
    var salt_raw: u8[16] = [0; 16];
    fill_secure_random(salt_raw[..]);
    var salt_hex: u8[>..] = [];
    hex_encode(salt_raw[..], salt_hex);
    let dk = pbkdf2_sha256_block1(password, salt_hex[..], iters);
    format(out, "pbkdf2_sha256$", iters, "$", salt_hex[..], "$");
    hex_encode(dk[..], out);
}

fn password_verify(password: const u8[:], stored: const u8[:]) -> bool {
    if !starts_with(stored, "pbkdf2_sha256$") { return false; }
    let rest1 = stored[14..];
    let s1 = find(rest1, "$");
    if s1 <= 0 { return false; }
    let iters, ok = parse_int(rest1[..s1], 10);
    if !ok || iters < 1 || iters > 1000000 { return false; }
    let rest2 = rest1[s1 + 1..];
    let s2 = find(rest2, "$");
    if s2 <= 0 { return false; }
    let salt_hex = rest2[..s2];
    let expected_hex = rest2[s2 + 1..];
    let dk = pbkdf2_sha256_block1(password, salt_hex, iters);
    var actual_hex: u8[>..] = [];
    hex_encode(dk[..], actual_hex);
    return ct_eq(actual_hex[..], expected_hex);
}

// ---------------------------------------------------------------------------
// Base64URL (RFC 4648 §5, unpadded) & PKCE S256
// ---------------------------------------------------------------------------

let B64URL_ENC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

let B64URL_DEC: i8[128] = [
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,
    52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
    15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,63,
    -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
    41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
];

checkfree fn b64url_val(c: u8) -> i32 {
    guard c < 128 else { return -1; }
    return B64URL_DEC[c as i64];
}

fn base64url_encode(src: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    let n = src.len;
    while i + 3 <= n {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | src[i + 2];
        out.push(B64URL_ENC[((v >> 18) & 63) as i64]);
        out.push(B64URL_ENC[((v >> 12) & 63) as i64]);
        out.push(B64URL_ENC[((v >> 6) & 63) as i64]);
        out.push(B64URL_ENC[(v & 63) as i64]);
        i += 3;
    }
    let rem = n - i;
    if rem == 1 {
        let v = (src[i] as u32) << 16;
        out.push(B64URL_ENC[((v >> 18) & 63) as i64]);
        out.push(B64URL_ENC[((v >> 12) & 63) as i64]);
    } else if rem == 2 {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8);
        out.push(B64URL_ENC[((v >> 18) & 63) as i64]);
        out.push(B64URL_ENC[((v >> 12) & 63) as i64]);
        out.push(B64URL_ENC[((v >> 6) & 63) as i64]);
    }
}

fn base64url_decode(src: const u8[:], out: u8[>..]&) -> bool {
    var n = src.len;
    var eq_pad: i64 = 0;
    while n > 0 && src[n - 1] == '=' {
        n -= 1;
        eq_pad += 1;
    }
    if eq_pad > 2 { return false; }
    let rem = n & 3;
    if rem == 1 { return false; }
    if eq_pad > 0 && ((rem == 0) || (rem + eq_pad != 4)) { return false; }
    let start_len = out.len;
    var i: i64 = 0;
    while i + 4 <= n {
        let a = b64url_val(src[i]);
        let b = b64url_val(src[i + 1]);
        let c = b64url_val(src[i + 2]);
        let d = b64url_val(src[i + 3]);
        if (a | b | c | d) < 0 { out.resize(start_len); return false; }
        let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((v >> 16) & 0xFF) as! u8);
        out.push(((v >> 8) & 0xFF) as! u8);
        out.push((v & 0xFF) as! u8);
        i += 4;
    }
    if rem == 2 {
        let a = b64url_val(src[i]);
        let b = b64url_val(src[i + 1]);
        if (a | b) < 0 || (b & 0x0F) != 0 { out.resize(start_len); return false; }
        let v = ((a as u32) << 18) | ((b as u32) << 12);
        out.push(((v >> 16) & 0xFF) as! u8);
    } else if rem == 3 {
        let a = b64url_val(src[i]);
        let b = b64url_val(src[i + 1]);
        let c = b64url_val(src[i + 2]);
        if (a | b | c) < 0 || (c & 0x03) != 0 { out.resize(start_len); return false; }
        let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6);
        out.push(((v >> 16) & 0xFF) as! u8);
        out.push(((v >> 8) & 0xFF) as! u8);
    }
    return true;
}

fn pkce_s256_challenge(verifier: const u8[:], out: u8[>..]&) {
    let digest = sha256(verifier);
    base64url_encode(digest[..], out);
}

fn pkce_verify(verifier: const u8[:], challenge: const u8[:]) -> bool {
    var computed: u8[>..] = [];
    pkce_s256_challenge(verifier, computed);
    return ct_eq(computed[..], challenge);
}

// ---------------------------------------------------------------------------
// HS256 JWT (Sign & Verify with exp/nbf check + Fast-Path Standard Header)
// ---------------------------------------------------------------------------

// Base64URL({"alg":"HS256","typ":"JWT"})
let JWT_HS256_STD_HDR = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

fn jwt_sign_hs256(payload_json: const u8[:], secret: const u8[:], out: u8[>..]&) {
    if secret.len == 0 { return; }
    let start = out.len;
    out.append(JWT_HS256_STD_HDR);
    out.push('.');
    base64url_encode(payload_json, out);
    let mac = hmac_sha256(secret, out[start..]);
    out.push('.');
    base64url_encode(mac[..], out);
}

fn jwt_verify_hs256(token: const u8[:], secret: const u8[:], now_sec: i64, payload_out: u8[>..]&) -> bool {
    if secret.len == 0 || now_sec < 0 { return false; }
    let d1 = find(token, ".");
    if d1 <= 0 { return false; }
    let rest = token[d1 + 1..];
    let d2 = find(rest, ".");
    if d2 <= 0 { return false; }
    let sig_start = d1 + 1 + d2 + 1;
    if sig_start >= token.len { return false; }
    let sig_b64 = token[sig_start..];
    if find(sig_b64, ".") >= 0 { return false; }

    let signing_input = token[..d1 + 1 + d2];
    let expected_mac = hmac_sha256(secret, signing_input);
    var expected_sig: u8[>..] = [];
    base64url_encode(expected_mac[..], expected_sig);
    if !ct_eq(sig_b64, expected_sig[..]) { return false; }

    let hdr_b64 = token[..d1];
    let pay_b64 = rest[..d2];
    // RFC 7515 §2: strict unpadded Base64url segments only
    if find(hdr_b64, "=") >= 0 || find(pay_b64, "=") >= 0 || find(sig_b64, "=") >= 0 { return false; }

    if hdr_b64 != JWT_HS256_STD_HDR {
        var hdr_json: u8[>..] = [];
        if !base64url_decode(hdr_b64, hdr_json) { return false; }
        var alg_ok = false;
        var alg_seen = false;
        var hdr_bad = false;
        var hr = json::reader(hdr_json[..]);
        var scratch: u8[>..] = [];
        json::each_member(hr) { key =>
            if find(key, "\\") >= 0 {
                hdr_bad = true;
                json::skip(hr);
            } else if key == "crit" {
                // RFC 7515 §4.1.11: must reject JWS with unsupported critical header extensions
                hdr_bad = true;
                json::skip(hr);
            } else if key == "alg" {
                if alg_seen { hdr_bad = true; }
                alg_seen = true;
                let v = json::read_string(hr, scratch);
                alg_ok = (v == "HS256");
            } else {
                json::skip(hr);
            }
        }
        if !json::finish(hr) || hdr_bad || !alg_ok { return false; }
    }

    // Decode payload and check exp/nbf if present (reject escaped/duplicate claim keys)
    let pay_start = payload_out.len;
    if !base64url_decode(pay_b64, payload_out) {
        payload_out.resize(pay_start);
        return false;
    }
    let pay_slice = payload_out[pay_start..];
    var pr = json::reader(pay_slice);
    var exp_val: i64 = 0;
    var has_exp = false;
    var nbf_val: i64 = 0;
    var has_nbf = false;
    var claim_bad = false;
    json::each_member(pr) { key =>
        if find(key, "\\") >= 0 {
            claim_bad = true;
            json::skip(pr);
        } else if key == "exp" {
            if has_exp { claim_bad = true; }
            exp_val = json::read_int(pr);
            has_exp = true;
        } else if key == "nbf" {
            if has_nbf { claim_bad = true; }
            nbf_val = json::read_int(pr);
            has_nbf = true;
        } else {
            json::skip(pr);
        }
    }
    if !json::finish(pr) || claim_bad ||
       (has_exp && now_sec > 0 && now_sec >= exp_val) ||
       (has_nbf && now_sec > 0 && now_sec < nbf_val) {
        payload_out.resize(pay_start);
        return false;
    }
    return true;
}

// Enterprise JWT verification with iss/aud validation, mandatory exp, and overflow-safe leeway.
fn jwt_verify_hs256_strict(token: const u8[:], secret: const u8[:], now_sec: i64,
                           expected_iss: const u8[:], expected_aud: const u8[:],
                           leeway_sec: i64, payload_out: u8[>..]&) -> bool {
    if secret.len == 0 || now_sec <= 0 { return false; }
    let pay_start = payload_out.len;
    if !jwt_verify_hs256(token, secret, 0, payload_out) { return false; }
    let pay_slice = payload_out[pay_start..];
    var pr = json::reader(pay_slice);
    var scratch: u8[>..] = [];
    var exp_val: i64 = 0; var has_exp = false;
    var nbf_val: i64 = 0; var has_nbf = false;
    var iss_seen = false; var aud_seen = false;
    var iss_ok = expected_iss.len == 0;
    var aud_ok = expected_aud.len == 0;
    var claim_bad = false;
    json::each_member(pr) { key =>
        if find(key, "\\") >= 0 {
            claim_bad = true;
            json::skip(pr);
        } else if key == "exp" {
            if has_exp { claim_bad = true; }
            exp_val = json::read_int(pr);
            has_exp = true;
        } else if key == "nbf" {
            if has_nbf { claim_bad = true; }
            nbf_val = json::read_int(pr);
            has_nbf = true;
        } else if key == "iss" {
            if iss_seen { claim_bad = true; }
            iss_seen = true;
            if expected_iss.len > 0 {
                let v = json::read_string(pr, scratch);
                iss_ok = (v == expected_iss);
            } else {
                json::skip(pr);
            }
        } else if key == "aud" {
            if aud_seen { claim_bad = true; }
            aud_seen = true;
            if expected_aud.len > 0 {
                if json::peek(pr) == '[' {
                    var matched = false;
                    json::each_element(pr) {
                        let v = json::read_string(pr, scratch);
                        if v == expected_aud { matched = true; }
                    }
                    aud_ok = matched;
                } else {
                    let v = json::read_string(pr, scratch);
                    aud_ok = (v == expected_aud);
                }
            } else {
                json::skip(pr);
            }
        } else {
            json::skip(pr);
        }
    }
    let lw = clamp(leeway_sec, 0, 86400);
    let expired = !has_exp || (now_sec - lw >= exp_val);
    let not_yet = has_nbf && nbf_val > (kboot_ddd::I64_MIN_VAL + lw) && (now_sec < nbf_val - lw);
    if !json::finish(pr) || claim_bad || !iss_ok || !aud_ok || expired || not_yet {
        payload_out.resize(pay_start);
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Multi-Key JWT Rotation Ring (`kid` Header Dispatch, RFC 7515 §4.1.4)
// ---------------------------------------------------------------------------

struct JwtKeyEntry {
    kid: u8[..63] = "",
    secret: u8[..127] = "",
    active: bool = true,
}

root struct JwtKeyRing {
    keys: JwtKeyEntry[>..<] = [],
}

fn keyring_add(ring: JwtKeyRing&, kid: const u8[:], secret: const u8[:]) -> bool {
    if kid.len == 0 || kid.len > 63 || secret.len == 0 || secret.len > 127 { return false; }
    for i in ring.keys.len {
        if ring.keys[i].kid[..] == kid {
            hmac_cache_evict(ring.keys[i].secret[..]);
            ring.keys[i].secret = secret;
            ring.keys[i].active = true;
            return true;
        }
    }
    ring.keys.push(JwtKeyEntry { kid: kid, secret: secret, active: true });
    return true;
}

fn keyring_revoke(ring: JwtKeyRing&, kid: const u8[:]) -> bool {
    if kid.len == 0 || kid.len > 63 { return false; }
    for i in ring.keys.len {
        if ring.keys[i].kid[..] == kid {
            hmac_cache_evict(ring.keys[i].secret[..]);
            ring.keys[i].secret = "";
            ring.keys[i].active = false;
            return true;
        }
    }
    return false;
}

// Extract `kid` from a JWT protected header without trusting unverified claims (for key-ring lookup).
fn jwt_extract_kid(token: const u8[:], kid_out: u8[>..]&) -> bool {
    kid_out.clear();
    let d1 = find(token, ".");
    if d1 <= 0 || find(token[..d1], "=") >= 0 { return false; }
    var hdr_json: u8[>..] = [];
    if !base64url_decode(token[..d1], hdr_json) { return false; }
    var hr = json::reader(hdr_json[..]);
    var scratch: u8[>..] = [];
    var seen = false;
    var bad = false;
    json::each_member(hr) { key =>
        if find(key, "\\") >= 0 {
            bad = true;
            json::skip(hr);
        } else if key == "kid" {
            if seen { bad = true; }
            seen = true;
            kid_out.clear();
            let v = json::read_string(hr, scratch);
            kid_out.append(v);
        } else {
            json::skip(hr);
        }
    }
    if !json::finish(hr) || bad || !seen {
        kid_out.clear();
        return false;
    }
    return true;
}

// Sign an HS256 JWT including a `kid` header for multi-key rotation.
fn jwt_sign_hs256_kid(payload_json: const u8[:], kid: const u8[:], secret: const u8[:], out: u8[>..]&) -> bool {
    if kid.len == 0 || secret.len == 0 { return false; }
    var hdr: u8[>..] = [];
    hdr.append("{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":");
    json::format_string(hdr, kid);
    hdr.push('}');
    let start = out.len;
    base64url_encode(hdr[..], out);
    out.push('.');
    base64url_encode(payload_json, out);
    let mac = hmac_sha256(secret, out[start..]);
    out.push('.');
    base64url_encode(mac[..], out);
    return true;
}

// Verify an HS256 JWT by looking up its header `kid` in `ring` (strict iss/aud/exp/leeway enforcement).
fn jwt_verify_hs256_keyring(token: const u8[:], ring: const JwtKeyRing&, now_sec: i64,
                            expected_iss: const u8[:], expected_aud: const u8[:],
                            leeway_sec: i64, payload_out: u8[>..]&) -> bool {
    var kid: u8[>..] = [];
    if !jwt_extract_kid(token, kid) || kid.len == 0 { return false; }
    for i in ring.keys.len {
        if ring.keys[i].active && ring.keys[i].kid[..] == kid[..] {
            return jwt_verify_hs256_strict(token, ring.keys[i].secret[..], now_sec,
                                           expected_iss, expected_aud, leeway_sec, payload_out);
        }
    }
    return false;
}

// Zero-downtime secret rotation: tries primary secret first, then secondary/rotated secret.
fn jwt_verify_hs256_rotated(token: const u8[:], primary_secret: const u8[:],
                            previous_secret: const u8[:], now_sec: i64,
                            payload_out: u8[>..]&) -> bool {
    if primary_secret.len > 0 && jwt_verify_hs256(token, primary_secret, now_sec, payload_out) { return true; }
    if previous_secret.len > 0 {
        return jwt_verify_hs256(token, previous_secret, now_sec, payload_out);
    }
    return false;
}

// Enterprise hash-only API Key generator & constant-time verifier (never persist plaintext keys).
fn api_key_generate(prefix: const u8[:], raw_key_out: u8[>..]&, sha256_hash_out: u8[>..]&) {
    var rnd: u8[24] = [0; 24];
    fill_secure_random(rnd[..]);
    let start = raw_key_out.len;
    if prefix.len > 0 {
        raw_key_out.append(prefix);
        raw_key_out.push('_');
    }
    hex_encode(rnd[..], raw_key_out);
    sha256_hex(raw_key_out[start..], sha256_hash_out);
}

fn api_key_verify(raw_key: const u8[:], stored_sha256_hex: const u8[:]) -> bool {
    if raw_key.len < 8 || stored_sha256_hex.len != 64 { return false; }
    var actual_hex: u8[>..] = [];
    sha256_hex(raw_key, actual_hex);
    return ct_eq(actual_hex[..], stored_sha256_hex);
}

// HMAC-SHA256 signed cookies (`value.b64url_sig`), domain-separated & constant-time verified.
let COOKIE_HMAC_DOMAIN = "kboot:cookie:v1:";

fn cookie_sign(value: const u8[:], secret: const u8[:], out: u8[>..]&) {
    if secret.len == 0 { return; }
    var mac_in: u8[>..] = [];
    mac_in.append(COOKIE_HMAC_DOMAIN);
    mac_in.append(value);
    out.append(value);
    out.push('.');
    let sig = hmac_sha256(secret, mac_in[..]);
    base64url_encode(sig[..], out);
}

fn cookie_verify(signed_val: const u8[:], secret: const u8[:], val_out: u8[>..]&) -> bool {
    if secret.len == 0 { return false; }
    // Find last '.' so value itself may contain dots
    var dot: i64 = -1;
    for i in signed_val.len {
        if signed_val[i] == '.' { dot = i; }
    }
    if dot <= 0 || dot + 1 >= signed_val.len { return false; }
    let val = signed_val[..dot];
    let sig_b64 = signed_val[dot + 1..];
    var mac_in: u8[>..] = [];
    mac_in.append(COOKIE_HMAC_DOMAIN);
    mac_in.append(val);
    let expected = hmac_sha256(secret, mac_in[..]);
    var exp_b64: u8[>..] = [];
    base64url_encode(expected[..], exp_b64);
    if !ct_eq(exp_b64[..], sig_b64) { return false; }
    val_out.append(val);
    return true;
}

// ---------------------------------------------------------------------------
// Secure Token & Pairing Code Generators
// ---------------------------------------------------------------------------

fn generate_token(prefix: const u8[:], n_bytes: i64, out: u8[>..]&) {
    let clamped = clamp(n_bytes, 8, 64);
    var raw: u8[64] = [0; 64];
    fill_secure_random(raw[..clamped]);
    if prefix.len > 0 { out.append(prefix); }
    hex_encode(raw[..clamped], out);
}

// Unambiguous 8-char pairing code: XXXX-XXXX (matches KSpace/OpenAgents device pairing).
fn generate_pairing_code(out: u8[>..]&) {
    let alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 chars
    var raw: u8[8] = [0; 8];
    fill_secure_random(raw[..]);
    for i in 8 {
        if i == 4 { out.push('-'); }
        out.push(alphabet[(raw[i] & 31) as i64]);
    }
}

fn mask_secret(s: const u8[:], out: u8[>..]&) {
    if s.len <= 12 {
        out.append("****");
        return;
    }
    out.append(s[..4]);
    out.append("...");
    out.append(s[s.len - 4..]);
}

// Personal Access Token (PAT / API key): generates plaintext token (show once) + SHA-256 hex hash (store in DB).
fn pat_generate(prefix: const u8[:], token_out: u8[>..]&, hash_out: u8[>..]&) {
    let start = token_out.len;
    generate_token(prefix, 32, token_out);
    sha256_hex(token_out[start..], hash_out);
}

fn pat_verify(plaintext_token: const u8[:], stored_sha256_hex: const u8[:]) -> bool {
    if plaintext_token.len == 0 || stored_sha256_hex.len != 64 { return false; }
    var computed: u8[>..] = [];
    sha256_hex(plaintext_token, computed);
    return ct_eq(computed[..], stored_sha256_hex);
}

// HMAC-SHA256 stateless CSRF token bound to a session ID (`nonce.mac`), domain-separated, length-prefixed & constant-time verified.
let CSRF_HMAC_DOMAIN = "kboot:csrf:v1:";

fn csrf_generate(session_id: const u8[:], secret: const u8[:], out: u8[>..]&) {
    if session_id.len == 0 || secret.len == 0 { return; }
    var nonce: u8[>..] = [];
    generate_token("", 16, nonce);
    var msg: u8[>..] = [];
    format(msg, CSRF_HMAC_DOMAIN, session_id.len, ":", session_id, ":", nonce[..]);
    let mac = hmac_sha256(secret, msg[..]);
    out.append(nonce[..]);
    out.push('.');
    base64url_encode(mac[..], out);
}

fn csrf_verify(session_id: const u8[:], token: const u8[:], secret: const u8[:]) -> bool {
    if session_id.len == 0 || secret.len == 0 { return false; }
    let dot = find(token, ".");
    if dot != 32 || dot + 1 >= token.len { return false; }
    let nonce = token[..dot];
    for c in nonce {
        if hex_nibble(c) < 0 { return false; }
    }
    let sig = token[dot + 1..];
    var msg: u8[>..] = [];
    format(msg, CSRF_HMAC_DOMAIN, session_id.len, ":", session_id, ":", nonce);
    let mac = hmac_sha256(secret, msg[..]);
    var expected: u8[>..] = [];
    base64url_encode(mac[..], expected);
    return ct_eq(expected[..], sig);
}

// OAuth 2.1 Authorization Code + PKCE verifier (enforces S256 strictly).
fn oauth_issue_code(out: u8[>..]&) {
    generate_token("ksac_", 24, out);
}

fn oauth_verify_pkce_exchange(code_verifier: const u8[:], code_challenge: const u8[:],
                              method: const u8[:]) -> bool {
    if code_verifier.len < 43 || code_verifier.len > 128 { return false; }
    // RFC 7636 §4.1: code_verifier must contain only unreserved chars [A-Za-z0-9\-._~]
    for c in code_verifier {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
        if !ok { return false; }
    }
    if method != "S256" { return false; }
    return pkce_verify(code_verifier, code_challenge);
}

// ---------------------------------------------------------------------------
// DDD Access Model & Policy Gate (owner ∪ grants ∪ public + agent inheritance)
// ---------------------------------------------------------------------------

enum PrincipalKind {
    Anonymous,
    Human,
    Agent,
    Machine,
}

enum Right {
    Read,
    Act,
    Share,
    Admin,
}

struct Principal {
    kind: PrincipalKind = PrincipalKind.Anonymous,
    email: u8[..127] = "",
    role: u8[..31] = "viewer", // owner | admin | member | viewer
    agent_name: u8[..63] = "",
    owner_email: u8[..127] = "",
    workspace_id: u8[..63] = "",
}

struct ResourceAcl {
    owner_kind: u8[..15] = "human", // human | agent
    owner_id: u8[..127] = "",
    owner_email: u8[..127] = "",
    visibility: u8[..15] = "private", // private | public
    workspace_id: u8[..63] = "",
}

struct GrantEntry {
    grantee_kind: u8[..15] = "human", // human | agent | group
    grantee_id: u8[..127] = "",
    can_read: bool = true,
    can_act: bool = false,
    can_share: bool = false,
}

checkfree fn role_rank(role: const u8[:]) -> i32 {
    if role == "owner" { return 40; }
    if role == "admin" { return 30; }
    if role == "member" { return 20; }
    if role == "viewer" { return 10; }
    return 0;
}

checkfree fn role_at_least(role: const u8[:], min_role: const u8[:]) -> bool {
    let min_r = role_rank(min_role);
    return min_r > 0 && role_rank(role) >= min_r;
}

checkfree fn grant_allows(g: GrantEntry, r: Right) -> bool {
    return match r {
        Read => g.can_read || g.can_act || g.can_share,
        Act => g.can_act,
        Share => g.can_share,
        Admin => false,
    };
}

// Evaluate unified resource permission (strict workspace tenant isolation):
//   0. Deny Anonymous; require matching non-empty workspace_id between Principal and ResourceAcl
//   1. Machine caller without agent identity in same workspace -> workspace-wide allow
//   2. Workspace admin/owner role -> allow Right.Admin (and lower rights) within same workspace
//   3. Owner (or human owner of owning agent) -> allow (non-Admin for agents; Admin requires human owner or admin role)
//   4. Visibility == "public" inside same workspace -> allow Read
//   5. Matching direct non-empty grant (human/agent/everyone) -> allow requested right
//   6. Agent inherits its human owner's ownership & grants (within same workspace)
fn can_access(p: Principal, res: ResourceAcl, grants: const GrantEntry[:], right: Right) -> bool {
    let is_anon = match p.kind { Anonymous => true, _ => false };
    if is_anon { return false; }

    // Fail-closed multi-tenant isolation: both principal and resource must belong to the same non-empty workspace
    if p.workspace_id.len == 0 || res.workspace_id.len == 0 || p.workspace_id[..] != res.workspace_id[..] {
        return false;
    }

    let is_machine = match p.kind { Machine => true, _ => false };
    if is_machine {
        return p.agent_name.len == 0;
    }

    let is_human = match p.kind { Human => true, _ => false };
    let is_agent = match p.kind { Agent => true, _ => false };
    let is_admin_right = match right { Admin => true, _ => false };

    // Workspace admin/owner has administrative access within their own workspace
    if is_human && role_at_least(p.role[..], "admin") {
        return true;
    }

    // 1. Direct ownership check
    if is_human && p.email.len > 0 {
        if res.owner_kind[..] == "human" && res.owner_id.len > 0 && res.owner_id[..] == p.email[..] { return true; }
        if res.owner_email.len > 0 && res.owner_email[..] == p.email[..] { return true; }
    }
    if is_agent && p.agent_name.len > 0 && !is_admin_right {
        if res.owner_kind[..] == "agent" && res.owner_id.len > 0 && res.owner_id[..] == p.agent_name[..] { return true; }
        // Agent inherits its human owner's ownership
        if p.owner_email.len > 0 &&
           ((res.owner_kind[..] == "human" && res.owner_id.len > 0 && res.owner_id[..] == p.owner_email[..]) ||
            (res.owner_email.len > 0 && res.owner_email[..] == p.owner_email[..])) {
            return true;
        }
    }

    // 2. Public read inside same workspace
    let is_read = match right { Read => true, _ => false };
    if is_read && res.visibility[..] == "public" {
        return true;
    }

    // 3. Explicit grants (require non-empty IDs to prevent empty-string auth bypass)
    for g in grants {
        if !grant_allows(g, right) { continue; }
        if g.grantee_id.len == 0 { continue; }
        if g.grantee_kind[..] == "group" && g.grantee_id[..] == "everyone" {
            return true;
        }
        if is_human && p.email.len > 0 && g.grantee_kind[..] == "human" && g.grantee_id[..] == p.email[..] {
            return true;
        }
        if is_agent && p.agent_name.len > 0 {
            if g.grantee_kind[..] == "agent" && g.grantee_id[..] == p.agent_name[..] {
                return true;
            }
            if p.owner_email.len > 0 && g.grantee_kind[..] == "human" && g.grantee_id[..] == p.owner_email[..] {
                return true;
            }
        }
    }

    return false;
}

// ---------------------------------------------------------------------------
// Temporary HMAC-Signed URLs with Expiry Verification
// & Hierarchical API Scope RBAC (`*`, `resource:*`, `resource:action`)
// ---------------------------------------------------------------------------

fn rfind_str(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 || needle.len > hay.len { return -1; }
    var i = hay.len - needle.len;
    while i >= 0 {
        if hay[i..i + needle.len] == needle { return i; }
        if i == 0 { break; }
        i -= 1;
    }
    return -1;
}

fn signed_url_create(path_and_query: const u8[:], expires_sec: i64, secret: const u8[:], out: u8[>..]&) {
    if secret.len == 0 || path_and_query.len == 0 || find(path_and_query, "#") >= 0 { return; }
    let sep = if find(path_and_query, "?") >= 0 { "&" } else { "?" };
    var unsigned_url: u8[>..] = [];
    format(unsigned_url, path_and_query, sep, "expires=", expires_sec);
    var sig: u8[>..] = [];
    hmac_sha256_hex(secret, unsigned_url[..], sig);
    format(out, unsigned_url[..], "&signature=", sig[..]);
}

fn signed_url_verify(full_url: const u8[:], now_sec: i64, secret: const u8[:]) -> bool {
    if secret.len == 0 || now_sec < 0 || find(full_url, "#") >= 0 { return false; }
    // Always bind to the trailing &signature= and verify HMAC before parsing expiry
    let sig_pos = rfind_str(full_url, "&signature=");
    if sig_pos <= 0 { return false; }
    let unsigned_part = full_url[..sig_pos];
    let provided_sig = full_url[sig_pos + 11..];
    if provided_sig.len != 64 { return false; }

    var expected_sig: u8[>..] = [];
    hmac_sha256_hex(secret, unsigned_part, expected_sig);
    if !ct_eq(expected_sig[..], provided_sig) { return false; }

    // Parse ONLY the trailing ?expires= or &expires= parameter directly preceding &signature=
    let last_q = rfind_str(unsigned_part, "?expires=");
    let last_a = rfind_str(unsigned_part, "&expires=");
    let exp_pos = if last_a > last_q { last_a } else { last_q };
    if exp_pos < 0 { return false; }
    let exp_str = unsigned_part[exp_pos + 9..];
    if exp_str.len == 0 || find(exp_str, "&") >= 0 { return false; }
    for c in exp_str {
        if c < '0' || c > '9' { return false; }
    }
    let exp_val, ok = parse_int(exp_str, 10);
    return ok && exp_val >= now_sec;
}

// Check if a comma-separated list of granted scopes satisfies `required` (e.g. "orders:write").
// Supports global wildcard "*" and resource wildcard "orders:*".
fn scopes_allow(granted_csv: const u8[:], required: const u8[:]) -> bool {
    let req = trim(required);
    if req.len == 0 { return true; }
    let req_colon = find(req, ":");
    var pos: i64 = 0;
    while pos <= granted_csv.len {
        let comma = find(granted_csv[pos..], ",");
        let end = if comma < 0 { granted_csv.len } else { pos + comma };
        let g = trim(granted_csv[pos..end]);
        if g == "*" || g == req { return true; }
        if req_colon > 0 && ends_with(g, ":*") {
            let prefix = g[..g.len - 1]; // includes ':'
            if starts_with(req, prefix) { return true; }
        }
        if comma < 0 { break; }
        pos = end + 1;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Fluent UFCS Chaining API (`JwtKeyRing&`, `Principal`)
// ---------------------------------------------------------------------------

fn add(ring: JwtKeyRing&, kid: const u8[:], secret: const u8[:]) -> JwtKeyRing& {
    let _ = keyring_add(ring, kid, secret);
    return ring;
}

fn revoke(ring: JwtKeyRing&, kid: const u8[:]) -> JwtKeyRing& {
    let _ = keyring_revoke(ring, kid);
    return ring;
}

fn verify_hs256(ring: const JwtKeyRing&, token: const u8[:], now_sec: i64,
                expected_iss: const u8[:], expected_aud: const u8[:],
                leeway_sec: i64, payload_out: u8[>..]&) -> bool {
    return jwt_verify_hs256_keyring(token, ring, now_sec, expected_iss, expected_aud, leeway_sec, payload_out);
}

fn has_role(p: Principal, min_role: const u8[:]) -> bool {
    return role_at_least(p.role[..], min_role);
}

fn can_read(p: Principal, res: ResourceAcl, grants: const GrantEntry[:]) -> bool {
    return can_access(p, res, grants, Right.Read);
}

fn can_act(p: Principal, res: ResourceAcl, grants: const GrantEntry[:]) -> bool {
    return can_access(p, res, grants, Right.Act);
}

fn can_share(p: Principal, res: ResourceAcl, grants: const GrantEntry[:]) -> bool {
    return can_access(p, res, grants, Right.Share);
}

fn can_admin(p: Principal, res: ResourceAcl, grants: const GrantEntry[:]) -> bool {
    return can_access(p, res, grants, Right.Admin);
}

fn authorize(p: Principal, res: ResourceAcl, grants: const GrantEntry[:], right: Right) -> kboot_ddd::DomainError {
    if can_access(p, res, grants, right) { return kboot_ddd::ok_err(); }
    return kboot_ddd::err_forbidden("access denied for requested resource right");
}

// ---------------------------------------------------------------------------
// Pure-K ES256 (ECDSA P-256) JWT, RFC 7517 JWK/JWKS KeyRing & Project Policy Gate
// Built directly on `stdlib/crypto.k` (zero C shims, zero OpenSSL).
// ---------------------------------------------------------------------------

fn es256_keygen(priv32_out: u8[:], pub65_out: u8[:]) -> bool {
    if priv32_out.len != 32 || pub65_out.len != 65 { return false; }
    var sec1: u8[121] = [0; 121];
    if !crypto::p256_keygen_sec1(sec1[..]) { return false; }
    for i in 32 { priv32_out[i] = sec1[7 + i]; }
    for i in 65 { pub65_out[i] = sec1[56 + i]; }
    secure_zero(sec1[..]);
    return true;
}

fn es256_der_read_padded32(der: const u8[:], pos: i64&, out32: u8[:]) -> bool {
    if der.len - pos < 3 || der[pos] != 0x02 { return false; }
    let sz = der[pos + 1] as i64;
    pos += 2;
    if sz < 1 || sz > 33 || sz > der.len - pos || der[pos] >= 0x80 { return false; }
    let end = pos + sz;
    if der[pos] == 0x00 && sz > 1 {
        if der[pos + 1] < 0x80 { return false; }
        pos += 1;
    }
    let blen = end - pos;
    if blen < 1 || blen > 32 { return false; }
    for i in 32 { out32[i] = 0; }
    let zpad = 32 - blen;
    for i in blen { out32[zpad + i] = der[pos + i]; }
    pos = end;
    return true;
}

fn es256_der_to_raw64(der: const u8[:], raw64_out: u8[:]) -> bool {
    if raw64_out.len != 64 || der.len < 8 || der.len > 72 || der[0] != 0x30 || der[1] != der.len - 2 {
        return false;
    }
    var pos: i64 = 2;
    if !es256_der_read_padded32(der, pos, raw64_out[..32]) { return false; }
    if !es256_der_read_padded32(der, pos, raw64_out[32..64]) { return false; }
    return pos == der.len;
}

// Sign a JWT using ES256 (ECDSA P-256 + SHA-256, RFC 7518 64-byte raw r||s signature).
fn jwt_sign_es256(kid: const u8[:], payload_json: const u8[:], priv32: const u8[:],
                  token_out: u8[>..]&) -> bool {
    if priv32.len != 32 || payload_json.len == 0 { return false; }
    var pub65: u8[65] = [0; 65];
    if !crypto::p256_public_from_secret(priv32, pub65[..]) { return false; }

    var hdr: u8[>..] = [];
    hdr.append("{\"alg\":\"ES256\",\"typ\":\"JWT\"");
    if kid.len > 0 {
        hdr.append(",\"kid\":");
        json::format_string(hdr, kid);
    }
    hdr.push('}');

    let start = token_out.len;
    base64url_encode(hdr[..], token_out);
    token_out.push('.');
    base64url_encode(payload_json, token_out);
    let signing_end = token_out.len;

    var der_sig: u8[>..] = [];
    if !crypto::p256_sign_der(priv32, pub65[..], token_out[start..signing_end], der_sig) {
        token_out.resize(start);
        return false;
    }
    var raw64: u8[64] = [0; 64];
    if !es256_der_to_raw64(der_sig[..], raw64[..]) {
        token_out.resize(start);
        return false;
    }
    token_out.push('.');
    base64url_encode(raw64[..], token_out);
    return true;
}

// Verify an ES256 JWT strictly (alg pinned to ES256, crit rejected, exp/nbf/iss/aud enforced).
fn jwt_verify_es256(token: const u8[:], pub65: const u8[:], now_sec: i64,
                    expected_iss: const u8[:], expected_aud: const u8[:],
                    leeway_sec: i64, payload_out: u8[>..]&) -> bool {
    if pub65.len != 65 || pub65[0] != 0x04 || now_sec <= 0 { return false; }
    let d1 = find(token, ".");
    if d1 <= 0 { return false; }
    let rest = token[d1 + 1..];
    let d2 = find(rest, ".");
    if d2 <= 0 { return false; }
    let sig_start = d1 + 1 + d2 + 1;
    if sig_start >= token.len { return false; }
    let hdr_b64 = token[..d1];
    let pay_b64 = rest[..d2];
    let sig_b64 = token[sig_start..];
    if find(sig_b64, ".") >= 0 { return false; }
    if find(hdr_b64, "=") >= 0 || find(pay_b64, "=") >= 0 || find(sig_b64, "=") >= 0 { return false; }

    var hdr_json: u8[>..] = [];
    if !base64url_decode(hdr_b64, hdr_json) { return false; }
    var alg_ok = false;
    var alg_seen = false;
    var hdr_bad = false;
    var hr = json::reader(hdr_json[..]);
    var scratch: u8[>..] = [];
    json::each_member(hr) { key =>
        if find(key, "\\") >= 0 || key == "crit" {
            hdr_bad = true;
            json::skip(hr);
        } else if key == "alg" {
            if alg_seen { hdr_bad = true; }
            alg_seen = true;
            let v = json::read_string(hr, scratch);
            alg_ok = (v == "ES256");
        } else {
            json::skip(hr);
        }
    }
    if !json::finish(hr) || hdr_bad || !alg_ok { return false; }

    var sig_raw: u8[>..] = [];
    if !base64url_decode(sig_b64, sig_raw) || sig_raw.len != 64 { return false; }
    let signing_input = token[..d1 + 1 + d2];
    if !crypto::p256_verify_raw(pub65, signing_input, sig_raw[..]) { return false; }

    let pay_start = payload_out.len;
    if !base64url_decode(pay_b64, payload_out) {
        payload_out.resize(pay_start);
        return false;
    }
    let pay_slice = payload_out[pay_start..];
    var pr = json::reader(pay_slice);
    var pscratch: u8[>..] = [];
    var exp_val: i64 = 0; var has_exp = false;
    var nbf_val: i64 = 0; var has_nbf = false;
    var iss_seen = false; var aud_seen = false;
    var iss_ok = expected_iss.len == 0;
    var aud_ok = expected_aud.len == 0;
    var claim_bad = false;
    json::each_member(pr) { key =>
        if find(key, "\\") >= 0 {
            claim_bad = true;
            json::skip(pr);
        } else if key == "exp" {
            if has_exp { claim_bad = true; }
            exp_val = json::read_int(pr);
            has_exp = true;
        } else if key == "nbf" {
            if has_nbf { claim_bad = true; }
            nbf_val = json::read_int(pr);
            has_nbf = true;
        } else if key == "iss" {
            if iss_seen { claim_bad = true; }
            iss_seen = true;
            if expected_iss.len > 0 {
                let v = json::read_string(pr, pscratch);
                iss_ok = (v == expected_iss);
            } else { json::skip(pr); }
        } else if key == "aud" {
            if aud_seen { claim_bad = true; }
            aud_seen = true;
            if expected_aud.len > 0 {
                if json::peek(pr) == '[' {
                    json::each_element(pr) {
                        let av = json::read_string(pr, pscratch);
                        if av == expected_aud { aud_ok = true; }
                    }
                } else {
                    let av = json::read_string(pr, pscratch);
                    aud_ok = (av == expected_aud);
                }
            } else { json::skip(pr); }
        } else {
            json::skip(pr);
        }
    }
    let eff_leeway = if leeway_sec < 0 { 0 } else if leeway_sec > 3600 { 3600 } else { leeway_sec };
    if !json::finish(pr) || claim_bad || !has_exp || !iss_ok || !aud_ok ||
       now_sec >= exp_val + eff_leeway || (has_nbf && now_sec + eff_leeway < nbf_val) {
        payload_out.resize(pay_start);
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// RFC 8032 Ed25519 (`EdDSA`) & Multi-Algorithm OIDC JWKS Ring (RFC 7517 / 8037)
// (Formally verified by specs/tla/JwksKeyRotation.tla)
// ---------------------------------------------------------------------------

const JWKS_ALG_ES256: i32 = 1;
const JWKS_ALG_EDDSA: i32 = 2;

// Generate a random 32-byte Ed25519 seed and derive its 32-byte public key.
fn ed25519_keygen(seed32_out: u8[:], pub32_out: u8[:]) -> bool {
    if seed32_out.len != 32 || pub32_out.len != 32 { return false; }
    if !random_bytes(seed32_out) { return false; }
    return ed25519::public_key(seed32_out, pub32_out);
}

// Sign a JWT using Ed25519 (`alg: "EdDSA"`, RFC 8037) with optional `kid` header.
fn jwt_sign_eddsa(kid: const u8[:], payload_json: const u8[:], seed32: const u8[:],
                  token_out: u8[>..]&) -> bool {
    if seed32.len != 32 || payload_json.len == 0 { return false; }
    var hdr: u8[>..] = [];
    hdr.append("{\"alg\":\"EdDSA\",\"typ\":\"JWT\"");
    if kid.len > 0 {
        hdr.append(",\"kid\":");
        json::format_string(hdr, kid);
    }
    hdr.push('}');

    let start = token_out.len;
    base64url_encode(hdr[..], token_out);
    token_out.push('.');
    base64url_encode(payload_json, token_out);
    let signing_end = token_out.len;

    var sig64: u8[64] = [0; 64];
    if !ed25519::sign(seed32, token_out[start..signing_end], sig64[..]) {
        token_out.resize(start);
        return false;
    }
    token_out.push('.');
    base64url_encode(sig64[..], token_out);
    return true;
}

// Shared strict claim validator for asymmetric JWTs (`exp`, `nbf`, `iss`, `aud`, overflow-safe leeway).
fn jwt_verify_asym_claims(pay_slice: const u8[:], now_sec: i64,
                          expected_iss: const u8[:], expected_aud: const u8[:],
                          leeway_sec: i64) -> bool {
    var pr = json::reader(pay_slice);
    var pscratch: u8[>..] = [];
    var exp_val: i64 = 0; var has_exp = false;
    var nbf_val: i64 = 0; var has_nbf = false;
    var iss_seen = false; var aud_seen = false;
    var iss_ok = expected_iss.len == 0;
    var aud_ok = expected_aud.len == 0;
    var claim_bad = false;
    json::each_member(pr) { key =>
        if find(key, "\\") >= 0 {
            claim_bad = true;
            json::skip(pr);
        } else if key == "exp" {
            if has_exp { claim_bad = true; }
            exp_val = json::read_int(pr);
            has_exp = true;
        } else if key == "nbf" {
            if has_nbf { claim_bad = true; }
            nbf_val = json::read_int(pr);
            has_nbf = true;
        } else if key == "iss" {
            if iss_seen { claim_bad = true; }
            iss_seen = true;
            if expected_iss.len > 0 {
                let v = json::read_string(pr, pscratch);
                iss_ok = (v == expected_iss);
            } else { json::skip(pr); }
        } else if key == "aud" {
            if aud_seen { claim_bad = true; }
            aud_seen = true;
            if expected_aud.len > 0 {
                if json::peek(pr) == '[' {
                    json::each_element(pr) {
                        let av = json::read_string(pr, pscratch);
                        if av == expected_aud { aud_ok = true; }
                    }
                } else {
                    let av = json::read_string(pr, pscratch);
                    aud_ok = (av == expected_aud);
                }
            } else { json::skip(pr); }
        } else {
            json::skip(pr);
        }
    }
    let eff_leeway = if leeway_sec < 0 { 0 } else if leeway_sec > 3600 { 3600 } else { leeway_sec };
    if !json::finish(pr) || claim_bad || !has_exp || !iss_ok || !aud_ok ||
       now_sec >= exp_val + eff_leeway || (has_nbf && now_sec + eff_leeway < nbf_val) {
        return false;
    }
    return true;
}

// Verify an Ed25519 (`EdDSA`) JWT strictly (alg pinned to EdDSA, crit rejected, exp/nbf/iss/aud enforced).
fn jwt_verify_eddsa(token: const u8[:], pub32: const u8[:], now_sec: i64,
                    expected_iss: const u8[:], expected_aud: const u8[:],
                    leeway_sec: i64, payload_out: u8[>..]&) -> bool {
    if pub32.len != 32 || now_sec <= 0 { return false; }
    let d1 = find(token, ".");
    if d1 <= 0 { return false; }
    let rest = token[d1 + 1..];
    let d2 = find(rest, ".");
    if d2 <= 0 { return false; }
    let sig_start = d1 + 1 + d2 + 1;
    if sig_start >= token.len { return false; }
    let hdr_b64 = token[..d1];
    let pay_b64 = rest[..d2];
    let sig_b64 = token[sig_start..];
    if find(sig_b64, ".") >= 0 { return false; }
    if find(hdr_b64, "=") >= 0 || find(pay_b64, "=") >= 0 || find(sig_b64, "=") >= 0 { return false; }

    var hdr_json: u8[>..] = [];
    if !base64url_decode(hdr_b64, hdr_json) { return false; }
    var alg_ok = false;
    var alg_seen = false;
    var hdr_bad = false;
    var hr = json::reader(hdr_json[..]);
    var scratch: u8[>..] = [];
    json::each_member(hr) { key =>
        if find(key, "\\") >= 0 || key == "crit" {
            hdr_bad = true;
            json::skip(hr);
        } else if key == "alg" {
            if alg_seen { hdr_bad = true; }
            alg_seen = true;
            let v = json::read_string(hr, scratch);
            alg_ok = (v == "EdDSA");
        } else {
            json::skip(hr);
        }
    }
    if !json::finish(hr) || hdr_bad || !alg_ok { return false; }

    var sig_raw: u8[>..] = [];
    if !base64url_decode(sig_b64, sig_raw) || sig_raw.len != 64 { return false; }
    let signing_input = token[..d1 + 1 + d2];
    if !ed25519::verify(pub32, signing_input, sig_raw[..]) { return false; }

    let pay_start = payload_out.len;
    if !base64url_decode(pay_b64, payload_out) {
        payload_out.resize(pay_start);
        return false;
    }
    if !jwt_verify_asym_claims(payload_out[pay_start..], now_sec, expected_iss, expected_aud, leeway_sec) {
        payload_out.resize(pay_start);
        return false;
    }
    return true;
}

struct JwksKeyEntry {
    kid: u8[..63] = "",
    alg: i32 = 1,
    pub65: u8[65] = [0; 65],
    pub32: u8[32] = [0; 32],
    revoked: bool = false,
    active: bool = false,
}

struct JwksKeyRing {
    keys: JwksKeyEntry[16] = [JwksKeyEntry { .. }; 16],
    count: i64 = 0,
    version: i64 = 0,
    fetched_at_ms: i64 = 0,
    ttl_ms: i64 = 0,
}

checkfree fn jwks_is_fresh(ring: const JwksKeyRing&, now_ms: i64) -> bool {
    if ring.ttl_ms <= 0 { return true; }
    if ring.version <= 0 || now_ms < ring.fetched_at_ms { return false; }
    return (now_ms - ring.fetched_at_ms) < ring.ttl_ms;
}

fn jwks_add_es256(ring: JwksKeyRing&, kid: const u8[:], pub65: const u8[:]) -> bool {
    if kid.len == 0 || kid.len > 63 || pub65.len != 65 || pub65[0] != 0x04 { return false; }
    for i in ring.count {
        if ring.keys[i].kid[..] == kid {
            // Sticky revocation tombstone: never resurrect a revoked kid!
            if ring.keys[i].revoked { return false; }
            ring.keys[i].alg = JWKS_ALG_ES256;
            for j in 65 { ring.keys[i].pub65[j] = pub65[j]; }
            ring.keys[i].active = true;
            return true;
        }
    }
    if ring.count >= 16 { return false; }
    let idx = ring.count;
    ring.keys[idx].kid = kboot_ddd::clip(kid, 63);
    ring.keys[idx].alg = JWKS_ALG_ES256;
    for j in 65 { ring.keys[idx].pub65[j] = pub65[j]; }
    ring.keys[idx].revoked = false;
    ring.keys[idx].active = true;
    ring.count += 1;
    return true;
}

fn jwks_add_ed25519(ring: JwksKeyRing&, kid: const u8[:], pub32: const u8[:]) -> bool {
    if kid.len == 0 || kid.len > 63 || pub32.len != 32 { return false; }
    for i in ring.count {
        if ring.keys[i].kid[..] == kid {
            // Sticky revocation tombstone: never resurrect a revoked kid!
            if ring.keys[i].revoked { return false; }
            ring.keys[i].alg = JWKS_ALG_EDDSA;
            for j in 32 { ring.keys[i].pub32[j] = pub32[j]; }
            ring.keys[i].active = true;
            return true;
        }
    }
    if ring.count >= 16 { return false; }
    let idx = ring.count;
    ring.keys[idx].kid = kboot_ddd::clip(kid, 63);
    ring.keys[idx].alg = JWKS_ALG_EDDSA;
    for j in 32 { ring.keys[idx].pub32[j] = pub32[j]; }
    ring.keys[idx].revoked = false;
    ring.keys[idx].active = true;
    ring.count += 1;
    return true;
}

fn jwks_revoke(ring: JwksKeyRing&, kid: const u8[:]) -> bool {
    for i in ring.count {
        if ring.keys[i].kid[..] == kid {
            ring.keys[i].revoked = true;
            ring.keys[i].active = false;
            return true;
        }
    }
    return false;
}

// Export active non-revoked ES256 & Ed25519 keys as RFC 7517 / RFC 8037 `/.well-known/jwks.json`.
fn jwks_export_json(ring: const JwksKeyRing&, out: u8[>..]&) {
    out.append("{\"keys\":[");
    var emitted: i64 = 0;
    for i in ring.count {
        if !ring.keys[i].active || ring.keys[i].revoked { continue; }
        if emitted > 0 { out.push(','); }
        if ring.keys[i].alg == JWKS_ALG_EDDSA {
            var xb64: u8[>..] = [];
            base64url_encode(ring.keys[i].pub32[..], xb64);
            out.append("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"use\":\"sig\",\"kid\":");
            json::format_string(out, ring.keys[i].kid[..]);
            out.append(",\"x\":"); json::format_string(out, xb64[..]);
            out.push('}');
        } else {
            var xb64: u8[>..] = [];
            var yb64: u8[>..] = [];
            base64url_encode(ring.keys[i].pub65[1..33], xb64);
            base64url_encode(ring.keys[i].pub65[33..65], yb64);
            out.append("{\"kty\":\"EC\",\"crv\":\"P-256\",\"alg\":\"ES256\",\"use\":\"sig\",\"kid\":");
            json::format_string(out, ring.keys[i].kid[..]);
            out.append(",\"x\":"); json::format_string(out, xb64[..]);
            out.append(",\"y\":"); json::format_string(out, yb64[..]);
            out.push('}');
        }
        emitted += 1;
    }
    out.append("]}");
}

// Parse RFC 7517 / RFC 8037 JWKS JSON and load valid EC P-256 & OKP Ed25519 public keys into `ring`.
// Sticky-revoked keys are strictly ignored so stale snapshots can never resurrect revoked credentials.
fn jwks_load_json(ring: JwksKeyRing&, jwks_json: const u8[:]) -> i64 {
    var r = json::reader(jwks_json);
    var loaded: i64 = 0;
    var sbuf: u8[>..] = [];
    json::each_member(r) { top_k =>
        if top_k == "keys" && json::peek(r) == '[' {
            json::each_element(r) {
                var kty: u8[..15] = "";
                var crv: u8[..15] = "";
                var kid: u8[..63] = "";
                var xb64: u8[..95] = "";
                var yb64: u8[..95] = "";
                json::each_member(r) { mk =>
                    if mk == "kty" { kty = kboot_ddd::clip(json::read_string(r, sbuf), 15); }
                    else if mk == "crv" { crv = kboot_ddd::clip(json::read_string(r, sbuf), 15); }
                    else if mk == "kid" { kid = kboot_ddd::clip(json::read_string(r, sbuf), 63); }
                    else if mk == "x" { xb64 = kboot_ddd::clip(json::read_string(r, sbuf), 95); }
                    else if mk == "y" { yb64 = kboot_ddd::clip(json::read_string(r, sbuf), 95); }
                    else { json::skip(r); }
                }
                if kty[..] == "OKP" && crv[..] == "Ed25519" && kid.len > 0 && xb64.len > 0 {
                    var xraw: u8[>..] = [];
                    if base64url_decode(xb64[..], xraw) && xraw.len == 32 {
                        if jwks_add_ed25519(ring, kid[..], xraw[..]) {
                            loaded += 1;
                        }
                    }
                } else if kty[..] == "EC" && crv[..] == "P-256" && kid.len > 0 && xb64.len > 0 && yb64.len > 0 {
                    var xraw: u8[>..] = [];
                    var yraw: u8[>..] = [];
                    if base64url_decode(xb64[..], xraw) && base64url_decode(yb64[..], yraw) &&
                       xraw.len == 32 && yraw.len == 32 {
                        var pub65: u8[65] = [0; 65];
                        pub65[0] = 0x04;
                        for j in 32 {
                            pub65[1 + j] = xraw[j];
                            pub65[33 + j] = yraw[j];
                        }
                        if jwks_add_es256(ring, kid[..], pub65[..]) {
                            loaded += 1;
                        }
                    }
                }
            }
        } else {
            json::skip(r);
        }
    }
    if !json::finish(r) { return 0; }
    if loaded > 0 { ring.version += 1; }
    return loaded;
}

// Refresh `ring` from a JWKS snapshot with monotonic timestamp & TTL freshness tracking.
fn jwks_refresh_json(ring: JwksKeyRing&, jwks_json: const u8[:], now_ms: i64, ttl_ms: i64) -> i64 {
    if now_ms < ring.fetched_at_ms || ttl_ms <= 0 { return 0; }
    let n = jwks_load_json(ring, jwks_json);
    if n > 0 {
        ring.fetched_at_ms = now_ms;
        ring.ttl_ms = ttl_ms;
    }
    return n;
}

// Unified multi-algorithm OIDC JWKS verifier (`ES256` + `EdDSA`) with TTL freshness,
// sticky revocation enforcement, and strict per-key `alg` pinning (prevents alg confusion).
fn jwt_verify_jwks(token: const u8[:], ring: const JwksKeyRing&, now_sec: i64,
                   expected_iss: const u8[:], expected_aud: const u8[:],
                   leeway_sec: i64, payload_out: u8[>..]&) -> bool {
    if now_sec <= 0 { return false; }
    if ring.ttl_ms > 0 && !jwks_is_fresh(ring, now_sec * 1000) { return false; }
    let d1 = find(token, ".");
    if d1 <= 0 { return false; }
    var hdr_json: u8[>..] = [];
    if !base64url_decode(token[..d1], hdr_json) { return false; }
    var kid: u8[..63] = "";
    var hr = json::reader(hdr_json[..]);
    var sbuf: u8[>..] = [];
    json::each_member(hr) { k =>
        if k == "kid" { kid = kboot_ddd::clip(json::read_string(hr, sbuf), 63); }
        else { json::skip(hr); }
    }
    if !json::finish(hr) || kid.len == 0 { return false; }
    for i in ring.count {
        if ring.keys[i].active && !ring.keys[i].revoked && ring.keys[i].kid[..] == kid[..] {
            if ring.keys[i].alg == JWKS_ALG_EDDSA {
                return jwt_verify_eddsa(token, ring.keys[i].pub32[..], now_sec,
                    expected_iss, expected_aud, leeway_sec, payload_out);
            }
            return jwt_verify_es256(token, ring.keys[i].pub65[..], now_sec,
                expected_iss, expected_aud, leeway_sec, payload_out);
        }
    }
    return false;
}

fn jwt_verify_es256_jwks(token: const u8[:], ring: const JwksKeyRing&, now_sec: i64,
                         expected_iss: const u8[:], expected_aud: const u8[:],
                         leeway_sec: i64, payload_out: u8[>..]&) -> bool {
    return jwt_verify_jwks(token, ring, now_sec, expected_iss, expected_aud, leeway_sec, payload_out);
}

// Epoch-Fenced Kense OS Project Policy Gate (`KPolicy` compatible)
struct ProjectGrant {
    org_id: u8[..63] = "",
    project_id: u8[..63] = "",
    actor_id: u8[..63] = "",
    right: Right = Right.Read,
    revoked: bool = false,
}

struct ProjectPolicyGate {
    policy_epoch: i64 = 1,
    grants: ProjectGrant[64] = [ProjectGrant { .. }; 64],
    count: i64 = 0,
}

fn right_rank(r: Right) -> i32 {
    if r == Right.Admin { return 4; }
    if r == Right.Share { return 3; }
    if r == Right.Act { return 2; }
    return 1;
}

fn policy_gate_grant(gate: ProjectPolicyGate&, org_id: const u8[:], project_id: const u8[:],
                     actor_id: const u8[:], right: Right) -> bool {
    if !kboot_ddd::tenant_id_valid(org_id) || !kboot_ddd::tenant_id_valid(project_id) ||
       !kboot_ddd::tenant_id_valid(actor_id) { return false; }
    for i in gate.count {
        if gate.grants[i].org_id[..] == org_id &&
           gate.grants[i].project_id[..] == project_id &&
           gate.grants[i].actor_id[..] == actor_id {
            gate.grants[i].right = right;
            gate.grants[i].revoked = false;
            return true;
        }
    }
    if gate.count >= 64 { return false; }
    gate.grants[gate.count] = ProjectGrant {
        org_id: kboot_ddd::clip(org_id, 63),
        project_id: kboot_ddd::clip(project_id, 63),
        actor_id: kboot_ddd::clip(actor_id, 63),
        right: right,
        revoked: false,
    };
    gate.count += 1;
    return true;
}

// Revoke an actor's access to (org_id, project_id) and immediately bump policy_epoch to invalidate stale sessions.
fn policy_gate_revoke(gate: ProjectPolicyGate&, org_id: const u8[:], project_id: const u8[:],
                      actor_id: const u8[:]) -> i64 {
    var revoked_n: i64 = 0;
    for i in gate.count {
        if gate.grants[i].org_id[..] == org_id &&
           gate.grants[i].project_id[..] == project_id &&
           gate.grants[i].actor_id[..] == actor_id &&
           !gate.grants[i].revoked {
            gate.grants[i].revoked = true;
            revoked_n += 1;
        }
    }
    if revoked_n > 0 { gate.policy_epoch += 1; }
    return revoked_n;
}

// Fail-closed per-request project authorization check (enforces org/project boundary, revocation, and policy_epoch).
fn policy_gate_authorize(gate: const ProjectPolicyGate&, scope: const kboot_ddd::ProjectScope&,
                         required: Right) -> kboot_ddd::DomainError {
    let ve = kboot_ddd::project_scope_validate(scope);
    if kboot_ddd::is_err(ve) { return ve; }
    if scope.actor_id.len == 0 {
        return kboot_ddd::err_unauthorized("missing authenticated actor_id");
    }
    let ep_err = kboot_ddd::tenant_epoch_check(gate.policy_epoch, scope.policy_epoch);
    if kboot_ddd::is_err(ep_err) { return ep_err; }
    let need = right_rank(required);
    for i in gate.count {
        if !gate.grants[i].revoked &&
           gate.grants[i].org_id[..] == scope.org_id[..] &&
           gate.grants[i].project_id[..] == scope.project_id[..] &&
           gate.grants[i].actor_id[..] == scope.actor_id[..] &&
           right_rank(gate.grants[i].right) >= need {
            return kboot_ddd::ok_err();
        }
    }
    return kboot_ddd::err_forbidden("actor lacks required right in target org/project");
}

// ---------------------------------------------------------------------------
// P2: KVault OPS-01 Zero-Restart Dual-Key Service Credential Rotation Ring
// (Formally verified by specs/tla/ServiceCredentialRotation.tla)
// ---------------------------------------------------------------------------

const CRED_ROT_OK:              i32 = 1;
const CRED_ROT_CAS_CONFLICT:    i32 = 2;
const CRED_ROT_GRACE_TRUNCATED: i32 = 3;
const CRED_ROT_KEY_REUSED:      i32 = 4;
const CRED_ROT_INVALID:         i32 = 5;

struct ServiceCredentialRing {
    service_name: u8[..63] = "",
    version: i64 = 0,
    min_grace_ms: i64 = 30000,
    active_kid: u8[..63] = "",
    active_secret: u8[..127] = "",
    prev_kid: u8[..63] = "",
    prev_secret: u8[..127] = "",
    has_prev: bool = false,
    grace_until_ms: i64 = 0,
    retired_hashes: u8[..64][16] = [""; 16],
    retired_count: i32 = 0,
}

fn cred_ring_record_hash(ring: ServiceCredentialRing&, secret: const u8[:]) {
    var h: u8[>..] = [];
    sha256_hex(secret, h);
    let slot = ring.retired_count % 16;
    ring.retired_hashes[slot] = kboot_ddd::clip(h[..], 64);
    if ring.retired_count < 16 { ring.retired_count += 1; }
}

fn cred_ring_is_reused(ring: const ServiceCredentialRing&, secret: const u8[:]) -> bool {
    if ring.active_secret.len > 0 && ct_eq(ring.active_secret[..], secret) { return true; }
    if ring.has_prev && ct_eq(ring.prev_secret[..], secret) { return true; }
    var h: u8[>..] = [];
    sha256_hex(secret, h);
    for i in ring.retired_count {
        if ct_eq(ring.retired_hashes[i][..], h[..]) { return true; }
    }
    return false;
}

fn cred_ring_init(service_name: const u8[:], kid: const u8[:], secret: const u8[:],
                  min_grace_ms: i64 = 30000) -> ServiceCredentialRing {
    var ring = ServiceCredentialRing {
        service_name: kboot_ddd::clip(service_name, 63),
        version: 1,
        min_grace_ms: if min_grace_ms > 0 { min_grace_ms } else { 30000 },
        active_kid: kboot_ddd::clip(kid, 63),
        active_secret: kboot_ddd::clip(secret, 127),
        ..
    };
    cred_ring_record_hash(ring, secret);
    return ring;
}

// CAS-fenced dual-key rotation: forbids concurrent conflict, grace-window truncation, and historical key reuse.
fn cred_ring_rotate(ring: ServiceCredentialRing&, expected_version: i64,
                    new_kid: const u8[:], new_secret: const u8[:],
                    grace_ms: i64, now_ms: i64) -> i32 {
    if new_kid.len == 0 || new_secret.len < 8 || ring.version <= 0 {
        return CRED_ROT_INVALID;
    }
    if ring.version != expected_version {
        return CRED_ROT_CAS_CONFLICT;
    }
    if grace_ms < ring.min_grace_ms {
        return CRED_ROT_GRACE_TRUNCATED;
    }
    let proposed_until = now_ms + grace_ms;
    // Never truncate an active grace window from a prior rotation!
    if ring.has_prev && now_ms < ring.grace_until_ms && proposed_until < ring.grace_until_ms {
        return CRED_ROT_GRACE_TRUNCATED;
    }
    if cred_ring_is_reused(ring, new_secret) {
        return CRED_ROT_KEY_REUSED;
    }
    ring.prev_kid = ring.active_kid;
    ring.prev_secret = ring.active_secret;
    ring.has_prev = true;
    ring.grace_until_ms = proposed_until;
    ring.active_kid = kboot_ddd::clip(new_kid, 63);
    ring.active_secret = kboot_ddd::clip(new_secret, 127);
    ring.version += 1;
    cred_ring_record_hash(ring, new_secret);
    return CRED_ROT_OK;
}

// Verify a presented service secret in constant time: active key always accepted; previous key accepted
// strictly while `now_ms < grace_until_ms` and rejected immediately once the grace window expires.
fn cred_ring_verify(ring: const ServiceCredentialRing&, presented_secret: const u8[:],
                    now_ms: i64, matched_kid_out: u8[>..]&) -> bool {
    matched_kid_out.clear();
    if ring.version <= 0 || presented_secret.len == 0 { return false; }
    if ring.active_secret.len > 0 && ct_eq(ring.active_secret[..], presented_secret) {
        matched_kid_out.append(ring.active_kid[..]);
        return true;
    }
    if ring.has_prev && now_ms < ring.grace_until_ms && ct_eq(ring.prev_secret[..], presented_secret) {
        matched_kid_out.append(ring.prev_kid[..]);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// RFC 9106 Argon2id PHC Password Hashing & Zero-Downtime Auto-Upgrade Verifier
// ---------------------------------------------------------------------------

// Hash a password using Pure-K RFC 9106 Argon2id PHC format (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`).
// OWASP default: 19 MiB (`mem_kib = 19456`), `iterations = 2`, `parallelism = 1`.
fn password_hash_argon2id(password: const u8[:], out: u8[>..]&, mem_kib: u32 = 19456,
                          iterations: u32 = 2, parallelism: u32 = 1) -> bool {
    out.clear();
    if password.len == 0 || mem_kib < 64 || iterations < 1 || parallelism < 1 { return false; }
    var salt: u8[16] = [0; 16];
    fill_secure_random(salt[..]);
    let params = argon2::Params {
        variant: argon2::TYPE_ID,
        mem_kib: mem_kib,
        iterations: iterations,
        parallelism: parallelism,
        tag_len: 32,
    };
    return argon2::encode_phc(password, salt[..], params, out);
}

// Verify a password against an RFC 9106 Argon2 PHC string in constant time.
fn password_verify_argon2id(password: const u8[:], phc: const u8[:]) -> bool {
    if password.len == 0 || phc.len < 20 { return false; }
    return argon2::verify_phc(password, phc);
}

// Unified delegating password verifier: supports both Argon2id PHC (`$argon2id$...`) and legacy
// PBKDF2-SHA256 (`pbkdf2_sha256$...`), failing closed on any unknown hash format.
fn password_verify_auto(password: const u8[:], stored: const u8[:]) -> bool {
    if starts_with(stored, "$argon2") {
        return password_verify_argon2id(password, stored);
    }
    if starts_with(stored, "pbkdf2_sha256$") {
        return password_verify(password, stored);
    }
    return false;
}

// Returns true when `stored` uses a legacy scheme (e.g. PBKDF2) and should be transparently
// upgraded to Argon2id on successful login.
fn password_needs_rehash(stored: const u8[:]) -> bool {
    return !starts_with(stored, "$argon2id$v=19$");
}

// ---------------------------------------------------------------------------
// RFC 6238 TOTP MFA, Replay-Fenced Step Verification & Single-Use Recovery Codes
// Formally verified by specs/tla/TotpReplayGuard.tla
// ---------------------------------------------------------------------------

// Generate a cryptographically random TOTP shared secret (default 20 bytes / 160-bit RFC 4226)
// and emit both raw bytes and unpadded RFC 4648 Base32 encoding.
fn totp_generate_secret(out_raw: u8[>..]&, out_b32: u8[>..]&, num_bytes: i64 = 20) -> bool {
    out_raw.clear();
    out_b32.clear();
    if num_bytes < 16 || num_bytes > 64 { return false; }
    for _ in num_bytes { out_raw.push(0); }
    fill_secure_random(out_raw[..]);
    base32::encode_nopad(out_raw[..], out_b32);
    return out_b32.len > 0;
}

// Build an `otpauth://totp/<issuer>:<account>?secret=...` URI for authenticator apps.
fn totp_provisioning_uri(issuer: const u8[:], account: const u8[:], secret_raw: const u8[:],
                         out_uri: u8[>..]&, digits: i32 = 6, period: i64 = 30) -> bool {
    out_uri.clear();
    if issuer.len == 0 || account.len == 0 || secret_raw.len < 16 || digits < 6 || digits > 10 || period <= 0 {
        return false;
    }
    otp::format_otpauth_uri(issuer, account, secret_raw, digits, period, otp::ALGO_SHA1, out_uri);
    return out_uri.len > 0;
}

// Compute the formatted RFC 6238 TOTP code for `unix_sec`.
fn totp_code(secret_raw: const u8[:], unix_sec: i64, out_code: u8[>..]&,
             digits: i32 = 6, period: i64 = 30) -> bool {
    out_code.clear();
    if secret_raw.len == 0 || unix_sec < 0 || digits < 6 || digits > 10 || period <= 0 { return false; }
    let c = otp::totp(secret_raw, unix_sec, period, digits, otp::ALGO_SHA1);
    if c < 0 { return false; }
    otp::format_code(c, digits, out_code);
    return out_code.len == digits;
}

// Constant-time RFC 6238 TOTP verification with strict monotonic step-window replay fencing.
// Rejects any code whose matching time-step `s <= last_used_step` (eliminates same-window replay
// attacks) and advances `last_used_step = s` atomically upon acceptance.
fn totp_verify_fenced(secret_raw: const u8[:], code: const u8[:], unix_sec: i64,
                      last_used_step: i64&, skew: i64 = 1,
                      digits: i32 = 6, period: i64 = 30) -> bool {
    if secret_raw.len == 0 || period <= 0 || unix_sec < 0 || digits < 6 || digits > 10 || skew < 0 || skew > 5 {
        return false;
    }
    if code.len != digits { return false; }
    let base_step = unix_sec / period;
    var matched_step: i64 = -1;
    var delta = -skew;
    while delta <= skew {
        let s = base_step + delta;
        if s >= 0 && s > last_used_step {
            let expected = otp::hotp(secret_raw, s as u64, digits, otp::ALGO_SHA1);
            if expected >= 0 {
                var exp_buf: u8[>..] = [];
                otp::format_code(expected, digits, exp_buf);
                if ct_eq(exp_buf[..], code) && matched_step < 0 {
                    matched_step = s;
                }
            }
        }
        delta += 1;
    }
    if matched_step > last_used_step {
        last_used_step = matched_step;
        return true;
    }
    return false;
}

// Generate `count` (1..16) single-use MFA recovery codes (`XXXX-XXXX` Base32-safe alphabet)
// and emit their SHA-256 hex digests for safe database storage (plaintext shown once only).
fn recovery_codes_generate(count: i32, plain_out: u8[..15][>..<]&, hashes_out: u8[..64][>..<]&) -> bool {
    plain_out.clear();
    hashes_out.clear();
    if count < 1 || count > 16 { return false; }
    let alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32-char unambiguous Crockford-like alphabet
    for _ in count {
        var rnd: u8[8] = [0; 8];
        fill_secure_random(rnd[..]);
        var code_buf: u8[>..] = [];
        for j in 8 {
            if j == 4 { code_buf.push('-'); }
            code_buf.push(alpha[(rnd[j] & 31) as i64]);
        }
        var h_hex: u8[>..] = [];
        sha256_hex(code_buf[..], h_hex);
        plain_out.push(kboot_ddd::clip(code_buf[..], 15));
        hashes_out.push(kboot_ddd::clip(h_hex[..], 64));
    }
    return plain_out.len == count && hashes_out.len == count;
}

// Verify and consume a single-use recovery code in constant time against stored SHA-256 hashes.
// Marks the matched slot bit in `used_mask` so no code can ever be redeemed twice.
fn recovery_code_consume(code: const u8[:], hashes: const u8[..64][>..<]&, used_mask: u64&) -> bool {
    if code.len == 0 || hashes.len == 0 || hashes.len > 64 { return false; }
    var cand_hex: u8[>..] = [];
    sha256_hex(code, cand_hex);
    var matched_idx: i64 = -1;
    for i in hashes.len {
        let bit: u64 = (1 as u64) << (i as u64);
        let unused = (used_mask & bit) == 0;
        let eq = ct_eq(cand_hex[..], hashes[i][..]);
        if unused && eq && matched_idx < 0 {
            matched_idx = i;
        }
    }
    if matched_idx >= 0 {
        used_mask |= (1 as u64) << (matched_idx as u64);
        return true;
    }
    return false;
}
