/* Hardware-accelerated SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256 & HS256 JWT kernel for kboot_auth.
 * - Uses ARMv8-A SHA2 Cryptographic Extensions (vsha256hq_u32 / vsha256h2q_u32 / vsha256su0q_u32 / vsha256su1q_u32)
 *   on Apple Silicon / AArch64 when available.
 * - Portable constant-time C fallback on architectures without SHA2 hardware instructions.
 * - Zero heap allocation on all hot paths; 100% FIPS 180-4 & RFC 2104 / RFC 2898 / RFC 7519 compliant.
 */
#include "klang.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(_MSC_VER) && !defined(__clang__)
#define KBOOT_ALIGN64 __declspec(align(64))
#define KBOOT_TLS __declspec(thread)
#else
#define KBOOT_ALIGN64 __attribute__((aligned(64)))
#define KBOOT_TLS _Thread_local
#endif

#if defined(__aarch64__) && (defined(__ARM_FEATURE_SHA2) || defined(__ARM_FEATURE_CRYPTO))
#include <arm_neon.h>
#define KBOOT_HAS_ARM_SHA2 1
#define KBOOT_HAS_X86_SHANI 0
#elif (defined(__x86_64__) || defined(_M_X64)) && defined(__SHA__) && defined(__SSSE3__)
#include <immintrin.h>
#define KBOOT_HAS_ARM_SHA2 0
#define KBOOT_HAS_X86_SHANI 1
#else
#define KBOOT_HAS_ARM_SHA2 0
#define KBOOT_HAS_X86_SHANI 0
#endif

typedef struct {
    const uint8_t *data;
    int64_t len;
} k_sl_u8;

static KBOOT_ALIGN64 const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static const uint32_t H256_INIT[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

#if KBOOT_HAS_ARM_SHA2

static inline uint32x4_t load_be_u32x4(const uint8_t *p) {
    return vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)));
}

static inline void sha256_compress_arm_regs(uint32x4_t *s0_io, uint32x4_t *s1_io,
                                            const uint8_t *blocks, size_t nblocks) {
    if (nblocks == 0) return;
    /* Hand-scheduled AArch64 SHA2 kernel: preloads ALL 16 K256 vectors once before loop (0 loads
     * per block inside hot loop), software-pipelines su0/su1 & next-block load+rev32+add behind R14-15. */
    register uint32x4_t s0 __asm__("v0") = *s0_io;
    register uint32x4_t s1 __asm__("v1") = *s1_io;
    const uint32_t *kp = K256;
    const uint8_t *blk = blocks;
    size_t n = nblocks;

    __asm__ volatile(
        "ldp q16, q17, [%[kp], #0]\n\t"
        "ldp q18, q19, [%[kp], #32]\n\t"
        "ldp q20, q21, [%[kp], #64]\n\t"
        "ldp q22, q23, [%[kp], #96]\n\t"
        "ldp q24, q25, [%[kp], #128]\n\t"
        "ldp q26, q27, [%[kp], #160]\n\t"

        "ld1 { v4.16b, v5.16b, v6.16b, v7.16b }, [%[blk]], #64\n\t"
        "subs %[n], %[n], #1\n\t"
        "rev32 v4.16b, v4.16b\n\t"
        "rev32 v5.16b, v5.16b\n\t"
        "rev32 v6.16b, v6.16b\n\t"
        "rev32 v7.16b, v7.16b\n\t"

        ".p2align 5\n\t"
        "1:\n\t"
        "mov v2.16b, v0.16b\n\t"
        "mov v3.16b, v1.16b\n\t"

        /* Rounds 0..3: zero K256 loads + interleaved su0 / h / h2 / su1 */
        "add v29.4s, v4.4s, v16.4s\n\t"
        "sha256su0 v4.4s, v5.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v29.4s\n\t"
        "sha256h2 q1, q28, v29.4s\n\t"
        "sha256su1 v4.4s, v6.4s, v7.4s\n\t"

        "add v30.4s, v5.4s, v17.4s\n\t"
        "sha256su0 v5.4s, v6.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v30.4s\n\t"
        "sha256h2 q1, q28, v30.4s\n\t"
        "sha256su1 v5.4s, v7.4s, v4.4s\n\t"

        "add v29.4s, v6.4s, v18.4s\n\t"
        "sha256su0 v6.4s, v7.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v29.4s\n\t"
        "sha256h2 q1, q28, v29.4s\n\t"
        "sha256su1 v6.4s, v4.4s, v5.4s\n\t"

        "add v30.4s, v7.4s, v19.4s\n\t"
        "sha256su0 v7.4s, v4.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v30.4s\n\t"
        "sha256h2 q1, q28, v30.4s\n\t"
        "sha256su1 v7.4s, v5.4s, v6.4s\n\t"

        /* Rounds 4..7 */
        "add v29.4s, v4.4s, v20.4s\n\t"
        "sha256su0 v4.4s, v5.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v29.4s\n\t"
        "sha256h2 q1, q28, v29.4s\n\t"
        "sha256su1 v4.4s, v6.4s, v7.4s\n\t"

        "add v30.4s, v5.4s, v21.4s\n\t"
        "sha256su0 v5.4s, v6.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v30.4s\n\t"
        "sha256h2 q1, q28, v30.4s\n\t"
        "sha256su1 v5.4s, v7.4s, v4.4s\n\t"

        "add v29.4s, v6.4s, v22.4s\n\t"
        "sha256su0 v6.4s, v7.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v29.4s\n\t"
        "sha256h2 q1, q28, v29.4s\n\t"
        "sha256su1 v6.4s, v4.4s, v5.4s\n\t"

        "add v30.4s, v7.4s, v23.4s\n\t"
        "sha256su0 v7.4s, v4.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v30.4s\n\t"
        "sha256h2 q1, q28, v30.4s\n\t"
        "sha256su1 v7.4s, v5.4s, v6.4s\n\t"

        /* Rounds 8..11 */
        "add v29.4s, v4.4s, v24.4s\n\t"
        "sha256su0 v4.4s, v5.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v29.4s\n\t"
        "sha256h2 q1, q28, v29.4s\n\t"
        "sha256su1 v4.4s, v6.4s, v7.4s\n\t"

        "add v30.4s, v5.4s, v25.4s\n\t"
        "sha256su0 v5.4s, v6.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v30.4s\n\t"
        "sha256h2 q1, q28, v30.4s\n\t"
        "sha256su1 v5.4s, v7.4s, v4.4s\n\t"

        "add v29.4s, v6.4s, v26.4s\n\t"
        "sha256su0 v6.4s, v7.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v29.4s\n\t"
        "sha256h2 q1, q28, v29.4s\n\t"
        "sha256su1 v6.4s, v4.4s, v5.4s\n\t"

        "add v30.4s, v7.4s, v27.4s\n\t"
        "sha256su0 v7.4s, v4.4s\n\t"
        "ldp q29, q31, [%[kp], #192]\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v30.4s\n\t"
        "sha256h2 q1, q28, v30.4s\n\t"
        "sha256su1 v7.4s, v5.4s, v6.4s\n\t"

        /* Rounds 12..15: K[48..63] preloaded behind R11/R13 (zero L1 load-to-use stall, zero v8..v15 clobbers!) */
        "add v29.4s, v4.4s, v29.4s\n\t"
        "add v30.4s, v5.4s, v31.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v29.4s\n\t"
        "sha256h2 q1, q28, v29.4s\n\t"

        "ldp q29, q31, [%[kp], #224]\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v30.4s\n\t"
        "sha256h2 q1, q28, v30.4s\n\t"

        "add v29.4s, v6.4s, v29.4s\n\t"
        "add v30.4s, v7.4s, v31.4s\n\t"
        "cbz %[n], 2f\n\t"
        "ld1 { v4.16b, v5.16b, v6.16b, v7.16b }, [%[blk]], #64\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v29.4s\n\t"
        "sha256h2 q1, q28, v29.4s\n\t"
        "rev32 v4.16b, v4.16b\n\t"
        "rev32 v5.16b, v5.16b\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v30.4s\n\t"
        "sha256h2 q1, q28, v30.4s\n\t"
        "rev32 v6.16b, v6.16b\n\t"
        "rev32 v7.16b, v7.16b\n\t"
        "add v0.4s, v0.4s, v2.4s\n\t"
        "add v1.4s, v1.4s, v3.4s\n\t"
        "subs %[n], %[n], #1\n\t"
        "b 1b\n\t"

        "2:\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v29.4s\n\t"
        "sha256h2 q1, q28, v29.4s\n\t"
        "mov v28.16b, v0.16b\n\t"
        "sha256h q0, q1, v30.4s\n\t"
        "sha256h2 q1, q28, v30.4s\n\t"
        "add v0.4s, v0.4s, v2.4s\n\t"
        "add v1.4s, v1.4s, v3.4s\n\t"
        : "+w"(s0), "+w"(s1), [blk] "+r"(blk), [n] "+r"(n)
        : [kp] "r"(kp)
        : "v2", "v3", "v4", "v5", "v6", "v7",
          "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
          "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
          "cc", "memory"
    );

    *s0_io = s0;
    *s1_io = s1;
}

static inline void sha256_compress_one_from_u32x4(uint32x4_t *s0_io, uint32x4_t *s1_io,
                                                  uint32x4_t m0, uint32x4_t m1,
                                                  uint32x4_t m2, uint32x4_t m3) {
    uint32x4_t s0 = *s0_io;
    uint32x4_t s1 = *s1_io;
    uint32x4_t abcd = s0;
    uint32x4_t efgh = s1;
    uint32x4_t tmp;
    const uint32_t *kp = K256;

    uint32x4_t t0 = vaddq_u32(m0, vld1q_u32(kp + 0));
    uint32x4_t t1 = vaddq_u32(m1, vld1q_u32(kp + 4));
    uint32x4_t t2, t3;

#define H1_ROUND(tv) do { \
    tmp = abcd; \
    abcd = vsha256hq_u32(abcd, efgh, (tv)); \
    efgh = vsha256h2q_u32(efgh, tmp, (tv)); \
} while (0)

    H1_ROUND(t0); m0 = vsha256su0q_u32(m0, m1); t2 = vaddq_u32(m2, vld1q_u32(kp + 8));
    H1_ROUND(t1); m0 = vsha256su1q_u32(m0, m2, m3); m1 = vsha256su0q_u32(m1, m2); t3 = vaddq_u32(m3, vld1q_u32(kp + 12));
    H1_ROUND(t2); m1 = vsha256su1q_u32(m1, m3, m0); m2 = vsha256su0q_u32(m2, m3); t0 = vaddq_u32(m0, vld1q_u32(kp + 16));
    H1_ROUND(t3); m2 = vsha256su1q_u32(m2, m0, m1); m3 = vsha256su0q_u32(m3, m0); t1 = vaddq_u32(m1, vld1q_u32(kp + 20));

    H1_ROUND(t0); m3 = vsha256su1q_u32(m3, m1, m2); m0 = vsha256su0q_u32(m0, m1); t2 = vaddq_u32(m2, vld1q_u32(kp + 24));
    H1_ROUND(t1); m0 = vsha256su1q_u32(m0, m2, m3); m1 = vsha256su0q_u32(m1, m2); t3 = vaddq_u32(m3, vld1q_u32(kp + 28));
    H1_ROUND(t2); m1 = vsha256su1q_u32(m1, m3, m0); m2 = vsha256su0q_u32(m2, m3); t0 = vaddq_u32(m0, vld1q_u32(kp + 32));
    H1_ROUND(t3); m2 = vsha256su1q_u32(m2, m0, m1); m3 = vsha256su0q_u32(m3, m0); t1 = vaddq_u32(m1, vld1q_u32(kp + 36));

    H1_ROUND(t0); m3 = vsha256su1q_u32(m3, m1, m2); m0 = vsha256su0q_u32(m0, m1); t2 = vaddq_u32(m2, vld1q_u32(kp + 40));
    H1_ROUND(t1); m0 = vsha256su1q_u32(m0, m2, m3); m1 = vsha256su0q_u32(m1, m2); t3 = vaddq_u32(m3, vld1q_u32(kp + 44));
    H1_ROUND(t2); m1 = vsha256su1q_u32(m1, m3, m0); m2 = vsha256su0q_u32(m2, m3); t0 = vaddq_u32(m0, vld1q_u32(kp + 48));
    H1_ROUND(t3); m2 = vsha256su1q_u32(m2, m0, m1); m3 = vsha256su0q_u32(m3, m0); t1 = vaddq_u32(m1, vld1q_u32(kp + 52));

    H1_ROUND(t0); m3 = vsha256su1q_u32(m3, m1, m2); t2 = vaddq_u32(m2, vld1q_u32(kp + 56));
    H1_ROUND(t1); t3 = vaddq_u32(m3, vld1q_u32(kp + 60));
    H1_ROUND(t2);
    H1_ROUND(t3);

#undef H1_ROUND
    *s0_io = vaddq_u32(s0, abcd);
    *s1_io = vaddq_u32(s1, efgh);
}

__attribute__((noinline))
static void sha256_finish_tail_pad(uint32x4_t *s0, uint32x4_t *s1, const uint8_t *data,
                                   size_t len, uint64_t total_bits) {
    uint64_t be_bits = __builtin_bswap64(total_bits);
    if (len < 56) {
        uint8_t pad[64] __attribute__((aligned(16)));
        memset(pad, 0, 64);
        memcpy(pad, data, len);
        pad[len] = 0x80;
        memcpy(pad + 56, &be_bits, 8);
        sha256_compress_one_from_u32x4(s0, s1,
            load_be_u32x4(pad), load_be_u32x4(pad + 16),
            load_be_u32x4(pad + 32), load_be_u32x4(pad + 48));
    } else {
        uint8_t pad[128] __attribute__((aligned(16)));
        memset(pad, 0, 128);
        memcpy(pad, data, len);
        pad[len] = 0x80;
        memcpy(pad + 120, &be_bits, 8);
        sha256_compress_arm_regs(s0, s1, pad, 2);
    }
}

static void sha256_raw_finish_from(uint32x4_t s0, uint32x4_t s1, uint64_t prefix_bytes,
                                   const uint8_t *data, size_t len, uint8_t out[32]) {
    size_t full = len >> 6;
    if (full > 0) {
        sha256_compress_arm_regs(&s0, &s1, data, full);
        data += full << 6;
        len &= 63;
    }
    uint64_t total_bits = (prefix_bytes + (full << 6) + len) * 8ULL;
    if (len == 0) {
        /* Fast zero-stack, zero-canary final padding block for block-aligned buffers (e.g. 4KB pages) */
        const uint32x4_t m0 = { 0x80000000u, 0u, 0u, 0u };
        const uint32x4_t m1 = vdupq_n_u32(0);
        const uint32x4_t m3 = { 0u, 0u, (uint32_t)(total_bits >> 32), (uint32_t)total_bits };
        sha256_compress_one_from_u32x4(&s0, &s1, m0, m1, m1, m3);
    } else {
        sha256_finish_tail_pad(&s0, &s1, data, len, total_bits);
    }
    vst1q_u8(out, vrev32q_u8(vreinterpretq_u8_u32(s0)));
    vst1q_u8(out + 16, vrev32q_u8(vreinterpretq_u8_u32(s1)));
}

static void sha256_raw(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32x4_t s0 = vld1q_u32(H256_INIT);
    uint32x4_t s1 = vld1q_u32(H256_INIT + 4);
    sha256_raw_finish_from(s0, s1, 0, data, len, out);
}

static void hmac_precompute_arm(const uint8_t *key, size_t klen,
                                uint32x4_t *in0, uint32x4_t *in1,
                                uint32x4_t *out0, uint32x4_t *out1) {
    /* 1-slot thread-local HMAC key midstate cache: avoids recomputing ipad/opad SHA256
     * when signing/verifying thousands of JWTs or webhooks with the same app secret. */
    static _Thread_local uint8_t cached_key[64];
    static _Thread_local size_t cached_klen = (size_t)-1;
    static _Thread_local uint32x4_t c_in0, c_in1, c_out0, c_out1;

    if (klen <= 64 && klen == cached_klen && (klen == 0 || memcmp(cached_key, key, klen) == 0)) {
        *in0 = c_in0; *in1 = c_in1; *out0 = c_out0; *out1 = c_out1;
        return;
    }

    uint8_t kb[64];
    memset(kb, 0, 64);
    if (klen > 64) {
        sha256_raw(key, klen, kb);
    } else if (klen > 0) {
        memcpy(kb, key, klen);
    }
    uint8_t pad[64];
    for (int i = 0; i < 64; i++) pad[i] = kb[i] ^ 0x36u;
    *in0 = vld1q_u32(H256_INIT);
    *in1 = vld1q_u32(H256_INIT + 4);
    sha256_compress_arm_regs(in0, in1, pad, 1);

    for (int i = 0; i < 64; i++) pad[i] = kb[i] ^ 0x5cu;
    *out0 = vld1q_u32(H256_INIT);
    *out1 = vld1q_u32(H256_INIT + 4);
    sha256_compress_arm_regs(out0, out1, pad, 1);

    if (klen <= 64) {
        if (klen > 0) memcpy(cached_key, key, klen);
        cached_klen = klen;
        c_in0 = *in0; c_in1 = *in1; c_out0 = *out0; c_out1 = *out1;
    }
}

static inline void hmac_sha256_raw_regs(const uint8_t *key, size_t klen,
                                        const uint8_t *msg, size_t mlen,
                                        uint32x4_t *o0_out, uint32x4_t *o1_out) {
    uint32x4_t in0, in1, out0, out1;
    hmac_precompute_arm(key, klen, &in0, &in1, &out0, &out1);
    size_t full = mlen >> 6;
    if (full > 0) {
        sha256_compress_arm_regs(&in0, &in1, msg, full);
        msg += full << 6;
        mlen &= 63;
    }
    uint64_t total_bits = (64ULL + (full << 6) + mlen) * 8ULL;
    uint64_t be_bits = __builtin_bswap64(total_bits);
    if (mlen < 56) {
        uint8_t pad[64] __attribute__((aligned(16)));
        memset(pad, 0, 64); /* constant 64B -> inline NEON stp, 0 libc call */
        if (mlen > 0) memcpy(pad, msg, mlen);
        pad[mlen] = 0x80;
        memcpy(pad + 56, &be_bits, 8);
        sha256_compress_one_from_u32x4(&in0, &in1,
            load_be_u32x4(pad), load_be_u32x4(pad + 16),
            load_be_u32x4(pad + 32), load_be_u32x4(pad + 48));
    } else {
        uint8_t pad[128] __attribute__((aligned(16)));
        memset(pad, 0, 128);
        if (mlen > 0) memcpy(pad, msg, mlen);
        pad[mlen] = 0x80;
        memcpy(pad + 120, &be_bits, 8);
        sha256_compress_arm_regs(&in0, &in1, pad, 2);
    }

    /* Outer HMAC directly in NEON registers (no inner_dig byte store/reload/padding!) */
    const uint32x4_t pad_m2 = { 0x80000000u, 0u, 0u, 0u };
    const uint32x4_t pad_m3 = { 0u, 0u, 0u, 768u };
    sha256_compress_one_from_u32x4(&out0, &out1, in0, in1, pad_m2, pad_m3);
    *o0_out = out0;
    *o1_out = out1;
}

static void hmac_sha256_raw(const uint8_t *key, size_t klen,
                            const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint32x4_t out0, out1;
    hmac_sha256_raw_regs(key, klen, msg, mlen, &out0, &out1);
    vst1q_u8(out, vrev32q_u8(vreinterpretq_u8_u32(out0)));
    vst1q_u8(out + 16, vrev32q_u8(vreinterpretq_u8_u32(out1)));
}

/* Ultra-fast PBKDF2-HMAC-SHA256 keeping inner/outer SHA-256 midstates & U/T completely in NEON registers! */
static void pbkdf2_sha256_raw(const uint8_t *pass, size_t plen,
                              const uint8_t *salt, size_t slen,
                              int64_t iterations, uint8_t out[32]) {
    uint32x4_t in0, in1, out0, out1;
    hmac_precompute_arm(pass, plen, &in0, &in1, &out0, &out1);

    uint8_t sbuf[256];
    if (slen + 4 <= sizeof(sbuf)) {
        if (slen > 0) memcpy(sbuf, salt, slen);
        sbuf[slen] = 0; sbuf[slen + 1] = 0; sbuf[slen + 2] = 0; sbuf[slen + 3] = 1;
        uint8_t inner_dig[32];
        sha256_raw_finish_from(in0, in1, 64, sbuf, slen + 4, inner_dig);
        sha256_raw_finish_from(out0, out1, 64, inner_dig, 32, out);
    } else {
        uint32x4_t s0 = in0, s1 = in1;
        size_t full = slen >> 6;
        if (full > 0) sha256_compress_arm_regs(&s0, &s1, salt, full);
        size_t rem = slen & 63;
        uint8_t tail[68];
        if (rem > 0) memcpy(tail, salt + (full << 6), rem);
        tail[rem] = 0; tail[rem + 1] = 0; tail[rem + 2] = 0; tail[rem + 3] = 1;
        uint8_t inner_dig[32];
        sha256_raw_finish_from(s0, s1, 64 + (full << 6), tail, rem + 4, inner_dig);
        sha256_raw_finish_from(out0, out1, 64, inner_dig, 32, out);
    }

    const uint32x4_t pad_m2 = { 0x80000000u, 0u, 0u, 0u };
    const uint32x4_t pad_m3 = { 0u, 0u, 0u, 768u };

    uint32x4_t u0 = load_be_u32x4(out);
    uint32x4_t u1 = load_be_u32x4(out + 16);
    uint32x4_t t0 = u0;
    uint32x4_t t1 = u1;

    for (int64_t iter = 1; iter < iterations; iter++) {
        uint32x4_t is0 = in0, is1 = in1;
        sha256_compress_one_from_u32x4(&is0, &is1, u0, u1, pad_m2, pad_m3);
        uint32x4_t os0 = out0, os1 = out1;
        sha256_compress_one_from_u32x4(&os0, &os1, is0, is1, pad_m2, pad_m3);
        u0 = os0;
        u1 = os1;
        t0 = veorq_u32(t0, u0);
        t1 = veorq_u32(t1, u1);
    }
    vst1q_u8(out, vrev32q_u8(vreinterpretq_u8_u32(t0)));
    vst1q_u8(out + 16, vrev32q_u8(vreinterpretq_u8_u32(t1)));
}

#elif KBOOT_HAS_X86_SHANI

/* Intel x86_64 SHA-NI hardware SHA-256 (Sapphire Rapids / Zen+):
 *   state0 = [A, B, E, F] (lane3=A, lane2=B, lane1=E, lane0=F)
 *   state1 = [C, D, G, H] (lane3=C, lane2=D, lane1=G, lane0=H)
 */
static inline void sha256_init_shani(__m128i *s0, __m128i *s1) {
    *s0 = _mm_set_epi32((int)H256_INIT[0], (int)H256_INIT[1], (int)H256_INIT[4], (int)H256_INIT[5]);
    *s1 = _mm_set_epi32((int)H256_INIT[2], (int)H256_INIT[3], (int)H256_INIT[6], (int)H256_INIT[7]);
}

static inline void sha256_compress_shani(__m128i *s0_io, __m128i *s1_io, const uint8_t *blocks, size_t nblocks) {
    const __m128i shuf = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    __m128i state0 = *s0_io;
    __m128i state1 = *s1_io;
    const uint32_t *kp = K256;

    for (size_t b = 0; b < nblocks; b++, blocks += 64) {
        __m128i abef_save = state0;
        __m128i cdgh_save = state1;

        __m128i msg0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blocks + 0)),  shuf);
        __m128i msg1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blocks + 16)), shuf);
        __m128i msg2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blocks + 32)), shuf);
        __m128i msg3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blocks + 48)), shuf);

        __m128i tmp;

#define SHANI_STEP(m_cur, m_prev1, m_next, k_off) do { \
    __m128i ms = _mm_add_epi32((m_cur), _mm_load_si128((const __m128i *)(kp + (k_off)))); \
    state1 = _mm_sha256rnds2_epu32(state1, state0, ms); \
    tmp = _mm_alignr_epi8((m_cur), (m_prev1), 4); \
    (m_next) = _mm_add_epi32((m_next), tmp); \
    (m_next) = _mm_sha256msg2_epu32((m_next), (m_cur)); \
    ms = _mm_shuffle_epi32(ms, 0x0E); \
    state0 = _mm_sha256rnds2_epu32(state0, state1, ms); \
    (m_prev1) = _mm_sha256msg1_epu32((m_prev1), (m_cur)); \
} while (0)

        /* Rounds 0..3 */
        {
            __m128i ms = _mm_add_epi32(msg0, _mm_load_si128((const __m128i *)(kp + 0)));
            state1 = _mm_sha256rnds2_epu32(state1, state0, ms);
            ms = _mm_shuffle_epi32(ms, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, ms);
        }
        /* Rounds 4..7 */
        {
            __m128i ms = _mm_add_epi32(msg1, _mm_load_si128((const __m128i *)(kp + 4)));
            state1 = _mm_sha256rnds2_epu32(state1, state0, ms);
            msg0 = _mm_sha256msg1_epu32(msg0, msg1);
            ms = _mm_shuffle_epi32(ms, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, ms);
        }
        /* Rounds 8..11 */
        {
            __m128i ms = _mm_add_epi32(msg2, _mm_load_si128((const __m128i *)(kp + 8)));
            state1 = _mm_sha256rnds2_epu32(state1, state0, ms);
            msg1 = _mm_sha256msg1_epu32(msg1, msg2);
            ms = _mm_shuffle_epi32(ms, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, ms);
        }
        /* Rounds 12..51 */
        SHANI_STEP(msg3, msg2, msg0, 12);
        SHANI_STEP(msg0, msg3, msg1, 16);
        SHANI_STEP(msg1, msg0, msg2, 20);
        SHANI_STEP(msg2, msg1, msg3, 24);
        SHANI_STEP(msg3, msg2, msg0, 28);
        SHANI_STEP(msg0, msg3, msg1, 32);
        SHANI_STEP(msg1, msg0, msg2, 36);
        SHANI_STEP(msg2, msg1, msg3, 40);
        SHANI_STEP(msg3, msg2, msg0, 44);
        SHANI_STEP(msg0, msg3, msg1, 48);
        /* Rounds 52..55 */
        {
            __m128i ms = _mm_add_epi32(msg1, _mm_load_si128((const __m128i *)(kp + 52)));
            state1 = _mm_sha256rnds2_epu32(state1, state0, ms);
            tmp = _mm_alignr_epi8(msg1, msg0, 4);
            msg2 = _mm_add_epi32(msg2, tmp);
            msg2 = _mm_sha256msg2_epu32(msg2, msg1);
            ms = _mm_shuffle_epi32(ms, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, ms);
        }
        /* Rounds 56..59 */
        {
            __m128i ms = _mm_add_epi32(msg2, _mm_load_si128((const __m128i *)(kp + 56)));
            state1 = _mm_sha256rnds2_epu32(state1, state0, ms);
            tmp = _mm_alignr_epi8(msg2, msg1, 4);
            msg3 = _mm_add_epi32(msg3, tmp);
            msg3 = _mm_sha256msg2_epu32(msg3, msg2);
            ms = _mm_shuffle_epi32(ms, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, ms);
        }
        /* Rounds 60..63 */
        {
            __m128i ms = _mm_add_epi32(msg3, _mm_load_si128((const __m128i *)(kp + 60)));
            state1 = _mm_sha256rnds2_epu32(state1, state0, ms);
            ms = _mm_shuffle_epi32(ms, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, ms);
        }
#undef SHANI_STEP

        state0 = _mm_add_epi32(state0, abef_save);
        state1 = _mm_add_epi32(state1, cdgh_save);
    }
    *s0_io = state0;
    *s1_io = state1;
}

static inline void sha256_store_shani(__m128i state0, __m128i state1, uint8_t out[32]) {
    const __m128i shuf = _mm_set_epi64x(0x0001020304050607LL, 0x08090a0b0c0d0e0fLL);
    __m128i abcd = _mm_unpackhi_epi64(state1, state0);
    __m128i efgh = _mm_unpacklo_epi64(state1, state0);
    _mm_storeu_si128((__m128i *)(out + 0),  _mm_shuffle_epi8(abcd, shuf));
    _mm_storeu_si128((__m128i *)(out + 16), _mm_shuffle_epi8(efgh, shuf));
}

static void sha256_finish_shani(__m128i s0, __m128i s1, uint64_t prefix_bytes,
                                const uint8_t *data, size_t len, uint8_t out[32]) {
    size_t full = len >> 6;
    if (full > 0) {
        sha256_compress_shani(&s0, &s1, data, full);
        data += full << 6;
        len &= 63;
    }
    uint8_t pad[128];
    if (len > 0) memcpy(pad, data, len);
    pad[len] = 0x80;
    size_t pad_len = (len < 56) ? 64 : 128;
    memset(pad + len + 1, 0, pad_len - len - 9);
    uint64_t bits = (prefix_bytes + (full << 6) + len) * 8ULL;
    for (int i = 0; i < 8; i++) pad[pad_len - 8 + i] = (uint8_t)((bits >> (56 - i * 8)) & 0xFFu);
    sha256_compress_shani(&s0, &s1, pad, pad_len >> 6);
    sha256_store_shani(s0, s1, out);
}

static void sha256_raw(const uint8_t *data, size_t len, uint8_t out[32]) {
    __m128i s0, s1;
    sha256_init_shani(&s0, &s1);
    sha256_finish_shani(s0, s1, 0, data, len, out);
}

static void hmac_precompute_shani(const uint8_t *key, size_t klen,
                                  __m128i *in0, __m128i *in1, __m128i *out0, __m128i *out1) {
    static KBOOT_TLS uint8_t cached_key[64];
    static KBOOT_TLS size_t cached_klen = (size_t)-1;
    static KBOOT_TLS __m128i c_in0, c_in1, c_out0, c_out1;
    if (klen <= 64 && klen == cached_klen && (klen == 0 || memcmp(cached_key, key, klen) == 0)) {
        *in0 = c_in0; *in1 = c_in1; *out0 = c_out0; *out1 = c_out1;
        return;
    }
    uint8_t kb[64]; memset(kb, 0, 64);
    if (klen > 64) sha256_raw(key, klen, kb);
    else if (klen > 0) memcpy(kb, key, klen);
    uint8_t pad[64];
    for (int i = 0; i < 64; i++) pad[i] = kb[i] ^ 0x36u;
    sha256_init_shani(in0, in1);
    sha256_compress_shani(in0, in1, pad, 1);
    for (int i = 0; i < 64; i++) pad[i] = kb[i] ^ 0x5cu;
    sha256_init_shani(out0, out1);
    sha256_compress_shani(out0, out1, pad, 1);
    if (klen <= 64) {
        if (klen > 0) memcpy(cached_key, key, klen);
        cached_klen = klen;
        c_in0 = *in0; c_in1 = *in1; c_out0 = *out0; c_out1 = *out1;
    }
}

static void hmac_sha256_raw(const uint8_t *key, size_t klen,
                            const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    __m128i in0, in1, out0, out1;
    hmac_precompute_shani(key, klen, &in0, &in1, &out0, &out1);
    uint8_t idig[32];
    sha256_finish_shani(in0, in1, 64, msg, mlen, idig);
    sha256_finish_shani(out0, out1, 64, idig, 32, out);
}

static void pbkdf2_sha256_raw(const uint8_t *pass, size_t plen,
                              const uint8_t *salt, size_t slen,
                              int64_t iterations, uint8_t out[32]) {
    __m128i in0, in1, out0, out1;
    hmac_precompute_shani(pass, plen, &in0, &in1, &out0, &out1);
    uint8_t sbuf[256];
    if (slen + 4 <= sizeof(sbuf)) {
        if (slen > 0) memcpy(sbuf, salt, slen);
        sbuf[slen] = 0; sbuf[slen+1] = 0; sbuf[slen+2] = 0; sbuf[slen+3] = 1;
        uint8_t idig[32];
        sha256_finish_shani(in0, in1, 64, sbuf, slen + 4, idig);
        sha256_finish_shani(out0, out1, 64, idig, 32, out);
    } else {
        __m128i s0 = in0, s1 = in1;
        size_t full = slen >> 6;
        if (full > 0) sha256_compress_shani(&s0, &s1, salt, full);
        size_t rem = slen & 63;
        uint8_t tail[68];
        if (rem > 0) memcpy(tail, salt + (full << 6), rem);
        tail[rem] = 0; tail[rem+1] = 0; tail[rem+2] = 0; tail[rem+3] = 1;
        uint8_t idig[32];
        sha256_finish_shani(s0, s1, 64 + (full << 6), tail, rem + 4, idig);
        sha256_finish_shani(out0, out1, 64, idig, 32, out);
    }
    uint8_t ublk[64];
    memset(ublk, 0, 64);
    memcpy(ublk, out, 32);
    ublk[32] = 0x80;
    ublk[62] = 0x03; ublk[63] = 0x00;
    uint8_t iblk[64];
    memset(iblk, 0, 64);
    iblk[32] = 0x80;
    iblk[62] = 0x03; iblk[63] = 0x00;
    __m128i acc0 = _mm_loadu_si128((const __m128i *)(out + 0));
    __m128i acc1 = _mm_loadu_si128((const __m128i *)(out + 16));
    for (int64_t iter = 1; iter < iterations; iter++) {
        __m128i is0 = in0, is1 = in1;
        sha256_compress_shani(&is0, &is1, ublk, 1);
        sha256_store_shani(is0, is1, iblk);
        __m128i os0 = out0, os1 = out1;
        sha256_compress_shani(&os0, &os1, iblk, 1);
        sha256_store_shani(os0, os1, ublk);
        acc0 = _mm_xor_si128(acc0, _mm_loadu_si128((const __m128i *)(ublk + 0)));
        acc1 = _mm_xor_si128(acc1, _mm_loadu_si128((const __m128i *)(ublk + 16)));
    }
    _mm_storeu_si128((__m128i *)(out + 0), acc0);
    _mm_storeu_si128((__m128i *)(out + 16), acc1);
}

#else

static inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

static void sha256_compress_scalar(uint32_t h[8], const uint8_t *blk) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16) |
               ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static void sha256_finish_scalar(uint32_t h[8], uint64_t prefix_bytes,
                                 const uint8_t *data, size_t len, uint8_t out[32]) {
    size_t full = len >> 6;
    for (size_t i = 0; i < full; i++) sha256_compress_scalar(h, data + i * 64);
    data += full * 64;
    len &= 63;
    uint8_t pad[128];
    if (len > 0) memcpy(pad, data, len);
    pad[len] = 0x80;
    size_t pad_len = (len < 56) ? 64 : 128;
    memset(pad + len + 1, 0, pad_len - len - 9);
    uint64_t bits = (prefix_bytes + full * 64 + len) * 8ULL;
    for (int i = 0; i < 8; i++) pad[pad_len - 8 + i] = (uint8_t)((bits >> (56 - i * 8)) & 0xFFu);
    for (size_t i = 0; i < (pad_len >> 6); i++) sha256_compress_scalar(h, pad + i * 64);
    for (int i = 0; i < 8; i++) {
        out[i*4] = (uint8_t)(h[i] >> 24); out[i*4+1] = (uint8_t)(h[i] >> 16);
        out[i*4+2] = (uint8_t)(h[i] >> 8); out[i*4+3] = (uint8_t)(h[i]);
    }
}

static void sha256_raw(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8]; memcpy(h, H256_INIT, sizeof(h));
    sha256_finish_scalar(h, 0, data, len, out);
}

static void hmac_sha256_raw(const uint8_t *key, size_t klen,
                            const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t kb[64]; memset(kb, 0, 64);
    if (klen > 64) sha256_raw(key, klen, kb);
    else if (klen > 0) memcpy(kb, key, klen);
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) { ipad[i] = kb[i] ^ 0x36u; opad[i] = kb[i] ^ 0x5cu; }
    uint32_t hi[8]; memcpy(hi, H256_INIT, sizeof(hi));
    sha256_compress_scalar(hi, ipad);
    uint8_t idig[32];
    sha256_finish_scalar(hi, 64, msg, mlen, idig);
    uint32_t ho[8]; memcpy(ho, H256_INIT, sizeof(ho));
    sha256_compress_scalar(ho, opad);
    sha256_finish_scalar(ho, 64, idig, 32, out);
}

static void pbkdf2_sha256_raw(const uint8_t *pass, size_t plen,
                              const uint8_t *salt, size_t slen,
                              int64_t iterations, uint8_t out[32]) {
    uint8_t kb[64]; memset(kb, 0, 64);
    if (plen > 64) sha256_raw(pass, plen, kb);
    else if (plen > 0) memcpy(kb, pass, plen);
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) { ipad[i] = kb[i] ^ 0x36u; opad[i] = kb[i] ^ 0x5cu; }
    uint32_t in_mid[8], out_mid[8];
    memcpy(in_mid, H256_INIT, sizeof(in_mid)); sha256_compress_scalar(in_mid, ipad);
    memcpy(out_mid, H256_INIT, sizeof(out_mid)); sha256_compress_scalar(out_mid, opad);

    uint8_t sbuf[256];
    if (slen + 4 <= sizeof(sbuf)) {
        if (slen > 0) memcpy(sbuf, salt, slen);
        sbuf[slen] = 0; sbuf[slen+1] = 0; sbuf[slen+2] = 0; sbuf[slen+3] = 1;
        uint32_t h1[8], h2[8];
        memcpy(h1, in_mid, sizeof(h1)); memcpy(h2, out_mid, sizeof(h2));
        uint8_t idig[32];
        sha256_finish_scalar(h1, 64, sbuf, slen + 4, idig);
        sha256_finish_scalar(h2, 64, idig, 32, out);
    } else {
        hmac_sha256_raw(pass, plen, salt, slen, out);
    }
    uint8_t u[32]; memcpy(u, out, 32);
    for (int64_t iter = 1; iter < iterations; iter++) {
        uint32_t h1[8], h2[8];
        memcpy(h1, in_mid, sizeof(h1)); memcpy(h2, out_mid, sizeof(h2));
        uint8_t idig[32];
        sha256_finish_scalar(h1, 64, u, 32, idig);
        sha256_finish_scalar(h2, 64, idig, 32, u);
        for (int j = 0; j < 32; j++) out[j] ^= u[j];
    }
}
#endif

static const char B64URL_ENC[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static size_t b64url_encode_buf(const uint8_t *src, size_t len, uint8_t *dst) {
    size_t i = 0, o = 0;
    while (i + 6 <= len) {
        uint32_t v0 = ((uint32_t)src[i] << 16) | ((uint32_t)src[i+1] << 8) | src[i+2];
        uint32_t v1 = ((uint32_t)src[i+3] << 16) | ((uint32_t)src[i+4] << 8) | src[i+5];
        dst[o]   = (uint8_t)B64URL_ENC[(v0 >> 18) & 63u];
        dst[o+1] = (uint8_t)B64URL_ENC[(v0 >> 12) & 63u];
        dst[o+2] = (uint8_t)B64URL_ENC[(v0 >> 6)  & 63u];
        dst[o+3] = (uint8_t)B64URL_ENC[v0 & 63u];
        dst[o+4] = (uint8_t)B64URL_ENC[(v1 >> 18) & 63u];
        dst[o+5] = (uint8_t)B64URL_ENC[(v1 >> 12) & 63u];
        dst[o+6] = (uint8_t)B64URL_ENC[(v1 >> 6)  & 63u];
        dst[o+7] = (uint8_t)B64URL_ENC[v1 & 63u];
        i += 6; o += 8;
    }
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i+1] << 8) | src[i+2];
        dst[o]   = (uint8_t)B64URL_ENC[(v >> 18) & 63u];
        dst[o+1] = (uint8_t)B64URL_ENC[(v >> 12) & 63u];
        dst[o+2] = (uint8_t)B64URL_ENC[(v >> 6)  & 63u];
        dst[o+3] = (uint8_t)B64URL_ENC[v & 63u];
        i += 3; o += 4;
    }
    size_t rem = len - i;
    if (rem == 1) {
        uint32_t v = (uint32_t)src[i];
        dst[o++] = (uint8_t)B64URL_ENC[(v >> 2) & 63u];
        dst[o++] = (uint8_t)B64URL_ENC[(v << 4) & 63u];
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)src[i] << 8) | src[i+1];
        dst[o++] = (uint8_t)B64URL_ENC[(v >> 10) & 63u];
        dst[o++] = (uint8_t)B64URL_ENC[(v >> 4)  & 63u];
        dst[o++] = (uint8_t)B64URL_ENC[(v << 2)  & 63u];
    }
    return o;
}

static const int8_t B64URL_DEC[256] = {
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,62,-1,63,
    52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
    15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,63,
    -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
    41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
};

static int64_t b64url_decode_buf(const uint8_t *src, size_t len, uint8_t *dst) {
    while (len > 0 && src[len - 1] == '=') len--;
    size_t rem = len & 3;
    if (rem == 1) return -1;
    size_t i = 0, o = 0;
    int8_t bad = 0;
    while (i + 8 <= len) {
        int8_t a0 = B64URL_DEC[src[i]],   b0 = B64URL_DEC[src[i+1]];
        int8_t c0 = B64URL_DEC[src[i+2]], d0 = B64URL_DEC[src[i+3]];
        int8_t a1 = B64URL_DEC[src[i+4]], b1 = B64URL_DEC[src[i+5]];
        int8_t c1 = B64URL_DEC[src[i+6]], d1 = B64URL_DEC[src[i+7]];
        bad |= a0 | b0 | c0 | d0 | a1 | b1 | c1 | d1;
        uint32_t v0 = ((uint32_t)(uint8_t)a0 << 18) | ((uint32_t)(uint8_t)b0 << 12) | ((uint32_t)(uint8_t)c0 << 6) | (uint32_t)(uint8_t)d0;
        uint32_t v1 = ((uint32_t)(uint8_t)a1 << 18) | ((uint32_t)(uint8_t)b1 << 12) | ((uint32_t)(uint8_t)c1 << 6) | (uint32_t)(uint8_t)d1;
        dst[o]   = (uint8_t)(v0 >> 16); dst[o+1] = (uint8_t)(v0 >> 8); dst[o+2] = (uint8_t)v0;
        dst[o+3] = (uint8_t)(v1 >> 16); dst[o+4] = (uint8_t)(v1 >> 8); dst[o+5] = (uint8_t)v1;
        i += 8; o += 6;
    }
    while (i + 4 <= len) {
        int8_t a = B64URL_DEC[src[i]], b = B64URL_DEC[src[i+1]];
        int8_t c = B64URL_DEC[src[i+2]], d = B64URL_DEC[src[i+3]];
        bad |= a | b | c | d;
        uint32_t v = ((uint32_t)(uint8_t)a << 18) | ((uint32_t)(uint8_t)b << 12) | ((uint32_t)(uint8_t)c << 6) | (uint32_t)(uint8_t)d;
        dst[o]   = (uint8_t)(v >> 16); dst[o+1] = (uint8_t)(v >> 8); dst[o+2] = (uint8_t)v;
        i += 4; o += 3;
    }
    if (rem == 2) {
        int8_t a = B64URL_DEC[src[i]], b = B64URL_DEC[src[i+1]];
        bad |= a | b;
        dst[o++] = (uint8_t)(((uint32_t)(uint8_t)a << 2) | ((uint32_t)(uint8_t)b >> 4));
    } else if (rem == 3) {
        int8_t a = B64URL_DEC[src[i]], b = B64URL_DEC[src[i+1]], c = B64URL_DEC[src[i+2]];
        bad |= a | b | c;
        uint32_t v = ((uint32_t)(uint8_t)a << 10) | ((uint32_t)(uint8_t)b << 4) | ((uint32_t)(uint8_t)c >> 2);
        dst[o++] = (uint8_t)(v >> 8);
        dst[o++] = (uint8_t)(v);
    }
    return (bad < 0) ? -1 : (int64_t)o;
}

void kboot_sha256_hw(k_sl_u8 data, uint8_t *out32) {
    if (!out32) return;
    sha256_raw(data.data ? data.data : (const uint8_t *)"", data.len > 0 ? (size_t)data.len : 0, out32);
}

void kboot_hmac_sha256_hw(k_sl_u8 key, k_sl_u8 msg, uint8_t *out32) {
    if (!out32) return;
    hmac_sha256_raw(
        key.data ? key.data : (const uint8_t *)"", key.len > 0 ? (size_t)key.len : 0,
        msg.data ? msg.data : (const uint8_t *)"", msg.len > 0 ? (size_t)msg.len : 0,
        out32
    );
}

void kboot_pbkdf2_sha256_hw(k_sl_u8 pass, k_sl_u8 salt, int64_t iterations, uint8_t *out32) {
    if (!out32 || iterations <= 0) return;
    pbkdf2_sha256_raw(
        pass.data ? pass.data : (const uint8_t *)"", pass.len > 0 ? (size_t)pass.len : 0,
        salt.data ? salt.data : (const uint8_t *)"", salt.len > 0 ? (size_t)salt.len : 0,
        iterations, out32
    );
}

void kboot_b64url_encode_fast(k_sl_u8 src, k_rref out) {
    if (src.len <= 0 || !src.data) return;
    size_t n = (size_t)src.len;
    size_t enc_max = ((n + 2) / 3) * 4;
    uint8_t stack_buf[2048];
    uint8_t *dst = (enc_max <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(enc_max);
    if (!dst) return;
    size_t elen = b64url_encode_buf(src.data, n, dst);
    k_bld_append(out, dst, (int64_t)elen);
    if (dst != stack_buf) free(dst);
}

int32_t kboot_b64url_decode_fast(k_sl_u8 src, k_rref out) {
    if (src.len == 0) return 1;
    if (src.len < 0 || !src.data) return 0;
    size_t n = (size_t)src.len;
    size_t dec_max = ((n + 3) / 4) * 3 + 4;
    uint8_t stack_buf[2048];
    uint8_t *dst = (dec_max <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(dec_max);
    if (!dst) return 0;
    int64_t dlen = b64url_decode_buf(src.data, n, dst);
    if (dlen < 0) {
        if (dst != stack_buf) free(dst);
        return 0;
    }
    if (dlen > 0) k_bld_append(out, dst, dlen);
    if (dst != stack_buf) free(dst);
    return 1;
}

static const char JWT_STD_HDR[] = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
#define JWT_STD_HDR_LEN 36

void kboot_jwt_sign_hs256_fast(k_sl_u8 payload, k_sl_u8 secret, k_rref out) {
    size_t plen = payload.len > 0 ? (size_t)payload.len : 0;
    size_t max_tok = JWT_STD_HDR_LEN + 1 + ((plen + 2) / 3) * 4 + 1 + 43;
    uint8_t stack_buf[512];
    uint8_t *buf = (max_tok <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(max_tok);
    if (!buf) return;

    memcpy(buf, JWT_STD_HDR, JWT_STD_HDR_LEN);
    buf[JWT_STD_HDR_LEN] = '.';
    size_t p_enc = b64url_encode_buf(payload.data ? payload.data : (const uint8_t *)"", plen, buf + JWT_STD_HDR_LEN + 1);
    size_t sign_len = JWT_STD_HDR_LEN + 1 + p_enc;

    uint8_t sig[32];
    hmac_sha256_raw(
        secret.data ? secret.data : (const uint8_t *)"", secret.len > 0 ? (size_t)secret.len : 0,
        buf, sign_len, sig
    );
    buf[sign_len] = '.';
    size_t s_enc = b64url_encode_buf(sig, 32, buf + sign_len + 1);
    k_bld_append(out, buf, (int64_t)(sign_len + 1 + s_enc));
    if (buf != stack_buf) free(buf);
}

/* Single-pass extractor for both `exp` and `nbf` top-level integer claims inside decoded JWT JSON. */
static inline int check_jwt_time_claims(const uint8_t *json, size_t len, int64_t now_sec) {
    int depth = 0;
    size_t i = 0;
    while (i < len) {
        uint8_t c = json[i];
        if (c == '"') {
            if (depth == 1 && i + 5 < len && json[i + 4] == '"') {
                int is_exp = (json[i+1] == 'e' && json[i+2] == 'x' && json[i+3] == 'p');
                int is_nbf = (!is_exp && json[i+1] == 'n' && json[i+2] == 'b' && json[i+3] == 'f');
                if (is_exp || is_nbf) {
                    size_t j = i + 5;
                    while (j < len && json[j] <= ' ') j++;
                    if (j < len && json[j] == ':') {
                        j++;
                        while (j < len && json[j] <= ' ') j++;
                        int neg = 0;
                        if (j < len && json[j] == '-') { neg = 1; j++; }
                        if (j < len && json[j] >= '0' && json[j] <= '9') {
                            int64_t v = 0;
                            while (j < len && json[j] >= '0' && json[j] <= '9') {
                                v = v * 10 + (json[j] - '0');
                                j++;
                            }
                            if (neg) v = -v;
                            if (is_exp && now_sec >= v) return 0;
                            if (is_nbf && now_sec < v) return 0;
                            i = j;
                            continue;
                        }
                    }
                }
            }
            /* Fast tight skip over JSON string body */
            i++;
            while (i < len) {
                uint8_t sc = json[i++];
                if (sc == '"') break;
                if (sc == '\\' && i < len) i++;
            }
            continue;
        }
        if (c == '{') depth++;
        else if (c == '}') depth--;
        i++;
    }
    return 1;
}

int32_t kboot_jwt_verify_hs256_fast(k_sl_u8 token, k_sl_u8 secret, int64_t now_sec, k_rref payload_out) {
    if (token.len <= 0 || !token.data) return 0;
    const uint8_t *t = token.data;
    size_t n = (size_t)token.len;

    const uint8_t *dot1;
    size_t d1, d2;
    const uint8_t *sig_b64;
    int std_hdr = 0;

    /* Fast path for standard HS256 JWT header + 43-char base64url HMAC-SHA256 tag (0 memchr calls).
     * Any stray '.' inside payload/sig is rejected by b64url_decode_buf (B64URL_DEC['.'] == -1). */
    if (n > JWT_STD_HDR_LEN + 45 && t[JWT_STD_HDR_LEN] == '.' && t[n - 44] == '.' &&
        memcmp(t, JWT_STD_HDR, JWT_STD_HDR_LEN) == 0) {
        std_hdr = 1;
        dot1 = t + JWT_STD_HDR_LEN;
        d1 = JWT_STD_HDR_LEN;
        d2 = (n - 44) - (JWT_STD_HDR_LEN + 1);
        sig_b64 = t + n - 43;
    } else {
        dot1 = (const uint8_t *)memchr(t, '.', n);
        if (!dot1 || dot1 == t) return 0;
        d1 = (size_t)(dot1 - t);
        const uint8_t *dot2 = (const uint8_t *)memchr(dot1 + 1, '.', n - d1 - 1);
        if (!dot2 || dot2 == dot1 + 1) return 0;
        d2 = (size_t)(dot2 - (dot1 + 1));
        sig_b64 = dot2 + 1;
        size_t sig_b64_len = n - (d1 + 1 + d2 + 1);
        if (sig_b64_len != 43 || memchr(sig_b64, '.', sig_b64_len) != NULL) return 0;
    }

    uint8_t sig_dec[36];
    if (b64url_decode_buf(sig_b64, 43, sig_dec) != 32) return 0;

#if KBOOT_HAS_ARM_SHA2
    uint32x4_t exp0, exp1;
    hmac_sha256_raw_regs(
        secret.data ? secret.data : (const uint8_t *)"", secret.len > 0 ? (size_t)secret.len : 0,
        t, d1 + 1 + d2, &exp0, &exp1
    );
    uint8x16_t diff0 = veorq_u8(vrev32q_u8(vreinterpretq_u8_u32(exp0)), vld1q_u8(sig_dec));
    uint8x16_t diff1 = veorq_u8(vrev32q_u8(vreinterpretq_u8_u32(exp1)), vld1q_u8(sig_dec + 16));
    if (vmaxvq_u8(vorrq_u8(diff0, diff1)) != 0) return 0;
#else
    uint8_t expected_sig[32];
    hmac_sha256_raw(
        secret.data ? secret.data : (const uint8_t *)"", secret.len > 0 ? (size_t)secret.len : 0,
        t, d1 + 1 + d2, expected_sig
    );
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(expected_sig[i] ^ sig_dec[i]);
    if (diff != 0) return 0;
#endif

    if (!std_hdr) {
        return 2;
    }

    size_t p_max = ((d2 + 3) / 4) * 3 + 4;
    uint8_t stack_p[512];
    uint8_t *pbuf = (p_max <= sizeof(stack_p)) ? stack_p : (uint8_t *)malloc(p_max);
    if (!pbuf) return 0;
    int64_t plen = b64url_decode_buf(dot1 + 1, d2, pbuf);
    if (plen < 2 || pbuf[0] != '{' || pbuf[plen - 1] != '}') {
        if (pbuf != stack_p) free(pbuf);
        return 0;
    }

    if (now_sec > 0 && !check_jwt_time_claims(pbuf, (size_t)plen, now_sec)) {
        if (pbuf != stack_p) free(pbuf);
        return 0;
    }

    k_bld_append(payload_out, pbuf, plen);
    if (pbuf != stack_p) free(pbuf);
    return 1;
}
