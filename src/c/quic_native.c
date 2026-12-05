/* Native hardware-accelerated cryptography & cross-platform UDP/ECN/PEM I/O
 * behind pure-SPARK verified .ads contracts.
 *
 * Crypto:
 *   - ARMv8 CRYPTO (vaeseq_u8 / vaesmcq_u8 / vmull_p64) for AES-128/256-GCM
 *     with pre-expanded round keys (zero malloc, zero per-packet key schedule)
 *   - OpenSSL 3 EVP (X25519, Ed25519, ECDSA P-256, ChaCha20-Poly1305, SHA-2)
 *     with thread-local cached EVP contexts/keys for zero per-packet alloc
 *   - PEM & PKCS#8 DER X.509 certificate + private key extraction
 *
 * Transport:
 *   - Cross-platform event loop: kqueue (macOS/BSD) / epoll (Linux)
 *   - Non-blocking recvmsg/sendto with ECN (IP_RECVTOS / IPV6_RECVTCLASS)
 */

#ifdef __linux__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOCRYPT
#define NOCRYPT
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#undef X509_NAME
#undef X509_EXTENSIONS
#undef X509_CERT_PAIR
#undef PKCS7_SIGNER_INFO
#undef OCSP_REQUEST
#undef OCSP_RESPONSE
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) ||      \
    defined(__NetBSD__)
#include <sys/event.h>
#define QUIC_USE_KQUEUE 1
#elif defined(__linux__)
#include <netinet/udp.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/random.h>
#define QUIC_USE_EPOLL 1
#endif

#if defined(__ARM_FEATURE_CRYPTO) && defined(__ARM_FEATURE_AES)
#include <arm_neon.h>
#define QUIC_ARMV8_AES 1
#endif
#if defined(__ARM_FEATURE_SHA2)
#include <arm_neon.h>
#define QUIC_ARMV8_SHA2 1
#endif

#ifndef OPENSSL_SUPPRESS_DEPRECATED
#define OPENSSL_SUPPRESS_DEPRECATED 1
#endif
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

/* =========================================================================
 * 1. AES-128 / AES-256 Key Expansion + ARMv8 AESE/PMULL AES-GCM
 * ========================================================================= */

static const uint8_t aes_sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16};

static inline uint32_t sub_word(uint32_t w) {
  return ((uint32_t)aes_sbox[(w >> 24) & 0xff] << 24) |
         ((uint32_t)aes_sbox[(w >> 16) & 0xff] << 16) |
         ((uint32_t)aes_sbox[(w >> 8) & 0xff] << 8) |
         ((uint32_t)aes_sbox[w & 0xff]);
}

static inline uint32_t load_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t w) {
  p[0] = (uint8_t)(w >> 24);
  p[1] = (uint8_t)(w >> 16);
  p[2] = (uint8_t)(w >> 8);
  p[3] = (uint8_t)w;
}

static void aes_expand_key_bytes(const uint8_t *key, int key_len,
                                 uint8_t *rk_out) {
  static const uint32_t rcon[11] = {0,           0x01000000U, 0x02000000U,
                                    0x04000000U, 0x08000000U, 0x10000000U,
                                    0x20000000U, 0x40000000U, 0x80000000U,
                                    0x1B000000U, 0x36000000U};
  int nk = (key_len == 32) ? 8 : 4;
  int nr = (key_len == 32) ? 14 : 10;
  uint32_t w[60];
  memset(w, 0, sizeof(w));
  for (int i = 0; i < nk; i++) {
    w[i] = load_be32(key + 4 * i);
  }
  for (int i = nk; i < 4 * (nr + 1); i++) {
    uint32_t temp = w[i - 1];
    if (i % nk == 0) {
      temp = sub_word((temp << 8) | (temp >> 24)) ^ rcon[i / nk];
    } else if (nk > 6 && (i % nk) == 4) {
      temp = sub_word(temp);
    }
    w[i] = w[i - nk] ^ temp;
  }
  memset(rk_out, 0, 240);
  for (int i = 0; i < 4 * (nr + 1); i++) {
    store_be32(rk_out + 4 * i, w[i]);
  }
}

#ifdef QUIC_ARMV8_AES

static inline uint8x16_t aes_enc_block_rk(const uint8_t *rk, int nr,
                                          uint8x16_t v) {
  v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 0)));
  v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 16)));
  v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 32)));
  v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 48)));
  v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 64)));
  v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 80)));
  v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 96)));
  v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 112)));
  v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 128)));
  if (nr == 14) {
    v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 144)));
    v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 160)));
    v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 176)));
    v = vaesmcq_u8(vaeseq_u8(v, vld1q_u8(rk + 192)));
    v = veorq_u8(vaeseq_u8(v, vld1q_u8(rk + 208)), vld1q_u8(rk + 224));
  } else {
    v = veorq_u8(vaeseq_u8(v, vld1q_u8(rk + 144)), vld1q_u8(rk + 160));
  }
  return v;
}

static inline void aes_enc_4blocks_rk(const uint8_t *rk, int nr, uint8x16_t *v0,
                                      uint8x16_t *v1, uint8x16_t *v2,
                                      uint8x16_t *v3) {
  uint8x16_t x0 = *v0, x1 = *v1, x2 = *v2, x3 = *v3;
  for (int r = 0; r < nr - 1; r++) {
    uint8x16_t k = vld1q_u8(rk + r * 16);
    x0 = vaesmcq_u8(vaeseq_u8(x0, k));
    x1 = vaesmcq_u8(vaeseq_u8(x1, k));
    x2 = vaesmcq_u8(vaeseq_u8(x2, k));
    x3 = vaesmcq_u8(vaeseq_u8(x3, k));
  }
  uint8x16_t k_last = vld1q_u8(rk + (nr - 1) * 16);
  uint8x16_t k_post = vld1q_u8(rk + nr * 16);
  *v0 = veorq_u8(vaeseq_u8(x0, k_last), k_post);
  *v1 = veorq_u8(vaeseq_u8(x1, k_last), k_post);
  *v2 = veorq_u8(vaeseq_u8(x2, k_last), k_post);
  *v3 = veorq_u8(vaeseq_u8(x3, k_last), k_post);
}

/* GF(2^128) multiply in bit-reflected (vrbitq_u8) domain using polynomial
 * 1 + x + x^2 + x^7 + x^128 (constant 0x87). */
static inline uint64x2_t ghash_reduce_karatsuba(uint64x2_t lo, uint64x2_t hi,
                                                uint64x2_t mid) {
  mid = veorq_u64(mid, veorq_u64(lo, hi));
  uint64_t r0 = vgetq_lane_u64(lo, 0);
  uint64_t r1 = vgetq_lane_u64(lo, 1) ^ vgetq_lane_u64(mid, 0);
  uint64_t r2 = vgetq_lane_u64(hi, 0) ^ vgetq_lane_u64(mid, 1);
  uint64_t r3 = vgetq_lane_u64(hi, 1);

  uint64x2_t red3 = vreinterpretq_u64_p128(vmull_p64((poly64_t)r3, 0x87ULL));
  r1 ^= vgetq_lane_u64(red3, 0);
  r2 ^= vgetq_lane_u64(red3, 1);

  uint64x2_t red2 = vreinterpretq_u64_p128(vmull_p64((poly64_t)r2, 0x87ULL));
  r0 ^= vgetq_lane_u64(red2, 0);
  r1 ^= vgetq_lane_u64(red2, 1);

  return (uint64x2_t){r0, r1};
}

static inline uint64x2_t ghash_mul_ref(uint64x2_t a, uint64x2_t h) {
  poly64_t a0 = (poly64_t)vgetq_lane_u64(a, 0);
  poly64_t a1 = (poly64_t)vgetq_lane_u64(a, 1);
  poly64_t h0 = (poly64_t)vgetq_lane_u64(h, 0);
  poly64_t h1 = (poly64_t)vgetq_lane_u64(h, 1);

  uint64x2_t lo = vreinterpretq_u64_p128(vmull_p64(a0, h0));
  uint64x2_t hi = vreinterpretq_u64_p128(vmull_p64(a1, h1));
  uint64x2_t mid = vreinterpretq_u64_p128(vmull_p64(a0 ^ a1, h0 ^ h1));
  return ghash_reduce_karatsuba(lo, hi, mid);
}

/* 4-way aggregated Karatsuba GHASH: computes ((((acc^b0)*H + b1)*H + b2)*H +
 * b3)*H with 4x parallel pmull and ONE single GF(2^128) reduction per 64 bytes.
 */
static inline uint64x2_t ghash_4blocks_ref(uint64x2_t acc, uint8x16_t b0,
                                           uint8x16_t b1, uint8x16_t b2,
                                           uint8x16_t b3, uint64x2_t h1,
                                           uint64x2_t h2, uint64x2_t h3,
                                           uint64x2_t h4) {
  uint64x2_t x0 = veorq_u64(acc, vreinterpretq_u64_u8(vrbitq_u8(b0)));
  uint64x2_t x1 = vreinterpretq_u64_u8(vrbitq_u8(b1));
  uint64x2_t x2 = vreinterpretq_u64_u8(vrbitq_u8(b2));
  uint64x2_t x3 = vreinterpretq_u64_u8(vrbitq_u8(b3));

  poly64_t x0_0 = (poly64_t)vgetq_lane_u64(x0, 0),
           x0_1 = (poly64_t)vgetq_lane_u64(x0, 1);
  poly64_t x1_0 = (poly64_t)vgetq_lane_u64(x1, 0),
           x1_1 = (poly64_t)vgetq_lane_u64(x1, 1);
  poly64_t x2_0 = (poly64_t)vgetq_lane_u64(x2, 0),
           x2_1 = (poly64_t)vgetq_lane_u64(x2, 1);
  poly64_t x3_0 = (poly64_t)vgetq_lane_u64(x3, 0),
           x3_1 = (poly64_t)vgetq_lane_u64(x3, 1);

  poly64_t h4_0 = (poly64_t)vgetq_lane_u64(h4, 0),
           h4_1 = (poly64_t)vgetq_lane_u64(h4, 1);
  poly64_t h3_0 = (poly64_t)vgetq_lane_u64(h3, 0),
           h3_1 = (poly64_t)vgetq_lane_u64(h3, 1);
  poly64_t h2_0 = (poly64_t)vgetq_lane_u64(h2, 0),
           h2_1 = (poly64_t)vgetq_lane_u64(h2, 1);
  poly64_t h1_0 = (poly64_t)vgetq_lane_u64(h1, 0),
           h1_1 = (poly64_t)vgetq_lane_u64(h1, 1);

  uint64x2_t lo =
      veorq_u64(veorq_u64(vreinterpretq_u64_p128(vmull_p64(x0_0, h4_0)),
                          vreinterpretq_u64_p128(vmull_p64(x1_0, h3_0))),
                veorq_u64(vreinterpretq_u64_p128(vmull_p64(x2_0, h2_0)),
                          vreinterpretq_u64_p128(vmull_p64(x3_0, h1_0))));
  uint64x2_t hi =
      veorq_u64(veorq_u64(vreinterpretq_u64_p128(vmull_p64(x0_1, h4_1)),
                          vreinterpretq_u64_p128(vmull_p64(x1_1, h3_1))),
                veorq_u64(vreinterpretq_u64_p128(vmull_p64(x2_1, h2_1)),
                          vreinterpretq_u64_p128(vmull_p64(x3_1, h1_1))));
  uint64x2_t mid = veorq_u64(
      veorq_u64(vreinterpretq_u64_p128(vmull_p64(x0_0 ^ x0_1, h4_0 ^ h4_1)),
                vreinterpretq_u64_p128(vmull_p64(x1_0 ^ x1_1, h3_0 ^ h3_1))),
      veorq_u64(vreinterpretq_u64_p128(vmull_p64(x2_0 ^ x2_1, h2_0 ^ h2_1)),
                vreinterpretq_u64_p128(vmull_p64(x3_0 ^ x3_1, h1_0 ^ h1_1))));

  return ghash_reduce_karatsuba(lo, hi, mid);
}

static uint64x2_t ghash_update_buf(uint64x2_t acc, uint64x2_t h_ref,
                                   const uint8_t *buf, int len) {
  int i = 0;
  for (; i + 16 <= len; i += 16) {
    uint8x16_t blk = vrbitq_u8(vld1q_u8(buf + i));
    acc = ghash_mul_ref(veorq_u64(acc, vreinterpretq_u64_u8(blk)), h_ref);
  }
  if (i < len) {
    uint8_t tail[16];
    memset(tail, 0, 16);
    memcpy(tail, buf + i, (size_t)(len - i));
    uint8x16_t blk = vrbitq_u8(vld1q_u8(tail));
    acc = ghash_mul_ref(veorq_u64(acc, vreinterpretq_u64_u8(blk)), h_ref);
  }
  return acc;
}

void quic_hw_aes_expand(const uint8_t *key, int key_len, uint8_t *rk240,
                        uint8_t *h_out16) {
  aes_expand_key_bytes(key, key_len, rk240);
  int nr = (key_len == 32) ? 14 : 10;
  uint8x16_t z = vdupq_n_u8(0);
  uint8x16_t h = aes_enc_block_rk(rk240, nr, z);
  uint64x2_t h1 = vreinterpretq_u64_u8(vrbitq_u8(h));
  vst1q_u8(h_out16, vreinterpretq_u8_u64(h1)); /* store H pre-bit-reflected! */
  if (nr == 10) {
    /* AES-128 uses rk240[0..175]; precompute H^2, H^3, H^4 into
     * rk240[176..223]! */
    uint64x2_t h2 = ghash_mul_ref(h1, h1);
    uint64x2_t h3 = ghash_mul_ref(h2, h1);
    uint64x2_t h4 = ghash_mul_ref(h2, h2);
    vst1q_u8(rk240 + 176, vreinterpretq_u8_u64(h2));
    vst1q_u8(rk240 + 192, vreinterpretq_u8_u64(h3));
    vst1q_u8(rk240 + 208, vreinterpretq_u8_u64(h4));
  }
}

void quic_hw_aes_ecb(const uint8_t *rk240, int nr, const uint8_t *in16,
                     uint8_t *out16) {
  uint8x16_t v = aes_enc_block_rk(rk240, nr, vld1q_u8(in16));
  vst1q_u8(out16, v);
}

void quic_hw_aes_gcm_seal(const uint8_t *rk240, int nr, const uint8_t *h_ref16,
                          const uint8_t *nonce12, const uint8_t *aad,
                          int aad_len, const uint8_t *pt, int pt_len,
                          uint8_t *ct, uint8_t *tag16) {
  uint8_t j0_bytes[16];
  memcpy(j0_bytes, nonce12, 12);
  j0_bytes[12] = 0;
  j0_bytes[13] = 0;
  j0_bytes[14] = 0;
  j0_bytes[15] = 1;
  uint8x16_t j0 = vld1q_u8(j0_bytes);
  uint8x16_t e_j0 = aes_enc_block_rk(rk240, nr, j0);

  uint64x2_t h1 = vreinterpretq_u64_u8(vld1q_u8(h_ref16));
  uint64x2_t acc = vdupq_n_u64(0);
  acc = ghash_update_buf(acc, h1, aad, aad_len);

  uint32_t ctr_val = 2;
  int i = 0;
  if (pt_len >= 64) {
    uint64x2_t h2, h3, h4;
    if (nr == 10) {
      h2 = vreinterpretq_u64_u8(vld1q_u8(rk240 + 176));
      h3 = vreinterpretq_u64_u8(vld1q_u8(rk240 + 192));
      h4 = vreinterpretq_u64_u8(vld1q_u8(rk240 + 208));
    } else {
      h2 = ghash_mul_ref(h1, h1);
      h3 = ghash_mul_ref(h2, h1);
      h4 = ghash_mul_ref(h2, h2);
    }
    for (; i + 64 <= pt_len; i += 64) {
      uint8x16_t c0 = vreinterpretq_u8_u32(vsetq_lane_u32(
          __builtin_bswap32(ctr_val), vreinterpretq_u32_u8(j0), 3));
      uint8x16_t c1 = vreinterpretq_u8_u32(vsetq_lane_u32(
          __builtin_bswap32(ctr_val + 1), vreinterpretq_u32_u8(j0), 3));
      uint8x16_t c2 = vreinterpretq_u8_u32(vsetq_lane_u32(
          __builtin_bswap32(ctr_val + 2), vreinterpretq_u32_u8(j0), 3));
      uint8x16_t c3 = vreinterpretq_u8_u32(vsetq_lane_u32(
          __builtin_bswap32(ctr_val + 3), vreinterpretq_u32_u8(j0), 3));
      ctr_val += 4;
      aes_enc_4blocks_rk(rk240, nr, &c0, &c1, &c2, &c3);
      uint8x16_t out0 = veorq_u8(c0, vld1q_u8(pt + i));
      uint8x16_t out1 = veorq_u8(c1, vld1q_u8(pt + i + 16));
      uint8x16_t out2 = veorq_u8(c2, vld1q_u8(pt + i + 32));
      uint8x16_t out3 = veorq_u8(c3, vld1q_u8(pt + i + 48));
      vst1q_u8(ct + i, out0);
      vst1q_u8(ct + i + 16, out1);
      vst1q_u8(ct + i + 32, out2);
      vst1q_u8(ct + i + 48, out3);

      acc = ghash_4blocks_ref(acc, out0, out1, out2, out3, h1, h2, h3, h4);
    }
  }
  for (; i + 16 <= pt_len; i += 16) {
    uint8x16_t c = vreinterpretq_u8_u32(vsetq_lane_u32(
        __builtin_bswap32(ctr_val++), vreinterpretq_u32_u8(j0), 3));
    uint8x16_t ks = aes_enc_block_rk(rk240, nr, c);
    uint8x16_t out = veorq_u8(ks, vld1q_u8(pt + i));
    vst1q_u8(ct + i, out);
    acc =
        ghash_mul_ref(veorq_u64(acc, vreinterpretq_u64_u8(vrbitq_u8(out))), h1);
  }
  if (i < pt_len) {
    uint8_t blk[16];
    memset(blk, 0, 16);
    int rem = pt_len - i;
    memcpy(blk, pt + i, (size_t)rem);
    uint8x16_t c = vreinterpretq_u8_u32(vsetq_lane_u32(
        __builtin_bswap32(ctr_val), vreinterpretq_u32_u8(j0), 3));
    uint8x16_t ks = aes_enc_block_rk(rk240, nr, c);
    uint8x16_t out = veorq_u8(ks, vld1q_u8(blk));
    uint8_t out_b[16];
    vst1q_u8(out_b, out);
    memcpy(ct + i, out_b, (size_t)rem);
    memset(out_b + rem, 0, (size_t)(16 - rem));
    acc = ghash_mul_ref(
        veorq_u64(acc, vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(out_b)))), h1);
  }

  uint8_t len_blk[16];
  uint64_t aad_bits = (uint64_t)aad_len * 8ULL;
  uint64_t ct_bits = (uint64_t)pt_len * 8ULL;
  uint64_t lb0 = __builtin_bswap64(aad_bits);
  uint64_t lb1 = __builtin_bswap64(ct_bits);
  memcpy(len_blk, &lb0, 8);
  memcpy(len_blk + 8, &lb1, 8);
  acc = ghash_mul_ref(
      veorq_u64(acc, vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(len_blk)))), h1);

  uint8x16_t tag_v = veorq_u8(vrbitq_u8(vreinterpretq_u8_u64(acc)), e_j0);
  vst1q_u8(tag16, tag_v);
}

int quic_hw_aes_gcm_open(const uint8_t *rk240, int nr, const uint8_t *h_ref16,
                         const uint8_t *nonce12, const uint8_t *aad,
                         int aad_len, const uint8_t *ct, int ct_len,
                         const uint8_t *tag16, uint8_t *pt) {
  uint8_t j0_bytes[16];
  memcpy(j0_bytes, nonce12, 12);
  j0_bytes[12] = 0;
  j0_bytes[13] = 0;
  j0_bytes[14] = 0;
  j0_bytes[15] = 1;
  uint8x16_t j0 = vld1q_u8(j0_bytes);
  uint8x16_t e_j0 = aes_enc_block_rk(rk240, nr, j0);

  uint64x2_t h1 = vreinterpretq_u64_u8(vld1q_u8(h_ref16));
  uint64x2_t acc = vdupq_n_u64(0);
  acc = ghash_update_buf(acc, h1, aad, aad_len);

  /* Single-pass fused 4-way AES-CTR + 4-way Karatsuba GHASH; pt is zeroed on
   * tag mismatch. */
  uint32_t ctr_val = 2;
  int i = 0;
  if (ct_len >= 64) {
    uint64x2_t h2, h3, h4;
    if (nr == 10) {
      h2 = vreinterpretq_u64_u8(vld1q_u8(rk240 + 176));
      h3 = vreinterpretq_u64_u8(vld1q_u8(rk240 + 192));
      h4 = vreinterpretq_u64_u8(vld1q_u8(rk240 + 208));
    } else {
      h2 = ghash_mul_ref(h1, h1);
      h3 = ghash_mul_ref(h2, h1);
      h4 = ghash_mul_ref(h2, h2);
    }
    for (; i + 64 <= ct_len; i += 64) {
      uint8x16_t in0 = vld1q_u8(ct + i);
      uint8x16_t in1 = vld1q_u8(ct + i + 16);
      uint8x16_t in2 = vld1q_u8(ct + i + 32);
      uint8x16_t in3 = vld1q_u8(ct + i + 48);

      uint8x16_t c0 = vreinterpretq_u8_u32(vsetq_lane_u32(
          __builtin_bswap32(ctr_val), vreinterpretq_u32_u8(j0), 3));
      uint8x16_t c1 = vreinterpretq_u8_u32(vsetq_lane_u32(
          __builtin_bswap32(ctr_val + 1), vreinterpretq_u32_u8(j0), 3));
      uint8x16_t c2 = vreinterpretq_u8_u32(vsetq_lane_u32(
          __builtin_bswap32(ctr_val + 2), vreinterpretq_u32_u8(j0), 3));
      uint8x16_t c3 = vreinterpretq_u8_u32(vsetq_lane_u32(
          __builtin_bswap32(ctr_val + 3), vreinterpretq_u32_u8(j0), 3));
      ctr_val += 4;
      aes_enc_4blocks_rk(rk240, nr, &c0, &c1, &c2, &c3);
      acc = ghash_4blocks_ref(acc, in0, in1, in2, in3, h1, h2, h3, h4);
      vst1q_u8(pt + i, veorq_u8(c0, in0));
      vst1q_u8(pt + i + 16, veorq_u8(c1, in1));
      vst1q_u8(pt + i + 32, veorq_u8(c2, in2));
      vst1q_u8(pt + i + 48, veorq_u8(c3, in3));
    }
  }
  for (; i + 16 <= ct_len; i += 16) {
    uint8x16_t in = vld1q_u8(ct + i);
    uint8x16_t c = vreinterpretq_u8_u32(vsetq_lane_u32(
        __builtin_bswap32(ctr_val++), vreinterpretq_u32_u8(j0), 3));
    uint8x16_t ks = aes_enc_block_rk(rk240, nr, c);
    acc =
        ghash_mul_ref(veorq_u64(acc, vreinterpretq_u64_u8(vrbitq_u8(in))), h1);
    vst1q_u8(pt + i, veorq_u8(ks, in));
  }
  if (i < ct_len) {
    uint8_t blk[16];
    memset(blk, 0, 16);
    int rem = ct_len - i;
    memcpy(blk, ct + i, (size_t)rem);
    uint8x16_t in = vld1q_u8(blk);
    acc =
        ghash_mul_ref(veorq_u64(acc, vreinterpretq_u64_u8(vrbitq_u8(in))), h1);
    uint8x16_t c = vreinterpretq_u8_u32(vsetq_lane_u32(
        __builtin_bswap32(ctr_val), vreinterpretq_u32_u8(j0), 3));
    uint8x16_t ks = aes_enc_block_rk(rk240, nr, c);
    uint8_t out_b[16];
    vst1q_u8(out_b, veorq_u8(ks, in));
    memcpy(pt + i, out_b, (size_t)rem);
  }

  uint8_t len_blk[16];
  uint64_t aad_bits = (uint64_t)aad_len * 8ULL;
  uint64_t ct_bits = (uint64_t)ct_len * 8ULL;
  uint64_t lb0 = __builtin_bswap64(aad_bits);
  uint64_t lb1 = __builtin_bswap64(ct_bits);
  memcpy(len_blk, &lb0, 8);
  memcpy(len_blk + 8, &lb1, 8);
  acc = ghash_mul_ref(
      veorq_u64(acc, vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(len_blk)))), h1);

  uint8x16_t exp_tag = veorq_u8(vrbitq_u8(vreinterpretq_u8_u64(acc)), e_j0);
  uint8_t exp_b[16];
  vst1q_u8(exp_b, exp_tag);
  uint8_t diff = 0;
  for (int k = 0; k < 16; k++)
    diff |= (uint8_t)(exp_b[k] ^ tag16[k]);
  if (diff != 0) {
    if (ct_len > 0)
      memset(pt, 0, (size_t)ct_len);
    return -1;
  }
  return 0;
}

#else /* Portable x86/non-ARMv8 OpenSSL EVP fallback */

void quic_hw_aes_expand(const uint8_t *key, int key_len, uint8_t *rk240,
                        uint8_t *h_out16) {
  aes_expand_key_bytes(key, key_len, rk240);
  /* Store raw key inside rk240+208 for OpenSSL fallback if needed, and H in
   * h_out16 */
  memcpy(rk240 + 208, key, (size_t)key_len);
  memset(h_out16, 0, 16);
}

void quic_hw_aes_ecb(const uint8_t *rk240, int nr, const uint8_t *in16,
                     uint8_t *out16) {
  const EVP_CIPHER *c = (nr == 14) ? EVP_aes_256_ecb() : EVP_aes_128_ecb();
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  EVP_EncryptInit_ex(ctx, c, NULL, rk240 + 208, NULL);
  EVP_CIPHER_CTX_set_padding(ctx, 0);
  EVP_EncryptUpdate(ctx, out16, &len, in16, 16);
  EVP_CIPHER_CTX_free(ctx);
}

void quic_hw_aes_gcm_seal(const uint8_t *rk240, int nr, const uint8_t *h_ref16,
                          const uint8_t *nonce12, const uint8_t *aad,
                          int aad_len, const uint8_t *pt, int pt_len,
                          uint8_t *ct, uint8_t *tag16) {
  (void)h_ref16;
  const EVP_CIPHER *c = (nr == 14) ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  EVP_EncryptInit_ex(ctx, c, NULL, rk240 + 208, nonce12);
  if (aad_len > 0)
    EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len);
  if (pt_len > 0)
    EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len);
  EVP_EncryptFinal_ex(ctx, ct + pt_len, &len);
  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag16);
  EVP_CIPHER_CTX_free(ctx);
}

int quic_hw_aes_gcm_open(const uint8_t *rk240, int nr, const uint8_t *h_ref16,
                         const uint8_t *nonce12, const uint8_t *aad,
                         int aad_len, const uint8_t *ct, int ct_len,
                         const uint8_t *tag16, uint8_t *pt) {
  (void)h_ref16;
  const EVP_CIPHER *c = (nr == 14) ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  EVP_DecryptInit_ex(ctx, c, NULL, rk240 + 208, nonce12);
  if (aad_len > 0)
    EVP_DecryptUpdate(ctx, NULL, &len, aad, aad_len);
  if (ct_len > 0)
    EVP_DecryptUpdate(ctx, pt, &len, ct, ct_len);
  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag16);
  int rc = EVP_DecryptFinal_ex(ctx, pt + ct_len, &len);
  EVP_CIPHER_CTX_free(ctx);
  if (rc <= 0) {
    if (ct_len > 0)
      memset(pt, 0, (size_t)ct_len);
    return -1;
  }
  return 0;
}

#endif

/* =========================================================================
 * 2. ChaCha20-Poly1305 & ChaCha20 HP (Cached TLS EVP Contexts)
 * ========================================================================= */

static _Thread_local EVP_CIPHER_CTX *tl_chacha_aead = NULL;
static _Thread_local EVP_CIPHER_CTX *tl_chacha_hp = NULL;

static EVP_CIPHER_CTX *get_chacha_aead_ctx(void) {
  if (!tl_chacha_aead)
    tl_chacha_aead = EVP_CIPHER_CTX_new();
  return tl_chacha_aead;
}

static EVP_CIPHER_CTX *get_chacha_hp_ctx(void) {
  if (!tl_chacha_hp)
    tl_chacha_hp = EVP_CIPHER_CTX_new();
  return tl_chacha_hp;
}

void quic_hw_chacha_hp(const uint8_t *key32, const uint8_t *sample16,
                       uint8_t *mask5) {
  static const uint8_t zeros[5] = {0, 0, 0, 0, 0};
  EVP_CIPHER_CTX *ctx = get_chacha_hp_ctx();
  int outl = 0;
  EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, key32, sample16);
  EVP_EncryptUpdate(ctx, mask5, &outl, zeros, 5);
}

void quic_hw_chacha_poly_seal(const uint8_t *key32, const uint8_t *nonce12,
                              const uint8_t *aad, int aad_len,
                              const uint8_t *pt, int pt_len, uint8_t *ct,
                              uint8_t *tag16) {
  EVP_CIPHER_CTX *ctx = get_chacha_aead_ctx();
  int len = 0;
  EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key32, nonce12);
  if (aad_len > 0)
    EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len);
  if (pt_len > 0)
    EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len);
  EVP_EncryptFinal_ex(ctx, ct + pt_len, &len);
  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag16);
}

int quic_hw_chacha_poly_open(const uint8_t *key32, const uint8_t *nonce12,
                             const uint8_t *aad, int aad_len, const uint8_t *ct,
                             int ct_len, const uint8_t *tag16, uint8_t *pt) {
  EVP_CIPHER_CTX *ctx = get_chacha_aead_ctx();
  int len = 0;
  EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key32, nonce12);
  if (aad_len > 0)
    EVP_DecryptUpdate(ctx, NULL, &len, aad, aad_len);
  if (ct_len > 0)
    EVP_DecryptUpdate(ctx, pt, &len, ct, ct_len);
  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag16);
  int rc = EVP_DecryptFinal_ex(ctx, pt + ct_len, &len);
  if (rc <= 0) {
    if (ct_len > 0)
      memset(pt, 0, (size_t)ct_len);
    return -1;
  }
  return 0;
}

/* =========================================================================
 * 3. Hardware-Accelerated Hashing & Asymmetric Crypto (OpenSSL 3 EVP)
 * ========================================================================= */

#ifdef QUIC_ARMV8_SHA2
static const uint32_t quic_sha256_k[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU,
    0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U,
    0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U,
    0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U,
    0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
    0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U,
    0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U, 0x1e376c08U,
    0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU,
    0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

static inline void sha256_block_hw(uint32x4_t *st0, uint32x4_t *st1,
                                   const uint8_t *blk) {
  uint32x4_t s0 = *st0, s1 = *st1;
  uint32x4_t s0_save = s0, s1_save = s1;
  uint32x4_t w0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk)));
  uint32x4_t w1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 16)));
  uint32x4_t w2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 32)));
  uint32x4_t w3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 48)));
  uint32x4_t t0, t1;
#define QSHA_STEP(k_off, m0, m1, m2, m3)                                       \
  t0 = vaddq_u32(m0, vld1q_u32(quic_sha256_k + (k_off)));                      \
  t1 = s0;                                                                     \
  s0 = vsha256hq_u32(s0, s1, t0);                                              \
  s1 = vsha256h2q_u32(s1, t1, t0);                                             \
  m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
#define QSHA_LAST(k_off, m0)                                                   \
  t0 = vaddq_u32(m0, vld1q_u32(quic_sha256_k + (k_off)));                      \
  t1 = s0;                                                                     \
  s0 = vsha256hq_u32(s0, s1, t0);                                              \
  s1 = vsha256h2q_u32(s1, t1, t0);
  QSHA_STEP(0, w0, w1, w2, w3);
  QSHA_STEP(4, w1, w2, w3, w0);
  QSHA_STEP(8, w2, w3, w0, w1);
  QSHA_STEP(12, w3, w0, w1, w2);
  QSHA_STEP(16, w0, w1, w2, w3);
  QSHA_STEP(20, w1, w2, w3, w0);
  QSHA_STEP(24, w2, w3, w0, w1);
  QSHA_STEP(28, w3, w0, w1, w2);
  QSHA_STEP(32, w0, w1, w2, w3);
  QSHA_STEP(36, w1, w2, w3, w0);
  QSHA_STEP(40, w2, w3, w0, w1);
  QSHA_STEP(44, w3, w0, w1, w2);
  QSHA_LAST(48, w0);
  QSHA_LAST(52, w1);
  QSHA_LAST(56, w2);
  QSHA_LAST(60, w3);
#undef QSHA_STEP
#undef QSHA_LAST
  *st0 = vaddq_u32(s0, s0_save);
  *st1 = vaddq_u32(s1, s1_save);
}
#endif

void quic_hw_sha256(const uint8_t *data, int len, uint8_t *out32) {
#ifdef QUIC_ARMV8_SHA2
  uint32x4_t st0 = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU};
  uint32x4_t st1 = {0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
  size_t ulen = (len > 0) ? (size_t)len : 0;
  size_t i = 0;
  for (; i + 64 <= ulen; i += 64) {
    sha256_block_hw(&st0, &st1, data + i);
  }
  uint8_t pad[128];
  memset(pad, 0, sizeof(pad));
  size_t rem = ulen - i;
  if (rem > 0)
    memcpy(pad, data + i, rem);
  pad[rem] = 0x80;
  size_t blk_len = (rem + 9 <= 64) ? 64 : 128;
  uint64_t bits = __builtin_bswap64((uint64_t)ulen * 8ULL);
  memcpy(pad + blk_len - 8, &bits, 8);
  sha256_block_hw(&st0, &st1, pad);
  if (blk_len == 128)
    sha256_block_hw(&st0, &st1, pad + 64);
  vst1q_u8(out32, vrev32q_u8(vreinterpretq_u8_u32(st0)));
  vst1q_u8(out32 + 16, vrev32q_u8(vreinterpretq_u8_u32(st1)));
#else
  SHA256(data, (size_t)len, out32);
#endif
}

void quic_hw_sha384(const uint8_t *data, int len, uint8_t *out48) {
  SHA384(data, (size_t)len, out48);
}

void quic_hw_sha512(const uint8_t *data, int len, uint8_t *out64) {
  SHA512(data, (size_t)len, out64);
}

/* Single-entry thread-local X25519 private key cache avoids redundant basepoint
 * scalar multiplication when Server_Accept_Initial derives both Public_Key(s)
 * and Shared_Secret(s, peer_pub) with the same ephemeral scalar. */
static _Thread_local uint8_t tl_x25519_priv[32];
static _Thread_local int tl_x25519_valid = 0;
static _Thread_local EVP_PKEY *tl_x25519_pkey = NULL;

static EVP_PKEY *get_x25519_priv_pkey(const uint8_t *scalar32) {
  if (tl_x25519_valid && CRYPTO_memcmp(tl_x25519_priv, scalar32, 32) == 0 &&
      tl_x25519_pkey) {
    return tl_x25519_pkey;
  }
  EVP_PKEY *pk =
      EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, scalar32, 32);
  if (pk) {
    if (tl_x25519_pkey)
      EVP_PKEY_free(tl_x25519_pkey);
    tl_x25519_pkey = pk;
    memcpy(tl_x25519_priv, scalar32, 32);
    tl_x25519_valid = 1;
  }
  return pk;
}

int quic_hw_x25519(const uint8_t *scalar32, const uint8_t *point32,
                   uint8_t *out32) {
  EVP_PKEY *priv = get_x25519_priv_pkey(scalar32);
  if (!priv) {
    memset(out32, 0, 32);
    return -1;
  }
  /* Fast path for basepoint public key derivation: skips peer EVP_PKEY +
   * EVP_PKEY_CTX alloc */
  if (point32[0] == 9) {
    uint64_t rest = 0;
    for (int i = 1; i < 32; i++)
      rest |= point32[i];
    if (rest == 0) {
      size_t publen = 32;
      int ok = (EVP_PKEY_get_raw_public_key(priv, out32, &publen) > 0 &&
                publen == 32)
                   ? 0
                   : -1;
      if (ok != 0)
        memset(out32, 0, 32);
      return ok;
    }
  }
  EVP_PKEY *peer =
      EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, point32, 32);
  if (!peer) {
    memset(out32, 0, 32);
    return -1;
  }
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
  size_t skeylen = 32;
  int ok = (ctx && EVP_PKEY_derive_init(ctx) > 0 &&
            EVP_PKEY_derive_set_peer(ctx, peer) > 0 &&
            EVP_PKEY_derive(ctx, out32, &skeylen) > 0 && skeylen == 32)
               ? 0
               : -1;
  if (ok != 0)
    memset(out32, 0, 32);
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(peer);
  return ok;
}

/* Single-entry thread-local key + MD_CTX caches eliminate EVP allocation
 * overhead on hot handshakes */
static _Thread_local uint8_t tl_ed_seed[32];
static _Thread_local int tl_ed_valid = 0;
static _Thread_local EVP_PKEY *tl_ed_pkey = NULL;
static _Thread_local EVP_MD_CTX *tl_md_ctx = NULL;

static inline EVP_MD_CTX *get_reusable_md_ctx(void) {
  if (!tl_md_ctx) {
    tl_md_ctx = EVP_MD_CTX_new();
  } else {
    EVP_MD_CTX_reset(tl_md_ctx);
  }
  return tl_md_ctx;
}

static EVP_PKEY *get_ed25519_pkey(const uint8_t *seed32) {
  if (tl_ed_valid && memcmp(tl_ed_seed, seed32, 32) == 0 && tl_ed_pkey) {
    return tl_ed_pkey;
  }
  EVP_PKEY *pk =
      EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed32, 32);
  if (pk) {
    if (tl_ed_pkey)
      EVP_PKEY_free(tl_ed_pkey);
    tl_ed_pkey = pk;
    memcpy(tl_ed_seed, seed32, 32);
    tl_ed_valid = 1;
  }
  return pk;
}

void quic_hw_ed25519_pub(const uint8_t *seed32, uint8_t *pub32) {
  EVP_PKEY *pk = get_ed25519_pkey(seed32);
  size_t len = 32;
  if (!pk || EVP_PKEY_get_raw_public_key(pk, pub32, &len) <= 0) {
    memset(pub32, 0, 32);
  }
}

void quic_hw_ed25519_sign(const uint8_t *seed32, const uint8_t *msg, int len,
                          uint8_t *sig64) {
  EVP_PKEY *pk = get_ed25519_pkey(seed32);
  EVP_MD_CTX *mctx = get_reusable_md_ctx();
  size_t siglen = 64;
  if (!pk || !mctx || EVP_DigestSignInit(mctx, NULL, NULL, NULL, pk) <= 0 ||
      EVP_DigestSign(mctx, sig64, &siglen, msg, (size_t)len) <= 0) {
    memset(sig64, 0, 64);
  }
}

/* OpenSSL 3.5 added ML-KEM. Classical builds can still use older libcrypto. */
int quic_mlkem768_available(void) {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
  EVP_KEM *kem = EVP_KEM_fetch(NULL, "ML-KEM-768", NULL);
  int available = ctx != NULL && kem != NULL;
  EVP_KEM_free(kem);
  EVP_PKEY_CTX_free(ctx);
  return available;
#else
  return 0;
#endif
}

int quic_mlkem768_encapsulate(uint8_t public_key[1184],
                             uint8_t ciphertext[1088], uint8_t secret[32]) {
  int ok = 0;
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
  EVP_PKEY *key = NULL;
  EVP_PKEY_CTX *enc = NULL;
  EVP_PKEY_CTX *import = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, public_key, 1184),
      OSSL_PARAM_construct_end()};
  size_t ciphertext_len = 1088, secret_len = 32;
  if (import && EVP_PKEY_fromdata_init(import) > 0 &&
      EVP_PKEY_fromdata(import, &key, EVP_PKEY_PUBLIC_KEY, params) > 0) {
    enc = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    ok = enc && EVP_PKEY_public_check(enc) > 0 &&
         EVP_PKEY_encapsulate_init(enc, NULL) > 0 &&
         EVP_PKEY_encapsulate(enc, ciphertext, &ciphertext_len, secret, &secret_len) > 0 &&
         ciphertext_len == 1088 && secret_len == 32;
  }
  EVP_PKEY_CTX_free(enc);
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(import);
#else
  (void)public_key;
#endif
  if (!ok) {
    memset(ciphertext, 0, 1088);
    OPENSSL_cleanse(secret, 32);
  }
  return ok;
}

static _Thread_local uint8_t tl_p256_priv[32];
static _Thread_local int tl_p256_valid = 0;
static _Thread_local EVP_PKEY *tl_p256_pkey = NULL;

static EVP_PKEY *get_p256_pkey(const uint8_t *priv32) {
  if (tl_p256_valid && memcmp(tl_p256_priv, priv32, 32) == 0 && tl_p256_pkey) {
    return tl_p256_pkey;
  }
  BIGNUM *bn_priv = BN_bin2bn(priv32, 32, NULL);
  EC_GROUP *grp = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  EC_POINT *pub_pt = grp ? EC_POINT_new(grp) : NULL;
  uint8_t pub_uncomp[65];
  EVP_PKEY *pk = NULL;

  if (bn_priv && grp && pub_pt &&
      EC_POINT_mul(grp, pub_pt, bn_priv, NULL, NULL, NULL) > 0 &&
      EC_POINT_point2oct(grp, pub_pt, POINT_CONVERSION_UNCOMPRESSED, pub_uncomp,
                         sizeof(pub_uncomp), NULL) == 65) {
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    if (bld) {
      OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                                      "prime256v1", 0);
      OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, bn_priv);
      OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub_uncomp,
                                       65);
      OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
      EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
      if (params && pctx && EVP_PKEY_fromdata_init(pctx) > 0) {
        EVP_PKEY_fromdata(pctx, &pk, EVP_PKEY_KEYPAIR, params);
      }
      EVP_PKEY_CTX_free(pctx);
      OSSL_PARAM_free(params);
      OSSL_PARAM_BLD_free(bld);
    }
  }
  EC_POINT_free(pub_pt);
  EC_GROUP_free(grp);
  BN_clear_free(bn_priv);

  if (pk) {
    if (tl_p256_pkey)
      EVP_PKEY_free(tl_p256_pkey);
    tl_p256_pkey = pk;
    memcpy(tl_p256_priv, priv32, 32);
    tl_p256_valid = 1;
  }
  return pk;
}

void quic_hw_p256_pub(const uint8_t *priv32, uint8_t *pubx32, uint8_t *puby32) {
  EVP_PKEY *pk = get_p256_pkey(priv32);
  uint8_t pub_uncomp[65];
  size_t len = sizeof(pub_uncomp);
  if (pk &&
      EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, pub_uncomp,
                                      sizeof(pub_uncomp), &len) > 0 &&
      len == 65 && pub_uncomp[0] == 0x04) {
    memcpy(pubx32, pub_uncomp + 1, 32);
    memcpy(puby32, pub_uncomp + 33, 32);
  } else {
    memset(pubx32, 0, 32);
    memset(puby32, 0, 32);
  }
}

void quic_hw_p256_sign_der(const uint8_t *priv32, const uint8_t *msg, int len,
                           uint8_t *sig72, int *sig_len) {
  EVP_PKEY *pk = get_p256_pkey(priv32);
  EVP_MD_CTX *mctx = get_reusable_md_ctx();
  size_t slen = 72;
  memset(sig72, 0, 72);
  *sig_len = 0;
  if (pk && mctx &&
      EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pk) > 0 &&
      EVP_DigestSign(mctx, sig72, &slen, msg, (size_t)len) > 0 && slen >= 8 &&
      slen <= 72) {
    *sig_len = (int)slen;
  }
}

int quic_hw_p256_verify_der(const uint8_t *pubx32, const uint8_t *puby32,
                            const uint8_t *msg, int len, const uint8_t *sig_der,
                            int sig_len) {
  uint8_t pub_uncomp[65];
  pub_uncomp[0] = 0x04;
  memcpy(pub_uncomp + 1, pubx32, 32);
  memcpy(pub_uncomp + 33, puby32, 32);

  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
  EVP_PKEY *pk = NULL;
  if (bld) {
    OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                                    "prime256v1", 0);
    OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub_uncomp,
                                     65);
    OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (params && pctx && EVP_PKEY_fromdata_init(pctx) > 0) {
      EVP_PKEY_fromdata(pctx, &pk, EVP_PKEY_PUBLIC_KEY, params);
    }
    EVP_PKEY_CTX_free(pctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
  }
  if (!pk)
    return 0;

  EVP_MD_CTX *mctx = EVP_MD_CTX_new();
  int ok =
      (mctx && EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pk) > 0 &&
       EVP_DigestVerify(mctx, sig_der, (size_t)sig_len, msg, (size_t)len) == 1)
          ? 1
          : 0;
  EVP_MD_CTX_free(mctx);
  EVP_PKEY_free(pk);
  return ok;
}

/* =========================================================================
 * 4. Standard PEM / PKCS#8 DER Certificate & Private Key Loader
 * ========================================================================= */

static const void *quic_memmem(const void *haystack, size_t hlen,
                               const void *needle, size_t nlen) {
  if (nlen == 0)
    return haystack;
  if (!haystack || !needle || hlen < nlen)
    return NULL;
  const uint8_t *h = (const uint8_t *)haystack;
  const uint8_t *n = (const uint8_t *)needle;
  size_t limit = hlen - nlen;
  for (size_t i = 0; i <= limit; i++) {
    if (h[i] == n[0] && memcmp(h + i, n, nlen) == 0)
      return h + i;
  }
  return NULL;
}

int quic_load_cert_file(const char *path, uint8_t *out_buf, int max_len,
                        int *out_len) {
  *out_len = 0;
  if (!path || !out_buf || max_len <= 0)
    return -1;
  FILE *f = fopen(path, "rb");
  if (!f)
    return -1;
  if (fseek(f, 0, SEEK_END) != 0) {
    fclose(f);
    return -1;
  }
  long fsz = ftell(f);
  if (fseek(f, 0, SEEK_SET) != 0) {
    fclose(f);
    return -1;
  }
  if (fsz <= 0 || fsz > 65536) {
    fclose(f);
    return -1;
  }

  uint8_t *raw = (uint8_t *)malloc((size_t)fsz);
  if (!raw) {
    fclose(f);
    return -1;
  }
  size_t n = fread(raw, 1, (size_t)fsz, f);
  fclose(f);
  if ((long)n != fsz) {
    free(raw);
    return -1;
  }

  /* Detect PEM (single cert or multi-cert fullchain.pem / CA bundle) vs raw DER
   */
  if (quic_memmem(raw, n, "-----BEGIN", 10) != NULL) {
    ERR_clear_error();
    BIO *bio = BIO_new_mem_buf(raw, (int)n);
    if (!bio) {
      free(raw);
      return -1;
    }
    int total = 0;
    int count = 0;
    int ok = 1;
    for (;;) {
      X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
      if (!cert) {
        unsigned long err = ERR_peek_last_error();
        if (count > 0 && ERR_GET_LIB(err) == ERR_LIB_PEM &&
            ERR_GET_REASON(err) == PEM_R_NO_START_LINE) {
          ERR_clear_error();
        } else {
          ERR_clear_error();
          ok = 0;
        }
        break;
      }
      int der_len = i2d_X509(cert, NULL);
      if (der_len <= 0 || total + der_len > max_len) {
        X509_free(cert);
        ok = 0;
        break;
      }
      uint8_t *p = out_buf + total;
      if (i2d_X509(cert, &p) != der_len) {
        X509_free(cert);
        ok = 0;
        break;
      }
      total += der_len;
      count++;
      X509_free(cert);
    }
    BIO_free(bio);
    free(raw);
    if (!ok || count <= 0 || total <= 0) {
      memset(out_buf, 0, (size_t)max_len);
      *out_len = 0;
      return -1;
    }
    *out_len = total;
    return 0;
  }

  if ((int)n <= max_len) {
    const unsigned char *p = raw;
    const unsigned char *end = raw + n;
    int count = 0;
    int ok = 1;
    while (p < end) {
      X509 *c = d2i_X509(NULL, &p, (long)(end - p));
      if (!c) {
        ok = 0;
        break;
      }
      count++;
      X509_free(c);
    }
    if (ok && count > 0 && p == end) {
      memcpy(out_buf, raw, n);
      *out_len = (int)n;
      free(raw);
      return 0;
    }
  }
  free(raw);
  return -1;
}

int quic_load_key_file(const char *path, uint8_t *out_seed32) {
  memset(out_seed32, 0, 32);
  if (!path)
    return -1;
  FILE *f = fopen(path, "rb");
  if (!f)
    return -1;
  fseek(f, 0, SEEK_END);
  long fsz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (fsz <= 0 || fsz > 65536) {
    fclose(f);
    return -1;
  }

  uint8_t *raw = (uint8_t *)malloc((size_t)fsz);
  if (!raw) {
    fclose(f);
    return -1;
  }
  size_t n = fread(raw, 1, (size_t)fsz, f);
  fclose(f);
  if ((long)n != fsz) {
    free(raw);
    return -1;
  }

  /* Raw 32-byte seed file */
  if (n == 32 && quic_memmem(raw, n, "-----BEGIN", 10) == NULL) {
    memcpy(out_seed32, raw, 32);
    free(raw);
    return 0;
  }

  /* PEM or PKCS#8 DER private key */
  EVP_PKEY *pk = NULL;
  if (quic_memmem(raw, n, "-----BEGIN", 10) != NULL) {
    BIO *bio = BIO_new_mem_buf(raw, (int)n);
    if (bio) {
      pk = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
      BIO_free(bio);
    }
  } else {
    const unsigned char *p = raw;
    pk = d2i_AutoPrivateKey(NULL, &p, (long)n);
  }

  int rc = -1;
  if (pk) {
    if (EVP_PKEY_is_a(pk, "ED25519")) {
      size_t len = 32;
      if (EVP_PKEY_get_raw_private_key(pk, out_seed32, &len) > 0 && len == 32) {
        rc = 0;
      }
    } else if (EVP_PKEY_is_a(pk, "EC")) {
      BIGNUM *bn = NULL;
      if (EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, &bn) > 0 && bn) {
        if (BN_bn2binpad(bn, out_seed32, 32) == 32)
          rc = 0;
        BN_clear_free(bn);
      }
    }
    EVP_PKEY_free(pk);
  }
  memset(raw, 0, n);
  free(raw);
  return rc;
}

/* Thread-local cached RSA EVP_PKEY for zero-alloc hot-path RSA-PSS signing */
static _Thread_local uint8_t tl_rsa_tag[32];
static _Thread_local int tl_rsa_len = 0;
static _Thread_local EVP_PKEY *tl_rsa_pkey = NULL;

static EVP_PKEY *get_rsa_pkey(const uint8_t *pkcs8_der, int der_len) {
  if (der_len <= 0 || !pkcs8_der)
    return NULL;
  uint8_t tag[32];
  SHA256(pkcs8_der, (size_t)der_len, tag);
  if (tl_rsa_pkey && tl_rsa_len == der_len &&
      memcmp(tl_rsa_tag, tag, 32) == 0) {
    return tl_rsa_pkey;
  }
  const unsigned char *p = pkcs8_der;
  EVP_PKEY *pk = d2i_AutoPrivateKey(NULL, &p, (long)der_len);
  if (pk && EVP_PKEY_is_a(pk, "RSA")) {
    if (tl_rsa_pkey)
      EVP_PKEY_free(tl_rsa_pkey);
    tl_rsa_pkey = pk;
    tl_rsa_len = der_len;
    memcpy(tl_rsa_tag, tag, 32);
    return pk;
  }
  if (pk)
    EVP_PKEY_free(pk);
  return NULL;
}

void quic_hw_rsa_pss_sign(const uint8_t *pkcs8_der, int der_len,
                          const uint8_t *msg, int msg_len, int use_sha384,
                          uint8_t *sig512, int *sig_len) {
  memset(sig512, 0, 512);
  *sig_len = 0;
  EVP_PKEY *pk = get_rsa_pkey(pkcs8_der, der_len);
  EVP_MD_CTX *mctx = get_reusable_md_ctx();
  if (!pk || !mctx)
    return;

  const EVP_MD *md = use_sha384 ? EVP_sha384() : EVP_sha256();
  EVP_PKEY_CTX *pctx = NULL;
  size_t slen = 512;
  if (EVP_DigestSignInit(mctx, &pctx, md, NULL, pk) > 0 && pctx &&
      EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
      EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) > 0 &&
      EVP_DigestSign(mctx, sig512, &slen, msg, (size_t)msg_len) > 0 &&
      slen >= 64 && slen <= 512) {
    *sig_len = (int)slen;
  }
}

/* Enforce strict TLS leaf purpose (SSL server vs SSL client), EKU, and
 * digitalSignature KU on BOTH CA-anchored chains and pinned leaf certificates.
 */
static int check_leaf_tls_purpose(X509 *leaf, int is_server_cert) {
  if (!leaf)
    return 0;
  int req_purpose =
      is_server_cert ? X509_PURPOSE_SSL_SERVER : X509_PURPOSE_SSL_CLIENT;
  if (X509_check_purpose(leaf, req_purpose, 0) != 1) {
    return 0;
  }
  uint32_t ex_flags = X509_get_extension_flags(leaf);
  if ((ex_flags & EXFLAG_INVALID) != 0) {
    return 0;
  }
  if ((ex_flags & EXFLAG_XKUSAGE) != 0) {
    uint32_t xku = X509_get_extended_key_usage(leaf);
    uint32_t need = is_server_cert ? XKU_SSL_SERVER : XKU_SSL_CLIENT;
    if ((xku & need) == 0) {
      return 0;
    }
  }
  if ((ex_flags & EXFLAG_KUSAGE) != 0) {
    uint32_t ku = X509_get_key_usage(leaf);
    if ((ku & KU_DIGITAL_SIGNATURE) == 0) {
      return 0;
    }
  }
  return 1;
}

/* Parse either a TLS 1.3 Certificate message (0x0B || u24(body) || ctx ||
 * cert_list) or 1+ concatenated DER X.509 certificates (0x30 ...) into leaf +
 * untrusted intermediates. */
static int parse_peer_cert_chain(const uint8_t *blob, int blob_len,
                                 X509 **out_leaf,
                                 STACK_OF(X509) * *out_untrusted,
                                 const uint8_t **out_leaf_der,
                                 int *out_leaf_der_len) {
  *out_leaf = NULL;
  *out_untrusted = NULL;
  *out_leaf_der = NULL;
  *out_leaf_der_len = 0;
  if (!blob || blob_len <= 0)
    return 0;

  STACK_OF(X509) *untrusted = sk_X509_new_null();
  if (!untrusted)
    return 0;

  if (blob[0] == 0x0Bu && blob_len >= 13) {
    int body_len = ((int)blob[1] << 16) | ((int)blob[2] << 8) | (int)blob[3];
    if (4 + body_len == blob_len) {
      int ctx_len = (int)blob[4];
      if (1 + ctx_len + 3 <= body_len) {
        int lpos = 5 + ctx_len;
        int list_len = ((int)blob[lpos] << 16) | ((int)blob[lpos + 1] << 8) |
                       (int)blob[lpos + 2];
        int pos = lpos + 3;
        int end = pos + list_len;
        if (list_len > 0 && end == blob_len) {
          X509 *leaf = NULL;
          int ok = 1;
          while (pos < end) {
            if (end - pos < 5) {
              ok = 0;
              break;
            }
            int c_len = ((int)blob[pos] << 16) | ((int)blob[pos + 1] << 8) |
                        (int)blob[pos + 2];
            pos += 3;
            if (c_len <= 0 || end - pos < c_len + 2) {
              ok = 0;
              break;
            }
            const unsigned char *cp = blob + pos;
            X509 *c = d2i_X509(NULL, &cp, (long)c_len);
            if (!c || cp != blob + pos + c_len) {
              X509_free(c);
              ok = 0;
              break;
            }
            if (!leaf) {
              leaf = c;
              *out_leaf_der = blob + pos;
              *out_leaf_der_len = c_len;
            } else if (!sk_X509_push(untrusted, c)) {
              X509_free(c);
              ok = 0;
              break;
            }
            pos += c_len;
            int ext_len = ((int)blob[pos] << 8) | (int)blob[pos + 1];
            pos += 2;
            if (ext_len < 0 || end - pos < ext_len) {
              ok = 0;
              break;
            }
            pos += ext_len;
          }
          if (ok && leaf && pos == end) {
            *out_leaf = leaf;
            *out_untrusted = untrusted;
            return 1;
          }
          X509_free(leaf);
          sk_X509_pop_free(untrusted, X509_free);
          return 0;
        }
      }
    }
  }

  const unsigned char *p = blob;
  const unsigned char *end = blob + blob_len;
  X509 *leaf = NULL;
  while (p < end) {
    const unsigned char *start = p;
    X509 *c = d2i_X509(NULL, &p, (long)(end - p));
    if (!c) {
      X509_free(leaf);
      sk_X509_pop_free(untrusted, X509_free);
      return 0;
    }
    if (!leaf) {
      leaf = c;
      *out_leaf_der = start;
      *out_leaf_der_len = (int)(p - start);
    } else if (!sk_X509_push(untrusted, c)) {
      X509_free(c);
      X509_free(leaf);
      sk_X509_pop_free(untrusted, X509_free);
      return 0;
    }
  }
  if (!leaf || p != end) {
    X509_free(leaf);
    sk_X509_pop_free(untrusted, X509_free);
    return 0;
  }
  *out_leaf = leaf;
  *out_untrusted = untrusted;
  return 1;
}

/* Shared X.509 chain/purpose verification (+ optional hostname/IP check) and
 * TLS 1.3 CertificateVerify check */
static int verify_x509_chain_and_sig(const uint8_t *ca_der, int ca_len,
                                     const uint8_t *peer_cert_blob,
                                     int peer_cert_len, int is_server_cert,
                                     const char *expected_host, int host_len,
                                     uint16_t sig_alg, const uint8_t *cv_msg,
                                     int cv_msg_len, const uint8_t *sig_bytes,
                                     int sig_len) {
  if (!ca_der || ca_len <= 0 || !peer_cert_blob || peer_cert_len <= 0 ||
      !cv_msg || cv_msg_len <= 0 || !sig_bytes || sig_len <= 0) {
    return 0;
  }

  X509 *leaf_x509 = NULL;
  STACK_OF(X509) *untrusted = NULL;
  const uint8_t *leaf_der = NULL;
  int leaf_der_len = 0;
  if (!parse_peer_cert_chain(peer_cert_blob, peer_cert_len, &leaf_x509,
                             &untrusted, &leaf_der, &leaf_der_len)) {
    return 0;
  }

  int chain_ok = 0;
  if (check_leaf_tls_purpose(leaf_x509, is_server_cert)) {
    if (ca_len == leaf_der_len &&
        memcmp(ca_der, leaf_der, (size_t)ca_len) == 0) {
      const ASN1_TIME *nb = X509_get0_notBefore(leaf_x509);
      const ASN1_TIME *na = X509_get0_notAfter(leaf_x509);
      if (nb && na && X509_cmp_current_time(nb) < 0 &&
          X509_cmp_current_time(na) > 0) {
        chain_ok = 1;
      }
    } else {
      X509_STORE *store = X509_STORE_new();
      X509_STORE_CTX *sctx = X509_STORE_CTX_new();
      int store_ok = (store != NULL && sctx != NULL);
      int anchor_cnt = 0;
      const unsigned char *pca = ca_der;
      const unsigned char *ca_end = ca_der + ca_len;
      while (store_ok && pca < ca_end) {
        X509 *ca_x509 = d2i_X509(NULL, &pca, (long)(ca_end - pca));
        if (!ca_x509) {
          store_ok = 0;
          break;
        }
        if (X509_STORE_add_cert(store, ca_x509) != 1) {
          unsigned long err = ERR_peek_last_error();
          if (ERR_GET_LIB(err) == ERR_LIB_X509 &&
              ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
            ERR_clear_error();
          } else {
            ERR_clear_error();
            store_ok = 0;
          }
        }
        anchor_cnt++;
        X509_free(ca_x509);
      }
      int req_purpose =
          is_server_cert ? X509_PURPOSE_SSL_SERVER : X509_PURPOSE_SSL_CLIENT;
      if (store_ok && anchor_cnt > 0 && pca == ca_end &&
          X509_STORE_CTX_init(sctx, store, leaf_x509, untrusted) == 1 &&
          X509_STORE_CTX_set_purpose(sctx, req_purpose) == 1 &&
          X509_verify_cert(sctx) == 1) {
        chain_ok = 1;
      }
      ERR_clear_error();
      X509_STORE_CTX_free(sctx);
      X509_STORE_free(store);
    }
  }

  if (chain_ok && is_server_cert) {
    if (!expected_host || host_len <= 0 || host_len > 255) {
      chain_ok = 0;
    } else {
      char hbuf[256];
      memcpy(hbuf, expected_host, (size_t)host_len);
      hbuf[host_len] = '\0';
      if (memchr(hbuf, '\0', (size_t)host_len) != NULL) {
        chain_ok = 0;
      } else {
        const char *chk = hbuf;
        size_t chk_len = (size_t)host_len;
        char v6_unbracketed[256];
        if (chk_len >= 4 && chk[0] == '[' && chk[chk_len - 1] == ']') {
          memcpy(v6_unbracketed, chk + 1, chk_len - 2);
          v6_unbracketed[chk_len - 2] = '\0';
          unsigned char tmp_v6[16];
          if (inet_pton(AF_INET6, v6_unbracketed, tmp_v6) == 1) {
            chk = v6_unbracketed;
            chk_len -= 2;
          }
        }
        unsigned char ip_bin[16];
        int is_ip = (inet_pton(AF_INET, chk, ip_bin) == 1 ||
                     inet_pton(AF_INET6, chk, ip_bin) == 1);
        int host_ok = 0;
        if (is_ip) {
          host_ok = (X509_check_ip_asc(leaf_x509, chk, 0) == 1);
        } else {
          host_ok = (X509_check_host(leaf_x509, chk, chk_len,
                                     X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS,
                                     NULL) == 1);
        }
        if (!host_ok)
          chain_ok = 0;
      }
    }
  }

  int sig_ok = 0;
  if (chain_ok) {
    EVP_PKEY *pub = X509_get0_pubkey(leaf_x509);
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (pub && mctx) {
      if (sig_alg == 0x0807 && EVP_PKEY_is_a(pub, "ED25519")) {
        if (EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pub) > 0 &&
            EVP_DigestVerify(mctx, sig_bytes, (size_t)sig_len, cv_msg,
                             (size_t)cv_msg_len) == 1) {
          sig_ok = 1;
        }
      } else if (sig_alg == 0x0403 && EVP_PKEY_is_a(pub, "EC")) {
        if (EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pub) > 0 &&
            EVP_DigestVerify(mctx, sig_bytes, (size_t)sig_len, cv_msg,
                             (size_t)cv_msg_len) == 1) {
          sig_ok = 1;
        }
      } else if ((sig_alg == 0x0804 || sig_alg == 0x0805) &&
                 EVP_PKEY_is_a(pub, "RSA")) {
        const EVP_MD *md = (sig_alg == 0x0805) ? EVP_sha384() : EVP_sha256();
        EVP_PKEY_CTX *pctx = NULL;
        if (EVP_DigestVerifyInit(mctx, &pctx, md, NULL, pub) > 0 && pctx &&
            EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
            EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) >
                0 &&
            EVP_DigestVerify(mctx, sig_bytes, (size_t)sig_len, cv_msg,
                             (size_t)cv_msg_len) == 1) {
          sig_ok = 1;
        }
      }
    }
    ERR_clear_error();
    EVP_MD_CTX_free(mctx);
  }

  X509_free(leaf_x509);
  sk_X509_pop_free(untrusted, X509_free);
  return (chain_ok && sig_ok) ? 1 : 0;
}

/* Verify client X.509 certificate chain + clientAuth purpose + TLS 1.3
 * CertificateVerify signature */
int quic_hw_verify_client_mtls(const uint8_t *ca_der, int ca_len,
                               const uint8_t *cli_cert_der, int cli_cert_len,
                               uint16_t sig_alg, const uint8_t *cv_msg,
                               int cv_msg_len, const uint8_t *sig_bytes,
                               int sig_len) {
  return verify_x509_chain_and_sig(ca_der, ca_len, cli_cert_der, cli_cert_len,
                                   0, NULL, 0, sig_alg, cv_msg, cv_msg_len,
                                   sig_bytes, sig_len);
}

/* Verify server X.509 certificate chain + serverAuth purpose + mandatory
 * hostname/IP + TLS 1.3 CertificateVerify */
int quic_hw_verify_server_cert_and_sig(const uint8_t *ca_der, int ca_len,
                                       const uint8_t *srv_cert_der,
                                       int srv_cert_len,
                                       const char *expected_host, int host_len,
                                       uint16_t sig_alg, const uint8_t *cv_msg,
                                       int cv_msg_len, const uint8_t *sig_bytes,
                                       int sig_len) {
  return verify_x509_chain_and_sig(ca_der, ca_len, srv_cert_der, srv_cert_len,
                                   1, expected_host, host_len, sig_alg, cv_msg,
                                   cv_msg_len, sig_bytes, sig_len);
}

/* Validate that a loaded server certificate chain is well-formed, within
 * validity dates, chain-signature linked, and cryptographically matches the
 * loaded private key (1 = Ed25519, 2 = ECDSA P-256, 3 = RSA PKCS#8). */
int quic_validate_server_cert_key_pair(const uint8_t *cert_der, int cert_len,
                                       int key_kind, const uint8_t *seed32,
                                       const uint8_t *rsa_der, int rsa_len) {
  if (!cert_der || cert_len <= 0)
    return 0;

  X509 *leaf_x509 = NULL;
  STACK_OF(X509) *untrusted = NULL;
  const uint8_t *leaf_der = NULL;
  int leaf_der_len = 0;
  if (!parse_peer_cert_chain(cert_der, cert_len, &leaf_x509, &untrusted,
                             &leaf_der, &leaf_der_len)) {
    ERR_clear_error();
    return 0;
  }

  int ok = 1;
  const ASN1_TIME *nb = X509_get0_notBefore(leaf_x509);
  const ASN1_TIME *na = X509_get0_notAfter(leaf_x509);
  if (!nb || !na || X509_cmp_current_time(nb) >= 0 ||
      X509_cmp_current_time(na) <= 0) {
    ok = 0;
  }

  int n_inter = untrusted ? sk_X509_num(untrusted) : 0;
  for (int i = 0; ok && i < n_inter; i++) {
    X509 *cur = (i == 0) ? leaf_x509 : sk_X509_value(untrusted, i - 1);
    X509 *iss = sk_X509_value(untrusted, i);
    const ASN1_TIME *inb = iss ? X509_get0_notBefore(iss) : NULL;
    const ASN1_TIME *ina = iss ? X509_get0_notAfter(iss) : NULL;
    EVP_PKEY *iss_pub = iss ? X509_get0_pubkey(iss) : NULL;
    if (!cur || !iss || !inb || !ina || X509_cmp_current_time(inb) >= 0 ||
        X509_cmp_current_time(ina) <= 0 || !iss_pub ||
        X509_verify(cur, iss_pub) != 1) {
      ok = 0;
    }
  }

  EVP_PKEY *priv = NULL;
  if (ok) {
    if (key_kind == 1 && seed32 != NULL) {
      priv = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed32, 32);
    } else if (key_kind == 2 && seed32 != NULL) {
      BIGNUM *bn_priv = BN_bin2bn(seed32, 32, NULL);
      EC_GROUP *grp = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
      const BIGNUM *ord = grp ? EC_GROUP_get0_order(grp) : NULL;
      EC_POINT *pub_pt = grp ? EC_POINT_new(grp) : NULL;
      uint8_t pub_uncomp[65];
      if (bn_priv && grp && ord && pub_pt && !BN_is_zero(bn_priv) &&
          BN_cmp(bn_priv, ord) < 0 &&
          EC_POINT_mul(grp, pub_pt, bn_priv, NULL, NULL, NULL) > 0 &&
          EC_POINT_point2oct(grp, pub_pt, POINT_CONVERSION_UNCOMPRESSED,
                             pub_uncomp, sizeof(pub_uncomp), NULL) == 65) {
        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        if (bld) {
          OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                                          "prime256v1", 0);
          OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, bn_priv);
          OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                                           pub_uncomp, 65);
          OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
          EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
          if (params && pctx && EVP_PKEY_fromdata_init(pctx) > 0) {
            EVP_PKEY_fromdata(pctx, &priv, EVP_PKEY_KEYPAIR, params);
          }
          EVP_PKEY_CTX_free(pctx);
          OSSL_PARAM_free(params);
          OSSL_PARAM_BLD_free(bld);
        }
      }
      EC_POINT_free(pub_pt);
      EC_GROUP_free(grp);
      BN_clear_free(bn_priv);
    } else if (key_kind == 3 && rsa_der != NULL && rsa_len > 0) {
      const unsigned char *p = rsa_der;
      priv = d2i_AutoPrivateKey(NULL, &p, (long)rsa_len);
      if (priv && (p != rsa_der + rsa_len || !EVP_PKEY_is_a(priv, "RSA"))) {
        EVP_PKEY_free(priv);
        priv = NULL;
      }
    }
  }

  if (!priv || X509_check_private_key(leaf_x509, priv) != 1) {
    ok = 0;
  }

  if (ok) {
    static const uint8_t k_probe[32] = "SPARK-QUIC-KEYPAIR-CHECK-V1\0\0\0\0";
    EVP_PKEY *pub = X509_get0_pubkey(leaf_x509);
    EVP_MD_CTX *sctx = EVP_MD_CTX_new();
    EVP_MD_CTX *vctx = EVP_MD_CTX_new();
    uint8_t sig[512];
    size_t slen = sizeof(sig);
    int sv_ok = 0;

    if (pub && sctx && vctx) {
      if (key_kind == 1 && EVP_PKEY_is_a(pub, "ED25519")) {
        if (EVP_DigestSignInit(sctx, NULL, NULL, NULL, priv) > 0 &&
            EVP_DigestSign(sctx, sig, &slen, k_probe, sizeof(k_probe)) > 0 &&
            EVP_DigestVerifyInit(vctx, NULL, NULL, NULL, pub) > 0 &&
            EVP_DigestVerify(vctx, sig, slen, k_probe, sizeof(k_probe)) == 1) {
          sv_ok = 1;
        }
      } else if (key_kind == 2 && EVP_PKEY_is_a(pub, "EC")) {
        if (EVP_DigestSignInit(sctx, NULL, EVP_sha256(), NULL, priv) > 0 &&
            EVP_DigestSign(sctx, sig, &slen, k_probe, sizeof(k_probe)) > 0 &&
            EVP_DigestVerifyInit(vctx, NULL, EVP_sha256(), NULL, pub) > 0 &&
            EVP_DigestVerify(vctx, sig, slen, k_probe, sizeof(k_probe)) == 1) {
          sv_ok = 1;
        }
      } else if (key_kind == 3 && EVP_PKEY_is_a(pub, "RSA")) {
        EVP_PKEY_CTX *spctx = NULL;
        EVP_PKEY_CTX *vpctx = NULL;
        if (EVP_DigestSignInit(sctx, &spctx, EVP_sha256(), NULL, priv) > 0 &&
            spctx &&
            EVP_PKEY_CTX_set_rsa_padding(spctx, RSA_PKCS1_PSS_PADDING) > 0 &&
            EVP_PKEY_CTX_set_rsa_pss_saltlen(spctx, RSA_PSS_SALTLEN_DIGEST) >
                0 &&
            EVP_DigestSign(sctx, sig, &slen, k_probe, sizeof(k_probe)) > 0 &&
            EVP_DigestVerifyInit(vctx, &vpctx, EVP_sha256(), NULL, pub) > 0 &&
            vpctx &&
            EVP_PKEY_CTX_set_rsa_padding(vpctx, RSA_PKCS1_PSS_PADDING) > 0 &&
            EVP_PKEY_CTX_set_rsa_pss_saltlen(vpctx, RSA_PSS_SALTLEN_DIGEST) >
                0 &&
            EVP_DigestVerify(vctx, sig, slen, k_probe, sizeof(k_probe)) == 1) {
          sv_ok = 1;
        }
      }
    }
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    if (!sv_ok)
      ok = 0;
  }

  EVP_PKEY_free(priv);
  X509_free(leaf_x509);
  sk_X509_pop_free(untrusted, X509_free);
  ERR_clear_error();
  return ok;
}

/* Cross-shard fixed-size strike register preventing 0-RTT ticket replay without
 * silent eviction. */
#define QUIC_REPLAY_TABLE_SLOTS 16384u
#define QUIC_REPLAY_PROBE_LIMIT 64u

typedef struct {
  uint64_t expires_ms;
  uint8_t tag[16];
  uint8_t used;
} quic_replay_slot_t;

static pthread_mutex_t g_replay_mu = PTHREAD_MUTEX_INITIALIZER;
static quic_replay_slot_t g_replay_table[QUIC_REPLAY_TABLE_SLOTS];

int quic_replay_check_and_record(const uint8_t *tag16, uint64_t issued_ms,
                                 uint64_t now_ms, uint64_t window_ms) {
  if (!tag16 || window_ms == 0)
    return 0;
  if (issued_ms > now_ms)
    return 0;
  if (now_ms - issued_ms > window_ms)
    return 0;

  uint64_t expires_ms = (issued_ms <= UINT64_MAX - window_ms)
                            ? (issued_ms + window_ms)
                            : UINT64_MAX;
  uint32_t h = (uint32_t)tag16[0] | ((uint32_t)tag16[1] << 8) |
               ((uint32_t)tag16[2] << 16) | ((uint32_t)tag16[3] << 24);
  uint32_t base = h & (QUIC_REPLAY_TABLE_SLOTS - 1u);

  pthread_mutex_lock(&g_replay_mu);
  ssize_t free_idx = -1;
  int replayed = 0;
  for (uint32_t p = 0; p < QUIC_REPLAY_PROBE_LIMIT; p++) {
    uint32_t idx = (base + p) & (QUIC_REPLAY_TABLE_SLOTS - 1u);
    quic_replay_slot_t *s = &g_replay_table[idx];
    if (s->used && s->expires_ms < now_ms) {
      s->used = 0;
    }
    if (s->used) {
      if (memcmp(s->tag, tag16, 16) == 0) {
        replayed = 1;
        break;
      }
    } else if (free_idx < 0) {
      free_idx = (ssize_t)idx;
    }
  }
  int accepted = 0;
  if (!replayed && free_idx >= 0) {
    quic_replay_slot_t *dst = &g_replay_table[(uint32_t)free_idx];
    memcpy(dst->tag, tag16, 16);
    dst->expires_ms = expires_ms;
    dst->used = 1;
    accepted = 1;
  }
  pthread_mutex_unlock(&g_replay_mu);
  return accepted;
}

/* Load Ed25519 (kind=1), ECDSA P-256 (kind=2), or RSA-2048..4096 PKCS#8 DER
 * (kind=3) */
int quic_load_any_key_file(const char *path, uint8_t *out_seed32,
                           uint8_t *out_rsa_der, int max_rsa_len,
                           int *out_rsa_len, int *out_kind) {
  memset(out_seed32, 0, 32);
  *out_rsa_len = 0;
  *out_kind = 0;
  if (!path)
    return -1;

  FILE *f = fopen(path, "rb");
  if (!f)
    return -1;
  fseek(f, 0, SEEK_END);
  long fsz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (fsz <= 0 || fsz > 65536) {
    fclose(f);
    return -1;
  }

  uint8_t *raw = (uint8_t *)malloc((size_t)fsz);
  if (!raw) {
    fclose(f);
    return -1;
  }
  size_t n = fread(raw, 1, (size_t)fsz, f);
  fclose(f);
  if ((long)n != fsz) {
    free(raw);
    return -1;
  }

  if (n == 32 && quic_memmem(raw, n, "-----BEGIN", 10) == NULL) {
    memcpy(out_seed32, raw, 32);
    *out_kind = 1;
    memset(raw, 0, n);
    free(raw);
    return 0;
  }

  EVP_PKEY *pk = NULL;
  if (quic_memmem(raw, n, "-----BEGIN", 10) != NULL) {
    BIO *bio = BIO_new_mem_buf(raw, (int)n);
    if (bio) {
      pk = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
      BIO_free(bio);
    }
  } else {
    const unsigned char *p = raw;
    pk = d2i_AutoPrivateKey(NULL, &p, (long)n);
  }

  int rc = -1;
  if (pk) {
    if (EVP_PKEY_is_a(pk, "ED25519")) {
      size_t len = 32;
      if (EVP_PKEY_get_raw_private_key(pk, out_seed32, &len) > 0 && len == 32) {
        *out_kind = 1;
        rc = 0;
      }
    } else if (EVP_PKEY_is_a(pk, "EC")) {
      BIGNUM *bn = NULL;
      if (EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, &bn) > 0 && bn) {
        if (BN_bn2binpad(bn, out_seed32, 32) == 32) {
          *out_kind = 2;
          rc = 0;
        }
        BN_clear_free(bn);
      }
    } else if (EVP_PKEY_is_a(pk, "RSA")) {
      PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(pk);
      if (p8) {
        int dlen = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
        if (dlen > 0 && dlen <= max_rsa_len && out_rsa_der) {
          unsigned char *q = out_rsa_der;
          i2d_PKCS8_PRIV_KEY_INFO(p8, &q);
          *out_rsa_len = dlen;
          *out_kind = 3;
          rc = 0;
        }
        PKCS8_PRIV_KEY_INFO_free(p8);
      }
    }
    EVP_PKEY_free(pk);
  }
  memset(raw, 0, n);
  free(raw);
  return rc;
}

int quic_load_raw_file(const char *path, uint8_t *out_buf, int max_len,
                       int *out_len) {
  *out_len = 0;
  if (!path || !out_buf || max_len <= 0)
    return -1;
  FILE *f = fopen(path, "rb");
  if (!f)
    return -1;
  fseek(f, 0, SEEK_END);
  long fsz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (fsz <= 0 || fsz > max_len) {
    fclose(f);
    return -1;
  }
  size_t n = fread(out_buf, 1, (size_t)fsz, f);
  fclose(f);
  if ((long)n != fsz)
    return -1;
  *out_len = (int)n;
  return 0;
}

/* =========================================================================
 * 5. Cross-Platform Event Loop (kqueue / epoll) + Batched UDP Socket I/O
 * ========================================================================= */

#define QUIC_MAX_WORKERS 4
static int g_worker_rx_socks[QUIC_MAX_WORKERS] = {-1, -1, -1, -1};
static int g_worker_tx_socks[QUIC_MAX_WORKERS] = {-1, -1, -1, -1};
static int g_worker_polls[QUIC_MAX_WORKERS] = {-1, -1, -1, -1};
static int g_worker_wake_fds[QUIC_MAX_WORKERS] = {-1, -1, -1, -1};
static int g_rx_ecn_enabled = 1;

void quic_cpu_relax(void) {
#if defined(__aarch64__)
  __asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
  __asm__ __volatile__("pause" ::: "memory");
#endif
}

static _Thread_local int tl_rx_sock_fd = -1;
static _Thread_local int tl_tx_sock_fd = -1;
static _Thread_local int tl_poll_fd = -1;
static _Thread_local int tl_cached_ecn = 2; /* Socket opens at ECT(0) = 2 */

int quic_has_kernel_reuseport_lb(void) {
#ifdef __linux__
  return 1;
#else
  return 0;
#endif
}

void quic_activate_worker_socket(int worker_id) {
  if (worker_id >= 1 && worker_id <= QUIC_MAX_WORKERS) {
    int idx = worker_id - 1;
    tl_rx_sock_fd = g_worker_rx_socks[idx];
    tl_tx_sock_fd = g_worker_tx_socks[idx];
    tl_poll_fd = g_worker_polls[idx];
    tl_cached_ecn = 2;
  } else {
    tl_rx_sock_fd = -1;
    tl_tx_sock_fd = -1;
    tl_poll_fd = -1;
    tl_cached_ecn = 2;
  }
}

static inline void quic_close_sock_raw(int fd) {
  if (fd < 0)
    return;
#ifdef _WIN32
  closesocket((SOCKET)fd);
#else
  close(fd);
#endif
}

static inline void quic_close_poll_raw(int pfd) {
  if (pfd < 0)
    return;
#ifndef _WIN32
  close(pfd);
#endif
}

static inline void quic_sleep_us(unsigned int usec) {
#ifdef _WIN32
  DWORD ms = (DWORD)((usec + 999u) / 1000u);
  Sleep(ms > 0 ? ms : 1);
#else
  usleep((useconds_t)usec);
#endif
}

#ifdef _WIN32
static pthread_once_t g_wsa_once = PTHREAD_ONCE_INIT;
static int g_wsa_ok = 0;

static void init_wsa_once(void) {
  WSADATA wsa;
  if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0)
    g_wsa_ok = 1;
}

static int ensure_wsa_init(void) {
  pthread_once(&g_wsa_once, init_wsa_once);
  return g_wsa_ok;
}
#endif

void quic_close_all_workers(int main_sock, int main_poll) {
  for (int i = 0; i < QUIC_MAX_WORKERS; i++) {
    int wfd = g_worker_wake_fds[i];
    int p = g_worker_polls[i];
    int r = g_worker_rx_socks[i];
    int t = g_worker_tx_socks[i];
    if (wfd >= 0)
      quic_close_poll_raw(wfd);
    if (p >= 0 && p != main_poll)
      quic_close_poll_raw(p);
    if (r >= 0 && r != main_sock)
      quic_close_sock_raw(r);
    if (t >= 0 && t != r && t != main_sock)
      quic_close_sock_raw(t);
    g_worker_wake_fds[i] = -1;
    g_worker_polls[i] = -1;
    g_worker_rx_socks[i] = -1;
    g_worker_tx_socks[i] = -1;
  }
  tl_rx_sock_fd = -1;
  tl_tx_sock_fd = -1;
  tl_poll_fd = -1;
  tl_cached_ecn = 2;
}

int quic_worker_park(int worker_id, int timeout_ms) {
  if (worker_id < 1 || worker_id > QUIC_MAX_WORKERS)
    return 0;
  int idx = worker_id - 1;
#ifdef _WIN32
  int rxs = g_worker_rx_socks[idx];
  if (rxs >= 0 && timeout_ms >= 0) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET((SOCKET)rxs, &rfds);
    int wait_ms = (timeout_ms > 20) ? 20 : timeout_ms;
    struct timeval tv;
    tv.tv_sec = wait_ms / 1000;
    tv.tv_usec = (long)(wait_ms % 1000) * 1000L;
    int n = select(0, &rfds, NULL, NULL, &tv);
    return (n > 0) ? 1 : 0;
  }
  if (timeout_ms > 0)
    Sleep((DWORD)((timeout_ms > 5) ? 5 : timeout_ms));
  return 0;
#else
  int pfd = g_worker_polls[idx];
  if (pfd < 0) {
    if (timeout_ms > 0)
      quic_sleep_us((unsigned int)(timeout_ms * 1000));
    return 0;
  }
#ifdef QUIC_USE_KQUEUE
  struct kevent ev;
  if (timeout_ms < 0) {
    int n = kevent(pfd, NULL, 0, &ev, 1, NULL);
    return (n > 0) ? 1 : 0;
  } else {
    struct timespec ts;
    ts.tv_sec = timeout_ms / 1000;
    ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
    int n = kevent(pfd, NULL, 0, &ev, 1, &ts);
    return (n > 0) ? 1 : 0;
  }
#elif defined(QUIC_USE_EPOLL)
  struct epoll_event ev;
  int n = epoll_wait(pfd, &ev, 1, timeout_ms);
  if (n > 0 && g_worker_wake_fds[idx] >= 0 &&
      ev.data.fd == g_worker_wake_fds[idx]) {
    uint64_t val;
    ssize_t r = read(g_worker_wake_fds[idx], &val, sizeof(val));
    (void)r;
  }
  return (n > 0) ? 1 : 0;
#else
  if (timeout_ms > 0)
    quic_sleep_us((unsigned int)(timeout_ms * 1000));
  return 0;
#endif
#endif
}

void quic_worker_unpark(int worker_id) {
  if (worker_id < 1 || worker_id > QUIC_MAX_WORKERS)
    return;
  int idx = worker_id - 1;
  int pfd = g_worker_polls[idx];
  if (pfd < 0)
    return;
#ifdef QUIC_USE_KQUEUE
  struct kevent ev;
  EV_SET(&ev, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  (void)kevent(pfd, &ev, 1, NULL, 0, NULL);
#elif defined(QUIC_USE_EPOLL)
  if (g_worker_wake_fds[idx] >= 0) {
    uint64_t val = 1;
    ssize_t r = write(g_worker_wake_fds[idx], &val, sizeof(val));
    (void)r;
  }
#endif
}

static int bind_udp_socket_raw(int is_v6, const uint8_t *addr_bytes,
                               uint16_t port, int reuse_port) {
  int af = is_v6 ? AF_INET6 : AF_INET;
#ifdef _WIN32
  if (!ensure_wsa_init())
    return -1;
  SOCKET raw_s = socket(af, SOCK_DGRAM, IPPROTO_UDP);
  if (raw_s == INVALID_SOCKET)
    return -1;
  if (raw_s > (SOCKET)INT_MAX) {
    closesocket(raw_s);
    return -1;
  }
  int fd = (int)raw_s;
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
  {
    BOOL new_behavior = FALSE;
    DWORD bytes_ret = 0;
    (void)WSAIoctl(raw_s, SIO_UDP_CONNRESET, &new_behavior,
                   sizeof(new_behavior), NULL, 0, &bytes_ret, NULL, NULL);
  }
#else
  int fd = socket(af, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0)
    return -1;
#endif

  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
#ifdef SO_REUSEPORT
  if (reuse_port)
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, (const char *)&one, sizeof(one));
#else
  (void)reuse_port;
#endif
  const int buf_sizes[3] = {6 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024};
  for (int bi = 0; bi < 3; bi++) {
    int b = buf_sizes[bi];
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const char *)&b, sizeof(b)) == 0)
      break;
  }
  /* Note: Do NOT enable UDP_GRO here because caller buffers are sized to single
   * QUIC datagrams (1500 B); without GRO segmentation, Linux coalesces GSO bursts
   * >1500 B and truncates short-header packets in recvmsg/recvmmsg. */
  for (int bi = 0; bi < 3; bi++) {
    int b = buf_sizes[bi];
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const char *)&b, sizeof(b)) == 0)
      break;
  }

  int is_loopback = 0;
  if (!is_v6 && addr_bytes[0] == 127) {
    is_loopback = 1;
  } else if (is_v6) {
    static const uint8_t v6_loop[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                                        0, 0, 0, 0, 0, 0, 0, 1};
    if (memcmp(addr_bytes, v6_loop, 16) == 0)
      is_loopback = 1;
  }
  g_rx_ecn_enabled = is_loopback ? 0 : 1;

  int default_ecn = 2; /* ECT(0) */
  if (!is_v6) {
#ifdef IP_RECVTOS
    if (!is_loopback)
      setsockopt(fd, IPPROTO_IP, IP_RECVTOS, (const char *)&one, sizeof(one));
#endif
#ifdef IP_TOS
    if (!is_loopback)
      setsockopt(fd, IPPROTO_IP, IP_TOS, (const char *)&default_ecn,
                 sizeof(default_ecn));
#endif
  } else {
#ifdef IPV6_RECVTCLASS
    if (!is_loopback)
      setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, (const char *)&one,
                 sizeof(one));
#endif
#ifdef IPV6_TCLASS
    if (!is_loopback)
      setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, (const char *)&default_ecn,
                 sizeof(default_ecn));
#endif
  }

#ifdef _WIN32
  u_long nb = 1;
  if (ioctlsocket((SOCKET)fd, FIONBIO, &nb) != 0) {
    quic_close_sock_raw(fd);
    return -1;
  }
#else
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags >= 0)
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif

  int brc;
  if (!is_v6) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    memcpy(&sa.sin_addr, addr_bytes, 4);
    brc = bind(fd, (const struct sockaddr *)&sa, sizeof(sa));
  } else {
    struct sockaddr_in6 sa6;
    memset(&sa6, 0, sizeof(sa6));
    sa6.sin6_family = AF_INET6;
    sa6.sin6_port = htons(port);
    memcpy(&sa6.sin6_addr, addr_bytes, 16);
    brc = bind(fd, (const struct sockaddr *)&sa6, sizeof(sa6));
  }
  if (brc < 0) {
    quic_close_sock_raw(fd);
    return -1;
  }
  return fd;
}

static int create_poll_for_sock(int fd) {
  int pfd = -1;
#ifdef QUIC_USE_KQUEUE
  pfd = kqueue();
  if (pfd >= 0) {
    struct kevent evs[2];
    EV_SET(&evs[0], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    EV_SET(&evs[1], 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(pfd, evs, 2, NULL, 0, NULL) < 0) {
      close(pfd);
      pfd = -1;
    }
  }
#elif defined(QUIC_USE_EPOLL)
  pfd = epoll_create1(0);
  if (pfd >= 0) {
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = fd;
    if (epoll_ctl(pfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
      close(pfd);
      pfd = -1;
    }
  }
#else
  (void)fd;
#endif
  return pfd;
}

int quic_net_bind(int is_v6, const uint8_t *addr_bytes, uint16_t port,
                  int reuse_port, int *out_sock, int *out_poll) {
  *out_sock = -1;
  *out_poll = -1;
  tl_rx_sock_fd = -1;
  tl_tx_sock_fd = -1;
  tl_poll_fd = -1;
  tl_cached_ecn = 2;
  int fd = bind_udp_socket_raw(is_v6, addr_bytes, port, reuse_port);
  if (fd < 0)
    return -1;
  *out_sock = fd;
  *out_poll = create_poll_for_sock(fd);
  return 0;
}

int quic_net_bind_workers(int num_workers, int is_v6, const uint8_t *addr_bytes,
                          uint16_t port, int *out_sock, int *out_poll) {
  *out_sock = -1;
  *out_poll = -1;
  if (num_workers < 1)
    num_workers = 1;
  if (num_workers > QUIC_MAX_WORKERS)
    num_workers = QUIC_MAX_WORKERS;

  if (num_workers == 1) {
    int rc = quic_net_bind(is_v6, addr_bytes, port, 1, out_sock, out_poll);
    if (rc == 0) {
      g_worker_rx_socks[0] = *out_sock;
      g_worker_tx_socks[0] = *out_sock;
      g_worker_polls[0] = *out_poll;
    }
    return rc;
  }

#ifdef __linux__
  /* Linux kernel hashes 4-tuple across all SO_REUSEPORT UDP sockets: give each
   * worker RX+TX+epoll+eventfd. */
  for (int w = 0; w < num_workers; w++) {
    int s = -1, p = -1;
    if (quic_net_bind(is_v6, addr_bytes, port, 1, &s, &p) != 0) {
      quic_close_all_workers(-1, -1);
      return -1;
    }
    int wfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wfd >= 0 && p >= 0) {
      struct epoll_event ev;
      memset(&ev, 0, sizeof(ev));
      ev.events = EPOLLIN;
      ev.data.fd = wfd;
      if (epoll_ctl(p, EPOLL_CTL_ADD, wfd, &ev) < 0) {
        close(wfd);
        wfd = -1;
      }
    }
    g_worker_rx_socks[w] = s;
    g_worker_tx_socks[w] = s;
    g_worker_polls[w] = p;
    g_worker_wake_fds[w] = wfd;
  }
  *out_sock = g_worker_rx_socks[0];
  *out_poll = g_worker_polls[0];
  return 0;
#else
  /* macOS/BSD: bind a single primary UDP socket so XNU SO_REUSEPORT
   * flow-hashing never steers incoming datagrams into unread worker FDs; Worker
   * 0 fans RX out over SPSC rings while all workers transmit thread-safely via
   * main_s and wake via EVFILT_USER. */
  int main_s = -1, main_p = -1;
  if (quic_net_bind(is_v6, addr_bytes, port, 1, &main_s, &main_p) != 0) {
    quic_close_all_workers(-1, -1);
    return -1;
  }
  g_worker_rx_socks[0] = main_s;
  g_worker_tx_socks[0] = main_s;
  g_worker_polls[0] = main_p;
  for (int w = 1; w < num_workers; w++) {
    int wpfd = -1;
#ifdef QUIC_USE_KQUEUE
    wpfd = kqueue();
    if (wpfd >= 0) {
      struct kevent uev;
      EV_SET(&uev, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
      if (kevent(wpfd, &uev, 1, NULL, 0, NULL) < 0) {
        close(wpfd);
        wpfd = -1;
      }
    }
#endif
    g_worker_rx_socks[w] = -1;
    g_worker_tx_socks[w] = main_s;
    g_worker_polls[w] = wpfd;
  }
  *out_sock = main_s;
  *out_poll = main_p;
  return 0;
#endif
}

int quic_net_wait_readable(int poll_fd, int sock_fd, int timeout_ms) {
  int eff_sock = (tl_rx_sock_fd >= 0) ? tl_rx_sock_fd : sock_fd;
  int eff_poll = (tl_poll_fd >= 0) ? tl_poll_fd : poll_fd;
  if (eff_sock < 0)
    return -1;
#ifdef QUIC_USE_KQUEUE
  if (eff_poll >= 0) {
    struct kevent ev;
    struct timespec ts;
    ts.tv_sec = timeout_ms / 1000;
    ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
    int n = kevent(eff_poll, NULL, 0, &ev, 1, &ts);
    return (n > 0 && ev.filter == EVFILT_READ) ? 1 : 0;
  }
#elif defined(QUIC_USE_EPOLL)
  if (eff_poll >= 0) {
    struct epoll_event ev;
    int n = epoll_wait(eff_poll, &ev, 1, timeout_ms);
    if (n > 0) {
      if (ev.data.fd != eff_sock && ev.data.fd >= 0) {
        uint64_t val;
        ssize_t r = read(ev.data.fd, &val, sizeof(val));
        (void)r;
        return 0;
      }
      return 1;
    }
    return 0;
  }
#elif defined(_WIN32)
  (void)eff_poll;
  fd_set rfds;
  FD_ZERO(&rfds);
  FD_SET((SOCKET)eff_sock, &rfds);
  if (timeout_ms < 0) {
    int n = select(0, &rfds, NULL, NULL, NULL);
    return (n > 0) ? 1 : 0;
  } else {
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (long)(timeout_ms % 1000) * 1000L;
    int n = select(0, &rfds, NULL, NULL, &tv);
    return (n > 0) ? 1 : 0;
  }
#else
  (void)eff_poll;
  (void)timeout_ms;
#endif
  return 1;
}

int quic_net_recv_nonblock_ecn(int sock_fd, uint8_t *out_is_v6,
                               uint8_t *out_peer_addr16, uint16_t *out_port,
                               uint8_t *out_data, int max_len, int *out_len,
                               int *out_ecn) {
  int eff_sock = (tl_rx_sock_fd >= 0) ? tl_rx_sock_fd : sock_fd;
  *out_len = 0;
  *out_ecn = 0;
  if (eff_sock < 0)
    return -2;

#ifdef _WIN32
  for (;;) {
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    int n = recvfrom((SOCKET)eff_sock, (char *)out_data, max_len, 0,
                     (struct sockaddr *)&ss, &slen);
    if (n == SOCKET_ERROR) {
      int werr = WSAGetLastError();
      if (werr == WSAECONNRESET)
        continue;
      if (werr == WSAEWOULDBLOCK)
        return 1; /* no packet */
      return -1;
    }
    if (n <= 0 || n > max_len)
      return -1;
    if (ss.ss_family == AF_INET) {
      const struct sockaddr_in *sa = (const struct sockaddr_in *)&ss;
      *out_is_v6 = 0;
      memcpy(out_peer_addr16, &sa->sin_addr, 4);
      *out_port = ntohs(sa->sin_port);
    } else if (ss.ss_family == AF_INET6) {
      const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)&ss;
      *out_is_v6 = 1;
      memcpy(out_peer_addr16, &sa6->sin6_addr, 16);
      *out_port = ntohs(sa6->sin6_port);
    } else {
      return -1;
    }
    *out_len = n;
    return 0;
  }
#else
  struct sockaddr_storage ss;
  struct iovec iov;
  uint8_t cbuf[64];
  struct msghdr msg;

  iov.iov_base = out_data;
  iov.iov_len = (size_t)max_len;
  msg.msg_name = &ss;
  msg.msg_namelen = sizeof(ss);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof(cbuf);
  msg.msg_flags = 0;

  ssize_t n = recvmsg(eff_sock, &msg, 0);
  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK)
      return 1; /* no packet */
    return -1;
  }
  if (n == 0 || n > max_len)
    return -1;

  if (ss.ss_family == AF_INET) {
    const struct sockaddr_in *sa = (const struct sockaddr_in *)&ss;
    *out_is_v6 = 0;
    memcpy(out_peer_addr16, &sa->sin_addr, 4);
    *out_port = ntohs(sa->sin_port);
  } else if (ss.ss_family == AF_INET6) {
    const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)&ss;
    *out_is_v6 = 1;
    memcpy(out_peer_addr16, &sa6->sin6_addr, 16);
    *out_port = ntohs(sa6->sin6_port);
  } else {
    return -1;
  }

  for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL;
       cmsg = CMSG_NXTHDR(&msg, cmsg)) {
#if defined(IP_RECVTOS) || defined(IP_TOS)
    if (cmsg->cmsg_level == IPPROTO_IP &&
        (cmsg->cmsg_type == IP_TOS
#ifdef IP_RECVTOS
         || cmsg->cmsg_type == IP_RECVTOS
#endif
         ) &&
        cmsg->cmsg_len >= CMSG_LEN(1)) {
      *out_ecn = (int)(*(const uint8_t *)CMSG_DATA(cmsg) & 0x03);
    }
#endif
#ifdef IPV6_TCLASS
    if (cmsg->cmsg_level == IPPROTO_IPV6 &&
        (cmsg->cmsg_type == IPV6_TCLASS
#ifdef IPV6_RECVTCLASS
         || cmsg->cmsg_type == IPV6_RECVTCLASS
#endif
         ) &&
        cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
      int tc = 0;
      memcpy(&tc, CMSG_DATA(cmsg), sizeof(int));
      *out_ecn = tc & 0x03;
    }
#endif
  }

  *out_len = (int)n;
  return 0;
#endif
}

static inline void fill_sockaddr(int is_v6, const uint8_t *addr_bytes,
                                 uint16_t port, struct sockaddr_storage *ss,
                                 socklen_t *salen) {
  if (!is_v6) {
    struct sockaddr_in *sa = (struct sockaddr_in *)ss;
#ifdef __APPLE__
    sa->sin_len = sizeof(*sa);
#endif
    sa->sin_family = AF_INET;
    sa->sin_port = htons(port);
    memcpy(&sa->sin_addr, addr_bytes, 4);
    memset(sa->sin_zero, 0, sizeof(sa->sin_zero));
    *salen = sizeof(*sa);
  } else {
    struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)ss;
    memset(sa6, 0, sizeof(*sa6));
#ifdef __APPLE__
    sa6->sin6_len = sizeof(*sa6);
#endif
    sa6->sin6_family = AF_INET6;
    sa6->sin6_port = htons(port);
    memcpy(&sa6->sin6_addr, addr_bytes, 16);
    *salen = sizeof(*sa6);
  }
}

#ifndef __linux__
static int g_shared_tx_ecn = 2;
#endif

static inline void maybe_update_sock_ecn(int sock_fd, int is_v6, int tx_ecn) {
  if (!g_rx_ecn_enabled)
    return;
  int want = tx_ecn & 0x03;
#ifdef __linux__
  int cur = tl_cached_ecn;
#else
  int cur = __atomic_load_n(&g_shared_tx_ecn, __ATOMIC_RELAXED);
#endif
  if (want != cur) {
    if (!is_v6) {
#ifdef IP_TOS
      (void)setsockopt(sock_fd, IPPROTO_IP, IP_TOS, (const char *)&want,
                       sizeof(want));
#endif
    } else {
#ifdef IPV6_TCLASS
      (void)setsockopt(sock_fd, IPPROTO_IPV6, IPV6_TCLASS, (const char *)&want,
                       sizeof(want));
#endif
    }
#ifdef __linux__
    tl_cached_ecn = want;
#else
    __atomic_store_n(&g_shared_tx_ecn, want, __ATOMIC_RELAXED);
    tl_cached_ecn = want;
#endif
  }
}

static inline int send_with_sockaddr(int sock_fd, int is_v6,
                                     const struct sockaddr_storage *ss,
                                     socklen_t salen, const uint8_t *data,
                                     int len, int tx_ecn) {
  maybe_update_sock_ecn(sock_fd, is_v6, tx_ecn);
  for (int attempt = 0; attempt < 4; attempt++) {
#ifdef _WIN32
    int n = sendto((SOCKET)sock_fd, (const char *)data, len, 0,
                   (const struct sockaddr *)ss, salen);
    if (n == len)
      return 0;
    int werr = WSAGetLastError();
    if (werr != WSAEWOULDBLOCK && werr != WSAENOBUFS)
      break;
#else
    errno = 0;
    ssize_t n = sendto(sock_fd, data, (size_t)len, 0,
                       (const struct sockaddr *)ss, salen);
    if (n == (ssize_t)len)
      return 0;
    int err = errno;
    if (err != EAGAIN && err != EWOULDBLOCK && err != ENOBUFS)
      break;
#endif
    quic_sleep_us(50);
  }
  return -1;
}

int quic_net_send_to_ecn(int sock_fd, int is_v6, const uint8_t *addr_bytes,
                         uint16_t port, const uint8_t *data, int len,
                         int tx_ecn) {
  int eff_sock = (tl_tx_sock_fd >= 0) ? tl_tx_sock_fd : sock_fd;
  if (eff_sock < 0)
    return -2;
  struct sockaddr_storage ss;
  socklen_t salen;
  fill_sockaddr(is_v6, addr_bytes, port, &ss, &salen);
  return send_with_sockaddr(eff_sock, is_v6, &ss, salen, data, len, tx_ecn);
}

typedef struct {
  const uint8_t *data;
  const uint8_t *addr_bytes;
  int len;
  uint16_t port;
  uint8_t is_v6;
  uint8_t tx_ecn;
} quic_tx_desc_t;

#ifdef __APPLE__
/* Darwin XNU batch UDP syscalls (SYS_recvmsg_x = 480, SYS_sendmsg_x = 481 in
 * libSystem). */
struct quic_msghdr_x {
  void *msg_name;
  socklen_t msg_namelen;
  struct iovec *msg_iov;
  int msg_iovlen;
  void *msg_control;
  socklen_t msg_controllen;
  int msg_flags;
  size_t msg_datalen;
};

extern ssize_t recvmsg_x(int s, const struct quic_msghdr_x *msgp,
                         unsigned int cnt, int flags);
extern ssize_t sendmsg_x(int s, const struct quic_msghdr_x *msgp,
                         unsigned int cnt, int flags);

#define QUIC_MSGX_MAX 64
#endif

int quic_net_send_batch_ecn(int sock_fd, const quic_tx_desc_t *items,
                            int count) {
  int eff_sock = (tl_tx_sock_fd >= 0) ? tl_tx_sock_fd : sock_fd;
  if (eff_sock < 0 || !items || count <= 0)
    return -1;

  if (count == 1) {
    struct sockaddr_storage ss;
    socklen_t salen = 0;
    fill_sockaddr((int)items[0].is_v6, items[0].addr_bytes, items[0].port, &ss,
                  &salen);
    return send_with_sockaddr(eff_sock, (int)items[0].is_v6, &ss, salen,
                              items[0].data, items[0].len,
                              (int)items[0].tx_ecn);
  }

#ifdef __APPLE__
  int sent = 0;
  int base = 0;
  while (base < count) {
    int chunk = count - base;
    if (chunk > QUIC_MSGX_MAX)
      chunk = QUIC_MSGX_MAX;

    maybe_update_sock_ecn(eff_sock, (int)items[base].is_v6,
                          (int)items[base].tx_ecn);

    struct sockaddr_storage addrs[QUIC_MSGX_MAX];
    socklen_t salens[QUIC_MSGX_MAX];
    struct iovec iovs[QUIC_MSGX_MAX];
    struct quic_msghdr_x msgs[QUIC_MSGX_MAX];
    int addr_cnt = 0;
    uint8_t prev_v6 = 255;
    uint16_t prev_port = 0;
    uint8_t prev_addr[16];
    memset(prev_addr, 0, sizeof(prev_addr));

    for (int i = 0; i < chunk; i++) {
      const quic_tx_desc_t *it = &items[base + i];
      int alen = it->is_v6 ? 16 : 4;
      if (addr_cnt == 0 || it->is_v6 != prev_v6 || it->port != prev_port ||
          memcmp(it->addr_bytes, prev_addr, (size_t)alen) != 0) {
        fill_sockaddr((int)it->is_v6, it->addr_bytes, it->port,
                      &addrs[addr_cnt], &salens[addr_cnt]);
        prev_v6 = it->is_v6;
        prev_port = it->port;
        memcpy(prev_addr, it->addr_bytes, (size_t)alen);
        addr_cnt++;
      }
      int aidx = addr_cnt - 1;
      iovs[i].iov_base = (void *)it->data;
      iovs[i].iov_len = (size_t)it->len;
      msgs[i].msg_name = &addrs[aidx];
      msgs[i].msg_namelen = salens[aidx];
      msgs[i].msg_iov = &iovs[i];
      msgs[i].msg_iovlen = 1;
      msgs[i].msg_control = NULL;
      msgs[i].msg_controllen = 0;
      msgs[i].msg_flags = 0;
      msgs[i].msg_datalen = 0;
    }

    int off = 0;
    int retries = 0;
    while (off < chunk) {
      ssize_t n =
          sendmsg_x(eff_sock, &msgs[off], (unsigned int)(chunk - off), 0);
      if (n > 0) {
        off += (int)n;
        sent += (int)n;
        retries = 0;
      } else if ((errno == EAGAIN || errno == EWOULDBLOCK ||
                  errno == ENOBUFS) &&
                 retries < 4) {
        retries++;
        usleep(50);
      } else {
        for (int j = off; j < chunk; j++) {
          const quic_tx_desc_t *it = &items[base + j];
          if (send_with_sockaddr(
                  eff_sock, (int)it->is_v6,
                  (const struct sockaddr_storage *)msgs[j].msg_name,
                  msgs[j].msg_namelen, it->data, it->len,
                  (int)it->tx_ecn) == 0) {
            sent++;
          }
        }
        break;
      }
    }
    base += chunk;
  }
  return (sent == count) ? 0 : -1;
#elif defined(__linux__)
#define QUIC_MMSG_MAX 64
  maybe_update_sock_ecn(eff_sock, (int)items[0].is_v6, (int)items[0].tx_ecn);
  int sent = 0;
  int base = 0;
  static int gso_supported = 1;
  while (base < count) {
    int chunk = count - base;
    if (chunk > QUIC_MMSG_MAX)
      chunk = QUIC_MMSG_MAX;

    struct sockaddr_storage addrs[QUIC_MMSG_MAX];
    socklen_t salens[QUIC_MMSG_MAX];
    struct iovec iovs[QUIC_MMSG_MAX];
    struct mmsghdr mmsgs[QUIC_MMSG_MAX];
#ifdef UDP_SEGMENT
    uint8_t gso_cbuf[QUIC_MMSG_MAX][CMSG_SPACE(sizeof(uint16_t))];
#endif
    int mcnt = 0;
    int idx = 0;
    while (idx < chunk) {
      const quic_tx_desc_t *first = &items[base + idx];
      int alen = first->is_v6 ? 16 : 4;
      fill_sockaddr((int)first->is_v6, first->addr_bytes, first->port,
                    &addrs[mcnt], &salens[mcnt]);
#ifdef UDP_SEGMENT
      /* Coalesce consecutive equal-sized same-peer datagrams via UDP_SEGMENT
       * (GSO) */
      int run = 1;
      if (gso_supported && first->len >= 512 && idx + 1 < chunk) {
        while (idx + run < chunk && run < 40) {
          const quic_tx_desc_t *nxt = &items[base + idx + run];
          if (nxt->is_v6 != first->is_v6 || nxt->port != first->port ||
              memcmp(nxt->addr_bytes, first->addr_bytes, (size_t)alen) != 0) {
            break;
          }
          if (nxt->len > first->len)
            break;
          run++;
          if (nxt->len < first->len)
            break; /* Final tail segment may be smaller */
        }
      }
      if (run > 1) {
        uint8_t gso_slab[65536];
        size_t total_bytes = 0;
        for (int k = 0; k < run; k++) {
          size_t sl = (size_t)items[base + idx + k].len;
          if (total_bytes + sl > sizeof(gso_slab)) {
            run = k;
            break;
          }
          memcpy(gso_slab + total_bytes, items[base + idx + k].data, sl);
          total_bytes += sl;
        }
        if (run > 1) {
          struct iovec giov = {.iov_base = gso_slab, .iov_len = total_bytes};
          struct msghdr gmsg;
          memset(&gmsg, 0, sizeof(gmsg));
          memset(gso_cbuf[mcnt], 0, sizeof(gso_cbuf[mcnt]));
          gmsg.msg_name = &addrs[mcnt];
          gmsg.msg_namelen = salens[mcnt];
          gmsg.msg_iov = &giov;
          gmsg.msg_iovlen = 1;
          gmsg.msg_control = gso_cbuf[mcnt];
          gmsg.msg_controllen = sizeof(gso_cbuf[mcnt]);
          struct cmsghdr *cm = CMSG_FIRSTHDR(&gmsg);
          cm->cmsg_level = SOL_UDP;
          cm->cmsg_type = UDP_SEGMENT;
          cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
          uint16_t seg_sz = (uint16_t)first->len;
          memcpy(CMSG_DATA(cm), &seg_sz, sizeof(seg_sz));
          if (sendmsg(eff_sock, &gmsg, 0) == (ssize_t)total_bytes) {
            sent += run;
            idx += run;
            continue;
          }
          gso_supported = 0;
        }
      }
#endif
      iovs[mcnt].iov_base = (void *)first->data;
      iovs[mcnt].iov_len = (size_t)first->len;
      memset(&mmsgs[mcnt], 0, sizeof(mmsgs[mcnt]));
      mmsgs[mcnt].msg_hdr.msg_name = &addrs[mcnt];
      mmsgs[mcnt].msg_hdr.msg_namelen = salens[mcnt];
      mmsgs[mcnt].msg_hdr.msg_iov = &iovs[mcnt];
      mmsgs[mcnt].msg_hdr.msg_iovlen = 1;
      mcnt++;
      idx++;
    }

    int off = 0;
    while (off < mcnt) {
      int n = sendmmsg(eff_sock, &mmsgs[off], (unsigned int)(mcnt - off), 0);
      if (n > 0) {
        off += n;
        sent += n;
      } else {
        for (int j = off; j < mcnt; j++) {
          const struct iovec *iv = mmsgs[j].msg_hdr.msg_iov;
          if (sendto(eff_sock, iv->iov_base, iv->iov_len, 0,
                     (const struct sockaddr *)mmsgs[j].msg_hdr.msg_name,
                     mmsgs[j].msg_hdr.msg_namelen) == (ssize_t)iv->iov_len) {
            sent++;
          }
        }
        break;
      }
    }
    base += chunk;
  }
  return (sent == count) ? 0 : -1;
#else
  int sent = 0;
  struct sockaddr_storage ss;
  socklen_t salen = 0;
  uint8_t prev_v6 = 255;
  uint16_t prev_port = 0;
  uint8_t prev_addr[16];
  memset(prev_addr, 0, sizeof(prev_addr));

  for (int i = 0; i < count; i++) {
    const quic_tx_desc_t *it = &items[i];
    int alen = it->is_v6 ? 16 : 4;
    if (it->is_v6 != prev_v6 || it->port != prev_port ||
        memcmp(it->addr_bytes, prev_addr, (size_t)alen) != 0) {
      fill_sockaddr((int)it->is_v6, it->addr_bytes, it->port, &ss, &salen);
      prev_v6 = it->is_v6;
      prev_port = it->port;
      memcpy(prev_addr, it->addr_bytes, (size_t)alen);
    }
    if (send_with_sockaddr(eff_sock, (int)it->is_v6, &ss, salen, it->data,
                           it->len, (int)it->tx_ecn) == 0) {
      sent++;
    }
  }
  return (sent == count) ? 0 : -1;
#endif
}

typedef struct {
  uint8_t *data;
  uint8_t *addr_bytes;
  int max_len;
  int out_len;
  int out_ecn;
  uint16_t out_port;
  uint8_t out_is_v6;
} quic_rx_desc_t;

int quic_net_recv_batch_ecn(int sock_fd, quic_rx_desc_t *items, int max_count,
                            int *out_count) {
  int eff_sock = (tl_rx_sock_fd >= 0) ? tl_rx_sock_fd : sock_fd;
  *out_count = 0;
  if (eff_sock < 0 || !items || max_count <= 0)
    return -2;
#ifdef __APPLE__
  int cnt = 0;
  while (cnt < max_count) {
    int chunk = max_count - cnt;
    if (chunk > QUIC_MSGX_MAX)
      chunk = QUIC_MSGX_MAX;

    struct sockaddr_storage addrs[QUIC_MSGX_MAX];
    uint8_t cbufs[QUIC_MSGX_MAX][64];
    struct iovec iovs[QUIC_MSGX_MAX];
    struct quic_msghdr_x msgs[QUIC_MSGX_MAX];
    memset(addrs, 0, sizeof(addrs));
    memset(iovs, 0, sizeof(iovs));
    memset(msgs, 0, sizeof(msgs));

    for (int i = 0; i < chunk; i++) {
      iovs[i].iov_base = items[cnt + i].data;
      iovs[i].iov_len = (size_t)items[cnt + i].max_len;
      msgs[i].msg_name = &addrs[i];
      msgs[i].msg_namelen = sizeof(addrs[i]);
      msgs[i].msg_iov = &iovs[i];
      msgs[i].msg_iovlen = 1;
      msgs[i].msg_control = g_rx_ecn_enabled ? cbufs[i] : NULL;
      msgs[i].msg_controllen = g_rx_ecn_enabled ? sizeof(cbufs[i]) : 0;
      msgs[i].msg_flags = 0;
      msgs[i].msg_datalen = 0;
    }

    ssize_t rn = recvmsg_x(eff_sock, msgs, (unsigned int)chunk, MSG_DONTWAIT);
    if (rn <= 0)
      break;

    for (ssize_t i = 0; i < rn; i++) {
      quic_rx_desc_t *it = &items[cnt];
      size_t dlen = msgs[i].msg_datalen;
      if (dlen == 0 || dlen > (size_t)it->max_len)
        continue;

      if (addrs[i].ss_family == AF_INET) {
        const struct sockaddr_in *sa = (const struct sockaddr_in *)&addrs[i];
        it->out_is_v6 = 0;
        memcpy(it->addr_bytes, &sa->sin_addr, 4);
        it->out_port = ntohs(sa->sin_port);
      } else if (addrs[i].ss_family == AF_INET6) {
        const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)&addrs[i];
        it->out_is_v6 = 1;
        memcpy(it->addr_bytes, &sa6->sin6_addr, 16);
        it->out_port = ntohs(sa6->sin6_port);
      } else {
        continue;
      }

      int ecn = 0;
      if (msgs[i].msg_controllen > 0) {
        struct msghdr tmp;
        tmp.msg_control = msgs[i].msg_control;
        tmp.msg_controllen = msgs[i].msg_controllen;
        for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&tmp); cmsg != NULL;
             cmsg = CMSG_NXTHDR(&tmp, cmsg)) {
#if defined(IP_RECVTOS) || defined(IP_TOS)
          if (cmsg->cmsg_level == IPPROTO_IP &&
              (cmsg->cmsg_type == IP_TOS
#ifdef IP_RECVTOS
               || cmsg->cmsg_type == IP_RECVTOS
#endif
               ) &&
              cmsg->cmsg_len >= CMSG_LEN(1)) {
            ecn = (int)(*(const uint8_t *)CMSG_DATA(cmsg) & 0x03);
          }
#endif
#ifdef IPV6_TCLASS
          if (cmsg->cmsg_level == IPPROTO_IPV6 &&
              (cmsg->cmsg_type == IPV6_TCLASS
#ifdef IPV6_RECVTCLASS
               || cmsg->cmsg_type == IPV6_RECVTCLASS
#endif
               ) &&
              cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int tc = 0;
            memcpy(&tc, CMSG_DATA(cmsg), sizeof(int));
            ecn = tc & 0x03;
          }
#endif
        }
      }
      if (items[cnt].data != (uint8_t *)iovs[i].iov_base) {
        memmove(items[cnt].data, iovs[i].iov_base, dlen);
      }
      it->out_ecn = ecn;
      it->out_len = (int)dlen;
      cnt++;
    }
    if (rn < chunk)
      break;
  }
  *out_count = cnt;
  return 0;
#elif defined(__linux__)
#define QUIC_RX_MMSG_MAX 64
  int cnt = 0;
  while (cnt < max_count) {
    int chunk = max_count - cnt;
    if (chunk > QUIC_RX_MMSG_MAX)
      chunk = QUIC_RX_MMSG_MAX;

    struct sockaddr_storage addrs[QUIC_RX_MMSG_MAX];
    uint8_t cbufs[QUIC_RX_MMSG_MAX][96];
    struct iovec iovs[QUIC_RX_MMSG_MAX];
    struct mmsghdr mmsgs[QUIC_RX_MMSG_MAX];

    for (int i = 0; i < chunk; i++) {
      iovs[i].iov_base = items[cnt + i].data;
      iovs[i].iov_len = (size_t)items[cnt + i].max_len;
      memset(&mmsgs[i], 0, sizeof(mmsgs[i]));
      mmsgs[i].msg_hdr.msg_name = &addrs[i];
      mmsgs[i].msg_hdr.msg_namelen = sizeof(addrs[i]);
      mmsgs[i].msg_hdr.msg_iov = &iovs[i];
      mmsgs[i].msg_hdr.msg_iovlen = 1;
      mmsgs[i].msg_hdr.msg_control = cbufs[i];
      mmsgs[i].msg_hdr.msg_controllen = sizeof(cbufs[i]);
    }

    int rn = recvmmsg(eff_sock, mmsgs, (unsigned int)chunk, MSG_DONTWAIT, NULL);
    if (rn <= 0)
      break;

    for (int i = 0; i < rn && cnt < max_count; i++) {
      size_t dlen = (size_t)mmsgs[i].msg_len;
      quic_rx_desc_t *it = &items[cnt];
      if (dlen == 0 || dlen > (size_t)it->max_len)
        continue;
      if (addrs[i].ss_family == AF_INET) {
        const struct sockaddr_in *sa = (const struct sockaddr_in *)&addrs[i];
        it->out_is_v6 = 0;
        memcpy(it->addr_bytes, &sa->sin_addr, 4);
        it->out_port = ntohs(sa->sin_port);
      } else if (addrs[i].ss_family == AF_INET6) {
        const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)&addrs[i];
        it->out_is_v6 = 1;
        memcpy(it->addr_bytes, &sa6->sin6_addr, 16);
        it->out_port = ntohs(sa6->sin6_port);
      } else {
        continue;
      }
      int ecn = 0;
      for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&mmsgs[i].msg_hdr);
           cmsg != NULL; cmsg = CMSG_NXTHDR(&mmsgs[i].msg_hdr, cmsg)) {
#ifdef IP_TOS
        if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_TOS &&
            cmsg->cmsg_len >= CMSG_LEN(1)) {
          ecn = (int)(*(const uint8_t *)CMSG_DATA(cmsg) & 0x03);
        }
#endif
#ifdef IPV6_TCLASS
        if (cmsg->cmsg_level == IPPROTO_IPV6 &&
            cmsg->cmsg_type == IPV6_TCLASS &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
          int tc = 0;
          memcpy(&tc, CMSG_DATA(cmsg), sizeof(int));
          ecn = tc & 0x03;
        }
#endif
      }
      if (items[cnt].data != (uint8_t *)iovs[i].iov_base) {
        memmove(items[cnt].data, iovs[i].iov_base, dlen);
      }
      it->out_ecn = ecn;
      it->out_len = (int)dlen;
      cnt++;
    }
    if (rn < chunk)
      break;
  }
  *out_count = cnt;
  return 0;
#else
  int cnt = 0;
  while (cnt < max_count) {
    int rc = quic_net_recv_nonblock_ecn(
        eff_sock, &items[cnt].out_is_v6, items[cnt].addr_bytes,
        &items[cnt].out_port, items[cnt].data, items[cnt].max_len,
        &items[cnt].out_len, &items[cnt].out_ecn);
    if (rc == 0 && items[cnt].out_len > 0) {
      cnt++;
    } else if (rc == 1) {
      break; /* EAGAIN */
    } else {
      break;
    }
  }
  *out_count = cnt;
  return 0;
#endif
}

void quic_net_close(int sock_fd, int poll_fd) {
  quic_close_all_workers(sock_fd, poll_fd);
  if (poll_fd >= 0)
    quic_close_poll_raw(poll_fd);
  if (sock_fd >= 0)
    quic_close_sock_raw(sock_fd);
}

/* Classify getrandom()/read() return code: >0 bytes read, 0 retry on EINTR, -1
 * fail closed */
int quic_rng_classify_result(ssize_t r, int err_code) {
  if (r > 0)
    return 1;
  if (r < 0 && err_code == EINTR)
    return 0;
  return -1;
}

static int fill_os_csprng_raw(uint8_t *buf, int len) {
  if (!buf || len < 0)
    return -1;
  if (len == 0)
    return 0;
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) ||      \
    defined(__NetBSD__)
  arc4random_buf(buf, (size_t)len);
  return 0;
#elif defined(_WIN32)
  NTSTATUS st = BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len,
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (st != 0) {
    memset(buf, 0, (size_t)len);
    return -1;
  }
  return 0;
#elif defined(__linux__)
  int off = 0;
  while (off < len) {
    errno = 0;
    ssize_t r = getrandom(buf + off, (size_t)(len - off), 0);
    int cls = quic_rng_classify_result(r, errno);
    if (cls > 0) {
      off += (int)r;
    } else if (cls == 0) {
      continue;
    } else {
      memset(buf, 0, (size_t)len);
      return -1;
    }
  }
  return 0;
#else
  int flags = O_RDONLY;
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  int fd = open("/dev/urandom", flags);
  if (fd < 0) {
    memset(buf, 0, (size_t)len);
    return -1;
  }
  int off = 0;
  while (off < len) {
    errno = 0;
    ssize_t r = read(fd, buf + off, (size_t)(len - off));
    int cls = quic_rng_classify_result(r, errno);
    if (cls > 0) {
      off += (int)r;
    } else if (cls == 0) {
      continue;
    } else {
      close(fd);
      memset(buf, 0, (size_t)len);
      return -1;
    }
  }
  close(fd);
  return 0;
#endif
}

/* Per-thread OS CSPRNG buffer eliminating cross-worker _arc4_lock contention.
 */
#define QUIC_TL_RNG_POOL_SZ 4096
static _Thread_local uint8_t tl_rng_pool[QUIC_TL_RNG_POOL_SZ];
static _Thread_local int tl_rng_pos = QUIC_TL_RNG_POOL_SZ;

int quic_random_bytes(uint8_t *buf, int len) {
  if (!buf || len < 0)
    return -1;
  if (len == 0)
    return 0;
  if (len >= QUIC_TL_RNG_POOL_SZ / 2) {
    return fill_os_csprng_raw(buf, len);
  }
  int done = 0;
  while (done < len) {
    if (tl_rng_pos >= QUIC_TL_RNG_POOL_SZ) {
      if (fill_os_csprng_raw(tl_rng_pool, QUIC_TL_RNG_POOL_SZ) != 0) {
        memset(tl_rng_pool, 0, QUIC_TL_RNG_POOL_SZ);
        tl_rng_pos = QUIC_TL_RNG_POOL_SZ;
        memset(buf, 0, (size_t)len);
        return -1;
      }
      tl_rng_pos = 0;
    }
    int avail = QUIC_TL_RNG_POOL_SZ - tl_rng_pos;
    int take = (len - done < avail) ? (len - done) : avail;
    memcpy(buf + done, tl_rng_pool + tl_rng_pos, (size_t)take);
    memset(tl_rng_pool + tl_rng_pos, 0, (size_t)take);
    tl_rng_pos += take;
    done += take;
  }
  return 0;
}

/* =========================================================================
 * Lock-Free Cache-Line-Padded Server-Wide Shard Metrics Aggregator
 * ========================================================================= */
#define QUIC_MAX_METRIC_SHARDS 8

typedef struct {
  uint64_t packets_rx;
  uint64_t packets_tx;
  uint64_t handshakes_ok;
  uint64_t active_conns;
  uint64_t retries_sent;
  uint64_t version_negs;
  uint64_t stateless_resets;
  uint64_t replay_drops;
  uint64_t key_updates;
  uint64_t pto_retransmits;
  uint64_t send_errors;
  uint64_t pad[5];
} quic_shard_metrics_slot_t __attribute__((aligned(128)));

static quic_shard_metrics_slot_t g_shard_metrics[QUIC_MAX_METRIC_SHARDS];

static uint64_t sat_add_u64(uint64_t a, uint64_t b) {
  return (UINT64_MAX - a < b) ? UINT64_MAX : (a + b);
}

void quic_metrics_reset_shard(int shard_id, int shard_count) {
  if (shard_id == 1 && shard_count >= 1) {
    for (int i = 0; i < QUIC_MAX_METRIC_SHARDS; i++) {
      __atomic_store_n(&g_shard_metrics[i].packets_rx, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n(&g_shard_metrics[i].packets_tx, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n(&g_shard_metrics[i].handshakes_ok, 0ULL,
                       __ATOMIC_RELAXED);
      __atomic_store_n(&g_shard_metrics[i].active_conns, 0ULL,
                       __ATOMIC_RELAXED);
      __atomic_store_n(&g_shard_metrics[i].retries_sent, 0ULL,
                       __ATOMIC_RELAXED);
      __atomic_store_n(&g_shard_metrics[i].version_negs, 0ULL,
                       __ATOMIC_RELAXED);
      __atomic_store_n(&g_shard_metrics[i].stateless_resets, 0ULL,
                       __ATOMIC_RELAXED);
      __atomic_store_n(&g_shard_metrics[i].replay_drops, 0ULL,
                       __ATOMIC_RELAXED);
      __atomic_store_n(&g_shard_metrics[i].key_updates, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n(&g_shard_metrics[i].pto_retransmits, 0ULL,
                       __ATOMIC_RELAXED);
      __atomic_store_n(&g_shard_metrics[i].send_errors, 0ULL, __ATOMIC_RELAXED);
    }
  } else if (shard_id >= 1 && shard_id <= QUIC_MAX_METRIC_SHARDS) {
    int idx = shard_id - 1;
    __atomic_store_n(&g_shard_metrics[idx].packets_rx, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_shard_metrics[idx].packets_tx, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_shard_metrics[idx].handshakes_ok, 0ULL,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&g_shard_metrics[idx].active_conns, 0ULL,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&g_shard_metrics[idx].retries_sent, 0ULL,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&g_shard_metrics[idx].version_negs, 0ULL,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&g_shard_metrics[idx].stateless_resets, 0ULL,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&g_shard_metrics[idx].replay_drops, 0ULL,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&g_shard_metrics[idx].key_updates, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_shard_metrics[idx].pto_retransmits, 0ULL,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&g_shard_metrics[idx].send_errors, 0ULL, __ATOMIC_RELAXED);
  }
}

void quic_metrics_publish_shard(
    int shard_id, uint64_t packets_rx, uint64_t packets_tx,
    uint64_t handshakes_ok, uint64_t active_conns, uint64_t retries_sent,
    uint64_t version_negs, uint64_t stateless_resets, uint64_t replay_drops,
    uint64_t key_updates, uint64_t pto_retransmits, uint64_t send_errors) {
  if (shard_id < 1 || shard_id > QUIC_MAX_METRIC_SHARDS)
    return;
  int idx = shard_id - 1;
  __atomic_store_n(&g_shard_metrics[idx].packets_rx, packets_rx,
                   __ATOMIC_RELAXED);
  __atomic_store_n(&g_shard_metrics[idx].packets_tx, packets_tx,
                   __ATOMIC_RELAXED);
  __atomic_store_n(&g_shard_metrics[idx].handshakes_ok, handshakes_ok,
                   __ATOMIC_RELAXED);
  __atomic_store_n(&g_shard_metrics[idx].active_conns, active_conns,
                   __ATOMIC_RELAXED);
  __atomic_store_n(&g_shard_metrics[idx].retries_sent, retries_sent,
                   __ATOMIC_RELAXED);
  __atomic_store_n(&g_shard_metrics[idx].version_negs, version_negs,
                   __ATOMIC_RELAXED);
  __atomic_store_n(&g_shard_metrics[idx].stateless_resets, stateless_resets,
                   __ATOMIC_RELAXED);
  __atomic_store_n(&g_shard_metrics[idx].replay_drops, replay_drops,
                   __ATOMIC_RELAXED);
  __atomic_store_n(&g_shard_metrics[idx].key_updates, key_updates,
                   __ATOMIC_RELAXED);
  __atomic_store_n(&g_shard_metrics[idx].pto_retransmits, pto_retransmits,
                   __ATOMIC_RELAXED);
  __atomic_store_n(&g_shard_metrics[idx].send_errors, send_errors,
                   __ATOMIC_RELAXED);
}

void quic_metrics_get_totals(
    int shard_count, uint64_t *out_packets_rx, uint64_t *out_packets_tx,
    uint64_t *out_handshakes_ok, uint64_t *out_active_conns,
    uint64_t *out_retries_sent, uint64_t *out_version_negs,
    uint64_t *out_stateless_resets, uint64_t *out_replay_drops,
    uint64_t *out_key_updates, uint64_t *out_pto_retransmits,
    uint64_t *out_send_errors) {
  uint64_t rx = 0, tx = 0, hs = 0, act = 0, ret = 0, vn = 0, rst = 0, rep = 0,
           ku = 0, pto = 0, err = 0;
  int n = (shard_count > QUIC_MAX_METRIC_SHARDS) ? QUIC_MAX_METRIC_SHARDS
                                                 : shard_count;
  for (int i = 0; i < n; i++) {
    rx = sat_add_u64(
        rx, __atomic_load_n(&g_shard_metrics[i].packets_rx, __ATOMIC_RELAXED));
    tx = sat_add_u64(
        tx, __atomic_load_n(&g_shard_metrics[i].packets_tx, __ATOMIC_RELAXED));
    hs = sat_add_u64(hs, __atomic_load_n(&g_shard_metrics[i].handshakes_ok,
                                         __ATOMIC_RELAXED));
    act = sat_add_u64(act, __atomic_load_n(&g_shard_metrics[i].active_conns,
                                           __ATOMIC_RELAXED));
    ret = sat_add_u64(ret, __atomic_load_n(&g_shard_metrics[i].retries_sent,
                                           __ATOMIC_RELAXED));
    vn = sat_add_u64(vn, __atomic_load_n(&g_shard_metrics[i].version_negs,
                                         __ATOMIC_RELAXED));
    rst = sat_add_u64(rst, __atomic_load_n(&g_shard_metrics[i].stateless_resets,
                                           __ATOMIC_RELAXED));
    rep = sat_add_u64(rep, __atomic_load_n(&g_shard_metrics[i].replay_drops,
                                           __ATOMIC_RELAXED));
    ku = sat_add_u64(
        ku, __atomic_load_n(&g_shard_metrics[i].key_updates, __ATOMIC_RELAXED));
    pto = sat_add_u64(pto, __atomic_load_n(&g_shard_metrics[i].pto_retransmits,
                                           __ATOMIC_RELAXED));
    err = sat_add_u64(err, __atomic_load_n(&g_shard_metrics[i].send_errors,
                                           __ATOMIC_RELAXED));
  }
  if (out_packets_rx)
    *out_packets_rx = rx;
  if (out_packets_tx)
    *out_packets_tx = tx;
  if (out_handshakes_ok)
    *out_handshakes_ok = hs;
  if (out_active_conns)
    *out_active_conns = act;
  if (out_retries_sent)
    *out_retries_sent = ret;
  if (out_version_negs)
    *out_version_negs = vn;
  if (out_stateless_resets)
    *out_stateless_resets = rst;
  if (out_replay_drops)
    *out_replay_drops = rep;
  if (out_key_updates)
    *out_key_updates = ku;
  if (out_pto_retransmits)
    *out_pto_retransmits = pto;
  if (out_send_errors)
    *out_send_errors = err;
}

uint64_t quic_monotonic_ms(void) {
#ifdef _WIN32
  return (uint64_t)GetTickCount64();
#else
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
#endif
}

/* Safe static file chunk reader confined strictly inside www_root via
 * component-wise openat + O_NOFOLLOW (POSIX) or reparse/FILE_TYPE_DISK guard
 * (Win32), with fstat-validated thread-local cache on POSIX.
 */
#ifndef _WIN32
#define QUIC_WWW_CACHE_SLOTS 2
#define QUIC_WWW_CACHE_MAX_BYTES 262144

typedef struct {
  int valid;
  dev_t dev;
  ino_t ino;
  int64_t mtime_sec;
  int64_t mtime_nsec;
  uint64_t size;
  uint8_t *data;
} quic_www_cache_entry_t;

static _Thread_local char tl_www_root_path[1024];
static _Thread_local int tl_www_root_fd = -1;
static _Thread_local quic_www_cache_entry_t tl_www_cache[QUIC_WWW_CACHE_SLOTS];
static _Thread_local int tl_www_cache_hand = 0;

static void stat_mtime_parts(const struct stat *st, int64_t *sec,
                             int64_t *nsec) {
#ifdef __APPLE__
  *sec = (int64_t)st->st_mtimespec.tv_sec;
  *nsec = (int64_t)st->st_mtimespec.tv_nsec;
#else
  *sec = (int64_t)st->st_mtim.tv_sec;
  *nsec = (int64_t)st->st_mtim.tv_nsec;
#endif
}
#endif

int quic_read_www_file(const char *www_root, const uint8_t *rel_path,
                       int path_len, uint64_t offset, uint8_t *out_buf,
                       int max_len, int *out_read, uint64_t *out_total) {
  *out_read = 0;
  *out_total = 0;
  if (!www_root || !rel_path || path_len <= 0 || path_len > 256 || !out_buf ||
      max_len <= 0) {
    return -1;
  }

  /* Defense-in-depth lexical traversal/dotfile check before filesystem syscalls
   */
  int has_slash = 0;
  for (int i = 0; i < path_len; i++) {
    uint8_t c = rel_path[i];
    if (c < 32 || c >= 127 || c == '\\')
      return -1;
    if (c == '.' && (i == 0 || rel_path[i - 1] == '/'))
      return -1;
    if (c == '/') {
      if (i == 0 || rel_path[i - 1] == '/' || i == path_len - 1)
        return -1;
      has_slash = 1;
    }
  }

#ifdef _WIN32
  (void)has_slash;
  size_t rlen = strlen(www_root);
  if (rlen == 0 || rlen > 1024)
    return -1;
  DWORD r_attr = GetFileAttributesA(www_root);
  if (r_attr == INVALID_FILE_ATTRIBUTES ||
      (r_attr & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (r_attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return -1;
  }

  char path_buf[1536];
  memcpy(path_buf, www_root, rlen);
  while (rlen > 1 && (path_buf[rlen - 1] == '\\' || path_buf[rlen - 1] == '/') &&
         !(rlen == 3 && path_buf[1] == ':')) {
    rlen--;
  }
  path_buf[rlen] = '\0';

  size_t cur_len = rlen;
  int pos = 0;
  while (pos < path_len) {
    int end = pos;
    while (end < path_len && rel_path[end] != '/')
      end++;
    int seg_len = end - pos;
    if (seg_len <= 0 || seg_len > 255 ||
        cur_len + 1 + (size_t)seg_len >= sizeof(path_buf)) {
      return -1;
    }
    if (cur_len > 0 && path_buf[cur_len - 1] != '\\' &&
        path_buf[cur_len - 1] != '/') {
      path_buf[cur_len++] = '\\';
    }
    memcpy(path_buf + cur_len, rel_path + pos, (size_t)seg_len);
    cur_len += (size_t)seg_len;
    path_buf[cur_len] = '\0';

    int is_last = (end == path_len);
    DWORD attr = GetFileAttributesA(path_buf);
    if (attr == INVALID_FILE_ATTRIBUTES ||
        (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      return -1;
    }
    if (!is_last && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0)
      return -1;
    if (is_last && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0)
      return -1;

    pos = end + 1;
  }

  HANDLE h = CreateFileA(
      path_buf, GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
      NULL);
  if (h == INVALID_HANDLE_VALUE)
    return -1;

  BY_HANDLE_FILE_INFORMATION bhfi;
  memset(&bhfi, 0, sizeof(bhfi));
  if (GetFileType(h) != FILE_TYPE_DISK ||
      !GetFileInformationByHandle(h, &bhfi) ||
      (bhfi.dwFileAttributes &
       (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
    CloseHandle(h);
    return -1;
  }

  uint64_t fsize =
      ((uint64_t)bhfi.nFileSizeHigh << 32) | (uint64_t)bhfi.nFileSizeLow;
  *out_total = fsize;
  if (offset >= fsize) {
    CloseHandle(h);
    *out_read = 0;
    return 0;
  }

  uint64_t rem = fsize - offset;
  DWORD to_read = (rem < (uint64_t)max_len) ? (DWORD)rem : (DWORD)max_len;
  OVERLAPPED ov;
  memset(&ov, 0, sizeof(ov));
  ov.Offset = (DWORD)(offset & 0xFFFFFFFFULL);
  ov.OffsetHigh = (DWORD)(offset >> 32);
  DWORD got = 0;
  BOOL ok = ReadFile(h, out_buf, to_read, &got, &ov);
  DWORD rerr = ok ? 0 : GetLastError();
  CloseHandle(h);
  if (!ok && rerr != ERROR_HANDLE_EOF)
    return -1;
  *out_read = (int)got;
  return 0;
#else
  int root_flags = O_RDONLY;
#ifdef O_NONBLOCK
  root_flags |= O_NONBLOCK;
#endif
#ifdef O_DIRECTORY
  root_flags |= O_DIRECTORY;
#endif
#ifdef O_CLOEXEC
  root_flags |= O_CLOEXEC;
#endif

  if (tl_www_root_fd < 0 || strcmp(tl_www_root_path, www_root) != 0) {
    if (tl_www_root_fd >= 0) {
      close(tl_www_root_fd);
      tl_www_root_fd = -1;
    }
    size_t rlen = strlen(www_root);
    if (rlen == 0 || rlen >= sizeof(tl_www_root_path))
      return -1;
    int rfd = open(www_root, root_flags);
    if (rfd < 0)
      return -1;
    memcpy(tl_www_root_path, www_root, rlen + 1);
    tl_www_root_fd = rfd;
  }

  int file_fd = -1;
  if (!has_slash && path_len <= NAME_MAX) {
    char seg[NAME_MAX + 1];
    memcpy(seg, rel_path, (size_t)path_len);
    seg[path_len] = '\0';
    int flags = O_RDONLY;
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    file_fd = openat(tl_www_root_fd, seg, flags);
    if (file_fd < 0)
      return -1;
  } else {
    int dir_fd = dup(tl_www_root_fd);
    if (dir_fd < 0)
      return -1;
    int pos = 0;
    while (pos < path_len) {
      int end = pos;
      while (end < path_len && rel_path[end] != '/')
        end++;
      int seg_len = end - pos;
      if (seg_len <= 0 || seg_len >= NAME_MAX + 1) {
        close(dir_fd);
        return -1;
      }
      char seg[NAME_MAX + 1];
      memcpy(seg, rel_path + pos, (size_t)seg_len);
      seg[seg_len] = '\0';

      int is_last = (end == path_len);
      int flags = O_RDONLY;
#ifdef O_NONBLOCK
      flags |= O_NONBLOCK;
#endif
#ifdef O_NOFOLLOW
      flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
      flags |= O_CLOEXEC;
#endif
#ifdef O_DIRECTORY
      if (!is_last)
        flags |= O_DIRECTORY;
#endif
      int next_fd = openat(dir_fd, seg, flags);
      close(dir_fd);
      dir_fd = -1;
      if (next_fd < 0)
        return -1;

      if (is_last) {
        file_fd = next_fd;
        break;
      }
      struct stat dst;
      if (fstat(next_fd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        close(next_fd);
        return -1;
      }
      dir_fd = next_fd;
      pos = end + 1;
    }
    if (file_fd < 0) {
      if (dir_fd >= 0)
        close(dir_fd);
      return -1;
    }
  }

  struct stat st;
  if (fstat(file_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
    close(file_fd);
    return -1;
  }

  uint64_t fsize = (uint64_t)st.st_size;
  *out_total = fsize;
  if (offset >= fsize) {
    close(file_fd);
    *out_read = 0;
    return 0;
  }

  uint64_t rem = fsize - offset;
  size_t to_read = (rem < (uint64_t)max_len) ? (size_t)rem : (size_t)max_len;

  if (fsize > 0 && fsize <= QUIC_WWW_CACHE_MAX_BYTES) {
    int64_t msec = 0, mnsec = 0;
    stat_mtime_parts(&st, &msec, &mnsec);
    for (int s = 0; s < QUIC_WWW_CACHE_SLOTS; s++) {
      quic_www_cache_entry_t *ce = &tl_www_cache[s];
      if (ce->valid && ce->data && ce->dev == st.st_dev &&
          ce->ino == st.st_ino && ce->mtime_sec == msec &&
          ce->mtime_nsec == mnsec && ce->size == fsize) {
        close(file_fd);
        memcpy(out_buf, ce->data + offset, to_read);
        *out_read = (int)to_read;
        return 0;
      }
    }

    int slot = tl_www_cache_hand;
    tl_www_cache_hand = (tl_www_cache_hand + 1) % QUIC_WWW_CACHE_SLOTS;
    quic_www_cache_entry_t *ce = &tl_www_cache[slot];
    if (!ce->data) {
      ce->data = (uint8_t *)malloc(QUIC_WWW_CACHE_MAX_BYTES);
    }
    if (ce->data) {
      size_t got_all = 0;
      while (got_all < (size_t)fsize) {
        ssize_t r = pread(file_fd, ce->data + got_all, (size_t)fsize - got_all,
                          (off_t)got_all);
        if (r <= 0)
          break;
        got_all += (size_t)r;
      }
      if (got_all == (size_t)fsize) {
        ce->valid = 1;
        ce->dev = st.st_dev;
        ce->ino = st.st_ino;
        ce->mtime_sec = msec;
        ce->mtime_nsec = mnsec;
        ce->size = fsize;
        close(file_fd);
        memcpy(out_buf, ce->data + offset, to_read);
        *out_read = (int)to_read;
        return 0;
      }
      ce->valid = 0;
    }
  }

  ssize_t n = pread(file_fd, out_buf, to_read, (off_t)offset);
  close(file_fd);
  if (n < 0)
    return -1;
  *out_read = (int)n;
  return 0;
#endif
}

/* Advise OS VM subsystem to release backing physical pages for unused tail
 * slots. Only touches full memory pages strictly contained within [ptr, ptr +
 * byte_len), never modifying adjacent occupied slots that share a boundary
 * page.
 */
int quic_reclaim_zero_pages(void *ptr, size_t byte_len) {
#ifdef _WIN32
  (void)ptr;
  (void)byte_len;
  return 0;
#else
  if (!ptr || byte_len == 0)
    return 0;
  long ps = sysconf(_SC_PAGESIZE);
  if (ps <= 0)
    return -1;
  uintptr_t page_sz = (uintptr_t)ps;
  uintptr_t start = (uintptr_t)ptr;
  uintptr_t end = start + (uintptr_t)byte_len;
  if (end < start)
    return -1;

  uintptr_t aligned_start = (start + page_sz - 1u) & ~(page_sz - 1u);
  uintptr_t aligned_end = end & ~(page_sz - 1u);
  if (aligned_end <= aligned_start)
    return 0;

#ifdef MADV_FREE_REUSABLE
  return madvise((void *)aligned_start, (size_t)(aligned_end - aligned_start),
                 MADV_FREE_REUSABLE);
#else
  return madvise((void *)aligned_start, (size_t)(aligned_end - aligned_start),
                 MADV_DONTNEED);
#endif
#endif
}

/* =========================================================================
 * Async-Signal-Safe POSIX sigaction / Win32 signal Handlers
 * ========================================================================= */
static volatile sig_atomic_t g_shutdown_flag = 0;
static volatile sig_atomic_t g_reload_flag = 0;

static void quic_on_shutdown_sig(int sig) {
  (void)sig;
  int saved_errno = errno;
  g_shutdown_flag = 1;
  quic_worker_unpark(1);
  errno = saved_errno;
}

#ifndef _WIN32
static void quic_on_reload_sig(int sig) {
  (void)sig;
  int saved_errno = errno;
  g_reload_flag = 1;
  quic_worker_unpark(1);
  errno = saved_errno;
}
#endif

void quic_install_signals(int reset_flags) {
#ifdef _WIN32
  setvbuf(stdout, NULL, _IONBF, 0);
  if (reset_flags) {
    g_shutdown_flag = 0;
    g_reload_flag = 0;
  }
  (void)signal(SIGINT, quic_on_shutdown_sig);
  (void)signal(SIGTERM, quic_on_shutdown_sig);
#else
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (reset_flags) {
    g_shutdown_flag = 0;
    g_reload_flag = 0;
  }
  struct sigaction sa_term;
  memset(&sa_term, 0, sizeof(sa_term));
  sa_term.sa_handler = quic_on_shutdown_sig;
  sigemptyset(&sa_term.sa_mask);
  sa_term.sa_flags = 0; /* No SA_RESTART: interrupt blocking poll immediately */
  (void)sigaction(SIGINT, &sa_term, NULL);
  (void)sigaction(SIGTERM, &sa_term, NULL);

  struct sigaction sa_hup;
  memset(&sa_hup, 0, sizeof(sa_hup));
  sa_hup.sa_handler = quic_on_reload_sig;
  sigemptyset(&sa_hup.sa_mask);
  sa_hup.sa_flags = 0;
  (void)sigaction(SIGHUP, &sa_hup, NULL);

#ifdef SIGPIPE
  struct sigaction sa_ign;
  memset(&sa_ign, 0, sizeof(sa_ign));
  sa_ign.sa_handler = SIG_IGN;
  sigemptyset(&sa_ign.sa_mask);
  (void)sigaction(SIGPIPE, &sa_ign, NULL);
#endif

  /* GNAT libgnarl masks SIGHUP/SIGINT/SIGTERM when Ada tasks elaborate;
   * explicitly unmask them on the calling (coordinator) thread. */
  sigset_t unblock_set;
  sigemptyset(&unblock_set);
  sigaddset(&unblock_set, SIGINT);
  sigaddset(&unblock_set, SIGTERM);
  sigaddset(&unblock_set, SIGHUP);
  (void)pthread_sigmask(SIG_UNBLOCK, &unblock_set, NULL);
#endif
}

int quic_check_shutdown(void) { return g_shutdown_flag != 0 ? 1 : 0; }

int quic_take_reload(void) {
  if (g_reload_flag != 0) {
    g_reload_flag = 0;
    return 1;
  }
  return 0;
}

void quic_os_exit(int code) {
  (void)fflush(NULL);
  _exit(code);
}
