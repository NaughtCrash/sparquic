/* Coverage-guided greybox parser fuzzer for Sparquic Ada/SPARK decoders.
 *
 * Uses GCC/Clang -fsanitize-coverage=trace-pc basic-block edge feedback
 * alongside -gnata contract/runtime checks (and ASan/UBSan when enabled)
 * across 10 protocol parser modes up to 18,432 bytes per input.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

extern void sparquic_fuzz_dispatch(int mode, const uint8_t *data, int len);

#define NUM_MODES 10
#define MAP_SIZE (1u << 16)
#define MAX_INPUT_LEN 18432
#define MAX_CORPUS 4096

static uint8_t global_cov[MAP_SIZE];
static uint8_t run_cov[MAP_SIZE];
static uint32_t total_edges = 0;
static _Thread_local uint32_t prev_loc = 0;

void __sanitizer_cov_trace_pc(void) {
  uintptr_t pc = (uintptr_t)__builtin_return_address(0);
  uint32_t cur =
      (uint32_t)(((pc >> 2) ^ (pc >> 14) ^ ((pc * 2654435761ULL) >> 16)) &
                 (MAP_SIZE - 1u));
  uint32_t idx = cur ^ prev_loc;
  if (run_cov[idx] < 255) {
    run_cov[idx]++;
  }
  prev_loc = cur >> 1;
}

typedef struct {
  int mode;
  uint32_t len;
  uint8_t *data;
} corpus_entry_t;

static corpus_entry_t corpus[MAX_CORPUS];
static uint32_t corpus_count = 0;
static uint64_t mode_execs[NUM_MODES];
static uint32_t mode_corpus[NUM_MODES];

static int g_cur_mode = 0;
static uint8_t g_cur_buf[MAX_INPUT_LEN];
static uint32_t g_cur_len = 0;
static const char *g_crash_dir = NULL;

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t xorshift64(void) {
  uint64_t x = rng_state;
  x ^= x << 13;
  x ^= x >> 7;
  x ^= x << 17;
  rng_state = x;
  return x;
}

static uint32_t rnd_u32(uint32_t bound) {
  return bound ? (uint32_t)(xorshift64() % bound) : 0u;
}

static void save_crash(int sig) {
  if (g_crash_dir && g_cur_len > 0) {
    char path[512];
    snprintf(path, sizeof(path), "%s/crash_sig%d_mode%d.bin", g_crash_dir, sig,
             g_cur_mode);
    FILE *f = fopen(path, "wb");
    if (f) {
      uint8_t m = (uint8_t)g_cur_mode;
      fwrite(&m, 1, 1, f);
      fwrite(g_cur_buf, 1, g_cur_len, f);
      fclose(f);
    }
    fprintf(stderr, "\n[CRASH] signal=%d mode=%d len=%u saved=%s\n", sig,
            g_cur_mode, g_cur_len, path);
  } else {
    fprintf(stderr, "\n[CRASH] signal=%d mode=%d len=%u\n", sig, g_cur_mode,
            g_cur_len);
  }
  fflush(stderr);
  _exit(128 + sig);
}

static void install_crash_handlers(void) {
  signal(SIGSEGV, save_crash);
  signal(SIGABRT, save_crash);
  signal(SIGILL, save_crash);
  signal(SIGBUS, save_crash);
  signal(SIGFPE, save_crash);
}

static int run_one(int mode, const uint8_t *buf, uint32_t len) {
  if (len == 0 || len > MAX_INPUT_LEN)
    return 0;
  g_cur_mode = mode;
  g_cur_len = len;
  memcpy(g_cur_buf, buf, len);

  memset(run_cov, 0, sizeof(run_cov));
  prev_loc = (uint32_t)(mode * 7919u) & (MAP_SIZE - 1u);

  sparquic_fuzz_dispatch(mode, g_cur_buf, (int)len);
  mode_execs[mode]++;

  int new_cov = 0;
  for (uint32_t i = 0; i < MAP_SIZE; i++) {
    uint8_t v = run_cov[i];
    if (v != 0) {
      uint8_t bkt = (v == 1) ? 1 : (v == 2) ? 2 : (v <= 4) ? 4 : (v <= 8) ? 8 : 16;
      if ((global_cov[i] & bkt) == 0) {
        if (global_cov[i] == 0)
          total_edges++;
        global_cov[i] |= bkt;
        new_cov = 1;
      }
    }
  }
  return new_cov;
}

static void add_seed(int mode, const uint8_t *data, uint32_t len) {
  if (len == 0 || len > MAX_INPUT_LEN || corpus_count >= MAX_CORPUS)
    return;
  run_one(mode, data, len);
  corpus_entry_t *e = &corpus[corpus_count++];
  e->mode = mode;
  e->len = len;
  e->data = (uint8_t *)malloc(len);
  if (!e->data)
    abort();
  memcpy(e->data, data, len);
  mode_corpus[mode]++;
}

static void seed_corpus(void) {
  /* Mode 0: Long + Short headers + VarInts */
  static const uint8_t s0_a[] = {0xc0, 0x00, 0x00, 0x00, 0x01, 0x08,
                                 1,    2,    3,    4,    5,    6,
                                 7,    8,    0x04, 9,    10,   11,
                                 12,   0x00, 0x44, 0x00, 0x00, 0x00};
  static const uint8_t s0_b[] = {0x40, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  static const uint8_t s0_c[] = {0x80, 0x00, 0x00, 0x00, 0x00}; /* vneg */
  add_seed(0, s0_a, sizeof(s0_a));
  add_seed(0, s0_b, sizeof(s0_b));
  add_seed(0, s0_c, sizeof(s0_c));

  /* Mode 1: QUIC frames (PING, ACK, CRYPTO, STREAM, RESET, NEW_CID, CLOSE) */
  static const uint8_t s1_a[] = {
      0x01, 0x02, 0x05, 0x01, 0x00, 0x02, 0x00, 0x06, 0x00, 0x04, 't',  'e',
      's',  't',  0x0f, 0x04, 0x00, 0x05, 'h',  'e',  'l',  'l',  'o',  0x18,
      0x04, 0x00, 0x08, 1,    2,    3,    4,    5,    6,    7,    8,    0x99,
      0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0x10, 0x20, 0x30,
      0x40, 0x50, 0x60, 0x70, 0x1c, 0x0a, 0x01, 0x02, 'o',  'k'};
  add_seed(1, s1_a, sizeof(s1_a));

  /* Mode 2: Packet Number reconstruction */
  static const uint8_t s2_a[] = {0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x23,
                                 0x45, 0xff, 0xfe, 0xfd, 0xfc};
  add_seed(2, s2_a, sizeof(s2_a));

  /* Mode 3: TLS 1.3 ClientHello + Transport Params */
  static const uint8_t s3_a[] = {
      0x01, 0x00, 0x00, 0x56, 0x03, 0x03, 0,    1,    2,    3,    4,    5,
      6,    7,    8,    9,    10,   11,   12,   13,   14,   15,   16,   17,
      18,   19,   20,   21,   22,   23,   24,   25,   26,   27,   28,   29,
      30,   31,   0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x29, 0x00,
      0x39, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 1,    2,    3,    4,    5,
      6,    7,    8,    9,    10,   11,   12,   13,   14,   15,   16,   17,
      18,   19,   20,   21,   22,   23,   24,   25,   26,   27,   28,   29,
      30,   31,   32,   0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h',  '3'};
  static const uint8_t s3_tp[] = {0x04, 0x04, 0x80, 0x01, 0x00, 0x00,
                                  0x08, 0x01, 0x10, 0x0f, 0x02, 0x01, 0x02};
  add_seed(3, s3_a, sizeof(s3_a));
  add_seed(3, s3_tp, sizeof(s3_tp));

  /* Mode 4: QPACK / RFC 7541 Huffman inputs + large accordion */
  static const uint8_t s4_a[] = {0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0,
                                 0xab, 0x90, 0xf4, 0xff};
  uint8_t *s4_big = (uint8_t *)malloc(9000);
  if (s4_big) {
    memset(s4_big, 0x29, 9000); /* 5-bit Huffman codes -> large expansion */
    add_seed(4, s4_a, sizeof(s4_a));
    add_seed(4, s4_big, 9000);
    free(s4_big);
  }

  /* Mode 5: QPACK Request Field Section (small + >8 KiB path) */
  static const uint8_t s5_a[] = {0x00, 0x00, 0xd1, 0xd7, 0x50, 0x09, 'l',  'o',
                                 'c',  'a',  'l',  'h',  'o',  's',  't',  0x51,
                                 0x08, '/',  'h',  'e',  'a',  'l',  't',  'h',
                                 'z'};
  uint8_t *s5_big = (uint8_t *)malloc(9000);
  if (s5_big) {
    s5_big[0] = 0x00;
    s5_big[1] = 0x00;
    s5_big[2] = 0xd1;
    s5_big[3] = 0xd7;
    s5_big[4] = 0x51;
    s5_big[5] = 0x7f; /* Prefixed 7-bit N=7: 127 + 8073 = 8200 */
    s5_big[6] = 0x89;
    s5_big[7] = 0x3f;
    s5_big[8] = '/';
    memset(s5_big + 9, 'a', 8199);
    add_seed(5, s5_a, sizeof(s5_a));
    add_seed(5, s5_big, 8208);
    free(s5_big);
  }

  /* Mode 6: HTTP/3 Request HEADERS + DATA + GREASE */
  uint8_t h3_seed[64];
  h3_seed[0] = 0x01;
  h3_seed[1] = (uint8_t)sizeof(s5_a);
  memcpy(h3_seed + 2, s5_a, sizeof(s5_a));
  size_t p = 2 + sizeof(s5_a);
  h3_seed[p++] = 0x00;
  h3_seed[p++] = 0x04;
  memcpy(h3_seed + p, "body", 4);
  p += 4;
  add_seed(6, h3_seed, (uint32_t)p);

  /* Mode 7: HTTP/3 DATA + GREASE + Trailer chunking */
  static const uint8_t s7_a[] = {0x00, 0x05, 'h',  'e',  'l',  'l', 'o',
                                 0x21, 0x02, 0xaa, 0xbb, 0x01, 0x04, 0x00,
                                 0x00, 0x5f, 0x00};
  add_seed(7, s7_a, sizeof(s7_a));

  /* Mode 8: HTTP/3 Control stream SETTINGS + PRIORITY_UPDATE + GOAWAY */
  static const uint8_t s8_a[] = {0x04, 0x06, 0x06, 0x80, 0x00, 0x40, 0x00, 0x08,
                                 0x01, 0x07, 0x01, 0x04};
  add_seed(8, s8_a, sizeof(s8_a));

  /* Mode 9: Static path sanitization traversal vectors */
  static const char *s9_paths[] = {"/",
                                   "/index.html",
                                   "/../etc/passwd",
                                   "/dir/%2e%2e/secret",
                                   "/a//b\\c",
                                   "/assets/style.css?v=1#top"};
  for (size_t i = 0; i < sizeof(s9_paths) / sizeof(s9_paths[0]); i++) {
    add_seed(9, (const uint8_t *)s9_paths[i], (uint32_t)strlen(s9_paths[i]));
  }
}

static uint32_t mutate_buf(int mode, const corpus_entry_t *base, uint8_t *out) {
  static const uint8_t tokens[] = {0x00, 0x01, 0x04, 0x06, 0x2f, 0x2e,
                                   0x50, 0x51, 0x5c, 0x7f, 0x80, 0xc0,
                                   0xd1, 0xd4, 0xd7, 0xff};
  uint32_t len = base->len;
  if (len > MAX_INPUT_LEN)
    len = MAX_INPUT_LEN;
  memcpy(out, base->data, len);

  uint32_t ops = 1 + rnd_u32(6);
  for (uint32_t op = 0; op < ops; op++) {
    uint32_t kind = rnd_u32(9);
    if (len == 0) {
      out[0] = tokens[rnd_u32(sizeof(tokens))];
      len = 1;
      continue;
    }
    switch (kind) {
    case 0: /* bitflip */
      out[rnd_u32(len)] ^= (uint8_t)(1u << rnd_u32(8));
      break;
    case 1: /* byte overwrite */
      out[rnd_u32(len)] = (uint8_t)rnd_u32(256);
      break;
    case 2: /* interesting token */
      out[rnd_u32(len)] = tokens[rnd_u32(sizeof(tokens))];
      break;
    case 3: /* arith +/- */
      out[rnd_u32(len)] += (uint8_t)(1 + rnd_u32(35)) * (rnd_u32(2) ? 1 : -1);
      break;
    case 4: /* truncate or shrink */
      if (len > 4)
        len = 1 + rnd_u32(len - 1);
      break;
    case 5: /* grow / duplicate chunk up to 18432 */
      if (len < MAX_INPUT_LEN) {
        uint32_t extra = 1 + rnd_u32(mode >= 4 ? 1024 : 256);
        if (len + extra > MAX_INPUT_LEN)
          extra = MAX_INPUT_LEN - len;
        uint32_t src = rnd_u32(len);
        uint32_t avail = len - src;
        uint32_t cp = extra < avail ? extra : avail;
        memmove(out + len, out + src, cp);
        if (extra > cp)
          memset(out + len + cp, tokens[rnd_u32(sizeof(tokens))], extra - cp);
        len += extra;
      }
      break;
    case 6: /* QUIC VarInt boundary splice */
      if (len >= 4) {
        uint32_t p = rnd_u32(len - 3);
        uint32_t vmode = rnd_u32(4);
        if (vmode == 0) {
          out[p] = 0x40;
          out[p + 1] = (uint8_t)rnd_u32(256);
        } else if (vmode == 1) {
          out[p] = 0x80;
          out[p + 1] = 0x00;
          out[p + 2] = 0x40;
          out[p + 3] = 0x00;
        } else if (vmode == 2) {
          out[p] = 0xff;
          out[p + 1] = 0xff;
        } else {
          out[p] = (uint8_t)(0x40 | rnd_u32(64));
        }
      }
      break;
    case 7: /* splice with another corpus entry for same mode */
      if (corpus_count > 1) {
        const corpus_entry_t *other = &corpus[rnd_u32(corpus_count)];
        if (other->mode == mode && other->len > 1 && len > 1) {
          uint32_t cut1 = rnd_u32(len);
          uint32_t cut2 = rnd_u32(other->len);
          uint32_t tail = other->len - cut2;
          if (cut1 + tail > MAX_INPUT_LEN)
            tail = MAX_INPUT_LEN - cut1;
          memcpy(out + cut1, other->data + cut2, tail);
          len = cut1 + tail;
        }
      }
      break;
    default: /* insert random bytes */
      if (len + 8 < MAX_INPUT_LEN) {
        uint32_t pos = rnd_u32(len);
        uint32_t ins = 1 + rnd_u32(7);
        memmove(out + pos + ins, out + pos, len - pos);
        for (uint32_t j = 0; j < ins; j++)
          out[pos + j] = (uint8_t)rnd_u32(256);
        len += ins;
      }
      break;
    }
  }
  return len;
}

int sparquic_parser_fuzz_run(int seconds_arg, const char *crash_dir) {
  double seconds = (seconds_arg > 0) ? (double)seconds_arg : 20.0;
  g_crash_dir = (crash_dir && crash_dir[0]) ? crash_dir : NULL;

  if (g_crash_dir)
    mkdir(g_crash_dir, 0755);

  install_crash_handlers();
  seed_corpus();

  struct timespec t0, now;
  clock_gettime(CLOCK_MONOTONIC, &t0);

  uint8_t *mut = (uint8_t *)malloc(MAX_INPUT_LEN);
  if (!mut)
    abort();

  uint64_t iter = 0;
  while (1) {
    if ((iter & 0xFFu) == 0) {
      clock_gettime(CLOCK_MONOTONIC, &now);
      double elapsed =
          (double)(now.tv_sec - t0.tv_sec) +
          (double)(now.tv_nsec - t0.tv_nsec) * 1e-9;
      if (elapsed >= seconds)
        break;
    }
    const corpus_entry_t *base = &corpus[rnd_u32(corpus_count)];
    uint32_t mlen = mutate_buf(base->mode, base, mut);
    if (run_one(base->mode, mut, mlen) && corpus_count < MAX_CORPUS) {
      corpus_entry_t *e = &corpus[corpus_count++];
      e->mode = base->mode;
      e->len = mlen;
      e->data = (uint8_t *)malloc(mlen);
      if (e->data) {
        memcpy(e->data, mut, mlen);
        mode_corpus[base->mode]++;
      } else {
        corpus_count--;
      }
    }
    iter++;
  }

  clock_gettime(CLOCK_MONOTONIC, &now);
  double elapsed = (double)(now.tv_sec - t0.tv_sec) +
                   (double)(now.tv_nsec - t0.tv_nsec) * 1e-9;
  if (elapsed <= 0.0)
    elapsed = 1e-6;

  printf("PARSER_FUZZ_SUMMARY execs=%llu elapsed=%.2fs rate=%.0f/s edges=%u corpus=%u crashes=0\n",
         (unsigned long long)iter, elapsed, (double)iter / elapsed,
         total_edges, corpus_count);
  for (int m = 0; m < NUM_MODES; m++) {
    printf("  mode=%d execs=%llu corpus=%u\n", m,
           (unsigned long long)mode_execs[m], mode_corpus[m]);
  }
  fflush(stdout);

  free(mut);
  for (uint32_t i = 0; i < corpus_count; i++)
    free(corpus[i].data);
  return 0;
}
