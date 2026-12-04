/* Coverage-guided ASan + UBSan fuzzer targeting C FFI parsers in quic_native.c
 * (X.509 certificate chains, PEM/DER loaders, hostname/mTLS verification,
 * static www path reader under traversal attacks, and 0-RTT replay filter).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

/* Declarations matching src/c/quic_native.c */
int quic_hw_verify_client_mtls(const uint8_t *ca_der, int ca_len,
                               const uint8_t *cli_cert_der, int cli_cert_len,
                               uint16_t sig_alg, const uint8_t *cv_msg,
                               int cv_msg_len, const uint8_t *sig_bytes,
                               int sig_len);
int quic_hw_verify_server_cert_and_sig(const uint8_t *ca_der, int ca_len,
                                       const uint8_t *srv_cert_der,
                                       int srv_cert_len,
                                       const char *expected_host, int host_len,
                                       uint16_t sig_alg, const uint8_t *cv_msg,
                                       int cv_msg_len, const uint8_t *sig_bytes,
                                       int sig_len);
int quic_validate_server_cert_key_pair(const uint8_t *cert_der, int cert_len,
                                       int key_kind, const uint8_t *seed32,
                                       const uint8_t *rsa_der, int rsa_len);
int quic_load_cert_file(const char *path, uint8_t *out_buf, int max_len,
                        int *out_len);
int quic_load_key_file(const char *path, uint8_t *out_seed32);
int quic_load_any_key_file(const char *path, uint8_t *out_seed32,
                           uint8_t *out_rsa_der, int max_rsa_len,
                           int *out_rsa_len, int *out_kind);
int quic_replay_check_and_record(const uint8_t *tag16, uint64_t issued_ms,
                                 uint64_t now_ms, uint64_t max_age_ms);
int quic_read_www_file(const char *www_root, const uint8_t *rel_path,
                       int path_len, uint64_t offset, uint8_t *out_buf,
                       int max_len, int *out_read, uint64_t *out_total);

#define MAP_SIZE (1u << 16)
#define MAX_LEN 8192
#define MAX_CORPUS 1024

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
  if (run_cov[idx] < 255)
    run_cov[idx]++;
  prev_loc = cur >> 1;
}

typedef struct {
  int mode;
  uint32_t len;
  uint8_t *data;
} c_corpus_t;

static c_corpus_t corpus[MAX_CORPUS];
static uint32_t corpus_count = 0;
static uint64_t rng_state = 0xcafebabe12349876ULL;
static uint8_t g_real_cert_der[4096];
static int g_real_cert_len = 0;
static char g_tmp_dir[256];
static char g_www_dir[256];

static uint64_t xorshift64(void) {
  uint64_t x = rng_state;
  x ^= x << 13;
  x ^= x >> 7;
  x ^= x << 17;
  rng_state = x;
  return x;
}

static uint32_t rnd_u32(uint32_t b) { return b ? (uint32_t)(xorshift64() % b) : 0u; }

static void dispatch_c_ffi(int mode, const uint8_t *d, uint32_t n) {
  if (n == 0)
    return;
  if (mode == 0) {
    /* Fuzz X.509 mTLS + server cert + keypair validator with mixed real/mutated DER */
    static const uint16_t sig_algs[] = {0x0403, 0x0804, 0x0807, 0x0401, 0xffff};
    uint16_t sa = sig_algs[d[0] % 5];
    uint32_t split = n > 2 ? (1 + (d[1 % n] % (n - 1))) : n;
    const uint8_t *ca = (g_real_cert_len > 0 && (d[0] & 0x10)) ? g_real_cert_der : d;
    int ca_len = (g_real_cert_len > 0 && (d[0] & 0x10)) ? g_real_cert_len : (int)split;
    uint8_t seed[32];
    memset(seed, d[0], sizeof(seed));
    if (n >= 32)
      memcpy(seed, d, 32);

    (void)quic_hw_verify_client_mtls(ca, ca_len, d, (int)n, sa, d, (int)split,
                                     d + split, (int)(n - split));
    (void)quic_hw_verify_server_cert_and_sig(
        ca, ca_len, d, (int)n, (const char *)d,
        (int)(n > 64 ? 64 : n), sa, d, (int)split, d + split, (int)(n - split));
    (void)quic_validate_server_cert_key_pair(
        d, (int)n, (int)(1 + (d[0] % 3)), seed, d, (int)n);
  } else if (mode == 1) {
    /* Fuzz PEM / DER file loaders via scratch file */
    char fpath[320];
    snprintf(fpath, sizeof(fpath), "%s/fuzz_input.pem", g_tmp_dir);
    FILE *f = fopen(fpath, "wb");
    if (f) {
      fwrite(d, 1, n, f);
      fclose(f);
      uint8_t cert_out[4096];
      uint8_t seed32[32];
      uint8_t pkcs8[4096];
      int out_len = 0, key_kind = 0, pk_len = 0;
      (void)quic_load_cert_file(fpath, cert_out, (int)sizeof(cert_out), &out_len);
      (void)quic_load_key_file(fpath, seed32);
      (void)quic_load_any_key_file(fpath, seed32, pkcs8, (int)sizeof(pkcs8),
                                   &pk_len, &key_kind);
    }
  } else if (mode == 2) {
    /* Fuzz quic_read_www_file lexical + openat + O_NOFOLLOW traversal defenses */
    uint8_t out[1024];
    int out_read = 0;
    uint64_t out_total = 0;
    uint64_t off = (n >= 2) ? (uint64_t)((d[0] << 8) | d[1]) : 0;
    (void)quic_read_www_file(g_www_dir, d, (int)(n > 300 ? 300 : n), off, out,
                             (int)sizeof(out), &out_read, &out_total);
    /* Must also survive normal valid path hits cleanly */
    static const uint8_t okp[] = "index.html";
    (void)quic_read_www_file(g_www_dir, okp, (int)sizeof(okp) - 1, off, out,
                             (int)sizeof(out), &out_read, &out_total);
  } else {
    /* Fuzz 0-RTT anti-replay table boundaries & time wraparound */
    uint8_t tag[16];
    memset(tag, 0x5a, sizeof(tag));
    if (n >= 16)
      memcpy(tag, d, 16);
    uint64_t issued = 0, now = 0;
    for (uint32_t i = 0; i < 8 && i < n; i++)
      issued = (issued << 8) | d[i];
    for (uint32_t i = 8; i < 16 && i < n; i++)
      now = (now << 8) | d[i];
    (void)quic_replay_check_and_record(tag, issued, now, 10000ULL);
  }
}

static void run_c_one(int mode, const uint8_t *d, uint32_t n) {
  memset(run_cov, 0, sizeof(run_cov));
  prev_loc = (uint32_t)(mode * 4099u) & (MAP_SIZE - 1u);
  dispatch_c_ffi(mode, d, n);
  int new_cov = 0;
  for (uint32_t i = 0; i < MAP_SIZE; i++) {
    uint8_t v = run_cov[i];
    if (v != 0) {
      uint8_t b = (v == 1) ? 1 : (v == 2) ? 2 : (v <= 8) ? 4 : 8;
      if ((global_cov[i] & b) == 0) {
        if (global_cov[i] == 0)
          total_edges++;
        global_cov[i] |= b;
        new_cov = 1;
      }
    }
  }
  if (new_cov && corpus_count < MAX_CORPUS) {
    c_corpus_t *e = &corpus[corpus_count++];
    e->mode = mode;
    e->len = n;
    e->data = (uint8_t *)malloc(n);
    if (e->data)
      memcpy(e->data, d, n);
  }
}

int main(int argc, char **argv) {
  double seconds = 15.0;
  const char *cert_path = NULL;
  const char *key_path = NULL;
  if (argc >= 2)
    seconds = atof(argv[1]);
  if (argc >= 3)
    cert_path = argv[2];
  if (argc >= 4)
    key_path = argv[3];

  snprintf(g_tmp_dir, sizeof(g_tmp_dir), "/tmp/sparquic_c_fuzz_%d", (int)getpid());
  mkdir(g_tmp_dir, 0755);
  snprintf(g_www_dir, sizeof(g_www_dir), "%s/www", g_tmp_dir);
  mkdir(g_www_dir, 0755);
  {
    char idx[320];
    snprintf(idx, sizeof(idx), "%s/index.html", g_www_dir);
    FILE *wf = fopen(idx, "wb");
    if (wf) {
      fwrite("<h1>Sparquic OK</h1>\n", 1, 21, wf);
      fclose(wf);
    }
  }

  if (cert_path) {
    int out_l = 0;
    if (quic_load_cert_file(cert_path, g_real_cert_der,
                            (int)sizeof(g_real_cert_der), &out_l) == 0 &&
        out_l > 0) {
      g_real_cert_len = out_l;
      run_c_one(0, g_real_cert_der, (uint32_t)out_l);
    }
  }
  if (key_path) {
    FILE *kf = fopen(key_path, "rb");
    if (kf) {
      uint8_t kbuf[MAX_LEN];
      size_t kn = fread(kbuf, 1, sizeof(kbuf), kf);
      fclose(kf);
      if (kn > 0)
        run_c_one(1, kbuf, (uint32_t)kn);
    }
  }

  /* Seed DER / PEM / traversal / replay inputs */
  static const uint8_t der_seed[] = {0x30, 0x82, 0x01, 0x00, 0x30, 0x05, 0x06,
                                     0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
  static const uint8_t pem_seed[] =
      "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
  static const uint8_t trav_seed[] = "../etc/passwd";
  static const uint8_t rpl_seed[] = {1, 2, 3, 4, 5, 6, 7, 8,
                                     9, 10, 11, 12, 13, 14, 15, 16};
  run_c_one(0, der_seed, sizeof(der_seed));
  run_c_one(1, pem_seed, sizeof(pem_seed) - 1);
  run_c_one(2, trav_seed, sizeof(trav_seed) - 1);
  run_c_one(3, rpl_seed, sizeof(rpl_seed));

  uint8_t *mut = (uint8_t *)malloc(MAX_LEN);
  if (!mut)
    abort();

  struct timespec t0, now;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  uint64_t iter = 0;

  while (1) {
    if ((iter & 0x7Fu) == 0) {
      clock_gettime(CLOCK_MONOTONIC, &now);
      double el = (double)(now.tv_sec - t0.tv_sec) +
                  (double)(now.tv_nsec - t0.tv_nsec) * 1e-9;
      if (el >= seconds)
        break;
    }
    const c_corpus_t *b = &corpus[rnd_u32(corpus_count)];
    uint32_t n = b->len > MAX_LEN ? MAX_LEN : b->len;
    memcpy(mut, b->data, n);
    uint32_t ops = 1 + rnd_u32(5);
    for (uint32_t k = 0; k < ops; k++) {
      uint32_t kind = rnd_u32(4);
      if (kind == 0 && n > 0)
        mut[rnd_u32(n)] ^= (uint8_t)(1u << rnd_u32(8));
      else if (kind == 1 && n > 0)
        mut[rnd_u32(n)] = (uint8_t)rnd_u32(256);
      else if (kind == 2 && n > 2)
        n = 1 + rnd_u32(n - 1);
      else if (n < MAX_LEN - 16) {
        uint32_t add = 1 + rnd_u32(16);
        for (uint32_t j = 0; j < add; j++)
          mut[n + j] = (uint8_t)rnd_u32(256);
        n += add;
      }
    }
    run_c_one(b->mode, mut, n);
    iter++;
  }

  clock_gettime(CLOCK_MONOTONIC, &now);
  double elapsed = (double)(now.tv_sec - t0.tv_sec) +
                   (double)(now.tv_nsec - t0.tv_nsec) * 1e-9;
  if (elapsed <= 0.0)
    elapsed = 1e-6;

  printf("C_FFI_ASAN_UBSAN_SUMMARY execs=%llu elapsed=%.2fs rate=%.0f/s edges=%u corpus=%u\n",
         (unsigned long long)iter, elapsed, (double)iter / elapsed,
         total_edges, corpus_count);
  fflush(stdout);

  free(mut);
  for (uint32_t i = 0; i < corpus_count; i++)
    free(corpus[i].data);
  return 0;
}
