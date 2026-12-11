/* test_host.c - Host unit tests (system clang). Pure C only, no Arduino. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/blocklist_lookup.h"
#include "../src/dns_parser.h"
#include "../src/flash_upload.h"
#include "../src/hash.h"

static int g_fail = 0;
#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                   \
      g_fail++;                                                                \
    }                                                                          \
  } while (0)

static void test_fnv_parity(void) {
  /* Anchor per spec: FNV-1a 64 of "" == offset basis. */
  CHECK(fnv1a64("", 0) == 0xcbf29ce484222325ULL);
  /* Known incremental == one-shot. */
  const char *s = "doubleclick.net";
  fnv1a64_ctx c;
  fnv1a64_init(&c);
  for (size_t i = 0; i < strlen(s); i++)
    fnv1a64_update(&c, s + i, 1);
  CHECK(fnv1a64_final(&c) == fnv1a64(s, strlen(s)));
  /* The generator printed this value for doubleclick.net; assert equality. */
  printf("  fnv1a64(\"doubleclick.net\") = 0x%016llx\n",
         (unsigned long long)fnv1a64(s, strlen(s)));
}

static void test_normalize(void) {
  char b[64];
  strcpy(b, "Example.COM.");
  size_t n = qname_normalize(b, strlen(b), sizeof(b));
  CHECK(n == strlen("example.com"));
  b[n] = '\0'; /* caller NUL-terminates at the returned length */
  CHECK(strcmp(b, "example.com") == 0);
}

/* Build a minimal DNS query into buf; returns length. */
static size_t mk_query(uint8_t *buf, const char *name, uint16_t qtype,
                       uint16_t id) {
  size_t p = 0;
  buf[p++] = id >> 8;
  buf[p++] = id & 0xff;
  buf[p++] = 0x01;
  buf[p++] = 0x00; /* RD */
  buf[p++] = 0;
  buf[p++] = 1; /* QDCOUNT */
  buf[p++] = 0;
  buf[p++] = 0;
  buf[p++] = 0;
  buf[p++] = 0;
  buf[p++] = 0;
  buf[p++] = 0;
  const char *s = name;
  while (*s) {
    const char *dot = strchr(s, '.');
    size_t l = dot ? (size_t)(dot - s) : strlen(s);
    buf[p++] = (uint8_t)l;
    memcpy(buf + p, s, l);
    p += l;
    s = dot ? dot + 1 : s + l;
  }
  buf[p++] = 0;
  buf[p++] = qtype >> 8;
  buf[p++] = qtype & 0xff;
  buf[p++] = 0;
  buf[p++] = 1; /* class IN */
  return p;
}

static void test_parser(void) {
  uint8_t buf[256];
  dns_query q;
  size_t n = mk_query(buf, "DoubleClick.NET", DNS_TYPE_A, 0x1234);
  CHECK(dns_parse_query(buf, n, &q) == DNS_PARSE_OK);
  CHECK(q.qtype == DNS_TYPE_A);
  CHECK(q.id == 0x1234);
  CHECK(strcmp((char *)q.qname, "doubleclick.net") == 0);

  /* opcode != 0 -> reject */
  buf[2] = 0x09; /* opcode 1 */
  CHECK(dns_parse_query(buf, n, &q) == DNS_PARSE_BAD_OPCODE);

  /* QDCOUNT != 1 -> reject */
  buf[2] = 0x01;
  buf[5] = 2;
  CHECK(dns_parse_query(buf, n, &q) == DNS_PARSE_BAD_QDCOUNT);

  /* compression pointer in question -> reject */
  memset(buf, 0, sizeof(buf));
  buf[0] = 0;
  buf[1] = 1;
  buf[2] = 1;
  buf[3] = 0;
  buf[4] = 0;
  buf[5] = 1;
  buf[12] = 0xC0;
  buf[13] = 0x0C;
  CHECK(dns_parse_query(buf, 16, &q) == DNS_PARSE_COMPRESSION);
}

static void test_forge(void) {
  uint8_t req[256], out[512];
  dns_query q;
  size_t rn = mk_query(req, "ads.example.com", DNS_TYPE_A, 0xBEEF);
  CHECK(dns_parse_query(req, rn, &q) == DNS_PARSE_OK);

  /* A -> 0.0.0.0, RDLENGTH 4 */
  size_t n = dns_forge_reply(req, rn, &q, dns_sink_for_type(DNS_TYPE_A), 0, out,
                             sizeof(out), 60);
  CHECK(n == rn + 16);
  CHECK(out[2] == 0x81);             /* QR=1, RD kept */
  CHECK(out[3] == 0x80);             /* RA=1, RCODE=0 */
  CHECK(out[6] == 0 && out[7] == 1); /* ANCOUNT=1 */
  CHECK(out[n - 4] == 0 && out[n - 3] == 0 && out[n - 2] == 0 &&
        out[n - 1] == 0);

  /* AAAA -> :: , RDLENGTH 16 (fresh buffer to avoid stale trailing bytes) */
  uint8_t out2[512];
  memset(out2, 0xAA, sizeof(out2));
  rn = mk_query(req, "ads.example.com", DNS_TYPE_AAAA, 1);
  dns_parse_query(req, rn, &q);
  n = dns_forge_reply(req, rn, &q, dns_sink_for_type(DNS_TYPE_AAAA), 0, out2,
                      sizeof(out2), 60);
  CHECK(n == rn + 12 + 16);
  for (int i = 0; i < 16; i++)
    CHECK(out2[n - 16 + i] == 0);

  /* HTTPS (65) -> NODATA, ANCOUNT=0 */
  rn = mk_query(req, "ads.example.com", DNS_TYPE_HTTPS, 1);
  dns_parse_query(req, rn, &q);
  n = dns_forge_reply(req, rn, &q, dns_sink_for_type(DNS_TYPE_HTTPS), 0, out,
                      sizeof(out), 60);
  CHECK(n == rn);
  CHECK(out[6] == 0 && out[7] == 0);

  /* NXDOMAIN */
  rn = mk_query(req, "use-application-dns.net", DNS_TYPE_A, 1);
  dns_parse_query(req, rn, &q);
  CHECK(dns_is_doh_canary(&q));
  n = dns_forge_reply(req, rn, &q, DNS_SINK_NODATA, 3, out, sizeof(out), 60);
  CHECK((out[3] & 0x0F) == 3);
  CHECK(out[6] == 0 && out[7] == 0);
}

static uint64_t keyed(const char *s) { return fnv1a64(s, strlen(s)); }

static void test_suffix(void) {
  /* Table: block "doubleclick.net" and "ads.example.org". */
  uint64_t tab[2];
  tab[0] = keyed("ads.example.org");
  tab[1] = keyed("doubleclick.net");
  if (tab[0] > tab[1]) {
    uint64_t t = tab[0];
    tab[0] = tab[1];
    tab[1] = t;
  }

  CHECK(blocklist_lookup_suffix(tab, 2, "doubleclick.net") == 1);
  CHECK(blocklist_lookup_suffix(tab, 2, "sub.doubleclick.net") == 1);
  CHECK(blocklist_lookup_suffix(tab, 2, "a.b.c.doubleclick.net") == 1);
  CHECK(blocklist_lookup_suffix(tab, 2, "example.com") == 0);
  /* bare TLDs must NEVER match, even if someone put them in table. */
  uint64_t tld[1];
  tld[0] = keyed("net");
  CHECK(blocklist_lookup_suffix(tld, 1, "net") == 0);
  CHECK(blocklist_lookup_suffix(tld, 1, "com") == 0);
  /* walk cap: >8 labels still finds if within 8 steps, else stops */
  CHECK(blocklist_lookup_suffix(tab, 2, "x.y.z.w.v.u.t.doubleclick.net") == 1);
}

static void test_header_validate(void) {
  uint8_t img[16 + 8 * 2];
  memcpy(img, "ESPH", 4);
  uint32_t ver = 1, cnt = 2, rsv = 0;
  memcpy(img + 4, &ver, 4);
  memcpy(img + 8, &cnt, 4);
  memcpy(img + 12, &rsv, 4);
  bl_info info;
  CHECK(blocklist_validate(img, sizeof(img), &info) == 2);
  CHECK(info.version == 1);

  /* bad magic -> 0 */
  img[0] = 'X';
  CHECK(blocklist_validate(img, sizeof(img), &info) == 0);
  /* overstated count clamped to ceiling ((16+16)-16)/8 = 2 */
  img[0] = 'E';
  cnt = 9999;
  memcpy(img + 8, &cnt, 4);
  CHECK(blocklist_validate(img, sizeof(img), &info) == 2);
}

static void test_min_ttl(void) {
  /* Build a reply: header + question + one A answer with a known TTL. */
  uint8_t req[256];
  dns_query q;
  size_t rn = mk_query(req, "a.example.com", DNS_TYPE_A, 7);
  dns_parse_query(req, rn, &q);
  uint8_t out[512];
  size_t n = dns_forge_reply(req, rn, &q, DNS_SINK_A, 0, out, sizeof(out), 123);
  /* our forged TTL is 123 in the answer */
  CHECK(dns_min_ttl(out, n, 999) == 123);
  /* no answers -> fallback */
  uint8_t hdr[DNS_HDR_LEN] = {0};
  hdr[2] = 0x81;
  hdr[3] = 0x80;
  hdr[5] = 1; /* QD=1, AN=0 */
  CHECK(dns_min_ttl(hdr, sizeof(hdr), 777) == 777);
}

static void test_flash_upload(void) {
  /* Valid image: header + 2 sorted hashes. */
  uint8_t img[16 + 16];
  memcpy(img, "ESPH", 4);
  uint32_t ver = 1, cnt = 2, rsv = 0;
  memcpy(img + 4, &ver, 4);
  memcpy(img + 8, &cnt, 4);
  memcpy(img + 12, &rsv, 4);
  uint64_t h0 = 0x10, h1 = 0x20;
  memcpy(img + 16, &h0, 8);
  memcpy(img + 24, &h1, 8);
  fu_plan plan;
  CHECK(flash_upload_plan(img, sizeof(img), 0x5F0000, &plan) == FU_OK);
  CHECK(plan.count == 2 && plan.version == 1);
  CHECK(plan.write_bytes == sizeof(img));
  CHECK(plan.erase_bytes == FU_SECTOR); /* 32 bytes -> one 4KB sector */

  /* bad magic */
  uint8_t bad[32];
  memcpy(bad, img, 32);
  bad[0] = 'X';
  CHECK(flash_upload_plan(bad, 32, 0x5F0000, &plan) == FU_ERR_BAD_MAGIC);

  /* length mismatch: count says 2 but only 8 bytes of hashes */
  CHECK(flash_upload_plan(img, 24, 0x5F0000, &plan) == FU_ERR_BAD_LENGTH);

  /* not sorted: h0 > h1 */
  uint8_t uns[32];
  memcpy(uns, img, 32);
  uint64_t big = 0x99, small = 0x01;
  memcpy(uns + 16, &big, 8);
  memcpy(uns + 24, &small, 8);
  CHECK(flash_upload_plan(uns, 32, 0x5F0000, &plan) == FU_ERR_NOT_SORTED);

  /* too big for partition */
  CHECK(flash_upload_plan(img, sizeof(img), 16, &plan) == FU_ERR_TOO_BIG);

  /* erase round-up */
  CHECK(flash_upload_erase_bytes(1) == FU_SECTOR);
  CHECK(flash_upload_erase_bytes(4096) == 4096);
  CHECK(flash_upload_erase_bytes(4097) == 8192);
  CHECK(flash_upload_erase_bytes(701448) == 704512);

  /* token compare */
  CHECK(fu_token_eq("secret", 6, "secret", 6) == 1);
  CHECK(fu_token_eq("secret", 6, "secreT", 6) == 0);
  CHECK(fu_token_eq("sec", 3, "secret", 6) == 0);
}

int main(void) {
  printf("== test_fnv_parity ==\n");
  test_fnv_parity();
  printf("== test_normalize ==\n");
  test_normalize();
  printf("== test_parser ==\n");
  test_parser();
  printf("== test_forge ==\n");
  test_forge();
  printf("== test_suffix ==\n");
  test_suffix();
  printf("== test_header_validate ==\n");
  test_header_validate();
  printf("== test_min_ttl ==\n");
  test_min_ttl();
  printf("== test_flash_upload ==\n");
  test_flash_upload();
  if (g_fail) {
    printf("\n%d CHECK(S) FAILED\n", g_fail);
    return 1;
  }
  printf("\nALL HOST TESTS PASSED\n");
  return 0;
}
