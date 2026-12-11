/* dns_parser.c - Pure C17 DNS wire parser + reply forgery. */
#include "dns_parser.h"

#include <string.h>

static uint16_t rd16(const uint8_t *p) {
  return (uint16_t)((p[0] << 8) | p[1]);
}

static void wr16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v & 0xff);
}

int dns_parse_query(const uint8_t *buf, size_t len, dns_query *q) {
  if (!buf || !q)
    return DNS_PARSE_TRUNCATED;
  if (len < DNS_HDR_LEN)
    return DNS_PARSE_TRUNCATED;

  uint16_t id = rd16(buf);
  uint16_t flags = rd16(buf + 2);
  uint16_t qdcount = rd16(buf + 4);

  /* opcode is bits 11-14 of flags */
  uint8_t opcode = (uint8_t)((flags >> 11) & 0x0F);
  if (opcode != 0)
    return DNS_PARSE_BAD_OPCODE;
  if (qdcount != 1)
    return DNS_PARSE_BAD_QDCOUNT;

  q->id = id;
  q->flags = flags;

  size_t pos = DNS_HDR_LEN;
  size_t name_len = 0;
  size_t label_total = 0;

  /* Walk labels. Reject any byte with top two bits set (compression pointer
   * 0xC0, extended label 0x40, reserved 0x80) inside the question. */
  for (;;) {
    if (pos >= len)
      return DNS_PARSE_TRUNCATED;
    uint8_t l = buf[pos++];
    if (l & 0xC0)
      return DNS_PARSE_COMPRESSION;
    if (l == 0)
      break; /* root / end of name */
    if (l > 63)
      return DNS_PARSE_BAD_NAME;
    if (pos + l > len)
      return DNS_PARSE_TRUNCATED;
    if (label_total + l + 1 >= DNS_MAX_QNAME)
      return DNS_PARSE_BAD_NAME;

    /* append dot between labels */
    if (name_len != 0)
      q->qname[name_len++] = '.';
    for (uint8_t i = 0; i < l; i++) {
      uint8_t c = buf[pos + i];
      if (c >= 'A' && c <= 'Z')
        c = (uint8_t)(c - 'A' + 'a');
      q->qname[name_len++] = (char)c;
    }
    label_total += (size_t)l + 1;
    pos += l;
  }
  q->qname[name_len] = '\0';
  q->qname_len = name_len;

  /* QTYPE + QCLASS */
  if (pos + 4 > len)
    return DNS_PARSE_TRUNCATED;
  q->qtype = rd16(buf + pos);
  q->qclass = rd16(buf + pos + 2);
  pos += 4;
  q->q_end = pos;

  if (name_len == 0)
    return DNS_PARSE_BAD_NAME;
  return DNS_PARSE_OK;
}

int dns_is_doh_canary(const dns_query *q) {
  static const char canary[] = "use-application-dns.net";
  size_t clen = sizeof(canary) - 1;
  if (!q || q->qname_len != clen)
    return 0;
  return memcmp(q->qname, canary, clen) == 0;
}

dns_sink_kind dns_sink_for_type(uint16_t qtype) {
  if (qtype == DNS_TYPE_A)
    return DNS_SINK_A;
  if (qtype == DNS_TYPE_AAAA)
    return DNS_SINK_AAAA;
  return DNS_SINK_NODATA;
}

/* Build header+question reply. Returns bytes written or 0. */
static size_t forge_base(const uint8_t *req, size_t reqlen, const dns_query *q,
                         uint8_t rcode, uint16_t ancount, uint16_t nscount,
                         uint16_t arcount, uint8_t *out, size_t outcap) {
  size_t qlen = q->q_end;
  if (qlen > reqlen)
    return 0;
  if (qlen + 16 + 16 > outcap)
    return 0;

  /* copy header + question verbatim */
  memcpy(out, req, qlen);

  /* QR=1, keep RD (bit0 of flags low byte); opcode kept; set RCODE */
  out[2] = (uint8_t)(0x80 | (req[2] & 0x01));
  out[3] = (uint8_t)(0x80 | (rcode & 0x0F)); /* RA=1, RCODE */
  wr16(out + 4, 1);                          /* QDCOUNT */
  wr16(out + 6, ancount);                    /* ANCOUNT */
  wr16(out + 8, nscount);                    /* NSCOUNT */
  wr16(out + 10, arcount);                   /* ARCOUNT */
  return qlen;
}

size_t dns_forge_reply(const uint8_t *req, size_t reqlen, const dns_query *q,
                       dns_sink_kind kind, uint8_t rcode, uint8_t *out,
                       size_t outcap, uint32_t ttl) {
  if (rcode != 0) {
    /* NXDOMAIN / other: header+question only, ANCOUNT=0 */
    return forge_base(req, reqlen, q, rcode, 0, 0, 0, out, outcap);
  }

  if (kind == DNS_SINK_NODATA) {
    return forge_base(req, reqlen, q, 0, 0, 0, 0, out, outcap);
  }

  size_t base = forge_base(req, reqlen, q, 0, 1, 0, 0, out, outcap);
  if (base == 0)
    return 0;

  uint8_t *p = out + base;
  /* answer: name pointer 0xC00C, type, class IN, TTL, RDLENGTH, RDATA */
  p[0] = 0xC0;
  p[1] = 0x0C;
  if (kind == DNS_SINK_A) {
    wr16(p + 2, DNS_TYPE_A);
    wr16(p + 4, 1); /* class IN */
    wr16(p + 6, (uint16_t)(ttl >> 16));
    wr16(p + 8, (uint16_t)(ttl & 0xffff));
    wr16(p + 10, 4);
    p[12] = 0;
    p[13] = 0;
    p[14] = 0;
    p[15] = 0; /* 0.0.0.0 */
    return base + 16;
  } else { /* AAAA -> :: */
    wr16(p + 2, DNS_TYPE_AAAA);
    wr16(p + 4, 1);
    wr16(p + 6, (uint16_t)(ttl >> 16));
    wr16(p + 8, (uint16_t)(ttl & 0xffff));
    wr16(p + 10, 16);
    memset(p + 12, 0, 16);
    return base + 12 + 16; /* 12-byte answer header + 16-byte RDATA */
  }
}

void dns_set_id(uint8_t *buf, size_t len, uint16_t id) {
  if (buf && len >= 2)
    wr16(buf, id);
}

uint16_t dns_get_id(const uint8_t *buf, size_t len) {
  if (!buf || len < 2)
    return 0;
  return rd16(buf);
}

/* Skip a (possibly compressed) name starting at pos. Returns new pos or 0. */
static size_t skip_name(const uint8_t *buf, size_t len, size_t pos) {
  while (pos < len) {
    uint8_t l = buf[pos];
    if ((l & 0xC0) == 0xC0) {
      /* compression pointer: 2 bytes, name ends here */
      return (pos + 2 <= len) ? pos + 2 : 0;
    }
    if (l == 0)
      return pos + 1;
    if (l & 0xC0)
      return 0; /* reserved/extended label -> bail */
    pos += 1u + l;
  }
  return 0;
}

uint32_t dns_min_ttl(const uint8_t *buf, size_t len, uint32_t fallback) {
  if (!buf || len < DNS_HDR_LEN)
    return fallback;
  uint16_t qd = rd16(buf + 4);
  uint16_t an = rd16(buf + 6);
  if (an == 0)
    return fallback;

  size_t pos = DNS_HDR_LEN;
  for (uint16_t i = 0; i < qd; i++) {
    pos = skip_name(buf, len, pos);
    if (pos == 0 || pos + 4 > len)
      return fallback;
    pos += 4; /* qtype + qclass */
  }

  uint32_t min_ttl = 0xFFFFFFFFu;
  int seen = 0;
  for (uint16_t i = 0; i < an; i++) {
    pos = skip_name(buf, len, pos);
    if (pos == 0 || pos + 10 > len)
      break;
    /* type(2) class(2) ttl(4) rdlen(2) */
    uint32_t ttl = ((uint32_t)buf[pos + 4] << 24) |
                   ((uint32_t)buf[pos + 5] << 16) |
                   ((uint32_t)buf[pos + 6] << 8) | (uint32_t)buf[pos + 7];
    uint16_t rdlen = rd16(buf + pos + 8);
    pos += 10;
    if (pos + rdlen > len)
      break;
    pos += rdlen;
    if (ttl < min_ttl)
      min_ttl = ttl;
    seen = 1;
  }
  if (!seen || min_ttl == 0xFFFFFFFFu)
    return fallback;
  return min_ttl == 0 ? 0 : min_ttl;
}
