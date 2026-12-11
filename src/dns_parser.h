/*
 * dns_parser.h - Pure C17 DNS wire parsing + reply forgery. No Arduino / esp_*.
 *
 * Constraints honoured (see README):
 *   - 12-byte header, QDCOUNT == 1, opcode == 0
 *   - reject compression pointers (length byte & 0xC0) in the question
 *   - QNAME lowercased, trailing dot stripped, stored *without* length bytes
 *   - EDNS0/OPT tolerated: we only parse the question; extra records pass
 * through untouched on forward and are simply dropped when forging a reply.
 */
#ifndef ESPHOLE_DNS_PARSER_H
#define ESPHOLE_DNS_PARSER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DNS_HDR_LEN 12
#define DNS_MAX_QNAME 256 /* max wire name including length bytes */

/* DNS record types we care about. */
#define DNS_TYPE_A 1
#define DNS_TYPE_AAAA 28
#define DNS_TYPE_HTTPS 65

/* Result codes from dns_parse_query(). */
typedef enum {
  DNS_PARSE_OK = 0,
  DNS_PARSE_TRUNCATED = -1,   /* shorter than header or question runs off end */
  DNS_PARSE_BAD_QDCOUNT = -2, /* QDCOUNT != 1 */
  DNS_PARSE_BAD_OPCODE = -3,  /* opcode != 0 (QUERY) */
  DNS_PARSE_COMPRESSION = -4, /* compression pointer inside the question */
  DNS_PARSE_BAD_NAME = -5,    /* malformed QNAME (bad label len / overrun) */
} dns_parse_result;

/* Parsed query view. `qname` is a NUL-terminated, lowercase, dot-joined name.
 */
typedef struct {
  uint16_t id;
  uint16_t flags;
  uint16_t qtype;
  uint16_t qclass;
  uint8_t qname[DNS_MAX_QNAME]; /* lowercase, no trailing dot */
  size_t qname_len;
  size_t q_end; /* offset just past the question (qtype+qclass) */
} dns_query;

/* Parse an incoming query. Returns DNS_PARSE_OK or a negative dns_parse_result.
 */
int dns_parse_query(const uint8_t *buf, size_t len, dns_query *q);

/* True if the parsed name is exactly "use-application-dns.net" (Firefox DoH
 * off). */
int dns_is_doh_canary(const dns_query *q);

/* Which sink reply kind applies to a blocked name of this qtype. */
typedef enum {
  DNS_SINK_A = 0,  /* answer A 0.0.0.0 */
  DNS_SINK_AAAA,   /* answer AAAA :: */
  DNS_SINK_NODATA, /* NOERROR, ANCOUNT=0 (all other types incl. HTTPS/65) */
} dns_sink_kind;

dns_sink_kind dns_sink_for_type(uint16_t qtype);

/*
 * Forge a reply for a blocked (or NXDOMAIN) query, copying header+question from
 * `req` and appending an answer as appropriate. Writes <= outcap bytes into
 * out. `rcode` is OR-ed into the low nibble of flags (e.g. 0 NOERROR, 3
 * NXDOMAIN). Returns number of bytes written, or 0 on failure.
 */
size_t dns_forge_reply(const uint8_t *req, size_t reqlen, const dns_query *q,
                       dns_sink_kind kind, uint8_t rcode, uint8_t *out,
                       size_t outcap, uint32_t ttl);

/* Rewrite the transaction ID (first 2 bytes) of a query/reply in place. */
void dns_set_id(uint8_t *buf, size_t len, uint16_t id);
uint16_t dns_get_id(const uint8_t *buf, size_t len);

/*
 * Scan the answer section of a reply for the smallest TTL across its records
 * (the cacheable lifetime). Compressed names in answers are skipped safely.
 * Returns the minimum TTL in seconds, or `fallback` if none can be determined.
 * Never returns 0 (a 0 would mean "do not cache"); callers apply their floor.
 */
uint32_t dns_min_ttl(const uint8_t *buf, size_t len, uint32_t fallback);

#ifdef __cplusplus
}
#endif

#endif /* ESPHOLE_DNS_PARSER_H */
