#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

#define SRC_IP 0x0a000001U
#define DST_IP 0x0a000002U

void setUp(void) {}
void tearDown(void) {}

/* ------------------------------ builders ------------------------------ */

static void put16(uint8_t *p, unsigned v)
{
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
  put16(p, v >> 16);
  put16(p + 2, v & 0xffffU);
}

/* Ethernet + IPv4 (ihl words, options are NOPs) + payload, with a valid header checksum. */
static size_t build_ip(uint8_t *f, uint8_t proto, unsigned ihl, const uint8_t *payload, size_t plen)
{
  memset(f, 0, 14 + ihl * 4);
  memset(f, 0xaa, 6);
  memset(f + 6, 0xbb, 6);
  put16(f + 12, 0x0800);
  uint8_t *ip = f + 14;
  ip[0] = (uint8_t)(0x40 | ihl);
  put16(ip + 2, (unsigned)(ihl * 4 + plen));
  ip[8] = 64;
  ip[9] = proto;
  put32(ip + 12, SRC_IP);
  put32(ip + 16, DST_IP);
  for (unsigned i = 20; i < ihl * 4; i++)
  {
    ip[i] = 1;
  }
  put16(ip + 10, inet_checksum(ip, ihl * 4));
  memcpy(ip + ihl * 4, payload, plen);
  return 14 + ihl * 4 + plen;
}

/* Re-seal the IPv4 header checksum after a test edits the header. */
static void reseal_ip(uint8_t *f)
{
  uint8_t *ip = f + 14;
  put16(ip + 10, 0);
  put16(ip + 10, inet_checksum(ip, (size_t)(ip[0] & 0x0f) * 4));
}

static size_t build_tcp(uint8_t *f, uint8_t flags, unsigned doff, size_t datalen, unsigned ihl)
{
  uint8_t seg[128];
  memset(seg, 0, sizeof seg);
  put16(seg, 5000);
  put16(seg + 2, 80);
  put32(seg + 4, 1);
  put32(seg + 8, 2);
  seg[12] = (uint8_t)(doff << 4);
  seg[13] = flags;
  put16(seg + 14, 1024);
  size_t seglen = doff * 4 + datalen;
  for (size_t i = doff * 4; i < seglen; i++)
  {
    seg[i] = (uint8_t)i;
  }
  put16(seg + 16, l4_checksum(SRC_IP, DST_IP, 6, seg, seglen));
  return build_ip(f, 6, ihl, seg, seglen);
}

static size_t build_udp(uint8_t *f, size_t datalen, bool with_cksum)
{
  uint8_t seg[64];
  memset(seg, 0, sizeof seg);
  put16(seg, 5000);
  put16(seg + 2, 6000);
  put16(seg + 4, (unsigned)(8 + datalen));
  memcpy(seg + 8, "hello world", datalen > 11 ? 11 : datalen);
  if (with_cksum)
  {
    uint16_t ck = l4_checksum(SRC_IP, DST_IP, 17, seg, 8 + datalen);
    put16(seg + 6, ck);
  }
  return build_ip(f, 17, 5, seg, 8 + datalen);
}

static size_t build_arp(uint8_t *f, unsigned op)
{
  memset(f, 0, 60);
  put16(f + 12, 0x0806);
  uint8_t *a = f + 14;
  put16(a, 1);
  put16(a + 2, 0x0800);
  a[4] = 6;
  a[5] = 4;
  put16(a + 6, op);
  const uint8_t mac[6] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
  memcpy(a + 8, mac, 6);
  put32(a + 14, 0x44550265U);
  put32(a + 24, 0x44550201U);
  return 42;
}

typedef struct
{
  const uint8_t *data;
  size_t len;
  size_t orig;
  uint32_t sec;
  uint32_t usec;
} rec_spec_t;

static size_t put_pcap16(uint8_t *out, bool big, unsigned v)
{
  out[big ? 0 : 1] = (uint8_t)(v >> 8);
  out[big ? 1 : 0] = (uint8_t)v;
  return 2;
}

static size_t put_pcap32(uint8_t *out, bool big, uint32_t v)
{
  for (size_t i = 0; i < 4; i++)
  {
    out[big ? 3 - i : i] = (uint8_t)(v >> (8 * i));
  }
  return 4;
}

static size_t build_pcap(uint8_t *out, bool big, const rec_spec_t *recs, size_t n)
{
  size_t pos = 0;
  pos += put_pcap32(out + pos, big, 0xa1b2c3d4U);
  pos += put_pcap16(out + pos, big, 2);
  pos += put_pcap16(out + pos, big, 4);
  pos += put_pcap32(out + pos, big, 0);
  pos += put_pcap32(out + pos, big, 0);
  pos += put_pcap32(out + pos, big, 65535);
  pos += put_pcap32(out + pos, big, 1);
  for (size_t i = 0; i < n; i++)
  {
    pos += put_pcap32(out + pos, big, recs[i].sec);
    pos += put_pcap32(out + pos, big, recs[i].usec);
    pos += put_pcap32(out + pos, big, (uint32_t)recs[i].len);
    pos += put_pcap32(out + pos, big, (uint32_t)recs[i].orig);
    memcpy(out + pos, recs[i].data, recs[i].len);
    pos += recs[i].len;
  }
  return pos;
}

#define DECODE(frame, cap, orig, expect)                                          \
  do                                                                              \
  {                                                                               \
    char line_[LINE_MAX_LEN];                                                     \
    flow_key_t k_;                                                                \
    (void)decode_frame((frame), (cap), (orig), line_, sizeof line_, &k_);         \
    TEST_ASSERT_EQUAL_STRING((expect), line_);                                    \
  } while (0)

/* ------------------------------ layer 1 ------------------------------ */

static void test_pcap_both_byte_orders(void)
{
  uint8_t frame[60] = {1, 2, 3};
  rec_spec_t recs[2] = {{frame, 60, 60, 100, 7}, {frame, 20, 99, 101, 8}};
  uint8_t file[256];

  for (int big = 0; big < 2; big++)
  {
    size_t n = build_pcap(file, big != 0, recs, 2);
    pcap_reader_t rd;
    pcap_record_t rec;
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&rd, file, n));
    TEST_ASSERT_EQUAL(big != 0, rd.big_endian);
    TEST_ASSERT_EQUAL_UINT32(65535, rd.snaplen);
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&rd, &rec));
    TEST_ASSERT_EQUAL_UINT32(100, rec.ts_sec);
    TEST_ASSERT_EQUAL_UINT32(7, rec.ts_usec);
    TEST_ASSERT_EQUAL_UINT32(60, rec.caplen);
    TEST_ASSERT_EQUAL_UINT32(60, rec.origlen);
    TEST_ASSERT_EQUAL_UINT8(3, rec.data[2]);
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&rd, &rec));
    TEST_ASSERT_EQUAL_UINT32(20, rec.caplen);
    TEST_ASSERT_EQUAL_UINT32(99, rec.origlen);
    TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&rd, &rec));
    TEST_ASSERT_EQUAL_UINT(2, rd.index);
  }
}

static void test_pcap_open_rejects_bad_headers(void)
{
  uint8_t file[64];
  pcap_reader_t rd;
  size_t n = build_pcap(file, false, NULL, 0);
  TEST_ASSERT_EQUAL_UINT(24, n);

  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT, pcap_open(&rd, file, 0));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT, pcap_open(&rd, file, 7));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT, pcap_open(&rd, file, 23));

  uint8_t bad[24];
  memcpy(bad, file, 24);
  bad[0] ^= 0xff;
  TEST_ASSERT_EQUAL(PCAP_ERR_MAGIC, pcap_open(&rd, bad, 24));

  memcpy(bad, file, 24);
  const uint8_t ng[4] = {0x0a, 0x0d, 0x0d, 0x0a};
  memcpy(bad, ng, 4);
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&rd, bad, 24));
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&rd, bad, 4));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT, pcap_open(&rd, bad, 3));

  memcpy(bad, file, 24);
  bad[4] = 3;
  TEST_ASSERT_EQUAL(PCAP_ERR_VERSION, pcap_open(&rd, bad, 24));

  memcpy(bad, file, 24);
  bad[20] = 113;
  TEST_ASSERT_EQUAL(PCAP_ERR_LINKTYPE, pcap_open(&rd, bad, 24));
}

static void test_pcap_truncation_and_bad_records(void)
{
  uint8_t frame[40] = {0};
  rec_spec_t one = {frame, 40, 40, 1, 2};
  uint8_t file[128];
  size_t full = build_pcap(file, false, &one, 1);
  pcap_reader_t rd;
  pcap_record_t rec;

  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&rd, file, 24 + 10));
  TEST_ASSERT_EQUAL(PCAP_ERR_RECHDR, pcap_next(&rd, &rec));

  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&rd, file, full - 1));
  TEST_ASSERT_EQUAL(PCAP_ERR_RECDATA, pcap_next(&rd, &rec));

  rec_spec_t liar = {frame, 40, 39, 1, 2};
  size_t n = build_pcap(file, false, &liar, 1);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&rd, file, n));
  TEST_ASSERT_EQUAL(PCAP_ERR_CAPLEN, pcap_next(&rd, &rec));

  /* a huge caplen and origlen must not wrap any size arithmetic */
  n = build_pcap(file, false, &one, 1);
  memset(file + 24 + 8, 0xff, 8);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&rd, file, n));
  TEST_ASSERT_EQUAL(PCAP_ERR_RECDATA, pcap_next(&rd, &rec));
}

static void test_pcap_strerror(void)
{
  for (int s = PCAP_OK; s <= PCAP_ERR_RECDATA; s++)
  {
    TEST_ASSERT_NOT_NULL(pcap_strerror((pcap_status_t)s));
    TEST_ASSERT_TRUE(strlen(pcap_strerror((pcap_status_t)s)) > 5);
  }
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_PCAPNG), "pcapng"));
}

/* ------------------------------ layer 2 ------------------------------ */

static void test_eth_parse(void)
{
  uint8_t f[60];
  build_arp(f, 1);
  eth_hdr_t e;
  TEST_ASSERT_FALSE(eth_parse(f, 13, &e));
  TEST_ASSERT_TRUE(eth_parse(f, 14, &e));
  TEST_ASSERT_EQUAL_UINT16(0x0806, e.ethertype);
  TEST_ASSERT_EQUAL_UINT8(0x00, e.dst[0]);
}

static void test_arp_parse(void)
{
  uint8_t f[60];
  build_arp(f, 2);
  uint8_t *a = f + 14;
  arp_pkt_t arp;
  TEST_ASSERT_FALSE(arp_parse(a, 27, &arp));
  TEST_ASSERT_TRUE(arp_parse(a, 28, &arp));
  TEST_ASSERT_EQUAL_UINT16(2, arp.opcode);
  TEST_ASSERT_EQUAL_UINT32(0x44550265U, arp.sender_ip);
  TEST_ASSERT_EQUAL_UINT32(0x44550201U, arp.target_ip);
  TEST_ASSERT_EQUAL_UINT8(0x6f, arp.sender_mac[5]);

  uint8_t bad[28];
  for (int field = 0; field < 4; field++)
  {
    memcpy(bad, a, 28);
    if (field == 0) bad[1] = 6;    /* hardware type */
    if (field == 1) bad[2] = 0x86; /* protocol type */
    if (field == 2) bad[4] = 8;    /* hardware length */
    if (field == 3) bad[5] = 16;   /* protocol length */
    TEST_ASSERT_FALSE(arp_parse(bad, 28, &arp));
  }
}

static void test_ipv4_parse(void)
{
  uint8_t f[128];
  size_t n = build_ip(f, 17, 5, (const uint8_t[8]){0}, 8);
  uint8_t *ip = f + 14;
  size_t avail = n - 14;
  ipv4_hdr_t h;

  TEST_ASSERT_TRUE(ipv4_parse(ip, avail, false, &h));
  TEST_ASSERT_EQUAL_UINT8(20, h.header_len);
  TEST_ASSERT_EQUAL_UINT16(28, h.total_len);
  TEST_ASSERT_EQUAL_UINT8(17, h.protocol);
  TEST_ASSERT_EQUAL_UINT32(SRC_IP, h.src);
  TEST_ASSERT_EQUAL_UINT32(DST_IP, h.dst);
  TEST_ASSERT_FALSE(h.more_fragments);
  TEST_ASSERT_EQUAL_UINT16(0, h.frag_offset);

  TEST_ASSERT_FALSE(ipv4_parse(ip, 19, false, &h));

  uint8_t m[40];
  memcpy(m, ip, 28);
  m[0] = 0x65;
  TEST_ASSERT_FALSE(ipv4_parse(m, 28, false, &h));
  m[0] = 0x44;
  TEST_ASSERT_FALSE(ipv4_parse(m, 28, false, &h));
  m[0] = 0x4f; /* IHL 15 = 60 bytes, past the 28 we have */
  TEST_ASSERT_FALSE(ipv4_parse(m, 28, false, &h));

  memcpy(m, ip, 28);
  put16(m + 2, 19);
  TEST_ASSERT_FALSE(ipv4_parse(m, 28, false, &h));
  put16(m + 2, 29);
  TEST_ASSERT_FALSE(ipv4_parse(m, 28, false, &h));
  TEST_ASSERT_TRUE(ipv4_parse(m, 28, true, &h));

  put16(m + 6, 0x2000 | 0x0123);
  TEST_ASSERT_TRUE(ipv4_parse(m, 28, true, &h));
  TEST_ASSERT_TRUE(h.more_fragments);
  TEST_ASSERT_EQUAL_UINT16(0x0123, h.frag_offset);
}

static void test_tcp_parse(void)
{
  uint8_t f[200];
  build_tcp(f, TCP_SYN | TCP_ACK, 5, 0, 5);
  const uint8_t *seg = f + 34;
  tcp_hdr_t t;
  TEST_ASSERT_TRUE(tcp_parse(seg, 20, &t));
  TEST_ASSERT_EQUAL_UINT16(5000, t.src_port);
  TEST_ASSERT_EQUAL_UINT16(80, t.dst_port);
  TEST_ASSERT_EQUAL_UINT32(1, t.seq);
  TEST_ASSERT_EQUAL_UINT32(2, t.ack);
  TEST_ASSERT_EQUAL_UINT8(20, t.header_len);
  TEST_ASSERT_EQUAL_UINT8(TCP_SYN | TCP_ACK, t.flags);
  TEST_ASSERT_EQUAL_UINT16(1024, t.window);

  TEST_ASSERT_FALSE(tcp_parse(seg, 19, &t));
  uint8_t m[24];
  memcpy(m, seg, 20);
  memset(m + 20, 0, 4);
  m[12] = 4 << 4;
  TEST_ASSERT_FALSE(tcp_parse(m, 20, &t));
  m[12] = 6 << 4;
  TEST_ASSERT_FALSE(tcp_parse(m, 20, &t));
  TEST_ASSERT_TRUE(tcp_parse(m, 24, &t));
  TEST_ASSERT_EQUAL_UINT8(24, t.header_len);
}

static void test_udp_parse(void)
{
  uint8_t f[100];
  build_udp(f, 5, true);
  const uint8_t *seg = f + 34;
  udp_hdr_t u;
  TEST_ASSERT_TRUE(udp_parse(seg, 13, 13, &u));
  TEST_ASSERT_EQUAL_UINT16(5000, u.src_port);
  TEST_ASSERT_EQUAL_UINT16(6000, u.dst_port);
  TEST_ASSERT_EQUAL_UINT16(13, u.length);
  TEST_ASSERT_NOT_EQUAL(0, u.checksum);
  TEST_ASSERT_FALSE(udp_parse(seg, 7, 13, &u));
  TEST_ASSERT_FALSE(udp_parse(seg, 13, 12, &u));

  uint8_t m[8];
  memcpy(m, seg, 8);
  put16(m + 4, 7);
  TEST_ASSERT_FALSE(udp_parse(m, 8, 13, &u));
}

static void test_checksums(void)
{
  /* worked example from RFC 1071 */
  const uint8_t rfc[8] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  TEST_ASSERT_EQUAL_HEX16(0x220d, inet_checksum(rfc, 8));
  TEST_ASSERT_EQUAL_HEX16(0xffff, inet_checksum(NULL, 0));

  /* odd length: the last byte is the high half of a zero padded word */
  const uint8_t odd[3] = {0x12, 0x34, 0x56};
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~(0x1234 + 0x5600), inet_checksum(odd, 3));

  /* carries more than once: 3 * 0xffff = 0x2fffd folds to 0xfffd + 2 = 0xffff */
  const uint8_t carry[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  TEST_ASSERT_EQUAL_HEX32(0x2fffd, cksum_accumulate(0, carry, 6));
  TEST_ASSERT_EQUAL_HEX16(0x0000, inet_checksum(carry, 6));
  /* 0x1ffff folds to 0x10000 + ... needs a second fold: 0xffff + 1 = 0x10000 -> 1 */
  TEST_ASSERT_EQUAL_HEX16(0xfffe, cksum_finish(0x1ffffU));
  TEST_ASSERT_EQUAL_HEX16(0xfffd, cksum_finish(0x10001U));
  TEST_ASSERT_EQUAL_HEX16(0x0000, cksum_finish(0xffffU));

  /* a buffer containing its own checksum verifies to zero */
  uint8_t with[10] = {0x45, 0x00, 0x12, 0x34, 0x00, 0x00, 0xde, 0xad, 0xbe};
  put16(with + 4, inet_checksum(with, 9));
  TEST_ASSERT_EQUAL_HEX16(0, inet_checksum(with, 9));

  /* pseudo header: both addresses, the protocol and the length all matter */
  uint8_t seg[8] = {0, 1, 0, 2, 0, 8, 0, 0};
  uint16_t ck = l4_checksum(SRC_IP, DST_IP, 17, seg, 8);
  put16(seg + 6, ck);
  TEST_ASSERT_EQUAL_HEX16(0, l4_checksum(SRC_IP, DST_IP, 17, seg, 8));
  TEST_ASSERT_NOT_EQUAL(0, l4_checksum(SRC_IP, DST_IP, 6, seg, 8));
  TEST_ASSERT_NOT_EQUAL(0, l4_checksum(DST_IP + 1, SRC_IP, 17, seg, 8));
}

static void test_formatters(void)
{
  char buf[32];
  const uint8_t mac[6] = {0x00, 0x22, 0x5f, 0x4d, 0xAB, 0x0f};
  fmt_mac(buf, sizeof buf, mac);
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:ab:0f", buf);

  fmt_ipv4(buf, sizeof buf, 0xffffffffU);
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", buf);
  fmt_ipv4(buf, sizeof buf, 0);
  TEST_ASSERT_EQUAL_STRING("0.0.0.0", buf);
  fmt_ipv4(buf, sizeof buf, 0x44550265U);
  TEST_ASSERT_EQUAL_STRING("68.85.2.101", buf);
  fmt_ipv4(buf, 6, 0x44550265U);
  TEST_ASSERT_EQUAL_STRING("68.85", buf);

  fmt_tcp_flags(buf, sizeof buf, 0);
  TEST_ASSERT_EQUAL_STRING("none", buf);
  fmt_tcp_flags(buf, sizeof buf, TCP_ACK);
  TEST_ASSERT_EQUAL_STRING(".", buf);
  fmt_tcp_flags(buf, sizeof buf, TCP_SYN | TCP_ACK);
  TEST_ASSERT_EQUAL_STRING("S.", buf);
  fmt_tcp_flags(buf, sizeof buf, TCP_PSH | TCP_ACK);
  TEST_ASSERT_EQUAL_STRING("P.", buf);
  fmt_tcp_flags(buf, sizeof buf, 0xff);
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", buf);
  fmt_tcp_flags(buf, sizeof buf, TCP_CWR | TCP_ECE | TCP_URG);
  TEST_ASSERT_EQUAL_STRING("UEW", buf);
}

/* ------------------------------ layer 3: decode ------------------------------ */

static void test_decode_ethernet(void)
{
  uint8_t f[64] = {0};
  DECODE(f, 0, 0, "malformed Ethernet");
  DECODE(f, 13, 13, "malformed Ethernet");
  put16(f + 12, 0x86dd);
  DECODE(f, 60, 60, "Ethernet type=0x86dd");
  put16(f + 12, 0x0026);
  DECODE(f, 14, 14, "Ethernet type=0x0026");
}

static void test_decode_arp(void)
{
  uint8_t f[64];
  build_arp(f, 1);
  DECODE(f, 42, 42, "ARP request who-has 68.85.2.1 tell 68.85.2.101");
  build_arp(f, 2);
  DECODE(f, 60, 60, "ARP reply 68.85.2.101 is-at 00:22:5f:4d:5e:6f");
  build_arp(f, 3);
  DECODE(f, 60, 60, "ARP op=3");
  DECODE(f, 41, 41, "malformed ARP");
  f[14 + 5] = 6;
  DECODE(f, 60, 60, "malformed ARP");
}

static void test_decode_ipv4_malformed(void)
{
  uint8_t f[128];
  const uint8_t udp[8] = {0, 1, 0, 2, 0, 8, 0, 0};
  size_t n = build_ip(f, 17, 5, udp, 8);

  DECODE(f, 14 + 19, 14 + 19, "malformed IPv4");

  f[14] = 0x65;
  DECODE(f, n, n, "malformed IPv4");
  f[14] = 0x44;
  DECODE(f, n, n, "malformed IPv4");
  f[14] = 0x4f;
  DECODE(f, n, n, "malformed IPv4");

  build_ip(f, 17, 5, udp, 8);
  put16(f + 14 + 2, 19);
  DECODE(f, n, n, "malformed IPv4");

  put16(f + 14 + 2, 60); /* longer than what was captured, and nothing was cut by a snaplen */
  DECODE(f, n, n, "malformed IPv4");
}

static void test_decode_ipv4_header_checksum_and_fragments(void)
{
  uint8_t f[128];
  const uint8_t udp[8] = {0, 1, 0, 2, 0, 8, 0, 0};
  size_t n = build_ip(f, 17, 5, udp, 8);
  f[14 + 8] ^= 0x01;
  DECODE(f, n, n, "IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum");

  n = build_ip(f, 17, 5, udp, 8);
  put16(f + 14 + 6, 0x2000);
  reseal_ip(f);
  DECODE(f, n, n, "IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment");
  put16(f + 14 + 6, 0x00b9);
  reseal_ip(f);
  DECODE(f, n, n, "IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment");

  n = build_ip(f, 47, 5, udp, 8);
  DECODE(f, n, n, "IPv4 10.0.0.1 > 10.0.0.2 proto=47");
  n = build_ip(f, 1, 5, udp, 8);
  DECODE(f, n, n, "IPv4 10.0.0.1 > 10.0.0.2 proto=1");
}

static void test_decode_tcp(void)
{
  uint8_t f[256];
  size_t n = build_tcp(f, TCP_PSH | TCP_ACK, 5, 10, 5);
  DECODE(f, n, n, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [P.] seq=1 ack=2 win=1024 len=10 cksum=ok");

  n = build_tcp(f, 0, 5, 0, 5);
  DECODE(f, n, n, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [none] seq=1 ack=2 win=1024 len=0 cksum=ok");

  f[14 + 20 + 4] ^= 0x10; /* corrupt the sequence number, checksum no longer verifies */
  DECODE(f, n, n, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [none] seq=268435457 ack=2 win=1024 len=0 cksum=bad");
}

static void test_decode_tcp_with_ip_options(void)
{
  uint8_t f[256];
  size_t n = build_tcp(f, TCP_SYN, 6, 4, 7);
  TEST_ASSERT_EQUAL_UINT(14 + 28 + 24 + 4, n);
  DECODE(f, n, n, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=2 win=1024 len=4 cksum=ok");
}

static void test_decode_tcp_malformed(void)
{
  uint8_t f[128];
  uint8_t seg[20] = {0};

  size_t n = build_ip(f, 6, 5, seg, 19);
  DECODE(f, n, n, "malformed TCP");

  seg[12] = 4 << 4;
  n = build_ip(f, 6, 5, seg, 20);
  DECODE(f, n, n, "malformed TCP");

  seg[12] = 8 << 4; /* claims 32 bytes of header, only 20 exist */
  n = build_ip(f, 6, 5, seg, 20);
  DECODE(f, n, n, "malformed TCP");
}

static void test_decode_tcp_header_longer_than_ip_payload(void)
{
  /* the header fits in the captured bytes (Ethernet padding) but not in the datagram */
  uint8_t f[128] = {0};
  uint8_t seg[20] = {0};
  seg[12] = 6 << 4;
  size_t n = build_ip(f, 6, 5, seg, 20);
  size_t padded = n + 8;
  DECODE(f, padded, padded, "malformed TCP");
}

static void test_decode_udp(void)
{
  uint8_t f[128];
  size_t n = build_udp(f, 5, true);
  DECODE(f, n, n, "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok");

  n = build_udp(f, 5, false);
  DECODE(f, n, n, "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=none");

  n = build_udp(f, 5, true);
  f[14 + 20 + 8] ^= 0x40;
  DECODE(f, n, n, "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=bad");
}

static void test_decode_udp_malformed(void)
{
  uint8_t f[128];
  uint8_t seg[8] = {0, 1, 0, 2, 0, 8, 0, 0};

  size_t n = build_ip(f, 17, 5, seg, 7);
  DECODE(f, n, n, "malformed UDP");

  put16(seg + 4, 7);
  n = build_ip(f, 17, 5, seg, 8);
  DECODE(f, n, n, "malformed UDP");

  put16(seg + 4, 9); /* claims one byte more than the datagram carries */
  n = build_ip(f, 17, 5, seg, 8);
  DECODE(f, n, n, "malformed UDP");
}

static void test_decode_padding_is_ignored(void)
{
  uint8_t f[128];
  size_t n = build_udp(f, 5, true);
  memset(f + n, 0xee, 60 - n);
  DECODE(f, 60, 60, "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok");

  n = build_tcp(f, TCP_ACK, 5, 0, 5);
  memset(f + n, 0x77, 60 - n);
  DECODE(f, 60, 60, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [.] seq=1 ack=2 win=1024 len=0 cksum=ok");
}

static void test_decode_snaplen_cut(void)
{
  uint8_t f[256];
  size_t n = build_tcp(f, TCP_ACK, 5, 100, 5);

  /* cut inside the payload: headers decode, checksum cannot be checked */
  DECODE(f, 60, n, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [.] seq=1 ack=2 win=1024 len=100 cksum=partial");
  /* cut in the middle of the TCP header */
  DECODE(f, 14 + 20 + 10, n, "malformed TCP");

  n = build_udp(f, 11, true);
  DECODE(f, 14 + 20 + 8 + 3, n, "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=11 cksum=partial");
  /* the same short frame with nothing cut by the snaplen is malformed */
  DECODE(f, 14 + 20 + 8 + 3, 14 + 20 + 8 + 3, "malformed IPv4");
}

/* ------------------------------ layer 3: flows ------------------------------ */

static void test_flow_table_both_directions(void)
{
  flow_table_t t;
  flow_table_init(&t);
  flow_key_t fwd = {6, SRC_IP, DST_IP, 5000, 80};
  flow_key_t rev = {6, DST_IP, SRC_IP, 80, 5000};
  flow_key_t udp = {17, SRC_IP, DST_IP, 5000, 80};
  flow_key_t other_port = {6, SRC_IP, DST_IP, 5001, 80};
  flow_key_t other_host = {6, SRC_IP, DST_IP + 1, 5000, 80};

  TEST_ASSERT_TRUE(flow_table_add(&t, &fwd, 60));
  TEST_ASSERT_TRUE(flow_table_add(&t, &rev, 1514));
  TEST_ASSERT_TRUE(flow_table_add(&t, &fwd, 54));
  TEST_ASSERT_EQUAL_UINT(1, t.count);
  TEST_ASSERT_EQUAL_UINT64(3, t.items[0].packets);
  TEST_ASSERT_EQUAL_UINT64(1628, t.items[0].bytes);
  TEST_ASSERT_EQUAL_UINT32(SRC_IP, t.items[0].first.src_ip);

  TEST_ASSERT_TRUE(flow_table_add(&t, &udp, 10));
  TEST_ASSERT_TRUE(flow_table_add(&t, &other_port, 10));
  TEST_ASSERT_TRUE(flow_table_add(&t, &other_host, 10));
  TEST_ASSERT_EQUAL_UINT(4, t.count);

  flow_table_free(&t);
  TEST_ASSERT_NULL(t.items);
  TEST_ASSERT_EQUAL_UINT(0, t.count);
}

static void test_flow_table_grows_and_prints(void)
{
  flow_table_t t;
  flow_table_init(&t);
  for (uint16_t p = 0; p < 20; p++)
  {
    flow_key_t k = {17, SRC_IP, DST_IP, (uint16_t)(1000 + p), 53};
    TEST_ASSERT_TRUE(flow_table_add(&t, &k, 100));
  }
  TEST_ASSERT_EQUAL_UINT(20, t.count);
  TEST_ASSERT_TRUE(t.capacity >= 20);

  FILE *fp = tmpfile();
  TEST_ASSERT_NOT_NULL(fp);
  flow_table_print(&t, fp);
  rewind(fp);
  char line[128];
  TEST_ASSERT_NOT_NULL(fgets(line, sizeof line, fp));
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:1000 <> 10.0.0.2:53 packets=1 bytes=100\n", line);
  fclose(fp);
  flow_table_free(&t);

  fp = tmpfile();
  flow_table_init(&t);
  flow_key_t tcp = {6, SRC_IP, DST_IP, 1, 2};
  TEST_ASSERT_TRUE(flow_table_add(&t, &tcp, 9));
  flow_table_print(&t, fp);
  rewind(fp);
  TEST_ASSERT_NOT_NULL(fgets(line, sizeof line, fp));
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:1 <> 10.0.0.2:2 packets=1 bytes=9\n", line);
  fclose(fp);
  flow_table_free(&t);
}

/* ------------------------------ layer 3: report ------------------------------ */

static void run_report(const uint8_t *file, size_t n, bool summary, int *rc, char *out, size_t out_sz,
                       char *err, size_t err_sz)
{
  FILE *o = tmpfile();
  FILE *e = tmpfile();
  TEST_ASSERT_NOT_NULL(o);
  TEST_ASSERT_NOT_NULL(e);
  *rc = report_capture(file, n, summary, o, e);
  rewind(o);
  rewind(e);
  size_t got = fread(out, 1, out_sz - 1, o);
  out[got] = '\0';
  got = fread(err, 1, err_sz - 1, e);
  err[got] = '\0';
  fclose(o);
  fclose(e);
}

static void test_report_full_and_summary(void)
{
  uint8_t a[64], b[256], c[64];
  size_t an = build_arp(a, 1);
  size_t bn = build_tcp(b, TCP_SYN, 5, 0, 5);
  size_t cn = build_tcp(c, TCP_ACK, 5, 0, 5);
  /* flip the TTL without resealing the header: this one has a bad header checksum */
  c[14 + 8] ^= 0x01;
  rec_spec_t recs[3] = {{a, an, an, 50, 999990}, {b, bn, bn, 51, 5}, {c, cn, cn, 51, 10}};
  uint8_t file[512];
  size_t n = build_pcap(file, false, recs, 3);

  char out[1024], err[256];
  int rc;
  run_report(file, n, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(0, rc);
  TEST_ASSERT_EQUAL_STRING("", err);
  const char *want =
      "1 0.000000 ARP request who-has 68.85.2.1 tell 68.85.2.101\n"
      "2 0.000015 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=2 win=1024 len=0 cksum=ok\n"
      "3 0.000020 IPv4 10.0.0.1 > 10.0.0.2 proto=6 bad-header-cksum\n"
      "\n"
      "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n";
  TEST_ASSERT_EQUAL_STRING(want, out);

  run_report(file, n, true, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(0, rc);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n", out);
}

static void test_report_counts_both_directions(void)
{
  uint8_t b[256], c[256];
  size_t bn = build_tcp(b, TCP_SYN, 5, 0, 5);
  /* a reply whose checksum is valid for the swapped addresses */
  uint8_t seg[20] = {0};
  put16(seg, 80);
  put16(seg + 2, 5000);
  seg[12] = 5 << 4;
  seg[13] = TCP_SYN | TCP_ACK;
  put16(seg + 16, l4_checksum(DST_IP, SRC_IP, 6, seg, 20));
  size_t cn = build_ip(c, 6, 5, seg, 20);
  put32(c + 14 + 12, DST_IP);
  put32(c + 14 + 16, SRC_IP);
  reseal_ip(c);

  rec_spec_t recs[2] = {{b, bn, bn, 1, 0}, {c, cn, cn + 6, 1, 500}};
  uint8_t file[512];
  size_t n = build_pcap(file, true, recs, 2);
  char out[512], err[64];
  int rc;
  run_report(file, n, true, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(0, rc);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=2 bytes=114\n", out);
}

static void test_report_negative_time_offset(void)
{
  uint8_t a[64];
  size_t an = build_arp(a, 1);
  rec_spec_t recs[2] = {{a, an, an, 10, 500000}, {a, an, an, 10, 100000}};
  uint8_t file[256];
  size_t n = build_pcap(file, false, recs, 2);
  char out[512], err[64];
  int rc;
  run_report(file, n, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(0, rc);
  TEST_ASSERT_NOT_NULL(strstr(out, "2 -0.400000 ARP request"));
}

static void test_report_errors_exit_2(void)
{
  uint8_t a[64];
  size_t an = build_arp(a, 1);
  rec_spec_t recs[3] = {{a, an, an, 1, 0}, {a, an, an, 1, 1}, {a, an, an, 1, 2}};
  uint8_t file[512];
  size_t n = build_pcap(file, false, recs, 3);
  char out[1024], err[256];
  int rc;

  run_report(file, 7, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(2, rc);
  TEST_ASSERT_EQUAL_STRING("", out);
  TEST_ASSERT_NOT_NULL(strstr(err, "shorter"));

  /* cut inside record 3's data: frames 1 and 2 are printed, no summary, error names frame 3 */
  run_report(file, n - 5, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(2, rc);
  TEST_ASSERT_NOT_NULL(strstr(out, "2 0.000001 ARP request"));
  TEST_ASSERT_NULL(strstr(out, "3 0."));
  TEST_ASSERT_NOT_NULL(strstr(err, "frame 3"));
  TEST_ASSERT_NOT_NULL(strstr(err, "past the end"));
  TEST_ASSERT_NULL(strstr(out, "\n\n"));

  /* cut inside a record header */
  run_report(file, 24 + 2 * (16 + an) + 4, true, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(2, rc);
  TEST_ASSERT_EQUAL_STRING("", out);
  TEST_ASSERT_NOT_NULL(strstr(err, "frame 3"));

  /* pcapng gets a specific message */
  uint8_t ng[32] = {0x0a, 0x0d, 0x0d, 0x0a};
  run_report(ng, sizeof ng, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(2, rc);
  TEST_ASSERT_NOT_NULL(strstr(err, "pcapng"));
}

static void test_report_empty_capture(void)
{
  uint8_t file[64];
  size_t n = build_pcap(file, false, NULL, 0);
  char out[64], err[64];
  int rc;
  run_report(file, n, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(0, rc);
  TEST_ASSERT_EQUAL_STRING("\n", out);
  run_report(file, n, true, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL_STRING("", out);
}

/* Compare the supplied malformed.pcap with the expected output, when it is present. */
static void test_report_matches_malformed_txt(void)
{
  FILE *pc = fopen("p4-captures/malformed.pcap", "rb");
  FILE *tx = fopen("p4-captures/malformed.txt", "rb");
  if (pc == NULL || tx == NULL)
  {
    if (pc) fclose(pc);
    if (tx) fclose(tx);
    TEST_IGNORE_MESSAGE("p4-captures not present");
    return;
  }
  static uint8_t cap[1 << 16];
  static char want[1 << 16];
  static char out[1 << 16];
  char err[128];
  size_t cn = fread(cap, 1, sizeof cap, pc);
  size_t wn = fread(want, 1, sizeof want - 1, tx);
  want[wn] = '\0';
  fclose(pc);
  fclose(tx);

  int rc;
  run_report(cap, cn, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(0, rc);
  TEST_ASSERT_EQUAL_STRING(want, out);
}

int main(void)
{
  UNITY_BEGIN();
  RUN_TEST(test_pcap_both_byte_orders);
  RUN_TEST(test_pcap_open_rejects_bad_headers);
  RUN_TEST(test_pcap_truncation_and_bad_records);
  RUN_TEST(test_pcap_strerror);
  RUN_TEST(test_eth_parse);
  RUN_TEST(test_arp_parse);
  RUN_TEST(test_ipv4_parse);
  RUN_TEST(test_tcp_parse);
  RUN_TEST(test_udp_parse);
  RUN_TEST(test_checksums);
  RUN_TEST(test_formatters);
  RUN_TEST(test_decode_ethernet);
  RUN_TEST(test_decode_arp);
  RUN_TEST(test_decode_ipv4_malformed);
  RUN_TEST(test_decode_ipv4_header_checksum_and_fragments);
  RUN_TEST(test_decode_tcp);
  RUN_TEST(test_decode_tcp_with_ip_options);
  RUN_TEST(test_decode_tcp_malformed);
  RUN_TEST(test_decode_tcp_header_longer_than_ip_payload);
  RUN_TEST(test_decode_udp);
  RUN_TEST(test_decode_udp_malformed);
  RUN_TEST(test_decode_padding_is_ignored);
  RUN_TEST(test_decode_snaplen_cut);
  RUN_TEST(test_flow_table_both_directions);
  RUN_TEST(test_flow_table_grows_and_prints);
  RUN_TEST(test_report_full_and_summary);
  RUN_TEST(test_report_counts_both_directions);
  RUN_TEST(test_report_negative_time_offset);
  RUN_TEST(test_report_errors_exit_2);
  RUN_TEST(test_report_empty_capture);
  RUN_TEST(test_report_matches_malformed_txt);
  return UNITY_END();
}
