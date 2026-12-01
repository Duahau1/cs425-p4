#include "lab.h"
#include <string.h>

/* ---------- byte readers: every value is assembled with shifts ---------- */

static uint16_t be16(const uint8_t *p)
{
  return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t le32(const uint8_t *p)
{
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[0];
}

static uint32_t rd32(const pcap_reader_t *rd, const uint8_t *p)
{
  return rd->big_endian ? be32(p) : le32(p);
}

static uint16_t rd16(const pcap_reader_t *rd, const uint8_t *p)
{
  return rd->big_endian ? be16(p) : (uint16_t)((p[1] << 8) | p[0]);
}

/* ---------------------------- Layer 1: pcap ---------------------------- */

pcap_status_t pcap_open(pcap_reader_t *rd, const uint8_t *buf, size_t len)
{
  static const uint8_t pcapng_magic[4] = {0x0a, 0x0d, 0x0d, 0x0a};

  if (len >= sizeof pcapng_magic && memcmp(buf, pcapng_magic, sizeof pcapng_magic) == 0)
  {
    return PCAP_ERR_PCAPNG;
  }
  if (len < PCAP_FILE_HEADER_LEN)
  {
    return PCAP_ERR_SHORT;
  }

  if (le32(buf) == 0xa1b2c3d4U)
  {
    rd->big_endian = false;
  }
  else if (be32(buf) == 0xa1b2c3d4U)
  {
    rd->big_endian = true;
  }
  else
  {
    return PCAP_ERR_MAGIC;
  }

  rd->buf = buf;
  rd->len = len;
  rd->pos = PCAP_FILE_HEADER_LEN;
  rd->index = 0;
  rd->snaplen = rd32(rd, buf + 16);

  if (rd16(rd, buf + 4) != 2)
  {
    return PCAP_ERR_VERSION;
  }
  if (rd32(rd, buf + 20) != 1)
  {
    return PCAP_ERR_LINKTYPE;
  }
  return PCAP_OK;
}

pcap_status_t pcap_next(pcap_reader_t *rd, pcap_record_t *rec)
{
  size_t left = rd->len - rd->pos;
  if (left == 0)
  {
    return PCAP_END;
  }
  if (left < PCAP_RECORD_HEADER_LEN)
  {
    return PCAP_ERR_RECHDR;
  }

  const uint8_t *h = rd->buf + rd->pos;
  uint32_t caplen = rd32(rd, h + 8);
  uint32_t origlen = rd32(rd, h + 12);
  if (caplen > origlen)
  {
    return PCAP_ERR_CAPLEN;
  }
  if (caplen > left - PCAP_RECORD_HEADER_LEN)
  {
    return PCAP_ERR_RECDATA;
  }

  rec->ts_sec = rd32(rd, h);
  rec->ts_usec = rd32(rd, h + 4);
  rec->caplen = caplen;
  rec->origlen = origlen;
  rec->data = h + PCAP_RECORD_HEADER_LEN;
  rd->pos += PCAP_RECORD_HEADER_LEN + caplen;
  rd->index++;
  return PCAP_OK;
}

const char *pcap_strerror(pcap_status_t st)
{
  switch (st)
  {
  case PCAP_OK:
    return "no error";
  case PCAP_END:
    return "end of capture";
  case PCAP_ERR_SHORT:
    return "file is shorter than the 24 byte pcap header";
  case PCAP_ERR_PCAPNG:
    return "file is pcapng, not pcap (save it as Wireshark/tcpdump/... - pcap)";
  case PCAP_ERR_MAGIC:
    return "not a pcap file (bad magic number)";
  case PCAP_ERR_VERSION:
    return "unsupported pcap major version";
  case PCAP_ERR_LINKTYPE:
    return "link type is not Ethernet";
  case PCAP_ERR_RECHDR:
    return "record header runs past the end of the file";
  case PCAP_ERR_CAPLEN:
    return "record captured more bytes than were on the wire";
  case PCAP_ERR_RECDATA:
    return "record data runs past the end of the file";
  }
  return "unknown error"; // GCOVR_EXCL_LINE
}

/* ------------------------- Layer 2: header parsers ------------------------ */

bool eth_parse(const uint8_t *p, size_t len, eth_hdr_t *out)
{
  if (len < ETH_HDR_LEN)
  {
    return false;
  }
  memcpy(out->dst, p, 6);
  memcpy(out->src, p + 6, 6);
  out->ethertype = be16(p + 12);
  return true;
}

bool arp_parse(const uint8_t *p, size_t len, arp_pkt_t *out)
{
  if (len < ARP_PKT_LEN)
  {
    return false;
  }
  bool ethernet_ipv4 = be16(p) == 1 && be16(p + 2) == ETHERTYPE_IPV4 && p[4] == 6 && p[5] == 4;
  if (!ethernet_ipv4)
  {
    return false;
  }
  out->opcode = be16(p + 6);
  memcpy(out->sender_mac, p + 8, 6);
  out->sender_ip = be32(p + 14);
  memcpy(out->target_mac, p + 18, 6);
  out->target_ip = be32(p + 24);
  return true;
}

bool ipv4_parse(const uint8_t *p, size_t len, bool snipped, ipv4_hdr_t *out)
{
  if (len < IPV4_MIN_HDR_LEN)
  {
    return false;
  }
  unsigned version = (unsigned)(p[0] >> 4);
  unsigned ihl = (unsigned)(p[0] & 0x0f);
  if (version != 4 || ihl < 5 || ihl * 4 > len)
  {
    return false;
  }

  uint16_t total = be16(p + 2);
  if (total < ihl * 4 || (total > len && !snipped))
  {
    return false;
  }

  uint16_t frag = be16(p + 6);
  out->header_len = (uint8_t)(ihl * 4);
  out->total_len = total;
  out->more_fragments = (frag & 0x2000U) != 0;
  out->frag_offset = frag & 0x1fffU;
  out->protocol = p[9];
  out->checksum = be16(p + 10);
  out->src = be32(p + 12);
  out->dst = be32(p + 16);
  return true;
}

bool tcp_parse(const uint8_t *p, size_t len, tcp_hdr_t *out)
{
  if (len < TCP_MIN_HDR_LEN)
  {
    return false;
  }
  unsigned offset = (unsigned)(p[12] >> 4);
  if (offset < 5 || offset * 4 > len)
  {
    return false;
  }
  out->src_port = be16(p);
  out->dst_port = be16(p + 2);
  out->seq = be32(p + 4);
  out->ack = be32(p + 8);
  out->header_len = (uint8_t)(offset * 4);
  out->flags = p[13];
  out->window = be16(p + 14);
  out->checksum = be16(p + 16);
  return true;
}

bool udp_parse(const uint8_t *p, size_t len, size_t ip_payload, udp_hdr_t *out)
{
  if (len < UDP_HDR_LEN)
  {
    return false;
  }
  uint16_t length = be16(p + 4);
  if (length < UDP_HDR_LEN || length > ip_payload)
  {
    return false;
  }
  out->src_port = be16(p);
  out->dst_port = be16(p + 2);
  out->length = length;
  out->checksum = be16(p + 6);
  return true;
}

uint32_t cksum_accumulate(uint32_t sum, const uint8_t *buf, size_t len)
{
  size_t i = 0;
  for (; i + 1 < len; i += 2)
  {
    sum += be16(buf + i);
  }
  if (i < len)
  {
    sum += (uint32_t)buf[i] << 8; // odd trailing byte is padded with zero
  }
  return sum;
}

uint16_t cksum_finish(uint32_t sum)
{
  while (sum >> 16)
  {
    sum = (sum & 0xffffU) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

uint16_t inet_checksum(const uint8_t *buf, size_t len)
{
  return cksum_finish(cksum_accumulate(0, buf, len));
}

uint16_t l4_checksum(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *seg, size_t seg_len)
{
  uint32_t sum = (src >> 16) + (src & 0xffffU) + (dst >> 16) + (dst & 0xffffU);
  sum += proto;
  sum += (uint32_t)seg_len;
  return cksum_finish(cksum_accumulate(sum, seg, seg_len));
}

void fmt_mac(char *out, size_t size, const uint8_t mac[6])
{
  snprintf(out, size, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void fmt_ipv4(char *out, size_t size, uint32_t ip)
{
  snprintf(out, size, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 0xffU, (ip >> 8) & 0xffU, ip & 0xffU);
}

void fmt_tcp_flags(char *out, size_t size, uint8_t flags)
{
  static const struct
  {
    uint8_t bit;
    char letter;
  } order[] = {{TCP_FIN, 'F'}, {TCP_SYN, 'S'}, {TCP_RST, 'R'}, {TCP_PSH, 'P'},
               {TCP_URG, 'U'}, {TCP_ECE, 'E'}, {TCP_CWR, 'W'}};

  char tmp[16];
  size_t n = 0;
  for (size_t i = 0; i < sizeof order / sizeof order[0]; i++)
  {
    if (flags & order[i].bit)
    {
      tmp[n++] = order[i].letter;
    }
  }
  if (flags & TCP_ACK)
  {
    tmp[n++] = '.';
  }
  tmp[n] = '\0';
  snprintf(out, size, "%s", n == 0 ? "none" : tmp);
}

/* ----------------------- Layer 3: decoding and reporting ----------------------- */

typedef enum
{
  CK_OK,
  CK_BAD,
  CK_NONE,
  CK_PARTIAL
} cksum_state_t;

static const char *cksum_name(cksum_state_t s)
{
  switch (s)
  {
  case CK_OK:
    return "ok";
  case CK_BAD:
    return "bad";
  case CK_NONE:
    return "none";
  case CK_PARTIAL:
    break;
  }
  return "partial";
}

/* Verify a segment whose IPv4 header said it is `needed` bytes long. */
static cksum_state_t judge_l4(const ipv4_hdr_t *ip, const uint8_t *seg, size_t have, size_t needed)
{
  if (have < needed)
  {
    return CK_PARTIAL;
  }
  return l4_checksum(ip->src, ip->dst, ip->protocol, seg, needed) == 0 ? CK_OK : CK_BAD;
}

static bool describe_transport(const ipv4_hdr_t *ip, const uint8_t *seg, size_t have,
                               char *line, size_t size, flow_key_t *key)
{
  size_t payload = ip->total_len - ip->header_len;
  char src[16];
  char dst[16];
  fmt_ipv4(src, sizeof src, ip->src);
  fmt_ipv4(dst, sizeof dst, ip->dst);

  if (ip->protocol == IPPROTO_TCP_NUM)
  {
    tcp_hdr_t tcp;
    if (!tcp_parse(seg, have, &tcp))
    {
      snprintf(line, size, "malformed TCP");
      return false;
    }
    char flags[16];
    fmt_tcp_flags(flags, sizeof flags, tcp.flags);
    size_t data = payload - tcp.header_len; /* tcp_parse proved the header fits inside the payload */
    cksum_state_t ck = judge_l4(ip, seg, have, payload);
    snprintf(line, size, "TCP %s:%u > %s:%u [%s] seq=%u ack=%u win=%u len=%zu cksum=%s",
             src, tcp.src_port, dst, tcp.dst_port, flags, tcp.seq, tcp.ack, tcp.window,
             data, cksum_name(ck));
    key->src_port = tcp.src_port;
    key->dst_port = tcp.dst_port;
  }
  else
  {
    udp_hdr_t udp;
    if (!udp_parse(seg, have, payload, &udp))
    {
      snprintf(line, size, "malformed UDP");
      return false;
    }
    cksum_state_t ck = udp.checksum == 0 ? CK_NONE : judge_l4(ip, seg, have, udp.length);
    snprintf(line, size, "UDP %s:%u > %s:%u len=%u cksum=%s",
             src, udp.src_port, dst, udp.dst_port, udp.length - UDP_HDR_LEN, cksum_name(ck));
    key->src_port = udp.src_port;
    key->dst_port = udp.dst_port;
  }
  key->protocol = ip->protocol;
  key->src_ip = ip->src;
  key->dst_ip = ip->dst;
  return true;
}

static bool describe_ipv4(const uint8_t *pkt, size_t avail, bool snipped,
                          char *line, size_t size, flow_key_t *key)
{
  ipv4_hdr_t ip;
  if (!ipv4_parse(pkt, avail, snipped, &ip))
  {
    snprintf(line, size, "malformed IPv4");
    return false;
  }

  char src[16];
  char dst[16];
  fmt_ipv4(src, sizeof src, ip.src);
  fmt_ipv4(dst, sizeof dst, ip.dst);

  if (inet_checksum(pkt, ip.header_len) != 0)
  {
    snprintf(line, size, "IPv4 %s > %s proto=%u bad-header-cksum", src, dst, ip.protocol);
    return false;
  }
  if (ip.more_fragments || ip.frag_offset != 0)
  {
    snprintf(line, size, "IPv4 %s > %s proto=%u fragment", src, dst, ip.protocol);
    return false;
  }
  if (ip.protocol != IPPROTO_TCP_NUM && ip.protocol != IPPROTO_UDP_NUM)
  {
    snprintf(line, size, "IPv4 %s > %s proto=%u", src, dst, ip.protocol);
    return false;
  }

  /* Anything past total_len is Ethernet padding, anything past avail was never captured. */
  size_t kept = ip.total_len < avail ? ip.total_len : avail;
  return describe_transport(&ip, pkt + ip.header_len, kept - ip.header_len, line, size, key);
}

static void describe_arp(const uint8_t *pkt, size_t avail, char *line, size_t size)
{
  arp_pkt_t arp;
  if (!arp_parse(pkt, avail, &arp))
  {
    snprintf(line, size, "malformed ARP");
    return;
  }

  char a[16];
  char b[16];
  char mac[18];
  if (arp.opcode == 1)
  {
    fmt_ipv4(a, sizeof a, arp.target_ip);
    fmt_ipv4(b, sizeof b, arp.sender_ip);
    snprintf(line, size, "ARP request who-has %s tell %s", a, b);
  }
  else if (arp.opcode == 2)
  {
    fmt_ipv4(a, sizeof a, arp.sender_ip);
    fmt_mac(mac, sizeof mac, arp.sender_mac);
    snprintf(line, size, "ARP reply %s is-at %s", a, mac);
  }
  else
  {
    snprintf(line, size, "ARP op=%u", arp.opcode);
  }
}

bool decode_frame(const uint8_t *frame, size_t caplen, size_t origlen,
                  char *line, size_t line_size, flow_key_t *key)
{
  eth_hdr_t eth;
  if (!eth_parse(frame, caplen, &eth))
  {
    snprintf(line, line_size, "malformed Ethernet");
    return false;
  }

  const uint8_t *payload = frame + ETH_HDR_LEN;
  size_t avail = caplen - ETH_HDR_LEN;
  switch (eth.ethertype)
  {
  case ETHERTYPE_ARP:
    describe_arp(payload, avail, line, line_size);
    return false;
  case ETHERTYPE_IPV4:
    return describe_ipv4(payload, avail, caplen < origlen, line, line_size, key);
  default:
    snprintf(line, line_size, "Ethernet type=0x%04x", eth.ethertype);
    return false;
  }
}

void flow_table_init(flow_table_t *t)
{
  t->items = NULL;
  t->count = 0;
  t->capacity = 0;
}

void flow_table_free(flow_table_t *t)
{
  free(t->items);
  flow_table_init(t);
}

static bool same_flow(const flow_key_t *first, const flow_key_t *k)
{
  if (first->protocol != k->protocol)
  {
    return false;
  }
  bool forward = first->src_ip == k->src_ip && first->src_port == k->src_port &&
                 first->dst_ip == k->dst_ip && first->dst_port == k->dst_port;
  bool reverse = first->src_ip == k->dst_ip && first->src_port == k->dst_port &&
                 first->dst_ip == k->src_ip && first->dst_port == k->src_port;
  return forward || reverse;
}

bool flow_table_add(flow_table_t *t, const flow_key_t *key, uint64_t wire_bytes)
{
  flow_t *f = NULL;
  for (size_t i = 0; i < t->count && f == NULL; i++)
  {
    if (same_flow(&t->items[i].first, key))
    {
      f = &t->items[i];
    }
  }

  if (f == NULL)
  {
    if (t->count == t->capacity)
    {
      size_t cap = t->capacity == 0 ? 8 : t->capacity * 2;
      flow_t *grown = realloc(t->items, cap * sizeof *grown);
      if (grown == NULL) // GCOVR_EXCL_START
      {
        return false;
      } // GCOVR_EXCL_STOP
      t->items = grown;
      t->capacity = cap;
    }
    f = &t->items[t->count++];
    f->first = *key;
    f->packets = 0;
    f->bytes = 0;
  }

  f->packets++;
  f->bytes += wire_bytes;
  return true;
}

void flow_table_print(const flow_table_t *t, FILE *out)
{
  for (size_t i = 0; i < t->count; i++)
  {
    const flow_t *f = &t->items[i];
    char a[16];
    char b[16];
    fmt_ipv4(a, sizeof a, f->first.src_ip);
    fmt_ipv4(b, sizeof b, f->first.dst_ip);
    fprintf(out, "%s %s:%u <> %s:%u packets=%llu bytes=%llu\n",
            f->first.protocol == IPPROTO_TCP_NUM ? "TCP" : "UDP",
            a, f->first.src_port, b, f->first.dst_port,
            (unsigned long long)f->packets, (unsigned long long)f->bytes);
  }
}

static void print_elapsed(FILE *out, int64_t micros)
{
  const char *sign = micros < 0 ? "-" : "";
  uint64_t mag = (uint64_t)(micros < 0 ? -micros : micros);
  fprintf(out, "%s%llu.%06llu", sign, (unsigned long long)(mag / 1000000U),
          (unsigned long long)(mag % 1000000U));
}

int report_capture(const uint8_t *buf, size_t len, bool summary_only, FILE *out, FILE *err)
{
  pcap_reader_t rd;
  pcap_status_t st = pcap_open(&rd, buf, len);
  if (st != PCAP_OK)
  {
    fprintf(err, "myapp: %s\n", pcap_strerror(st));
    return 2;
  }

  flow_table_t flows;
  flow_table_init(&flows);
  pcap_record_t rec;
  int64_t first_us = 0;
  int rc = 0;

  while ((st = pcap_next(&rd, &rec)) == PCAP_OK)
  {
    int64_t now_us = (int64_t)rec.ts_sec * 1000000 + (int64_t)rec.ts_usec;
    if (rd.index == 1)
    {
      first_us = now_us;
    }

    char line[LINE_MAX_LEN];
    flow_key_t key = {0, 0, 0, 0, 0};
    bool is_flow = decode_frame(rec.data, rec.caplen, rec.origlen, line, sizeof line, &key);

    if (!summary_only)
    {
      fprintf(out, "%zu ", rd.index);
      print_elapsed(out, now_us - first_us);
      fprintf(out, " %s\n", line);
    }
    if (is_flow && !flow_table_add(&flows, &key, rec.origlen)) // GCOVR_EXCL_START
    {
      fprintf(err, "myapp: out of memory\n");
      rc = 2;
      break;
    } // GCOVR_EXCL_STOP
  }

  if (rc == 0 && st != PCAP_END)
  {
    fprintf(err, "myapp: frame %zu: %s\n", rd.index + 1, pcap_strerror(st));
    rc = 2;
  }
  if (rc == 0)
  {
    if (!summary_only)
    {
      fputc('\n', out);
    }
    flow_table_print(&flows, out);
  }

  flow_table_free(&flows);
  return rc;
}
