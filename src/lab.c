#include "lab.h"
#include <string.h>

/* ---------- byte readers: every value is assembled with shifts ---------- */

static uint16_t get_be16(const uint8_t *p)
{
  return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t get_be32(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t get_le32(const uint8_t *p)
{
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[0];
}

static uint32_t file_u32(const cap_cursor_t *cur, const uint8_t *p)
{
  return cur->file_is_be ? get_be32(p) : get_le32(p);
}

static uint16_t file_u16(const cap_cursor_t *cur, const uint8_t *p)
{
  return cur->file_is_be ? get_be16(p) : (uint16_t)((p[1] << 8) | p[0]);
}

/* ---------------------------- Layer 1: capture ---------------------------- */

cap_status_t cap_begin(cap_cursor_t *cur, const uint8_t *base, size_t size)
{
  static const uint8_t pcapng_magic[4] = {0x0a, 0x0d, 0x0d, 0x0a};

  if (size >= sizeof pcapng_magic && memcmp(base, pcapng_magic, sizeof pcapng_magic) == 0)
  {
    return CAP_BAD_PCAPNG;
  }
  if (size < CAP_FILE_HDR)
  {
    return CAP_BAD_SHORT;
  }

  if (get_le32(base) == 0xa1b2c3d4U)
  {
    cur->file_is_be = false;
  }
  else if (get_be32(base) == 0xa1b2c3d4U)
  {
    cur->file_is_be = true;
  }
  else
  {
    return CAP_BAD_MAGIC;
  }

  cur->base = base;
  cur->size = size;
  cur->offset = CAP_FILE_HDR;
  cur->count_read = 0;
  cur->snap_limit = file_u32(cur, base + 16);

  if (file_u16(cur, base + 4) != 2)
  {
    return CAP_BAD_VERSION;
  }
  if (file_u32(cur, base + 20) != 1)
  {
    return CAP_BAD_LINK;
  }
  return CAP_OK;
}

cap_status_t cap_fetch(cap_cursor_t *cur, cap_frame_t *out)
{
  size_t remaining = cur->size - cur->offset;
  if (remaining == 0)
  {
    return CAP_DONE;
  }
  if (remaining < CAP_REC_HDR)
  {
    return CAP_BAD_RECHDR;
  }

  const uint8_t *h = cur->base + cur->offset;
  uint32_t captured = file_u32(cur, h + 8);
  uint32_t wire_len = file_u32(cur, h + 12);
  if (captured > wire_len)
  {
    return CAP_BAD_CAPLEN;
  }
  if (captured > remaining - CAP_REC_HDR)
  {
    return CAP_BAD_RECDATA;
  }

  out->sec = file_u32(cur, h);
  out->usec = file_u32(cur, h + 4);
  out->captured = captured;
  out->wire_len = wire_len;
  out->bytes = h + CAP_REC_HDR;
  cur->offset += CAP_REC_HDR + captured;
  cur->count_read++;
  return CAP_OK;
}

const char *cap_status_text(cap_status_t st)
{
  switch (st)
  {
  case CAP_OK:
    return "no error";
  case CAP_DONE:
    return "end of capture";
  case CAP_BAD_SHORT:
    return "file is shorter than the 24 byte pcap header";
  case CAP_BAD_PCAPNG:
    return "file is pcapng, not pcap (save it as Wireshark/tcpdump/... - pcap)";
  case CAP_BAD_MAGIC:
    return "not a pcap file (bad magic number)";
  case CAP_BAD_VERSION:
    return "unsupported pcap major version";
  case CAP_BAD_LINK:
    return "link type is not Ethernet";
  case CAP_BAD_RECHDR:
    return "record header runs past the end of the file";
  case CAP_BAD_CAPLEN:
    return "record captured more bytes than were on the wire";
  case CAP_BAD_RECDATA:
    return "record data runs past the end of the file";
  }
  return "unknown error"; // GCOVR_EXCL_LINE
}

/* ------------------------- Layer 2: header readers ------------------------ */

bool ether_read(const uint8_t *p, size_t len, ether_t *out)
{
  if (len < ETHER_HDR_BYTES)
  {
    return false;
  }
  memcpy(out->to, p, 6);
  memcpy(out->from, p + 6, 6);
  out->type = get_be16(p + 12);
  return true;
}

bool arp_read(const uint8_t *p, size_t len, arp_msg_t *out)
{
  if (len < ARP_BYTES)
  {
    return false;
  }
  bool ethernet_ipv4 = get_be16(p) == 1 && get_be16(p + 2) == ETYPE_IP4 && p[4] == 6 && p[5] == 4;
  if (!ethernet_ipv4)
  {
    return false;
  }
  out->op = get_be16(p + 6);
  memcpy(out->sha, p + 8, 6);
  out->spa = get_be32(p + 14);
  memcpy(out->tha, p + 18, 6);
  out->tpa = get_be32(p + 24);
  return true;
}

bool ip4_read(const uint8_t *p, size_t len, bool cut_short, ip4_t *out)
{
  if (len < IP4_MIN_BYTES)
  {
    return false;
  }
  unsigned version = (unsigned)(p[0] >> 4);
  unsigned ihl = (unsigned)(p[0] & 0x0f);
  if (version != 4 || ihl < 5 || ihl * 4 > len)
  {
    return false;
  }

  uint16_t total = get_be16(p + 2);
  if (total < ihl * 4 || (total > len && !cut_short))
  {
    return false;
  }

  uint16_t frag = get_be16(p + 6);
  out->hlen = (uint8_t)(ihl * 4);
  out->tlen = total;
  out->mf = (frag & 0x2000U) != 0;
  out->foff = frag & 0x1fffU;
  out->proto = p[9];
  out->csum = get_be16(p + 10);
  out->saddr = get_be32(p + 12);
  out->daddr = get_be32(p + 16);
  return true;
}

bool tcp_read(const uint8_t *p, size_t len, tcp_t *out)
{
  if (len < TCP_MIN_BYTES)
  {
    return false;
  }
  unsigned offset = (unsigned)(p[12] >> 4);
  if (offset < 5 || offset * 4 > len)
  {
    return false;
  }
  out->sport = get_be16(p);
  out->dport = get_be16(p + 2);
  out->seq = get_be32(p + 4);
  out->ack = get_be32(p + 8);
  out->hlen = (uint8_t)(offset * 4);
  out->flags = p[13];
  out->wnd = get_be16(p + 14);
  out->csum = get_be16(p + 16);
  return true;
}

bool udp_read(const uint8_t *p, size_t len, size_t ip_payload, udp_t *out)
{
  if (len < UDP_BYTES)
  {
    return false;
  }
  uint16_t length = get_be16(p + 4);
  if (length < UDP_BYTES || length > ip_payload)
  {
    return false;
  }
  out->sport = get_be16(p);
  out->dport = get_be16(p + 2);
  out->len = length;
  out->csum = get_be16(p + 6);
  return true;
}

uint32_t sum_words(uint32_t sum, const uint8_t *buf, size_t len)
{
  size_t i = 0;
  for (; i + 1 < len; i += 2)
  {
    sum += get_be16(buf + i);
  }
  if (i < len)
  {
    sum += (uint32_t)buf[i] << 8; // odd trailing byte is padded with zero
  }
  return sum;
}

uint16_t fold_sum(uint32_t sum)
{
  while (sum >> 16)
  {
    sum = (sum & 0xffffU) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

uint16_t checksum16(const uint8_t *buf, size_t len)
{
  return fold_sum(sum_words(0, buf, len));
}

uint16_t l4_sum(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *seg, size_t seg_len)
{
  uint32_t sum = (src >> 16) + (src & 0xffffU) + (dst >> 16) + (dst & 0xffffU);
  sum += proto;
  sum += (uint32_t)seg_len;
  return fold_sum(sum_words(sum, seg, seg_len));
}

void format_mac(char *out, size_t size, const uint8_t mac[6])
{
  snprintf(out, size, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void format_ip4(char *out, size_t size, uint32_t ip)
{
  snprintf(out, size, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 0xffU, (ip >> 8) & 0xffU, ip & 0xffU);
}

void format_flags(char *out, size_t size, uint8_t flags)
{
  static const struct
  {
    uint8_t bit;
    char letter;
  } order[] = {{FLAG_FIN, 'F'}, {FLAG_SYN, 'S'}, {FLAG_RST, 'R'}, {FLAG_PSH, 'P'},
               {FLAG_URG, 'U'}, {FLAG_ECE, 'E'}, {FLAG_CWR, 'W'}};

  char tmp[16];
  size_t n = 0;
  for (size_t i = 0; i < sizeof order / sizeof order[0]; i++)
  {
    if (flags & order[i].bit)
    {
      tmp[n++] = order[i].letter;
    }
  }
  if (flags & FLAG_ACK)
  {
    tmp[n++] = '.';
  }
  tmp[n] = '\0';
  snprintf(out, size, "%s", n == 0 ? "none" : tmp);
}

/* ----------------------- Layer 3: decoding and reporting ----------------------- */

typedef enum
{
  VERDICT_OK,
  VERDICT_BAD,
  VERDICT_NONE,
  VERDICT_PARTIAL
} verdict_t;

static const char *verdict_text(verdict_t v)
{
  switch (v)
  {
  case VERDICT_OK:
    return "ok";
  case VERDICT_BAD:
    return "bad";
  case VERDICT_NONE:
    return "none";
  case VERDICT_PARTIAL:
    break;
  }
  return "partial";
}

/* Verify a segment whose IPv4 header said it is `needed` bytes long. */
static verdict_t check_l4(const ip4_t *ip, const uint8_t *seg, size_t have, size_t needed)
{
  if (have < needed)
  {
    return VERDICT_PARTIAL;
  }
  return l4_sum(ip->saddr, ip->daddr, ip->proto, seg, needed) == 0 ? VERDICT_OK : VERDICT_BAD;
}

static bool render_l4(const ip4_t *ip, const uint8_t *seg, size_t have,
                      char *desc, size_t size, conn_key_t *key)
{
  size_t payload = ip->tlen - ip->hlen;
  char src[16];
  char dst[16];
  format_ip4(src, sizeof src, ip->saddr);
  format_ip4(dst, sizeof dst, ip->daddr);

  if (ip->proto == PROTO_TCP)
  {
    tcp_t tcp;
    if (!tcp_read(seg, have, &tcp))
    {
      snprintf(desc, size, "malformed TCP");
      return false;
    }
    char flags[16];
    format_flags(flags, sizeof flags, tcp.flags);
    size_t data = payload - tcp.hlen; /* tcp_read proved the header fits inside the payload */
    verdict_t v = check_l4(ip, seg, have, payload);
    snprintf(desc, size, "TCP %s:%u > %s:%u [%s] seq=%u ack=%u win=%u len=%zu cksum=%s",
             src, tcp.sport, dst, tcp.dport, flags, tcp.seq, tcp.ack, tcp.wnd,
             data, verdict_text(v));
    key->from_port = tcp.sport;
    key->to_port = tcp.dport;
  }
  else
  {
    udp_t udp;
    if (!udp_read(seg, have, payload, &udp))
    {
      snprintf(desc, size, "malformed UDP");
      return false;
    }
    verdict_t v = udp.csum == 0 ? VERDICT_NONE : check_l4(ip, seg, have, udp.len);
    snprintf(desc, size, "UDP %s:%u > %s:%u len=%u cksum=%s",
             src, udp.sport, dst, udp.dport, udp.len - UDP_BYTES, verdict_text(v));
    key->from_port = udp.sport;
    key->to_port = udp.dport;
  }
  key->proto = ip->proto;
  key->from_ip = ip->saddr;
  key->to_ip = ip->daddr;
  return true;
}

static bool render_ip4(const uint8_t *pkt, size_t avail, bool cut_short,
                       char *desc, size_t size, conn_key_t *key)
{
  ip4_t ip;
  if (!ip4_read(pkt, avail, cut_short, &ip))
  {
    snprintf(desc, size, "malformed IPv4");
    return false;
  }

  char src[16];
  char dst[16];
  format_ip4(src, sizeof src, ip.saddr);
  format_ip4(dst, sizeof dst, ip.daddr);

  if (checksum16(pkt, ip.hlen) != 0)
  {
    snprintf(desc, size, "IPv4 %s > %s proto=%u bad-header-cksum", src, dst, ip.proto);
    return false;
  }
  if (ip.mf || ip.foff != 0)
  {
    snprintf(desc, size, "IPv4 %s > %s proto=%u fragment", src, dst, ip.proto);
    return false;
  }
  if (ip.proto != PROTO_TCP && ip.proto != PROTO_UDP)
  {
    snprintf(desc, size, "IPv4 %s > %s proto=%u", src, dst, ip.proto);
    return false;
  }

  /* Anything past tlen is Ethernet padding, anything past avail was never captured. */
  size_t kept = ip.tlen < avail ? ip.tlen : avail;
  return render_l4(&ip, pkt + ip.hlen, kept - ip.hlen, desc, size, key);
}

static void render_arp(const uint8_t *pkt, size_t avail, char *desc, size_t size)
{
  arp_msg_t arp;
  if (!arp_read(pkt, avail, &arp))
  {
    snprintf(desc, size, "malformed ARP");
    return;
  }

  char a[16];
  char b[16];
  char mac[18];
  if (arp.op == 1)
  {
    format_ip4(a, sizeof a, arp.tpa);
    format_ip4(b, sizeof b, arp.spa);
    snprintf(desc, size, "ARP request who-has %s tell %s", a, b);
  }
  else if (arp.op == 2)
  {
    format_ip4(a, sizeof a, arp.spa);
    format_mac(mac, sizeof mac, arp.sha);
    snprintf(desc, size, "ARP reply %s is-at %s", a, mac);
  }
  else
  {
    snprintf(desc, size, "ARP op=%u", arp.op);
  }
}

bool describe_frame(const uint8_t *frame, size_t captured, size_t wire_len,
                    char *desc, size_t desc_size, conn_key_t *key)
{
  ether_t eth;
  if (!ether_read(frame, captured, &eth))
  {
    snprintf(desc, desc_size, "malformed Ethernet");
    return false;
  }

  const uint8_t *payload = frame + ETHER_HDR_BYTES;
  size_t avail = captured - ETHER_HDR_BYTES;
  switch (eth.type)
  {
  case ETYPE_ARP:
    render_arp(payload, avail, desc, desc_size);
    return false;
  case ETYPE_IP4:
    return render_ip4(payload, avail, captured < wire_len, desc, desc_size, key);
  default:
    snprintf(desc, desc_size, "Ethernet type=0x%04x", eth.type);
    return false;
  }
}

void conn_table_init(conn_table_t *t)
{
  t->rows = NULL;
  t->used = 0;
  t->room = 0;
}

void conn_table_free(conn_table_t *t)
{
  free(t->rows);
  conn_table_init(t);
}

static bool same_conn(const conn_key_t *origin, const conn_key_t *k)
{
  if (origin->proto != k->proto)
  {
    return false;
  }
  bool forward = origin->from_ip == k->from_ip && origin->from_port == k->from_port &&
                 origin->to_ip == k->to_ip && origin->to_port == k->to_port;
  bool reverse = origin->from_ip == k->to_ip && origin->from_port == k->to_port &&
                 origin->to_ip == k->from_ip && origin->to_port == k->from_port;
  return forward || reverse;
}

bool conn_table_note(conn_table_t *t, const conn_key_t *key, uint64_t wire_octets)
{
  conn_t *c = NULL;
  for (size_t i = 0; i < t->used && c == NULL; i++)
  {
    if (same_conn(&t->rows[i].origin, key))
    {
      c = &t->rows[i];
    }
  }

  if (c == NULL)
  {
    if (t->used == t->room)
    {
      size_t room = t->room == 0 ? 8 : t->room * 2;
      conn_t *grown = realloc(t->rows, room * sizeof *grown);
      if (grown == NULL) // GCOVR_EXCL_START
      {
        return false;
      } // GCOVR_EXCL_STOP
      t->rows = grown;
      t->room = room;
    }
    c = &t->rows[t->used++];
    c->origin = *key;
    c->pkts = 0;
    c->octets = 0;
  }

  c->pkts++;
  c->octets += wire_octets;
  return true;
}

void conn_table_dump(const conn_table_t *t, FILE *out)
{
  for (size_t i = 0; i < t->used; i++)
  {
    const conn_t *c = &t->rows[i];
    char a[16];
    char b[16];
    format_ip4(a, sizeof a, c->origin.from_ip);
    format_ip4(b, sizeof b, c->origin.to_ip);
    fprintf(out, "%s %s:%u <> %s:%u packets=%llu bytes=%llu\n",
            c->origin.proto == PROTO_TCP ? "TCP" : "UDP",
            a, c->origin.from_port, b, c->origin.to_port,
            (unsigned long long)c->pkts, (unsigned long long)c->octets);
  }
}

static void print_elapsed(FILE *out, int64_t micros)
{
  const char *sign = micros < 0 ? "-" : "";
  uint64_t mag = (uint64_t)(micros < 0 ? -micros : micros);
  fprintf(out, "%s%llu.%06llu", sign, (unsigned long long)(mag / 1000000U),
          (unsigned long long)(mag % 1000000U));
}

int run_report(const uint8_t *buf, size_t len, bool summary_only, FILE *out, FILE *err)
{
  cap_cursor_t cur;
  cap_status_t st = cap_begin(&cur, buf, len);
  if (st != CAP_OK)
  {
    fprintf(err, "myapp: %s\n", cap_status_text(st));
    return 2;
  }

  conn_table_t conns;
  conn_table_init(&conns);
  cap_frame_t fr;
  int64_t first_us = 0;
  int rc = 0;

  while ((st = cap_fetch(&cur, &fr)) == CAP_OK)
  {
    int64_t now_us = (int64_t)fr.sec * 1000000 + (int64_t)fr.usec;
    if (cur.count_read == 1)
    {
      first_us = now_us;
    }

    char desc[DESC_MAX];
    conn_key_t key = {0, 0, 0, 0, 0};
    bool is_l4 = describe_frame(fr.bytes, fr.captured, fr.wire_len, desc, sizeof desc, &key);

    if (!summary_only)
    {
      fprintf(out, "%zu ", cur.count_read);
      print_elapsed(out, now_us - first_us);
      fprintf(out, " %s\n", desc);
    }
    if (is_l4 && !conn_table_note(&conns, &key, fr.wire_len)) // GCOVR_EXCL_START
    {
      fprintf(err, "myapp: out of memory\n");
      rc = 2;
      break;
    } // GCOVR_EXCL_STOP
  }

  if (rc == 0 && st != CAP_DONE)
  {
    fprintf(err, "myapp: frame %zu: %s\n", cur.count_read + 1, cap_status_text(st));
    rc = 2;
  }
  if (rc == 0)
  {
    if (!summary_only)
    {
      fputc('\n', out);
    }
    conn_table_dump(&conns, out);
  }

  conn_table_free(&conns);
  return rc;
}
