#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* ------------------------------------------------------------------------
 * Layer 1: capture reader (works on a capture already in memory, never on files)
 * ---------------------------------------------------------------------- */

#define CAP_FILE_HDR 24U
#define CAP_REC_HDR 16U

typedef enum
{
  CAP_OK = 0,         /* a frame was returned */
  CAP_DONE,           /* clean end of capture */
  CAP_BAD_SHORT,      /* shorter than the 24 byte file header */
  CAP_BAD_PCAPNG,     /* file is pcapng, not pcap */
  CAP_BAD_MAGIC,      /* unknown magic number */
  CAP_BAD_VERSION,    /* major version is not 2 */
  CAP_BAD_LINK,       /* link type is not Ethernet */
  CAP_BAD_RECHDR,     /* record header runs past the end of the file */
  CAP_BAD_CAPLEN,     /* record captured more bytes than were on the wire */
  CAP_BAD_RECDATA     /* record data runs past the end of the file */
} cap_status_t;

typedef struct
{
  const uint8_t *base;  /* whole capture */
  size_t size;          /* bytes in base */
  size_t offset;        /* offset of the next record header */
  size_t count_read;    /* frames handed out so far */
  bool file_is_be;      /* byte order of the pcap headers */
  uint32_t snap_limit;
} cap_cursor_t;

typedef struct
{
  uint32_t sec;
  uint32_t usec;
  uint32_t captured;
  uint32_t wire_len;
  const uint8_t *bytes; /* points into the capture, `captured` bytes long */
} cap_frame_t;

/** Validate the file header and prepare to iterate. */
cap_status_t cap_begin(cap_cursor_t *cur, const uint8_t *base, size_t size);

/** Fetch the next frame. CAP_OK fills *out; anything else leaves it alone. */
cap_status_t cap_fetch(cap_cursor_t *cur, cap_frame_t *out);

/** Human readable description of a status. Never NULL. */
const char *cap_status_text(cap_status_t st);

/* ------------------------------------------------------------------------
 * Layer 2: header readers (pointer + length in, struct out, no I/O/alloc)
 * ---------------------------------------------------------------------- */

#define ETHER_HDR_BYTES 14U
#define ARP_BYTES 28U
#define IP4_MIN_BYTES 20U
#define TCP_MIN_BYTES 20U
#define UDP_BYTES 8U

#define ETYPE_IP4 0x0800U
#define ETYPE_ARP 0x0806U
#define PROTO_TCP 6U
#define PROTO_UDP 17U

#define FLAG_FIN 0x01U
#define FLAG_SYN 0x02U
#define FLAG_RST 0x04U
#define FLAG_PSH 0x08U
#define FLAG_ACK 0x10U
#define FLAG_URG 0x20U
#define FLAG_ECE 0x40U
#define FLAG_CWR 0x80U

typedef struct
{
  uint8_t to[6];
  uint8_t from[6];
  uint16_t type;
} ether_t;

typedef struct
{
  uint16_t op;
  uint8_t sha[6];  /* sender hardware address */
  uint32_t spa;    /* sender protocol address */
  uint8_t tha[6];  /* target hardware address */
  uint32_t tpa;    /* target protocol address */
} arp_msg_t;

typedef struct
{
  uint8_t hlen;    /* IHL * 4, in bytes */
  uint16_t tlen;   /* total length */
  bool mf;         /* more fragments flag */
  uint16_t foff;   /* fragment offset, in 8 byte units */
  uint8_t proto;
  uint16_t csum;
  uint32_t saddr;
  uint32_t daddr;
} ip4_t;

typedef struct
{
  uint16_t sport;
  uint16_t dport;
  uint32_t seq;
  uint32_t ack;
  uint8_t hlen;    /* data offset * 4, in bytes */
  uint8_t flags;
  uint16_t wnd;
  uint16_t csum;
} tcp_t;

typedef struct
{
  uint16_t sport;
  uint16_t dport;
  uint16_t len;
  uint16_t csum;
} udp_t;

/** Each reader returns true and fills *out, or false if the bytes are short or illegal. */
bool ether_read(const uint8_t *p, size_t len, ether_t *out);
bool arp_read(const uint8_t *p, size_t len, arp_msg_t *out);

/** cut_short: the capture was cut by the snaplen, so a long total length is tolerated. */
bool ip4_read(const uint8_t *p, size_t len, bool cut_short, ip4_t *out);
bool tcp_read(const uint8_t *p, size_t len, tcp_t *out);

/** ip_payload: the datagram's payload size according to the IPv4 header. */
bool udp_read(const uint8_t *p, size_t len, size_t ip_payload, udp_t *out);

/** Add big endian 16 bit words of buf to a running one's complement sum. */
uint32_t sum_words(uint32_t sum, const uint8_t *buf, size_t len);

/** Fold carries and invert. A buffer that includes its own checksum yields 0. */
uint16_t fold_sum(uint32_t sum);

/** Internet checksum of one buffer. */
uint16_t checksum16(const uint8_t *buf, size_t len);

/** Checksum of a TCP/UDP segment plus its IPv4 pseudo header; 0 means it verifies. */
uint16_t l4_sum(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *seg, size_t seg_len);

/** Formatting helpers. All write a NUL terminated string, truncating if needed. */
void format_mac(char *out, size_t size, const uint8_t mac[6]);
void format_ip4(char *out, size_t size, uint32_t ip);
void format_flags(char *out, size_t size, uint8_t flags);

/* ------------------------------------------------------------------------
 * Layer 3: decoding and reporting
 * ---------------------------------------------------------------------- */

#define DESC_MAX 256U

/** Identifies a TCP or UDP packet for connection accounting. */
typedef struct
{
  uint8_t proto;
  uint32_t from_ip;
  uint32_t to_ip;
  uint16_t from_port;
  uint16_t to_port;
} conn_key_t;

/**
 * Walk one frame down the stack and write its description into desc.
 * Returns true when the description is a TCP or UDP line, in which case *key is set.
 */
bool describe_frame(const uint8_t *frame, size_t captured, size_t wire_len,
                    char *desc, size_t desc_size, conn_key_t *key);

typedef struct
{
  conn_key_t origin;  /* direction of the first packet seen */
  uint64_t pkts;
  uint64_t octets;
} conn_t;

typedef struct
{
  conn_t *rows;
  size_t used;
  size_t room;
} conn_table_t;

void conn_table_init(conn_table_t *t);
void conn_table_free(conn_table_t *t);

/** Account one packet to its connection, creating it if new. False on out of memory. */
bool conn_table_note(conn_table_t *t, const conn_key_t *key, uint64_t wire_octets);

/** Write one line per connection, in order first seen. */
void conn_table_dump(const conn_table_t *t, FILE *out);

/**
 * Run a whole in-memory capture and write the report to out.
 * Returns 0 on success, or 2 after describing the problem on err.
 */
int run_report(const uint8_t *buf, size_t len, bool summary_only, FILE *out, FILE *err);

#endif // LAB_H
