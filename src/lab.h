#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* ------------------------------------------------------------------------
 * Layer 1: pcap reader (works on a capture already in memory, never on files)
 * ---------------------------------------------------------------------- */

#define PCAP_FILE_HEADER_LEN 24U
#define PCAP_RECORD_HEADER_LEN 16U

typedef enum
{
  PCAP_OK = 0,        /* a record was returned */
  PCAP_END,           /* clean end of capture */
  PCAP_ERR_SHORT,     /* shorter than the 24 byte file header */
  PCAP_ERR_PCAPNG,    /* file is pcapng, not pcap */
  PCAP_ERR_MAGIC,     /* unknown magic number */
  PCAP_ERR_VERSION,   /* major version is not 2 */
  PCAP_ERR_LINKTYPE,  /* link type is not Ethernet */
  PCAP_ERR_RECHDR,    /* record header runs past the end of the file */
  PCAP_ERR_CAPLEN,    /* record captured more bytes than were on the wire */
  PCAP_ERR_RECDATA    /* record data runs past the end of the file */
} pcap_status_t;

typedef struct
{
  const uint8_t *buf; /* whole capture */
  size_t len;         /* bytes in buf */
  size_t pos;         /* offset of the next record header */
  size_t index;       /* records handed out so far */
  bool big_endian;    /* byte order of the pcap headers */
  uint32_t snaplen;
} pcap_reader_t;

typedef struct
{
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t caplen;
  uint32_t origlen;
  const uint8_t *data; /* points into the capture buffer, caplen bytes */
} pcap_record_t;

/** Validate the file header and prepare to iterate. */
pcap_status_t pcap_open(pcap_reader_t *rd, const uint8_t *buf, size_t len);

/** Fetch the next record. PCAP_OK fills rec; anything else leaves it alone. */
pcap_status_t pcap_next(pcap_reader_t *rd, pcap_record_t *rec);

/** Human readable description of a status. Never NULL. */
const char *pcap_strerror(pcap_status_t st);

/* ------------------------------------------------------------------------
 * Layer 2: header parsers (pointer + length in, struct out, no I/O/alloc)
 * ---------------------------------------------------------------------- */

#define ETH_HDR_LEN 14U
#define ARP_PKT_LEN 28U
#define IPV4_MIN_HDR_LEN 20U
#define TCP_MIN_HDR_LEN 20U
#define UDP_HDR_LEN 8U

#define ETHERTYPE_IPV4 0x0800U
#define ETHERTYPE_ARP 0x0806U
#define IPPROTO_TCP_NUM 6U
#define IPPROTO_UDP_NUM 17U

#define TCP_FIN 0x01U
#define TCP_SYN 0x02U
#define TCP_RST 0x04U
#define TCP_PSH 0x08U
#define TCP_ACK 0x10U
#define TCP_URG 0x20U
#define TCP_ECE 0x40U
#define TCP_CWR 0x80U

typedef struct
{
  uint8_t dst[6];
  uint8_t src[6];
  uint16_t ethertype;
} eth_hdr_t;

typedef struct
{
  uint16_t opcode;
  uint8_t sender_mac[6];
  uint32_t sender_ip;
  uint8_t target_mac[6];
  uint32_t target_ip;
} arp_pkt_t;

typedef struct
{
  uint8_t header_len;   /* IHL * 4, in bytes */
  uint16_t total_len;
  bool more_fragments;
  uint16_t frag_offset; /* in 8 byte units */
  uint8_t protocol;
  uint16_t checksum;
  uint32_t src;
  uint32_t dst;
} ipv4_hdr_t;

typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint32_t seq;
  uint32_t ack;
  uint8_t header_len;   /* data offset * 4, in bytes */
  uint8_t flags;
  uint16_t window;
  uint16_t checksum;
} tcp_hdr_t;

typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint16_t length;
  uint16_t checksum;
} udp_hdr_t;

/** Each parser returns true and fills *out, or false if the bytes are short or illegal. */
bool eth_parse(const uint8_t *p, size_t len, eth_hdr_t *out);
bool arp_parse(const uint8_t *p, size_t len, arp_pkt_t *out);

/** snipped: the capture was cut by the snaplen, so a long total length is tolerated. */
bool ipv4_parse(const uint8_t *p, size_t len, bool snipped, ipv4_hdr_t *out);
bool tcp_parse(const uint8_t *p, size_t len, tcp_hdr_t *out);

/** ip_payload: the datagram's payload size according to the IPv4 header. */
bool udp_parse(const uint8_t *p, size_t len, size_t ip_payload, udp_hdr_t *out);

/** Add big endian 16 bit words of buf to a running one's complement sum. */
uint32_t cksum_accumulate(uint32_t sum, const uint8_t *buf, size_t len);

/** Fold carries and invert. A buffer that includes its own checksum yields 0. */
uint16_t cksum_finish(uint32_t sum);

/** Internet checksum of one buffer. */
uint16_t inet_checksum(const uint8_t *buf, size_t len);

/** Checksum of a TCP/UDP segment plus its IPv4 pseudo header; 0 means it verifies. */
uint16_t l4_checksum(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *seg, size_t seg_len);

/** Formatting helpers. All write a NUL terminated string, truncating if needed. */
void fmt_mac(char *out, size_t size, const uint8_t mac[6]);
void fmt_ipv4(char *out, size_t size, uint32_t ip);
void fmt_tcp_flags(char *out, size_t size, uint8_t flags);

/* ------------------------------------------------------------------------
 * Layer 3: decoding and reporting
 * ---------------------------------------------------------------------- */

#define LINE_MAX_LEN 256U

/** Identifies a TCP or UDP packet for flow accounting. */
typedef struct
{
  uint8_t protocol;
  uint32_t src_ip;
  uint32_t dst_ip;
  uint16_t src_port;
  uint16_t dst_port;
} flow_key_t;

/**
 * Walk one frame down the stack and write its description into line.
 * Returns true when the line is a TCP or UDP line, in which case *key is set.
 */
bool decode_frame(const uint8_t *frame, size_t caplen, size_t origlen,
                  char *line, size_t line_size, flow_key_t *key);

typedef struct
{
  flow_key_t first;   /* direction of the first packet seen */
  uint64_t packets;
  uint64_t bytes;
} flow_t;

typedef struct
{
  flow_t *items;
  size_t count;
  size_t capacity;
} flow_table_t;

void flow_table_init(flow_table_t *t);
void flow_table_free(flow_table_t *t);

/** Account one packet to its flow, creating the flow if new. False on out of memory. */
bool flow_table_add(flow_table_t *t, const flow_key_t *key, uint64_t wire_bytes);

/** Write one line per flow, in order first seen. */
void flow_table_print(const flow_table_t *t, FILE *out);

/**
 * Run a whole in-memory capture and write the report to out.
 * Returns 0 on success, or 2 after describing the problem on err.
 */
int report_capture(const uint8_t *buf, size_t len, bool summary_only, FILE *out, FILE *err);

#endif // LAB_H
