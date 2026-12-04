# Submission Report

- Submission generated at 12/04/2026 at 20:35:59

- Machine info: Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

# P4 - Packet Capture and Analysis

- Name: Van Nguyen
- Email: vannguyen599@u.boisestate.edu
- Class: CS425-001

## Known Bugs or Issues

There were no known bugs that I knew of after testing. malformed.pcap matches the supplied malformed.txt exactly also what were printed matched what WireShark represented as well.

## Experience

The project was very straight-forward and I was able to get it done pretty quick with the help of Copilot. The part where I have to use WireShark to compare was very helpful and was a good crosscheck to see if there were any bugs in the program.

## Design

The code in `src/lab.h` and `src/lab.c` is split into three layers.

1. **pcap reader** (`pcap_open`, `pcap_next`, `pcap_strerror`): works on a capture already
   in memory and never touches a file. It detects byte order from the magic number, builds
   every value with shifts, and checks every length before reading.
2. **Header parsers** (`eth_parse`, `arp_parse`, `ipv4_parse`, `tcp_parse`, `udp_parse`,
   the checksum functions and the `fmt_*` helpers): each takes a pointer and a length, fills
   in a struct, and returns false if the header does not fit or is illegal. No I/O and no
   allocation.
3. **Decoding and reporting** (`decode_frame`, the flow table, `report_capture`): walks one
   frame down the stack and writes its line, tracks flows, and writes the whole report to a
   `FILE *`.

`src/main.c` only reads the file into memory, parses the command line with `getopt`, and
calls `report_capture`.

## Testing

- `make check` runs the Unity tests in `tests/lab-test.c`.
- `make report` writes the coverage report.
- `./build/release/myapp malformed.pcap | diff - malformed.txt`

## Wireshark

### Flow comparison

| Flow                                          | My packets | My bytes | Wireshark packets | Wireshark bytes |
| --------------------------------------------- | ---------: | -------: | ----------------: | --------------: |
| UDP 0.0.0.0:68 <> 255.255.255.255:67          |          2 |      684 |                 2 |             684 |
| UDP 68.85.2.1:67 <> 255.255.255.255:68        |          2 |      684 |                 2 |             684 |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53      |          2 |      164 |                 2 |             164 |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80    |         13 |     4403 |                13 |            4403 |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 |          1 |       82 |                 1 |              82 |

Below are the two conversation tabs inside of WireShark that matched with my parser's result
![Wireshark TCP conversation](scripts/tcp-conversation.png)
![Wireshark UDP conversation](scripts/udp-conversation.png)

After turn on `Validate the TCP checksum if possible` settings, I went through all the frame and found out that frame 15 was flag with `Checksum incorrect`

Comparing the few frames after turning off `Relative sequence numbers` settings, the sequence number now matched with what my parser showed. I believed that Wireshark prior to turning off the above settings scale the sequence number relatively so that the number that displayed were small.

On the frame 15 of `snaplen.pcap` it said `Packet size limited during capture` and my parser said `15 0.097004 TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] seq=2215467234 ack=3127851098 win=1050 len=1460 cksum=partial`. The length is the same and checksum was partial as the indication that the capture did not keep the whole segment which matched with the info that WireShark printed out.

### Disagreements found

The difference that I found was the window frame where taken the below output (day-in-the-life.pcap) for example

```
17 0.097455 TCP 68.85.2.101:49152 > 64.233.169.105:80 [.] seq=3127851098 ack=2215467234 win=502 len=0 cksum=ok
```

The `win` in WireShark is

```
17	0.097455	68.85.2.101	64.233.169.105	TCP	66	[TCP Dup ACK 12#1] 49152 → 80 [ACK] Seq=3127851098 Ack=2215467234 Win=64256 Len=0 SLE=2215468694 SRE=2215469350
```

The math matches exactly: 502 × 128 = 64256. For frame 16, 1050 is consistent with a scale factor of 1, so it remains 1050. Check the TCP Window Scale option in the SYN packets to confirm each direction’s factor.

### Questions

1. Why do the first DHCP messages come from `0.0.0.0` and go to `255.255.255.255`?

   In frames 1 and 3, the client has no assigned IP or known server, so it broadcasts from `0.0.0.0` to `255.255.255.255`.

2. The ARP request is 42 bytes and the reply is 60. Why?

   Frame 6's 42-byte request contains only Ethernet and ARP headers; frame 7's 60-byte reply is padded to Ethernet's minimum frame size (excluding FCS).

3. Which frame has a bad checksum, and what did TCP do about it? Name the frames.

   From day-in-the-life.pcap, my parser marks frame 15's checksum bad. Frame 17 is a duplicate ACK, and frame 18 retransmits the missing segment with a valid checksum.

4. What is frame 24, and what made the router send it?

   Frame 24 is an ICMP time-exceeded message from the router. The UDP probe in frame 23 reached TTL zero in transit, so the router returned it.

---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:870:test_capture_both_byte_orders:PASS
tests/lab-test.c:871:test_capture_begin_rejects_bad_headers:PASS
tests/lab-test.c:872:test_capture_truncation_and_bad_records:PASS
tests/lab-test.c:873:test_capture_status_text:PASS
tests/lab-test.c:874:test_ether_read:PASS
tests/lab-test.c:875:test_arp_read:PASS
tests/lab-test.c:876:test_ip4_read:PASS
tests/lab-test.c:877:test_tcp_read:PASS
tests/lab-test.c:878:test_udp_read:PASS
tests/lab-test.c:879:test_checksums:PASS
tests/lab-test.c:880:test_formatters:PASS
tests/lab-test.c:881:test_describe_ethernet:PASS
tests/lab-test.c:882:test_describe_arp:PASS
tests/lab-test.c:883:test_describe_ip4_malformed:PASS
tests/lab-test.c:884:test_describe_ip4_header_checksum_and_fragments:PASS
tests/lab-test.c:885:test_describe_tcp:PASS
tests/lab-test.c:886:test_describe_tcp_with_ip_options:PASS
tests/lab-test.c:887:test_describe_tcp_malformed:PASS
tests/lab-test.c:888:test_describe_tcp_header_longer_than_ip_payload:PASS
tests/lab-test.c:889:test_describe_udp:PASS
tests/lab-test.c:890:test_describe_udp_malformed:PASS
tests/lab-test.c:891:test_describe_padding_is_ignored:PASS
tests/lab-test.c:892:test_describe_snaplen_cut:PASS
tests/lab-test.c:893:test_conn_table_both_directions:PASS
tests/lab-test.c:894:test_conn_table_grows_and_dumps:PASS
tests/lab-test.c:895:test_report_full_and_summary:PASS
tests/lab-test.c:896:test_report_counts_both_directions:PASS
tests/lab-test.c:897:test_report_negative_time_offset:PASS
tests/lab-test.c:898:test_report_errors_exit_2:PASS
tests/lab-test.c:899:test_report_empty_capture:PASS
tests/lab-test.c:900:test_report_matches_malformed_txt:PASS

-----------------------
31 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:870:test_capture_both_byte_orders:PASS
tests/lab-test.c:871:test_capture_begin_rejects_bad_headers:PASS
tests/lab-test.c:872:test_capture_truncation_and_bad_records:PASS
tests/lab-test.c:873:test_capture_status_text:PASS
tests/lab-test.c:874:test_ether_read:PASS
tests/lab-test.c:875:test_arp_read:PASS
tests/lab-test.c:876:test_ip4_read:PASS
tests/lab-test.c:877:test_tcp_read:PASS
tests/lab-test.c:878:test_udp_read:PASS
tests/lab-test.c:879:test_checksums:PASS
tests/lab-test.c:880:test_formatters:PASS
tests/lab-test.c:881:test_describe_ethernet:PASS
tests/lab-test.c:882:test_describe_arp:PASS
tests/lab-test.c:883:test_describe_ip4_malformed:PASS
tests/lab-test.c:884:test_describe_ip4_header_checksum_and_fragments:PASS
tests/lab-test.c:885:test_describe_tcp:PASS
tests/lab-test.c:886:test_describe_tcp_with_ip_options:PASS
tests/lab-test.c:887:test_describe_tcp_malformed:PASS
tests/lab-test.c:888:test_describe_tcp_header_longer_than_ip_payload:PASS
tests/lab-test.c:889:test_describe_udp:PASS
tests/lab-test.c:890:test_describe_udp_malformed:PASS
tests/lab-test.c:891:test_describe_padding_is_ignored:PASS
tests/lab-test.c:892:test_describe_snaplen_cut:PASS
tests/lab-test.c:893:test_conn_table_both_directions:PASS
tests/lab-test.c:894:test_conn_table_grows_and_dumps:PASS
tests/lab-test.c:895:test_report_full_and_summary:PASS
tests/lab-test.c:896:test_report_counts_both_directions:PASS
tests/lab-test.c:897:test_report_negative_time_offset:PASS
tests/lab-test.c:898:test_report_errors_exit_2:PASS
tests/lab-test.c:899:test_report_empty_capture:PASS
tests/lab-test.c:900:test_report_matches_malformed_txt:PASS

-----------------------
31 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      337      337   100%
------------------------------------------------------------------------------
TOTAL                                          337      337   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:870:test_capture_both_byte_orders:PASS
tests/lab-test.c:871:test_capture_begin_rejects_bad_headers:PASS
tests/lab-test.c:872:test_capture_truncation_and_bad_records:PASS
tests/lab-test.c:873:test_capture_status_text:PASS
tests/lab-test.c:874:test_ether_read:PASS
tests/lab-test.c:875:test_arp_read:PASS
tests/lab-test.c:876:test_ip4_read:PASS
tests/lab-test.c:877:test_tcp_read:PASS
tests/lab-test.c:878:test_udp_read:PASS
tests/lab-test.c:879:test_checksums:PASS
tests/lab-test.c:880:test_formatters:PASS
tests/lab-test.c:881:test_describe_ethernet:PASS
tests/lab-test.c:882:test_describe_arp:PASS
tests/lab-test.c:883:test_describe_ip4_malformed:PASS
tests/lab-test.c:884:test_describe_ip4_header_checksum_and_fragments:PASS
tests/lab-test.c:885:test_describe_tcp:PASS
tests/lab-test.c:886:test_describe_tcp_with_ip_options:PASS
tests/lab-test.c:887:test_describe_tcp_malformed:PASS
tests/lab-test.c:888:test_describe_tcp_header_longer_than_ip_payload:PASS
tests/lab-test.c:889:test_describe_udp:PASS
tests/lab-test.c:890:test_describe_udp_malformed:PASS
tests/lab-test.c:891:test_describe_padding_is_ignored:PASS
tests/lab-test.c:892:test_describe_snaplen_cut:PASS
tests/lab-test.c:893:test_conn_table_both_directions:PASS
tests/lab-test.c:894:test_conn_table_grows_and_dumps:PASS
tests/lab-test.c:895:test_report_full_and_summary:PASS
tests/lab-test.c:896:test_report_counts_both_directions:PASS
tests/lab-test.c:897:test_report_negative_time_offset:PASS
tests/lab-test.c:898:test_report_errors_exit_2:PASS
tests/lab-test.c:899:test_report_empty_capture:PASS
tests/lab-test.c:900:test_report_matches_malformed_txt:PASS

-----------------------
31 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.c

```c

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

```

### lab.h

```c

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

```

### main.c

```c

#include "lab.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef TEST
#define main main_exclude
#endif

static void print_usage(FILE *to)
{
  fprintf(to, "Usage: myapp [-s] <capture>\n"
              "  -s         print only the flow summary\n"
              "  <capture>  a pcap file of Ethernet frames\n");
}

/* Read a whole file into a malloc'd buffer. Returns NULL on any failure. */
static uint8_t *slurp(const char *path, size_t *size_out)
{
  FILE *fp = fopen(path, "rb");
  if (fp == NULL)
  {
    return NULL;
  }

  size_t room = 1 << 16;
  size_t used = 0;
  uint8_t *data = malloc(room);
  while (data != NULL)
  {
    if (used == room)
    {
      uint8_t *bigger = realloc(data, room * 2);
      if (bigger == NULL)
      {
        free(data);
        data = NULL;
        break;
      }
      data = bigger;
      room *= 2;
    }
    size_t got = fread(data + used, 1, room - used, fp);
    used += got;
    if (got == 0)
    {
      break;
    }
  }

  bool failed = ferror(fp) != 0;
  fclose(fp);
  if (failed)
  {
    free(data);
    return NULL;
  }
  *size_out = used;
  return data;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    print_usage(stdout);
    return 0;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt != 's')
    {
      print_usage(stderr);
      return 1;
    }
    summary_only = true;
  }
  if (argc - optind != 1)
  {
    print_usage(stderr);
    return 1;
  }

  const char *path = argv[optind];
  size_t size = 0;
  uint8_t *data = slurp(path, &size);
  if (data == NULL)
  {
    fprintf(stderr, "myapp: cannot read %s\n", path);
    return 2;
  }

  int rc = run_report(data, size, summary_only, stdout, stderr);
  free(data);
  return rc;
}

```

## Tests Files
### lab-test.c

```c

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
  put16(ip + 10, checksum16(ip, ihl * 4));
  memcpy(ip + ihl * 4, payload, plen);
  return 14 + ihl * 4 + plen;
}

/* Re-seal the IPv4 header checksum after a test edits the header. */
static void reseal_ip(uint8_t *f)
{
  uint8_t *ip = f + 14;
  put16(ip + 10, 0);
  put16(ip + 10, checksum16(ip, (size_t)(ip[0] & 0x0f) * 4));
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
  put16(seg + 16, l4_sum(SRC_IP, DST_IP, 6, seg, seglen));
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
    uint16_t ck = l4_sum(SRC_IP, DST_IP, 17, seg, 8 + datalen);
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
    char line_[DESC_MAX];                                                         \
    conn_key_t k_;                                                                \
    (void)describe_frame((frame), (cap), (orig), line_, sizeof line_, &k_);       \
    TEST_ASSERT_EQUAL_STRING((expect), line_);                                    \
  } while (0)

/* ------------------------------ layer 1 ------------------------------ */

static void test_capture_both_byte_orders(void)
{
  uint8_t frame[60] = {1, 2, 3};
  rec_spec_t recs[2] = {{frame, 60, 60, 100, 7}, {frame, 20, 99, 101, 8}};
  uint8_t file[256];

  for (int big = 0; big < 2; big++)
  {
    size_t n = build_pcap(file, big != 0, recs, 2);
    cap_cursor_t cur;
    cap_frame_t fr;
    TEST_ASSERT_EQUAL(CAP_OK, cap_begin(&cur, file, n));
    TEST_ASSERT_EQUAL(big != 0, cur.file_is_be);
    TEST_ASSERT_EQUAL_UINT32(65535, cur.snap_limit);
    TEST_ASSERT_EQUAL(CAP_OK, cap_fetch(&cur, &fr));
    TEST_ASSERT_EQUAL_UINT32(100, fr.sec);
    TEST_ASSERT_EQUAL_UINT32(7, fr.usec);
    TEST_ASSERT_EQUAL_UINT32(60, fr.captured);
    TEST_ASSERT_EQUAL_UINT32(60, fr.wire_len);
    TEST_ASSERT_EQUAL_UINT8(3, fr.bytes[2]);
    TEST_ASSERT_EQUAL(CAP_OK, cap_fetch(&cur, &fr));
    TEST_ASSERT_EQUAL_UINT32(20, fr.captured);
    TEST_ASSERT_EQUAL_UINT32(99, fr.wire_len);
    TEST_ASSERT_EQUAL(CAP_DONE, cap_fetch(&cur, &fr));
    TEST_ASSERT_EQUAL_UINT(2, cur.count_read);
  }
}

static void test_capture_begin_rejects_bad_headers(void)
{
  uint8_t file[64];
  cap_cursor_t cur;
  size_t n = build_pcap(file, false, NULL, 0);
  TEST_ASSERT_EQUAL_UINT(24, n);

  TEST_ASSERT_EQUAL(CAP_BAD_SHORT, cap_begin(&cur, file, 0));
  TEST_ASSERT_EQUAL(CAP_BAD_SHORT, cap_begin(&cur, file, 7));
  TEST_ASSERT_EQUAL(CAP_BAD_SHORT, cap_begin(&cur, file, 23));

  uint8_t bad[24];
  memcpy(bad, file, 24);
  bad[0] ^= 0xff;
  TEST_ASSERT_EQUAL(CAP_BAD_MAGIC, cap_begin(&cur, bad, 24));

  memcpy(bad, file, 24);
  const uint8_t ng[4] = {0x0a, 0x0d, 0x0d, 0x0a};
  memcpy(bad, ng, 4);
  TEST_ASSERT_EQUAL(CAP_BAD_PCAPNG, cap_begin(&cur, bad, 24));
  TEST_ASSERT_EQUAL(CAP_BAD_PCAPNG, cap_begin(&cur, bad, 4));
  TEST_ASSERT_EQUAL(CAP_BAD_SHORT, cap_begin(&cur, bad, 3));

  memcpy(bad, file, 24);
  bad[4] = 3;
  TEST_ASSERT_EQUAL(CAP_BAD_VERSION, cap_begin(&cur, bad, 24));

  memcpy(bad, file, 24);
  bad[20] = 113;
  TEST_ASSERT_EQUAL(CAP_BAD_LINK, cap_begin(&cur, bad, 24));
}

static void test_capture_truncation_and_bad_records(void)
{
  uint8_t frame[40] = {0};
  rec_spec_t one = {frame, 40, 40, 1, 2};
  uint8_t file[128];
  size_t full = build_pcap(file, false, &one, 1);
  cap_cursor_t cur;
  cap_frame_t fr;

  TEST_ASSERT_EQUAL(CAP_OK, cap_begin(&cur, file, 24 + 10));
  TEST_ASSERT_EQUAL(CAP_BAD_RECHDR, cap_fetch(&cur, &fr));

  TEST_ASSERT_EQUAL(CAP_OK, cap_begin(&cur, file, full - 1));
  TEST_ASSERT_EQUAL(CAP_BAD_RECDATA, cap_fetch(&cur, &fr));

  rec_spec_t liar = {frame, 40, 39, 1, 2};
  size_t n = build_pcap(file, false, &liar, 1);
  TEST_ASSERT_EQUAL(CAP_OK, cap_begin(&cur, file, n));
  TEST_ASSERT_EQUAL(CAP_BAD_CAPLEN, cap_fetch(&cur, &fr));

  /* a huge caplen and origlen must not wrap any size arithmetic */
  n = build_pcap(file, false, &one, 1);
  memset(file + 24 + 8, 0xff, 8);
  TEST_ASSERT_EQUAL(CAP_OK, cap_begin(&cur, file, n));
  TEST_ASSERT_EQUAL(CAP_BAD_RECDATA, cap_fetch(&cur, &fr));
}

static void test_capture_status_text(void)
{
  for (int s = CAP_OK; s <= CAP_BAD_RECDATA; s++)
  {
    TEST_ASSERT_NOT_NULL(cap_status_text((cap_status_t)s));
    TEST_ASSERT_TRUE(strlen(cap_status_text((cap_status_t)s)) > 5);
  }
  TEST_ASSERT_NOT_NULL(strstr(cap_status_text(CAP_BAD_PCAPNG), "pcapng"));
}

/* ------------------------------ layer 2 ------------------------------ */

static void test_ether_read(void)
{
  uint8_t f[60];
  build_arp(f, 1);
  ether_t e;
  TEST_ASSERT_FALSE(ether_read(f, 13, &e));
  TEST_ASSERT_TRUE(ether_read(f, 14, &e));
  TEST_ASSERT_EQUAL_UINT16(0x0806, e.type);
  TEST_ASSERT_EQUAL_UINT8(0x00, e.to[0]);
}

static void test_arp_read(void)
{
  uint8_t f[60];
  build_arp(f, 2);
  uint8_t *a = f + 14;
  arp_msg_t arp;
  TEST_ASSERT_FALSE(arp_read(a, 27, &arp));
  TEST_ASSERT_TRUE(arp_read(a, 28, &arp));
  TEST_ASSERT_EQUAL_UINT16(2, arp.op);
  TEST_ASSERT_EQUAL_UINT32(0x44550265U, arp.spa);
  TEST_ASSERT_EQUAL_UINT32(0x44550201U, arp.tpa);
  TEST_ASSERT_EQUAL_UINT8(0x6f, arp.sha[5]);

  uint8_t bad[28];
  for (int field = 0; field < 4; field++)
  {
    memcpy(bad, a, 28);
    if (field == 0) bad[1] = 6;    /* hardware type */
    if (field == 1) bad[2] = 0x86; /* protocol type */
    if (field == 2) bad[4] = 8;    /* hardware length */
    if (field == 3) bad[5] = 16;   /* protocol length */
    TEST_ASSERT_FALSE(arp_read(bad, 28, &arp));
  }
}

static void test_ip4_read(void)
{
  uint8_t f[128];
  size_t n = build_ip(f, 17, 5, (const uint8_t[8]){0}, 8);
  uint8_t *ip = f + 14;
  size_t avail = n - 14;
  ip4_t h;

  TEST_ASSERT_TRUE(ip4_read(ip, avail, false, &h));
  TEST_ASSERT_EQUAL_UINT8(20, h.hlen);
  TEST_ASSERT_EQUAL_UINT16(28, h.tlen);
  TEST_ASSERT_EQUAL_UINT8(17, h.proto);
  TEST_ASSERT_EQUAL_UINT32(SRC_IP, h.saddr);
  TEST_ASSERT_EQUAL_UINT32(DST_IP, h.daddr);
  TEST_ASSERT_FALSE(h.mf);
  TEST_ASSERT_EQUAL_UINT16(0, h.foff);

  TEST_ASSERT_FALSE(ip4_read(ip, 19, false, &h));

  uint8_t m[40];
  memcpy(m, ip, 28);
  m[0] = 0x65;
  TEST_ASSERT_FALSE(ip4_read(m, 28, false, &h));
  m[0] = 0x44;
  TEST_ASSERT_FALSE(ip4_read(m, 28, false, &h));
  m[0] = 0x4f; /* IHL 15 = 60 bytes, past the 28 we have */
  TEST_ASSERT_FALSE(ip4_read(m, 28, false, &h));

  memcpy(m, ip, 28);
  put16(m + 2, 19);
  TEST_ASSERT_FALSE(ip4_read(m, 28, false, &h));
  put16(m + 2, 29);
  TEST_ASSERT_FALSE(ip4_read(m, 28, false, &h));
  TEST_ASSERT_TRUE(ip4_read(m, 28, true, &h));

  put16(m + 6, 0x2000 | 0x0123);
  TEST_ASSERT_TRUE(ip4_read(m, 28, true, &h));
  TEST_ASSERT_TRUE(h.mf);
  TEST_ASSERT_EQUAL_UINT16(0x0123, h.foff);
}

static void test_tcp_read(void)
{
  uint8_t f[200];
  build_tcp(f, FLAG_SYN | FLAG_ACK, 5, 0, 5);
  const uint8_t *seg = f + 34;
  tcp_t t;
  TEST_ASSERT_TRUE(tcp_read(seg, 20, &t));
  TEST_ASSERT_EQUAL_UINT16(5000, t.sport);
  TEST_ASSERT_EQUAL_UINT16(80, t.dport);
  TEST_ASSERT_EQUAL_UINT32(1, t.seq);
  TEST_ASSERT_EQUAL_UINT32(2, t.ack);
  TEST_ASSERT_EQUAL_UINT8(20, t.hlen);
  TEST_ASSERT_EQUAL_UINT8(FLAG_SYN | FLAG_ACK, t.flags);
  TEST_ASSERT_EQUAL_UINT16(1024, t.wnd);

  TEST_ASSERT_FALSE(tcp_read(seg, 19, &t));
  uint8_t m[24];
  memcpy(m, seg, 20);
  memset(m + 20, 0, 4);
  m[12] = 4 << 4;
  TEST_ASSERT_FALSE(tcp_read(m, 20, &t));
  m[12] = 6 << 4;
  TEST_ASSERT_FALSE(tcp_read(m, 20, &t));
  TEST_ASSERT_TRUE(tcp_read(m, 24, &t));
  TEST_ASSERT_EQUAL_UINT8(24, t.hlen);
}

static void test_udp_read(void)
{
  uint8_t f[100];
  build_udp(f, 5, true);
  const uint8_t *seg = f + 34;
  udp_t u;
  TEST_ASSERT_TRUE(udp_read(seg, 13, 13, &u));
  TEST_ASSERT_EQUAL_UINT16(5000, u.sport);
  TEST_ASSERT_EQUAL_UINT16(6000, u.dport);
  TEST_ASSERT_EQUAL_UINT16(13, u.len);
  TEST_ASSERT_NOT_EQUAL(0, u.csum);
  TEST_ASSERT_FALSE(udp_read(seg, 7, 13, &u));
  TEST_ASSERT_FALSE(udp_read(seg, 13, 12, &u));

  uint8_t m[8];
  memcpy(m, seg, 8);
  put16(m + 4, 7);
  TEST_ASSERT_FALSE(udp_read(m, 8, 13, &u));
}

static void test_checksums(void)
{
  /* worked example from RFC 1071 */
  const uint8_t rfc[8] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  TEST_ASSERT_EQUAL_HEX16(0x220d, checksum16(rfc, 8));
  TEST_ASSERT_EQUAL_HEX16(0xffff, checksum16(NULL, 0));

  /* odd length: the last byte is the high half of a zero padded word */
  const uint8_t odd[3] = {0x12, 0x34, 0x56};
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~(0x1234 + 0x5600), checksum16(odd, 3));

  /* carries more than once: 3 * 0xffff = 0x2fffd folds to 0xfffd + 2 = 0xffff */
  const uint8_t carry[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  TEST_ASSERT_EQUAL_HEX32(0x2fffd, sum_words(0, carry, 6));
  TEST_ASSERT_EQUAL_HEX16(0x0000, checksum16(carry, 6));
  TEST_ASSERT_EQUAL_HEX16(0xfffe, fold_sum(0x1ffffU));
  TEST_ASSERT_EQUAL_HEX16(0xfffd, fold_sum(0x10001U));
  TEST_ASSERT_EQUAL_HEX16(0x0000, fold_sum(0xffffU));

  /* a buffer containing its own checksum verifies to zero */
  uint8_t with[10] = {0x45, 0x00, 0x12, 0x34, 0x00, 0x00, 0xde, 0xad, 0xbe};
  put16(with + 4, checksum16(with, 9));
  TEST_ASSERT_EQUAL_HEX16(0, checksum16(with, 9));

  /* pseudo header: both addresses, the protocol and the length all matter */
  uint8_t seg[8] = {0, 1, 0, 2, 0, 8, 0, 0};
  uint16_t ck = l4_sum(SRC_IP, DST_IP, 17, seg, 8);
  put16(seg + 6, ck);
  TEST_ASSERT_EQUAL_HEX16(0, l4_sum(SRC_IP, DST_IP, 17, seg, 8));
  TEST_ASSERT_NOT_EQUAL(0, l4_sum(SRC_IP, DST_IP, 6, seg, 8));
  TEST_ASSERT_NOT_EQUAL(0, l4_sum(DST_IP + 1, SRC_IP, 17, seg, 8));
}

static void test_formatters(void)
{
  char buf[32];
  const uint8_t mac[6] = {0x00, 0x22, 0x5f, 0x4d, 0xAB, 0x0f};
  format_mac(buf, sizeof buf, mac);
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:ab:0f", buf);

  format_ip4(buf, sizeof buf, 0xffffffffU);
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", buf);
  format_ip4(buf, sizeof buf, 0);
  TEST_ASSERT_EQUAL_STRING("0.0.0.0", buf);
  format_ip4(buf, sizeof buf, 0x44550265U);
  TEST_ASSERT_EQUAL_STRING("68.85.2.101", buf);
  format_ip4(buf, 6, 0x44550265U);
  TEST_ASSERT_EQUAL_STRING("68.85", buf);

  format_flags(buf, sizeof buf, 0);
  TEST_ASSERT_EQUAL_STRING("none", buf);
  format_flags(buf, sizeof buf, FLAG_ACK);
  TEST_ASSERT_EQUAL_STRING(".", buf);
  format_flags(buf, sizeof buf, FLAG_SYN | FLAG_ACK);
  TEST_ASSERT_EQUAL_STRING("S.", buf);
  format_flags(buf, sizeof buf, FLAG_PSH | FLAG_ACK);
  TEST_ASSERT_EQUAL_STRING("P.", buf);
  format_flags(buf, sizeof buf, 0xff);
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", buf);
  format_flags(buf, sizeof buf, FLAG_CWR | FLAG_ECE | FLAG_URG);
  TEST_ASSERT_EQUAL_STRING("UEW", buf);
}

/* ------------------------------ layer 3: decode ------------------------------ */

static void test_describe_ethernet(void)
{
  uint8_t f[64] = {0};
  DECODE(f, 0, 0, "malformed Ethernet");
  DECODE(f, 13, 13, "malformed Ethernet");
  put16(f + 12, 0x86dd);
  DECODE(f, 60, 60, "Ethernet type=0x86dd");
  put16(f + 12, 0x0026);
  DECODE(f, 14, 14, "Ethernet type=0x0026");
}

static void test_describe_arp(void)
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

static void test_describe_ip4_malformed(void)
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

static void test_describe_ip4_header_checksum_and_fragments(void)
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

static void test_describe_tcp(void)
{
  uint8_t f[256];
  size_t n = build_tcp(f, FLAG_PSH | FLAG_ACK, 5, 10, 5);
  DECODE(f, n, n, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [P.] seq=1 ack=2 win=1024 len=10 cksum=ok");

  n = build_tcp(f, 0, 5, 0, 5);
  DECODE(f, n, n, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [none] seq=1 ack=2 win=1024 len=0 cksum=ok");

  f[14 + 20 + 4] ^= 0x10; /* corrupt the sequence number, checksum no longer verifies */
  DECODE(f, n, n, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [none] seq=268435457 ack=2 win=1024 len=0 cksum=bad");
}

static void test_describe_tcp_with_ip_options(void)
{
  uint8_t f[256];
  size_t n = build_tcp(f, FLAG_SYN, 6, 4, 7);
  TEST_ASSERT_EQUAL_UINT(14 + 28 + 24 + 4, n);
  DECODE(f, n, n, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=2 win=1024 len=4 cksum=ok");
}

static void test_describe_tcp_malformed(void)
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

static void test_describe_tcp_header_longer_than_ip_payload(void)
{
  /* the header fits in the captured bytes (Ethernet padding) but not in the datagram */
  uint8_t f[128] = {0};
  uint8_t seg[20] = {0};
  seg[12] = 6 << 4;
  size_t n = build_ip(f, 6, 5, seg, 20);
  size_t padded = n + 8;
  DECODE(f, padded, padded, "malformed TCP");
}

static void test_describe_udp(void)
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

static void test_describe_udp_malformed(void)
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

static void test_describe_padding_is_ignored(void)
{
  uint8_t f[128];
  size_t n = build_udp(f, 5, true);
  memset(f + n, 0xee, 60 - n);
  DECODE(f, 60, 60, "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok");

  n = build_tcp(f, FLAG_ACK, 5, 0, 5);
  memset(f + n, 0x77, 60 - n);
  DECODE(f, 60, 60, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [.] seq=1 ack=2 win=1024 len=0 cksum=ok");
}

static void test_describe_snaplen_cut(void)
{
  uint8_t f[256];
  size_t n = build_tcp(f, FLAG_ACK, 5, 100, 5);

  /* cut inside the payload: headers decode, checksum cannot be checked */
  DECODE(f, 60, n, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [.] seq=1 ack=2 win=1024 len=100 cksum=partial");
  /* cut in the middle of the TCP header */
  DECODE(f, 14 + 20 + 10, n, "malformed TCP");

  n = build_udp(f, 11, true);
  DECODE(f, 14 + 20 + 8 + 3, n, "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=11 cksum=partial");
  /* the same short frame with nothing cut by the snaplen is malformed */
  DECODE(f, 14 + 20 + 8 + 3, 14 + 20 + 8 + 3, "malformed IPv4");
}

/* ------------------------------ layer 3: connections ------------------------------ */

static void test_conn_table_both_directions(void)
{
  conn_table_t t;
  conn_table_init(&t);
  conn_key_t fwd = {6, SRC_IP, DST_IP, 5000, 80};
  conn_key_t rev = {6, DST_IP, SRC_IP, 80, 5000};
  conn_key_t udp = {17, SRC_IP, DST_IP, 5000, 80};
  conn_key_t other_port = {6, SRC_IP, DST_IP, 5001, 80};
  conn_key_t other_host = {6, SRC_IP, DST_IP + 1, 5000, 80};

  TEST_ASSERT_TRUE(conn_table_note(&t, &fwd, 60));
  TEST_ASSERT_TRUE(conn_table_note(&t, &rev, 1514));
  TEST_ASSERT_TRUE(conn_table_note(&t, &fwd, 54));
  TEST_ASSERT_EQUAL_UINT(1, t.used);
  TEST_ASSERT_EQUAL_UINT64(3, t.rows[0].pkts);
  TEST_ASSERT_EQUAL_UINT64(1628, t.rows[0].octets);
  TEST_ASSERT_EQUAL_UINT32(SRC_IP, t.rows[0].origin.from_ip);

  TEST_ASSERT_TRUE(conn_table_note(&t, &udp, 10));
  TEST_ASSERT_TRUE(conn_table_note(&t, &other_port, 10));
  TEST_ASSERT_TRUE(conn_table_note(&t, &other_host, 10));
  TEST_ASSERT_EQUAL_UINT(4, t.used);

  conn_table_free(&t);
  TEST_ASSERT_NULL(t.rows);
  TEST_ASSERT_EQUAL_UINT(0, t.used);
}

static void test_conn_table_grows_and_dumps(void)
{
  conn_table_t t;
  conn_table_init(&t);
  for (uint16_t p = 0; p < 20; p++)
  {
    conn_key_t k = {17, SRC_IP, DST_IP, (uint16_t)(1000 + p), 53};
    TEST_ASSERT_TRUE(conn_table_note(&t, &k, 100));
  }
  TEST_ASSERT_EQUAL_UINT(20, t.used);
  TEST_ASSERT_TRUE(t.room >= 20);

  FILE *fp = tmpfile();
  TEST_ASSERT_NOT_NULL(fp);
  conn_table_dump(&t, fp);
  rewind(fp);
  char line[128];
  TEST_ASSERT_NOT_NULL(fgets(line, sizeof line, fp));
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:1000 <> 10.0.0.2:53 packets=1 bytes=100\n", line);
  fclose(fp);
  conn_table_free(&t);

  fp = tmpfile();
  conn_table_init(&t);
  conn_key_t tcp = {6, SRC_IP, DST_IP, 1, 2};
  TEST_ASSERT_TRUE(conn_table_note(&t, &tcp, 9));
  conn_table_dump(&t, fp);
  rewind(fp);
  TEST_ASSERT_NOT_NULL(fgets(line, sizeof line, fp));
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:1 <> 10.0.0.2:2 packets=1 bytes=9\n", line);
  fclose(fp);
  conn_table_free(&t);
}

/* ------------------------------ layer 3: report ------------------------------ */

static void capture_report(const uint8_t *file, size_t n, bool summary, int *rc, char *out, size_t out_sz,
                           char *err, size_t err_sz)
{
  FILE *o = tmpfile();
  FILE *e = tmpfile();
  TEST_ASSERT_NOT_NULL(o);
  TEST_ASSERT_NOT_NULL(e);
  *rc = run_report(file, n, summary, o, e);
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
  size_t bn = build_tcp(b, FLAG_SYN, 5, 0, 5);
  size_t cn = build_tcp(c, FLAG_ACK, 5, 0, 5);
  /* flip the TTL without resealing the header: this one has a bad header checksum */
  c[14 + 8] ^= 0x01;
  rec_spec_t recs[3] = {{a, an, an, 50, 999990}, {b, bn, bn, 51, 5}, {c, cn, cn, 51, 10}};
  uint8_t file[512];
  size_t n = build_pcap(file, false, recs, 3);

  char out[1024], err[256];
  int rc;
  capture_report(file, n, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(0, rc);
  TEST_ASSERT_EQUAL_STRING("", err);
  const char *want =
      "1 0.000000 ARP request who-has 68.85.2.1 tell 68.85.2.101\n"
      "2 0.000015 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=2 win=1024 len=0 cksum=ok\n"
      "3 0.000020 IPv4 10.0.0.1 > 10.0.0.2 proto=6 bad-header-cksum\n"
      "\n"
      "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n";
  TEST_ASSERT_EQUAL_STRING(want, out);

  capture_report(file, n, true, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(0, rc);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n", out);
}

static void test_report_counts_both_directions(void)
{
  uint8_t b[256], c[256];
  size_t bn = build_tcp(b, FLAG_SYN, 5, 0, 5);
  /* a reply whose checksum is valid for the swapped addresses */
  uint8_t seg[20] = {0};
  put16(seg, 80);
  put16(seg + 2, 5000);
  seg[12] = 5 << 4;
  seg[13] = FLAG_SYN | FLAG_ACK;
  put16(seg + 16, l4_sum(DST_IP, SRC_IP, 6, seg, 20));
  size_t cn = build_ip(c, 6, 5, seg, 20);
  put32(c + 14 + 12, DST_IP);
  put32(c + 14 + 16, SRC_IP);
  reseal_ip(c);

  rec_spec_t recs[2] = {{b, bn, bn, 1, 0}, {c, cn, cn + 6, 1, 500}};
  uint8_t file[512];
  size_t n = build_pcap(file, true, recs, 2);
  char out[512], err[64];
  int rc;
  capture_report(file, n, true, &rc, out, sizeof out, err, sizeof err);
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
  capture_report(file, n, false, &rc, out, sizeof out, err, sizeof err);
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

  capture_report(file, 7, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(2, rc);
  TEST_ASSERT_EQUAL_STRING("", out);
  TEST_ASSERT_NOT_NULL(strstr(err, "shorter"));

  /* cut inside record 3's data: frames 1 and 2 are printed, no summary, error names frame 3 */
  capture_report(file, n - 5, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(2, rc);
  TEST_ASSERT_NOT_NULL(strstr(out, "2 0.000001 ARP request"));
  TEST_ASSERT_NULL(strstr(out, "3 0."));
  TEST_ASSERT_NOT_NULL(strstr(err, "frame 3"));
  TEST_ASSERT_NOT_NULL(strstr(err, "past the end"));
  TEST_ASSERT_NULL(strstr(out, "\n\n"));

  /* cut inside a record header */
  capture_report(file, 24 + 2 * (16 + an) + 4, true, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(2, rc);
  TEST_ASSERT_EQUAL_STRING("", out);
  TEST_ASSERT_NOT_NULL(strstr(err, "frame 3"));

  /* pcapng gets a specific message */
  uint8_t ng[32] = {0x0a, 0x0d, 0x0d, 0x0a};
  capture_report(ng, sizeof ng, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(2, rc);
  TEST_ASSERT_NOT_NULL(strstr(err, "pcapng"));
}

static void test_report_empty_capture(void)
{
  uint8_t file[64];
  size_t n = build_pcap(file, false, NULL, 0);
  char out[64], err[64];
  int rc;
  capture_report(file, n, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(0, rc);
  TEST_ASSERT_EQUAL_STRING("\n", out);
  capture_report(file, n, true, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL_STRING("", out);
}

/* Compare the supplied malformed.pcap with the expected output, when it is present. */
static void test_report_matches_malformed_txt(void)
{
  FILE *pc = fopen("malformed.pcap", "rb");
  FILE *tx = fopen("malformed.txt", "rb");
  if (pc == NULL || tx == NULL)
  {
    if (pc) fclose(pc);
    if (tx) fclose(tx);
    TEST_IGNORE_MESSAGE("malformed.pcap/malformed.txt not present");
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
  capture_report(cap, cn, false, &rc, out, sizeof out, err, sizeof err);
  TEST_ASSERT_EQUAL(0, rc);
  TEST_ASSERT_EQUAL_STRING(want, out);
}

int main(void)
{
  UNITY_BEGIN();
  RUN_TEST(test_capture_both_byte_orders);
  RUN_TEST(test_capture_begin_rejects_bad_headers);
  RUN_TEST(test_capture_truncation_and_bad_records);
  RUN_TEST(test_capture_status_text);
  RUN_TEST(test_ether_read);
  RUN_TEST(test_arp_read);
  RUN_TEST(test_ip4_read);
  RUN_TEST(test_tcp_read);
  RUN_TEST(test_udp_read);
  RUN_TEST(test_checksums);
  RUN_TEST(test_formatters);
  RUN_TEST(test_describe_ethernet);
  RUN_TEST(test_describe_arp);
  RUN_TEST(test_describe_ip4_malformed);
  RUN_TEST(test_describe_ip4_header_checksum_and_fragments);
  RUN_TEST(test_describe_tcp);
  RUN_TEST(test_describe_tcp_with_ip_options);
  RUN_TEST(test_describe_tcp_malformed);
  RUN_TEST(test_describe_tcp_header_longer_than_ip_payload);
  RUN_TEST(test_describe_udp);
  RUN_TEST(test_describe_udp_malformed);
  RUN_TEST(test_describe_padding_is_ignored);
  RUN_TEST(test_describe_snaplen_cut);
  RUN_TEST(test_conn_table_both_directions);
  RUN_TEST(test_conn_table_grows_and_dumps);
  RUN_TEST(test_report_full_and_summary);
  RUN_TEST(test_report_counts_both_directions);
  RUN_TEST(test_report_negative_time_offset);
  RUN_TEST(test_report_errors_exit_2);
  RUN_TEST(test_report_empty_capture);
  RUN_TEST(test_report_matches_malformed_txt);
  return UNITY_END();
}

```

## Scripts Files
Report generated on 12/04/2026 at 20:36:01


---

## End of Report

SHA-256 Hash of the report: a1e9a1e1cfb746bcb583b4adf859a545d0003346e8d179ca9fe15f14f35e8a55

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: Duahau1/cs425-p4
- The repository visibility is public.
- The workflow was triggered by Duahau1
