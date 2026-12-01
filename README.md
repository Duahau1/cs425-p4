# P4 - Packet Capture and Analysis

- Name: Van Nguyen
- Email: vannguyen599@u.boisestate.edu
- Class: CS425-001

## Known Bugs or Issues

- TODO: add anything else you find.

## Experience

TODO: Describe your experience with the project (struggles, breakthroughs, etc.).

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
- `./build/release/myapp p4-captures/malformed.pcap | diff - p4-captures/malformed.txt`

## Wireshark

### Flow comparison

| Flow                                          | My packets | My bytes | Wireshark packets | Wireshark bytes |
| --------------------------------------------- | ---------: | -------: | ----------------: | --------------: |
| UDP 0.0.0.0:68 <> 255.255.255.255:67          |          2 |      684 |              TODO |            TODO |
| UDP 68.85.2.1:67 <> 255.255.255.255:68        |          2 |      684 |              TODO |            TODO |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53      |          2 |      164 |              TODO |            TODO |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80    |         13 |     4403 |              TODO |            TODO |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 |          1 |       82 |              TODO |            TODO |

### Disagreements found

TODO: What disagreed with Wireshark, what caused it, and how you fixed it. Write "none"
if everything matched.

### Questions

1. Why do the first DHCP messages come from `0.0.0.0` and go to `255.255.255.255`?

   TODO

2. The ARP request is 42 bytes and the reply is 60. Why?

   TODO

3. Which frame has a bad checksum, and what did TCP do about it? Name the frames.

   TODO

4. What is frame 24, and what made the router send it?

   TODO
