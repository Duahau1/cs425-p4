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
- `./build/release/myapp p4-captures/malformed.pcap | diff - p4-captures/malformed.txt`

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
