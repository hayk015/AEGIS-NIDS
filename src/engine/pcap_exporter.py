"""
Wireshark-compatible libpcap (.pcap) binary exporter for AEGIS-NIDS.
Constructs valid global & packet headers with Ethernet II / IPv4 / TCP or UDP frames.
"""
import socket
import struct
import time


def _ipv4_checksum(header_bytes: bytes) -> int:
    if len(header_bytes) % 2 == 1:
        header_bytes += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(header_bytes) // 2), header_bytes))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_flow_pcap(
    src_ip: str = "192.168.1.100",
    dst_ip: str = "10.0.0.1",
    src_port: int = 49152,
    dst_port: int = 80,
    protocol: int = 6,
    label: str = "BENIGN",
    packet_count: int = 3,
) -> bytes:
    """
    Generates a valid libpcap (.pcap) byte stream for a 5-tuple flow
    that can be opened directly in Wireshark or tcpdump.
    """
    # Libpcap Global Header (24 bytes, little-endian, Ethernet linktype=1)
    global_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

    try:
        src_bytes = socket.inet_aton(str(src_ip))
    except OSError:
        src_bytes = socket.inet_aton("192.168.1.100")

    try:
        dst_bytes = socket.inet_aton(str(dst_ip))
    except OSError:
        dst_bytes = socket.inet_aton("10.0.0.1")

    sport = max(0, min(65535, int(src_port or 49152)))
    dport = max(0, min(65535, int(dst_port or 80)))
    proto = 17 if str(protocol).upper() in ("17", "UDP") else 6

    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    base_ts = time.time()
    packets = bytearray(global_hdr)

    for idx in range(max(1, min(20, int(packet_count)))):
        payload = f"AEGIS-NIDS FLOW EXPORT | idx={idx} | verdict={label}".encode("ascii", errors="replace")

        if proto == 17:
            udp_len = 8 + len(payload)
            l4_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0) + payload
        else:
            flags = 0x02 if idx == 0 else (0x18 if idx < packet_count - 1 else 0x11)
            l4_hdr = struct.pack(
                "!HHIIBBHHH",
                sport, dport,
                1000 + idx * len(payload), 1 if idx > 0 else 0,
                0x50, flags, 65535, 0, 0
            ) + payload

        total_len = 20 + len(l4_hdr)
        ip_no_cksum = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, total_len, 100 + idx, 0x4000, 64, proto, 0, src_bytes, dst_bytes
        )
        cksum = _ipv4_checksum(ip_no_cksum)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, total_len, 100 + idx, 0x4000, 64, proto, cksum, src_bytes, dst_bytes
        )

        frame = eth_hdr + ip_hdr + l4_hdr
        ts = base_ts + idx * 0.005
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)
        pkt_hdr = struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame))
        packets.extend(pkt_hdr)
        packets.extend(frame)

    return bytes(packets)
