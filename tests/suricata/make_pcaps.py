"""Build synthetic captures to test the Suricata rules. Nothing is sent on the network."""
import socket
import struct
from pathlib import Path


def ip_checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(protocol, payload, src="192.168.1.10", dst="192.168.1.1"):
    def header(checksum):
        return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64,
                           protocol, checksum, socket.inet_aton(src), socket.inet_aton(dst))

    ethernet = bytes.fromhex("020000000001020000000002") + b"\x08\x00"
    return ethernet + header(ip_checksum(header(0))) + payload


def dns_query(name, ident):
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    message = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + question + b"\0\0\x01\0\x01"
    udp = struct.pack("!HHHH", 40000 + ident, 53, 8 + len(message), 0) + message
    return ipv4(17, udp)


def pings(size, count):
    packets = []
    for sequence in range(1, count + 1):
        body = struct.pack("!HH", 1, sequence) + bytes(size)
        checksum = ip_checksum(struct.pack("!BBH", 8, 0, 0) + body)
        packets.append(ipv4(1, struct.pack("!BBH", 8, 0, checksum) + body))
    return packets


def write_pcap(path, packets):
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for second, packet in enumerate(packets):
        data += struct.pack("<IIII", 1_800_000_000 + second, 0, len(packet), len(packet)) + packet
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(data)


def queries(label, count):
    return [dns_query(f"{label}.example.test", i) for i in range(1, count + 1)]


root = Path(__file__).parent
write_pcap(root / "positive/dns_long_labels.pcap", queries("a1" * 25, 12))
write_pcap(root / "negative/dns_short_names.pcap", queries("www", 12))
write_pcap(root / "negative/dns_few_long_labels.pcap", queries("a1" * 25, 9))
write_pcap(root / "positive/icmp_large_pings.pcap", pings(600, 12))
write_pcap(root / "negative/icmp_normal_pings.pcap", pings(56, 12))
write_pcap(root / "negative/icmp_few_large_pings.pcap", pings(600, 4))
