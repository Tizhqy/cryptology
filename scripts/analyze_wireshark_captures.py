"""Pure-Python Wireshark .pcapng inspector and 4-algorithm handshake byte overhead analyzer.

Inspects .pcapng capture files under captures/ to verify plaintext visibility in insecure
captures vs opaque ciphertext in secure captures, and estimates the difference between
application frame bytes and L2-L4 Wireshark packet bytes
(including Ethernet/IPv4/TCP headers, pure TCP ACKs, and MTU/MSS=1460 segmentation).
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]

PCAPNG_SHB = 0x0A0D0D0A
PCAPNG_IDB = 0x00000001
PCAPNG_EPB = 0x00000006
PCAPNG_SPB = 0x00000003

LINKTYPE_NULL = 0       # BSD/Npcap loopback (4-byte family header)
LINKTYPE_ETHERNET = 1   # Standard Ethernet (14-byte MAC header)
LINKTYPE_RAW = 101      # Raw IP
LINKTYPE_LINUX_SLL = 113  # Linux cooked capture `any` interface (16-byte header)
LINKTYPE_LINUX_SLL2 = 276  # Linux cooked v2 `dumpcap -i any` (20-byte header)

ETHERNET_IPV4_TCP_HEADER_BYTES = 14 + 20 + 20  # 54 bytes
STANDARD_TCP_MSS_BYTES = 1460


def parse_pcapng_summary(path: str | Path, target_port: int = 5050) -> dict[str, Any]:
    """Parse a .pcapng file and extract packet counts, wire bytes, and TCP port payload markers."""
    file_path = Path(path)
    raw = file_path.read_bytes()
    offset = 0
    endian = "<"
    link_types: list[int] = []

    packet_count = 0
    total_captured_bytes = 0
    tcp_port_packets = 0
    tcp_port_wire_bytes = 0
    tcp_payload_stream = bytearray()

    while offset + 8 <= len(raw):
        block_type = struct.unpack_from(endian + "I", raw, offset)[0]
        if block_type == PCAPNG_SHB:
            if offset + 12 > len(raw):
                break
            bom = struct.unpack_from("<I", raw, offset + 8)[0]
            endian = "<" if bom == 0x1A2B3C4D else ">"
        block_total_len = struct.unpack_from(endian + "I", raw, offset + 4)[0]
        if block_total_len < 12 or offset + block_total_len > len(raw):
            break

        body = raw[offset + 8 : offset + block_total_len - 4]

        if block_type == PCAPNG_IDB and len(body) >= 8:
            link_type = struct.unpack_from(endian + "H", body, 0)[0]
            link_types.append(link_type)
        elif block_type == PCAPNG_EPB and len(body) >= 20:
            iface_id, _ts_hi, _ts_lo, cap_len, orig_len = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            pkt_data = body[20 : 20 + cap_len]
            packet_count += 1
            total_captured_bytes += orig_len
            lt = link_types[iface_id] if iface_id < len(link_types) else LINKTYPE_ETHERNET
            matched, tcp_payload = _extract_tcp_payload(pkt_data, lt, target_port)
            if matched:
                tcp_port_packets += 1
                tcp_port_wire_bytes += orig_len
                tcp_payload_stream.extend(tcp_payload)

        offset += block_total_len

    stream_bytes = bytes(tcp_payload_stream)
    has_pdf_magic = b"%PDF-" in stream_bytes
    has_encrypted_flag = b'"encrypted":true' in stream_bytes
    has_text_msg_type = b'"message_type":"text"' in stream_bytes
    has_handshake_frames = (
        b'"message_type":"server_public_key"' in stream_bytes
        or b'"message_type":"key_exchange"' in stream_bytes
    )

    return {
        "file": str(file_path.relative_to(REPO_ROOT))
        if file_path.is_relative_to(REPO_ROOT)
        else str(file_path),
        "total_packets": packet_count,
        "total_captured_bytes": total_captured_bytes,
        "tcp_port": target_port,
        "tcp_port_packets": tcp_port_packets,
        "tcp_port_wire_bytes": tcp_port_wire_bytes,
        "tcp_payload_bytes": len(stream_bytes),
        "contains_plaintext_pdf_header": has_pdf_magic,
        "contains_encrypted_frames": has_encrypted_flag,
        "contains_text_frames": has_text_msg_type,
        "contains_handshake_frames": has_handshake_frames,
    }


def _extract_tcp_payload(
    packet: bytes, link_type: int, target_port: int
) -> tuple[bool, bytes]:
    ip_offset = 0
    if link_type == LINKTYPE_ETHERNET:
        if len(packet) < 14:
            return False, b""
        eth_type = struct.unpack_from("!H", packet, 12)[0]
        if eth_type != 0x0800:  # IPv4
            return False, b""
        ip_offset = 14
    elif link_type == LINKTYPE_NULL:
        if len(packet) < 4:
            return False, b""
        ip_offset = 4
    elif link_type == LINKTYPE_LINUX_SLL:
        ip_offset = 16
    elif link_type == LINKTYPE_LINUX_SLL2:
        ip_offset = 20
    elif link_type == LINKTYPE_RAW:
        ip_offset = 0
    else:
        return False, b""

    if len(packet) < ip_offset + 20:
        return False, b""
    version_ihl = packet[ip_offset]
    version = version_ihl >> 4
    if version != 4:
        return False, b""
    ihl = (version_ihl & 0x0F) * 4
    total_ip_len = struct.unpack_from("!H", packet, ip_offset + 2)[0]
    protocol = packet[ip_offset + 9]
    if protocol != 6 or ihl < 20:  # TCP
        return False, b""

    tcp_offset = ip_offset + ihl
    if len(packet) < tcp_offset + 20:
        return False, b""
    src_port, dst_port = struct.unpack_from("!HH", packet, tcp_offset)
    if target_port not in (src_port, dst_port):
        return False, b""

    data_offset = ((packet[tcp_offset + 12] >> 4) & 0x0F) * 4
    if data_offset < 20:
        return False, b""
    payload_start = tcp_offset + data_offset
    # Windows can capture large outbound TCP buffers before segmentation.
    # IPv4 total length is then zero. Use only bytes present in this EPB.
    if total_ip_len == 0 and len(packet) - ip_offset > 1500:
        total_ip_len = len(packet) - ip_offset
    payload_end = min(len(packet), ip_offset + total_ip_len)
    if payload_start >= payload_end:
        return True, b""
    return True, packet[payload_start:payload_end]


def compute_handshake_overhead_table() -> list[dict[str, Any]]:
    """Compute theoretical vs Wireshark L2-L4 packet size breakdown across all 4 methods."""
    # Measured from the two TCP connections in each client_secure_*.pcapng:
    # (server_public_key_bytes, client_key_exchange_bytes, server_complete_bytes)
    profiles = [
        ("rsa-oaep", 759, 361, 193),
        ("dh-2048", 563, 360, 192),
        ("ecdh", 368, 165, 189),
        ("ml-kem-768", 1495, 1196, 195),
    ]
    rows: list[dict[str, Any]] = []
    for method, srv_hello_b, cli_ke_b, srv_done_b in profiles:
        app_total = srv_hello_b + cli_ke_b + srv_done_b
        # Count TCP data segments required under Ethernet MTU=1500 (MSS=1460)
        data_segments = (
            ((srv_hello_b + STANDARD_TCP_MSS_BYTES - 1) // STANDARD_TCP_MSS_BYTES)
            + ((cli_ke_b + STANDARD_TCP_MSS_BYTES - 1) // STANDARD_TCP_MSS_BYTES)
            + ((srv_done_b + STANDARD_TCP_MSS_BYTES - 1) // STANDARD_TCP_MSS_BYTES)
        )
        ack_segments = 3  # One TCP ACK per handshake flight
        total_tcp_packets = data_segments + ack_segments
        l2_l4_overhead = total_tcp_packets * ETHERNET_IPV4_TCP_HEADER_BYTES
        rows.append({
            "method": method,
            "server_hello_frame_bytes": srv_hello_b,
            "client_key_exchange_frame_bytes": cli_ke_b,
            "key_confirm_frame_bytes": srv_done_b,
            "application_frame_bytes": app_total,
            "mss_1460_data_segments": data_segments,
            "tcp_ack_segments": ack_segments,
            "l2_l4_header_overhead_bytes": l2_l4_overhead,
            "wireshark_key_exchange_wire_bytes": app_total + l2_l4_overhead,
        })
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Inspect Wireshark .pcapng captures and print 4-method handshake byte breakdown"
    )
    parser.add_argument("--captures-dir", default=str(REPO_ROOT / "captures"))
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    cap_dir = Path(args.captures_dir)
    pcap_files = sorted(cap_dir.rglob("*.pcapng")) if cap_dir.exists() else []
    parsed_captures = [parse_pcapng_summary(p, target_port=args.port) for p in pcap_files]
    overhead_table = compute_handshake_overhead_table()

    if args.json:
        print(
            json.dumps(
                {"captures": parsed_captures, "handshake_overhead_breakdown": overhead_table},
                indent=2,
            )
        )
        return

    print("=== Handshake Frame Bytes vs Estimated Ethernet/IPv4/TCP Wire Bytes ===")
    hdr = (
        f"{'Method':<12} {'SrvHello(B)':>11} {'CliKEX(B)':>10} {'Confirm(B)':>10} "
        f"{'AppFrame(B)':>12} {'DataSegs':>8} {'L2-L4(B)':>9} {'Wireshark(B)':>13}"
    )
    print(hdr)
    print("-" * len(hdr))
    for r in overhead_table:
        print(
            f"{r['method']:<12} {r['server_hello_frame_bytes']:>11} "
            f"{r['client_key_exchange_frame_bytes']:>10} {r['key_confirm_frame_bytes']:>10} "
            f"{r['application_frame_bytes']:>12} {r['mss_1460_data_segments']:>8} "
            f"{r['l2_l4_header_overhead_bytes']:>9} {r['wireshark_key_exchange_wire_bytes']:>13}"
        )

    print(f"\n=== Discovered .pcapng Files in {cap_dir} ({len(parsed_captures)}) ===")
    for cap in parsed_captures:
        print(
            f"- {cap['file']}: packets={cap['total_packets']} "
            f"(port {cap['tcp_port']}: {cap['tcp_port_packets']} pkts, {cap['tcp_port_wire_bytes']} wire B, "
            f"payload={cap['tcp_payload_bytes']} B, plaintext_pdf={cap['contains_plaintext_pdf_header']}, "
            f"encrypted_flag={cap['contains_encrypted_frames']})"
        )


if __name__ == "__main__":
    main()
