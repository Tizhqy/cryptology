"""Unit tests for the Day 12 Wireshark .pcapng parser and handshake overhead analyzer."""

from __future__ import annotations

import struct
from pathlib import Path

from scripts.analyze_wireshark_captures import (
    compute_handshake_overhead_table,
    parse_pcapng_summary,
)


def _build_minimal_ethernet_ipv4_tcp_pcapng(port: int, payload: bytes) -> bytes:
    # Ethernet (14B) + IPv4 (20B) + TCP (20B) + payload
    ip_total_len = 20 + 20 + len(payload)
    eth_hdr = b"\x00" * 12 + struct.pack("!H", 0x0800)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        1,
        0,
        64,
        6,  # TCP
        0,
        b"\x7f\x00\x00\x01",
        b"\x7f\x00\x00\x01",
    )
    tcp_hdr = struct.pack("!HHIIBBHHH", 51000, port, 1, 1, 0x50, 0x18, 8192, 0, 0)
    pkt = eth_hdr + ip_hdr + tcp_hdr + payload

    # SHB (28B)
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb_len = 12 + len(shb_body)
    shb = struct.pack("<II", 0x0A0D0D0A, shb_len) + shb_body + struct.pack("<I", shb_len)

    # IDB (20B, LINKTYPE_ETHERNET = 1)
    idb_body = struct.pack("<HHI", 1, 0, 65535)
    idb_len = 12 + len(idb_body)
    idb = struct.pack("<II", 0x00000001, idb_len) + idb_body + struct.pack("<I", idb_len)

    # EPB
    padded_pkt = pkt + (b"\x00" * ((4 - (len(pkt) % 4)) % 4))
    epb_body = struct.pack("<IIIII", 0, 0, 0, len(pkt), len(pkt)) + padded_pkt
    epb_len = 12 + len(epb_body)
    epb = struct.pack("<II", 0x00000006, epb_len) + epb_body + struct.pack("<I", epb_len)

    return shb + idb + epb


def test_handshake_overhead_table_accounts_for_mlkem_mss_segmentation() -> None:
    rows = {r["method"]: r for r in compute_handshake_overhead_table()}
    assert set(rows.keys()) == {"rsa-oaep", "dh-2048", "ecdh", "ml-kem-768"}

    # ECDH fits in 3 single-MSS data segments, whereas ML-KEM-768 (1495 B server_hello > 1460 MSS) uses 4
    assert rows["ecdh"]["application_frame_bytes"] == 722
    assert rows["ecdh"]["mss_1460_data_segments"] == 3
    assert rows["ml-kem-768"]["application_frame_bytes"] == 2886
    assert rows["ml-kem-768"]["mss_1460_data_segments"] == 4
    assert rows["ml-kem-768"]["wireshark_key_exchange_wire_bytes"] > rows["ecdh"]["wireshark_key_exchange_wire_bytes"]


def test_windows_wifi_large_send_offload_preserves_pdf_marker(tmp_path) -> None:
    payload = b"%PDF-1.4" + b"x" * 4088
    capture = bytearray(_build_minimal_ethernet_ipv4_tcp_pcapng(5050, payload))
    # Section header + interface description + EPB header + Ethernet + IPv4 offset.
    struct.pack_into("!H", capture, 28 + 20 + 28 + 14 + 2, 0)
    path = tmp_path / "offload.pcapng"
    path.write_bytes(capture)
    summary = parse_pcapng_summary(path)
    assert summary["tcp_payload_bytes"] == len(payload)
    assert summary["contains_plaintext_pdf_header"]


def test_parse_pcapng_detects_plaintext_and_encrypted_markers(tmp_path) -> None:
    insecure_pcap = tmp_path / "sample_insecure.pcapng"
    insecure_pcap.write_bytes(
        _build_minimal_ethernet_ipv4_tcp_pcapng(
            5050, b'{"message_type":"text"}%PDF-1.4 sample'
        )
    )
    summary = parse_pcapng_summary(insecure_pcap, target_port=5050)
    assert summary["tcp_port_packets"] == 1
    assert summary["contains_plaintext_pdf_header"] is True
    assert summary["contains_text_frames"] is True
    assert summary["contains_encrypted_frames"] is False

    existing_capture = Path(__file__).resolve().parents[2] / "captures" / "insecure-client.pcapng"
    if existing_capture.exists():
        real_summary = parse_pcapng_summary(existing_capture, target_port=5050)
        assert real_summary["total_packets"] > 0
