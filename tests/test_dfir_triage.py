"""Comprehensive pytest suite for dfir-memory-triage-kit."""

from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

import pytest

from dfir_triage import (
    IHDR_TYPE_OFFSET,
    PNG_SIGNATURE,
    SQLITE_MAGIC,
    EvidenceItem,
    PngFormatError,
    build_triage_report,
    carve_sqlite_headers,
    compute_chunk_crc,
    extract_credentials,
    extract_urls,
    inspect_png_bytes,
    repair_png_bytes,
    repair_png_file,
    scan_memory_blob,
    scan_memory_file,
    sha256_bytes,
    validate_png_signature,
)


def _make_valid_png(width: int = 16, height: int = 16) -> bytes:
    """Build a minimal, RFC 2083 compliant 1x1-style PNG byte stream."""
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_crc = struct.pack(">I", compute_chunk_crc(b"IHDR", ihdr_data))
    ihdr_chunk = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + ihdr_crc

    # Single scanline (filter byte 0 + RGB pixel data) compressed with zlib
    raw_scanlines = b"".join(b"\x00" + (b"\x00\x00\x00" * width) for _ in range(height))
    idat_data = zlib.compress(raw_scanlines)
    idat_crc = struct.pack(">I", compute_chunk_crc(b"IDAT", idat_data))
    idat_chunk = struct.pack(">I", len(idat_data)) + b"IDAT" + idat_data + idat_crc

    iend_crc = struct.pack(">I", compute_chunk_crc(b"IEND", b""))
    iend_chunk = struct.pack(">I", 0) + b"IEND" + iend_crc

    return PNG_SIGNATURE + ihdr_chunk + idat_chunk + iend_chunk


def _make_sqlite_header(page_size: int = 4096, page_count: int = 12) -> bytes:
    """Build a realistic 100-byte SQLite 3 database file header."""
    header = bytearray(100)
    header[0:16] = SQLITE_MAGIC
    encoded_ps = 1 if page_size == 65536 else page_size
    struct.pack_into(">H", header, 16, encoded_ps)
    header[18] = 1  # file format write version
    header[19] = 1  # file format read version
    struct.pack_into(">I", header, 28, page_count)
    return bytes(header)


# ---------------------------------------------------------------------------
# PNG Signature, IHDR Inspection & Surgical Repair Tests
# ---------------------------------------------------------------------------


def test_png_valid_passes_untouched() -> None:
    valid = _make_valid_png(32, 24)
    assert validate_png_signature(valid) is True

    insp = inspect_png_bytes(valid)
    assert insp.signature_valid is True
    assert insp.ihdr_length == 13
    assert insp.ihdr_type_bytes == b"IHDR"
    assert insp.ihdr_type_hex == "49 48 44 52"
    assert insp.is_ihdr_case_corrupted is False
    assert insp.crc_valid is True
    assert insp.width == 32
    assert insp.height == 24

    res = repair_png_bytes(valid)
    assert res.repaired is False
    assert res.patches == ()
    assert res.repaired_bytes == valid
    assert res.sha256_before == res.sha256_after == sha256_bytes(valid)


def test_png_ihdr_single_byte_sabotage_repair_preserves_original_crc() -> None:
    """Simulates flag_.png sabotage: byte 0x0C flipped 0x49 ('I') -> 0x69 ('i')."""
    valid = _make_valid_png(64, 48)
    sabotaged = bytearray(valid)
    assert sabotaged[IHDR_TYPE_OFFSET] == 0x49
    sabotaged[IHDR_TYPE_OFFSET] = 0x69  # 'iHDR' -> 69 48 44 52
    sabotaged_bytes = bytes(sabotaged)

    before = inspect_png_bytes(sabotaged_bytes)
    assert before.ihdr_type_ascii == "iHDR"
    assert before.ihdr_type_hex == "69 48 44 52"
    assert before.is_ihdr_case_corrupted is True
    assert before.crc_valid is False
    assert before.crc_matches_canonical_ihdr is True

    res = repair_png_bytes(sabotaged_bytes)
    assert res.repaired is True
    assert res.repaired_bytes == valid
    assert res.sha256_before == sha256_bytes(sabotaged_bytes)
    assert res.sha256_after == sha256_bytes(valid)
    assert res.sha256_before != res.sha256_after

    # Original CRC already matched canonical IHDR, so only IHDR.type should be patched.
    assert len(res.patches) == 1
    patch = res.patches[0]
    assert patch.offset == 0x0C
    assert patch.field == "IHDR.type"
    assert patch.original_hex == "69 48 44 52"
    assert patch.repaired_hex == "49 48 44 52"
    assert patch.changed_bytes == (
        {
            "offset": 0x0C,
            "offset_hex": "0x0000000c",
            "before_hex": "69",
            "after_hex": "49",
        },
    )
    assert res.repaired_inspection.crc_valid is True
    assert res.repaired_inspection.ihdr_type_bytes == b"IHDR"


def test_png_ihdr_lowercase_and_corrupted_crc_recomputed() -> None:
    """Tests repairing both chunk type casing (`ihdr` -> `IHDR`) and broken CRC-32."""
    valid = _make_valid_png(10, 10)
    corrupted = bytearray(valid)
    corrupted[0x0C:0x10] = b"ihdr"
    # Deliberately corrupt CRC-32 bytes at offset 0x1D..0x20
    corrupted[0x1D:0x21] = b"\xDE\xAD\xBE\xEF"

    res = repair_png_bytes(bytes(corrupted), update_crc=True)
    assert res.repaired is True
    assert len(res.patches) == 2
    assert res.patches[0].field == "IHDR.type"
    assert res.patches[1].field == "IHDR.crc32"
    assert res.patches[1].offset == 0x1D
    assert res.repaired_inspection.crc_valid is True
    assert res.repaired_bytes == valid


def test_png_repair_all_critical_chunks_optional_pass() -> None:
    valid = _make_valid_png(4, 4)
    corrupted = bytearray(valid)
    corrupted[0x0C:0x10] = b"iHDR"
    iend_pos = bytes(corrupted).rfind(b"IEND")
    assert iend_pos != -1
    corrupted[iend_pos : iend_pos + 4] = b"iEND"

    res = repair_png_bytes(bytes(corrupted), repair_all_critical_casing=True)
    assert res.repaired is True
    assert {p.field for p in res.patches} == {"IHDR.type", "IEND.type"}
    assert res.repaired_bytes == valid


def test_png_invalid_signature_rejected() -> None:
    bad = b"\xFF\xD8\xFF\xE0" + b"\x00" * 40
    assert validate_png_signature(bad) is False
    with pytest.raises(PngFormatError, match="Invalid PNG signature"):
        inspect_png_bytes(bad)
    with pytest.raises(PngFormatError, match="Truncated PNG buffer"):
        inspect_png_bytes(b"\x89PNG")


def test_png_repair_file_writes_changelog_and_blocks_inplace_overwrite(
    tmp_path: Path,
) -> None:
    valid = _make_valid_png(8, 8)
    broken = bytearray(valid)
    broken[0x0C] = 0x69

    src = tmp_path / "corrupt_artifact.png"
    dst = tmp_path / "repaired_artifact.png"
    log_json = tmp_path / "repair_log.json"
    log_md = tmp_path / "repair_log.md"
    src.write_bytes(bytes(broken))

    with pytest.raises(ValueError, match="in-place overwrite"):
        repair_png_file(src, src)

    res_json = repair_png_file(src, dst, changelog_path=log_json)
    assert dst.read_bytes() == valid
    assert src.read_bytes() == bytes(broken)  # Original evidence untouched!

    parsed = json.loads(log_json.read_text(encoding="utf-8"))
    assert parsed["repaired"] is True
    assert parsed["sha256_before"] == sha256_bytes(bytes(broken))
    assert parsed["sha256_after"] == sha256_bytes(valid)
    assert parsed["patches"][0]["offset_hex"] == "0x0000000c"

    res_md = repair_png_file(src, tmp_path / "repaired_2.png", changelog_path=log_md)
    md_text = log_md.read_text(encoding="utf-8")
    assert res_md.sha256_before in md_text
    assert res_md.sha256_after in md_text
    assert "`0x0000000c`" in md_text


# ---------------------------------------------------------------------------
# Binary Memory Carver Tests (SQLite, ASCII & UTF-16LE URLs & Credentials)
# ---------------------------------------------------------------------------


def test_carve_sqlite_headers_from_synthetic_ram_blob(tmp_path: Path) -> None:
    hdr_4k = _make_sqlite_header(page_size=4096, page_count=3) + b"\xAB" * 200
    hdr_64k = _make_sqlite_header(page_size=65536, page_count=2) + b"\xCD" * 64

    prefix = b"\x00\xFF\x13\x37" * 32  # 128 bytes
    mid_noise = b"\x90" * 512
    ram_blob = prefix + hdr_4k + mid_noise + hdr_64k + b"\x00" * 64

    out_dir = tmp_path / "carved_sqlite"
    hits = carve_sqlite_headers(ram_blob, extract_dir=out_dir)

    assert len(hits) == 2
    assert hits[0].offset == len(prefix)
    assert hits[0].page_size == 4096
    assert hits[0].page_count == 3
    assert hits[0].estimated_size == 12288
    assert hits[0].header_valid is True
    assert hits[0].extracted_path is not None
    assert Path(hits[0].extracted_path).read_bytes().startswith(SQLITE_MAGIC)

    assert hits[1].offset == len(prefix) + len(hdr_4k) + len(mid_noise)
    assert hits[1].page_size == 65536
    assert hits[1].page_count == 2
    assert hits[1].estimated_size == 131072
    assert hits[1].header_valid is True


def test_extract_urls_and_credentials_ascii_and_utf16le_exact_offsets() -> None:
    ascii_url = b"visit https://example.invalid/paste/demo01 for details"
    utf16_url = "mirror https://cloud.example.invalid/doc/9981 ".encode("utf-16le")
    ascii_cred = b"ENV: RAR password=SynthArchivePass_991 end"
    utf16_key = "mail body: THE KEY IS SynthCloudKey-AlphaBeta990123!".encode("utf-16le")
    ascii_tok = b"cfg API_KEY=tok_demo_001122334455;"

    # Deliberately introduce an odd-byte spacer before UTF-16LE blocks to verify
    # alignment-independent scanning.
    blob = (
        b"\x00" * 16
        + ascii_url
        + b"\x00\xFF\x00"  # 3 bytes -> odd alignment!
        + utf16_url
        + b"\x00\x00"
        + ascii_cred
        + b"\x00\xFE\x00"
        + utf16_key
        + b"\x00\x00"
        + ascii_tok
        + b"\x00" * 8
    )

    urls = extract_urls(blob)
    assert len(urls) == 2

    u_ascii = next(u for u in urls if u.encoding == "ascii")
    u_utf16 = next(u for u in urls if u.encoding == "utf-16le")

    assert u_ascii.match_text == "https://example.invalid/paste/demo01"
    assert blob[u_ascii.offset : u_ascii.offset + 8] == b"https://"

    assert u_utf16.match_text == "https://cloud.example.invalid/doc/9981"
    assert blob[u_utf16.offset : u_utf16.offset + 16] == "https://".encode("utf-16le")

    creds = extract_credentials(blob, redact_values=False)
    assert len(creds) == 3

    by_pattern = {c.pattern_name: c for c in creds}
    assert set(by_pattern) == {"password_assignment", "key_announcement", "token_assignment"}

    pw = by_pattern["password_assignment"]
    assert pw.encoding == "ascii"
    assert "SynthArchivePass_991" in pw.match_text
    assert pw.redacted_text == "RAR password=<REDACTED>"
    assert blob[pw.offset : pw.offset + 12] == b"RAR password"

    key_hit = by_pattern["key_announcement"]
    assert key_hit.encoding == "utf-16le"
    assert "SynthCloudKey-AlphaBeta990123" in key_hit.match_text
    assert key_hit.redacted_text == "THE KEY IS <REDACTED>"
    assert blob[key_hit.offset : key_hit.offset + 20] == "THE KEY IS".encode("utf-16le")

    # Verify redact_values=True scrubs secret payloads from both match and context
    redacted_creds = extract_credentials(blob, redact_values=True)
    for item in redacted_creds:
        assert "SynthArchivePass_991" not in item.match_text
        assert "SynthArchivePass_991" not in item.context_snippet
        assert "SynthCloudKey-AlphaBeta990123" not in item.match_text
        assert "SynthCloudKey-AlphaBeta990123" not in item.context_snippet
        assert "<REDACTED>" in item.match_text


def test_scan_memory_file_end_to_end(tmp_path: Path) -> None:
    ram_path = tmp_path / "proc_sample.dmp"
    payload = (
        b"\x00" * 64
        + _make_sqlite_header(4096, 4)
        + b"\x00" * 32
        + b"https://paste.example.invalid/sample02\x00"
        + "password=SyntheticEnvPass77".encode("utf-16le")
    )
    ram_path.write_bytes(payload)

    summary = scan_memory_file(ram_path)
    assert summary.source_name == "proc_sample.dmp"
    assert summary.total_bytes == len(payload)
    assert summary.sha256 == sha256_bytes(payload)
    assert len(summary.sqlite_hits) == 1
    assert len(summary.urls) == 1
    assert len(summary.credentials) == 1
    assert summary.credentials[0].encoding == "utf-16le"


# ---------------------------------------------------------------------------
# Structured JSON & Markdown IOC / Chain-of-Custody Report Tests
# ---------------------------------------------------------------------------


def test_build_and_write_triage_report_json_and_markdown(tmp_path: Path) -> None:
    ram_blob = (
        b"\x00" * 32
        + _make_sqlite_header(4096, 5)
        + b"\x00" * 16
        + b"https://paste.example.invalid/hop1\x00"
        + b"RAR password=SynthTestSecret_404\x00"
    )
    summary = scan_memory_blob(ram_blob, source_name="3716_synthetic.dmp")

    broken_png = bytearray(_make_valid_png(12, 12))
    broken_png[0x0C] = 0x69
    src_png = tmp_path / "flag_synthetic.png"
    dst_png = tmp_path / "flag_synthetic_fixed.png"
    src_png.write_bytes(bytes(broken_png))
    repair_res = repair_png_file(src_png, dst_png)

    baseline_ev = EvidenceItem.from_bytes(
        artifact_id="EV-000",
        filename="MemoryDump_Synthetic.raw",
        data=ram_blob,
        source="Volatile RAM Capture",
        notes="Read-only lab image",
    )

    report = build_triage_report(
        case_id="DFIR-LAB-006",
        target_profile="Win7SP1x64",
        analyst="Gan Kai Hong",
        carve_summaries=[summary],
        png_repairs=[repair_res],
        extra_evidence=[baseline_ev],
        redact_credentials=True,
        summary_notes=[
            "Bypassed broken high-level plugins with raw SQLite and process-memory carving.",
            "Surgically repaired PNG IHDR header byte 0x0C (69 -> 49).",
        ],
    )

    json_path, md_path = report.write_reports(tmp_path / "reports", stem="case_triage")
    assert json_path.exists()
    assert md_path.exists()

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["case_id"] == "DFIR-LAB-006"
    assert parsed["target_profile"] == "Win7SP1x64"
    assert parsed["counts"]["evidence_items"] == 4
    assert parsed["counts"]["png_repairs"] == 1
    assert parsed["counts"]["iocs"] == 4  # 1 sqlite + 1 url + 1 cred + 1 corrupted_header

    # Credentials must be redacted in report output when redact_credentials=True
    raw_json = json_path.read_text(encoding="utf-8")
    raw_md = md_path.read_text(encoding="utf-8")
    assert "SynthTestSecret_404" not in raw_json
    assert "SynthTestSecret_404" not in raw_md
    assert "RAR password=<REDACTED>" in raw_md
    assert repair_res.sha256_before in raw_md
    assert repair_res.sha256_after in raw_md
    assert "## DFIR Memory Triage Report" in raw_md
    assert "### Chain-of-Custody Evidence Register" in raw_md
    assert "### Extracted Indicators & Carved Artifacts" in raw_md
