"""RFC 2083 PNG signature validator and surgical IHDR/critical-chunk repair tool.

Designed for forensically sound artifact recovery: original evidence bytes are
never mutated in place, every byte-level patch is logged with exact offsets,
IEEE 802.3 CRC-32 checksums are verified/recomputed via `zlib.crc32`, and full
SHA-256 digests are recorded before and after repair.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PNG_SIGNATURE: bytes = b"\x89PNG\r\n\x1a\n"  # 89 50 4E 47 0D 0A 1A 0A
IHDR_CHUNK_OFFSET: int = 8
IHDR_TYPE_OFFSET: int = 12  # 0x0C
IHDR_DATA_OFFSET: int = 16  # 0x10
IHDR_EXPECTED_LENGTH: int = 13
IHDR_EXPECTED_TYPE: bytes = b"IHDR"  # 49 48 44 52
CRITICAL_CHUNK_TYPES: frozenset[bytes] = frozenset({b"IHDR", b"PLTE", b"IDAT", b"IEND"})


class PngFormatError(ValueError):
    """Raised when input data violates structural PNG signature or chunk bounds."""


@dataclass(frozen=True)
class PngInspection:
    """Snapshot of a PNG stream's signature and leading IHDR chunk integrity."""

    signature_valid: bool
    ihdr_length: int
    ihdr_type_bytes: bytes
    ihdr_type_ascii: str
    ihdr_type_hex: str
    is_ihdr_case_corrupted: bool
    stored_crc: int
    computed_crc: int
    crc_valid: bool
    expected_ihdr_crc: int
    crc_matches_canonical_ihdr: bool
    width: int | None
    height: int | None
    sha256: str


@dataclass(frozen=True)
class BytePatch:
    """Immutable record of a surgical byte modification performed on an artifact."""

    offset: int
    field: str
    original_hex: str
    repaired_hex: str
    reason: str
    changed_bytes: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "offset_hex": f"0x{self.offset:08x}",
            "field": self.field,
            "original_hex": self.original_hex,
            "repaired_hex": self.repaired_hex,
            "reason": self.reason,
            "changed_bytes": list(self.changed_bytes),
        }


@dataclass(frozen=True)
class PngRepairResult:
    """Forensic repair outcome including repaired bytes, SHA-256 digests, and change-log."""

    repaired_bytes: bytes
    repaired: bool
    sha256_before: str
    sha256_after: str
    original_inspection: PngInspection
    repaired_inspection: PngInspection
    patches: tuple[BytePatch, ...]
    timestamp_utc: str
    source_path: str | None = None
    output_path: str | None = None

    def to_changelog_dict(self) -> dict[str, Any]:
        """Serialize the repair audit record into a JSON-compatible dictionary."""
        return {
            "timestamp_utc": self.timestamp_utc,
            "source_path": self.source_path,
            "output_path": self.output_path,
            "repaired": self.repaired,
            "sha256_before": self.sha256_before,
            "sha256_after": self.sha256_after,
            "ihdr_before": {
                "type_ascii": self.original_inspection.ihdr_type_ascii,
                "type_hex": self.original_inspection.ihdr_type_hex,
                "length": self.original_inspection.ihdr_length,
                "stored_crc": f"0x{self.original_inspection.stored_crc:08x}",
                "computed_crc": f"0x{self.original_inspection.computed_crc:08x}",
                "crc_valid": self.original_inspection.crc_valid,
                "crc_matches_canonical_ihdr": self.original_inspection.crc_matches_canonical_ihdr,
            },
            "ihdr_after": {
                "type_ascii": self.repaired_inspection.ihdr_type_ascii,
                "type_hex": self.repaired_inspection.ihdr_type_hex,
                "length": self.repaired_inspection.ihdr_length,
                "stored_crc": f"0x{self.repaired_inspection.stored_crc:08x}",
                "computed_crc": f"0x{self.repaired_inspection.computed_crc:08x}",
                "crc_valid": self.repaired_inspection.crc_valid,
                "dimensions": (
                    f"{self.repaired_inspection.width}x{self.repaired_inspection.height}"
                    if self.repaired_inspection.width is not None
                    else None
                ),
            },
            "patches": [patch.to_dict() for patch in self.patches],
        }

    def to_changelog_markdown(self) -> str:
        """Render a concise Markdown forensic change-log with SHA-256 hashes and patches."""
        lines = [
            "## PNG Forensic Repair Change-Log",
            "",
            f"- **Timestamp (UTC)**: `{self.timestamp_utc}`",
            f"- **Source Artifact**: `{self.source_path or '<in-memory>'}`",
            f"- **Repaired Artifact**: `{self.output_path or '<in-memory>'}`",
            f"- **Modification Applied**: `{self.repaired}`",
            f"- **SHA-256 (Before)**: `{self.sha256_before}`",
            f"- **SHA-256 (After)**: `{self.sha256_after}`",
            f"- **IHDR Before**: `{self.original_inspection.ihdr_type_ascii}` "
            f"(`{self.original_inspection.ihdr_type_hex}`), "
            f"CRC `0x{self.original_inspection.stored_crc:08x}` "
            f"(valid=`{self.original_inspection.crc_valid}`)",
            f"- **IHDR After**: `{self.repaired_inspection.ihdr_type_ascii}` "
            f"(`{self.repaired_inspection.ihdr_type_hex}`), "
            f"CRC `0x{self.repaired_inspection.stored_crc:08x}` "
            f"(valid=`{self.repaired_inspection.crc_valid}`)",
            "",
        ]
        if self.patches:
            lines.extend(
                [
                    "### Byte-Level Patch Log",
                    "",
                    "| Offset | Field | Original Hex | Repaired Hex | Rationale |",
                    "| :--- | :--- | :--- | :--- | :--- |",
                ]
            )
            for patch in self.patches:
                lines.append(
                    f"| `0x{patch.offset:08x}` | `{patch.field}` | "
                    f"`{patch.original_hex}` | `{patch.repaired_hex}` | {patch.reason} |"
                )
        else:
            lines.append("No byte modifications were required; PNG header and CRC-32 were valid.")
        lines.append("")
        return "\n".join(lines)


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of `data`."""
    return hashlib.sha256(data).hexdigest()


def _format_hex(raw: bytes) -> str:
    return " ".join(f"{b:02X}" for b in raw)


def _diff_bytes(base_offset: int, before: bytes, after: bytes) -> tuple[dict[str, Any], ...]:
    diffs: list[dict[str, Any]] = []
    for idx, (b_old, b_new) in enumerate(zip(before, after)):
        if b_old != b_new:
            off = base_offset + idx
            diffs.append(
                {
                    "offset": off,
                    "offset_hex": f"0x{off:08x}",
                    "before_hex": f"{b_old:02X}",
                    "after_hex": f"{b_new:02X}",
                }
            )
    return tuple(diffs)


def validate_png_signature(data: bytes) -> bool:
    """Verify the 8-byte RFC 2083 PNG magic signature (`89 50 4E 47 0D 0A 1A 0A`)."""
    return len(data) >= len(PNG_SIGNATURE) and data[: len(PNG_SIGNATURE)] == PNG_SIGNATURE


def compute_chunk_crc(chunk_type: bytes, chunk_data: bytes) -> int:
    """Compute unsigned 32-bit IEEE CRC-32 over PNG `chunk_type + chunk_data`."""
    if len(chunk_type) != 4:
        raise ValueError(f"PNG chunk type must be exactly 4 bytes, got {len(chunk_type)}")
    return zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF


def inspect_png_bytes(data: bytes) -> PngInspection:
    """Inspect a PNG byte buffer's 8-byte signature and leading IHDR chunk integrity."""
    if len(data) < len(PNG_SIGNATURE):
        raise PngFormatError(
            f"Truncated PNG buffer: expected at least 8 signature bytes, got {len(data)}"
        )
    if not validate_png_signature(data):
        raise PngFormatError(
            f"Invalid PNG signature: expected {_format_hex(PNG_SIGNATURE)}, "
            f"got {_format_hex(data[:8])}"
        )

    min_chunk_header = IHDR_CHUNK_OFFSET + 8  # length (4) + type (4)
    if len(data) < min_chunk_header:
        raise PngFormatError(
            f"Truncated PNG buffer: missing first chunk header (length={len(data)})"
        )

    ihdr_length = struct.unpack(">I", data[IHDR_CHUNK_OFFSET:IHDR_TYPE_OFFSET])[0]
    ihdr_type = data[IHDR_TYPE_OFFSET:IHDR_DATA_OFFSET]
    crc_offset = IHDR_DATA_OFFSET + ihdr_length
    chunk_end = crc_offset + 4

    if len(data) < chunk_end:
        raise PngFormatError(
            f"Truncated first PNG chunk: declares {ihdr_length} data bytes "
            f"(requires {chunk_end} total bytes, buffer has {len(data)})"
        )

    ihdr_data = data[IHDR_DATA_OFFSET:crc_offset]
    stored_crc = struct.unpack(">I", data[crc_offset:chunk_end])[0]
    computed_crc = compute_chunk_crc(ihdr_type, ihdr_data)
    expected_ihdr_crc = compute_chunk_crc(IHDR_EXPECTED_TYPE, ihdr_data)

    is_case_corrupted = (
        ihdr_type != IHDR_EXPECTED_TYPE and ihdr_type.upper() == IHDR_EXPECTED_TYPE
    )

    width: int | None = None
    height: int | None = None
    if ihdr_length == IHDR_EXPECTED_LENGTH:
        width, height = struct.unpack(">II", ihdr_data[:8])

    return PngInspection(
        signature_valid=True,
        ihdr_length=ihdr_length,
        ihdr_type_bytes=ihdr_type,
        ihdr_type_ascii=ihdr_type.decode("latin-1"),
        ihdr_type_hex=_format_hex(ihdr_type),
        is_ihdr_case_corrupted=is_case_corrupted,
        stored_crc=stored_crc,
        computed_crc=computed_crc,
        crc_valid=(stored_crc == computed_crc),
        expected_ihdr_crc=expected_ihdr_crc,
        crc_matches_canonical_ihdr=(stored_crc == expected_ihdr_crc),
        width=width,
        height=height,
        sha256=sha256_bytes(data),
    )


def repair_png_bytes(
    data: bytes,
    *,
    update_crc: bool = True,
    repair_all_critical_casing: bool = False,
) -> PngRepairResult:
    """Detect and surgically repair case-corrupted PNG IHDR (and optional critical) chunks.

    Args:
        data: Raw input PNG bytes (treated strictly read-only).
        update_crc: If True, recomputes and patches the 4-byte chunk CRC-32 whenever
            the stored CRC does not match the repaired canonical chunk header + data.
        repair_all_critical_casing: If True, also walks subsequent chunks to repair
            case-corrupted critical chunk headers (`PLTE`, `IDAT`, `IEND`).

    Returns:
        `PngRepairResult` containing the repaired bytes, before/after SHA-256 digests,
        inspections, and exact byte-level patches.
    """
    original = inspect_png_bytes(data)
    if original.ihdr_length != IHDR_EXPECTED_LENGTH:
        raise PngFormatError(
            f"Unexpected IHDR length {original.ihdr_length}; RFC 2083 requires 13 bytes"
        )
    if original.ihdr_type_bytes.upper() != IHDR_EXPECTED_TYPE:
        raise PngFormatError(
            f"Leading chunk type {original.ihdr_type_ascii!r} ({original.ihdr_type_hex}) "
            f"is not an IHDR casing variant and cannot be repaired safely"
        )

    buf = bytearray(data)
    patches: list[BytePatch] = []

    if original.is_ihdr_case_corrupted:
        before_type = bytes(buf[IHDR_TYPE_OFFSET:IHDR_DATA_OFFSET])
        buf[IHDR_TYPE_OFFSET:IHDR_DATA_OFFSET] = IHDR_EXPECTED_TYPE
        patches.append(
            BytePatch(
                offset=IHDR_TYPE_OFFSET,
                field="IHDR.type",
                original_hex=_format_hex(before_type),
                repaired_hex=_format_hex(IHDR_EXPECTED_TYPE),
                reason=(
                    f"Restored critical PNG header chunk type from "
                    f"'{before_type.decode('latin-1')}' to 'IHDR' (RFC 2083 ancillary bit fix)"
                ),
                changed_bytes=_diff_bytes(IHDR_TYPE_OFFSET, before_type, IHDR_EXPECTED_TYPE),
            )
        )

    ihdr_crc_offset = IHDR_DATA_OFFSET + IHDR_EXPECTED_LENGTH
    ihdr_data = bytes(buf[IHDR_DATA_OFFSET:ihdr_crc_offset])
    expected_crc = compute_chunk_crc(IHDR_EXPECTED_TYPE, ihdr_data)
    current_crc = struct.unpack(">I", buf[ihdr_crc_offset : ihdr_crc_offset + 4])[0]

    if update_crc and current_crc != expected_crc:
        old_crc_bytes = bytes(buf[ihdr_crc_offset : ihdr_crc_offset + 4])
        new_crc_bytes = struct.pack(">I", expected_crc)
        buf[ihdr_crc_offset : ihdr_crc_offset + 4] = new_crc_bytes
        patches.append(
            BytePatch(
                offset=ihdr_crc_offset,
                field="IHDR.crc32",
                original_hex=_format_hex(old_crc_bytes),
                repaired_hex=_format_hex(new_crc_bytes),
                reason=(
                    f"Recomputed IEEE CRC-32 over canonical IHDR type + 13-byte payload "
                    f"(0x{current_crc:08x} -> 0x{expected_crc:08x})"
                ),
                changed_bytes=_diff_bytes(ihdr_crc_offset, old_crc_bytes, new_crc_bytes),
            )
        )

    if repair_all_critical_casing:
        cursor = ihdr_crc_offset + 4
        while cursor + 12 <= len(buf):
            chunk_len = struct.unpack(">I", buf[cursor : cursor + 4])[0]
            type_start = cursor + 4
            data_start = cursor + 8
            crc_start = data_start + chunk_len
            next_cursor = crc_start + 4
            if next_cursor > len(buf):
                break
            raw_type = bytes(buf[type_start:data_start])
            upper_type = raw_type.upper()
            if upper_type in CRITICAL_CHUNK_TYPES and raw_type != upper_type:
                buf[type_start:data_start] = upper_type
                patches.append(
                    BytePatch(
                        offset=type_start,
                        field=f"{upper_type.decode('ascii')}.type",
                        original_hex=_format_hex(raw_type),
                        repaired_hex=_format_hex(upper_type),
                        reason=(
                            f"Restored critical PNG chunk type from "
                            f"'{raw_type.decode('latin-1')}' to '{upper_type.decode('ascii')}'"
                        ),
                        changed_bytes=_diff_bytes(type_start, raw_type, upper_type),
                    )
                )
                chunk_payload = bytes(buf[data_start:crc_start])
                recalc_crc = compute_chunk_crc(upper_type, chunk_payload)
                stored_chunk_crc = struct.unpack(">I", buf[crc_start:next_cursor])[0]
                if update_crc and stored_chunk_crc != recalc_crc:
                    old_b = bytes(buf[crc_start:next_cursor])
                    new_b = struct.pack(">I", recalc_crc)
                    buf[crc_start:next_cursor] = new_b
                    patches.append(
                        BytePatch(
                            offset=crc_start,
                            field=f"{upper_type.decode('ascii')}.crc32",
                            original_hex=_format_hex(old_b),
                            repaired_hex=_format_hex(new_b),
                            reason=(
                                f"Recomputed IEEE CRC-32 for {upper_type.decode('ascii')} "
                                f"(0x{stored_chunk_crc:08x} -> 0x{recalc_crc:08x})"
                            ),
                            changed_bytes=_diff_bytes(crc_start, old_b, new_b),
                        )
                    )
            cursor = next_cursor

    repaired_bytes = bytes(buf)
    repaired_inspection = inspect_png_bytes(repaired_bytes)
    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return PngRepairResult(
        repaired_bytes=repaired_bytes,
        repaired=bool(patches),
        sha256_before=original.sha256,
        sha256_after=repaired_inspection.sha256,
        original_inspection=original,
        repaired_inspection=repaired_inspection,
        patches=tuple(patches),
        timestamp_utc=timestamp,
    )


def repair_png_file(
    input_path: str | Path,
    output_path: str | Path,
    *,
    changelog_path: str | Path | None = None,
    update_crc: bool = True,
    repair_all_critical_casing: bool = False,
) -> PngRepairResult:
    """Repair a PNG file into a new evidence copy and optionally emit a change-log.

    Raises:
        ValueError: If `output_path` points to the same file as `input_path`, preventing
            destructive mutation of original forensic evidence.
    """
    src = Path(input_path)
    dst = Path(output_path)
    if src.resolve() == dst.resolve():
        raise ValueError(
            "Refusing in-place overwrite of forensic evidence: output_path must differ from input_path"
        )

    raw_bytes = src.read_bytes()
    base_result = repair_png_bytes(
        raw_bytes,
        update_crc=update_crc,
        repair_all_critical_casing=repair_all_critical_casing,
    )

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(base_result.repaired_bytes)

    result = PngRepairResult(
        repaired_bytes=base_result.repaired_bytes,
        repaired=base_result.repaired,
        sha256_before=base_result.sha256_before,
        sha256_after=base_result.sha256_after,
        original_inspection=base_result.original_inspection,
        repaired_inspection=base_result.repaired_inspection,
        patches=base_result.patches,
        timestamp_utc=base_result.timestamp_utc,
        source_path=str(src),
        output_path=str(dst),
    )

    if changelog_path is not None:
        log_path = Path(changelog_path)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        if log_path.suffix.lower() == ".json":
            log_path.write_text(
                json.dumps(result.to_changelog_dict(), indent=2) + "\n",
                encoding="utf-8",
            )
        else:
            log_path.write_text(result.to_changelog_markdown(), encoding="utf-8")

    return result
