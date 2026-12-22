"""DFIR Memory Triage Kit — pure-stdlib forensic utilities.

Provides:
- RFC 2083 PNG signature/IHDR inspection, IEEE CRC-32 validation, and surgical
  casing repair with SHA-256 forensic change-logs (`dfir_triage.png_repair`).
- Raw memory-dump binary scanning for embedded SQLite headers plus ASCII and
  UTF-16LE URL/credential extraction with exact byte offsets (`dfir_triage.carver`).
- Structured JSON and Markdown IOC / Chain-of-Custody triage report generation
  (`dfir_triage.report`).
"""

from .carver import (
    SQLITE_MAGIC,
    CarveSummary,
    ExtractedArtifact,
    SqliteCarveHit,
    carve_sqlite_headers,
    extract_credentials,
    extract_urls,
    scan_memory_blob,
    scan_memory_file,
)
from .png_repair import (
    IHDR_CHUNK_OFFSET,
    IHDR_EXPECTED_LENGTH,
    IHDR_EXPECTED_TYPE,
    IHDR_TYPE_OFFSET,
    PNG_SIGNATURE,
    BytePatch,
    PngFormatError,
    PngInspection,
    PngRepairResult,
    compute_chunk_crc,
    inspect_png_bytes,
    repair_png_bytes,
    repair_png_file,
    sha256_bytes,
    validate_png_signature,
)
from .report import (
    EvidenceItem,
    IocRecord,
    TriageReport,
    build_triage_report,
)

__all__ = [
    "PNG_SIGNATURE",
    "IHDR_CHUNK_OFFSET",
    "IHDR_TYPE_OFFSET",
    "IHDR_EXPECTED_LENGTH",
    "IHDR_EXPECTED_TYPE",
    "PngFormatError",
    "PngInspection",
    "BytePatch",
    "PngRepairResult",
    "sha256_bytes",
    "validate_png_signature",
    "compute_chunk_crc",
    "inspect_png_bytes",
    "repair_png_bytes",
    "repair_png_file",
    "SQLITE_MAGIC",
    "SqliteCarveHit",
    "ExtractedArtifact",
    "CarveSummary",
    "carve_sqlite_headers",
    "extract_urls",
    "extract_credentials",
    "scan_memory_blob",
    "scan_memory_file",
    "EvidenceItem",
    "IocRecord",
    "TriageReport",
    "build_triage_report",
]
