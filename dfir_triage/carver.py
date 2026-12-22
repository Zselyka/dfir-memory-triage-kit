"""Binary memory-dump carver for SQLite headers, URLs, and volatile credentials.

Automates parser-independent RAM triage when high-level Volatility plugins fail:
- Carves embedded `SQLite format 3\\x00` database headers with page-size validation.
- Extracts high-signal `http://`/`https://` URLs and credential assignments
  (`password=`, `RAR password=`, `THE KEY IS`, API/auth tokens) across both
  ASCII and UTF-16LE Windows memory buffers with exact byte offsets and context.
"""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

SQLITE_MAGIC: bytes = b"SQLite format 3\x00"

# Printable ASCII and UTF-16LE string runs (handles arbitrary byte alignment in RAM).
_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{6,}")
_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")

_URL_RE = re.compile(r"https?://[^\s\"'<>\]\)\},;]{3,512}", re.IGNORECASE)

_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "password_assignment",
        re.compile(
            r"\b(?:(?:rar|zip|archive|db|user|admin)\s+)?"
            r"(?:password|passwd|pwd|passphrase)\s*[:=]\s*"
            r"([^\s\"'<>;&]{3,128})",
            re.IGNORECASE,
        ),
    ),
    (
        "key_announcement",
        re.compile(
            r"\b(?:the\s+)?(?:decryption\s+|encryption\s+|master\s+)?"
            r"key\s*(?:is|[:=])\s*"
            r"([A-Za-z0-9_\-+/=]{6,128})",
            re.IGNORECASE,
        ),
    ),
    (
        "token_assignment",
        re.compile(
            r"\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|auth[_-]?token)"
            r"\s*[:=]\s*([A-Za-z0-9_\-+/=.]{6,128})",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True)
class SqliteCarveHit:
    """Metadata for a `SQLite format 3\\x00` header discovered inside a binary blob."""

    offset: int
    page_size: int | None
    page_count: int | None
    estimated_size: int | None
    header_valid: bool
    header_sha256: str
    preview_hex: str
    extracted_path: str | None = None


@dataclass(frozen=True)
class ExtractedArtifact:
    """High-signal string artifact carved from ASCII or UTF-16LE memory regions."""

    kind: str  # "url" | "credential"
    encoding: str  # "ascii" | "utf-16le"
    offset: int
    match_text: str
    pattern_name: str
    context_snippet: str
    redacted_text: str


@dataclass(frozen=True)
class CarveSummary:
    """Aggregated carving results and SHA-256 digest for a scanned memory image."""

    source_name: str
    total_bytes: int
    sha256: str
    sqlite_hits: tuple[SqliteCarveHit, ...]
    urls: tuple[ExtractedArtifact, ...]
    credentials: tuple[ExtractedArtifact, ...]


def _is_valid_sqlite_page_size(size: int) -> bool:
    return 512 <= size <= 65536 and (size & (size - 1)) == 0


def carve_sqlite_headers(
    data: bytes,
    *,
    extract_dir: str | Path | None = None,
    max_carve_bytes: int = 16 * 1024 * 1024,
) -> list[SqliteCarveHit]:
    """Scan `data` for embedded `SQLite format 3\\x00` headers and optionally carve slices.

    Args:
        data: Raw memory dump or process dump bytes.
        extract_dir: Optional output directory where carved `.db` slices are written.
        max_carve_bytes: Safety cap on individual carved SQLite file size.
    """
    hits: list[SqliteCarveHit] = []
    out_dir = Path(extract_dir) if extract_dir is not None else None
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)

    pos = 0
    total_len = len(data)
    while True:
        offset = data.find(SQLITE_MAGIC, pos)
        if offset == -1:
            break

        header_slice = data[offset : min(offset + 100, total_len)]
        page_size: int | None = None
        page_count: int | None = None
        estimated_size: int | None = None
        header_valid = False

        if len(header_slice) >= 20:
            raw_ps = struct.unpack(">H", header_slice[16:18])[0]
            candidate_ps = 65536 if raw_ps == 1 else raw_ps
            if _is_valid_sqlite_page_size(candidate_ps):
                page_size = candidate_ps
            write_ver = header_slice[18]
            read_ver = header_slice[19]
            if len(header_slice) >= 32:
                raw_pc = struct.unpack(">I", header_slice[28:32])[0]
                if raw_pc > 0:
                    page_count = raw_pc
                    if page_size is not None:
                        estimated_size = page_size * page_count
            header_valid = (
                len(header_slice) >= 100
                and page_size is not None
                and write_ver in (1, 2)
                and read_ver in (1, 2)
            )

        extracted_path: str | None = None
        if out_dir is not None:
            carve_len = estimated_size if estimated_size is not None else (page_size or 4096)
            carve_len = min(carve_len, max_carve_bytes, total_len - offset)
            target = out_dir / f"sqlite_0x{offset:08x}.db"
            target.write_bytes(data[offset : offset + carve_len])
            extracted_path = str(target)

        hits.append(
            SqliteCarveHit(
                offset=offset,
                page_size=page_size,
                page_count=page_count,
                estimated_size=estimated_size,
                header_valid=header_valid,
                header_sha256=hashlib.sha256(header_slice).hexdigest(),
                preview_hex=" ".join(f"{b:02X}" for b in header_slice[:24]),
                extracted_path=extracted_path,
            )
        )
        pos = offset + len(SQLITE_MAGIC)

    return hits


def _iter_decoded_runs(data: bytes) -> Iterator[tuple[str, int, int, str]]:
    """Yield `(encoding, byte_start, char_stride, decoded_text)` for ASCII and UTF-16LE runs."""
    for match in _ASCII_RUN_RE.finditer(data):
        yield ("ascii", match.start(), 1, match.group(0).decode("ascii"))
    for match in _UTF16LE_RUN_RE.finditer(data):
        span_start = match.start()
        raw_span = match.group(0)
        # If a null-terminated ASCII string immediately precedes a UTF-16LE run,
        # its final printable byte + NUL terminator looks like a leading UTF-16LE char.
        if (
            span_start >= 2
            and 0x20 <= data[span_start - 1] <= 0x7E
            and 0x20 <= data[span_start - 2] <= 0x7E
        ):
            span_start += 2
            raw_span = raw_span[2:]
        if len(raw_span) >= 12:
            yield ("utf-16le", span_start, 2, raw_span.decode("utf-16le"))


def _make_context(text: str, start: int, end: int, context_chars: int) -> str:
    ctx_start = max(0, start - context_chars)
    ctx_end = min(len(text), end + context_chars)
    return text[ctx_start:ctx_end].strip()


def extract_urls(data: bytes, *, context_chars: int = 32) -> list[ExtractedArtifact]:
    """Extract `http://` and `https://` URLs from ASCII and UTF-16LE memory regions."""
    results: list[ExtractedArtifact] = []
    seen: set[tuple[int, str, str]] = set()

    for encoding, span_start, stride, decoded in _iter_decoded_runs(data):
        for match in _URL_RE.finditer(decoded):
            url = match.group(0).rstrip(".,:;)")
            if not url:
                continue
            byte_offset = span_start + match.start() * stride
            key = (byte_offset, encoding, url)
            if key in seen:
                continue
            seen.add(key)
            context = _make_context(decoded, match.start(), match.start() + len(url), context_chars)
            results.append(
                ExtractedArtifact(
                    kind="url",
                    encoding=encoding,
                    offset=byte_offset,
                    match_text=url,
                    pattern_name="http_url",
                    context_snippet=context,
                    redacted_text=url,
                )
            )

    results.sort(key=lambda item: (item.offset, item.encoding))
    return results


def extract_credentials(
    data: bytes,
    *,
    context_chars: int = 32,
    redact_values: bool = False,
) -> list[ExtractedArtifact]:
    """Extract high-signal credential & key patterns from ASCII and UTF-16LE memory regions.

    Args:
        data: Raw binary memory blob.
        context_chars: Number of surrounding decoded characters captured in `context_snippet`.
        redact_values: When True, replaces captured secret values with `<REDACTED>` in
            both `match_text` and `context_snippet`.
    """
    candidates: list[ExtractedArtifact] = []

    for encoding, span_start, stride, decoded in _iter_decoded_runs(data):
        for pattern_name, regex in _CREDENTIAL_PATTERNS:
            for match in regex.finditer(decoded):
                raw_match = match.group(0)
                secret_value = match.group(1)
                val_start = match.start(1) - match.start(0)
                val_end = match.end(1) - match.start(0)
                redacted = f"{raw_match[:val_start]}<REDACTED>{raw_match[val_end:]}"

                context = _make_context(decoded, match.start(), match.end(), context_chars)
                if redact_values:
                    display_text = redacted
                    context = context.replace(secret_value, "<REDACTED>")
                else:
                    display_text = raw_match

                byte_offset = span_start + match.start() * stride
                candidates.append(
                    ExtractedArtifact(
                        kind="credential",
                        encoding=encoding,
                        offset=byte_offset,
                        match_text=display_text,
                        pattern_name=pattern_name,
                        context_snippet=context,
                        redacted_text=redacted,
                    )
                )

    # Deduplicate overlapping pattern matches anchored at the exact same offset/encoding.
    deduped: dict[tuple[int, str], ExtractedArtifact] = {}
    for item in candidates:
        key = (item.offset, item.encoding)
        existing = deduped.get(key)
        if existing is None or len(item.match_text) > len(existing.match_text):
            deduped[key] = item

    return sorted(deduped.values(), key=lambda item: (item.offset, item.encoding))


def scan_memory_blob(
    data: bytes,
    *,
    source_name: str = "<memory>",
    context_chars: int = 32,
    redact_values: bool = False,
    extract_sqlite_dir: str | Path | None = None,
) -> CarveSummary:
    """Run SQLite carving, URL extraction, and credential scanning over a binary RAM blob."""
    return CarveSummary(
        source_name=source_name,
        total_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        sqlite_hits=tuple(carve_sqlite_headers(data, extract_dir=extract_sqlite_dir)),
        urls=tuple(extract_urls(data, context_chars=context_chars)),
        credentials=tuple(
            extract_credentials(
                data,
                context_chars=context_chars,
                redact_values=redact_values,
            )
        ),
    )


def scan_memory_file(
    path: str | Path,
    *,
    context_chars: int = 32,
    redact_values: bool = False,
    extract_sqlite_dir: str | Path | None = None,
) -> CarveSummary:
    """Read a memory dump file read-only and return its `CarveSummary`."""
    file_path = Path(path)
    data = file_path.read_bytes()
    return scan_memory_blob(
        data,
        source_name=file_path.name,
        context_chars=context_chars,
        redact_values=redact_values,
        extract_sqlite_dir=extract_sqlite_dir,
    )
