# `dfir-memory-triage-kit` — Volatile RAM Carver, PNG IHDR Repair & IOC Reporter


<!-- gkh-badges -->
[![CI](https://github.com/Zselyka/dfir-memory-triage-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/Zselyka/dfir-memory-triage-kit/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Zselyka/dfir-memory-triage-kit?style=flat-square&color=1F4E79)](https://github.com/Zselyka/dfir-memory-triage-kit/releases) [![License: MIT](https://img.shields.io/badge/License-MIT-374151.svg?style=flat-square)](./LICENSE) ![Python](https://img.shields.io/badge/Python-3.10%2B%20%7C%20Zero--Dep-3776AB?style=flat-square) [![Writeup](https://img.shields.io/badge/Case%20Study-khgan.com-1F4E79?style=flat-square)](https://khgan.com/writing/volatility-memory-forensics-investigation/)

> **Companion Technical Case Study**: [Volatility Memory Forensics Writeup](https://khgan.com/writing/volatility-memory-forensics-investigation/) · **Security Policy**: [`SECURITY.md`](./SECURITY.md)

A **zero-runtime-dependency** pure-Python 3 DFIR utility suite built to automate the manual memory-forensics workarounds developed during a `Win7SP1x64` Volatility 2.6.1 investigation (`MemoryDump_Lab6.raw`).

When high-level plugins fail under legacy dependencies (`chromehistory`, `envars`), analysts fall back to raw kernel file carving, process memory dumps, and byte-level artifact repair. This kit turns those ad-hoc shell and hex-editor steps into reproducible, forensically sound Python primitives with full SHA-256 Chain-of-Custody logging.

## Module Overview

| Module | Responsibility | Key Forensic Guarantees |
| :--- | :--- | :--- |
| `dfir_triage.png_repair` | Validates 8-byte PNG signatures (`89 50 4E 47 0D 0A 1A 0A`), inspects `IHDR` chunk headers & IEEE `zlib.crc32`, and repairs casing sabotage (`iHDR` → `IHDR`) | Read-only source enforcement (blocks in-place overwrites), exact byte-offset patch diffing, before/after SHA-256 JSON & Markdown change-logs |
| `dfir_triage.carver` | Scans binary RAM/process dumps for `SQLite format 3\x00` headers and extracts high-signal URLs & credential patterns (`password=`, `KEY IS`, API tokens) | Alignment-independent **ASCII + UTF-16LE** scanning, exact byte offsets, SQLite page-size validation, optional `<REDACTED>` output scrubbing |
| `dfir_triage.report` | Compiles carving outputs and PNG repair logs into structured **JSON** and **GFM Markdown** IOC / Chain-of-Custody triage reports | SHA-256 evidence register, hex-formatted artifact offsets, credential redaction enabled by default |

## Architecture

```text
dfir-memory-triage-kit/
├── pyproject.toml              # Python >= 3.10, zero external runtime dependencies
├── README.md
├── dfir_triage/
│   ├── __init__.py             # Public API exports
│   ├── png_repair.py           # RFC 2083 signature/IHDR validator, CRC-32 & surgical patcher
│   ├── carver.py               # SQLite magic carver + ASCII/UTF-16LE URL/credential scanner
│   └── report.py               # Structured JSON & Markdown IOC / Chain-of-Custody reporter
└── tests/
    └── test_dfir_triage.py     # Comprehensive pytest suite (synthetic RAM blobs & PNG streams)
```

## Quick Start

### Run the Test Suite

```bash
uv run --with pytest pytest -v tests
```

Or install in an isolated local virtual environment (zero runtime packages required):

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

### Python Usage Example

```python
from pathlib import Path
from dfir_triage import (
    build_triage_report,
    repair_png_file,
    scan_memory_file,
)

# 1. Carve SQLite headers, ASCII/UTF-16LE URLs, and volatile credential patterns
carve_summary = scan_memory_file(
    Path("3716.dmp"),
    redact_values=True,
    extract_sqlite_dir=Path("out/sqlite"),
)

# 2. Surgically repair a tampered PNG IHDR header (e.g., 0x0C: 69 -> 49)
repair_result = repair_png_file(
    input_path=Path("flag_.png"),
    output_path=Path("out/flag_repaired.png"),
    changelog_path=Path("out/png_repair_changelog.md"),
)

# 3. Emit JSON + Markdown Chain-of-Custody & IOC triage reports
report = build_triage_report(
    case_id="MEM-TRIAGE-001",
    target_profile="Win7SP1x64",
    carve_summaries=[carve_summary],
    png_repairs=[repair_result],
    redact_credentials=True,
)
json_path, md_path = report.write_reports(Path("out/reports"))
print(json_path, md_path)
```
