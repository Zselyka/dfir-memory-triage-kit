"""Structured JSON and Markdown IOC / Chain-of-Custody triage report generator."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .carver import CarveSummary
from .png_repair import PngRepairResult


@dataclass(frozen=True)
class EvidenceItem:
    """Chain-of-Custody entry recording an immutable SHA-256 digest for an artifact."""

    artifact_id: str
    filename: str
    sha256: str
    size_bytes: int
    source: str
    notes: str = ""

    @classmethod
    def from_bytes(
        cls,
        artifact_id: str,
        filename: str,
        data: bytes,
        source: str,
        notes: str = "",
    ) -> EvidenceItem:
        return cls(
            artifact_id=artifact_id,
            filename=filename,
            sha256=hashlib.sha256(data).hexdigest(),
            size_bytes=len(data),
            source=source,
            notes=notes,
        )

    @classmethod
    def from_file(
        cls,
        artifact_id: str,
        path: str | Path,
        source: str,
        notes: str = "",
    ) -> EvidenceItem:
        file_path = Path(path)
        raw = file_path.read_bytes()
        return cls.from_bytes(
            artifact_id=artifact_id,
            filename=file_path.name,
            data=raw,
            source=source,
            notes=notes,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "filename": self.filename,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "source": self.source,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class IocRecord:
    """Single Indicator of Compromise or carved forensic artifact with byte offset."""

    ioc_type: str
    value: str
    source_artifact: str
    offset: int | None = None
    encoding: str | None = None
    confidence: str = "high"
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ioc_type": self.ioc_type,
            "value": self.value,
            "source_artifact": self.source_artifact,
            "offset": self.offset,
            "offset_hex": f"0x{self.offset:08x}" if self.offset is not None else None,
            "encoding": self.encoding,
            "confidence": self.confidence,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class TriageReport:
    """Complete DFIR triage report serializable to structured JSON and GFM Markdown."""

    case_id: str
    analyst: str
    target_profile: str
    generated_utc: str
    evidence_items: tuple[EvidenceItem, ...] = field(default_factory=tuple)
    iocs: tuple[IocRecord, ...] = field(default_factory=tuple)
    png_repairs: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    summary_notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "analyst": self.analyst,
            "target_profile": self.target_profile,
            "generated_utc": self.generated_utc,
            "counts": {
                "evidence_items": len(self.evidence_items),
                "iocs": len(self.iocs),
                "png_repairs": len(self.png_repairs),
            },
            "summary_notes": list(self.summary_notes),
            "evidence_items": [item.to_dict() for item in self.evidence_items],
            "iocs": [ioc.to_dict() for ioc in self.iocs],
            "png_repairs": list(self.png_repairs),
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent) + "\n"

    def to_markdown(self) -> str:
        lines: list[str] = [
            f"## DFIR Memory Triage Report — `{self.case_id}`",
            "",
            f"- **Analyst**: {self.analyst}",
            f"- **Target OS Profile**: `{self.target_profile}`",
            f"- **Generated (UTC)**: `{self.generated_utc}`",
            f"- **Totals**: `{len(self.evidence_items)}` evidence items · "
            f"`{len(self.iocs)}` IOCs · `{len(self.png_repairs)}` PNG repair logs",
            "",
        ]

        if self.summary_notes:
            lines.extend(["### Executive Summary", ""])
            for note in self.summary_notes:
                lines.append(f"- {note}")
            lines.append("")

        lines.extend(
            [
                "### Chain-of-Custody Evidence Register",
                "",
                "| ID | Artifact | Size (Bytes) | SHA-256 Digest | Acquisition Source | Notes |",
                "| :--- | :--- | ---: | :--- | :--- | :--- |",
            ]
        )
        for ev in self.evidence_items:
            lines.append(
                f"| `{ev.artifact_id}` | `{ev.filename}` | {ev.size_bytes:,} | "
                f"`{ev.sha256}` | {ev.source} | {ev.notes} |"
            )
        lines.append("")

        lines.extend(
            [
                "### Extracted Indicators & Carved Artifacts",
                "",
                "| Type | Value | Source Artifact | Offset | Encoding | Notes |",
                "| :--- | :--- | :--- | :--- | :---: | :--- |",
            ]
        )
        for ioc in self.iocs:
            off_str = f"`0x{ioc.offset:08x}`" if ioc.offset is not None else "—"
            enc_str = f"`{ioc.encoding}`" if ioc.encoding else "—"
            safe_val = ioc.value.replace("|", "\\|")
            lines.append(
                f"| `{ioc.ioc_type}` | `{safe_val}` | `{ioc.source_artifact}` | "
                f"{off_str} | {enc_str} | {ioc.notes} |"
            )
        lines.append("")

        if self.png_repairs:
            lines.extend(
                [
                    "### PNG Artifact Repair Audit Log",
                    "",
                    "| Source | Repaired | SHA-256 Before (Prefix) | SHA-256 After (Prefix) | Patches |",
                    "| :--- | :---: | :--- | :--- | ---: |",
                ]
            )
            for rep in self.png_repairs:
                src = rep.get("source_path") or "<in-memory>"
                lines.append(
                    f"| `{src}` | `{rep['repaired']}` | "
                    f"`{rep['sha256_before'][:16]}...` | "
                    f"`{rep['sha256_after'][:16]}...` | {len(rep['patches'])} |"
                )
            lines.append("")

        return "\n".join(lines)

    def write_reports(
        self,
        output_dir: str | Path,
        *,
        stem: str = "triage_report",
    ) -> tuple[Path, Path]:
        """Write `<stem>.json` and `<stem>.md` into `output_dir` and return their paths."""
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        json_path = out / f"{stem}.json"
        md_path = out / f"{stem}.md"
        json_path.write_text(self.to_json(), encoding="utf-8")
        md_path.write_text(self.to_markdown(), encoding="utf-8")
        return json_path, md_path


def build_triage_report(
    case_id: str,
    target_profile: str,
    *,
    analyst: str = "Gan Kai Hong",
    carve_summaries: list[CarveSummary] | None = None,
    png_repairs: list[PngRepairResult] | None = None,
    extra_evidence: list[EvidenceItem] | None = None,
    extra_iocs: list[IocRecord] | None = None,
    redact_credentials: bool = True,
    summary_notes: list[str] | None = None,
) -> TriageReport:
    """Compile carving outputs and PNG repair logs into a Chain-of-Custody `TriageReport`."""
    evidence: list[EvidenceItem] = list(extra_evidence or [])
    iocs: list[IocRecord] = list(extra_iocs or [])
    repair_logs: list[dict[str, Any]] = []

    ev_counter = len(evidence) + 1
    for summary in carve_summaries or []:
        evidence.append(
            EvidenceItem(
                artifact_id=f"EV-{ev_counter:03d}",
                filename=summary.source_name,
                sha256=summary.sha256,
                size_bytes=summary.total_bytes,
                source="Memory Dump Carving",
                notes=(
                    f"{len(summary.sqlite_hits)} SQLite hits, "
                    f"{len(summary.urls)} URLs, "
                    f"{len(summary.credentials)} credential patterns"
                ),
            )
        )
        ev_counter += 1

        for hit in summary.sqlite_hits:
            iocs.append(
                IocRecord(
                    ioc_type="sqlite_header",
                    value=f"SQLite format 3 (page_size={hit.page_size}, valid={hit.header_valid})",
                    source_artifact=summary.source_name,
                    offset=hit.offset,
                    encoding="binary",
                    confidence="high" if hit.header_valid else "medium",
                    notes=f"header_sha256={hit.header_sha256[:16]}...",
                )
            )
        for url in summary.urls:
            iocs.append(
                IocRecord(
                    ioc_type="url",
                    value=url.match_text,
                    source_artifact=summary.source_name,
                    offset=url.offset,
                    encoding=url.encoding,
                    confidence="high",
                    notes=f"pattern={url.pattern_name}",
                )
            )
        for cred in summary.credentials:
            iocs.append(
                IocRecord(
                    ioc_type="credential_pattern",
                    value=cred.redacted_text if redact_credentials else cred.match_text,
                    source_artifact=summary.source_name,
                    offset=cred.offset,
                    encoding=cred.encoding,
                    confidence="high",
                    notes=f"pattern={cred.pattern_name}; redacted={redact_credentials}",
                )
            )

    for rep in png_repairs or []:
        repair_logs.append(rep.to_changelog_dict())
        src_name = Path(rep.source_path).name if rep.source_path else "repaired_artifact.png"
        dst_name = Path(rep.output_path).name if rep.output_path else f"{src_name}.repaired"
        evidence.append(
            EvidenceItem(
                artifact_id=f"EV-{ev_counter:03d}",
                filename=src_name,
                sha256=rep.sha256_before,
                size_bytes=len(rep.repaired_bytes),
                source="Pre-Repair PNG Artifact",
                notes=(
                    f"IHDR={rep.original_inspection.ihdr_type_ascii} "
                    f"({rep.original_inspection.ihdr_type_hex})"
                ),
            )
        )
        ev_counter += 1
        if rep.repaired:
            evidence.append(
                EvidenceItem(
                    artifact_id=f"EV-{ev_counter:03d}",
                    filename=dst_name,
                    sha256=rep.sha256_after,
                    size_bytes=len(rep.repaired_bytes),
                    source="Surgically Repaired PNG Copy",
                    notes=(
                        f"IHDR={rep.repaired_inspection.ihdr_type_ascii}; "
                        f"CRC valid={rep.repaired_inspection.crc_valid}"
                    ),
                )
            )
            ev_counter += 1
            for patch in rep.patches:
                iocs.append(
                    IocRecord(
                        ioc_type="corrupted_header",
                        value=f"{patch.field}: {patch.original_hex} -> {patch.repaired_hex}",
                        source_artifact=src_name,
                        offset=patch.offset,
                        encoding="binary",
                        confidence="high",
                        notes=patch.reason,
                    )
                )

    generated_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return TriageReport(
        case_id=case_id,
        analyst=analyst,
        target_profile=target_profile,
        generated_utc=generated_utc,
        evidence_items=tuple(evidence),
        iocs=tuple(iocs),
        png_repairs=tuple(repair_logs),
        summary_notes=tuple(summary_notes or ()),
    )
