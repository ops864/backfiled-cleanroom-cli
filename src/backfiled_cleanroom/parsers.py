"""Format-aware local file classification and parsing for enterprise operational archives."""

from __future__ import annotations

import csv
import email
from email import policy as email_policy
import io
import json
from pathlib import Path
from typing import Any, Callable


OPERATIONAL_TEXT_EXTS = {
    ".txt",
    ".md",
    ".markdown",
    ".log",
    ".rst",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".sql",
    ".py",
    ".ts",
    ".js",
    ".xml",
    ".html",
    ".htm",
}

STRUCTURED_EXTS = {".csv", ".tsv", ".json", ".jsonl", ".ndjson"}
EMAIL_EXTS = {".eml"}
CAD_TEXT_EXTS = {".step", ".stp", ".ifc", ".dxf"}

MEDIA_BLOAT_EXTS = {
    ".mp4",
    ".mkv",
    ".mov",
    ".avi",
    ".wmv",
    ".flv",
    ".webm",
    ".m4v",
    ".mp3",
    ".wav",
    ".flac",
    ".aac",
    ".ogg",
    ".iso",
    ".dmg",
    ".vmdk",
    ".exe",
    ".dll",
    ".msi",
    ".pkg",
    ".deb",
    ".rpm",
}

ARCHIVE_CONTAINER_EXTS = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"}

SYSTEM_HINTS: dict[str, tuple[str, ...]] = {
    "email": (".eml", "mail", "gmail", "outlook", "exchange", "inbox", "mbox"),
    "chat": ("slack", "teams", "discord", "chat", "messages"),
    "cad_bim": (".step", ".stp", ".ifc", ".dxf", ".dwg", ".rvt", "procore", "autodesk", "bim", "cad", "blueprint", "drawing"),
    "estimating": ("estimate", "bid", "takeoff", "quote", "rfq", "bom", "change_order", "change-order"),
    "accounting_erp": ("quickbooks", "netsuite", "sap", "oracle", "invoice", "ledger", "gl_", "recon", "accounting", "erp", "payroll"),
    "crm": ("salesforce", "hubspot", "crm", "deal", "opportunity", "pipeline", "account"),
    "ticketing_support": ("zendesk", "intercom", "jira", "linear", "servicenow", "ticket", "issue", "incident"),
    "field_service": ("servicetitan", "work_order", "workorder", "dispatch", "hvac", "maintenance", "cmms"),
    "code_vcs": ("github", "gitlab", "pull_request", "pr_", "commit", "repo", ".py", ".ts", ".js", ".sql"),
}


def classify_file_kind(path: Path) -> str:
    """Classify a file into operational_structured, operational_text, email, cad_header, media_bloat, archive, or binary."""
    ext = path.suffix.lower()
    if ext in EMAIL_EXTS:
        return "email"
    if ext in STRUCTURED_EXTS:
        return "operational_structured"
    if ext in CAD_TEXT_EXTS:
        return "cad_header"
    if ext in OPERATIONAL_TEXT_EXTS:
        return "operational_text"
    if ext in MEDIA_BLOAT_EXTS:
        return "media_bloat"
    if ext in ARCHIVE_CONTAINER_EXTS:
        return "archive_container"
    return "binary_other"


def infer_system_tags(rel_path: str) -> list[str]:
    """Infer linked operational system categories from relative path and extension."""
    lower = rel_path.lower()
    tags: list[str] = []
    for system_name, markers in SYSTEM_HINTS.items():
        if any(marker in lower for marker in markers):
            tags.append(system_name)
    return tags or ["general_docs"]


def safe_read_text(path: Path, max_bytes: int = 25 * 1024 * 1024) -> str | None:
    """Read UTF-8/latin-1 text safely up to max_bytes; returns None if binary NUL bytes dominate."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if len(raw) > max_bytes:
        raw = raw[:max_bytes]
    if b"\x00" in raw[:4096]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def transform_json_value(
    value: Any,
    transform_fn: Callable[[str, str | None], str],
    key_hint: str | None = None,
) -> Any:
    """Recursively transform JSON string fields while preserving structure and passing key names as context hints."""
    if isinstance(value, str):
        return transform_fn(value, key_hint)
    if isinstance(value, list):
        return [transform_json_value(item, transform_fn, key_hint) for item in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            # Keep keys intact unless they themselves contain emails/PII; transform values with key context.
            clean_key = transform_fn(k, None) if ("@" in k or any(ch.isdigit() for ch in k)) else k
            out[clean_key] = transform_json_value(v, transform_fn, str(k))
        return out
    return value


def transform_file_content(
    path: Path,
    text: str,
    transform_fn: Callable[[str, str | None], str],
) -> str:
    """Apply format-aware transformation preserving CSV columns, JSON schemas, EML headers, and CAD geometry."""
    ext = path.suffix.lower()

    if ext in {".csv", ".tsv"}:
        delimiter = "\t" if ext == ".tsv" else ","
        reader = csv.reader(io.StringIO(text), delimiter=delimiter)
        rows = list(reader)
        if not rows:
            return text
        headers = rows[0]
        output = io.StringIO()
        writer = csv.writer(output, delimiter=delimiter, lineterminator="\n")
        writer.writerow(headers)
        for row in rows[1:]:
            transformed_row: list[str] = []
            for idx, cell in enumerate(row):
                col_hint = headers[idx] if idx < len(headers) else None
                transformed_row.append(transform_fn(cell, col_hint))
            writer.writerow(transformed_row)
        return output.getvalue()

    if ext == ".json":
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return transform_fn(text, None)
        transformed = transform_json_value(parsed, transform_fn)
        return json.dumps(transformed, indent=2, ensure_ascii=False) + "\n"

    if ext in {".jsonl", ".ndjson"}:
        out_lines: list[str] = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
                transformed = transform_json_value(parsed, transform_fn)
                out_lines.append(json.dumps(transformed, ensure_ascii=False))
            except json.JSONDecodeError:
                out_lines.append(transform_fn(line, None))
        return "\n".join(out_lines) + ("\n" if out_lines else "")

    if ext == ".eml":
        try:
            msg = email.message_from_string(text, policy=email_policy.default)
        except Exception:
            return transform_fn(text, None)
        header_lines: list[str] = []
        for h_name in ("From", "To", "Cc", "Bcc", "Reply-To", "Sender", "Date", "Subject", "Message-ID"):
            if h_name in msg:
                raw_val = str(msg[h_name])
                header_lines.append(f"{h_name}: {transform_fn(raw_val, h_name)}")
        body_parts: list[str] = []
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    payload = part.get_content()
                    if isinstance(payload, str):
                        body_parts.append(transform_fn(payload, "email_body"))
        else:
            payload = msg.get_content()
            if isinstance(payload, str):
                body_parts.append(transform_fn(payload, "email_body"))
        return "\n".join(header_lines) + "\n\n" + "\n\n".join(body_parts).rstrip() + "\n"

    if ext in CAD_TEXT_EXTS:
        # Scrub metadata header lines (FILE_NAME, FILE_DESCRIPTION, AUTHOR, ORGANIZATION) while preserving numeric geometry.
        out_lines = []
        header_markers = ("FILE_NAME", "FILE_DESCRIPTION", "AUTHOR", "ORGANIZATION", "CREATED_BY", "PROJECT", "CLIENT", "SITE")
        for line in text.splitlines():
            upper = line.upper()
            if any(marker in upper for marker in header_markers) or "@" in line:
                out_lines.append(transform_fn(line, "cad_metadata"))
            else:
                out_lines.append(line)
        return "\n".join(out_lines) + "\n"

    return transform_fn(text, None)
