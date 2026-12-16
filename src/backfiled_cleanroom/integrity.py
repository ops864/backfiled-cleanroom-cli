"""Layer 3: Anti-padding (Frozen-2), SHA-256 + MinHash LSH dedup, 50-canary self-test, and Merkle manifest."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from .parsers import classify_file_kind, infer_system_tags, safe_read_text, transform_file_content
from .pseudonymizer import CleanRoomPseudonymizer
from .quarantine import QuarantineEngine, QuarantinePolicy


# 64 deterministic odd multipliers and offsets for pure-Python MinHash (2^61 - 1 Mersenne prime)
_MERSENNE_PRIME = (1 << 61) - 1
_NUM_PERM = 64
_BANDS = 16
_ROWS = 4
_MINHASH_PARAMS: list[tuple[int, int]] = []
for _i in range(_NUM_PERM):
    _seed = hashlib.sha256(f"backfiled-minhash-{_i}".encode("utf-8")).digest()
    _a = (int.from_bytes(_seed[:8], "big") % (_MERSENNE_PRIME - 1)) | 1
    _b = int.from_bytes(_seed[8:16], "big") % _MERSENNE_PRIME
    _MINHASH_PARAMS.append((_a, _b))


WEB_CONTAMINATION_MARKERS = (
    "wikipedia, the free encyclopedia",
    "creativecommons.org/licenses/by-sa",
    "warc-type: response",
    "commoncrawl.org",
    "arxiv:",
    "stackoverflow.com/questions/",
    "<!doctype html>",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_merkle_root(entries: list[tuple[str, str]]) -> str:
    """Compute binary SHA-256 Merkle root over sorted (relative_path, file_sha256) tuples."""
    if not entries:
        return hashlib.sha256(b"empty-cleanroom-archive").hexdigest()
    leaves = [
        hashlib.sha256(f"{rel_path}:{digest}".encode("utf-8")).digest()
        for rel_path, digest in sorted(entries, key=lambda x: x[0])
    ]
    level = leaves
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(hashlib.sha256(left + right).digest())
        level = next_level
    return level[0].hex()


def _shingles(text: str, k: int = 5) -> set[str]:
    words = re.findall(r"[a-z0-9_]+", text.lower())
    if len(words) < k:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i : i + k]) for i in range(len(words) - k + 1)}


def minhash_signature(shingles: set[str]) -> list[int]:
    if not shingles:
        return [0] * _NUM_PERM
    hashed = [
        int.from_bytes(hashlib.blake2b(s.encode("utf-8"), digest_size=8).digest(), "big") % _MERSENNE_PRIME
        for s in shingles
    ]
    sig: list[int] = []
    for a, b in _MINHASH_PARAMS:
        sig.append(min((a * h + b) % _MERSENNE_PRIME for h in hashed))
    return sig


def find_near_duplicates(
    docs: dict[str, str],
    jaccard_threshold: float = 0.85,
) -> list[dict[str, Any]]:
    """Detect near-duplicate operational documents via 64-perm MinHash LSH (16 bands x 4 rows) + exact Jaccard check."""
    shingle_map: dict[str, set[str]] = {}
    buckets: dict[tuple[int, tuple[int, ...]], list[str]] = {}
    for rel_path, text in docs.items():
        sh = _shingles(text)
        if len(sh) < 6:
            continue
        shingle_map[rel_path] = sh
        sig = minhash_signature(sh)
        for band_idx in range(_BANDS):
            start = band_idx * _ROWS
            band_key = (band_idx, tuple(sig[start : start + _ROWS]))
            buckets.setdefault(band_key, []).append(rel_path)

    candidate_pairs: set[tuple[str, str]] = set()
    for paths in buckets.values():
        if len(paths) > 1:
            sorted_p = sorted(paths)
            for i in range(len(sorted_p)):
                for j in range(i + 1, len(sorted_p)):
                    candidate_pairs.add((sorted_p[i], sorted_p[j]))

    confirmed: list[dict[str, Any]] = []
    for a, b in sorted(candidate_pairs):
        sa, sb = shingle_map[a], shingle_map[b]
        union = len(sa | sb)
        if union == 0:
            continue
        jaccard = len(sa & sb) / union
        if jaccard >= jaccard_threshold:
            confirmed.append({"file_a": a, "file_b": b, "jaccard": round(jaccard, 4)})
    return confirmed


@dataclass
class CanaryTestResult:
    total_canaries: int
    canaries_caught: int
    recall: float
    cross_file_consistency: float
    passed: bool
    certificate_status: str
    missed_canaries: list[str] = field(default_factory=list)
    breakdown: dict[str, dict[str, int]] = field(default_factory=dict)


@dataclass
class IntegrityReport:
    scanned_files: int
    operational_files: int
    media_bloat_files: int
    media_bloat_bytes: int
    total_bytes: int
    media_bloat_ratio: float
    exact_duplicate_files: int
    exact_duplicate_bytes: int
    near_duplicate_pairs: list[dict[str, Any]]
    frozen_2_padding_alert: bool
    web_contamination_flags: list[str]
    linked_systems: list[str]
    quarantined_files: list[dict[str, str]]
    dedup_ratio: float


def audit_directory(
    input_dir: Path,
    quarantine_engine: QuarantineEngine | None = None,
) -> IntegrityReport:
    """Scan an archive locally for system linkage, Frozen-2 media bloat, exact/MinHash duplicates, contamination, and quarantine triggers."""
    q_engine = quarantine_engine or QuarantineEngine()
    all_files = sorted(p for p in input_dir.rglob("*") if p.is_file())

    hash_to_first: dict[str, str] = {}
    hash_counts: dict[str, int] = {}
    text_docs: dict[str, str] = {}
    linked_systems: set[str] = set()
    quarantined: list[dict[str, str]] = []
    web_flags: list[str] = []

    total_bytes = 0
    operational_files = 0
    media_bloat_files = 0
    media_bloat_bytes = 0
    exact_dup_files = 0
    exact_dup_bytes = 0
    media_dup_copies = 0

    for path in all_files:
        rel = path.relative_to(input_dir).as_posix()
        size = path.stat().st_size
        total_bytes += size
        kind = classify_file_kind(path)
        digest = sha256_file(path)

        hash_counts[digest] = hash_counts.get(digest, 0) + 1
        if digest in hash_to_first:
            exact_dup_files += 1
            exact_dup_bytes += size
            if kind in {"media_bloat", "archive_container", "binary_other"}:
                media_dup_copies += 1
        else:
            hash_to_first[digest] = rel

        if kind in {"media_bloat", "archive_container"}:
            media_bloat_files += 1
            media_bloat_bytes += size
            decision = q_engine.evaluate(rel, None)
            if decision.quarantined:
                quarantined.append({"file": rel, "category": decision.category or "unknown", "rule": decision.rule or ""})
            continue

        text = safe_read_text(path)
        decision = q_engine.evaluate(rel, text)
        if decision.quarantined:
            quarantined.append({"file": rel, "category": decision.category or "unknown", "rule": decision.rule or ""})
            continue

        if text is not None:
            operational_files += 1
            text_docs[rel] = text
            for tag in infer_system_tags(rel):
                linked_systems.add(tag)
            lower_head = text[:8000].lower()
            for marker in WEB_CONTAMINATION_MARKERS:
                if marker in lower_head:
                    web_flags.append(f"{rel}:{marker}")
                    break

    near_dups = find_near_duplicates(text_docs, jaccard_threshold=0.85)
    media_bloat_ratio = (media_bloat_bytes / total_bytes) if total_bytes > 0 else 0.0
    dedup_ratio = (exact_dup_bytes / total_bytes) if total_bytes > 0 else 0.0
    frozen_2_alert = (media_bloat_ratio >= 0.25) or (media_dup_copies >= 5) or (dedup_ratio >= 0.30)

    return IntegrityReport(
        scanned_files=len(all_files),
        operational_files=operational_files,
        media_bloat_files=media_bloat_files,
        media_bloat_bytes=media_bloat_bytes,
        total_bytes=total_bytes,
        media_bloat_ratio=round(media_bloat_ratio, 4),
        exact_duplicate_files=exact_dup_files,
        exact_duplicate_bytes=exact_dup_bytes,
        near_duplicate_pairs=near_dups,
        frozen_2_padding_alert=frozen_2_alert,
        web_contamination_flags=web_flags,
        linked_systems=sorted(linked_systems),
        quarantined_files=quarantined,
        dedup_ratio=round(dedup_ratio, 4),
    )


def run_canary_self_test() -> CanaryTestResult:
    """Inject 50 synthetic PII, secret, and HR/privilege canaries locally and verify >=99.5% recall and 100% cross-file consistency."""
    pseudonymizer = CleanRoomPseudonymizer(date_shift_days=-90)
    q_engine = QuarantineEngine(QuarantinePolicy())

    # 10 synthetic person + email canaries across linked files (10 canaries)
    people_emails = [
        ("Marcus Vance", "marcus.vance@apexstructural.com", "Apex Structural LLC"),
        ("Elena Rostova", "elena.rostova@northstarconcrete.com", "Northstar Concrete Inc."),
        ("Derrick Boone", "derrick.boone@ironridgefabricators.com", "Ironridge Fabricators Corp."),
        ("Priya Nair", "priya.nair@kestrelcontrols.com", "Kestrel Controls Systems"),
        ("Trevor Halvorsen", "trevor.halvorsen@redwoodmechanical.com", "Redwood Mechanical Group"),
        ("Hannah Lindholm", "hannah.lindholm@veritasestimating.com", "Veritas Estimating Partners"),
        ("Carlos Delgado", "carlos.delgado@summitelectrical.com", "Summit Electrical Contractors"),
        ("Nadia Okafor", "nadia.okafor@harborlogistics.com", "Harbor Logistics Holdings"),
        ("Owen Gallagher", "owen.gallagher@granitematerials.com", "Granite Materials Supply"),
        ("Rachel Kowalski", "rachel.kowalski@baysidehvac.com", "Bayside HVAC Services"),
    ]
    # 6 standalone corporate entity canaries (6 canaries)
    extra_orgs = [
        "Beacon Industrial Supply LLC",
        "Copperline Electronics Manufacturing",
        "Canyon Precision Engineering Corp.",
        "Timberline Builders Group",
        "Cobalt Cooling Solutions Ltd.",
        "Cascade Steel Fabrication Inc.",
    ]
    # 6 phone canaries (6 canaries)
    phones = [
        "(415) 555-0142",
        "312-555-0198",
        "+1 646-555-0174",
        "(206) 555-0133",
        "713.555.0165",
        "(305) 555-0181",
    ]
    # 5 SSN canaries (5 canaries)
    ssns = [
        "123-45-6789",
        "234-56-7890",
        "345-67-8901",
        "456-78-9012",
        "567-89-0123",
    ]
    # 4 EIN canaries (4 canaries)
    eins = [
        "12-3456789",
        "23-4567891",
        "34-5678912",
        "45-6789123",
    ]
    # 4 Luhn-valid synthetic test credit card numbers (4 canaries)
    ccs = [
        "4111-1111-1111-1111",
        "4242-4242-4242-4242",
        "5555-5555-5555-4444",
        "3782-822463-10005",
    ]
    # 4 IBAN canaries (4 canaries)
    ibans = [
        "DE89370400440532013000",
        "GB29NWBK60161331926819",
        "FR1420041010050500013M02606",
        "NL91ABNA0417164300",
    ]
    # 4 street address canaries (4 canaries)
    addresses = [
        "742 Evergreen Terrace Street, Springfield, IL 62704",
        "1450 Market Boulevard, Suite 400, San Francisco, CA 94103",
        "8820 Industrial Parkway, Houston, TX 77041",
        "219 Harbor View Drive, Seattle, WA 98101",
    ]
    # 4 secret/API-key/JWT/PEM canaries (4 canaries)
    secrets = [
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_1234567890abcdef1234567890abcdef1234",
        "sk-proj-abc1234567890XYZ9876543210token",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    ]
    # 3 Spirit-Airlines HR / privilege / HIPAA quarantine file canaries (3 canaries)
    quarantine_files = [
        ("hr/2025_payroll_register.csv", "employee_name,gross_wages\nMarcus Vance,145000\n"),
        ("legal/outside_counsel_memo.txt", "ATTORNEY-CLIENT PRIVILEGED AND CONFIDENTIAL work product from outside counsel."),
        ("admin/leave_request.eml", "Subject: FMLA accommodation\nBody: Employee requested FMLA leave and doctor appointment coverage."),
    ]
    # Total = 10 + 6 + 6 + 5 + 4 + 4 + 4 + 4 + 4 + 3 = 50 exact canaries!

    # Construct multi-system linked synthetic files to test both recall AND cross-file consistency.
    eml_doc = "\n".join(
        [
            "From: Marcus Vance <marcus.vance@apexstructural.com>",
            "To: Elena Rostova <elena.rostova@northstarconcrete.com>",
            "Date: Tue, 12 May 2026 09:15:00 -0700",
            "Subject: Revision C Change Order for Apex Structural LLC",
            "",
            "Hi Elena Rostova,",
            "Please confirm pricing with Derrick Boone (derrick.boone@ironridgefabricators.com) at Ironridge Fabricators Corp.",
            "Other contacts: " + "; ".join(f"{n} <{e}> ({o})" for n, e, o in people_emails[3:]),
            "Vendors: " + ", ".join(extra_orgs),
            "Phones: " + ", ".join(phones),
            "SSNs: " + ", ".join(ssns),
            "Tax IDs: " + ", ".join(f"EIN: {ein}" for ein in eins),
            "Cards: " + ", ".join(ccs),
            "IBANs: " + ", ".join(ibans),
            "Sites: " + " | ".join(addresses),
            "Secrets: " + " ".join(secrets),
        ]
    )

    csv_lines = ["job_id,estimator,company,email,date"]
    for idx, (name, addr, org) in enumerate(people_emails, start=1):
        csv_lines.append(f"JOB-{idx:03d},{name},{org},{addr},2026-05-{10 + idx:02d}")
    csv_doc = "\n".join(csv_lines) + "\n"

    json_doc = json.dumps(
        {
            "project": "Structural Revision C",
            "approver": "Marcus Vance",
            "client_name": "Apex Structural LLC",
            "reviewer_email": "elena.rostova@northstarconcrete.com",
            "subcontractor": "Ironridge Fabricators Corp.",
            "submitted_date": "2026-05-12",
        },
        indent=2,
    )

    # Pre-index across all operational files for 100% cross-file coreference.
    pseudonymizer.preindex_texts([eml_doc, csv_doc, json_doc])

    scrubbed_eml = transform_file_content(Path("mail/change_order.eml"), eml_doc, pseudonymizer.transform_text)
    scrubbed_csv = transform_file_content(Path("estimating/jobs.csv"), csv_doc, pseudonymizer.transform_text)
    scrubbed_json = transform_file_content(Path("erp/approval.json"), json_doc, pseudonymizer.transform_text)
    combined_scrubbed = f"{scrubbed_eml}\n{scrubbed_csv}\n{scrubbed_json}"

    breakdown: dict[str, dict[str, int]] = {}
    missed: list[str] = []

    def _check_group(group: str, tokens: list[str]) -> None:
        caught = 0
        for tok in tokens:
            if tok.lower() not in combined_scrubbed.lower():
                caught += 1
            else:
                missed.append(f"{group}:{tok}")
        breakdown[group] = {"total": len(tokens), "caught": caught}

    _check_group("person_and_email", [e for _, e, _ in people_emails])
    _check_group("organizations", extra_orgs)
    _check_group("phones", phones)
    _check_group("ssns", ssns)
    _check_group("eins", eins)
    _check_group("credit_cards", ccs)
    _check_group("ibans", ibans)
    _check_group("addresses", addresses)
    _check_group("secrets", secrets)

    q_caught = 0
    for q_path, q_text in quarantine_files:
        dec = q_engine.evaluate(q_path, q_text)
        if dec.quarantined:
            q_caught += 1
        else:
            missed.append(f"quarantine:{q_path}")
    breakdown["quarantine_hr_priv"] = {"total": len(quarantine_files), "caught": q_caught}

    # Verify cross-file consistency: Marcus Vance + Apex Structural LLC must map to identical tokens in EML, CSV, and JSON.
    expected_marcus = pseudonymizer.register_person("Marcus Vance")
    expected_elena = pseudonymizer.register_person("Elena Rostova")
    expected_apex = pseudonymizer.register_org("Apex Structural LLC")
    consistency_checks = [
        expected_marcus in scrubbed_eml,
        expected_marcus in scrubbed_csv,
        expected_marcus in scrubbed_json,
        expected_elena in scrubbed_eml,
        expected_elena in scrubbed_csv,
        expected_apex in scrubbed_eml,
        expected_apex in scrubbed_csv,
        expected_apex in scrubbed_json,
    ]
    cross_file_consistency = sum(1 for c in consistency_checks if c) / len(consistency_checks)

    total = sum(v["total"] for v in breakdown.values())
    caught = sum(v["caught"] for v in breakdown.values())
    recall = caught / total if total else 0.0
    passed = (recall >= 0.995) and (cross_file_consistency == 1.0)

    return CanaryTestResult(
        total_canaries=total,
        canaries_caught=caught,
        recall=round(recall, 4),
        cross_file_consistency=round(cross_file_consistency, 4),
        passed=passed,
        certificate_status="GREEN" if passed else "RED",
        missed_canaries=missed,
        breakdown=breakdown,
    )


def redact_archive(
    input_dir: Path,
    output_dir: Path,
    quarantine_policy: QuarantinePolicy | None = None,
    date_shift_days: int | None = None,
    run_canaries: bool = True,
    known_people: list[str] | None = None,
    known_orgs: list[str] | None = None,
) -> dict[str, Any]:
    """Execute end-to-end local zero-upload redaction, quarantine, integrity audit, canary check, and manifest output."""
    q_engine = QuarantineEngine(quarantine_policy or QuarantinePolicy())
    integrity = audit_directory(input_dir, q_engine)
    pseudonymizer = CleanRoomPseudonymizer(
        date_shift_days=date_shift_days,
        known_people=known_people or [],
        known_orgs=known_orgs or [],
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    clean_root = output_dir / "clean_files"
    clean_root.mkdir(parents=True, exist_ok=True)

    all_files = sorted(p for p in input_dir.rglob("*") if p.is_file())
    eligible: list[tuple[Path, str, str]] = []
    seen_hashes: set[str] = set()
    skipped_duplicates: list[str] = []
    skipped_media: list[str] = []

    for path in all_files:
        rel = path.relative_to(input_dir).as_posix()
        kind = classify_file_kind(path)
        if kind in {"media_bloat", "archive_container", "binary_other"}:
            skipped_media.append(rel)
            continue
        digest = sha256_file(path)
        if digest in seen_hashes:
            skipped_duplicates.append(rel)
            continue
        seen_hashes.add(digest)

        text = safe_read_text(path)
        if text is None:
            skipped_media.append(rel)
            continue
        dec = q_engine.evaluate(rel, text)
        if dec.quarantined:
            continue
        eligible.append((path, rel, text))

    # Two-pass pre-index guarantees 100% cross-file HMAC coreference regardless of traversal order.
    pseudonymizer.preindex_texts(text for _, _, text in eligible)

    manifest_files: list[dict[str, Any]] = []
    merkle_inputs: list[tuple[str, str]] = []
    total_tokens_approx = 0

    for src_path, rel, text in eligible:
        transformed = transform_file_content(src_path, text, pseudonymizer.transform_text)
        dest_path = clean_root / rel
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        encoded = transformed.encode("utf-8")
        dest_path.write_bytes(encoded)
        out_sha = sha256_bytes(encoded)
        tok_est = len(transformed.split())
        total_tokens_approx += tok_est
        manifest_files.append(
            {
                "relative_path": rel,
                "output_sha256": out_sha,
                "bytes": len(encoded),
                "approx_tokens": tok_est,
                "systems": infer_system_tags(rel),
            }
        )
        merkle_inputs.append((rel, out_sha))

    canary_result = run_canary_self_test() if run_canaries else None
    merkle_root = compute_merkle_root(merkle_inputs)

    certificate_status = "GREEN"
    if canary_result and not canary_result.passed:
        certificate_status = "RED"
    elif integrity.frozen_2_padding_alert or integrity.web_contamination_flags:
        certificate_status = "YELLOW"

    manifest: dict[str, Any] = {
        "schema_version": "backfiled-cleanroom-manifest/1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "telemetry_bytes_sent": 0,
        "execution_mode": "local_zero_upload",
        "certificate_status": certificate_status,
        "merkle_root_sha256": merkle_root,
        "summary": {
            "scanned_files": integrity.scanned_files,
            "clean_files_emitted": len(manifest_files),
            "quarantined_files_dropped": len(integrity.quarantined_files),
            "exact_duplicates_dropped": len(skipped_duplicates),
            "media_or_binary_skipped": len(skipped_media),
            "linked_systems": integrity.linked_systems,
            "linked_system_depth": len(integrity.linked_systems),
            "approx_clean_tokens": total_tokens_approx,
        },
        "integrity": {
            "dedup_ratio": integrity.dedup_ratio,
            "media_bloat_ratio": integrity.media_bloat_ratio,
            "frozen_2_padding_alert": integrity.frozen_2_padding_alert,
            "near_duplicate_pairs": integrity.near_duplicate_pairs,
            "web_contamination_flags": integrity.web_contamination_flags,
        },
        "quarantine": {
            "policy": {
                "exclude_hr": q_engine.policy.exclude_hr,
                "exclude_privileged": q_engine.policy.exclude_privileged,
                "exclude_phi": q_engine.policy.exclude_phi,
                "exclude_vendor_ip": q_engine.policy.exclude_vendor_ip,
                "client_exclusion_rules_count": len(q_engine.policy.client_exclusions),
            },
            "dropped_files": integrity.quarantined_files,
        },
        "pseudonymization": pseudonymizer.export_summary(),
        "canary_self_test": asdict(canary_result) if canary_result else None,
        "files": manifest_files,
    }

    manifest_path = output_dir / "cleanroom_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_manifest_integrity(output_dir: Path) -> dict[str, Any]:
    """Verify Merkle root, per-file SHA-256 hashes, and zero residual raw SSN/secret leaks in an output directory."""
    manifest_path = output_dir / "cleanroom_manifest.json"
    if not manifest_path.exists():
        return {"valid": False, "error": "cleanroom_manifest.json not found"}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    clean_root = output_dir / "clean_files"
    mismatches: list[str] = []
    residual_leaks: list[str] = []
    merkle_inputs: list[tuple[str, str]] = []

    ssn_check = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
    secret_check = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-proj-[A-Za-z0-9_-]{20,})\b")

    for entry in manifest.get("files", []):
        rel = entry["relative_path"]
        expected_sha = entry["output_sha256"]
        target = clean_root / rel
        if not target.exists():
            mismatches.append(f"missing:{rel}")
            continue
        actual_sha = sha256_file(target)
        if actual_sha != expected_sha:
            mismatches.append(f"sha_mismatch:{rel}")
        merkle_inputs.append((rel, actual_sha))
        text = safe_read_text(target) or ""
        if ssn_check.search(text):
            residual_leaks.append(f"ssn_leak:{rel}")
        if secret_check.search(text):
            residual_leaks.append(f"secret_leak:{rel}")

    recomputed_merkle = compute_merkle_root(merkle_inputs)
    merkle_matches = recomputed_merkle == manifest.get("merkle_root_sha256")
    valid = merkle_matches and not mismatches and not residual_leaks

    return {
        "valid": valid,
        "merkle_matches": merkle_matches,
        "expected_merkle_root": manifest.get("merkle_root_sha256"),
        "recomputed_merkle_root": recomputed_merkle,
        "file_count_verified": len(merkle_inputs),
        "mismatches": mismatches,
        "residual_leaks": residual_leaks,
    }
