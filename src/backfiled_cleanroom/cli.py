"""Command-line entrypoint for backfiled-cleanroom (zero telemetry, strictly local execution)."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from .integrity import audit_directory, redact_archive, run_canary_self_test, verify_manifest_integrity
from .quarantine import QuarantineEngine, QuarantinePolicy
from .rl_packager import package_rl_environment


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="backfiled-cleanroom",
        description="Zero-upload local enterprise archive redactor, integrity auditor, and multi-harness verifiable RL packager.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Audit a local archive for linked systems, Frozen-2 padding, dupes, and quarantine triggers (read-only).")
    scan_p.add_argument("input_dir", type=Path)
    scan_p.add_argument("--exclude-clients", type=Path, default=None, help="Path to newline-separated client NDA exclusion patterns.")

    redact_p = sub.add_parser("redact", help="Run zero-upload entity-consistent HMAC pseudonymization, quarantine, canary test, and manifest output.")
    redact_p.add_argument("input_dir", type=Path)
    redact_p.add_argument("--out", type=Path, required=True, help="Output directory for clean_files/ and cleanroom_manifest.json.")
    redact_p.add_argument("--exclude-clients", type=Path, default=None)
    redact_p.add_argument("--date-shift-days", type=int, default=None, help="Uniform integer day shift (default: deterministic local negative offset).")
    redact_p.add_argument("--no-canaries", action="store_true", help="Skip 50-canary self-test (not recommended).")
    redact_p.add_argument("--allow-hr", action="store_true", help="Disable default Spirit-Airlines HR/payroll quarantine.")

    verify_p = sub.add_parser("verify", help="Verify Merkle root integrity and zero residual raw SSN/secret leaks in a clean-room output directory.")
    verify_p.add_argument("output_dir", type=Path)

    rl_p = sub.add_parser("package-rl", help="Package a verified clean-room archive into Canonical, Harbor, Prime verifiers, and Inspect AI RL bundles.")
    rl_p.add_argument("clean_dir", type=Path)
    rl_p.add_argument("--out", type=Path, required=True)
    rl_p.add_argument("--vertical", default="construction_estimating_cad")
    rl_p.add_argument("--formats", default="canonical,harbor,verifiers,inspect")

    sub.add_parser("self-test", help="Run the 50-canary PII/secret/HR recall and cross-file HMAC consistency self-test.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        policy = QuarantinePolicy.from_client_file(args.exclude_clients)
        report = audit_directory(args.input_dir, QuarantineEngine(policy))
        print(json.dumps(asdict(report), indent=2))
        return 0

    if args.command == "redact":
        policy = QuarantinePolicy.from_client_file(args.exclude_clients, exclude_hr=not args.allow_hr)
        manifest = redact_archive(
            input_dir=args.input_dir,
            output_dir=args.out,
            quarantine_policy=policy,
            date_shift_days=args.date_shift_days,
            run_canaries=not args.no_canaries,
        )
        print(json.dumps(manifest, indent=2))
        return 0 if manifest["certificate_status"] != "RED" else 2

    if args.command == "verify":
        result = verify_manifest_integrity(args.output_dir)
        print(json.dumps(result, indent=2))
        return 0 if result.get("valid") else 1

    if args.command == "package-rl":
        formats = [f.strip() for f in args.formats.split(",") if f.strip()]
        result = package_rl_environment(
            clean_dir=args.clean_dir,
            output_dir=args.out,
            vertical=args.vertical,
            formats=formats,
        )
        print(json.dumps(asdict(result), indent=2))
        return 0

    if args.command == "self-test":
        result = run_canary_self_test()
        print(json.dumps(asdict(result), indent=2))
        return 0 if result.passed else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
