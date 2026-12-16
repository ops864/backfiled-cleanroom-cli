#!/usr/bin/env python3
"""Runnable zero-upload demonstration of the full 4-layer Backfiled Clean-Room & RL Forge pipeline."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile

from backfiled_cleanroom.integrity import audit_directory, redact_archive, verify_manifest_integrity
from backfiled_cleanroom.rl_packager import package_rl_environment


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="backfiled_demo_") as tmp:
        root = Path(tmp)
        raw = root / "raw_enterprise_archive"
        clean = root / "clean_output"
        rl_out = root / "rl_bundle"

        (raw / "email").mkdir(parents=True)
        (raw / "estimating").mkdir(parents=True)
        (raw / "cad").mkdir(parents=True)
        (raw / "accounting").mkdir(parents=True)
        (raw / "hr").mkdir(parents=True)
        (raw / "legal").mkdir(parents=True)

        (raw / "email" / "rev_c_thread.eml").write_text(
            "From: Marcus Vance <marcus.vance@apexstructural.com>\n"
            "To: Elena Rostova <elena.rostova@northstarconcrete.com>\n"
            "Date: Tue, 12 May 2026 09:15:00 -0700\n"
            "Subject: Structural Revision C Change Order for Apex Structural LLC\n\n"
            "Hi Elena Rostova,\n"
            "Attached is Revision C adding 14 W12x26 galvanized beam connections.\n"
            "Site office: 1450 Market Boulevard, Suite 400, San Francisco, CA 94103.\n"
            "Call Marcus Vance at (415) 555-0142. Internal token sk-proj-abc1234567890XYZ9876543210token.\n",
            encoding="utf-8",
        )
        (raw / "estimating" / "bid_sheet_v1.csv").write_text(
            "line_id,sku,qty,unit_cost_usd,estimator,company,date\n"
            "1,W12x26_galv,14,420.00,Marcus Vance,Apex Structural LLC,2026-05-12\n"
            "2,anchor_bolt_m20,56,18.50,Elena Rostova,Northstar Concrete Inc.,2026-05-16\n",
            encoding="utf-8",
        )
        (raw / "cad" / "rev_c_framing.step").write_text(
            "ISO-10303-21;\nHEADER;\n"
            "FILE_NAME('rev_c_framing.step','2026-05-12',('Marcus Vance'),('Apex Structural LLC'));\n"
            "ENDSEC;\nDATA;\n#10=CARTESIAN_POINT('',(0.,0.,0.));\nENDSEC;\n",
            encoding="utf-8",
        )
        (raw / "accounting" / "change_order_approved.json").write_text(
            json.dumps(
                {
                    "change_order_id": "CO-2026-014",
                    "client_name": "Apex Structural LLC",
                    "approver": "Marcus Vance",
                    "approved_date": "2026-05-23",
                    "approved_delta_usd": 6916.00,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        # Quarantined Spirit-Airlines HR + ABA Privilege fixtures
        (raw / "hr" / "2026_payroll.csv").write_text("employee,gross_wages\nMarcus Vance,175000\n", encoding="utf-8")
        (raw / "legal" / "counsel_memo.txt").write_text(
            "ATTORNEY-CLIENT PRIVILEGED AND CONFIDENTIAL advice from outside counsel.", encoding="utf-8"
        )

        scan = audit_directory(raw)
        manifest = redact_archive(raw, clean, date_shift_days=-90, run_canaries=True)
        verification = verify_manifest_integrity(clean)
        rl_pkg = package_rl_environment(clean, rl_out, vertical="construction_estimating_cad")

        summary = {
            "scanned_files": scan.scanned_files,
            "quarantined_files": [q["file"] for q in scan.quarantined_files],
            "clean_files_emitted": manifest["summary"]["clean_files_emitted"],
            "linked_systems": manifest["summary"]["linked_systems"],
            "certificate_status": manifest["certificate_status"],
            "canary_recall": manifest["canary_self_test"]["recall"],
            "cross_file_consistency": manifest["canary_self_test"]["cross_file_consistency"],
            "merkle_verified": verification["valid"],
            "residual_leaks": verification["residual_leaks"],
            "rl_archive_id": rl_pkg.archive_id,
            "rl_formats_emitted": rl_pkg.formats_emitted,
            "sample_scrubbed_email": (clean / "clean_files" / "email" / "rev_c_thread.eml").read_text(encoding="utf-8"),
        }
        print(json.dumps(summary, indent=2))
        return 0 if verification["valid"] and manifest["certificate_status"] == "GREEN" else 1


if __name__ == "__main__":
    raise SystemExit(main())
