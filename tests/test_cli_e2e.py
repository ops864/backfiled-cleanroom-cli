"""End-to-end CLI tests for backfiled-cleanroom subcommands."""

import json
from pathlib import Path

from backfiled_cleanroom.cli import main


def test_cli_full_pipeline_end_to_end(tmp_path: Path, capsys) -> None:
    # 1. self-test
    assert main(["self-test"]) == 0
    out_self = json.loads(capsys.readouterr().out)
    assert out_self["passed"] is True
    assert out_self["total_canaries"] == 50

    # 2. Build realistic multi-system enterprise fixture + quarantined HR file
    raw = tmp_path / "enterprise_raw"
    (raw / "email").mkdir(parents=True)
    (raw / "accounting").mkdir(parents=True)
    (raw / "hr").mkdir(parents=True)
    (raw / "email" / "rfq.eml").write_text(
        "From: Dana Mercer <dana.mercer@kestrelhw.com>\nSubject: BOM RFQ\n\nQuote for Kestrel Hardware Inc. sent 2026-06-01.\n",
        encoding="utf-8",
    )
    (raw / "accounting" / "invoice.json").write_text(
        json.dumps({"vendor": "Kestrel Hardware Inc.", "approver": "Dana Mercer", "paid_date": "2026-06-15"}),
        encoding="utf-8",
    )
    (raw / "hr" / "payroll.csv").write_text("employee,gross_wages\nDana Mercer,160000\n", encoding="utf-8")

    # 3. scan
    assert main(["scan", str(raw)]) == 0
    scan_out = json.loads(capsys.readouterr().out)
    assert scan_out["scanned_files"] == 3
    assert len(scan_out["quarantined_files"]) == 1

    # 4. redact
    clean_dir = tmp_path / "enterprise_clean"
    assert main(["redact", str(raw), "--out", str(clean_dir), "--date-shift-days", "-45"]) == 0
    redact_out = json.loads(capsys.readouterr().out)
    assert redact_out["certificate_status"] == "GREEN"
    assert redact_out["summary"]["clean_files_emitted"] == 2
    assert redact_out["summary"]["quarantined_files_dropped"] == 1
    assert not (clean_dir / "clean_files" / "hr" / "payroll.csv").exists()

    # 5. verify
    assert main(["verify", str(clean_dir)]) == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["valid"] is True

    # 6. package-rl
    rl_dir = tmp_path / "enterprise_rl"
    assert main(["package-rl", str(clean_dir), "--out", str(rl_dir), "--vertical", "hardware_electronics_bom"]) == 0
    rl_out = json.loads(capsys.readouterr().out)
    assert rl_out["vertical"] == "hardware_electronics_bom"
    assert (rl_dir / "harbor_task" / "task.toml").exists()
