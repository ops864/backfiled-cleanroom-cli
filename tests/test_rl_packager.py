"""Unit tests for Layer 4 multi-harness verifiable RL packager (Canonical, Harbor, Prime verifiers, Inspect AI)."""

import importlib.util
import json
from pathlib import Path
import subprocess

from backfiled_cleanroom.integrity import redact_archive
from backfiled_cleanroom.rl_packager import package_rl_environment


def test_multi_harness_rl_packaging_and_deterministic_graders(tmp_path: Path) -> None:
    src = tmp_path / "raw"
    clean = tmp_path / "clean"
    rl_out = tmp_path / "rl"
    (src / "cad").mkdir(parents=True)
    (src / "estimating").mkdir(parents=True)
    (src / "cad" / "rev_c.step").write_text(
        "ISO-10303-21;\nHEADER;\nFILE_NAME('rev_c.step','2026-05-01',('Bob Smith'),('Acme Concrete LLC'));\nENDSEC;\nDATA;\n#10=CARTESIAN_POINT('',(0.,0.,0.));\nENDSEC;\n",
        encoding="utf-8",
    )
    (src / "estimating" / "change_order.csv").write_text(
        "sku,qty,unit_usd,approved_by\nW12x26_galv,14,420.00,Bob Smith\n",
        encoding="utf-8",
    )

    redact_archive(src, clean, date_shift_days=-60, run_canaries=True)
    res = package_rl_environment(clean, rl_out, vertical="construction_estimating_cad")

    assert res.trajectory_count == 1
    assert set(res.formats_emitted) == {"canonical", "harbor", "verifiers", "inspect"}
    assert (rl_out / "rl_env_spec.json").exists()
    assert (rl_out / "trajectories.jsonl").exists()
    assert (rl_out / "harbor_task" / "task.toml").exists()
    assert (rl_out / "harbor_task" / "instruction.md").exists()
    assert (rl_out / "harbor_task" / "environment" / "Dockerfile").exists()
    assert (rl_out / "harbor_task" / "solution" / "solve.sh").exists()
    assert (rl_out / "harbor_task" / "tests" / "test.sh").exists()
    assert (rl_out / "prime_verifiers" / "env.py").exists()
    assert (rl_out / "inspect_ai" / "task.py").exists()

    # Execute the generated Harbor deterministic verifier against both passing and failing submissions.
    gt = json.loads((rl_out / "harbor_task" / "tests" / "ground_truth.json").read_text(encoding="utf-8"))
    good_sub = tmp_path / "good_sub.json"
    bad_sub = tmp_path / "bad_sub.json"
    good_sub.write_text(
        json.dumps(
            {
                "archive_id": res.archive_id,
                "metric_value": gt["target_value"],
                "evidence_files": gt["required_evidence_files"],
            }
        ),
        encoding="utf-8",
    )
    bad_sub.write_text(
        json.dumps({"archive_id": res.archive_id, "metric_value": 5.0, "evidence_files": []}),
        encoding="utf-8",
    )

    reward_dir_ok = tmp_path / "logs_ok"
    p_ok = subprocess.run(
        ["python3", str(rl_out / "harbor_task" / "tests" / "verify_outcome.py"), str(good_sub), str(reward_dir_ok)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert p_ok.returncode == 0
    assert (reward_dir_ok / "reward.txt").read_text(encoding="utf-8").strip() == "1.0"

    reward_dir_bad = tmp_path / "logs_bad"
    p_bad = subprocess.run(
        ["python3", str(rl_out / "harbor_task" / "tests" / "verify_outcome.py"), str(bad_sub), str(reward_dir_bad)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert p_bad.returncode == 1
    assert (reward_dir_bad / "reward.txt").read_text(encoding="utf-8").strip() == "0.0"

    # Import and run generated Prime Intellect verifiers adapter.
    spec_pv = importlib.util.spec_from_file_location("pv_env", rl_out / "prime_verifiers" / "env.py")
    assert spec_pv and spec_pv.loader
    pv_mod = importlib.util.module_from_spec(spec_pv)
    spec_pv.loader.exec_module(pv_mod)
    loaded = pv_mod.load_environment()
    assert loaded["scoring_mode"] == "isolated"
    assert loaded["reward_fn"](good_sub.read_text(encoding="utf-8"), gt) == 1.0
    assert loaded["reward_fn"](bad_sub.read_text(encoding="utf-8"), gt) == 0.0

    # Import and run generated Inspect AI adapter.
    spec_ins = importlib.util.spec_from_file_location("ins_task", rl_out / "inspect_ai" / "task.py")
    assert spec_ins and spec_ins.loader
    ins_mod = importlib.util.module_from_spec(spec_ins)
    spec_ins.loader.exec_module(ins_mod)
    assert ins_mod.build_inspect_spec()["sandbox"] == "docker"
    assert ins_mod.deterministic_grade(good_sub.read_text(encoding="utf-8"), json.dumps(gt)) == 1.0
    assert ins_mod.deterministic_grade(bad_sub.read_text(encoding="utf-8"), json.dumps(gt)) == 0.0
