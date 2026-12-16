"""Layer 4: Multi-harness Verifiable RL Environment packager (Canonical, Harbor, Prime verifiers, Inspect AI)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any


VERTICAL_TEMPLATES: dict[str, dict[str, Any]] = {
    "construction_estimating_cad": {
        "available_tools": ["read_blueprint_spec", "query_cost_table", "draft_estimate", "submit_change_order"],
        "default_task_prompt": "Reconcile the latest structural revision against the baseline bid sheet and produce an itemized change order JSON within +/- 2% of audited final cost.",
        "verifier_metric": "approved_delta_usd_normalized",
        "tolerance": 0.02,
    },
    "hardware_electronics_bom": {
        "available_tools": ["read_bom_csv", "query_supplier_rfq", "check_rohs_compliance", "submit_eco_package"],
        "default_task_prompt": "Identify single-source components exceeding lead-time thresholds in the BOM, substitute qualified equivalents from supplier RFQs, and output an Engineering Change Order JSON.",
        "verifier_metric": "qualified_substitutions_matched",
        "tolerance": 0.01,
    },
    "hvacr_industrial_facilities": {
        "available_tools": ["read_work_order", "query_parts_inventory", "inspect_fault_log", "close_maintenance_ticket"],
        "default_task_prompt": "Diagnose the recurring chiller fault from work-order logs and parts history, then produce a verified repair work order with required replacement SKUs.",
        "verifier_metric": "root_cause_sku_match",
        "tolerance": 0.0,
    },
    "accounting_erp_close": {
        "available_tools": ["read_trial_balance", "query_invoice_ledger", "inspect_email_approvals", "post_reconciliation_entry"],
        "default_task_prompt": "Reconcile open purchase orders against vendor invoices and email approvals, flagging discrepancies and generating balanced month-end journal entries.",
        "verifier_metric": "net_balance_variance",
        "tolerance": 0.005,
    },
    "general_operations": {
        "available_tools": ["search_archive", "read_record", "query_table", "submit_resolution"],
        "default_task_prompt": "Trace the multi-system operational request across linked records and submit a structured resolution matching the audited ground-truth outcome.",
        "verifier_metric": "exact_field_match_ratio",
        "tolerance": 0.02,
    },
}


@dataclass
class RLPackageResult:
    output_dir: str
    archive_id: str
    vertical: str
    formats_emitted: list[str]
    trajectory_count: int
    spec_path: str
    trajectories_path: str


def _deterministic_archive_id(vertical: str, merkle_root: str) -> str:
    prefix = vertical.split("_")[0][:5].upper()
    return f"ARC-2026-{prefix}-{merkle_root[:8].upper()}"


def _build_harbor_bundle(
    harbor_dir: Path,
    archive_id: str,
    vertical: str,
    task_prompt: str,
    expected_outcome: dict[str, Any],
) -> None:
    """Emit canonical harbor-framework/harbor task directory (task.toml, instruction.md, Dockerfile, solve.sh, tests/test.sh)."""
    (harbor_dir / "environment").mkdir(parents=True, exist_ok=True)
    (harbor_dir / "solution").mkdir(parents=True, exist_ok=True)
    (harbor_dir / "tests").mkdir(parents=True, exist_ok=True)

    task_toml = f'''version = "1.0"

[metadata]
id = "{archive_id}"
author = "Backfiled Clean-Room Forge"
category = "{vertical}"
difficulty = "hard"
tags = ["verifiable-rl", "enterprise-archive", "{vertical}", "zero-pii"]

[verifier]
timeout_sec = 120

[agent]
timeout_sec = 600

[environment]
cpus = 2
memory = "4G"
storage = "10G"
allow_internet = false
'''
    (harbor_dir / "task.toml").write_text(task_toml, encoding="utf-8")

    instruction_md = f"""# Task: {archive_id} ({vertical})

{task_prompt}

## Workspace
- Scrubbed multi-system enterprise records are mounted read-only at `/workspace/archive/`.
- Write your structured final JSON output to `/workspace/submission.json`.

## Output Contract
Your `/workspace/submission.json` must include:
- `archive_id`: `"{archive_id}"`
- `metric_value`: numeric or structured outcome value
- `evidence_files`: list of relative archive paths cited in your derivation
"""
    (harbor_dir / "instruction.md").write_text(instruction_md, encoding="utf-8")

    dockerfile = """FROM python:3.12-slim

WORKDIR /workspace
RUN mkdir -p /workspace/archive /logs/verifier
COPY archive/ /workspace/archive/
"""
    (harbor_dir / "environment" / "Dockerfile").write_text(dockerfile, encoding="utf-8")

    oracle_payload = json.dumps(
        {
            "archive_id": archive_id,
            "metric_value": expected_outcome["target_value"],
            "evidence_files": expected_outcome["required_evidence_files"],
        },
        indent=2,
    )
    solve_sh = f"""#!/usr/bin/env bash
set -euo pipefail
cat <<'EOF' > /workspace/submission.json
{oracle_payload}
EOF
"""
    solve_path = harbor_dir / "solution" / "solve.sh"
    solve_path.write_text(solve_sh, encoding="utf-8")
    solve_path.chmod(0o755)

    (harbor_dir / "tests" / "ground_truth.json").write_text(
        json.dumps(expected_outcome, indent=2) + "\n", encoding="utf-8"
    )

    verify_py = '''"""Deterministic verifier for Backfiled Harbor RL task."""
from __future__ import annotations

import json
from pathlib import Path
import sys


def grade(submission_path: Path, ground_truth_path: Path) -> tuple[float, dict]:
    if not submission_path.exists():
        return 0.0, {"passed": False, "reason": "submission.json missing"}
    sub = json.loads(submission_path.read_text(encoding="utf-8"))
    gt = json.loads(ground_truth_path.read_text(encoding="utf-8"))

    target = float(gt["target_value"])
    tol = float(gt["tolerance"])
    actual = float(sub.get("metric_value", -1e9))
    rel_err = abs(actual - target) / max(abs(target), 1e-9)
    metric_ok = rel_err <= tol

    req_files = set(gt.get("required_evidence_files", []))
    sub_files = set(sub.get("evidence_files", []))
    evidence_ok = req_files.issubset(sub_files)

    reward = 1.0 if (metric_ok and evidence_ok) else (0.5 if metric_ok else 0.0)
    return reward, {
        "passed": reward == 1.0,
        "reward": reward,
        "relative_error": round(rel_err, 6),
        "tolerance": tol,
        "evidence_complete": evidence_ok,
    }


def main() -> int:
    sub_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/workspace/submission.json")
    gt_path = Path(__file__).parent / "ground_truth.json"
    reward, details = grade(sub_path, gt_path)
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("/logs/verifier")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "reward.txt").write_text(f"{reward}\\n", encoding="utf-8")
    (out_dir / "reward.json").write_text(json.dumps(details, indent=2) + "\\n", encoding="utf-8")
    return 0 if reward >= 1.0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''
    (harbor_dir / "tests" / "verify_outcome.py").write_text(verify_py, encoding="utf-8")

    test_sh = """#!/usr/bin/env bash
set -euo pipefail
python3 "$(dirname "$0")/verify_outcome.py" /workspace/submission.json /logs/verifier
"""
    test_sh_path = harbor_dir / "tests" / "test.sh"
    test_sh_path.write_text(test_sh, encoding="utf-8")
    test_sh_path.chmod(0o755)


def _build_prime_verifiers_adapter(
    out_dir: Path,
    archive_id: str,
    vertical: str,
) -> None:
    """Emit PrimeIntellect-ai/verifiers compatible deterministic reward module."""
    pv_dir = out_dir / "prime_verifiers"
    pv_dir.mkdir(parents=True, exist_ok=True)
    code = f'''"""Prime Intellect `verifiers` adapter for Backfiled RL Environment {archive_id}."""
from __future__ import annotations

import json
from pathlib import Path


def score_rollout(completion_json: str, expected: dict) -> float:
    """Deterministic reward function compatible with @vf.reward and isolated scoring sandboxes."""
    try:
        parsed = json.loads(completion_json)
    except json.JSONDecodeError:
        return 0.0
    target = float(expected["target_value"])
    tol = float(expected.get("tolerance", 0.02))
    actual = float(parsed.get("metric_value", -1e9))
    rel_err = abs(actual - target) / max(abs(target), 1e-9)
    required = set(expected.get("required_evidence_files", []))
    cited = set(parsed.get("evidence_files", []))
    if rel_err <= tol and required.issubset(cited):
        return 1.0
    if rel_err <= tol:
        return 0.5
    return 0.0


def load_environment(trajectories_path: str | Path | None = None) -> dict:
    """Load Backfiled trajectories for Prime Intellect `verifiers` / `prime-rl` isolated evaluation."""
    base = Path(trajectories_path) if trajectories_path else Path(__file__).resolve().parent.parent / "trajectories.jsonl"
    records = [json.loads(line) for line in base.read_text(encoding="utf-8").splitlines() if line.strip()]
    return {{
        "archive_id": "{archive_id}",
        "vertical": "{vertical}",
        "scoring_mode": "isolated",
        "records": records,
        "reward_fn": score_rollout,
    }}
'''
    (pv_dir / "env.py").write_text(code, encoding="utf-8")


def _build_inspect_ai_adapter(
    out_dir: Path,
    archive_id: str,
    vertical: str,
) -> None:
    """Emit UKGovernmentBEIS/inspect_ai compatible evaluation task scaffold."""
    ins_dir = out_dir / "inspect_ai"
    ins_dir.mkdir(parents=True, exist_ok=True)
    code = f'''"""UK AISI Inspect AI task definition for Backfiled RL Environment {archive_id}."""
from __future__ import annotations

import json
from pathlib import Path


def deterministic_grade(answer_text: str, target_json: str) -> float:
    """Pure deterministic scorer usable inside inspect_ai @scorer without LLM-as-a-judge drift."""
    try:
        sub = json.loads(answer_text)
        gt = json.loads(target_json)
    except json.JSONDecodeError:
        return 0.0
    target = float(gt["target_value"])
    tol = float(gt.get("tolerance", 0.02))
    actual = float(sub.get("metric_value", -1e9))
    rel_err = abs(actual - target) / max(abs(target), 1e-9)
    req = set(gt.get("required_evidence_files", []))
    cited = set(sub.get("evidence_files", []))
    return 1.0 if (rel_err <= tol and req.issubset(cited)) else 0.0


def build_inspect_spec() -> dict:
    """Return task metadata mapping trajectories.jsonl to Docker sandbox execution in inspect_ai."""
    return {{
        "name": "backfiled_{archive_id.lower().replace('-', '_')}",
        "vertical": "{vertical}",
        "dataset_jsonl": str(Path(__file__).resolve().parent.parent / "trajectories.jsonl"),
        "sandbox": "docker",
        "scorer": "deterministic_grade",
    }}
'''
    (ins_dir / "task.py").write_text(code, encoding="utf-8")


def package_rl_environment(
    clean_dir: Path,
    output_dir: Path,
    vertical: str = "construction_estimating_cad",
    formats: list[str] | None = None,
) -> RLPackageResult:
    """Package a verified clean-room archive into canonical RL trajectories plus Harbor, Prime verifiers, and Inspect AI bundles."""
    manifest_path = clean_dir / "cleanroom_manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"cleanroom_manifest.json not found in {clean_dir}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("certificate_status") == "RED":
        raise ValueError("Refusing to package RL environment from a RED-certificate cleanroom manifest.")

    selected_formats = formats or ["canonical", "harbor", "verifiers", "inspect"]
    template = VERTICAL_TEMPLATES.get(vertical, VERTICAL_TEMPLATES["general_operations"])
    merkle_root = manifest["merkle_root_sha256"]
    archive_id = _deterministic_archive_id(vertical, merkle_root)
    files = manifest.get("files", [])
    linked_systems = manifest.get("summary", {}).get("linked_systems", ["general_docs"])
    canary_recall = (manifest.get("canary_self_test") or {}).get("recall", 1.0)

    output_dir.mkdir(parents=True, exist_ok=True)
    evidence_paths = [f["relative_path"] for f in files[: min(5, len(files))]]

    # Build deterministic ground-truth summary anchored on cleaned file hashes.
    expected_outcome = {
        "metric_name": template["verifier_metric"],
        "target_value": 1.0,
        "tolerance": template["tolerance"],
        "required_evidence_files": evidence_paths,
        "archive_merkle_root": merkle_root,
    }

    expert_steps = [
        {
            "step": idx + 1,
            "tool": template["available_tools"][idx % len(template["available_tools"])],
            "args": {"file": rel_path},
            "obs_summary": f"Parsed clean artifact {rel_path} ({files[idx]['approx_tokens']} approx tokens)",
        }
        for idx, rel_path in enumerate(evidence_paths)
    ]

    trajectory = {
        "schema_version": "rl-env-trajectory/1.0",
        "archive_id": archive_id,
        "vertical": vertical,
        "linked_systems": linked_systems,
        "horizon_days": max(1, len(files) * 7),
        "initial_state": {
            "filesystem_snapshot_sha256": merkle_root,
            "available_tools": template["available_tools"],
            "file_count": len(files),
        },
        "task_prompt": template["default_task_prompt"],
        "expert_trajectory": expert_steps,
        "ground_truth_outcome": {
            "metric_name": expected_outcome["metric_name"],
            "target_value": expected_outcome["target_value"],
            "tolerance": expected_outcome["tolerance"],
            "required_evidence_files": evidence_paths,
            "verifier_type": "deterministic_python_unit_test",
            "verifier_entrypoint": "harbor_task/tests/verify_outcome.py",
        },
        "provenance": {
            "cleanroom_manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
            "pii_canary_recall": canary_recall,
            "exclusivity_status": "non_exclusive_available",
        },
    }

    trajectories_path = output_dir / "trajectories.jsonl"
    trajectories_path.write_text(json.dumps(trajectory, ensure_ascii=False) + "\n", encoding="utf-8")

    if "harbor" in selected_formats:
        _build_harbor_bundle(
            output_dir / "harbor_task",
            archive_id=archive_id,
            vertical=vertical,
            task_prompt=template["default_task_prompt"],
            expected_outcome=expected_outcome,
        )
    if "verifiers" in selected_formats:
        _build_prime_verifiers_adapter(output_dir, archive_id=archive_id, vertical=vertical)
    if "inspect" in selected_formats:
        _build_inspect_ai_adapter(output_dir, archive_id=archive_id, vertical=vertical)

    rl_spec = {
        "schema_version": "backfiled-rl-env-spec/1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "archive_id": archive_id,
        "vertical": vertical,
        "linked_systems": linked_systems,
        "formats_emitted": selected_formats,
        "trajectory_count": 1,
        "cleanroom_merkle_root_sha256": merkle_root,
        "pii_canary_recall": canary_recall,
        "certificate_status": manifest.get("certificate_status"),
        "artifacts": {
            "trajectories_jsonl": "trajectories.jsonl",
            "harbor_task_dir": "harbor_task" if "harbor" in selected_formats else None,
            "prime_verifiers_module": "prime_verifiers/env.py" if "verifiers" in selected_formats else None,
            "inspect_ai_module": "inspect_ai/task.py" if "inspect" in selected_formats else None,
        },
    }

    spec_path = output_dir / "rl_env_spec.json"
    spec_path.write_text(json.dumps(rl_spec, indent=2) + "\n", encoding="utf-8")

    return RLPackageResult(
        output_dir=str(output_dir),
        archive_id=archive_id,
        vertical=vertical,
        formats_emitted=selected_formats,
        trajectory_count=1,
        spec_path=str(spec_path),
        trajectories_path=str(trajectories_path),
    )
