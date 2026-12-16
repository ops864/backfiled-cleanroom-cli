"""Backfiled Clean-Room CLI: Zero-upload local redaction, integrity audit, and verifiable RL packaging."""

from .integrity import (
    CanaryTestResult,
    IntegrityReport,
    compute_merkle_root,
    run_canary_self_test,
    verify_manifest_integrity,
)
from .pseudonymizer import CleanRoomPseudonymizer, PseudonymizationStats
from .quarantine import QuarantineDecision, QuarantineEngine, QuarantinePolicy
from .rl_packager import RLPackageResult, package_rl_environment

__all__ = [
    "CanaryTestResult",
    "CleanRoomPseudonymizer",
    "IntegrityReport",
    "PseudonymizationStats",
    "QuarantineDecision",
    "QuarantineEngine",
    "QuarantinePolicy",
    "RLPackageResult",
    "compute_merkle_root",
    "package_rl_environment",
    "run_canary_self_test",
    "verify_manifest_integrity",
]

__version__ = "0.1.0"
