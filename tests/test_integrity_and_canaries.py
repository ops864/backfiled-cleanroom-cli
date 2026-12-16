"""Unit tests for Layer 3 50-canary self-test, Frozen-2 media padding detection, MinHash dedup, and Merkle integrity."""

from pathlib import Path

from backfiled_cleanroom.integrity import (
    audit_directory,
    find_near_duplicates,
    redact_archive,
    run_canary_self_test,
    verify_manifest_integrity,
)


def test_50_canary_self_test_passes_green_with_high_recall_and_full_consistency() -> None:
    res = run_canary_self_test()
    assert res.total_canaries == 50
    assert res.recall >= 0.995, f"Recall too low: {res.recall}, missed={res.missed_canaries}"
    assert res.cross_file_consistency == 1.0
    assert res.passed is True
    assert res.certificate_status == "GREEN"


def test_frozen_2_media_padding_and_exact_duplicate_detection(tmp_path: Path) -> None:
    raw_dir = tmp_path / "padded_archive"
    (raw_dir / "estimating").mkdir(parents=True)
    (raw_dir / "estimating" / "bid.csv").write_text("item,qty,cost\nbeam_w12,14,420\n", encoding="utf-8")

    # Simulate "Frozen-2" padding: 6 identical fake .mp4 blobs nested deep inside innocuous folders.
    nested = raw_dir / "docs" / "2024" / "q3" / "misc"
    nested.mkdir(parents=True)
    blob = b"FAKE_MP4_FROZEN_2_PAYLOAD" * 200
    for i in range(6):
        (nested / f"training_clip_{i}.mp4").write_bytes(blob)

    report = audit_directory(raw_dir)
    assert report.frozen_2_padding_alert is True
    assert report.media_bloat_files == 6
    assert report.exact_duplicate_files == 5
    assert report.media_bloat_ratio > 0.90


def test_minhash_lsh_catches_near_duplicates() -> None:
    base_words = [f"beam_spec_{i}" for i in range(80)]
    doc_a = " ".join(base_words)
    doc_b = " ".join(base_words[:-2] + ["revised_note_alpha", "revised_note_beta"])
    doc_c = " ".join(f"chiller_valve_metric_{i}" for i in range(80))

    pairs = find_near_duplicates({"a.txt": doc_a, "b.txt": doc_b, "c.txt": doc_c}, jaccard_threshold=0.85)
    assert len(pairs) == 1
    assert pairs[0]["file_a"] == "a.txt"
    assert pairs[0]["file_b"] == "b.txt"
    assert pairs[0]["jaccard"] >= 0.85


def test_merkle_verification_detects_tampering(tmp_path: Path) -> None:
    src = tmp_path / "src"
    out = tmp_path / "out"
    (src / "mail").mkdir(parents=True)
    (src / "estimating").mkdir(parents=True)
    (src / "mail" / "co.eml").write_text(
        "From: Marcus Vance <marcus.vance@apexstructural.com>\nSubject: CO 12\n\nApproved 14 beams for Apex Structural LLC.\n",
        encoding="utf-8",
    )
    (src / "estimating" / "sheet.csv").write_text(
        "job,estimator,company,date\nJ1,Marcus Vance,Apex Structural LLC,2026-04-10\n",
        encoding="utf-8",
    )

    manifest = redact_archive(src, out, date_shift_days=-45, run_canaries=True)
    assert manifest["certificate_status"] == "GREEN"
    assert manifest["telemetry_bytes_sent"] == 0

    check_ok = verify_manifest_integrity(out)
    assert check_ok["valid"] is True
    assert check_ok["merkle_matches"] is True
    assert check_ok["residual_leaks"] == []

    # Tamper with a clean file and prove Merkle verification catches it.
    target = out / "clean_files" / "estimating" / "sheet.csv"
    target.write_text(target.read_text(encoding="utf-8") + "TAMPERED\n", encoding="utf-8")
    check_bad = verify_manifest_integrity(out)
    assert check_bad["valid"] is False
    assert check_bad["merkle_matches"] is False
