"""Unit tests for Layer 1 entity-consistent HMAC pseudonymization and temporal shifting."""

from datetime import date
from pathlib import Path

from backfiled_cleanroom.parsers import transform_file_content
from backfiled_cleanroom.pseudonymizer import CleanRoomPseudonymizer


def test_cross_file_hmac_coreference_consistency() -> None:
    eml = (
        "From: Bob Smith <bob.smith@acmeconcrete.com>\n"
        "To: Sarah Chen <sarah.chen@summitbuilders.com>\n"
        "Date: Tue, 12 May 2026 10:00:00 -0700\n"
        "Subject: Quote for Acme Concrete LLC\n\n"
        "Hi Sarah Chen,\n"
        "Bob Smith here from Acme Concrete LLC. Call (415) 555-0199.\n"
    )
    csv_text = (
        "job_id,estimator,company,email,submitted_date\n"
        "JOB-101,Bob Smith,Acme Concrete LLC,bob.smith@acmeconcrete.com,2026-05-12\n"
        "JOB-102,Sarah Chen,Summit Builders,sarah.chen@summitbuilders.com,2026-05-16\n"
    )
    json_text = (
        '{\n'
        '  "approver": "Bob Smith",\n'
        '  "client_name": "Acme Concrete LLC",\n'
        '  "approved_on": "2026-05-23"\n'
        '}\n'
    )

    p = CleanRoomPseudonymizer(date_shift_days=-100)
    p.preindex_texts([eml, csv_text, json_text])

    out_eml = transform_file_content(Path("mail/q.eml"), eml, p.transform_text)
    out_csv = transform_file_content(Path("estimating/jobs.csv"), csv_text, p.transform_text)
    out_json = transform_file_content(Path("erp/approval.json"), json_text, p.transform_text)

    for raw in ("Bob Smith", "Sarah Chen", "Acme Concrete", "bob.smith@acmeconcrete.com", "415"):
        assert raw.lower() not in out_eml.lower()
        assert raw.lower() not in out_csv.lower()
        assert raw.lower() not in out_json.lower()

    bob_tok = p.register_person("Bob Smith")
    acme_tok = p.register_org("Acme Concrete LLC")

    assert bob_tok in out_eml
    assert bob_tok in out_csv
    assert bob_tok in out_json
    assert acme_tok in out_eml
    assert acme_tok in out_csv
    assert acme_tok in out_json
    assert f"{bob_tok.lower().replace('_', '')}@{acme_tok.lower().replace('_', '')}.example.invalid" in out_eml


def test_temporal_shifting_preserves_exact_relative_deltas() -> None:
    p = CleanRoomPseudonymizer(date_shift_days=-120)
    raw = "Quote sent 2026-05-01, revised 2026-05-05, invoice paid 2026-05-16."
    scrubbed = p.transform_text(raw)
    assert "2026-05-01" not in scrubbed
    assert "2026-05-05" not in scrubbed
    assert "2026-05-16" not in scrubbed

    import re

    dates = [date.fromisoformat(d) for d in re.findall(r"\d{4}-\d{2}-\d{2}", scrubbed)]
    assert len(dates) == 3
    assert (dates[1] - dates[0]).days == 4
    assert (dates[2] - dates[1]).days == 11


def test_secrets_ssn_ein_cc_iban_and_address_stripping() -> None:
    p = CleanRoomPseudonymizer(date_shift_days=-30)
    raw = (
        "AWS=AKIAIOSFODNN7EXAMPLE GH=ghp_1234567890abcdef1234567890abcdef1234 "
        "SSN 123-45-6789 EIN: 12-3456789 CC 4111-1111-1111-1111 "
        "IBAN DE89370400440532013000 "
        "Site: 1450 Market Boulevard, Suite 400, San Francisco, CA 94103"
    )
    out = p.transform_text(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "ghp_1234567890" not in out
    assert "123-45-6789" not in out
    assert "12-3456789" not in out
    assert "4111-1111" not in out
    assert "DE89370400440532013000" not in out
    assert "1450 Market Boulevard" not in out
    assert "[SECRET_REMOVED]" in out
    assert "[SSN_REMOVED]" in out
    assert "[EIN_REMOVED]" in out
    assert "[CC_REMOVED]" in out
    assert "[IBAN_REMOVED]" in out
    assert "[ADDR_ZIP_941XX]" in out
