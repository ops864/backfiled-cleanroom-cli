"""Unit tests for Layer 2 Spirit-Airlines HR, privilege, HIPAA PHI, vendor-IP, and client-NDA quarantine."""

from backfiled_cleanroom.quarantine import QuarantineEngine, QuarantinePolicy


def test_hr_and_spirit_airlines_employee_quarantine() -> None:
    engine = QuarantineEngine()

    d1 = engine.evaluate("hr/2025_payroll_register.csv", "name,gross_wages\nJane,120000")
    assert d1.quarantined and d1.category == "employee_hr_quarantine"

    d2 = engine.evaluate("email/msg_42.eml", "Requesting FMLA leave for surgery recovery next month.")
    assert d2.quarantined and d2.category == "employee_hr_quarantine"

    d3 = engine.evaluate("email/union_note.eml", "Shop steward filed a union grievance under the CBA.")
    assert d3.quarantined and d3.category == "employee_hr_quarantine"

    d4 = engine.evaluate("calendar/personal.txt", "Reminder: school pickup at 3:15pm and dentist appointment.")
    assert d4.quarantined and d4.category == "employee_hr_quarantine"


def test_privilege_phi_vendor_ip_and_client_nda_quarantine() -> None:
    policy = QuarantinePolicy(client_exclusions=["*secret_client_co*", "Project Falcon"])
    engine = QuarantineEngine(policy)

    d_priv = engine.evaluate("legal/memo.txt", "ATTORNEY-CLIENT PRIVILEGED memo from outside counsel.")
    assert d_priv.quarantined and d_priv.category == "attorney_client_privilege"

    d_aba = engine.evaluate("notes/file.txt", "Client matter file subject to ABA Model Rule 1.6.")
    assert d_aba.quarantined and d_aba.category == "attorney_client_privilege"

    d_phi = engine.evaluate("ops/claim.txt", "Patient MRN: 9928412 ICD-10: J45.909")
    assert d_phi.quarantined and d_phi.category == "hipaa_phi_quarantine"

    d_vendor = engine.evaluate("vendor_sdk/libfoo.txt", "Proprietary third-party SDK library.")
    assert d_vendor.quarantined and d_vendor.category == "vendor_ip_quarantine"

    d_client = engine.evaluate("estimating/bid_9.csv", "Scope notes for Project Falcon steel retrofit.")
    assert d_client.quarantined and d_client.category == "client_nda_exclusion"

    d_clean = engine.evaluate("estimating/change_order_14.csv", "sku,qty,unit_cost\nW12x26_galv,14,420.50\n")
    assert not d_clean.quarantined
