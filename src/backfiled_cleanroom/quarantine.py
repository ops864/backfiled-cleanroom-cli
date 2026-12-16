"""Layer 2: Spirit-Airlines employee/HR, attorney-client privilege, HIPAA PHI, and vendor-IP quarantine engine."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
from pathlib import Path
import re


HR_PATH_TOKENS = (
    "/hr/",
    "/human_resources/",
    "/human-resources/",
    "/payroll/",
    "/benefits/",
    "/personnel/",
    "/employees/",
    "/performance_reviews/",
    "/disciplinary/",
    "/fmla/",
    "/union/",
    "/grievances/",
    "payroll",
    "w2_",
    "w-2",
    "w4_",
    "i-9",
    "severance",
    "pip_review",
    "termination_letter",
)

HR_CONTENT_PATTERNS = (
    re.compile(r"(?i)\b(?:fmla|family\s+and\s+medical\s+leave|ada\s+accommodation|workers['’]?\s*comp)\b"),
    re.compile(r"(?i)\b(?:performance\s+improvement\s+plan|disciplinary\s+action|written\s+warning|severance\s+agreement)\b"),
    re.compile(r"(?i)\b(?:payroll\s+register|direct\s+deposit\s+authorization|form\s+w-?2|form\s+i-?9|gross\s+wages|withholding\s+allowance)\b"),
    re.compile(r"(?i)\b(?:collective\s+bargaining\s+agreement|union\s+grievance|shop\s+steward|nlrb\s+charge)\b"),
    re.compile(r"(?i)\b(?:school\s+pickup|doctor['’]?s?\s+appointment|dentist\s+appointment|pediatrician|therapy\s+session)\b"),
)

PRIVILEGE_CONTENT_PATTERNS = (
    re.compile(r"(?i)\battorney[\s-]client\s+privileged\b"),
    re.compile(r"(?i)\bwork[\s-]product\s+(?:doctrine|privileged|protected)\b"),
    re.compile(r"(?i)\bprivileged\s+and\s+confidential\b.{0,80}\b(?:counsel|attorney|law\s+firm|legal\s+advice)\b"),
    re.compile(r"(?i)\b(?:outside\s+counsel|litigation\s+hold|aba\s+model\s+rule\s+1\.6|client\s+matter\s+file)\b"),
)

PHI_CONTENT_PATTERNS = (
    re.compile(r"(?i)\b(?:protected\s+health\s+information|hipaa\s+authorization|medical\s+record\s+number|\bMRN\s*[:#]\s*\d+)\b"),
    re.compile(r"(?i)\b(?:icd-10\s*[:#]?\s*[A-Z]\d{2}|patient\s+dob|diagnosis\s+code|clinical\s+encounter\s+note)\b"),
)

VENDOR_IP_PATH_TOKENS = (
    "node_modules/",
    "vendor_sdk/",
    "licensed_stock/",
    "shutterstock",
    "gettyimages",
    "adobe_stock",
    "third_party_binaries/",
    ".license",
)

VENDOR_IP_CONTENT_PATTERNS = (
    re.compile(r"(?i)\bproprietary\s+third[\s-]party\s+(?:sdk|binary|library|source\s+code)\b"),
    re.compile(r"(?i)\bdo\s+not\s+redistribute\b.{0,80}\b(?:licensed\s+by|copyright\s+of\s+third\s+party)\b"),
    re.compile(r"(?i)\bclient[\s-]owned\s+(?:cad|drawings|intellectual\s+property)\b.{0,80}\bstrict\s+nda\b"),
)


@dataclass
class QuarantinePolicy:
    exclude_hr: bool = True
    exclude_privileged: bool = True
    exclude_phi: bool = True
    exclude_vendor_ip: bool = True
    client_exclusions: list[str] = field(default_factory=list)

    @classmethod
    def from_client_file(cls, path: Path | None, **kwargs: bool) -> "QuarantinePolicy":
        exclusions: list[str] = []
        if path is not None and path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                cleaned = line.strip()
                if cleaned and not cleaned.startswith("#"):
                    exclusions.append(cleaned)
        return cls(client_exclusions=exclusions, **kwargs)


@dataclass
class QuarantineDecision:
    quarantined: bool
    category: str | None = None
    rule: str | None = None


class QuarantineEngine:
    """Evaluates files against Spirit-Airlines HR, privilege, HIPAA PHI, vendor-IP, and client-NDA exclusion rules."""

    def __init__(self, policy: QuarantinePolicy | None = None) -> None:
        self.policy = policy or QuarantinePolicy()

    def evaluate(self, rel_path: str, text_content: str | None = None) -> QuarantineDecision:
        norm_path = "/" + rel_path.replace("\\", "/").lstrip("/").lower()

        # 1. Explicit seller-provided client NDA exclusion globs or literals.
        for pattern in self.policy.client_exclusions:
            p_low = pattern.lower()
            if fnmatch.fnmatch(rel_path.lower(), p_low) or fnmatch.fnmatch(norm_path, p_low) or p_low in norm_path:
                return QuarantineDecision(True, "client_nda_exclusion", f"path_match:{pattern}")
            if text_content and p_low in text_content.lower():
                return QuarantineDecision(True, "client_nda_exclusion", f"content_match:{pattern}")

        # 2. Spirit-Airlines Employee Personal / HR / Union Quarantine.
        if self.policy.exclude_hr:
            for token in HR_PATH_TOKENS:
                if token in norm_path:
                    return QuarantineDecision(True, "employee_hr_quarantine", f"hr_path:{token}")
            if text_content:
                for idx, regex in enumerate(HR_CONTENT_PATTERNS):
                    if regex.search(text_content):
                        return QuarantineDecision(True, "employee_hr_quarantine", f"hr_content_rule_{idx + 1}")

        # 3. Attorney-Client Privilege & ABA Model Rule 1.6 Quarantine.
        if self.policy.exclude_privileged and text_content:
            for idx, regex in enumerate(PRIVILEGE_CONTENT_PATTERNS):
                if regex.search(text_content):
                    return QuarantineDecision(True, "attorney_client_privilege", f"privilege_rule_{idx + 1}")

        # 4. HIPAA PHI Quarantine.
        if self.policy.exclude_phi and text_content:
            for idx, regex in enumerate(PHI_CONTENT_PATTERNS):
                if regex.search(text_content):
                    return QuarantineDecision(True, "hipaa_phi_quarantine", f"phi_rule_{idx + 1}")

        # 5. Third-Party Vendor IP Quarantine.
        if self.policy.exclude_vendor_ip:
            for token in VENDOR_IP_PATH_TOKENS:
                if token in norm_path:
                    return QuarantineDecision(True, "vendor_ip_quarantine", f"vendor_path:{token}")
            if text_content:
                for idx, regex in enumerate(VENDOR_IP_CONTENT_PATTERNS):
                    if regex.search(text_content):
                        return QuarantineDecision(True, "vendor_ip_quarantine", f"vendor_content_rule_{idx + 1}")

        return QuarantineDecision(False, None, None)
