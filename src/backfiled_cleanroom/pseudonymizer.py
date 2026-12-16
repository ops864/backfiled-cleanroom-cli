"""Layer 1: Zero-upload entity-consistent HMAC-SHA256 pseudonymizer and temporal shifter."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from email.utils import format_datetime, parsedate_to_datetime
import hashlib
import hmac
import math
import os
import re
from typing import Iterable


FREE_EMAIL_DOMAINS = {
    "gmail",
    "googlemail",
    "yahoo",
    "outlook",
    "hotmail",
    "live",
    "icloud",
    "me",
    "aol",
    "proton",
    "protonmail",
    "pm",
    "fastmail",
    "zoho",
}

ORG_SUFFIXES = (
    "LLC",
    "L.L.C.",
    "Inc.",
    "Inc",
    "Corp.",
    "Corp",
    "Corporation",
    "Ltd.",
    "Ltd",
    "Limited",
    "LLP",
    "L.L.P.",
    "LP",
    "Co.",
    "Company",
    "Holdings",
    "Group",
    "Partners",
    "Contractors",
    "Construction",
    "Concrete",
    "Mechanical",
    "Electric",
    "Electrical",
    "Engineering",
    "Manufacturing",
    "Industries",
    "Solutions",
    "Systems",
    "Technologies",
    "Services",
    "Logistics",
    "Supply",
    "Materials",
    "Builders",
    "Fabrication",
    "HVAC",
)

PERSON_HINT_KEYS = {
    "from",
    "to",
    "cc",
    "bcc",
    "sender",
    "recipient",
    "reply-to",
    "name",
    "full_name",
    "fullname",
    "contact",
    "contact_name",
    "author",
    "owner",
    "assignee",
    "approver",
    "approved_by",
    "estimator",
    "technician",
    "engineer",
    "manager",
    "buyer",
    "requester",
    "submitted_by",
    "prepared_by",
    "customer_name",
    "rep",
    "agent",
}

ORG_HINT_KEYS = {
    "org",
    "organization",
    "company",
    "company_name",
    "client",
    "client_name",
    "vendor",
    "vendor_name",
    "supplier",
    "subcontractor",
    "contractor",
    "account_name",
    "customer",
    "firm",
}

ACCOUNT_HINT_KEYS = {
    "account",
    "account_number",
    "acct",
    "routing",
    "routing_number",
    "bank_account",
    "ach_account",
    "wire_account",
}

NON_PERSON_STOPWORDS = {
    "Change Order",
    "Purchase Order",
    "Work Order",
    "Structural Revision",
    "Unit Rate",
    "Steel Beam",
    "North Tower",
    "South Wing",
    "East Annex",
    "West Wing",
    "Main Street",
    "United States",
    "New York",
    "Los Angeles",
    "San Francisco",
    "San Diego",
    "Chicago Illinois",
    "General Counsel",
    "Project Manager",
    "Chief Estimator",
    "Field Service",
    "Quick Books",
    "Net Suite",
    "Service Titan",
    "Google Workspace",
    "Microsoft Teams",
    "Line Item",
    "Total Cost",
    "Final Cost",
    "Invoice Number",
    "Payment Terms",
    "Net Days",
    "Bid Sheet",
    "Cost Table",
    "Labor Rate",
    "Material Cost",
    "Roofing Unit",
    "Chiller Plant",
    "Cooling Tower",
    "Circuit Board",
    "Power Supply",
    "Surface Mount",
    "Lead Time",
    "Quality Control",
    "Root Cause",
    "Service Ticket",
    "Support Ticket",
    "Status Open",
    "Status Closed",
    "High Priority",
    "Medium Priority",
    "Low Priority",
    "Dear Sir",
    "Dear Madam",
    "Best Regards",
    "Kind Regards",
    "Thank You",
    "Please Find",
    "Let Me",
    "See Attached",
    "Section Bankruptcy",
    "Chapter Bankruptcy",
    "Monday Morning",
    "Tuesday Afternoon",
    "Friday Morning",
}

NON_PERSON_FIRST_WORDS = {
    "The",
    "This",
    "That",
    "These",
    "Those",
    "When",
    "Where",
    "What",
    "Which",
    "Please",
    "Thank",
    "Thanks",
    "Best",
    "Kind",
    "Warm",
    "Regards",
    "Sincerely",
    "Hello",
    "Dear",
    "Subject",
    "Date",
    "From",
    "Invoice",
    "Quote",
    "Order",
    "Project",
    "Revision",
    "Building",
    "Floor",
    "Suite",
    "Room",
    "Unit",
    "Part",
    "Model",
    "Serial",
    "System",
    "Error",
    "Status",
    "Total",
    "Subtotal",
    "Balance",
    "Amount",
    "Payment",
    "Credit",
    "Debit",
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
    "North",
    "South",
    "East",
    "West",
    "Central",
    "Upper",
    "Lower",
    "Commercial",
    "Industrial",
    "Structural",
    "Mechanical",
    "Electrical",
    "Hardware",
    "Software",
    "Server",
    "Database",
    "Table",
    "Column",
    "File",
    "Folder",
    "Sheet",
    "Drawing",
    "Blueprint",
    "Change",
    "Work",
    "Purchase",
    "Estimate",
    "Approved",
    "Pending",
    "Rejected",
    "Completed",
    "Closed",
    "Open",
    "High",
    "Medium",
    "Low",
    "Critical",
    "Urgent",
    "Standard",
    "Custom",
    "Final",
    "Draft",
    "Original",
    "Revised",
    "Updated",
    "Signed",
    "Internal",
    "External",
    "Direct",
    "Indirect",
    "Net",
    "Gross",
    "Labor",
    "Material",
    "Equipment",
    "Freight",
    "Shipping",
    "Delivery",
    "Warranty",
    "Service",
    "Support",
    "Ticket",
    "Issue",
    "Incident",
    "Alert",
    "Warning",
    "Notice",
    "Policy",
    "Agreement",
    "Contract",
    "Schedule",
    "Exhibit",
    "Appendix",
    "Section",
    "Article",
    "Clause",
    "Chapter",
    "Federal",
    "State",
    "County",
    "City",
    "Street",
    "Avenue",
    "Boulevard",
    "Road",
    "Drive",
    "Lane",
    "Court",
    "Way",
    "Place",
    "Parkway",
    "Highway",
    "Route",
    "Zip",
    "Code",
    "Tax",
    "Account",
    "Routing",
    "Bank",
    "Wire",
    "Check",
}

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
KNOWN_SECRET_RE = re.compile(
    r"\b(?:"
    r"sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|pk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|ASIA[0-9A-Z]{16}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|gho_[A-Za-z0-9]{20,}"
    r"|ghu_[A-Za-z0-9]{20,}"
    r"|ghs_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|rk_live_[A-Za-z0-9]{16,}"
    r")\b"
)
ASSIGNED_SECRET_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|password|passwd|bearer)\b\s*[:=]\s*['\"]?)([A-Za-z0-9+/=._-]{16,})(['\"]?)"
)
SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
LABELED_SSN_RE = re.compile(r"(?i)\b(?:ssn|social\s+security(?:\s+number)?)\s*[:#=-]?\s*\d{3}[\s-]?\d{2}[\s-]?\d{4}\b")
LABELED_EIN_RE = re.compile(r"(?i)\b(?:ein|fein|tax\s*id|employer\s+id)\s*[:#=-]?\s*(\d{2}-\d{7})\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
CC_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?:\s*(?:x|ext\.?)\s*\d{1,5})?(?!\w)",
    re.IGNORECASE,
)
STREET_ADDR_RE = re.compile(
    r"\b\d{1,6}\s+(?:[NSEW]\.?\s+)?(?:[A-Z0-9][A-Za-z0-9.'-]+\s+){1,4}"
    r"(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|Lane|Ln\.?|Court|Ct\.?|Way|Place|Pl\.?|Parkway|Pkwy\.?|Suite|Ste\.?|Highway|Hwy\.?)"
    r"(?:,?\s*(?:Suite|Ste\.?|Apt\.?|Unit|#)\s*[A-Za-z0-9-]+)?"
    r"(?:,\s*[A-Z][A-Za-z .'-]+,\s*[A-Z]{2}\s+(\d{5})(?:-\d{4})?)?\b"
)
ACCT_INLINE_RE = re.compile(
    r"(?i)\b(account(?:\s+number|\s*#)?|acct(?:\s*#)?|routing(?:\s+number|\s*#)?|aba\s*#?)\s*[:=#-]?\s*(\d{6,17})\b"
)
ORG_SUFFIX_PATTERN = "|".join(re.escape(s) for s in sorted(ORG_SUFFIXES, key=len, reverse=True))
ORG_RE = re.compile(
    rf"\b([A-Z][A-Za-z0-9&'.-]+(?:\s+[A-Z0-9][A-Za-z0-9&'.-]+){{0,4}}\s+(?:{ORG_SUFFIX_PATTERN}))(?=\s|$|[,.;:)\]])"
)
SALUTATION_NAME_RE = re.compile(
    r"\b(Hi|Hello|Dear|Thanks|Thank you|Regards|Best|Best regards|Kind regards|Sincerely|Attn|Attention|Signed|Approved by|Prepared by|Estimator|Contact|Manager|From|To)\s*[:,]?\s+([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){1,2})\b"
)
TWO_WORD_NAME_RE = re.compile(r"\b([A-Z][a-z]{1,18}\s+[A-Z][a-z]{1,20})\b")
ISO_DATE_RE = re.compile(r"\b(20\d{2}|19\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b")
US_DATE_RE = re.compile(r"\b(0?[1-9]|1[0-2])/(0?[1-9]|[12]\d|3[01])/(20\d{2}|19\d{2})\b")


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def luhn_valid(digits: str) -> bool:
    """Return True if a numeric string passes the Luhn check (13-19 digits)."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


LEGAL_ENTITY_SUFFIXES = {
    "llc",
    "inc",
    "corp",
    "corporation",
    "ltd",
    "limited",
    "llp",
    "lp",
    "co",
    "company",
    "pc",
    "pllc",
    "gmbh",
    "sa",
    "plc",
}


def _normalize_org_key(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9\s]", " ", name.lower()).strip()
    tokens = cleaned.split()
    while len(tokens) > 1 and tokens[-1] in LEGAL_ENTITY_SUFFIXES:
        tokens.pop()
    return "".join(tokens)


def _normalize_person_key(name: str) -> str:
    cleaned = re.sub(r"[^a-z\s]", " ", name.lower())
    return " ".join(cleaned.split())


def _canonical_domain_stem(domain: str) -> str:
    parts = domain.lower().strip().split(".")
    if len(parts) >= 2:
        stem = parts[-2]
        if stem in {"co", "com", "org", "net", "gov"} and len(parts) >= 3:
            stem = parts[-3]
    else:
        stem = parts[0]
    return re.sub(r"[^a-z0-9]", "", stem)


@dataclass
class PseudonymizationStats:
    persons_mapped: int = 0
    orgs_mapped: int = 0
    emails_mapped: int = 0
    phones_mapped: int = 0
    accounts_mapped: int = 0
    addresses_redacted: int = 0
    ssns_removed: int = 0
    eins_removed: int = 0
    credit_cards_removed: int = 0
    ibans_removed: int = 0
    secrets_removed: int = 0
    dates_shifted: int = 0
    replacements_by_type: dict[str, int] = field(default_factory=dict)

    def bump(self, kind: str, n: int = 1) -> None:
        self.replacements_by_type[kind] = self.replacements_by_type.get(kind, 0) + n


class CleanRoomPseudonymizer:
    """Deterministic keyed HMAC-SHA256 pseudonymizer with cross-file coreference preservation."""

    def __init__(
        self,
        salt: bytes | None = None,
        date_shift_days: int | None = None,
        known_people: Iterable[str] = (),
        known_orgs: Iterable[str] = (),
    ) -> None:
        self._salt: bytes = salt if salt is not None else os.urandom(32)
        if len(self._salt) < 16:
            raise ValueError("Salt must be at least 16 bytes (256-bit default).")
        if date_shift_days is None:
            # Uniform random shift between -365 and -30 days derived locally (never shifted into future).
            digest = hmac.new(self._salt, b"__date_shift__", hashlib.sha256).digest()
            raw_int = int.from_bytes(digest[:4], "big")
            self.date_shift_days = -(30 + (raw_int % 336))
        else:
            self.date_shift_days = int(date_shift_days)

        self._hmac_to_token: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {
            "PERSON": 0,
            "ORG": 0,
            "PHONE": 0,
            "ACCT": 0,
            "ADDR": 0,
        }
        self._known_people_map: dict[str, str] = {}
        self._known_orgs_map: dict[str, str] = {}
        self.stats = PseudonymizationStats()

        for person in known_people:
            self.register_person(person)
        for org in known_orgs:
            self.register_org(org)

    @property
    def salt_fingerprint(self) -> str:
        """Non-reversible SHA-256 fingerprint of the ephemeral salt (safe for audit manifests)."""
        return hashlib.sha256(b"backfiled-salt-fp:" + self._salt).hexdigest()[:16]

    def _hmac_key(self, namespace: str, canonical: str) -> str:
        msg = f"{namespace}:{canonical}".encode("utf-8")
        return hmac.new(self._salt, msg, hashlib.sha256).hexdigest()

    def _allocate(self, namespace: str, canonical: str) -> str:
        h = self._hmac_key(namespace, canonical)
        cache_key = (namespace, h)
        existing = self._hmac_to_token.get(cache_key)
        if existing is not None:
            return existing
        self._counters[namespace] += 1
        idx = self._counters[namespace]
        if namespace == "PERSON":
            token = f"PERSON_{idx:03d}"
            self.stats.persons_mapped += 1
        elif namespace == "ORG":
            token = f"ORG_{idx:03d}"
            self.stats.orgs_mapped += 1
        elif namespace == "PHONE":
            token = f"[PHONE_{idx:03d}]"
            self.stats.phones_mapped += 1
        elif namespace == "ACCT":
            token = f"[ACCT_{idx:03d}]"
            self.stats.accounts_mapped += 1
        else:
            token = f"[{namespace}_{idx:03d}]"
        self._hmac_to_token[cache_key] = token
        return token

    def register_person(self, name: str) -> str:
        norm = _normalize_person_key(name)
        if not norm:
            return name
        token = self._allocate("PERSON", norm)
        self._known_people_map[norm] = token
        return token

    def register_org(self, org_name: str) -> str:
        norm = _normalize_org_key(org_name)
        if not norm:
            return org_name
        token = self._allocate("ORG", norm)
        self._known_orgs_map[norm] = token
        return token

    def preindex_texts(self, texts: Iterable[str]) -> None:
        """Pre-pass across all files so emails, organizations, and headers register consistent tokens before replacement."""
        for text in texts:
            for local_part, domain in EMAIL_RE.findall(text):
                stem = _canonical_domain_stem(domain)
                if stem and stem not in FREE_EMAIL_DOMAINS:
                    self._allocate("ORG", stem)
                    self._known_orgs_map[stem] = self._allocate("ORG", stem)
                person_tokens = [p for p in re.split(r"[._-]+", local_part) if p.isalpha() and len(p) >= 2]
                if len(person_tokens) >= 2:
                    norm = " ".join(p.lower() for p in person_tokens[:2])
                    self._known_people_map[norm] = self._allocate("PERSON", norm)
            for match in ORG_RE.finditer(text):
                self.register_org(match.group(1))
            for match in SALUTATION_NAME_RE.finditer(text):
                candidate = match.group(2)
                if self._looks_like_person(candidate):
                    self.register_person(candidate)

    def _looks_like_person(self, candidate: str) -> bool:
        if candidate in NON_PERSON_STOPWORDS:
            return False
        parts = candidate.split()
        if len(parts) < 2 or len(parts) > 3:
            return False
        if parts[0] in NON_PERSON_FIRST_WORDS:
            return False
        suffix_set = {s.rstrip(".") for s in ORG_SUFFIXES}
        if any(p.rstrip(".") in suffix_set for p in parts):
            return False
        return True

    def _replace_email(self, match: re.Match[str]) -> str:
        local_part, domain = match.group(1), match.group(2)
        if domain.lower().endswith(".example.invalid"):
            return match.group(0)
        stem = _canonical_domain_stem(domain)
        person_parts = [p for p in re.split(r"[._-]+", local_part) if p.isalpha() and len(p) >= 2]
        if len(person_parts) >= 2:
            person_key = " ".join(p.lower() for p in person_parts[:2])
        else:
            person_key = f"{local_part.lower()}@{domain.lower()}"
        person_token = self._allocate("PERSON", person_key)
        if len(person_parts) >= 2:
            self._known_people_map[person_key] = person_token
        person_slug = person_token.lower().replace("_", "")
        if stem and stem not in FREE_EMAIL_DOMAINS:
            org_token = self._allocate("ORG", stem)
            self._known_orgs_map[stem] = org_token
            org_slug = org_token.lower().replace("_", "")
        else:
            org_slug = "webmail"
        self.stats.emails_mapped += 1
        self.stats.bump("email")
        return f"{person_slug}@{org_slug}.example.invalid"

    def _replace_credit_card(self, match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if luhn_valid(digits):
            self.stats.credit_cards_removed += 1
            self.stats.bump("credit_card")
            return "[CC_REMOVED]"
        return raw

    def _replace_address(self, match: re.Match[str]) -> str:
        zip_code = match.group(1)
        self.stats.addresses_redacted += 1
        self.stats.bump("address")
        if zip_code and len(zip_code) == 5:
            return f"[ADDR_ZIP_{zip_code[:3]}XX]"
        return "[ADDR_REDACTED]"

    def _shift_iso_date(self, match: re.Match[str]) -> str:
        if self.date_shift_days == 0:
            return match.group(0)
        try:
            d = date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
            shifted = d + timedelta(days=self.date_shift_days)
            self.stats.dates_shifted += 1
            self.stats.bump("date_shift")
            return shifted.isoformat()
        except ValueError:
            return match.group(0)

    def _shift_us_date(self, match: re.Match[str]) -> str:
        if self.date_shift_days == 0:
            return match.group(0)
        try:
            d = date(int(match.group(3)), int(match.group(1)), int(match.group(2)))
            shifted = d + timedelta(days=self.date_shift_days)
            self.stats.dates_shifted += 1
            self.stats.bump("date_shift")
            return f"{shifted.month:02d}/{shifted.day:02d}/{shifted.year:04d}"
        except ValueError:
            return match.group(0)

    def _shift_rfc2822_date(self, value: str) -> str:
        if self.date_shift_days == 0:
            return value
        try:
            dt = parsedate_to_datetime(value)
            shifted = dt + timedelta(days=self.date_shift_days)
            self.stats.dates_shifted += 1
            self.stats.bump("date_shift")
            return format_datetime(shifted)
        except Exception:
            return value

    def transform_text(self, text: str, key_hint: str | None = None) -> str:
        """Transform arbitrary text or a structured field value using key_hint for contextual entity handling."""
        if not text:
            return text

        hint = key_hint.lower().strip() if key_hint else ""

        # Handle RFC2822 Date header on emails cleanly
        if hint == "date" and "," in text:
            shifted = self._shift_rfc2822_date(text)
            if shifted != text:
                return shifted

        # 1. Hard-strip private keys, JWTs, known API secret prefixes, and high-entropy assigned secrets.
        def _secret_repl(_: re.Match[str]) -> str:
            self.stats.secrets_removed += 1
            self.stats.bump("secret")
            return "[SECRET_REMOVED]"

        out = PEM_BLOCK_RE.sub(_secret_repl, text)
        out = JWT_RE.sub(_secret_repl, out)
        out = KNOWN_SECRET_RE.sub(_secret_repl, out)

        def _assigned_secret_repl(m: re.Match[str]) -> str:
            val = m.group(2)
            if shannon_entropy(val) >= 3.4 or len(val) >= 20:
                self.stats.secrets_removed += 1
                self.stats.bump("secret")
                return f"{m.group(1)}[SECRET_REMOVED]{m.group(3)}"
            return m.group(0)

        out = ASSIGNED_SECRET_RE.sub(_assigned_secret_repl, out)

        # Standalone high-entropy tokens (>4.5 bits/char, length >= 28, mixed classes, not file paths or URLs)
        def _high_entropy_repl(m: re.Match[str]) -> str:
            tok = m.group(0)
            if tok.startswith(("PERSON_", "ORG_", "[")):
                return tok
            if shannon_entropy(tok) > 4.5 and any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok):
                self.stats.secrets_removed += 1
                self.stats.bump("high_entropy_secret")
                return "[SECRET_REMOVED]"
            return tok

        out = re.sub(r"(?<![A-Za-z0-9_./:-])[A-Za-z0-9+/=_-]{28,}(?![A-Za-z0-9_./:-])", _high_entropy_repl, out)

        # 2. SSNs, EINs, IBANs, Credit Cards.
        def _ssn_repl(_: re.Match[str]) -> str:
            self.stats.ssns_removed += 1
            self.stats.bump("ssn")
            return "[SSN_REMOVED]"

        out = LABELED_SSN_RE.sub("SSN: [SSN_REMOVED]", out)
        if "SSN: [SSN_REMOVED]" in out and "SSN: [SSN_REMOVED]" not in text:
            self.stats.ssns_removed += 1
            self.stats.bump("ssn")
        out = SSN_RE.sub(_ssn_repl, out)

        def _ein_repl(m: re.Match[str]) -> str:
            self.stats.eins_removed += 1
            self.stats.bump("ein")
            return m.group(0).replace(m.group(1), "[EIN_REMOVED]")

        out = LABELED_EIN_RE.sub(_ein_repl, out)

        def _iban_repl(m: re.Match[str]) -> str:
            val = m.group(0)
            # Exclude short false positives; real IBANs are >= 15 chars with digits.
            if len(val) >= 15 and sum(ch.isdigit() for ch in val) >= 6:
                self.stats.ibans_removed += 1
                self.stats.bump("iban")
                return "[IBAN_REMOVED]"
            return val

        out = IBAN_RE.sub(_iban_repl, out)
        out = CC_CANDIDATE_RE.sub(self._replace_credit_card, out)

        # 3. Emails (links both PERSON and ORG consistently across files).
        out = EMAIL_RE.sub(self._replace_email, out)

        # 4. Phone numbers and bank/routing accounts.
        def _phone_repl(m: re.Match[str]) -> str:
            digits = re.sub(r"\D", "", m.group(0))
            if len(digits) == 11 and digits.startswith("1"):
                digits = digits[1:]
            self.stats.bump("phone")
            return self._allocate("PHONE", digits)

        out = PHONE_RE.sub(_phone_repl, out)

        def _acct_repl(m: re.Match[str]) -> str:
            self.stats.bump("account")
            return f"{m.group(1)}: {self._allocate('ACCT', m.group(2))}"

        out = ACCT_INLINE_RE.sub(_acct_repl, out)
        if hint in ACCOUNT_HINT_KEYS and re.fullmatch(r"\d{6,17}", out.strip()):
            self.stats.bump("account")
            return self._allocate("ACCT", out.strip())

        # 5. Street addresses.
        out = STREET_ADDR_RE.sub(self._replace_address, out)

        # 6. Structured key-hint direct entity mapping (exact CSV/JSON column/key accuracy).
        if hint in ORG_HINT_KEYS:
            stripped = out.strip()
            if stripped and not stripped.startswith(("ORG_", "PERSON_", "[")) and any(c.isalpha() for c in stripped):
                self.stats.bump("org")
                return self.register_org(stripped)

        if hint in PERSON_HINT_KEYS and "@" not in out:
            stripped = out.strip()
            if re.fullmatch(r"[A-Z][a-zA-Z'.-]+(?:\s+[A-Z][a-zA-Z'.-]+){1,2}", stripped):
                self.stats.bump("person")
                return self.register_person(stripped)

        # 7. Organization mentions (suffixed entities + already-registered org stems).
        def _org_repl(m: re.Match[str]) -> str:
            self.stats.bump("org")
            return self.register_org(m.group(1))

        out = ORG_RE.sub(_org_repl, out)

        # Replace previously known orgs that appear without suffix (e.g. from email domain or earlier org column).
        if self._known_orgs_map:
            for norm_org, token in sorted(self._known_orgs_map.items(), key=lambda kv: len(kv[0]), reverse=True):
                if len(norm_org) < 4:
                    continue
                # Match exact word boundary or spaced representation of known org stems.
                pattern = re.compile(rf"\b{re.escape(norm_org)}\b", re.IGNORECASE)
                out = pattern.sub(token, out)

        # 8. Person names in headers/salutations + pre-indexed cross-file person names.
        def _salutation_repl(m: re.Match[str]) -> str:
            prefix, candidate = m.group(1), m.group(2)
            if self._looks_like_person(candidate):
                self.stats.bump("person")
                tok = self.register_person(candidate)
                return m.group(0).replace(candidate, tok)
            return m.group(0)

        out = SALUTATION_NAME_RE.sub(_salutation_repl, out)

        # Replace any person already registered from email addresses or structured columns across files.
        if self._known_people_map:
            for norm_person, token in sorted(self._known_people_map.items(), key=lambda kv: len(kv[0]), reverse=True):
                parts = norm_person.split()
                if len(parts) < 2:
                    continue
                pattern = re.compile(r"\b" + r"\s+".join(re.escape(p) for p in parts) + r"\b", re.IGNORECASE)
                out = pattern.sub(token, out)

        # Catch remaining display-name patterns in email From/To lines like "Bob Smith <person001@...>"
        if hint in {"from", "to", "cc", "bcc", "sender", "reply-to"}:
            def _header_name_repl(m: re.Match[str]) -> str:
                cand = m.group(1)
                if self._looks_like_person(cand):
                    self.stats.bump("person")
                    return self.register_person(cand)
                return cand

            out = TWO_WORD_NAME_RE.sub(_header_name_repl, out)

        # 9. Temporal shifting (exact relative deltas preserved).
        out = ISO_DATE_RE.sub(self._shift_iso_date, out)
        out = US_DATE_RE.sub(self._shift_us_date, out)

        return out

    def export_summary(self) -> dict[str, object]:
        """Export non-sensitive run summary safe for inclusion in cleanroom_manifest.json."""
        return {
            "salt_fingerprint_sha256_prefix": self.salt_fingerprint,
            "date_shift_days": self.date_shift_days,
            "persons_mapped": self.stats.persons_mapped,
            "orgs_mapped": self.stats.orgs_mapped,
            "emails_mapped": self.stats.emails_mapped,
            "phones_mapped": self.stats.phones_mapped,
            "accounts_mapped": self.stats.accounts_mapped,
            "addresses_redacted": self.stats.addresses_redacted,
            "ssns_removed": self.stats.ssns_removed,
            "eins_removed": self.stats.eins_removed,
            "credit_cards_removed": self.stats.credit_cards_removed,
            "ibans_removed": self.stats.ibans_removed,
            "secrets_removed": self.stats.secrets_removed,
            "dates_shifted": self.stats.dates_shifted,
            "replacements_by_type": dict(self.stats.replacements_by_type),
        }
