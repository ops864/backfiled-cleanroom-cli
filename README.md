# backfiled-cleanroom

Open-source, zero-upload local redactor, integrity auditor, and verifiable RL environment packager built for Backfiled (`https://backfiled.com`, published under `github.com/ops864`).

## Guarantees

- **Zero network egress:** Pure Python 3.11+ standard library core with zero runtime dependencies and zero telemetry. Every byte stays on the seller's machine.
- **Entity-consistent HMAC-SHA256 pseudonymization:** Generates a 256-bit ephemeral per-run salt (`os.urandom(32)`) and maps people, organizations, emails, phones, and account IDs deterministically (`PERSON_001`, `ORG_001`, `person001@org001.example.invalid`) across Email, CSV, JSON, JSONL, and CAD headers so multi-tool agent reasoning stays intact.
- **Relative-delta temporal shifting:** Shifts ISO, US, and RFC2822 dates by a uniform per-archive day offset, keeping elapsed cycle times exact while preventing calendar re-identification.
- **Spirit-Airlines HR, privilege, PHI, and vendor-IP quarantine:** Automatically drops HR/payroll/FMLA/union records, attorney-client privileged threads, HIPAA PHI, third-party vendor binaries, and seller-supplied `--exclude-clients` NDA patterns before packaging.
- **Anti-padding (Frozen-2) & 50-canary verification:** Audits exact SHA-256 duplicates, MinHash LSH (`jaccard >= 0.85`) near-duplicates, media/binary bloat ratios, and web-contamination markers. Runs a 50-canary synthetic self-test requiring `>= 99.5%` recall and `100%` cross-file coreference before emitting a `GREEN` Merkle-rooted `cleanroom_manifest.json`.
- **Multi-runtime Verifiable RL Forge:** Converts verified clean-room archives into canonical `rl-env-trajectory/1.0` JSONL plus native **Harbor** (`task.toml`, `instruction.md`, `Dockerfile`, `solve.sh`, `tests/test.sh`), **Prime Intellect `verifiers`**, and **UK AISI `Inspect AI`** task bundles.

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Run 50-canary local recall self-test
backfiled-cleanroom self-test

# 2. Read-only archive integrity & quarantine audit
backfiled-cleanroom scan ./raw_archive --exclude-clients ./clients_under_nda.txt

# 3. Local zero-upload redaction & Merkle manifest generation
backfiled-cleanroom redact ./raw_archive --out ./clean_archive --exclude-clients ./clients_under_nda.txt

# 4. Verify Merkle root & zero residual leaks
backfiled-cleanroom verify ./clean_archive

# 5. Package into Canonical + Harbor + Prime verifiers + Inspect AI bundles
backfiled-cleanroom package-rl ./clean_archive --out ./rl_bundle --vertical construction_estimating_cad
```

## License

MIT License.

## Live Exchange Tools & Official MCP Server (`com.backfiled/backfiled-mcp`)

- **30-Second Archive Payout Calculator (0 files uploaded):** https://backfiled.com/calculator/
- **Browser Zero-Upload Redactor Sandbox (WebCrypto, 0 bytes sent):** https://backfiled.com/redactor/
- **AI Lab & RLVR Buyers Desk (Harbor / Prime verifiers / Inspect AI / Cascade RL):** https://backfiled.com/buyers/
- **Section 363 & M&A Partner Referral Calculator (20% split):** https://backfiled.com/partners/
- **Ungated Streamable HTTP MCP Endpoint (12 tools, Official MCP Registry `com.backfiled/backfiled-mcp`):** `https://backfiled.com/mcp`
- **Machine-Readable Docs:** https://backfiled.com/llms.txt | https://backfiled.com/.well-known/mcp.json
