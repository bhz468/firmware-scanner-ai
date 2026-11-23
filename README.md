# 🔬 firmware-scanner-ai

AI-powered firmware security analyzer — extracts, decompiles, and audits IoT/embedded firmware images for vulnerabilities, misconfigurations, and hardening gaps.

Built as a portfolio project for cybersecurity master's program applications.

![Scan Output](docs/images/scan-output.png)

## Features

- **Firmware Extraction** — Automated unpacking with binwalk + sasquatch (SquashFS, LZMA, JFFS2)
- **ELF Binary Hardening** — Checks NX, RELRO, PIE, stack canary using pyelftools (no subprocess)
- **Credential Hunting** — 3-tier regex engine: structural patterns, assignment patterns, mention patterns with confidence scoring
- **Weak Cryptography Detection** — Flags MD5, DES, RC4, short RSA keys, obsolete TLS/SSL in both text and ELF binaries
- **Configuration Auditing** — SSH, firewall, telnet, debug flags, web server binding checks
- **Shannon Entropy Analysis** — Global + per-block (256B) entropy to detect encrypted/compressed blobs
- **CVE Lookup** — Extracts software versions (BusyBox, OpenSSL, Dropbear, etc.), builds CPE 2.3 strings, queries NVD API v2
- **AI-Powered Analysis**:
  - Semantic CVE re-ranking with sentence-transformers (all-MiniLM-L6-v2)
  - Isolation Forest anomaly detection on file entropy features
  - Random Forest confidence classifier to reduce false positives
- **Multi-Format Reports** — Interactive HTML dashboard, structured JSON, SARIF 2.1.0 for GitHub Security tab
- **SHA-256 Caching** — SQLite-backed scan cache for instant re-analysis
- **Async Pipeline** — All analyzers run in parallel with asyncio

## Scan Results (Real Firmware)

Tested on **OpenWrt 23.05.0** firmware images:

| Firmware | Findings | HIGH | MEDIUM | Duration |
|----------|----------|------|--------|----------|
| TP-Link Archer C7 v2 | 241 | 126 | 115 | 1.5s |
| Xiaomi Mi Router 4A Gigabit | 265 | 130 | 135 | 1.2s |

### HTML Report

![HTML Report](docs/images/html-report.png)

## Quick Start

### Prerequisites

- Python 3.11+
- binwalk + unsquashfs (for firmware extraction)

### Installation

```bash
git clone https://github.com/bhz468/firmware-scanner-ai.git
cd firmware-scanner-ai
python3 -m venv venv
source venv/bin/activate
pip install -e ".[dev]"
```

### Usage

```bash
# Full scan
fwscan scan firmware.bin -o report/

# Fast scan (skip AI models and CVE queries)
fwscan scan firmware.bin -o report/ --skip-ai --skip-cve

# Verbose mode
fwscan scan firmware.bin -o report/ --skip-ai --skip-cve -v
```

### Docker

```bash
docker build -t fwscan .
docker run --rm -v $(pwd):/data fwscan scan /data/firmware.bin -o /data/report/
```

## Architecture

```
src/fwscan/
├── cli.py                 # Click CLI with Rich output
├── orchestrator.py        # Async pipeline coordinator
├── extractors/
│   ├── firmware.py        # binwalk + sasquatch extraction
│   └── filesystem.py      # Byte-level file classification
├── analyzers/
│   ├── binary.py          # ELF hardening (pyelftools)
│   ├── credentials.py     # 3-tier credential hunting
│   ├── cve.py             # NVD API v2 + CPE builder
│   ├── entropy.py         # Shannon entropy (global + block)
│   ├── config.py          # SSH/firewall/service auditing
│   └── crypto.py          # Weak cipher/hash detection
├── ai/
│   ├── embeddings.py      # Semantic CVE re-ranking
│   ├── anomaly.py         # Isolation Forest detection
│   └── classifier.py      # Random Forest confidence
├── reporting/
│   ├── html.py            # Interactive HTML dashboard
│   ├── json_report.py     # Structured JSON export
│   └── sarif.py           # SARIF 2.1.0 for GitHub
└── utils/
    ├── logging.py         # structlog + Rich
    ├── scoring.py         # CVSS-inspired risk scoring
    └── cache.py           # SHA-256 SQLite cache
```

## Tech Stack

| Category | Technologies |
|----------|-------------|
| Language | Python 3.11+, asyncio |
| Analysis | pyelftools, regex, Shannon entropy |
| AI/ML | scikit-learn (Isolation Forest, Random Forest), sentence-transformers |
| Extraction | binwalk, sasquatch, unsquashfs |
| Reporting | Jinja2 (HTML), SARIF 2.1.0, JSON |
| CLI | Click, Rich |
| Infrastructure | Docker (multi-stage), GitHub Actions CI/CD |
| Testing | pytest |

## CI/CD

GitHub Actions pipeline with 3 stages:
1. **Lint** — ruff check + format
2. **Test** — pytest (requires lint)
3. **Docker** — build validation (requires test)

## Risk Scoring

Each finding gets a **risk score** combining severity and confidence:

```
risk_score = SEVERITY_SCORES[severity] × confidence
```

| Severity | Base Score |
|----------|-----------|
| CRITICAL | 10.0 |
| HIGH | 7.5 |
| MEDIUM | 5.0 |
| LOW | 2.5 |
| INFO | 0.5 |

Confidence (0.0–1.0) is adjusted by:
- Credential tier (structural=1.0, assignment=0.85, mention=0.5)
- Config file context (+0.1 boost)
- AI semantic similarity (cosine >0.4 = boost, <0.2 = reduce)
- Anomaly detection score
- Random Forest blending (60% model + 40% original)

## License

MIT
