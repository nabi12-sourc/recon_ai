# RECON_AI

Analyze Nmap scan results with Claude: parse an Nmap XML file, get a
risk-prioritized findings report and remediation steps. No exploit code,
no step-by-step attack instructions — defender-side triage only.

## What it does

- Parses Nmap `-oX` XML into hosts with open ports, services and versions.
- Sends only that parsed summary (not raw scan output) to Claude.
- Returns a Markdown report: executive summary, findings table with
  Critical/High/Medium/Low/Info risk, outdated or end-of-life software
  worth checking, and prioritized remediation steps.
- `--no-ai` mode parses and prints the hosts as JSON without any API call.

## Authorization rule (built into the tool)

Only scan systems you own or have written permission to test. Running a
live scan requires `--i-am-authorized`; without it the tool refuses.
Analyzing an existing scan file you already hold does not run a scan.

## Setup

```bash
pip install anthropic
export ANTHROPIC_API_KEY=your_key_here
```

The model is configurable: `RECON_MODEL` (default in the script is
`claude-sonnet-5-5` — change it if your API account uses a different model).

## Usage

```bash
# Analyze an existing scan (nmap -sV -oX scan.xml <target>)
python recon_ai.py --file scan.xml

# Run nmap yourself, then analyze (requires nmap installed)
python recon_ai.py --target 192.168.1.10 --i-am-authorized

# Just parse, no AI call
python recon_ai.py --file scan.xml --no-ai
```

Reports are saved to `recon_report.md` by default (`--out` changes this).

## Files in this release

- `recon_ai.py` — the tool, unchanged from the author's working copy
  (checked 27 Oct 2026: compiles clean, no hardcoded credentials — the
  API key is read from the `ANTHROPIC_API_KEY` environment variable).
- `LICENSE` — MIT licence text, draft: the author confirms the licence
  choice before publishing.

## Not included, on purpose

No scan data, no target lists, no API keys. Do not commit a real
`scan.xml` or a `.env` file containing a key to a public repo.

## Publishing checklist (author's steps — nothing here is published yet)

1. Confirm the licence (MIT is drafted; swap it if you prefer another).
2. Create the repo under your own account and upload these two files
   (plus this README).
3. Copy the repo URL — it is the work-sample link for the MATS
   application and the GSoC contributor profile.
