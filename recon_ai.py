#!/usr/bin/env python3
"""
RECON_AI - analyze Nmap scan results with Claude.

Parses Nmap XML output, then asks Claude to prioritize risks and suggest
remediation. Only scan systems you own or have written permission to test.

Setup:
    pip install anthropic
    export ANTHROPIC_API_KEY=your_key

Usage:
    # Analyze an existing scan (nmap -sV -oX scan.xml <target>)
    python recon_ai.py --file scan.xml

    # Run nmap yourself, then analyze (requires nmap installed)
    python recon_ai.py --target 192.168.1.10 --i-am-authorized

    # Just parse, no AI call
    python recon_ai.py --file scan.xml --no-ai
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

MODEL = os.environ.get("RECON_MODEL", "claude-sonnet-5-5")

SYSTEM_PROMPT = """You are a security analyst helping a defender review Nmap results \
for systems they are authorized to assess.

Given parsed scan data, produce a concise Markdown report with:
1. Executive summary (2-3 sentences).
2. Findings table: host, port/service, risk (Critical/High/Medium/Low/Info), why it matters.
3. Outdated or end-of-life software worth checking, based on the reported product/version. \
Say when you are unsure and recommend verifying against vendor advisories.
4. Prioritized remediation steps (hardening, patching, firewalling, disabling unused services).

Do not provide exploit code or step-by-step attack instructions. Base everything on the \
data provided and do not invent open ports or versions."""


def run_nmap(target, extra_args):
    """Run nmap with service detection and return the path to the XML output."""
    out_path = tempfile.NamedTemporaryFile(suffix=".xml", delete=False).name
    cmd = ["nmap", "-sV", "-oX", out_path, *extra_args, target]
    print(f"[*] Running: {' '.join(cmd)}", file=sys.stderr)
    subprocess.run(cmd, check=True)
    return out_path


def parse_nmap(path):
    """Parse Nmap XML into a simple list of hosts with open ports."""
    root = ET.parse(path).getroot()
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr = host.find("address")
        name = host.find("hostnames/hostname")
        os_match = host.find("os/osmatch")
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            ports.append({
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extra_info": svc.get("extrainfo") if svc is not None else None,
            })
        hosts.append({
            "address": addr.get("addr") if addr is not None else None,
            "hostname": name.get("name") if name is not None else None,
            "os_guess": os_match.get("name") if os_match is not None else None,
            "open_ports": ports,
        })
    return hosts


def analyze(hosts):
    """Send parsed scan data to Claude and return the Markdown report."""
    import anthropic

    client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY
    response = client.messages.create(
        model=MODEL,
        max_tokens=2500,
        system=SYSTEM_PROMPT,
        messages=[{
            "role": "user",
            "content": "Parsed Nmap results (JSON):\n" + json.dumps(hosts, indent=2),
        }],
    )
    return "".join(b.text for b in response.content if b.type == "text")


def main():
    ap = argparse.ArgumentParser(description="Analyze Nmap results with Claude.")
    ap.add_argument("--file", help="Existing Nmap XML file (-oX)")
    ap.add_argument("--target", help="Target to scan with nmap")
    ap.add_argument("--i-am-authorized", action="store_true",
                    help="Confirm you have permission to scan the target")
    ap.add_argument("--nmap-args", default="",
                    help="Extra nmap arguments, e.g. '-p 1-1000'")
    ap.add_argument("--no-ai", action="store_true", help="Parse only; skip the Claude call")
    ap.add_argument("--out", default="recon_report.md", help="Report output file")
    args = ap.parse_args()

    if args.target:
        if not args.i_am_authorized:
            sys.exit("Refusing to scan: pass --i-am-authorized to confirm you have permission.")
        xml_path = run_nmap(args.target, args.nmap_args.split())
    elif args.file:
        xml_path = args.file
    else:
        ap.error("provide --file or --target")

    hosts = parse_nmap(xml_path)
    if not hosts:
        sys.exit("No live hosts or open ports found in the scan.")

    if args.no_ai:
        print(json.dumps(hosts, indent=2))
        return

    report = analyze(hosts)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(report)
    print(report)
    print(f"\n[*] Report saved to {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
