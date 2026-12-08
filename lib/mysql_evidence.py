"""Render analyst-transcribed MySQL authentication evidence."""
import html
import ipaddress
import json
import re
import sys
from pathlib import Path


def identity(record):
    address = ipaddress.ip_address(record["address"])
    port = record["port"]
    account = record["account"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid MySQL port")
    if not isinstance(account, str) or not account.startswith("root@") or len(account) <= 5:
        raise ValueError("Expected an exact root@host account")
    return address, port, account


def assessment(entry):
    transcript = entry["transcript"]
    audit = entry["account_audit"]
    address, port, account = identity(transcript)
    reasons = []
    if identity(audit) != (address, port, account):
        reasons.append("The transcript and account audit identify different endpoints or accounts.")
    if (transcript.get("transport"), transcript.get("password"), transcript.get("result")) != (
        "tcp", "empty", "accepted"
    ):
        reasons.append("The transcript does not establish an accepted empty password over TCP.")
    if transcript.get("other_credential_sources_excluded") is not True:
        reasons.append("Other credential sources were not ruled out.")
    plugin = audit.get("plugin", "")
    if plugin not in ("mysql_native_password", "caching_sha2_password", "sha256_password"):
        reasons.append("The audit does not identify a supported password authentication plugin.")
    references = [record.get("reference", "") for record in (transcript, audit)]
    if not all(isinstance(ref, str) and ref.strip() for ref in references):
        reasons.append("Both saved evidence references are required.")
    host = f"[{address}]" if address.version == 6 else str(address)
    return f"{host}:{port}", account, reasons, references


def nmap_port_evidence(path):
    evidence = {}
    host = endpoint = None
    in_script = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("Nmap scan report for "):
            host = line.split()[-1].strip("()")
            endpoint = None
            in_script = False
        elif match := re.match(r"^(\d+)/\w+\s+", line):
            endpoint = None
            in_script = False
            if host and re.match(r"^\d+/tcp\s+open\s+", line):
                try:
                    address = ipaddress.ip_address(host)
                except ValueError:
                    continue
                endpoint = f"[{address}]:{match[1]}" if address.version == 6 else f"{address}:{match[1]}"
        elif endpoint and line.startswith("|"):
            script_header = re.match(r"^\|_?\s*([\w-]+):", line)
            if script_header:
                in_script = script_header[1] == "mysql-empty-password"
            if in_script:
                evidence.setdefault(endpoint, []).append(line)
                if line.startswith("|_"):
                    in_script = False
        else:
            endpoint = None
            in_script = False
    return evidence


def render(path, copy_toolbar="", nmap_path=None):
    entries = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(entries, list):
        raise ValueError("Expected an array of MySQL evidence records")
    rows = [assessment(entry) for entry in entries]
    if not rows:
        return
    nmap = nmap_port_evidence(nmap_path) if nmap_path and nmap_path.is_file() else {}
    endpoints = sorted({endpoint for endpoint, _, reasons, _ in rows if not reasons and endpoint in nmap})
    if not endpoints:
        return
    count = len(endpoints)
    print('<li><details class="finding-panel">')
    print('<summary><div><strong>MySQL “root” Account Without Password</strong>'
          f'<span>{count} affected {"host" if count == 1 else "hosts"}</span></div></summary>')
    if endpoints:
        print('<div data-affected-targets>')
        print(copy_toolbar)
        print('<div class="service-table-wrap"><table class="service-table">'
              '<thead><tr><th>Host:Port</th></tr></thead><tbody>')
        for endpoint in endpoints:
            print(f'<tr><td>{html.escape(endpoint)}</td></tr>')
        print('</tbody></table></div></div>')
    print('<details class="artifact"><summary>Saved Evidence</summary>'
          '<div class="mysql-evidence-records">')
    for endpoint, account, reasons, references in sorted(rows, key=lambda row: bool(row[2])):
        if endpoint not in nmap:
            continue
        status = "Needs verification" if reasons else "Confirmed by saved evidence"
        detail = " ".join(reasons) or "The matching records document an accepted empty password over TCP."
        print(f'<div><strong>{html.escape(endpoint)} · {status}</strong>')
        print(f'<p>Account in transcript: {html.escape(account)}</p><p>{html.escape(detail)}</p>')
        for label, reference in zip(("Authentication transcript", "Account audit"), references):
            if isinstance(reference, str) and reference.strip():
                print(f'<p>{label}: {html.escape(reference)}</p>')
        if not reasons and endpoint in nmap:
            print('<p><strong>Saved Nmap mysql-empty-password output</strong></p>')
            print(f'<pre class="finding-evidence">{html.escape(chr(10).join(nmap[endpoint]))}</pre>')
        print('</div>')
    print('</div></details></details></li>')


if __name__ == "__main__":
    try:
        render(Path(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else "",
               Path(sys.argv[3]) if len(sys.argv) > 3 else None)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        sys.exit(f"MySQL evidence review: {error}")
