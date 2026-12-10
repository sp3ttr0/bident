"""Render analyst-transcribed MySQL authentication evidence."""
import html
import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote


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
    render_card("MySQL “root” Account Without Password", endpoints, nmap, copy_toolbar, nmap_path)


def render_mssql(path, copy_toolbar):
    evidence = {}
    host = port = instance = None
    active = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("Nmap scan report for "):
            host = line.split()[-1].strip("()")
            port = None
        if not line.startswith("|"):
            active = False
            match = re.match(r"(\d+)/tcp\s+open\s+", line)
            if match or re.match(r"\d+/\w+\s|Host script results:", line):
                port = match[1] if match else None
            continue
        message = line[1:].lstrip("_ ").strip()
        if re.fullmatch(r"[\w-]+:", message):
            active = message == "ms-sql-empty-password:"
            instance = None
        elif active and message.startswith("[") and message.endswith("]"):
            instance = message[1:-1]
        elif active and host and instance and message == "sa:<empty> => Login Success":
            explicit = re.fullmatch(r"(.+):(\d+)", instance)
            if explicit:
                address, sql_port = explicit[1].strip("[]"), explicit[2]
                if port and port != sql_port:
                    continue
            else:
                address, separator, _ = instance.partition("\\")
                if not separator or not port:
                    continue
                sql_port = port
            try:
                address = ipaddress.ip_address(address)
                if address != ipaddress.ip_address(host) or not 1 <= int(sql_port) <= 65535:
                    continue
            except ValueError:
                continue
            endpoint = f"[{address}]:{sql_port}" if address.version == 6 else f"{address}:{sql_port}"
            evidence[endpoint] = ["| ms-sql-empty-password:", f"|   [{instance}]", line]
        if line.startswith("|_"):
            active = False
    render_card("MSSQL “sa” Account Without Password", sorted(evidence), evidence, copy_toolbar, path)


def render_card(title, endpoints, nmap, copy_toolbar, source):
    if not endpoints:
        return
    count = len(endpoints)
    print('<li><details class="finding-panel">')
    print(f'<summary><div><strong>{html.escape(title)}</strong>'
          f'<span>{count} affected host(s)</span></div></summary>')
    print('<div data-affected-targets>')
    print(copy_toolbar)
    print('<div class="service-table-wrap"><table class="service-table">'
          '<thead><tr><th>Host:Port</th></tr></thead><tbody>')
    for endpoint in endpoints:
        print(f'<tr><td>{html.escape(endpoint)}</td></tr>')
    print('</tbody></table></div></div>')
    evidence_blocks = ["\n".join([endpoint, *nmap[endpoint]]) for endpoint in endpoints]
    evidence = html.escape("\n\n".join(evidence_blocks))
    print('<details class="artifact"><summary>Saved Evidence</summary>'
          f'<pre class="finding-evidence">{evidence}</pre>'
          f'<a class="raw-evidence-link" href="./{quote(str(source))}" '
          'target="_blank" rel="noopener">Open raw evidence</a>'
          '</details></details></li>')


if __name__ == "__main__":
    try:
        if sys.argv[1] == "--mssql":
            render_mssql(Path(sys.argv[2]), sys.argv[3])
            sys.exit(0)
        render(Path(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else "",
               Path(sys.argv[3]) if len(sys.argv) > 3 else None)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        sys.exit(f"MySQL evidence review: {error}")
