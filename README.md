# Bident

Network VAPT Toolkit by **sp3ttr0**. Scans hosts and ports, runs security checks, and generates an HTML report with findings, known vulnerabilities, and evidence.

## Setup

Designed for Kali Linux and Parrot OS.

```bash
chmod +x bident.sh
./bident.sh --check-deps
sudo ./bident.sh --install-deps
```

## Usage

```bash
sudo ./bident.sh -f scope.txt -o results/
```

Put the hosts to assess in `scope.txt`. Run `./bident.sh --help` for all options. Open `results/report.html` when finished.

## Flags

| Flag | Description |
| --- | --- |
| `-f <scope-file>` | Read host addresses, hostnames, or CIDR networks from a file, one per line. |
| `-t <host>` | Scan a single host. |
| `--resume <results-dir>` | Continue from saved results using the original scan options. Do not combine with `-f` or `-t`. |
| `-o <dir>`, `--output-dir <dir>`, `--results-dir <dir>` | Save results in this folder. Default: a new dated `bident_results_…` folder. |
| `-p-` | Scan all ports (1–65535) for TCP and, unless skipped, UDP. |
| `--no-udp` | Skip UDP scans and follow-up checks. |
| `-T1` … `-T5` | Set Nmap timing; lower is slower, higher is more aggressive. Default: `-T4`. |
| `--responder` | Start Responder in a separate screen session, using `eth0` by default. Logs and native hash files are saved under `responder/logs/` and `responder/captures/` in the results folder. It may remain running after the scan. |
| Memcached extraction | For every verified open TCP/11211 service, run Metasploit `auxiliary/gather/memcached_extractor`. Raw cache output is saved under `metasploit/results/`; a positive key count appears in Findings Summary. Cached values may be sensitive. |
| WinRM follow-up | For verified TCP/5985 and TCP/5986 services, save HTTP headers/methods NSE evidence and run the read-only `auxiliary/scanner/winrm/winrm_auth_methods` scanner. Only explicit supported-protocol responses appear in Findings Summary; no login, guessing, command execution, or exploitation is performed. |
| Docker API follow-up | For verified TCP/2375 and TCP/2376 services, run Nmap `docker-version` and Metasploit `auxiliary/scanner/http/docker_version` against the read-only `/version` endpoint. Bident also invokes `exploit/linux/http/docker_daemon_tcp` with Metasploit's `check` action only to notify when the Docker daemon is exploitable; it never runs the exploit. **Docker Remote API Exposed — Potential Remote Code Execution** appears only for a valid Docker version response tied to the verified Host:Port. No container, image, or command API calls are made. |
| `--script-timeout <duration>` | Limit each NSE script instance. Default: `30m`; `0` means unlimited. This is not a host or whole-scan timeout. |
| `--tool-timeout <seconds>` | Limit external commands using the shared timeout runner. Default: `0` (unlimited). testssl and sslscan retain their separate 30-minute limit per tool per host. Requires `timeout`. |
| `--msf-timeout <seconds>` | Limit each Metasploit module run across its port-group hosts. Default: `120`; `0` means unlimited. Requires `timeout`. |
| `--msf-threads <number>` | Set concurrent host checks for modules supporting `THREADS`. Default: `16`. |
| `--check-deps` | List installed and missing dependencies without scanning. |
| `--install-deps` | Install supported dependencies through apt; requires sudo. |
| `-h`, `--help` | Show help without scanning. Use as the first argument. |

Metasploit checks run automatically for supported open services.

## Wordlists

`wordlists/usernames.txt` is the bundled username list used by the Kerberos
`krb5-enum-users` NSE check. Keep one candidate username per line; blank lines
and lines beginning with `#` are ignored. Additional protocol lists can be
added under `wordlists/` as needed.

When TCP/88 and TCP/389 are open on the same host, Bident can run the Metasploit `auxiliary/gather/kerberos_enumusers` module with that LDAP domain and report verified usernames in Findings Summary.

AS-REP Roasting uses the same verified LDAP realm and username list; only saved `$krb5asrep$` hash records are promoted to Findings Summary.

When TCP/9200 is open, Bident checks the Elasticsearch HTTP API without
credentials. **Elasticsearch Unauthenticated API Access** is reported only for
a saved HTTP 200 response containing Elasticsearch identity fields; 401/403
responses and connection failures are not findings.

When TCP/27017 is open, Bident runs the read-only MongoDB NSE default scripts
(`mongo* and default`) and saves the output as `nmap_scripts/s_mongo.txt`.
It also runs Metasploit's `auxiliary/scanner/mongodb/mongodb_version` and a
controlled `auxiliary/scanner/mongodb/mongodb_login` probe. The login probe uses
empty input files, so it does not brute-force credentials; it reports only an
explicit MongoDB no-authentication response. Verified results appear in
Findings Summary as **MongoDB Version Detection** and **MongoDB Unauthenticated
Access**, with the saved module output as evidence.

When TCP/22 is open, Bident runs Metasploit's
`auxiliary/scanner/ssh/ssh_enumusers` with the bundled `wordlists/usernames.txt`
and `CHECK_FALSE true`. **SSH Username Enumeration** is reported only when the
module confirms a username after its false-positive check; the saved Metasploit
output remains the evidence.

When TCP/5432 is open, Bident runs the read-only Metasploit
`auxiliary/scanner/postgres/postgres_version` probe. **PostgreSQL Version
Detection** is reported only when the module returns an explicit version tied
to that host and port. Credential testing is not enabled by this check.

When TCP/UDP 11211 is open, Bident runs the safe `memcached-info` NSE script.
**Memcached Unauthenticated Access** is reported only when the saved script
output explicitly says `Authentication: no` for the verified host and port.
For verified open TCP/11211 services, Bident also runs Metasploit's
`auxiliary/gather/memcached_extractor`; its raw transcript and any copied loot
are saved under `metasploit/results/`. **Memcached Cache Data Exposed** is
reported only when the transcript shows one or more keys tied to a verified
host and port. Memcached amplification/DoS modules and credential guessing are
not run.

When TCP/5985 or TCP/5986 is open, Bident saves the HTTP headers/methods NSE
output and runs Metasploit's `auxiliary/scanner/winrm/winrm_auth_methods`
scanner. **WinRM Authentication Methods** is reported only for explicit
supported-protocol responses tied to the verified host and port. No WinRM
login, password guessing, command execution, or exploit module is run.

Bident also runs `auxiliary/scanner/postgres/postgres_dbname_flag_injection`
against TCP/5432. **PostgreSQL Database Name Flag Injection (CVE-2013-1899)**
is reported only for the module's explicit vulnerable response. It performs a
scanner probe and does not attempt exploitation; connection errors and “does
not appear to be vulnerable” responses are excluded.

When TCP/6379 is open, Bident runs the safe `redis-info` NSE script and
Metasploit's `auxiliary/scanner/redis/redis_server` with its read-only `INFO`
command. **Redis Unauthenticated Access** is reported only when Redis accepts
that command without authentication; authentication-required and connection
error responses remain evidence but are not findings.

## AI Review

After generating a report, run `python3 lib/ai_review.py results --input review-input.json --model MODEL` with a locally installed Ollama model and Ollama listening on loopback. Use an offline Ollama configuration to keep analysis local.

The input is a JSON array. Each object needs a `title`, an `evidence_file` relative to the results folder, and a verbatim `evidence_excerpt`. For a vendor comparison, supply an HTTPS `advisory_url` and a verbatim `advisory_excerpt`. Select excerpts without credentials or other secrets. The tool saves `ai_review.json` and updates the AI Review section of `report.html`.

## Disclaimer

Use only on systems you own or have explicit permission to assess. Automated results may be incomplete or inaccurate; validate findings before taking action. Keep scan results, scope files, credentials, and logs private. The owner and contributors are not liable for unauthorized or harmful use.

### Saved MySQL evidence

To include the **MySQL “root” Account Without Password** review, place
`mysql_root_evidence.json` in the results folder before generating the report.
Transcribe the fields from the saved records and use evidence references that
identify the source and location of each record. Use the exact matched account.
The values below are fictional. Leave unproven transcript or plugin values empty
and use `false` when other credential sources were not ruled out.

```json
[
  {
    "transcript": {
      "address": "192.0.2.10", "port": 3306, "account": "root@192.0.2.50",
      "transport": "tcp", "password": "empty", "result": "accepted",
      "other_credential_sources_excluded": true,
      "reference": "Authentication audit, record 1"
    },
    "account_audit": {
      "address": "192.0.2.10", "port": 3306, "account": "root@192.0.2.50",
      "plugin": "mysql_native_password", "reference": "Account inventory, record 2"
    }
  }
]
```
