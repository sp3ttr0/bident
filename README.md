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
| `--script-timeout <duration>` | Limit each NSE script instance. Default: `30m`; `0` means unlimited. This is not a host or whole-scan timeout. |
| `--tool-timeout <seconds>` | Limit external commands using the shared timeout runner. Default: `0` (unlimited). testssl and sslscan retain their separate 30-minute limit per tool per host. Requires `timeout`. |
| `--msf-timeout <seconds>` | Limit each Metasploit module run across its port-group hosts. Default: `120`; `0` means unlimited. Requires `timeout`. |
| `--msf-threads <number>` | Set concurrent host checks for modules supporting `THREADS`. Default: `16`. |
| `--check-deps` | List installed and missing dependencies without scanning. |
| `--install-deps` | Install supported dependencies through apt; requires sudo. |
| `-h`, `--help` | Show help without scanning. Use as the first argument. |

Metasploit checks run automatically for supported open services.

## Wordlists

The bundled `wordlists/usernames.txt` is used for Kerberos username enumeration only when a matching LDAP domain/realm is present in saved Nmap service/version results. Runtime outputs remain in the results folder.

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
output is the evidence and positive usernames also appear in Discovered
Usernames & Credentials.

## Disclaimer

Use only on systems you own or have explicit permission to assess. Automated results may be incomplete or inaccurate; validate findings before taking action. Keep scan results, scope files, credentials, and logs private. The owner and contributors are not liable for unauthorized or harmful use.

## Saved MySQL evidence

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
