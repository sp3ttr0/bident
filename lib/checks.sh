nse_output_has_script_timeout() {
  # Match the NSE engine's expired-script diagnostic at debug levels 1/2.
  # Configuration notices and script/socket debug output are not expiration.
  # Consume the whole log rather than stopping early under pipefail.
  grep -E '^NSE:[[:space:]]+[[:alnum:]_-]+([[:space:]]+[MW]:[[:xdigit:]]+)?([[:space:]]+against[[:space:]]+.+)?[[:space:]]+timed out[.]?[[:space:]]*$' "$1" > /dev/null
}

run_nse_check() {
  local label="$1"
  shift
  local slug log_file status rc=0
  local pipeline_status=()
  slug="$(printf '%s' "$label" | tr -c '[:alnum:]_-' '_')"
  mkdir -p "$LOG_DIR"
  log_file="${LOG_DIR}/nse_${slug}.log"
  local command=("$@")
  # Request periodic status from Nmap without exposing script results.
  if [[ "${command[0]##*/}" == nmap ]]; then
    command=("${command[0]}" --stats-every 5s "${command[@]:1}")
  fi
  : > "$log_file"
  print_progress_bar "$label Status" 0 100
  if "${command[@]}" 2>&1 | (
    current=0
    while IFS= read -r line || [[ -n "$line" ]]; do
      printf '%s\n' "$line" >> "$log_file" || exit 1
      # Nmap status reflects its current phase, not a reliable overall ETA.
      if [[ "$line" == *'NSE Timing:'* || "$line" == *'Script scan Timing:'* ]]; then
        if [[ "$line" =~ ([0-9]+)([.][0-9]+)?% ]]; then
          progress=$((10#${BASH_REMATCH[1]}))
          ((progress < 100)) || progress=99
          if ((progress > current)); then
            current="$progress"
            print_progress_bar "$label Status" "$current" 100
          fi
        fi
      fi
    done
  ); then
    rc=0
  else
    pipeline_status=("${PIPESTATUS[@]}")
    rc="${pipeline_status[0]}"
    if [[ "$rc" -eq 0 ]]; then rc="${pipeline_status[1]}"; fi
  fi
  if [[ "$rc" -ne 0 ]]; then
    status="Incomplete: command failed (exit ${rc})"
  elif nse_output_has_script_timeout "$log_file"; then
    status="Incomplete: script timeout"
  else
    status="Finished; review output"
  fi
  printf '%s\t%s\t%s\n' "$label" "$status" "$log_file" >> "${LOG_DIR}/nse_status.tsv"
  if [[ "$status" == Incomplete:* ]]; then
    [[ ! -t 1 ]] || printf '\n'
    printf '%s%s: %s. Details: %s. Continuing remaining checks.%s\n' "$CLR_YELLOW" "$label" "$status" "$log_file" "$CLR_RESET"
  else
    print_progress_bar "$label Status" 100 100
  fi
  return 0
}

run_if_open() {
  local label="$1"
  local proto="$2"
  local ports_csv="$3"
  shift 3
  local ports=()
  local check_label="$label"

  check_label="${check_label% NSE}"
  check_label="${check_label% scan}"

  IFS=',' read -r -a ports <<< "$ports_csv"
  printf '%sChecking %s (%s)%s\n' "$CLR_CYAN" "$check_label" "$ports_csv" "$CLR_RESET"
  if has_open_port "$proto" "${ports[@]}"; then
    printf '%sRunning %s:%s Detected Open %s Port(s): (%s)\n' "$CLR_CYAN" "$label" "$CLR_RESET" "$proto" "$ports_csv"
    run_nse_check "$label" "$@"
  else
    printf '%sNo %s (%s) Found%s\n' "$CLR_YELLOW" "$check_label" "$ports_csv" "$CLR_RESET"
  fi
}

append_command_header() {
  local outfile="$1"
  shift

  {
    printf '\n===== %s =====\n' "$(date '+%Y-%m-%d %H:%M:%S')"
    printf 'Command:'
    printf ' %q' "$@"
    printf '\n\n'
  } >> "$outfile"
}

run_logged() {
  local outfile="$1"
  shift

  append_command_header "$outfile" "$@"
  run_with_timeout "$@" >> "$outfile" 2>&1
}

print_smb_relay_note() {
  printf '%sNote:%s Possible for Server Message Block (SMB) Relay Attack when SMB signing is disabled.\n' "$CLR_YELLOW" "$CLR_RESET"
}

result_output_has_finding() {
  local label="$1"
  local result_file="$2"

  [[ -s "$result_file" ]] || return 1

  case "$label" in
    "Weak SSH Ciphers")
      [[ -n "$(ssh_weak_cipher_rows "$result_file" 'current-target:22')" ]]
      ;;
    "SSHv1 Enabled")
      [[ -n "$(sshv1_enabled_rows "$result_file" 'current-target:22')" ]]
      ;;
    "Exposed RPC Services")
      grep -Eiq '(^Protocol:|^Provider:|^[[:space:]]*[0-9a-fA-F-]{36}|ncacn_|MS-RPCE|uuid)' "$result_file" &&
        ! grep -Eiq 'connection refused|NT_STATUS_|failed|error|timed out|No route to host' "$result_file"
      ;;
    "Unauthenticated Remote Procedure Call")
      grep -Eiq 'Se[A-Za-z]+Privilege|found[[:space:]]+[0-9]+[[:space:]]+privileges|privilege' "$result_file" &&
        ! grep -Eiq 'NT_STATUS_ACCESS_DENIED|NT_STATUS_LOGON_FAILURE|Cannot connect|failed|error|timed out' "$result_file"
      ;;
    "LDAP Anonymous Bind")
      grep -Eiq '^(dn:|namingContexts:|defaultNamingContext:|rootDomainNamingContext:|supportedLDAPVersion:|supportedSASLMechanisms:)' "$result_file" &&
        ! grep -Eiq 'Invalid credentials|Can.t contact LDAP server|ldap_bind:|failed|error|timed out' "$result_file"
      ;;
    "Misconfigured Server Message Block Signing")
      grep -Eq 'signing:False' "$result_file"
      ;;
    "DNS Recursion Enabled")
      grep -q 'status: NOERROR' "$result_file" && grep -Eq 'ANSWER: [1-9][0-9]*' "$result_file" &&
        grep -Eq 'flags:.*[[:space:]]rd[;[:space:]].*[[:space:]]ra[;[:space:]]' "$result_file"
      ;;
    "SMBv1 Enabled")
      grep -Eq 'SMBv1:True' "$result_file"
      ;;
    "Elasticsearch Unauthenticated API Access")
      awk '
        BEGIN { http_ok=0; cluster_name=0; version=0; auth_required=0 }
        /^[[:space:]]*HTTP\/[0-9.]+[[:space:]]+200([[:space:]]|$)/ || /^[[:space:]]*HTTP\/2[[:space:]]+200([[:space:]]|$)/ { http_ok=1 }
        /^[[:space:]]*HTTP\/[0-9.]+[[:space:]]+(401|403)([[:space:]]|$)/ || /^[[:space:]]*HTTP\/2[[:space:]]+(401|403)([[:space:]]|$)/ || /^[[:space:]]*WWW-Authenticate[[:space:]]*:/ { auth_required=1 }
        /"cluster_name"[[:space:]]*:/ { cluster_name=1 }
        /"version"[[:space:]]*:/ { version=1 }
        END { exit !(http_ok && cluster_name && version && !auth_required) }
      ' "$result_file"
      ;;
    *)
      grep -Ev '^[[:space:]]*$|^===== |^Command:' "$result_file" >/dev/null
      ;;
  esac
}

external_output_has_error() {
  local output="$1" start_line="${2:-1}"
  # Inspect diagnostic records, not error-related words in banners, LDAP
  # attributes, share names, cipher explanations, or module descriptions.
  tail -n "+${start_line}" "$output" | awk '
    BEGIN { esc = sprintf("%c", 27) }
    {
      gsub(esc "\\[[0-?]*[ -/]*[@-~]", "")
      line=$0
      sub(/^[[:space:]]+/, "", line)
      if (line ~ /^Traceback \(most recent call last\):/ ||
          line ~ /^([[:alnum:]_]+[.])*[[:alnum:]_]*(Error|Exception):[[:space:]]/) failed=1
      # NetExec prefixes diagnostics with protocol/host columns. Only its
      # failure marker may introduce an error; data/status records may not.
      if (line ~ /^(SMB|LDAP|SSH|MSSQL|RDP|WINRM|WMI|FTP)[[:space:]]/) {
        if (line !~ /\[[-!]\]/) next
        sub(/^.*\[[-!]\][[:space:]]*/, "", line)
      }
      lower=tolower(line)
      if (lower ~ /^\[(error|fatal|critical|exception)\][[:space:]]/ ||
          lower ~ /^(error|fatal error|fatal|critical):[[:space:]]/ ||
          lower ~ /^exception while calling proto_flow([[:space:]:]|$)/ ||
          lower ~ /^ldap_[a-z_]+(\([^)]*\))?:[[:space:]]/ ||
          lower ~ /^cannot connect to server[.]/ ||
          lower ~ /^(permission denied|operation not permitted|read-only file system|connection refused|connection reset|no route to host|network is unreachable|timed out|command not found)[.![:space:]]*$/ ||
          lower ~ /^(cannot connect|unable to connect|connection refused|connection reset|permission denied|operation not permitted|read-only file system):[[:space:]]/ ||
          lower ~ /^(cannot connect|unable to connect) to[[:space:]]/ ||
          lower ~ /^;;[[:space:]]*(communications error to|connection timed out|no servers could be reached)/ ||
          (lower ~ /^;;[[:space:]]*->>header<<-/ && lower ~ /status: (servfail|formerr)(,|[[:space:]]|$)/)) failed=1
    }
    END {exit !failed}
  '
}

startup_output_has_error() {
  # Help/module descriptions can mention errors without reporting one.
  # Startup probes have no remote targets: match diagnostic lines, not words
  # such as "timed out" or "permission denied" anywhere in their output.
  awk '
    BEGIN { esc = sprintf("%c", 27) }
    {
      gsub(esc "\\[[0-?]*[ -/]*[@-~]", "")
      if ($0 ~ /^[[:space:]]*Traceback \(most recent call last\):/ ||
          $0 ~ /^[[:space:]]*([[:alnum:]_]+[.])*[[:alnum:]_]*(Error|Exception):[[:space:]]/ ||
          $0 ~ /^[[:space:]]*(ERROR|FATAL|CRITICAL):[[:space:]]/ ||
          $0 ~ /^[[:space:]]*\[(ERROR|FATAL|CRITICAL)\][[:space:]]/ ||
          $0 ~ /^[^[:space:]]+:[[:space:]]+(command not found|Permission denied|No such file or directory)([[:space:]:]|$)/) failed=1
    }
    END {exit !failed}
  ' "$1"
}

rpc_anonymous_access_denied() {
  local output="$1"
  local denial='^[[:space:]]*(Cannot connect to server[.][[:space:]]*Error was[[:space:]]+)?NT_STATUS_ACCESS_DENIED[[:space:]]*$'
  # Recognize only a pure access-denied response. Mixed diagnostics, partial
  # results and dependency failures must still follow incomplete handling.
  grep -Ei "$denial" "$output" > /dev/null &&
    ! grep -Eiv "$denial|^[[:space:]]*$" "$output" > /dev/null
}

nxc_smb_enumeration_label() {
  [[ "$1" == 'NetExec SMB Anonymous '* || "$1" == 'NetExec SMB Guest '* ]]
}

nxc_smb_access_refused() {
  # Authentication and authorization refusals are useful raw evidence, not
  # execution failures. Never let a refusal hide a traceback/transport error.
  grep -Eiq '(NT_)?STATUS_(LOGON_FAILURE|ACCESS_DENIED|ACCOUNT_DISABLED|ACCOUNT_RESTRICTION|LOGON_TYPE_NOT_GRANTED|PASSWORD_EXPIRED|ACCOUNT_EXPIRED|PASSWORD_MUST_CHANGE|ACCOUNT_LOCKED_OUT)' "$1" &&
    ! external_output_has_error "$1"
}

run_external_capture() {
  local label="$1" output="$2" rc=0 status slug log_file tool
  shift 2
  tool="${1##*/}"
  : > "$output"
  if [[ "$label" == *'startup check' ]]; then
    run_with_timeout "$@" >> "$output" 2>&1 || rc=$?
  else
    run_status_logged "$label" "$output" run_with_timeout "$@" || rc=$?
  fi
  if [[ "$label" == 'Unauthenticated Remote Procedure Call' && "$tool" == rpcclient && ( "$rc" -eq 0 || "$rc" -eq 1 ) ]] && rpc_anonymous_access_denied "$output"; then
    return 0
  fi
  if [[ "$tool" == netexec && "$rc" -eq 1 ]] && nxc_smb_enumeration_label "$label" && nxc_smb_access_refused "$output"; then
    rc=0
  fi
  status=""
  if [[ "$tool" == ssh-audit && ( "$rc" -eq 2 || "$rc" -eq 3 ) ]]; then :
  elif [[ "$rc" -eq 124 || "$rc" -eq 137 ]]; then status="Incomplete: timeout or forced termination (exit ${rc})"
  elif [[ "$rc" -ne 0 ]]; then status="Incomplete: command failed (exit ${rc})"
  fi
  if [[ "$label" == *'startup check' ]]; then
    if startup_output_has_error "$output"; then
      status='Incomplete: tool startup error'
    fi
  elif external_output_has_error "$output"; then
    status='Incomplete: tool or connection error'
  fi
  if [[ "$tool" == netexec ]] && nxc_smb_enumeration_label "$label" &&
      grep -Eiq '\[REMOVED\]|unrecognized arguments:|unknown option|no such option|not implemented' "$output"; then
    status='Incomplete: enumeration unsupported by this NetExec version'
  fi
  if [[ -n "$status" ]]; then
    mkdir -p "$LOG_DIR"
    slug="$(printf '%s' "$label" | tr -c '[:alnum:]_-' '_')"
    log_file="$(mktemp "${LOG_DIR}/external_${slug}.XXXXXX")"
    append_command_header "$log_file" "$@"
    cat "$output" >> "$log_file"
    # mktemp creates mode 0600; retain privacy, but return ownership to the
    # invoking user immediately so even interrupted scans remain readable.
    if [[ "${BIDENT_DROP_PRIVILEGES:-false}" == true && -n "${BIDENT_RUN_USER:-}" ]]; then
      if ! chown "$BIDENT_RUN_USER" "$log_file"; then
        printf '%sWarning: Could not return log ownership: %s%s\n' "$CLR_YELLOW" "$log_file" "$CLR_RESET" >&2
      fi
    fi
    printf '%s\t%s\t%s\t%s\n' "$label" "$status" "$rc" "$log_file" >> "${LOG_DIR}/external_status.tsv"
    printf '%s%s: %s. Details: %s%s\n' "$CLR_YELLOW" "$label" "$status" "$log_file" "$CLR_RESET"
    return 1
  fi
  return 0
}

# Accept only complete hashcat AS-REP records. A banner, username list, or
# "no entries" response is not evidence of an AS-REP finding.
asrep_hash_lines() {
  local file="$1"
  local matches
  [[ -s "$file" ]] || return 1
  matches="$(awk '
    /^\$krb5asrep\$[0-9]+\$[^[:space:]:]+@[^[:space:]:]+:/ {
      value=$0
      remainder=value
      sub(/^[^:]+:/, "", remainder)
      if (remainder ~ /^[[:xdigit:]$]+$/ && length(remainder) >= 16) print value
    }
  ' "$file" | awk '!seen[$0]++')"
  [[ -n "$matches" ]] || return 1
  printf '%s\n' "$matches"
}

run_logged_check() {
  local label="$1"
  local outfile="$2"
  local temp_output
  local status=0
  shift 2

  temp_output="$(mktemp "${TMPDIR:-/tmp}/bident_check.XXXXXX")"
  if ! run_external_capture "$label" "$temp_output" "$@"; then
    rm -f "$temp_output"
    return 0
  fi
  if result_output_has_finding "$label" "$temp_output"; then
    append_command_header "$outfile" "$@"
    cat "$temp_output" >> "$outfile"
  elif [[ ! -s "$outfile" ]]; then
    rm -f "$outfile"
  fi
  if result_output_has_finding "$label" "$temp_output"; then
    external_notify_command "$label" "$temp_output" "$@"
  fi
  rm -f "$temp_output"
  return "$status"
}

run_rpc_135_checks() {
  local found=false
  local target
  local port

  printf '%sChecking MSRPC (135)%s\n' "$CLR_CYAN" "$CLR_RESET"
  rm -f ${TOOL_DIR}/s_rpcdump_135.txt ${TOOL_DIR}/s_rpcclient_135.txt

  while read -r target port; do
    [[ -n "${target:-}" ]] || continue
    found=true

    if [[ "${RPCDUMP_STARTUP_OK:-true}" == false ]]; then
      printf '%sSkipping impacket-rpcdump For %s:%s: Incomplete startup check; see Core Artifacts.%s\n' "$CLR_YELLOW" "$target" "$port" "$CLR_RESET"
    elif command_available impacket-rpcdump; then
      printf '%sChecking For Exposed RPC Services:%s %s:%s\n' "$CLR_CYAN" "$CLR_RESET" "$target" "$port"
      run_logged_check "Exposed RPC Services" ${TOOL_DIR}/s_rpcdump_135.txt impacket-rpcdump -p "$port" "$target" || true
    else
      printf '%sSkipping impacket-rpcdump For %s:%s:%s Command Not Found\n' "$CLR_YELLOW" "$target" "$port" "$CLR_RESET"
    fi

    if command_available rpcclient; then
      printf '%sChecking For Unauthenticated Remote Procedure Call:%s %s\n' "$CLR_CYAN" "$CLR_RESET" "$target"
      run_logged_check "Unauthenticated Remote Procedure Call" ${TOOL_DIR}/s_rpcclient_135.txt rpcclient -U "" -N -c enumprivs "$target" || true
    else
      printf '%sSkipping rpcclient For %s:%s Command Not Found\n' "$CLR_YELLOW" "$target" "$CLR_RESET"
    fi
  done < <(open_target_ports tcp 135)

  if [[ "$found" == false ]]; then
    printf '%sNo MSRPC (135) Found%s\n' "$CLR_YELLOW" "$CLR_RESET"
    return
  fi
}

run_ldapsearch_checks() {
  local found=false
  local target
  local port

  rm -f ${TOOL_DIR}/s_ldapsearch.txt

  while read -r target port; do
    [[ -n "${target:-}" ]] || continue
    found=true

    if command_available ldapsearch; then
      printf '%sChecking For LDAP Anonymous Bind:%s %s:%s\n' "$CLR_CYAN" "$CLR_RESET" "$target" "$port"
      run_logged_check "LDAP Anonymous Bind" ${TOOL_DIR}/s_ldapsearch.txt ldapsearch -x -s base -b "" "(objectClass=*)" "*" -H "ldap://${target}:${port}" || true
    else
      printf '%sSkipping ldapsearch For %s:%s:%s Command Not Found\n' "$CLR_YELLOW" "$target" "$port" "$CLR_RESET"
    fi
  done < <(open_target_ports tcp 389 3268)

  if [[ "$found" == false ]]; then
    return
  fi
}

write_open_targets_file() {
  local proto="$1"
  local port="$2"
  local outfile="$3"

  open_target_ports "$proto" "$port" | awk '{print $1}' > "$outfile"
}

run_smb_external_checks() {
  local temp_output
  local targets_file="${TOOL_DIR}/targets_smb.txt"
  local relay_file="${TOOL_DIR}/targets_smb_relay.txt"
  local data_file

  rm -f "${TOOL_DIR}/nxc_smb_enumeration_445.txt"
  if ! has_open_port tcp 445; then
    return
  fi

  write_open_targets_file tcp 445 "$targets_file"
  if [[ ! -s "$targets_file" ]]; then
    return
  fi

  if [[ "${NETEXEC_STARTUP_OK:-true}" == false ]]; then
    rm -f "${TOOL_DIR}/nxc_smb_signing_false.txt" "${TOOL_DIR}/nxc_smbv1_true.txt" "${TOOL_DIR}/nxc_smb_enumeration_445.txt"
    printf '%sSkipping NetExec SMB Checks:%s Incomplete startup check; see Core Artifacts.\n' "$CLR_YELLOW" "$CLR_RESET"
    return 0
  fi
  if ! command_available netexec; then
    rm -f "${TOOL_DIR}/nxc_smb_enumeration_445.txt"
    printf '%sSkipping NetExec SMB Checks:%s Command Not Found\n' "$CLR_YELLOW" "$CLR_RESET"
    return
  fi

  rm -f "${TOOL_DIR}/nxc_smb_signing_false.txt" "${TOOL_DIR}/nxc_smbv1_true.txt" "${TOOL_DIR}/nxc_smb_enumeration_445.txt"
  # Input scope and NetExec output must be separate. Prepare the relay file
  # before dropping privileges; this also handles restrictive root umasks.
  : > "$relay_file"
  for data_file in "$targets_file" "$relay_file"; do
    chmod 600 "$data_file"
    if [[ "${BIDENT_DROP_PRIVILEGES:-false}" == true && -n "${BIDENT_RUN_USER:-}" ]]; then
      chown "$BIDENT_RUN_USER" "$data_file"
    fi
  done
  run_logged_check "Misconfigured Server Message Block Signing" "${TOOL_DIR}/nxc_smb_signing_false.txt" netexec smb --gen-relay-list "$relay_file" "$targets_file"
  run_logged_check "SMBv1 Enabled" "${TOOL_DIR}/nxc_smbv1_true.txt" netexec smb "$targets_file"
  run_smb_enumeration_checks "$targets_file"
}

record_smb_enumeration_unavailable() {
  local help_output="$1" reason="$2" log_file
  mkdir -p "$LOG_DIR"
  log_file="$(mktemp "${LOG_DIR}/external_NetExec_SMB_Enumeration_options.XXXXXX")"
  append_command_header "$log_file" netexec smb --help
  printf '%s\n\n' "$reason" >> "$log_file"
  cat "$help_output" >> "$log_file"
  if [[ "${BIDENT_DROP_PRIVILEGES:-false}" == true && -n "${BIDENT_RUN_USER:-}" ]]; then
    chown "$BIDENT_RUN_USER" "$log_file" || true
  fi
  printf 'NetExec SMB Enumeration\tIncomplete: %s\t0\t%s\n' "$reason" "$log_file" >> "${LOG_DIR}/external_status.tsv"
  printf '%sNetExec SMB Enumeration: Incomplete: %s. Details: %s%s\n' "$CLR_YELLOW" "$reason" "$log_file" "$CLR_RESET"
}

run_smb_enumeration_checks() {
  local targets_file="$1" outfile="${TOOL_DIR}/nxc_smb_enumeration_445.txt"
  local help_output temp_output option target identity username operation label
  local missing_options='' shares_supported=true no_write_check=false no_admin_check=false
  local operations=()
  local command=()

  # Inspect the installed release: older NetExec uses --no-write-check,
  # while newer releases make file creation an explicit opt-in.
  help_output="$(mktemp "${TMPDIR:-/tmp}/bident_nxc_help.XXXXXX")"
  if ! run_external_capture 'NetExec SMB enumeration startup check' "$help_output" netexec smb --help; then
    rm -f "$help_output"
    return 0
  fi
  if ! grep -Eq -- '(^|[[:space:],])--port([[:space:]=,]|$)' "$help_output"; then
    record_smb_enumeration_unavailable "$help_output" 'the SMB port selection option is unavailable'
    rm -f "$help_output"
    return 0
  fi
  for operation in shares users groups pass-pol; do
    if grep -Eq -- "(^|[[:space:],])--${operation}([[:space:]=,]|$)" "$help_output"; then
      operations+=("$operation")
    else
      missing_options+=" --${operation}"
    fi
  done
  if [[ -n "$missing_options" ]]; then
    record_smb_enumeration_unavailable "$help_output" "unsupported SMB enumeration options:${missing_options}"
  fi
  if [[ "${#operations[@]}" -eq 0 ]]; then
    rm -f "$help_output"
    return 0
  fi
  if grep -Eq -- '(^|[[:space:],])--no-write-check([[:space:]=,]|$)' "$help_output"; then
    no_write_check=true
  elif ! grep -Eq -- '(^|[[:space:],])--file-write-check([[:space:]=,]|$)' "$help_output"; then
    shares_supported=false
    record_smb_enumeration_unavailable "$help_output" 'share enumeration skipped; read-only share checking is not supported by this NetExec version'
  fi
  if grep -Eq -- '(^|[[:space:],])--no-admin-check([[:space:]=,]|$)' "$help_output"; then
    no_admin_check=true
  fi
  rm -f "$help_output"

  temp_output="$(mktemp "${TMPDIR:-/tmp}/bident_nxc_output.XXXXXX")"
  while IFS= read -r target; do
    [[ -n "$target" ]] || continue
    for identity in Anonymous Guest; do
      username=''
      [[ "$identity" != Guest ]] || username=guest
      for operation in "${operations[@]}"; do
        [[ "$operation" != shares || "$shares_supported" == true ]] || continue
        label="NetExec SMB ${identity} ${operation}"
        # Keep each operation isolated so one refused/unsupported query cannot
        # prevent the remaining queries from running. No findings are inferred.
        command=(netexec smb "$target" --port 445 -u "$username" -p '' "--${operation}")
        if [[ "$no_admin_check" == true ]]; then command+=(--no-admin-check); fi
        if [[ "$operation" == shares && "$no_write_check" == true ]]; then command+=(--no-write-check); fi
        if run_external_capture "$label" "$temp_output" "${command[@]}"; then
          append_command_header "$outfile" "${command[@]}"
          printf 'Requested access: %s\nHost: %s\nPort: 445/tcp\n\n' "$identity" "$target" >> "$outfile"
          cat "$temp_output" >> "$outfile"
          printf '\n' >> "$outfile"
        fi
      done
    done
  done < "$targets_file"
  rm -f "$temp_output"
}

run_ssh_audit_check() {
  local targets_file
  local target
  local temp_output
  local ssh_audit_cmd
  local finding_found=false
  local cipher_found=false
  local sshv1_found=false
  local incomplete=false
  local total_targets=0
  local completed_targets=0
  rm -f "${TOOL_DIR}/ssh_weak_cipher_targets.txt"
  rm -f "${TOOL_DIR}/sshv1_enabled_targets.txt"

  if ! has_open_port tcp 22; then
    return
  fi

  if ! ssh_audit_cmd="$(resolve_command ssh-audit)"; then
    printf '%sSkipping ssh-audit:%s Command Not Found\n' "$CLR_YELLOW" "$CLR_RESET"
    printf '%sTip:%s Install ssh-audit in a common path or in the original sudo user path.\n' "$CLR_YELLOW" "$CLR_RESET"
    return
  fi

  printf '%sChecking For Weak SSH Ciphers%s\n' "$CLR_CYAN" "$CLR_RESET"
  targets_file="$(open_targets_file_for_ports tcp 22 ssh)"
  if [[ ! -s "$targets_file" ]]; then
    return
  fi

  total_targets="$(wc -l < "$targets_file" | tr -d '[:space:]')"
  rm -f ${TOOL_DIR}/ssh-audit_results.txt
  print_progress_bar "ssh-audit Status" "$completed_targets" "$total_targets"

  while IFS= read -r target; do
    [[ -n "${target:-}" ]] || continue
    local target_cipher_found=false
    local target_sshv1_found=false
    temp_output="$(mktemp "${TMPDIR:-/tmp}/bident_check.XXXXXX")"
    if ! run_external_capture "ssh-audit" "$temp_output" "$ssh_audit_cmd" "$target"; then
      incomplete=true
      rm -f "$temp_output"
      completed_targets=$((completed_targets + 1))
      print_progress_bar "ssh-audit Status" "$completed_targets" "$total_targets"
      continue
    fi
    if result_output_has_finding "Weak SSH Ciphers" "$temp_output"; then
      finding_found=true
      cipher_found=true
      target_cipher_found=true
    fi
    if result_output_has_finding "SSHv1 Enabled" "$temp_output"; then
      finding_found=true
      sshv1_found=true
      target_sshv1_found=true
    fi
    if [[ "$target_cipher_found" == true || "$target_sshv1_found" == true ]]; then
      append_command_header ${TOOL_DIR}/ssh-audit_results.txt "$ssh_audit_cmd" "$target"
      cat "$temp_output" >> ${TOOL_DIR}/ssh-audit_results.txt
    fi
    rm -f "$temp_output"
    completed_targets=$((completed_targets + 1))
    print_progress_bar "ssh-audit Status" "$completed_targets" "$total_targets"
  done < "$targets_file"

  if [[ "$finding_found" == true ]]; then
    local weak_verified sshv1_verified
    weak_verified="$(ssh_weak_cipher_rows "${TOOL_DIR}/ssh-audit_results.txt" | cut -f1 | verified_ip_port_lines | sort -u)"
    sshv1_verified="$(sshv1_enabled_rows "${TOOL_DIR}/ssh-audit_results.txt" | cut -f1 | verified_ip_port_lines | sort -u)"
    if [[ -n "$weak_verified" ]]; then
      printf '%s[+] Weak SSH Ciphers: Found and verified.%s\n' "$CLR_GREEN" "$CLR_RESET"
      printf '%s\n' "$weak_verified" > "${TOOL_DIR}/ssh_weak_cipher_targets.txt"
    fi
    if [[ -n "$sshv1_verified" ]]; then
      printf '%s[+] SSHv1 Enabled: Found and verified.%s\n' "$CLR_GREEN" "$CLR_RESET"
      printf '%s\n' "$sshv1_verified" > "${TOOL_DIR}/sshv1_enabled_targets.txt"
    fi
    if [[ -z "$weak_verified" && -z "$sshv1_verified" ]]; then
      rm -f "${TOOL_DIR}/ssh-audit_results.txt"
      if [[ "$incomplete" == true ]]; then printf '%sssh-audit: Incomplete; one or more hosts could not be checked.%s\n' "$CLR_YELLOW" "$CLR_RESET"; fi
    fi
  else
    rm -f "${TOOL_DIR}/ssh-audit_results.txt"
    if [[ "$incomplete" == true ]]; then printf '%sssh-audit: Incomplete; one or more hosts could not be checked.%s\n' "$CLR_YELLOW" "$CLR_RESET"; fi
  fi
}

run_dns_dig_checks() {
  local target port temp_output
  local dig_args=(dig)
  has_open_port any 53 || return 0
  if ! command_available dig; then
    printf '%sSkipping DNS dig Checks:%s Command Not Found\n' "$CLR_YELLOW" "$CLR_RESET"
    return 0
  fi
  [[ "$NO_UDP" != true ]] || dig_args+=(+tcp)
  rm -f "${TOOL_DIR}/dnssec_not_configured.txt" "${TOOL_DIR}/dns_recursion_enabled.txt"
  while read -r target port; do
    [[ -n "$target" ]] || continue
    temp_output="$(mktemp "${TMPDIR:-/tmp}/bident_dns.XXXXXX")"
    run_external_capture "DNSSEC" "$temp_output" "${dig_args[@]}" +dnssec "@${target}" google.com A || true
    rm -f "$temp_output"
    run_logged_check "DNS Recursion Enabled" "${TOOL_DIR}/dns_recursion_enabled.txt" "${dig_args[@]}" "@${target}" google.com A
  done < <(open_target_ports any 53)
}

# Check only the Elasticsearch HTTP API on verified TCP/9200 endpoints. A
# finding requires an unauthenticated HTTP 200 response containing Elasticsearch
# identity fields; connection failures, 401/403 responses, and unrelated JSON
# are never promoted to Findings Summary.
run_elasticsearch_checks() {
  local target port temp_output targets_file outfile="${TOOL_DIR}/elasticsearch_unauthenticated_api.txt"
  local curl_args found=false

  has_open_port tcp 9200 || return 0
  rm -f "$outfile"
  if ! command_available curl; then
    temp_output="$(mktemp "${TMPDIR:-/tmp}/bident_elasticsearch_startup.XXXXXX")"
    run_external_capture 'Elasticsearch Unauthenticated API Access' "$temp_output" curl --version || true
    rm -f "$temp_output"
    return 0
  fi

  targets_file="$(open_targets_file_for_ports tcp 9200 elasticsearch)"
  [[ -s "$targets_file" ]] || return 0

  while read -r target; do
    [[ -n "$target" ]] || continue
    port=9200
    temp_output="$(mktemp "${TMPDIR:-/tmp}/bident_elasticsearch.XXXXXX")"
    curl_args=(curl --silent --show-error --include --http1.1 --connect-timeout "${MSF_CONNECT_TIMEOUT:-3}" --max-time "${ELASTICSEARCH_TIMEOUT:-10}" "http://${target}:${port}/")
    if run_external_capture 'Elasticsearch Unauthenticated API Access' "$temp_output" "${curl_args[@]}"; then
      if result_output_has_finding 'Elasticsearch Unauthenticated API Access' "$temp_output"; then
        append_command_header "$outfile" "${curl_args[@]}"
        cat "$temp_output" >> "$outfile"
        external_notify_command 'Elasticsearch Unauthenticated API Access' "$temp_output" "${curl_args[@]}"
        found=true
      fi
    fi
    rm -f "$temp_output"
  done < <(open_target_ports tcp 9200)

  [[ "$found" == true ]] || rm -f "$outfile"
}

run_tls_target() {
  local outfile="$1" tool="$2" entry="$3" runner="" status rc=0
  mkdir -p "$LOG_DIR"
  local output_start
  output_start=1
  if [[ -f "$outfile" ]]; then output_start=$(( $(wc -l < "$outfile") + 1 )); fi
  local tool_args=("$tool")
  if [[ "$tool" == testssl ]]; then tool_args=("$tool" --wide --mapping iana); fi
  append_command_header "$outfile" "${tool_args[@]}" "$entry"
  if command_available timeout; then runner="$(command -v timeout)"
  elif command_available gtimeout; then runner="$(command -v gtimeout)"
  fi
  if [[ -z "$runner" ]]; then
    status='Incomplete: timeout command unavailable'
    rc=125
    printf '%sInstall GNU coreutils (timeout/gtimeout) to run bounded TLS checks.%s\n' "$CLR_YELLOW" "$CLR_RESET"
  else
    run_status_logged "$tool" "$outfile" run_unprivileged "$runner" --kill-after=10s "${TLS_TIMEOUT}s" "${tool_args[@]}" "$entry" || rc=$?
  fi
  if [[ "$rc" -eq 0 ]] && external_output_has_error "$outfile" "$output_start"; then
    status='Incomplete: tool or connection error'
  fi
  if [[ -z "${status:-}" ]]; then
    case "$rc" in
      0) status='Finished; review output' ;;
      124) status="Incomplete: per-target timeout (${TLS_TIMEOUT}s)" ;;
      137) status='Incomplete: timeout or forced termination' ;;
      *) status="Incomplete: tool exited with status ${rc}" ;;
    esac
  fi
  printf '\nBident TLS result: %s\n' "$status" >> "$outfile"
  printf '%s\t%s\t%s\t%s\t%s\n' "$tool" "$entry" "$status" "$rc" "$outfile" >> "${LOG_DIR}/tls_status.tsv"
  if [[ "$status" == Incomplete:* ]]; then
    printf '%s%s %s: %s. Continuing remaining checks.%s\n' "$CLR_YELLOW" "$tool" "$entry" "$status" "$CLR_RESET"
  fi
  return 0
}

run_ssl_checks() {
  mkdir -p "$LOG_DIR"
  : > "${LOG_DIR}/tls_status.tsv"
  if command_available testssl || command_available sslscan; then
    printf '%sSSL/TLS Mode:%s External tools available; skipping SSL/TLS NSE fallback.\n' "$CLR_CYAN" "$CLR_RESET"
    run_ssl_external_checks
  else
    printf '%sSSL/TLS Mode:%s Neither testssl nor sslscan found; using NSE fallback.\n' "$CLR_YELLOW" "$CLR_RESET"
    run_if_open "SSL/TLS NSE" tcp "443,8443" \
      nmap -d -n -sV "-${TIMING}" --script-timeout "$SCRIPT_TIMEOUT" --min-rate "$NSE_MIN_RATE" --script 'ssl-* and not dos' -p 443,8443 -oN "${NSE_DIR}/ssl_tls_results.txt" -iL "$(open_targets_file_for_ports tcp 443,8443 ssl_tls)" --open
  fi
}

run_ssl_external_checks() {
  local found=false
  local has_testssl=false
  local has_sslscan=false
  local target
  local port
  local ssl_targets=()
  local entry
  local total_targets=0
  local completed_targets=0

  if command_available testssl; then
    has_testssl=true
    : > ${TOOL_DIR}/testssl_results.txt
  else
    printf '%sSkipping testssl Checks:%s Command Not Found\n' "$CLR_YELLOW" "$CLR_RESET"
  fi

  if command_available sslscan; then
    has_sslscan=true
    : > ${TOOL_DIR}/sslscan_results.txt
  else
    printf '%sSkipping sslscan Checks:%s Command Not Found\n' "$CLR_YELLOW" "$CLR_RESET"
  fi

  if [[ "$has_testssl" == false && "$has_sslscan" == false ]]; then
    return
  fi

  while read -r target port; do
    [[ -n "${target:-}" ]] || continue
    found=true
    ssl_targets+=("${target}:${port}")
  done < <(open_target_ports tcp 443 8443)

  if [[ "$found" == false ]]; then
    [[ ! -e ${TOOL_DIR}/testssl_results.txt || -s ${TOOL_DIR}/testssl_results.txt ]] || rm -f ${TOOL_DIR}/testssl_results.txt
    [[ ! -e ${TOOL_DIR}/sslscan_results.txt || -s ${TOOL_DIR}/sslscan_results.txt ]] || rm -f ${TOOL_DIR}/sslscan_results.txt
    return
  fi

  total_targets="${#ssl_targets[@]}"

  if [[ "$has_testssl" == true ]]; then
    printf '%sRunning testssl (Primary SSL/TLS Check)%s\n' "$CLR_CYAN" "$CLR_RESET"
    completed_targets=0
    print_progress_bar "testssl Status" "$completed_targets" "$total_targets"
    for entry in "${ssl_targets[@]}"; do
      run_tls_target "${TOOL_DIR}/testssl_results.txt" testssl "$entry"
      completed_targets=$((completed_targets + 1))
      print_progress_bar "testssl Status" "$completed_targets" "$total_targets"
    done
  fi

  if [[ "$has_sslscan" == true ]]; then
    printf '%sRunning sslscan (SSL/TLS Cross-check)%s\n' "$CLR_CYAN" "$CLR_RESET"
    completed_targets=0
    print_progress_bar "sslscan Status" "$completed_targets" "$total_targets"
    for entry in "${ssl_targets[@]}"; do
      run_tls_target "${TOOL_DIR}/sslscan_results.txt" sslscan "$entry"
      completed_targets=$((completed_targets + 1))
      print_progress_bar "sslscan Status" "$completed_targets" "$total_targets"
    done
  fi

  [[ ! -e ${TOOL_DIR}/testssl_results.txt || -s ${TOOL_DIR}/testssl_results.txt ]] || rm -f ${TOOL_DIR}/testssl_results.txt
  [[ ! -e ${TOOL_DIR}/sslscan_results.txt || -s ${TOOL_DIR}/sslscan_results.txt ]] || rm -f ${TOOL_DIR}/sslscan_results.txt
  external_notify_tls_findings
}

run_ike_weak_encryption_check() {
  local found=false
  local finding=false
  local target
  local port
  local temp_output
  local outfile="${TOOL_DIR}/ike_weak_encryption.txt"

  if ! has_open_port udp 500; then
    return
  fi

  if ! command_available ike-scan; then
    printf '%sSkipping ike-scan Checks:%s Command Not Found\n' "$CLR_YELLOW" "$CLR_RESET"
    return
  fi

  rm -f "$outfile"

  while read -r target port; do
    [[ -n "${target:-}" ]] || continue
    found=true

    printf '%sChecking For IKE VPN Peer Weak Encryption:%s %s:%s\n' "$CLR_CYAN" "$CLR_RESET" "$target" "$port"
    temp_output="$(mktemp "${TMPDIR:-/tmp}/bident_check.XXXXXX")"
    if ! run_external_capture "IKE" "$temp_output" ike-scan -M "$target"; then
      rm -f "$temp_output"
      continue
    fi

    if grep -Eiq '(^|[^A-Za-z0-9])(3des|des|md5|sha-?1|group[[:space:]]*1|group[[:space:]]*2|modp768|modp1024)([^A-Za-z0-9]|$)' "$temp_output"; then
      append_command_header "$outfile" ike-scan -M "$target"
      cat "$temp_output" >> "$outfile"
      external_notify_command 'IKE VPN Peer Weak Encryption' "$temp_output" ike-scan -M "$target"
      finding=true
    fi

    rm -f "$temp_output"
  done < <(open_target_ports udp 500)

  if [[ "$found" == false ]]; then
    return
  fi

  [[ "$finding" == true ]] || rm -f "$outfile"
}

run_if_any_open() {
  local label="$1"
  shift

  if has_any_open_port; then
    printf '%sRunning %s:%s At Least One Confirmed Open Port Was Detected\n' "$CLR_CYAN" "$label" "$CLR_RESET"
    "$@"
  else
    printf '%sNo %s Found%s\n' "$CLR_YELLOW" "$label" "$CLR_RESET"
  fi
}

# Validate the current command block using the same endpoint attribution as the
# report. A successful exit or keyword by itself is not a verified finding.
external_notify_command() {
  local label="$1" output="$2" block endpoints
  shift 2
  block="$(mktemp "${TMPDIR:-/tmp}/bident_notify.XXXXXX")"
  append_command_header "$block" "$@"
  cat "$output" >> "$block"
  endpoints="$(tool_finding_endpoints "$label" "$block")"
  if [[ -n "$endpoints" ]]; then
    printf '%s[+] %s: Found and verified.%s\n' "${CLR_GREEN:-}" "$label" "${CLR_RESET:-}"
  fi
  rm -f "$block"
}

external_notify_tls_findings() {
  local summary title
  summary="$(mktemp "${TMPDIR:-/tmp}/bident_tls_notify.XXXXXX")"
  # Share the report renderer classifier, including cross-tool contradictions.
  # Only finding titles are read back; hosts and evidence never reach stdout.
  append_tls_findings_summary "$summary"
  while IFS= read -r title; do
    [[ -n "$title" ]] || continue
    printf '%s[+] %s: Found and verified.%s\n' "${CLR_GREEN:-}" "$title" "${CLR_RESET:-}"
  done < <(sed -nE 's/.*<strong>([^<]+)<\/strong>.*/\1/p' "$summary" | sort -u)
  rm -f "$summary"
}
