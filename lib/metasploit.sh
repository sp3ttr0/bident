msf_module_slug() {
  local module="$1"
  local module_name="${1##*/}"

  case "$module" in
    auxiliary/scanner/ftp/anonymous)
      printf 'ftp_anonymous'
      return
      ;;
  esac

  printf '%s' "$module_name" | tr -c 'A-Za-z0-9_' '_'
}

msf_absolute_path() {
  local path="$1"

  case "$path" in
    /*) printf '%s' "$path" ;;
    *) printf '%s/%s' "$PWD" "$path" ;;
  esac
}

msf_quote_value() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  printf '"%s"' "$value"
}

msf_append_module() {
  local rc_file="$1"
  local module="$2"
  local proto="$3"
  local port="$4"
  local ssl_mode="$5"
  local targets_file="$6"
  local domain="${7:-}"

  {
    printf 'use %s\n' "$module"
    printf 'setg VERBOSE false\n'
    printf 'setg ConnectTimeout %s\n' "$MSF_CONNECT_TIMEOUT"
    printf 'setg TCPTimeout %s\n' "$MSF_TCP_TIMEOUT"
    printf 'set RHOSTS %s\n' "$(msf_quote_value "file:$(msf_absolute_path "$targets_file")")"
    printf 'set RPORT %s\n' "$port"
    if [[ "$module" == auxiliary/scanner/smb/smb_version && "$port" == 139 ]]; then
      printf 'set SMBDirect false\n'
    fi
    if [[ "$module" == auxiliary/scanner/nfs/nfsmount ]]; then
      # nfsmount defaults to UDP; match the transport that discovered the
      # service so TCP and UDP 2049 checks remain correctly attributed.
      printf 'set PROTOCOL %s\n' "$proto"
      # Require the module's explicit mountability test before the result can
      # qualify as the user-mountable NFS finding.
      printf 'set Mountable true\n'
    fi
    if [[ "$module" == auxiliary/scanner/ipmi/ipmi_dumphashes ]]; then
      # Capture the RAKP material without attempting online or offline
      # password cracking. The hash remains available in the saved evidence.
      printf 'set CRACK_COMMON false\n'
    fi
    if [[ "$module" == auxiliary/scanner/mongodb/mongodb_login ]]; then
      # This module is used only as a no-authentication probe.  Empty input
      # files prevent AuthBrute from trying usernames or passwords when the
      # server requires authentication; the module can still report its
      # explicit "doesn't use authentication" result.
      printf 'set USER_FILE %s\n' "$(msf_quote_value /dev/null)"
      printf 'set PASS_FILE %s\n' "$(msf_quote_value /dev/null)"
      printf 'set USERPASS_FILE %s\n' "$(msf_quote_value /dev/null)"
      printf 'set BLANK_PASSWORDS false\n'
      printf 'set USER_AS_PASS false\n'
      printf 'set STOP_ON_SUCCESS true\n'
    fi
    if [[ "$module" == auxiliary/scanner/ssh/ssh_enumusers ]]; then
      # Use the bundled username list and require the module's random-user
      # false-positive check before promoting any enumerated account.
      printf 'set USER_FILE %s\n' "$(msf_quote_value "$(msf_absolute_path "$KERBEROS_USER_WORDLIST")")"
      printf 'set CHECK_FALSE true\n'
    fi
    if [[ "$module" == auxiliary/gather/kerberos_enumusers ]]; then
      [[ -n "$domain" ]] && printf 'set DOMAIN %s\n' "$(msf_quote_value "$domain")"
      printf 'set USER_FILE %s\n' "$(msf_quote_value "$(msf_absolute_path "$KERBEROS_USER_WORDLIST")")"
      printf 'set Timeout %s\n' "$MSF_TCP_TIMEOUT"
    fi
    printf 'set THREADS %s\n' "$MSF_THREADS"
    if [[ "$module" == "auxiliary/scanner/snmp/snmp_login" ]]; then
      printf 'set PASS_FILE %s\n' "$(msf_quote_value "$(msf_absolute_path "$SNMP_COMMUNITY_FILE")")"
    fi
    if [[ "$ssl_mode" == true ]]; then
      printf 'set SSL true\n'
    fi
    if [[ "$module" == auxiliary/admin/http/tomcat_ghostcat ]]; then
      printf 'set FILENAME /WEB-INF/web.xml\n'
      while IFS= read -r ghostcat_host; do
        [[ -n "$ghostcat_host" ]] || continue
        printf 'set RHOST %s\nset RHOSTS %s\nrun\n' "$(msf_quote_value "$ghostcat_host")" "$(msf_quote_value "$ghostcat_host")"
      done < "$targets_file"
    else
      printf 'run\n'
    fi
    printf '\n'
  } >> "$rc_file"
}

# The Docker daemon exploit is never executed by Bident. This resource file
# deliberately invokes only the module's non-destructive `check` action.
msf_append_docker_check_module() {
  local rc_file="$1"
  local proto="$2"
  local port="$3"
  local ssl_mode="$4"
  local targets_file="$5"

  {
    printf 'use exploit/linux/http/docker_daemon_tcp\n'
    printf 'setg VERBOSE false\n'
    printf 'setg ConnectTimeout %s\n' "$MSF_CONNECT_TIMEOUT"
    printf 'setg TCPTimeout %s\n' "$MSF_TCP_TIMEOUT"
    printf 'set RHOSTS %s\n' "$(msf_quote_value "file:$(msf_absolute_path "$targets_file")")"
    printf 'set RPORT %s\n' "$port"
    [[ "$ssl_mode" == true ]] && printf 'set SSL true\n'
    printf 'check\n\n'
  } >> "$rc_file"
}

msf_append_exit() {
  local rc_file="$1"

  {
    printf 'exit -y\n'
  } >> "$rc_file"
}

msf_add_port_modules() {
  local rc_file="$1"
  local proto="$2"
  local port="$3"
  local targets_file="$4"
  local ssl_mode=false

  case "${proto}/${port}" in
    tcp/21)
      msf_append_module "$rc_file" auxiliary/scanner/ftp/anonymous "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/22)
      msf_append_module "$rc_file" auxiliary/scanner/ssh/ssh_enumusers "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/25|tcp/465|tcp/587)
      msf_append_module "$rc_file" auxiliary/scanner/smtp/smtp_relay "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/139|tcp/445)
      msf_append_module "$rc_file" auxiliary/scanner/smb/smb_version "$proto" "$port" "$ssl_mode" "$targets_file"
      msf_append_module "$rc_file" auxiliary/scanner/smb/smb_ms17_010 "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/1433)
      msf_append_module "$rc_file" auxiliary/scanner/mssql/mssql_version "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/1521)
      msf_append_module "$rc_file" auxiliary/scanner/oracle/tnspoison_checker "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/2049|udp/2049)
      msf_append_module "$rc_file" auxiliary/scanner/nfs/nfsmount "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/3306)
      msf_append_module "$rc_file" auxiliary/scanner/mysql/mysql_version "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/5432)
      # PostgreSQL version probing is read-only; credential testing is not
      # enabled until an explicit, evidence-based check is designed.
      msf_append_module "$rc_file" auxiliary/scanner/postgres/postgres_version "$proto" "$port" "$ssl_mode" "$targets_file"
      msf_append_module "$rc_file" auxiliary/scanner/postgres/postgres_dbname_flag_injection "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/6379)
      # Redis INFO is a read-only probe. A positive result is treated as
      # unauthenticated access because no AUTH command or credential list is
      # supplied to the module.
      msf_append_module "$rc_file" auxiliary/scanner/redis/redis_server "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/11211)
      # This gathers Memcached cache keys/values from verified open services.
      # Keep the raw transcript under results; it is intentionally not a
      # Findings Summary vulnerability because cached values may be sensitive.
      msf_append_module "$rc_file" auxiliary/gather/memcached_extractor "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/2375)
      # Docker's read-only /version endpoint is probed without credentials.
      msf_append_module "$rc_file" auxiliary/scanner/http/docker_version "$proto" "$port" false "$targets_file"
      ;;
    tcp/2376)
      # Docker's TLS API uses the same read-only version scanner.
      msf_append_module "$rc_file" auxiliary/scanner/http/docker_version "$proto" "$port" true "$targets_file"
      ;;
    tcp/5985)
      msf_append_module "$rc_file" auxiliary/scanner/winrm/winrm_auth_methods "$proto" "$port" false "$targets_file"
      ;;
    tcp/5986)
      msf_append_module "$rc_file" auxiliary/scanner/winrm/winrm_auth_methods "$proto" "$port" true "$targets_file"
      ;;
    tcp/27017)
      msf_append_module "$rc_file" auxiliary/scanner/mongodb/mongodb_version "$proto" "$port" "$ssl_mode" "$targets_file"
      msf_append_module "$rc_file" auxiliary/scanner/mongodb/mongodb_login "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/8009)
      msf_append_module "$rc_file" auxiliary/admin/http/tomcat_ghostcat "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/88)
      # Kerberos enumeration is queued per LDAP-derived realm by the
      # Metasploit workflow; a single mixed-domain job would be unsafe.
      ;;
    tcp/3389)
      msf_append_module "$rc_file" auxiliary/scanner/rdp/rdp_scanner "$proto" "$port" "$ssl_mode" "$targets_file"
      msf_append_module "$rc_file" auxiliary/scanner/rdp/cve_2019_0708_bluekeep "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    tcp/5800|tcp/5801|tcp/5900|tcp/5901)
      msf_append_module "$rc_file" auxiliary/scanner/vnc/vnc_none_auth "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    udp/137)
      msf_append_module "$rc_file" auxiliary/scanner/netbios/nbname "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    udp/161)
      msf_append_module "$rc_file" auxiliary/scanner/snmp/snmp_login "$proto" "$port" "$ssl_mode" "$targets_file"
      msf_append_module "$rc_file" auxiliary/scanner/snmp/snmp_enum "$proto" "$port" "$ssl_mode" "$targets_file"
      msf_append_module "$rc_file" auxiliary/scanner/snmp/snmp_enumusers "$proto" "$port" "$ssl_mode" "$targets_file"
      msf_append_module "$rc_file" auxiliary/scanner/snmp/snmp_enumshares "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
    udp/623)
      # Run the version probe first. The hash-retrieval module is added only
      # after an explicit IPMI-2.0 response is tied to a scoped host.
      msf_append_module "$rc_file" auxiliary/scanner/ipmi/ipmi_version "$proto" "$port" "$ssl_mode" "$targets_file"
      ;;
  esac
}

msf_write_kerberos_realm_targets() {
  local open_tsv="$1"
  local manifest="$2"
  local allowed realm_rows host realm realm_slug target_file

  : > "$manifest"
  allowed="$(mktemp "${TMPDIR:-/tmp}/bident_kerberos_allowed.XXXXXX")"
  realm_rows="$(mktemp "${TMPDIR:-/tmp}/bident_kerberos_realm_rows.XXXXXX")"
  awk -F '\t' 'NR > 1 && $2 == "tcp" && $3 == "88" {print $1}' "$open_tsv" | awk '!seen[$0]++' > "$allowed"
  kerberos_realm_rows \
    | awk -F '\t' '
        NR == FNR {allowed[$1]=1; next}
        allowed[$1] {
          key=$1 SUBSEP $2
          if (!seen[key]++) {
            if (!($1 in order)) order[++count_hosts]=$1
            count_realms[$1]++
            realm_for_host[$1]=$2
          }
        }
        END {
          for (i=1; i<=count_hosts; i++) {
            host=order[i]
            if (count_realms[host] == 1) print host "\t" realm_for_host[host]
          }
        }
      ' "$allowed" - > "$realm_rows"

  rm -f "${MSF_DIR}"/targets_tcp_88_*.txt
  : > "${MSF_DIR}/targets_tcp_88.txt"
  while IFS=$'\t' read -r host realm; do
    [[ -n "$host" && -n "$realm" ]] || continue
    printf '%s\n' "$host" >> "${MSF_DIR}/targets_tcp_88.txt"
    realm_slug="$(printf '%s' "$realm" | tr -c 'A-Za-z0-9_' '_')"
    target_file="${MSF_DIR}/targets_tcp_88_${realm_slug}.txt"
    if [[ ! -f "$target_file" ]]; then
      : > "$target_file"
      printf '%s\t%s\n' "$realm" "$target_file" >> "$manifest"
    fi
    printf '%s\n' "$host" >> "$target_file"
  done < "$realm_rows"
  for target_file in "${MSF_DIR}"/targets_tcp_88_*.txt; do
    [[ -s "$target_file" ]] || continue
    awk '!seen[$0]++' "$target_file" > "${target_file}.tmp"
    mv "${target_file}.tmp" "$target_file"
  done
  awk -F '\t' '!seen[$0]++' "$manifest" > "${manifest}.tmp"
  mv "${manifest}.tmp" "$manifest"
  rm -f "$allowed" "$realm_rows"
}

msf_write_targets_file() {
  local open_tsv="$1"
  local proto="$2"
  local port="$3"
  local target_file="$4"

  awk -F '\t' -v wanted_proto="$proto" -v wanted_port="$port" '
    NR > 1 && $2 == wanted_proto && $3 == wanted_port {
      print $1
    }
  ' "$open_tsv" | awk '!seen[$0]++' > "$target_file"
}

msf_print_modules_for_rc() {
  local rc_file="$1"
  local label="$2"
  local module_name

  while IFS= read -r module_name; do
    [[ -n "${module_name:-}" ]] || continue
    printf '%sRunning Metasploit Module:%s %s (%s)\n' "$CLR_CYAN" "$CLR_RESET" "$module_name" "$label"
  done < <(awk '/^use / {print $2}' "$rc_file")
}

msf_write_ipmi_v20_targets() {
  local result_file="$1"
  local target_file="$2"
  local endpoint host

  : > "$target_file"
  while IFS= read -r endpoint; do
    [[ -n "$endpoint" ]] || continue
    host="$endpoint"
    if [[ "$host" == \[*\]:623 ]]; then
      host="${host#\[}"
      host="${host%\]:623}"
    else
      host="${host%:623}"
    fi
    [[ -n "$host" ]] && printf '%s\n' "$host" >> "$target_file"
  done < <(msf_finding_lines "$result_file" ipmi_v20)

  awk '!seen[$0]++' "$target_file" > "${target_file}.tmp"
  mv "${target_file}.tmp" "$target_file"
}

nfs_mount_run_command() {
  local seconds="$1"
  local privileged="$2"
  shift 2

  if command_available timeout; then
    if [[ "$privileged" == true ]]; then
      run_privileged timeout --preserve-status "$seconds" "$@"
    else
      timeout --preserve-status "$seconds" "$@"
    fi
  elif [[ "$privileged" == true ]]; then
    run_privileged "$@"
  else
    "$@"
  fi
}

nfs_mount_candidate_rows() {
  local result_file="$1"
  local scope_file="$2"

  awk -v scope_file="$scope_file" '
    BEGIN {
      esc = sprintf("%c", 27)
      while ((getline scoped_host < scope_file) > 0) {
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", scoped_host)
        gsub(/^\[|\]$/, "", scoped_host)
        allowed[scoped_host] = 1
      }
      close(scope_file)
    }
    {
      line = $0
      gsub(esc "\\[[0-?]*[ -/]*[@-~]", "", line)
      if (line !~ /^\[\+\][[:space:]]+/) next
      sub(/^\[\+\][[:space:]]+/, "", line)
      host = line
      sub(/[[:space:]].*$/, "", host)
      gsub(/^\[|\]$/, "", host)
      if (!(host in allowed)) next
      sub(/^[^[:space:]]+[[:space:]]+Mountable[[:space:]]+NFS[[:space:]]+Export:[[:space:]]*/, "", line)
      sub(/[[:space:]]+\[[^][]*\][[:space:]]*$/, "", line)
      if (line !~ /^\// || line ~ /[\r\n]/) next
      key = host SUBSEP line
      if (!seen[key]++) print host "\t" line
    }
  ' "$result_file"
}

run_nfs_mount_validation() {
  local result_file="$1"
  local proto="$2"
  local port="$3"
  local scope_file="${MSF_DIR}/targets_${proto}_${port}.txt"
  local verified_file="${MSF_DIR}/nfs_mount_verified_${proto}_${port}.txt"
  local showmount_cmd mount_cmd mountpoint_cmd umount_cmd
  local candidates candidate host export host_slug export_slug mount_root mountpoint source
  local showmount_output attempt_output findmnt_output listing_output
  local version mounted mount_rc showmount_ok mount_options probe_name probe_path
  local verified=false

  probe_name="${NFS_WRITE_PROBE_NAME:-bidentwashere}"
  if [[ "$probe_name" == */* || "$probe_name" == '.' || "$probe_name" == '..' ]]; then
    probe_name='bidentwashere'
  fi

  : > "$verified_file"
  candidates="$(nfs_mount_candidate_rows "$result_file" "$scope_file")"
  if [[ -z "$candidates" ]]; then
    printf '\nNFS mount validation status: no mountable export candidates\n' >> "$result_file"
    return 0
  fi

  if ! showmount_cmd="$(resolve_command showmount)" ||
     ! mount_cmd="$(resolve_command mount)" ||
     ! mountpoint_cmd="$(resolve_command mountpoint)" ||
     ! umount_cmd="$(resolve_command umount)"; then
    printf '\nNFS mount validation status: incomplete (showmount, mount, mountpoint, and umount are required)\n' >> "$result_file"
    return 0
  fi

  mount_root="$(mktemp -d "${MSF_DIR}/nfs_mount_checks.XXXXXX")" || {
    printf '\nNFS mount validation status: incomplete (could not create a local mount directory)\n' >> "$result_file"
    return 0
  }

  while IFS=$'\t' read -r host export; do
    [[ -n "$host" && -n "$export" ]] || continue
    host_slug="$(printf '%s' "$host" | tr -c 'A-Za-z0-9._-' '_' | sed 's/^_*//; s/_*$//')"
    export_slug="$(printf '%s' "$export" | tr -c 'A-Za-z0-9._-' '_' | sed 's/^_*//; s/_*$//')"
    [[ -n "$host_slug" ]] || host_slug='host'
    [[ -n "$export_slug" ]] || export_slug='export'
    mountpoint="${mount_root}/${host_slug}_${export_slug}"
    mkdir -p "$mountpoint"
    if [[ "$host" == *:* ]]; then
      source="[${host}]:${export}"
    else
      source="${host}:${export}"
    fi

    printf '\nNFS mount validation: %s:%s\n' "$host" "$port" >> "$result_file"
    printf 'Export candidate: %s\n' "$export" >> "$result_file"
    printf 'Local mount point: %s\n' "$mountpoint" >> "$result_file"
    printf 'Command: showmount -e %s\n' "$host" >> "$result_file"
    showmount_output="$(mktemp "${TMPDIR:-/tmp}/bident_showmount.XXXXXX")"
    showmount_ok=false
    if nfs_mount_run_command "$NFS_MOUNT_TIMEOUT" false "$showmount_cmd" -e "$host" > "$showmount_output" 2>/dev/null; then
      showmount_ok=true
      printf 'showmount status: succeeded\n' >> "$result_file"
      sed -n '1,200p' "$showmount_output" >> "$result_file"
    else
      printf 'showmount status: not verified\n' >> "$result_file"
    fi
    if [[ "$showmount_ok" == true ]] && ! awk -v wanted="$export" '$1 == wanted {found=1} END {exit !found}' "$showmount_output"; then
      printf 'Export status: not listed by showmount\n' >> "$result_file"
      rm -f "$showmount_output"
      rmdir "$mountpoint" 2>/dev/null || true
      continue
    fi
    rm -f "$showmount_output"

    mounted=false
    for version in 3 4; do
      attempt_output="$(mktemp "${TMPDIR:-/tmp}/bident_nfs_mount.XXXXXX")"
      mount_rc=0
      mount_options="rw,nosuid,nodev,noexec,soft,timeo=5,retrans=1,vers=${version}"
      [[ "$version" == 3 ]] && mount_options="${mount_options},nolock"
      nfs_mount_run_command "$NFS_MOUNT_TIMEOUT" true "$mount_cmd" -t nfs -o "$mount_options" "$source" "$mountpoint" > "$attempt_output" 2>&1 || mount_rc=$?
      if [[ "$mount_rc" -eq 0 ]]; then
        nfs_mount_run_command 10 true "$mountpoint_cmd" -q "$mountpoint" || mount_rc=$?
      fi
      if [[ "$mount_rc" -eq 0 ]]; then
        mounted=true
        printf 'Mount attempt NFSv%s: succeeded\n' "$version" >> "$result_file"
        break
      fi
      printf 'Mount attempt NFSv%s: not verified (exit %s)\n' "$version" "$mount_rc" >> "$result_file"
      rm -f "$attempt_output"
    done

    if [[ "$mounted" == true ]]; then
      probe_path="${mountpoint}/${probe_name}"
      printf 'Mounted source: %s\n' "$source" >> "$result_file"
      printf 'Mounted location: %s\n' "$mountpoint" >> "$result_file"
      printf 'Write probe directory: %s\n' "$probe_name" >> "$result_file"
      if nfs_mount_run_command 15 true mkdir "$probe_path" >/dev/null 2>&1; then
        printf 'Write probe (mkdir %s): succeeded; directory left in place\n' "$probe_name" >> "$result_file"
        printf 'Write probe listing (mounted export):\n' >> "$result_file"
        nfs_mount_run_command 10 false ls -la "$mountpoint" >> "$result_file" 2>/dev/null || true
      else
        printf 'Write probe (mkdir %s): not verified; mountability retained\n' "$probe_name" >> "$result_file"
      fi
      if command_available findmnt; then
        findmnt_output="$(mktemp "${TMPDIR:-/tmp}/bident_findmnt.XXXXXX")"
        if nfs_mount_run_command 10 true findmnt -n -o SOURCE,TARGET,FSTYPE,OPTIONS "$mountpoint" > "$findmnt_output" 2>/dev/null; then
          printf 'findmnt:\n' >> "$result_file"
          cat "$findmnt_output" >> "$result_file"
        fi
        rm -f "$findmnt_output"
      fi
      if nfs_mount_run_command 10 false ls -ld "$mountpoint" >> "$result_file" 2>/dev/null; then
        printf 'Directory listing (metadata only):\n' >> "$result_file"
        listing_output="$(mktemp "${TMPDIR:-/tmp}/bident_nfs_listing.XXXXXX")"
        nfs_mount_run_command 15 false find "$mountpoint" -maxdepth 1 -mindepth 1 -printf '%M %u:%g %p\n' > "$listing_output" 2>/dev/null || true
        sed -n '1,100p' "$listing_output" >> "$result_file"
        rm -f "$listing_output"
      fi
      if nfs_mount_run_command 15 true "$umount_cmd" "$mountpoint"; then
        printf 'Unmount status: succeeded\n' >> "$result_file"
        printf '%s\n' "$host" >> "$verified_file"
        verified=true
      else
        printf 'Unmount status: incomplete; host was not promoted\n' >> "$result_file"
        nfs_mount_run_command 10 true "$umount_cmd" -l "$mountpoint" >/dev/null 2>&1 || true
      fi
    fi
    rm -f "$attempt_output"
    rmdir "$mountpoint" 2>/dev/null || true
  done <<< "$candidates"

  awk '!seen[$0]++' "$verified_file" > "${verified_file}.tmp"
  mv "${verified_file}.tmp" "$verified_file"
  if [[ "$verified" == true ]]; then
    printf 'NFS mount validation status: at least one read/write mount succeeded\n' >> "$result_file"
  else
    printf 'NFS mount validation status: no read/write mount succeeded\n' >> "$result_file"
  fi
  rmdir "$mount_root" 2>/dev/null || true
}

msf_queue_module_job() {
  local module="$1"
  local proto="$2"
  local port="$3"
  local targets_file="$4"
  local result_suffix="${5:-}"
  local domain="${6:-}"
  local module_slug job_rc result_file

  module_slug="$(msf_module_slug "$module")"
  job_rc="${MSF_DIR}/metasploit_auxiliary_${module_slug}_${proto}_${port}${result_suffix}.rc"
  result_file="${MSF_RESULT_DIR}/${module_slug}_${proto}_${port}${result_suffix}.txt"
  : > "$job_rc"
  msf_append_module "$job_rc" "$module" "$proto" "$port" false "$targets_file" "$domain"
  msf_append_exit "$job_rc"
  printf 'resource %s\n' "$(msf_quote_value "$(msf_absolute_path "$job_rc")")" >> "$index_rc_file"
  rc_files+=("$job_rc")
  result_files+=("$result_file")
  if [[ -n "$domain" ]]; then
    rc_labels+=("${proto}/${port} ${module_slug} [${domain}]")
  else
    rc_labels+=("${proto}/${port} ${module_slug}")
  fi
  rc_module_counts+=(1)
  module_count=$((module_count + 1))
}

run_msf_docker_safe_checks() {
  local port targets_file rc_file result_file label status ssl_mode

  for port in 2375 2376; do
    targets_file="${MSF_DIR}/targets_tcp_${port}.txt"
    [[ -s "$targets_file" ]] || continue
    ssl_mode=false
    [[ "$port" == 2376 ]] && ssl_mode=true
    rc_file="${MSF_DIR}/metasploit_docker_daemon_check_tcp_${port}.rc"
    result_file="${MSF_RESULT_DIR}/docker_daemon_tcp_${port}_check.txt"
    label="tcp/${port} docker_daemon_tcp check"
    : > "$rc_file"
    msf_append_docker_check_module "$rc_file" tcp "$port" "$ssl_mode" "$targets_file"
    msf_append_exit "$rc_file"

    printf '%sRunning Metasploit Safe Check:%s exploit/linux/http/docker_daemon_tcp (check only, no exploit)\n' \
      "$CLR_CYAN" "$CLR_RESET"
    printf '\n===== %s :: %s =====\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$label" > "$result_file"
    status=0
    if [[ "${MSF_TIMEOUT:-0}" =~ ^[0-9]+$ && "${MSF_TIMEOUT:-0}" -gt 0 ]] && command_available timeout; then
      run_status_logged "Docker Remote API Safe Check" "$result_file" timeout --preserve-status "$MSF_TIMEOUT" msfconsole -q -r "$rc_file" || status=$?
    else
      run_status_logged "Docker Remote API Safe Check" "$result_file" msfconsole -q -r "$rc_file" || status=$?
    fi
    printf '\nBident Metasploit process exit: %s\n' "$status" >> "$result_file"
    cat "$result_file" >> "${MSF_DIR}/msfconsole.log"
    printf '%s\t%s\n' "$label" "$status" >> "${MSF_DIR}/run_status.tsv"
    msf_notify_result "$result_file" "$status"
  done
}

run_msf_auxiliary_checks() {
  local open_tsv="targets_with_open_ports/open_ports_all.tsv"
  local index_rc_file="${MSF_DIR}/metasploit_auxiliary.rc"
  local rc_file
  local proto
  local port
  local key
  local previous_key=""
  local target_file
  local module_count=0
  local port_module_count=0
  local completed_modules=0
  local rc_files=()
  local rc_labels=()
  local rc_module_counts=()
  local index=0
  local status=0
  local module module_slug job_rc result_file
  local kerberos_manifest kerberos_realm kerberos_targets kerberos_slug
  local ipmi_version_result_file ipmi_v20_targets ipmi_job_rc ipmi_result_file ipmi_rc_label ipmi_target_file
  local result_files=()

  if [[ ! -s "$open_tsv" ]]; then
    return
  fi

  if ! command_available msfconsole; then
    printf '%sSkipping Metasploit Auxiliary Checks:%s Command Not Found\n' "$CLR_YELLOW" "$CLR_RESET"
    return
  fi

  mkdir -p "$MSF_DIR" "$MSF_RESULT_DIR"
  rm -f "${MSF_DIR}"/metasploit_auxiliary_*.rc "${MSF_RESULT_DIR}"/*.txt 2>/dev/null || true
  : > "$index_rc_file"
  : > "${MSF_DIR}/msfconsole.log"
  : > "${MSF_DIR}/run_status.tsv"
  kerberos_manifest="${MSF_DIR}/kerberos_realm_targets.tsv"
  msf_write_kerberos_realm_targets "$open_tsv" "$kerberos_manifest"

  while IFS=$'\t' read -r proto port; do
    [[ -n "${proto:-}" && -n "${port:-}" ]] || continue
    key="${proto}/${port}"
    [[ "$key" == "$previous_key" ]] && continue
    previous_key="$key"

    case "$key" in
      tcp/88)
        while IFS=$'\t' read -r kerberos_realm kerberos_targets; do
          [[ -n "$kerberos_realm" && -s "$kerberos_targets" ]] || continue
          kerberos_slug="$(printf '%s' "$kerberos_realm" | tr -c 'A-Za-z0-9_' '_')"
          msf_queue_module_job auxiliary/gather/kerberos_enumusers tcp 88 "$kerberos_targets" "_${kerberos_slug}" "$kerberos_realm"
        done < "$kerberos_manifest"
        ;;
      tcp/21|tcp/22|tcp/25|tcp/465|tcp/587|tcp/139|tcp/445|tcp/1433|tcp/1521|tcp/2049|udp/2049|tcp/2375|tcp/2376|tcp/27017|tcp/3306|tcp/3389|tcp/5432|tcp/6379|tcp/11211|tcp/5985|tcp/5986|tcp/5800|tcp/5801|tcp/5900|tcp/5901|tcp/8009|udp/137|udp/161|udp/623)
        target_file="${MSF_DIR}/targets_${proto}_${port}.txt"
        rc_file="${MSF_DIR}/metasploit_auxiliary_${proto}_${port}.rc"
        : > "$rc_file"
        msf_write_targets_file "$open_tsv" "$proto" "$port" "$target_file"
        if [[ -s "$target_file" ]]; then
          msf_add_port_modules "$rc_file" "$proto" "$port" "$target_file"
        fi
        port_module_count="$(grep -c '^run$' "$rc_file" 2>/dev/null || true)"
        if [[ "$port_module_count" -gt 0 ]]; then
          # Each process owns one module, so stdout/stderr cannot cross modules.
          while IFS= read -r module; do
            msf_queue_module_job "$module" "$proto" "$port" "$target_file"
          done < <(awk '/^use / {print $2}' "$rc_file")
          msf_append_exit "$rc_file"
        else
          rm -f "$rc_file"
        fi
        ;;
    esac
  done < <(awk -F '\t' 'NR > 1 {print $2 "\t" $3}' "$open_tsv" | sort -k1,1 -k2,2n)

  if [[ ! -s "$index_rc_file" ]]; then
    return
  fi

  printf '%sRunning Metasploit Auxiliary Checks%s\n' "$CLR_CYAN" "$CLR_RESET"
  printf '%sMetasploit Module Runs:%s %s\n' "$CLR_CYAN" "$CLR_RESET" "$module_count"
  if [[ "$MSF_TIMEOUT" -gt 0 ]]; then
    if command_available timeout; then
      :
    else
      printf '%sMetasploit Timeout:%s Disabled because timeout command was not found\n' "$CLR_YELLOW" "$CLR_RESET"
    fi
  fi
  print_progress_bar "Metasploit Status" "$completed_modules" "$module_count"
  [[ -t 1 ]] && printf '\n'

  for index in "${!rc_files[@]}"; do
    rc_file="${rc_files[$index]}"
    port_module_count="${rc_module_counts[$index]}"
    printf '%sRunning Metasploit Auxiliary For:%s %s (%s module(s))\n' "$CLR_CYAN" "$CLR_RESET" "${rc_labels[$index]}" "$port_module_count"
    msf_print_modules_for_rc "$rc_file" "${rc_labels[$index]}"
    status=0
    result_file="${result_files[$index]}"
    printf '\n===== %s :: %s =====\n' "$(date '+%Y-%m-%d %H:%M:%S')" "${rc_labels[$index]}" > "$result_file"
    if [[ "${MSF_TIMEOUT:-0}" =~ ^[0-9]+$ && "${MSF_TIMEOUT:-0}" -gt 0 ]] && command_available timeout; then
      run_status_logged "$(msf_finding_title "$result_file")" "$result_file" timeout --preserve-status "$MSF_TIMEOUT" msfconsole -q -r "$rc_file" || status=$?
    else
      run_status_logged "$(msf_finding_title "$result_file")" "$result_file" msfconsole -q -r "$rc_file" || status=$?
    fi
    printf '\nBident Metasploit process exit: %s\n' "$status" >> "$result_file"
    if [[ "${rc_labels[$index]}" == 'tcp/8009 tomcat_ghostcat' ]]; then
      msf_collect_ghostcat_loot "$result_file" "${MSF_DIR}/targets_tcp_8009.txt"
    fi
    if [[ "${rc_labels[$index]}" == 'tcp/11211 memcached_extractor' ]]; then
      msf_collect_memcached_loot "$result_file"
    fi
    if [[ "${rc_labels[$index]}" == 'tcp/2049 nfsmount' || "${rc_labels[$index]}" == 'udp/2049 nfsmount' ]]; then
      run_nfs_mount_validation "$result_file" "${rc_labels[$index]%%/*}" 2049
    fi
    cat "$result_file" >> "${MSF_DIR}/msfconsole.log"
    printf '%s\t%s\n' "${rc_labels[$index]}" "$status" >> "${MSF_DIR}/run_status.tsv"
    msf_notify_result "$result_file" "$status"
    completed_modules=$((completed_modules + port_module_count))
    print_progress_bar "Metasploit Status" "$completed_modules" "$module_count"
    if [[ -t 1 && "$completed_modules" -lt "$module_count" ]]; then
      printf '\n'
    fi
  done

  # This is intentionally separate because the Docker daemon module is an
  # exploit module. Only its read-only `check` action is ever invoked.
  run_msf_docker_safe_checks

  # IPMI hash retrieval is conditional. Run it only for hosts whose saved
  # ipmi_version response explicitly advertises IPMI-2.0.
  ipmi_version_result_file="${MSF_RESULT_DIR}/ipmi_version_udp_623.txt"
  if [[ -s "$ipmi_version_result_file" ]]; then
    ipmi_v20_targets="${MSF_DIR}/targets_udp_623_ipmi_v20.txt"
    msf_write_ipmi_v20_targets "$ipmi_version_result_file" "$ipmi_v20_targets"
    if [[ -s "$ipmi_v20_targets" ]]; then
      ipmi_rc_label='udp/623 ipmi_dumphashes'
      ipmi_target_file="$ipmi_v20_targets"
      ipmi_job_rc="${MSF_DIR}/metasploit_auxiliary_ipmi_dumphashes_udp_623.rc"
      ipmi_result_file="${MSF_RESULT_DIR}/ipmi_dumphashes_udp_623.txt"
      : > "$ipmi_job_rc"
      msf_append_module "$ipmi_job_rc" auxiliary/scanner/ipmi/ipmi_dumphashes udp 623 false "$ipmi_target_file"
      msf_append_exit "$ipmi_job_rc"
      printf 'resource %s\n' "$(msf_quote_value "$(msf_absolute_path "$ipmi_job_rc")")" >> "$index_rc_file"

      printf '%sRunning conditional Metasploit Module:%s auxiliary/scanner/ipmi/ipmi_dumphashes (IPMI-2.0 hosts only)\n' "$CLR_CYAN" "$CLR_RESET"
      printf '\n===== %s :: %s =====\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$ipmi_rc_label" > "$ipmi_result_file"
      status=0
      if [[ "${MSF_TIMEOUT:-0}" =~ ^[0-9]+$ && "${MSF_TIMEOUT:-0}" -gt 0 ]] && command_available timeout; then
        run_status_logged "IPMI v2.0 Password Hash Disclosure" "$ipmi_result_file" timeout --preserve-status "$MSF_TIMEOUT" msfconsole -q -r "$ipmi_job_rc" || status=$?
      else
        run_status_logged "IPMI v2.0 Password Hash Disclosure" "$ipmi_result_file" msfconsole -q -r "$ipmi_job_rc" || status=$?
      fi
      printf '\nBident Metasploit process exit: %s\n' "$status" >> "$ipmi_result_file"
      cat "$ipmi_result_file" >> "${MSF_DIR}/msfconsole.log"
      printf '%s\t%s\n' "$ipmi_rc_label" "$status" >> "${MSF_DIR}/run_status.tsv"
      msf_notify_result "$ipmi_result_file" "$status"
    fi
  fi

  find "$MSF_RESULT_DIR" -type f -size 0 -delete 2>/dev/null || true
  printf '%sMetasploit Auxiliary Checks Finished%s\n' "$CLR_GREEN" "$CLR_RESET"
}

# Ghostcat may store an error response as loot. Promote only a valid web.xml
# from a scoped host, preserving a portable copy alongside the scan outputs.
msf_collect_ghostcat_loot() {
  local result_file="$1" scope_file="$2" saved_file
  if ! command -v python3 >/dev/null 2>&1; then
    printf 'Ghostcat: Incomplete: Python 3 is required to validate retrieved XML.\n'
    printf '\n[-] Auxiliary failed: Ghostcat XML validation requires Python 3.\n' >> "$result_file"
    return 0
  fi
  if ! python3 "${BIDENT_ROOT}/lib/ghostcat.py" collect "$result_file" "$scope_file"; then
    printf 'Ghostcat: Incomplete: could not validate or save retrieved files.\n'
    printf '\n[-] Auxiliary failed: Ghostcat loot validation or copy failed.\n' >> "$result_file"
  else
    while IFS= read -r saved_file; do
      [[ -n "$saved_file" ]] || continue
      printf '%s[+] Apache Tomcat AJP File Read (Ghostcat): Found and verified.%s\n' "${CLR_GREEN:-}" "${CLR_RESET:-}"
      printf '    Saved file: %s\n' "$saved_file"
    done < <(python3 "${BIDENT_ROOT}/lib/ghostcat.py" read "$result_file" "$scope_file" paths)
  fi
}

# Metasploit stores remote Memcached extractor loot in its own loot directory.
# Copy it into the Bident results folder so the assessment remains portable.
msf_collect_memcached_loot() {
  local result_file="$1" source_file destination_dir destination_file source_name result_base
  destination_dir="${MSF_RESULT_DIR}/memcached_loot"
  result_base="${result_file##*/}"
  result_base="${result_base%.txt}"
  while IFS= read -r source_file; do
    [[ -f "$source_file" ]] || continue
    mkdir -p "$destination_dir"
    source_name="${source_file##*/}"
    destination_file="${destination_dir}/${result_base}_${source_name}"
    cp "$source_file" "$destination_file" 2>/dev/null || continue
    printf '\nBident copied Memcached loot: %s\n' "$destination_file" >> "$result_file"
  done < <(awk 'tolower($0) ~ /memcached loot stored at / {sub(/^.*memcached loot stored at /, ""); print}' "$result_file")
}

msf_finding_title() {
  case "${1##*/}" in
    ftp_anonymous_*) printf 'FTP Anonymous Enabled' ;;
    ssh_enumusers_*) printf 'SSH Username Enumeration' ;;
    smtp_relay_*) printf 'SMTP Open Relay' ;;
    smb_version_*) printf 'SMB Version Detection' ;;
    smb_ms17_010_*) printf 'Server Message Block (SMB) MS17-010 (EternalBlue) Vulnerability' ;;
    kerberos_enumusers_*) printf 'Kerberos Domain Username Enumeration' ;;
    mssql_version_*) printf 'MSSQL Version Detection' ;;
    mongodb_version_*) printf 'MongoDB Version Detection' ;;
    mongodb_login_*) printf 'MongoDB Unauthenticated Access' ;;
    tnspoison_checker_*) printf 'Oracle TNS Listener Remote Poisoning' ;;
    mysql_version_*) printf 'MySQL Version Detection' ;;
    postgres_version_*) printf 'PostgreSQL Version Detection' ;;
    postgres_dbname_flag_injection_*) printf 'PostgreSQL Database Name Flag Injection (CVE-2013-1899)' ;;
    redis_server_*) printf 'Redis Unauthenticated Access' ;;
    memcached_extractor_*) printf 'Memcached Cache Extraction' ;;
    docker_version_*) printf 'Docker Remote API Exposed — Potential Remote Code Execution' ;;
    docker_daemon_tcp_*) printf 'Docker Remote API Exposed — Potential Remote Code Execution' ;;
    winrm_auth_methods_*) printf 'WinRM Authentication Methods' ;;
    nfsmount_*) printf 'NFS Share User Mountable' ;;
    ipmi_version_*) printf 'IPMI Version Detection' ;;
    ipmi_dumphashes_*) printf 'IPMI v2.0 Password Hash Disclosure' ;;
    tomcat_ghostcat_*) printf 'Apache Tomcat AJP File Read (Ghostcat)' ;;
    rdp_scanner_*) printf 'Remote Desktop Protocol Detection' ;;
    cve_2019_0708_bluekeep_*) printf 'Remote Desktop Protocol (RDP) BlueKeep Vulnerability' ;;
    vnc_none_auth_*) printf 'Virtual Network Computing (VNC) None Authentication' ;;
    nbname_*) printf 'NetBIOS Information Disclosure' ;;
    snmp_login_*) printf 'SNMP Default/Weak Community String' ;;
    snmp_enumusers_*) printf 'SNMP Users Enumeration' ;;
    snmp_enumshares_*) printf 'SNMP Shares Enumeration' ;;
    snmp_enum_*) printf 'SNMP Information Disclosure' ;;
    *) printf 'Metasploit check' ;;
  esac
}

msf_notify_result() {
  local file="$1" status="${2:-0}" title endpoints failures reason
  title="$(msf_finding_title "$file")"
  if [[ "${file##*/}" == memcached_extractor_tcp_11211.txt && "$status" == 0 ]]; then
    failures="$(msf_failure_lines "$file")"
    if [[ -z "$failures" ]]; then
      printf '%s[+] Memcached Cache Extraction: Completed; raw output saved under metasploit/results.%s\n' "${CLR_GREEN:-}" "${CLR_RESET:-}"
      return 0
    fi
  fi
  if [[ "${file##*/}" == docker_daemon_tcp_*_check.txt ]]; then
    endpoints="$(msf_finding_lines "$file" endpoints)"
    if [[ -n "$endpoints" ]]; then
      printf '%s[+] Docker Remote API Exposed — Potential Remote Code Execution: Found and verified.%s\n' "${CLR_GREEN:-}" "${CLR_RESET:-}"
    fi
    failures="$(msf_failure_lines "$file")"
    if [[ "$status" != 0 || -n "$failures" ]]; then
      if [[ "$status" == 124 || "$status" == 137 || "$status" == 143 ]]; then
        reason='check timed out'
      elif [[ "$status" != 0 ]]; then
        reason="process exited with status $status"
      else
        reason='module or connection error'
      fi
      printf '%s[!] Docker Remote API Exposed — Potential Remote Code Execution: Incomplete: %s.%s\n' "${CLR_YELLOW:-}" "$reason" "${CLR_RESET:-}"
      printf '    Details: %s\n' "$file"
    fi
    return 0
  fi
  # Reuse the report classifier; never print its endpoint list to the terminal.
  if [[ "${file##*/}" != tomcat_ghostcat_tcp_8009.txt ]]; then
    endpoints="$(msf_finding_lines "$file" endpoints)"
    if [[ -n "$endpoints" ]]; then
      printf '%s[+] %s: Found and verified.%s\n' "${CLR_GREEN:-}" "$title" "${CLR_RESET:-}"
    fi
  fi
  failures="$(msf_failure_lines "$file")"
  if [[ "$status" != 0 || -n "$failures" ]]; then
    if [[ "$status" == 124 || "$status" == 137 || "$status" == 143 ]]; then
      reason='check timed out'
    elif [[ "$status" != 0 ]]; then
      reason="process exited with status $status"
    else
      reason='module or connection error'
    fi
    printf '%s[!] %s: Incomplete: %s.%s\n' "${CLR_YELLOW:-}" "$title" "$reason" "${CLR_RESET:-}"
    printf '    Details: %s\n' "$file"
  fi
}
