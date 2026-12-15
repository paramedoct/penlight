audit_emit() {
  local detail
  detail=$(printf '%s; %s' "$2" "$3" | LC_ALL=C tr -d '\000-\037\177')
  printf '%s\t%s\n' "$1" "$detail"
}

audit_execute() {
  local label=$1 workspace=$2/$1 name=$3 floor=$4
  mkdir -- "$workspace" || return 2
  if [[ $label != RDAP ]]; then dns_begin "$workspace"; fi
  case $label in
    CNAME) cname_check "$workspace" "$name" ;;
    NS) ns_check "$workspace" "$name" "$floor" ;;
    MX) mx_check "$workspace" "$name" ;;
    DNSSEC) dnssec_check "$workspace" "$name" "$floor" ;;
    RDAP) rdap_check "$workspace" "$floor" "$5" "$6" ;;
  esac
}

audit_collect() {
  local workspace=$1 name=$2 floor=$3 cache=$4 now=$5 label output index=0
  local result_pattern=$'^(PASS|WARN|FAIL|UNKNOWN|N/A)\t.+$'
  local -a pids
  shift 5
  for label in "$@"; do
    (audit_execute "$label" "$workspace" "$name" "$floor" "$cache" "$now") > "$workspace/$label.result" &
    pids[index]=$!
    index=$((index + 1))
  done
  index=0
  for label in "$@"; do
    if wait "${pids[index]}" && output=$(cat "$workspace/$label.result") &&
      [[ $output =~ $result_pattern && $output != *$'\n'* ]]; then
      printf '%s\n' "$output"
    else
      printf '%s audit did not produce a valid result.\n' "$label" >&2
      audit_emit UNKNOWN "$name" 'audit result unavailable'
    fi
    index=$((index + 1))
  done
}

audit_print_status() {
  local status=$1 width=$2 color=''
  if [[ -t 1 && ${TERM:-} != dumb && -z ${NO_COLOR:-} ]]; then
    case $status in
      PASS) color=32 ;;
      WARN) color=33 ;;
      FAIL) color=31 ;;
    esac
  fi
  if [[ -n $color ]]; then
    printf '\033[%sm%-*s\033[0m' "$color" "$width" "$status"
  else
    printf '%-*s' "$width" "$status"
  fi
}

audit_summary() {
  local domain label status detail passed=0 warnings=0 failed=0 unknown=0 skipped=0
  domain=$1
  printf 'Domain: %s\n' "$domain"
  for label in CNAME NS MX DNSSEC RDAP; do
    if ! IFS=$'\t' read -r status detail; then
      status=UNKNOWN
      detail="$domain; result unavailable"
    fi
    case $status in
      PASS) passed=$((passed + 1)) ;;
      WARN) warnings=$((warnings + 1)) ;;
      FAIL) failed=$((failed + 1)) ;;
      N/A) skipped=$((skipped + 1)) ;;
      *) status=UNKNOWN; unknown=$((unknown + 1)) ;;
    esac
    printf '%-7s ' "$label"
    audit_print_status "$status" 8
    printf ' %s\n' "$detail"
  done
  printf 'Summary: %s passed, %s warning, %s failed, %s unknown, %s not applicable\n' \
    "$passed" "$warnings" "$failed" "$unknown" "$skipped"
  if (( warnings || failed )); then return 1; fi
  if (( unknown )); then return 3; fi
}

audit_table_row() {
  printf '%-*s  ' "$1" "$2"
  audit_print_status "$3" 7
  printf '  '
  audit_print_status "$4" 7
  printf '  '
  audit_print_status "$5" 7
  printf '  '
  audit_print_status "$6" 7
  printf '  '
  audit_print_status "$7" 0
  printf '\n'
}

audit_batch() {
  local scratch=$1 rules=$2 now=$3 domains=$4 cache=$5 name workspace floor width=6
  local rdap cname ns mx dnssec status failed=0 unknown=0
  while IFS= read -r name; do
    if (( ${#name} > width )); then width=${#name}; fi
  done <<< "$domains"
  audit_table_row "$width" Domain RDAP CNAME NS MX DNSSEC
  while IFS= read -r name; do
    if [[ -z $name ]]; then continue; fi
    floor=''
    if [[ -n $rules ]]; then
      floor=$(domain_registrable "$name" "$rules") || floor=''
    fi
    workspace=$(mktemp -d "$scratch/domain.XXXXXXXX") || return 2
    audit_collect "$workspace" "$name" "$floor" "$cache" "$now" RDAP CNAME NS MX DNSSEC > "$workspace/summary"
    {
      IFS=$'\t' read -r rdap _
      IFS=$'\t' read -r cname _
      IFS=$'\t' read -r ns _
      IFS=$'\t' read -r mx _
      IFS=$'\t' read -r dnssec _
    } < "$workspace/summary"
    audit_table_row "$width" "$name" "$rdap" "$cname" "$ns" "$mx" "$dnssec"
    for status in "$rdap" "$cname" "$ns" "$mx" "$dnssec"; do
      case $status in
        WARN|FAIL) failed=1 ;;
        UNKNOWN) unknown=1 ;;
      esac
    done
  done <<< "$domains"
  if (( failed )); then return 1; fi
  if (( unknown )); then return 3; fi
}
