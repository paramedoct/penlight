audit_emit() {
  local detail
  detail=$(printf '%s; %s' "$2" "$3" | LC_ALL=C tr -d '\000-\037\177')
  printf '%s\t%s\n' "$1" "$detail"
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
    printf '%-7s %-8s %s\n' "$label" "$status" "$detail"
  done
  printf 'Summary: %s passed, %s warning, %s failed, %s unknown, %s not applicable\n' \
    "$passed" "$warnings" "$failed" "$unknown" "$skipped"
  if (( warnings || failed )); then return 1; fi
  if (( unknown )); then return 3; fi
}
