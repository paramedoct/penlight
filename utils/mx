mx_check() {
  local workspace result state scope reason response targets null_count address
  workspace=$1
  result=$(cname_resolve "$workspace" "$2")
  IFS=$'\t' read -r state scope reason < <(jq -r '[.state, .terminal, .reason] | @tsv' <<< "$result")
  case $state in
    nxdomain) audit_emit FAIL "$scope" "$reason"; return ;;
    invalid|unknown) audit_emit UNKNOWN "$scope" "$reason"; return ;;
  esac
  response=$(dns_query "$workspace" "$scope" MX)
  if ! dns_usable <<< "$response"; then
    audit_emit UNKNOWN "$scope" "$(dns_reason <<< "$response")"
    return
  fi
  if jq -e '.rcode == "NXDOMAIN"' <<< "$response" >/dev/null; then
    audit_emit FAIL "$scope" 'DNS NXDOMAIN'
    return
  fi
  targets=$(jq -r --arg owner "$scope." \
    '[.answer[] | select(.owner == $owner and .type == "MX") | .data | ascii_downcase] | unique[]' <<< "$response")
  if [[ -n $targets ]]; then
    null_count=$(printf '%s\n' "$targets" | awk '$2 == "." { count++ } END { print count + 0 }')
    if [[ $targets == '0 .' ]]; then
      audit_emit N/A "$scope" 'explicit Null MX'
    elif (( null_count )); then
      audit_emit FAIL "$scope" 'invalid Null MX configuration'
    else
      dns_check_targets "$workspace" "$scope" "$targets"
    fi
    return
  fi
  address=$(dns_address "$workspace" "$scope")
  IFS=$'\t' read -r state reason < <(jq -r '[.state, .reason] | @tsv' <<< "$address")
  case $state in
    present) audit_emit WARN "$scope" "implicit MX via owner address; $reason" ;;
    absent) audit_emit N/A "$scope" 'no mail exchanger or owner address' ;;
    nxdomain) audit_emit FAIL "$scope" "$reason" ;;
    *) audit_emit UNKNOWN "$scope" "$reason" ;;
  esac
}
