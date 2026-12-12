ns_check() {
  local workspace zone state scope reason response targets
  workspace=$1
  zone=$(dns_zone "$workspace" "$2" "$3")
  IFS=$'\t' read -r state scope reason < <(jq -r '[.state, .name, .reason] | @tsv' <<< "$zone")
  case $state in
    absent) audit_emit N/A "$scope" "$reason"; return ;;
    unknown|bogus) audit_emit UNKNOWN "$scope" "$reason"; return ;;
  esac
  response=$(dns_query "$workspace" "$scope" NS)
  if ! dns_usable <<< "$response"; then
    audit_emit UNKNOWN "$scope" "$(dns_reason <<< "$response")"
    return
  fi
  targets=$(jq -r --arg owner "$scope." \
    '[.answer[] | select(.owner == $owner and .type == "NS") | .data | ascii_downcase] | unique[]' <<< "$response")
  if [[ -z $targets ]]; then
    audit_emit FAIL "$scope" 'no NS records found for the observed zone'
    return
  fi
  dns_check_targets "$workspace" "$scope" "$targets"
}
