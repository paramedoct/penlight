dnssec_check() {
  local workspace zone state scope response detail
  workspace=$1
  zone=$(dns_zone "$workspace" "$2" "$3")
  IFS=$'\t' read -r state scope detail < <(jq -r '[.state, .name, .reason] | @tsv' <<< "$zone")
  case $state in
    absent) audit_emit N/A "$scope" "$detail"; return ;;
    unknown) audit_emit UNKNOWN "$scope" "$detail"; return ;;
    bogus)
      detail=$(jq -r '.response.ede | join(", ")' <<< "$zone")
      audit_emit FAIL "$scope" "SOA validation failed (EDE $detail)"
      return ;;
  esac
  if jq -e '.response.ad' <<< "$zone" >/dev/null; then
    audit_emit PASS "$scope" 'resolver authenticated the SOA answer'
    return
  fi
  response=$(dns_query "$workspace" "$scope" DS)
  if dns_bogus <<< "$response"; then
    detail=$(jq -r '.ede | join(", ")' <<< "$response")
    audit_emit FAIL "$scope" "DS validation failed (EDE $detail)"
  elif ! dns_usable <<< "$response"; then
    audit_emit UNKNOWN "$scope" "$(dns_reason <<< "$response")"
  elif jq -e --arg owner "$scope." '
      .rcode == "NOERROR" and .ad
      and (any(.answer[]; .owner == $owner and .type == "DS") | not)
      and any(.authority[]; .type == "NSEC" or .type == "NSEC3")
    ' <<< "$response" >/dev/null; then
    audit_emit WARN "$scope" 'authenticated denial of a parent DS record'
  else
    audit_emit UNKNOWN "$scope" 'resolver did not authenticate the SOA or prove DS absence'
  fi
}
