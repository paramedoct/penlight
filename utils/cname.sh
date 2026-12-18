cname_result() {
  local state terminal reason
  state=$1 terminal=$2 reason=$3
  shift 3
  jq -cn --arg state "$state" --arg terminal "$terminal" --arg reason "$reason" \
    '{$state, $terminal, chain: $ARGS.positional, $reason}' --args "$@"
}

cname_resolve() {
  local workspace name response target state hops=0
  local -a chain
  workspace=$1 name=$2
  chain=("$name")
  while :; do
    response=$(dns_query "$workspace" "$name" CNAME)
    if ! dns_usable <<< "$response"; then
      cname_result unknown "$name" "$(dns_reason <<< "$response")" "${chain[@]}"
      return
    fi
    if jq -e '.rcode == "NXDOMAIN"' <<< "$response" >/dev/null; then
      cname_result nxdomain "$name" 'DNS NXDOMAIN' "${chain[@]}"
      return
    fi
    target=$(jq -r --arg owner "$name." '
      [.answer[] | select(.owner == $owner and .type == "CNAME") | .data | ascii_downcase]
      | unique | if length > 1 then "multiple" + "\n" else .[] end
    ' <<< "$response")
    if [[ -z $target ]]; then
      state=direct
      if (( hops > 0 )); then state='alias'; fi
      cname_result "$state" "$name" 'end of CNAME chain' "${chain[@]}"
      return
    fi
    if [[ $target == multiple ]]; then
      cname_result invalid "$name" 'CNAME has multiple targets' "${chain[@]}"
      return
    fi
    if ! target=$(dns_target_name "$target"); then
      cname_result invalid "$name" 'invalid CNAME target' "${chain[@]}"
      return
    fi
    if printf '%s\n' "${chain[@]}" | grep -Fqx -- "$target"; then
      cname_result invalid "$target" 'CNAME loop' "${chain[@]}" "$target"
      return
    fi
    if (( hops >= 16 )); then
      cname_result unknown "$name" 'CNAME hop limit reached' "${chain[@]}"
      return
    fi
    chain+=("$target")
    name=$target
    hops=$((hops + 1))
  done
}

cname_check() {
  local result state terminal reason address status hops unit=hops
  local -a targets
  result=$(cname_resolve "$1" "$2")
  IFS=$'\t' read -r state terminal reason < <(jq -r '[.state, .terminal, .reason] | @tsv' <<< "$result")
  mapfile -t targets < <(jq -r '.chain[1:][]' <<< "$result")
  hops=${#targets[@]}
  case $state in
    direct) audit_emit N/A "$2" 'no CNAME record'; return ;;
    nxdomain|invalid) status=FAIL ;;
    unknown) status=UNKNOWN ;;
    alias)
      address=$(dns_address "$1" "$terminal")
      IFS=$'\t' read -r state reason < <(jq -r \
        '[.state, (if .addresses then .addresses | join(", ") else .reason end)] | @tsv' <<< "$address")
      case $state in
        present) status=PASS ;;
        absent) status=WARN ;;
        nxdomain) status=FAIL ;;
        *) status=UNKNOWN ;;
      esac ;;
  esac
  if (( hops == 0 )); then
    audit_emit "$status" "$2" "$reason"
    return
  fi
  if (( hops == 1 )); then unit=hop; fi
  targets[hops-1]+=" ($reason)"
  audit_emit "$status" "$2" "$hops $unit" "${targets[@]}"
}
