dns_begin() {
  printf '%s\n' "$((SECONDS + 12))" > "$1/dns-deadline"
  printf '%s\n' 0 > "$1/dns-count"
}

dns_error() {
  jq -cn --arg error "$1" \
    '{rcode: null, ad: false, ede: [], answer: [], authority: [], error: $error}'
}

dns_fetch() {
  local workspace remaining worker guard status=0
  workspace=$1 remaining=$2
  LC_ALL=C dig -r @cloudflare-dns.com '+https=/dns-query' +tls-ca \
    +tls-hostname=cloudflare-dns.com +dnssec +adflag +nocdflag +tries=1 \
    "+timeout=$remaining" "$3." "$4" >"$workspace/dns-stdout" 2>"$workspace/dns-stderr" &
  worker=$!
  (
    timer=''
    trap 'if [[ -n $timer ]]; then kill "$timer" 2>/dev/null || :; fi; exit 0' TERM
    sleep "$remaining" &
    timer=$!
    wait "$timer" || exit
    kill "$worker" 2>/dev/null || :
  ) &
  guard=$!
  wait "$worker" 2>/dev/null || status=$?
  kill "$guard" 2>/dev/null || :
  wait "$guard" 2>/dev/null || :
  return "$status"
}

dns_query() {
  local workspace name type deadline count remaining parsed
  workspace=$1 name=$2 type=$3
  IFS= read -r deadline < "$workspace/dns-deadline"
  IFS= read -r count < "$workspace/dns-count"
  remaining=$((deadline - SECONDS))
  if (( remaining < 1 )); then dns_error 'audit time limit reached'; return; fi
  if (( count >= 32 )); then dns_error 'DNS query limit reached'; return; fi
  if (( remaining > 3 )); then remaining=3; fi
  printf '%s\n' "$((count + 1))" > "$workspace/dns-count"
  if ! dns_fetch "$workspace" "$remaining" "$name" "$type"; then
    dns_error 'DoH request failed'
    return
  fi
  if ! parsed=$(dns_parse "$name." "$type" < "$workspace/dns-stdout"); then
    dns_error 'invalid DNS response'
    return
  fi
  printf '%s\n' "$parsed"
}

dns_parse() {
  local question_name question_type
  question_name=$1 question_type=$2
  LC_ALL=C awk -v name="$question_name" -v type="$question_type" '
    /^;; ->>HEADER<<-/ {
      for (i = 1; i < NF; i++) if ($i == "status:") {
        code = $(i + 1)
        sub(/,$/, "", code)
      }
      headers++
    }
    /^;; flags:/ {
      flags = $0
      sub(/^;; flags: /, "", flags)
      sub(/;.*/, "", flags)
      flags = " " flags " "
      reply = flags ~ / qr / && flags !~ / (tc|cd) /
      if (flags ~ / ad /) print "ad"
    }
    /^;; QUESTION SECTION:/ { section = "question"; next }
    /^;; ANSWER SECTION:/ { section = "answer"; next }
    /^;; AUTHORITY SECTION:/ { section = "authority"; next }
    /^;; OPT PSEUDOSECTION:/ { section = "opt"; next }
    /^;; / { section = ""; next }
    section == "question" && /^;[^;]/ {
      questions++
      if (tolower(substr($1, 2)) == name && $2 == "IN" && $3 == type) matched++
    }
    section == "opt" && /^; EDE: [0-9]+/ { print "ede\t" ($3 + 0) }
    (section == "answer" || section == "authority") && NF >= 5 && $3 == "IN" {
      data = $5
      for (i = 6; i <= NF; i++) data = data " " $i
      print section "\t" tolower($1) "\t" $4 "\t" data
    }
    END {
      if (headers != 1 || questions != 1 || matched != 1 || !reply || code !~ /^[A-Z0-9]+$/) exit 1
      print "rcode\t" code
    }' | jq -Rn '
    reduce (inputs | split("\t")) as $fields
      ({rcode: null, ad: false, ede: [], answer: [], authority: [], error: null};
        if $fields[0] == "ad" then .ad = true
        elif $fields[0] == "ede" then .ede += [$fields[1] | tonumber]
        elif $fields[0] == "rcode" then .rcode = $fields[1]
        else .[$fields[0]] += [{owner: $fields[1], type: $fields[2], data: $fields[3]}]
        end)
    | if any(.ede[]; . == 3 or . == 19) then .error = "resolver returned stale DNS data" else . end'
}

dns_usable() {
  jq -e '.error == null and (.rcode == "NOERROR" or .rcode == "NXDOMAIN")' >/dev/null
}

dns_bogus() {
  jq -e '.error == null and .rcode == "SERVFAIL" and any(.ede[]; . == 1 or . == 2 or (. >= 6 and . <= 12))' >/dev/null
}

dns_reason() {
  jq -r '.error // (if .rcode == null then "DNS response unavailable" else "DNS " + .rcode end)'
}

dns_zone_result() {
  jq -cn --arg state "$1" --arg name "$2" --argjson response "$3" --arg reason "$4" \
    '{$state, $name, $response, $reason}'
}

dns_zone() {
  local workspace name floor response
  workspace=$1 name=$2 floor=$3
  if [[ -z $floor ]]; then
    floor=${name%.*}
    floor="${floor##*.}.${name##*.}"
  fi
  while :; do
    response=$(dns_query "$workspace" "$name" SOA)
    if ! dns_usable <<< "$response"; then
      if dns_bogus <<< "$response"; then
        dns_zone_result bogus "$name" "$response" 'DNSSEC validation failed'
      else
        dns_zone_result unknown "$name" "$response" "$(dns_reason <<< "$response")"
      fi
      return
    fi
    if jq -e --arg owner "$name." \
      '.rcode == "NOERROR" and any(.answer[]; .owner == $owner and .type == "SOA")' \
      <<< "$response" >/dev/null; then
      dns_zone_result found "$name" "$response" 'zone SOA found'
      return
    fi
    if [[ $name == "$floor" || $name != *.*.* ]]; then
      dns_zone_result absent "$name" "$response" 'no public zone found within the registration scope'
      return
    fi
    name=${name#*.}
  done
}

dns_address() {
  local workspace name ipv4 ipv6
  workspace=$1 name=$2
  ipv4=$(dns_query "$workspace" "$name" A)
  ipv6=$(dns_query "$workspace" "$name" AAAA)
  jq -cn --arg owner "$name." --argjson ipv4 "$ipv4" --argjson ipv6 "$ipv6" '
    def usable: .error == null and (.rcode == "NOERROR" or .rcode == "NXDOMAIN");
    def addresses($type):
      [select(.error == null and .rcode == "NOERROR") | .answer[]
       | select(.owner == $owner and .type == $type) | .data] | unique;
    def alias:
      usable and any(.answer[]; .owner == $owner and .type == "CNAME");
    def result($state; $families; $reason): {$state, $families, $reason};
    def reason: .error // (if .rcode == null then "DNS response unavailable" else "DNS " + .rcode end);
    ($ipv4 | addresses("A")) as $a
    | ($ipv6 | addresses("AAAA")) as $aaaa
    | [if ($a | length) > 0 then "IPv4" else empty end,
       if ($aaaa | length) > 0 then "IPv6" else empty end] as $families
    | if ($ipv4 | alias) or ($ipv6 | alias) then result("alias"; $families; "target is a CNAME")
      elif ($families | length) > 0 then
        result("present"; $families; ($families | join(" and ")) + " address found")
        + {addresses: ($a + $aaaa)}
      elif ($ipv4 | usable) and ($ipv6 | usable) then
        if $ipv4.rcode == "NXDOMAIN" or $ipv6.rcode == "NXDOMAIN" then result("nxdomain"; $families; "DNS NXDOMAIN")
        else result("absent"; $families; "no A or AAAA records") end
      else result("unknown"; $families; [($ipv4, $ipv6) | select(usable | not) | reason] | unique | join(", "))
      end'
}

dns_target_name() {
  printf '%s\n' "${1%.}" | LC_ALL=C awk -F. '
    NR != 1 || length($0) > 253 { invalid = 1 }
    {
      for (i = 1; i <= NF; i++)
        if (length($i) > 63 || $i !~ /^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?$/) invalid = 1
      name = tolower($0)
    }
    END { if (invalid || name == "") exit 1; print name }'
}

dns_check_targets() {
  local workspace scope records record target normalized address state reason label status summary
  local -a details=()
  local good=0 bad=0 unknown=0
  workspace=$1 scope=$2 records=$3
  while IFS= read -r record; do
    target=${record##* }
    label=${record%.}
    if [[ $record == *' '* ]]; then label="${record%% *} ${target%.}"; fi
    if normalized=$(dns_target_name "$target"); then
      address=$(dns_address "$workspace" "$normalized")
      IFS=$'\t' read -r state reason < <(jq -r '[.state, (if .addresses then .addresses | join(", ") else .reason end)] | @tsv' <<< "$address")
    else
      state=absent
      reason='invalid DNS target'
    fi
    case $state in
      present) good=$((good + 1)) ;;
      alias|absent|nxdomain) bad=$((bad + 1)) ;;
      *) unknown=$((unknown + 1)) ;;
    esac
    details+=("$label ($reason)")
    case "$reason" in
      *'limit reached'*) details+=("remaining targets unchecked"); break ;;
    esac
  done <<< "$records"
  if (( bad > 0 )); then
    if (( good == 0 && unknown == 0 )); then
      status=FAIL
    else
      status=WARN
    fi
  elif (( unknown > 0 )); then
    status=UNKNOWN
  else
    status=PASS
  fi
  summary="$good/$((good + bad + unknown)) resolved"
  audit_emit "$status" "$scope" "$summary" "${details[@]}"
}
