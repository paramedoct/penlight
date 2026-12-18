rdap_select() {
  jq -er --arg domain "$1" '
    [ .services[] | arrays | select(length == 2)
      | .[0] as $suffixes | .[1] as $urls
      | select(($suffixes | type) == "array" and ($urls | type) == "array")
      | $suffixes[] | strings | ascii_downcase as $suffix
      | select($domain == $suffix or ($domain | endswith("." + $suffix)))
      | {length: ($suffix | length), url: ([$urls[] | strings | select(test("^https://[^[:space:]?#]+$"))][0])} ]
    | group_by(.length) | last // [] | map(.url | select(. != null)) | first // empty
  ' "$2" 2>/dev/null
}

rdap_fetch() {
  local remaining
  remaining=$(($4 - SECONDS))
  if (( remaining < 1 )); then return 1; fi
  if (( remaining > 3 )); then remaining=3; fi
  curl -q --silent --show-error --proto '=https' --proto-redir '=https' --location \
    --max-redirs 3 --max-time "$remaining" --max-filesize 4194304 \
    --header 'Accept: application/rdap+json, application/json' --output "$2" \
    --dump-header "$3" --write-out '%{http_code}' -- "$1" 2>"$2.stderr"
}

rdap_cache_ttl() {
  local kind value age now expiry
  local age_pattern='^[0-9]{1,9}$'
  now=$2
  IFS=$'\t' read -r kind age value < <(LC_ALL=C awk '
    /^HTTP\// { control = ""; expires = ""; age = 0 }
    tolower($0) ~ /^cache-control:/ {
      header = tolower($0)
      sub(/^[^:]+:[[:space:]]*/, "", header)
      gsub(/\r/, "", header)
      control = control "," header
    }
    tolower($0) ~ /^expires:/ {
      expires = $0
      sub(/^[^:]+:[[:space:]]*/, "", expires)
      sub(/\r$/, "", expires)
    }
    tolower($0) ~ /^age:/ && $2 ~ /^[0-9]+\r?$/ { age = $2 + 0 }
    END {
      gsub(/[[:blank:]]+/, "", control)
      if (control ~ /,(no-cache|no-store)(,|=|$)/) print "age\t" age "\t0"
      else if (match(control, /,max-age="?(([0-9])+)"?(,|$)/)) {
        seconds = substr(control, RSTART, RLENGTH)
        gsub(/[^0-9]/, "", seconds)
        if (length(seconds) > 9) seconds = 999999999
        print "age\t" age "\t" seconds + 0
      }
      else if (expires != "") print "expires\t" age "\t" expires
      else print "age\t" age "\t86400"
    }' "$1")
  if [[ $kind == expires ]]; then
    if expiry=$(LC_ALL=C jq -nr --arg value "$value" '$value | strptime("%a, %d %b %Y %H:%M:%S GMT") | mktime' 2>/dev/null); then
      printf '%s\n' "$((expiry > now ? expiry - now : 0))"
    else
      printf '%s\n' 0
    fi
  else
    if [[ ! $age =~ $age_pattern ]]; then age=999999999; fi
    printf '%s\n' "$((value > age ? value - age : 0))"
  fi
}

rdap_bootstrap() {
  local workspace cache now deadline body headers code ttl temp
  workspace=$1 cache=$2 now=$3 deadline=$4
  body=$workspace/rdap-bootstrap-body headers=$workspace/rdap-bootstrap-headers
  if [[ -n $cache && -f $cache/rdap-bootstrap.json ]] &&
    jq -ce --argjson now "$now" 'select(.until > $now) | .data | select(.services | type == "array")' \
      "$cache/rdap-bootstrap.json" > "$body" 2>/dev/null; then
    return 0
  fi
  code=$(rdap_fetch 'https://data.iana.org/rdap/dns.json' "$body" "$headers" "$deadline") || return 1
  [[ $code == 200 ]] && jq -e '.services | type == "array"' "$body" >/dev/null 2>&1 || return 1
  ttl=$(rdap_cache_ttl "$headers" "$now")
  if [[ -n $cache ]] && (( ttl > 0 )) && mkdir -p -- "$cache" 2>/dev/null &&
    temp=$(mktemp "$cache/.bootstrap.XXXXXXXX" 2>/dev/null); then
    if ! jq -c --argjson until "$((now + ttl))" '{until: $until, data: .}' "$body" > "$temp" ||
      ! mv -f -- "$temp" "$cache/rdap-bootstrap.json" 2>/dev/null; then
      rm -f -- "$temp" 2>/dev/null || :
    fi
  fi
}

rdap_expiration() {
  jq -r '
    def timestamp:
      capture("^(?<stamp>[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2})(?<fraction>\\.[0-9]+)?(?<zone>[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$")
      | (.stamp | ascii_upcase) as $stamp
      | ($stamp + "Z" | fromdateiso8601) as $epoch
      | select(($epoch | todateiso8601) == ($stamp + "Z"))
      | (if (.zone | ascii_upcase) == "Z" then 0 else
          (if .zone[0:1] == "+" then 1 else -1 end)
          * ((.zone[1:3] | tonumber) * 3600 + (.zone[4:6] | tonumber) * 60)
        end) as $offset
      | $epoch - $offset + (("0" + (.fraction // "")) | tonumber);
    [(.events // [])[] | select(.eventAction == "expiration")] as $events
    | if ($events | length) == 0 then "undisclosed" else
        [$events[].eventDate | strings | try timestamp catch empty]
        | if length == 0 then "invalid" else min end
      end
  ' "$1" 2>/dev/null
}

rdap_check() {
  local workspace domain cache now deadline base code object normalized expiry expires_at difference days unit
  local -a statuses=()
  local epoch_pattern='^-?[0-9]+([.][0-9]+)?$'
  workspace=$1 domain=$2 cache=$3 now=$4
  deadline=$((SECONDS + 12))
  if [[ -z $domain ]]; then audit_emit UNKNOWN RDAP 'registration domain unavailable'; return; fi
  if ! rdap_bootstrap "$workspace" "$cache" "$now" "$deadline"; then
    audit_emit UNKNOWN "$domain" 'IANA RDAP bootstrap unavailable'
    return
  fi
  if ! base=$(rdap_select "$domain" "$workspace/rdap-bootstrap-body"); then
    audit_emit UNKNOWN "$domain" 'no HTTPS RDAP service in the IANA bootstrap'
    return
  fi
  object=$workspace/rdap-domain-body
  if ! code=$(rdap_fetch "${base%/}/domain/$domain" "$object" "$workspace/rdap-domain-headers" "$deadline"); then
    audit_emit UNKNOWN "$domain" 'RDAP HTTPS request failed'
    return
  fi
  case $code in
    404)
      if jq -e '.errorCode == 404' "$object" >/dev/null 2>&1; then
        audit_emit WARN "$domain" 'domain object not found by RDAP service'
      else
        audit_emit UNKNOWN "$domain" 'HTTP 404 without a matching RDAP error'
      fi
      return ;;
    200) ;;
    *) audit_emit UNKNOWN "$domain" "RDAP HTTP $code"; return ;;
  esac
  if ! normalized=$(jq -er 'select(.objectClassName == "domain") | (.ldhName // .unicodeName) | strings' \
    "$object" 2>/dev/null) || ! normalized=$(domain_normalize "$normalized") || [[ $normalized != "$domain" ]]; then
    audit_emit UNKNOWN "$domain" 'response does not identify the requested RDAP domain object'
    return
  fi
  if ! jq -e '
    (if has("status") then (.status | type == "array" and all(.[]; type == "string")) else true end)
    and (if has("events") then (.events | type == "array" and all(.[];
      type == "object" and (.eventAction | type == "string") and (.eventDate | type == "string"))) else true end)
  ' "$object" >/dev/null 2>&1; then
    audit_emit UNKNOWN "$domain" 'invalid RDAP status or event data'
    return
  fi
  mapfile -t statuses < <(jq -r '.status[]? | @text | gsub("[[:cntrl:]]"; "")' "$object")
  if ! expiry=$(rdap_expiration "$object") || [[ $expiry == invalid ]]; then
    audit_emit UNKNOWN "$domain" 'invalid RDAP expiration event' "${statuses[@]}"
  elif [[ $expiry == undisclosed ]]; then
    audit_emit PASS "$domain" 'registration found; expiration undisclosed' "${statuses[@]}"
  elif [[ $expiry =~ $epoch_pattern ]]; then
    IFS=$'\t' read -r expires_at difference days < <(jq -nr --argjson expiry "$expiry" --argjson now "$now" '
      ($expiry | floor | todateiso8601) as $time
      | [$time, (if $expiry <= $now then "expired" elif $expiry - $now <= 2592000 then "soon" else "later" end),
         (($expiry - $now) / 86400 | ceil)] | @tsv')
    case $difference in
      expired) audit_emit WARN "$domain" "expiration date passed" "$expires_at" "${statuses[@]}" ;;
      soon)
        unit=days
        if [[ $days == 1 ]]; then unit=day; fi
        audit_emit WARN "$domain" "expires in $days $unit" "$expires_at" "${statuses[@]}" ;;
      later) audit_emit PASS "$domain" "expires $expires_at" "${statuses[@]}" ;;
    esac
  else
    audit_emit UNKNOWN "$domain" 'invalid RDAP expiration event' "${statuses[@]}"
  fi
}
