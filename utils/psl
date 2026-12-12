psl_compile() {
  local workspace raw output rules ascii encoding count
  workspace=$1 raw=$2 output=$3
  rules=$workspace/psl-rules
  ascii=$workspace/psl-ascii
  LC_ALL=C awk '
    { sub(/\r$/, "") }
    $0 == "// ===BEGIN ICANN DOMAINS===" { started = 1; next }
    $0 == "// ===END ICANN DOMAINS===" && started { complete = 1; exit }
    started && NF && $1 !~ /^\/\// { print $1 }
    END { if (!complete) exit 1 }
  ' "$raw" > "$rules" || return 1
  [[ -s $rules ]] || return 1
  encoding=C.UTF-8
  if [[ $(LC_ALL=$encoding locale charmap 2>/dev/null) != UTF-8 ]]; then
    encoding=en_US.UTF-8
  fi
  LC_ALL=$encoding idn2 --quiet < "$rules" > "$ascii" 2>/dev/null || return 1
  count=$(wc -l < "$rules")
  {
    printf '%s\n' '// Public Suffix List ICANN rules, converted to IDNA ASCII.' \
      '// Source: https://publicsuffix.org/list/public_suffix_list.dat' \
      '// Licensed under MPL 2.0: https://mozilla.org/MPL/2.0/'
    LC_ALL=C awk '/^\/\/ (VERSION|COMMIT):/ { print }' "$raw" || return 1
    LC_ALL=C awk -v count="$count" '
      {
        rule = tolower($0)
        domain = rule
        sub(/^(\*\.|!)/, "", domain)
        length_in_labels = split(domain, labels, ".")
        if (!length_in_labels || length(domain) > 253) exit 1
        for (i = 1; i <= length_in_labels; i++)
          if (length(labels[i]) > 63 || labels[i] !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/) exit 1
        print rule
      }
      END { if (NR != count) exit 1 }
    ' "$ascii"
  } > "$output"
}

psl_refresh() {
  local workspace destination raw temporary
  workspace=$1 destination=$2
  raw=$workspace/psl-download
  curl -q --fail --silent --show-error --proto '=https' --proto-redir '=https' \
    --location --max-redirs 3 --max-time 3 --max-filesize 2097152 --output "$raw" \
    -- 'https://publicsuffix.org/list/public_suffix_list.dat' 2>"$workspace/psl-stderr" || return 1
  temporary=$(mktemp "${destination%/*}/.public-suffix.XXXXXXXX") || return 1
  if psl_compile "$workspace" "$raw" "$temporary" && mv -f -- "$temporary" "$destination"; then
    return 0
  fi
  rm -f -- "$temporary"
  return 1
}

psl_get() {
  local workspace directory now day marker previous attempt path waited=0 old old_day
  local epoch_pattern='^[1-9][0-9]{0,11}$'
  workspace=$1 directory=$2 now=$3
  [[ -n $directory ]] && mkdir -p -- "$directory" 2>/dev/null || return 1
  path=$directory/public-suffix-icann.dat
  day=$((now / 86400))
  marker=$directory/.psl-refresh-$day
  previous=$directory/.psl-refresh-$((day - 1))
  attempt=0
  if [[ -f $previous ]]; then IFS= read -r attempt < "$previous" || attempt=0; fi
  if [[ ! $attempt =~ $epoch_pattern ]]; then attempt=0; fi
  if (( attempt == 0 || now - attempt >= 86400 )) &&
    (set -o noclobber; printf '%s\n' "$now" > "$marker") 2>/dev/null; then
    psl_refresh "$workspace" "$path" || :
    printf '%s\n' 'done' >> "$marker" || :
    for old in "$directory"/.psl-refresh-*; do
      old_day=${old##*-}
      if [[ -f $old && $old_day =~ $epoch_pattern ]] && (( old_day < day - 1 )); then
        rm -f -- "$old"
      fi
    done
  else
    while [[ ! -s $path && -f $marker ]] && (( waited < 3 )) && ! grep -qx 'done' "$marker"; do
      sleep 1
      waited=$((waited + 1))
    done
  fi
  [[ -s $path ]] || return 1
  printf '%s\n' "$path"
}
