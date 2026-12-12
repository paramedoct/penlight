domains_config_root() {
  if [[ -n ${PENLIGHT_HOME:-} ]]; then
    printf '%s\n' "$PENLIGHT_HOME"
  elif [[ -n ${XDG_CONFIG_HOME:-} ]]; then
    printf '%s\n' "$XDG_CONFIG_HOME/penlight"
  elif [[ -n ${HOME:-} ]]; then
    printf '%s\n' "$HOME/.config/penlight"
  else
    return 1
  fi
}

domains_read() {
  local root=$1 file=$1/domains
  if [[ -f $file ]]; then
    LC_ALL=C sort -u -- "$file" || return 2
    return
  fi
  if [[ ! -e $file && ! -L $file ]]; then
    while [[ ! -e $root && ! -L $root && $root != . && $root != / ]]; do
      case $root in
        */*) root=${root%/*}; root=${root:-/} ;;
        *) root=. ;;
      esac
    done
    if [[ -d $root && -x $root ]]; then return 0; fi
  fi
  printf 'Cannot read audit list: %s\n' "$file" >&2
  return 2
}

domains_list() {
  local root
  if ! root=$(domains_config_root); then
    printf 'Penlight configuration directory is unavailable.\n' >&2
    return 2
  fi
  domains_read "$root"
}

domains_update() (
  local operation=$1 name=$2 line=$'\n'$2$'\n' root file records temporary=''
  if ! root=$(domains_config_root); then
    printf 'Penlight configuration directory is unavailable.\n' >&2
    return 2
  fi
  umask 077
  if [[ $operation == attach ]]; then
    mkdir -p -- "$root" || return 2
  elif [[ ! -d $root ]]; then
    domains_read "$root" >/dev/null
    return
  fi
  # Lock the directory so replacing the list keeps the lock on the same inode.
  exec 9< "$root" || return 2
  flock -x 9 || return 2
  file=$root/domains
  records=$(domains_read "$root") || return 2
  case $operation in
    attach)
      if [[ $'\n'$records$'\n' == *"$line"* ]]; then return 0; fi
      records=${records:+$records$'\n'}$name
      ;;
    detach)
      if [[ $'\n'$records$'\n' != *"$line"* ]]; then return 0; fi
      records=$(awk -v name="$name" '$0 != name' <<< "$records") || return 2
      ;;
  esac
  trap 'if [[ -n $temporary ]]; then rm -f -- "$temporary"; fi' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  temporary=$(mktemp "$root/.domains.XXXXXXXX") || return 2
  if [[ -n $records ]]; then
    LC_ALL=C sort -u <<< "$records" > "$temporary" || return 2
  fi
  mv -T -- "$temporary" "$file" || return 2
  temporary=''
)

domains_edit() {
  local name
  if ! command -v idn2 >/dev/null 2>&1; then
    printf 'Required command missing: idn2\n' >&2
    return 2
  fi
  if ! name=$(domain_normalize "$2"); then
    printf 'Invalid domain name.\n' >&2
    return 2
  fi
  domains_update "$1" "$name"
}
