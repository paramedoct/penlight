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
