#!/usr/bin/env bash
set -euo pipefail

apt_command=(apt)
if (( EUID != 0 )); then
  apt_command=(sudo apt)
fi
"${apt_command[@]}" update
"${apt_command[@]}" install bind9-dnsutils ca-certificates curl idn2 jq
