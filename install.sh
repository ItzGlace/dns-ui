#!/usr/bin/env bash
# DNS-UI installer and updater, pacman style. It takes no options: run it as root and answer
# the questions.
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/Sir-MmD/dns-ui/main/install.sh)
#
# It installs a GitHub release, or a binary file you name (for example one from build.sh).
# When DNS-UI is already installed it updates it and keeps all its data.
set -euo pipefail
export LC_ALL=C

REPO=Sir-MmD/dns-ui
BIN=/usr/local/bin/dns-ui
DIR=/etc/dns-ui

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  BOLD=$'\e[1m' BLUE=$'\e[1;34m' RED=$'\e[1;31m' YELLOW=$'\e[1;33m' OFF=$'\e[0m'
else
  BOLD='' BLUE='' RED='' YELLOW='' OFF=''
fi
COLS=$(tput cols 2>/dev/null || echo 80)
[[ $COLS =~ ^[0-9]+$ ]] || COLS=80

msg() { printf '%s::%s %s%s%s\n' "$BLUE" "$OFF" "$BOLD" "$*" "$OFF"; }
warn() { printf '%swarning:%s %s\n' "$YELLOW" "$OFF" "$*" >&2; }
error() { printf '%serror:%s %s\n' "$RED" "$OFF" "$*" >&2; }
die() { error "$*"; exit 1; }
label() { printf '%s%-12s%s %s\n' "$BOLD" "$1" "$OFF" "$2"; }

# answers come from the terminal (fd 3), also when the script itself arrives on stdin
# (curl | bash)
if ! { : </dev/tty; } 2>/dev/null; then die "install.sh asks questions: run it in a terminal"; fi
exec 3</dev/tty

# ask PROMPT [secret]: reads one answer into REPLY; Ctrl-D cancels
ask() {
  printf '%s' "$1"
  if [ -n "${2:-}" ]; then
    IFS= read -rs -u 3 REPLY || { echo; die "cancelled"; }
    echo
  else
    read -r -u 3 REPLY || { echo; die "cancelled"; }
  fi
}

now() { printf '%s' "${EPOCHREALTIME:-$(date +%s.%N)}"; } # EPOCHREALTIME needs bash 5

# ask_yn PROMPT: a [Y/n] question
ask_yn() {
  ask "$BLUE::$OFF $BOLD$1 [Y/n]$OFF "
  case $REPLY in '' | [Yy] | [Yy][Ee][Ss]) return 0 ;; *) return 1 ;; esac
}

human() {
  awk -v b="$1" 'BEGIN { split("B KiB MiB GiB", u, " "); i = 1
    while (b >= 1024 && i < 4) { b /= 1024; i++ }
    printf (i == 1 ? "%d %s" : "%.1f %s"), b, u[i] }'
}

fsize() { if [ -f "$1" ]; then stat -c %s "$1"; else echo 0; fi; }

TMP=''
CURL_PID=''
cleanup() {
  if [ -n "$CURL_PID" ]; then kill "$CURL_PID" 2>/dev/null || true; fi
  if [ -n "$TMP" ]; then rm -rf "$TMP"; fi
}
trap cleanup EXIT
trap 'echo; error "interrupted"; exit 130' INT TERM

# quiet WHAT COMMAND...: runs a command and shows its output only when it fails
quiet() {
  local what=$1
  shift
  if ! "$@" >"$TMP/log" 2>&1; then
    error "$what failed:"
    cat "$TMP/log" >&2
    exit 1
  fi
}

pkg_install() {
  if command -v apt-get >/dev/null 2>&1; then
    quiet "apt-get update" apt-get update -qq
    quiet "apt-get install" env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  elif command -v dnf >/dev/null 2>&1; then
    quiet "dnf install" dnf install -y -q "$@"
  elif command -v yum >/dev/null 2>&1; then
    quiet "yum install" yum install -y -q "$@"
  else
    die "install $* yourself, then run this again"
  fi
}

# remote_size URL: the size of a download in bytes (0 when unknown)
remote_size() {
  local n
  n=$(curl -fsSLI -m 15 "$1" 2>/dev/null | tr -d '\r' |
    awk 'tolower($1) == "content-length:" { n = $2 } END { print n + 0 }') || n=0
  echo "${n:-0}"
}

# progress NAME DONE TOTAL START [end]: one pacman style download line
progress() {
  awk -v name="$1" -v got="$2" -v total="$3" -v t0="$4" -v t1="$(now)" -v end="${5:-}" \
    -v cols="$COLS" '
    function human(b, i) { i = 1; while (b >= 1024 && i < 4) { b /= 1024; i++ }
      return sprintf("%.1f %s", b, u[i]) }
    BEGIN {
      split("B KiB MiB GiB", u, " ")
      el = t1 - t0; rate = el > 0.1 ? got / el : 0
      if (end) { pct = 100; secs = el }
      else {
        pct = total > 0 ? int(got * 100 / total) : 0
        secs = (rate > 0 && total > got) ? (total - got) / rate : 0
      }
      if (pct > 100) pct = 100
      if (cols < 60) {
        w = cols - 7; if (w < 4) w = 4
        printf " %-" w "s %3d%%", substr(name, 1, w), pct
        exit
      }
      namew = int(cols * 6 / 10) - 31; if (namew < 8) namew = 8
      info = sprintf(" %-" namew "s %10s %12s %02d:%02d", substr(name, 1, namew), human(got),
        human(rate) "/s", int(secs / 60), int(secs) % 60)
      barw = cols - 1 - length(info) - 8; if (barw < 5) barw = 5
      fill = int(barw * pct / 100); bar = ""
      for (i = 0; i < barw; i++) bar = bar (i < fill ? "#" : "-")
      printf "%s [%s] %3d%%", info, bar, pct
    }'
}

# download URL FILE NAME TOTAL: downloads with a progress line
download() {
  local url=$1 out=$2 name=$3 total=$4 start
  start=$(now)
  curl -fsSL -o "$out" "$url" &
  CURL_PID=$!
  if [ -t 1 ]; then
    while kill -0 "$CURL_PID" 2>/dev/null; do
      printf '\r'
      progress "$name" "$(fsize "$out")" "$total" "$start"
      sleep 0.2
    done
  fi
  if ! wait "$CURL_PID"; then
    CURL_PID=''
    if [ -t 1 ]; then echo; fi
    return 1
  fi
  CURL_PID=''
  if [ -t 1 ]; then printf '\r'; fi
  progress "$name" "$(fsize "$out")" "$total" "$start" end
  echo
}

# (no `tr </dev/urandom | head`: tr dies of SIGPIPE and pipefail stops the script)
rand() {
  local s
  s=$(head -c 4096 /dev/urandom | tr -dc 'a-km-zA-HJ-NP-Z2-9')
  printf '%s' "${s:0:$1}"
}
port_busy() { command -v ss >/dev/null 2>&1 && ss -ltnH "( sport = :$1 )" 2>/dev/null | grep -q .; }
free_port() {
  local p
  for _ in $(seq 1 50); do
    p=$(((RANDOM % 40000) + 10000))
    port_busy "$p" || { echo "$p"; return; }
  done
  echo 2053
}

# --- checks --------------------------------------------------------------------------------

[ "$(id -u)" = 0 ] || die "run this as root"
[ -d /run/systemd/system ] || die "DNS-UI needs systemd"
case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) die "unsupported CPU: $(uname -m) (DNS-UI runs on amd64 and arm64)" ;;
esac
# work files sit next to where the binary goes: /tmp may be mounted noexec
mkdir -p /usr/local/bin
TMP=$(mktemp -d /usr/local/bin/.dns-ui-install.XXXXXX)
if ! command -v curl >/dev/null 2>&1; then
  msg "Installing curl..."
  pkg_install curl
fi

# an existing install is updated and keeps its data
OLD='' ROLE=''
if [ -f "$DIR/dns-ui.db" ] || [ -f "$DIR/node/node.json" ]; then
  ROLE=panel
  if [ -f "$DIR/node/node.json" ]; then ROLE=node; fi
  OLD=$("$BIN" version 2>/dev/null | awk '{ print $2 }') || true
  OLD=${OLD:-unknown}
fi

# --- questions -----------------------------------------------------------------------------

# VERSION and SIZE for a release, or FILE for a local binary (copied to $TMP/dns-ui)
VERSION='' SIZE=0 FILE=''
ask_source() {
  local latest def='' a
  latest=$(curl -fsI -m 15 "https://github.com/$REPO/releases/latest" 2>/dev/null | tr -d '\r' |
    sed -n 's#^[Ll]ocation: .*/tag/##p') || true
  if [ -n "$latest" ]; then
    def=$latest
  elif [ -f "./dns-ui-linux-$ARCH" ]; then
    def=./dns-ui-linux-$ARCH
  fi
  if [ -n "$OLD" ]; then msg "DNS-UI $OLD is installed ($ROLE), its data is kept"; fi
  msg "Version to install (latest release: ${latest:-none})"
  while :; do
    ask "Enter a version or the path of a binary${def:+ (default=$def)}: "
    a=${REPLY:-$def}
    if [ -z "$a" ]; then
      error "there is no release yet: enter the path of a dns-ui-linux-$ARCH file"
      continue
    fi
    if [[ $a == */* ]] || [ -f "$a" ]; then
      if [ ! -f "$a" ]; then error "no such file: $a"; continue; fi
      # the ELF machine field, since qemu can make a binary for another CPU run here
      case $(od -An -tx1 -j18 -N2 "$a" 2>/dev/null | tr -d ' \n') in
        3e00) [ "$ARCH" = amd64 ] || { error "$a is for amd64, this server is $ARCH"; continue; } ;;
        b700) [ "$ARCH" = arm64 ] || { error "$a is for arm64, this server is $ARCH"; continue; } ;;
        *) error "$a is not a DNS-UI binary for this server ($ARCH)"; continue ;;
      esac
      cp "$a" "$TMP/dns-ui" && chmod 755 "$TMP/dns-ui"
      VERSION=$("$TMP/dns-ui" version 2>/dev/null | awk '{ print $2 }') || VERSION=''
      if [ -z "$VERSION" ]; then error "$a is not a DNS-UI binary for this server ($ARCH)"; continue; fi
      FILE=$(realpath "$a")
      return
    fi
    [[ $a == v* ]] || a=v$a
    if ! [[ $a =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
      error "invalid version: $REPLY (write it like 1.2.3 or v1.2.3)"
      continue
    fi
    SIZE=$(remote_size "https://github.com/$REPO/releases/download/$a/dns-ui-linux-$ARCH")
    if [ "$SIZE" = 0 ]; then error "release $a has no dns-ui-linux-$ARCH"; continue; fi
    VERSION=$a
    return
  done
}

# USER_NAME, PASS, PORT and WPATH for a new install
MODE=random USER_NAME='' PASS='' PORT='' WPATH=''
ask_signin() {
  local def
  echo
  msg "Sign-in and panel address"
  printf '   1) random username, password, port and path\n   2) enter them myself\n\n'
  while :; do
    ask "Enter a number (default=1): "
    case ${REPLY:-1} in
      1) MODE=random; break ;;
      2) MODE=manual; break ;;
      *) error "invalid value: $REPLY" ;;
    esac
  done
  def=$(free_port)
  if [ "$MODE" = random ]; then
    USER_NAME=$(rand 10) PASS=$(rand 16) PORT=$def WPATH=/$(rand 12)/
    return
  fi
  echo
  while :; do
    ask "Enter a username: "
    USER_NAME=$REPLY
    [[ $USER_NAME =~ ^[^[:space:]]+$ ]] && break
    error "the username cannot be empty or have spaces"
  done
  while :; do
    ask "Enter a password (8 characters or more): " secret
    PASS=$REPLY
    if [ "$(printf '%s' "$PASS" | LC_ALL=C.UTF-8 wc -m 2>/dev/null || echo ${#PASS})" -lt 8 ]; then
      error "the password is too short"
      continue
    fi
    if [ ${#PASS} -gt 72 ]; then error "the password is too long (72 bytes at most)"; continue; fi
    ask "Enter the password again: " secret
    [ "$REPLY" = "$PASS" ] && break
    error "the passwords do not match"
  done
  while :; do
    ask "Enter the panel port (default=$def): "
    PORT=${REPLY:-$def}
    if ! [[ $PORT =~ ^[0-9]{1,5}$ ]] || ((10#$PORT < 1 || 10#$PORT > 65535)); then
      error "invalid port: $PORT"
      continue
    fi
    PORT=$((10#$PORT))
    if port_busy "$PORT"; then error "port $PORT is in use"; continue; fi
    break
  done
  while :; do
    ask "Enter the panel path, like /secret/ (default=random): "
    WPATH=${REPLY:-/$(rand 12)/}
    [[ $WPATH == /* ]] || WPATH=/$WPATH
    [[ $WPATH == */ ]] || WPATH=$WPATH/
    [[ $WPATH =~ ^/[A-Za-z0-9._~/-]*$ ]] && break
    error "use letters, digits and . _ ~ - / only"
  done
}

confirm() {
  echo
  printf '%sPackages (1)%s dns-ui-%s\n\n' "$BOLD" "$OFF" "$VERSION"
  if [ -n "$OLD" ]; then label "Installed:" "$OLD ($ROLE)"; fi
  if [ -n "$FILE" ]; then
    label "Source:" "$FILE"
  else
    label "Source:" "github.com/$REPO release $VERSION ($ARCH)"
    label "Download:" "$(human "$SIZE")"
  fi
  label "Install to:" "$BIN (data in $DIR)"
  if [ -z "$OLD" ]; then
    if [ "$MODE" = random ]; then
      label "Sign-in:" "random, shown when the install ends"
    else
      label "Sign-in:" "username $USER_NAME"
    fi
    label "Panel:" "port $PORT, path $WPATH"
  fi
  if [ "$OLD" = "$VERSION" ]; then
    echo
    warn "dns-ui $VERSION is up to date, reinstalling"
  fi
  echo
  if [ -n "$OLD" ]; then
    ask_yn "Proceed with update?" || exit 0
  else
    ask_yn "Proceed with installation?" || exit 0
  fi
}

ask_source
if [ -z "$OLD" ]; then ask_signin; fi
confirm

# --- install -------------------------------------------------------------------------------

if ! command -v nft >/dev/null 2>&1; then
  msg "Installing nftables (needed for Layer 4)..."
  pkg_install nftables
fi

if [ -z "$FILE" ]; then
  base="https://github.com/$REPO/releases/download/$VERSION"
  msg "Retrieving DNS-UI $VERSION..."
  download "$base/dns-ui-linux-$ARCH" "$TMP/dns-ui" "dns-ui-linux-$ARCH" "$SIZE" ||
    die "failed to download dns-ui-linux-$ARCH"
  msg "Checking integrity..."
  if [ "$SIZE" != 0 ] && [ "$(fsize "$TMP/dns-ui")" != "$SIZE" ]; then
    die "dns-ui-linux-$ARCH: the download is incomplete"
  fi
  sums=$(curl -fsSL "$base/sha256sums.txt") || die "cannot download sha256sums.txt of release $VERSION"
  want=$(awk -v f="dns-ui-linux-$ARCH" '$2 == f || $2 == "*" f { print $1 }' <<<"$sums")
  got=$(sha256sum "$TMP/dns-ui" | cut -d' ' -f1)
  [ -n "$want" ] || die "sha256sums.txt has no line for dns-ui-linux-$ARCH"
  [ "$want" = "$got" ] || die "dns-ui-linux-$ARCH: checksum mismatch, the download is broken"
  chmod 755 "$TMP/dns-ui"
  "$TMP/dns-ui" version >/dev/null 2>&1 || die "the downloaded binary does not run on this server"
fi

n=2
[ -n "$OLD" ] || n=3
msg "Installing DNS-UI $VERSION..."
echo "(1/$n) Copying the binary to $BIN..."
systemctl stop dns-ui >/dev/null 2>&1 || true
install -m 755 "$TMP/dns-ui" "$BIN"
mkdir -p "$DIR"
chmod 700 "$DIR"
echo "(2/$n) Writing the systemd service..."
cat >/etc/systemd/system/dns-ui.service <<'UNIT'
[Unit]
Description=DNS-UI
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/dns-ui run
Restart=always
RestartSec=2
SuccessExitStatus=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
if [ -z "$OLD" ]; then
  echo "(3/$n) Saving the sign-in and panel address..."
  # the password goes in the environment, which ps does not show to other users
  DNS_UI_PASSWORD=$PASS quiet "saving the sign-in" "$BIN" setting --username "$USER_NAME" \
    --port "$PORT" --path "$WPATH"
fi

# signin shows what a new install needs; it is shown even when the first start fails, since
# running the installer again only updates
signin() {
  local uri
  uri=$("$BIN" uri 2>/dev/null) || uri="http://<server IP>:$PORT$WPATH"
  echo
  label "Panel:" "$uri"
  label "Username:" "$USER_NAME"
  label "Password:" "$PASS"
  echo
  echo "Save these now: the password is not shown again. Run dns-ui for the menu."
}

msg "Starting DNS-UI..."
systemctl enable dns-ui >/dev/null 2>&1
systemctl restart dns-ui
sleep 2
if ! systemctl is-active --quiet dns-ui; then
  error "DNS-UI did not start. Its last log lines:"
  journalctl -u dns-ui -n 15 --no-pager >&2 || true
  if command -v ss >/dev/null 2>&1 && ss -lunH 2>/dev/null | awk '{ print $4 }' | grep -Eq '(^|:)53$'; then
    warn "something else uses port 53: stop it so DNS-UI can answer DNS"
  fi
  if [ -z "$OLD" ]; then
    echo
    msg "The sign-in was saved: use it once DNS-UI runs"
    signin
  fi
  exit 1
fi

if [ -n "$OLD" ]; then
  msg "DNS-UI is updated to $("$BIN" version | awk '{ print $2 }')"
  exit 0
fi

msg "DNS-UI $VERSION is installed"
signin
echo "Set a domain and a certificate in Settings > SSL, then use https."
