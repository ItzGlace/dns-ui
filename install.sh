#!/usr/bin/env bash
# DNS-UI installer and updater.
#
#   bash <(curl -Ls https://raw.githubusercontent.com/Sir-MmD/dns-ui/main/install.sh)
#
# Options:
#   --binary PATH     install this local binary instead of downloading a release
#   --version vX.Y.Z  install a given release (default: the newest)
#   --random          no questions: random username, password, port and path
set -euo pipefail

REPO=Sir-MmD/dns-ui
BIN=/usr/local/bin/dns-ui
DIR=/etc/dns-ui
LOCAL_BIN=""; VERSION=""; RANDOM_ALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --binary) LOCAL_BIN="$2"; shift 2;;
    --version) VERSION="$2"; shift 2;;
    --random) RANDOM_ALL=1; shift;;
    *) echo "Unknown option: $1"; exit 2;;
  esac
done

red() { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
bold() { printf '\033[1m%s\033[0m\n' "$*"; }

[ "$(id -u)" = 0 ] || { red "Run as root."; exit 1; }
[ -d /run/systemd/system ] || { red "DNS-UI needs systemd."; exit 1; }
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64;;
  aarch64|arm64) ARCH=arm64;;
  *) red "Unsupported CPU: $(uname -m) (amd64 and arm64 only)"; exit 1;;
esac

# packages: curl for downloads, nftables for Layer 4
need=""
command -v curl >/dev/null 2>&1 || need="$need curl"
command -v nft >/dev/null 2>&1 || need="$need nftables"
if [ -n "$need" ]; then
  echo "Installing:$need"
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $need >/dev/null
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q $need
  elif command -v yum >/dev/null 2>&1; then yum install -y -q $need
  else red "Install$need yourself, then run this again."; exit 1; fi
fi

# the binary
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
if [ -n "$LOCAL_BIN" ]; then
  cp "$LOCAL_BIN" "$tmp"
else
  if [ -z "$VERSION" ]; then
    VERSION=$(curl -fsSI "https://github.com/$REPO/releases/latest" | tr -d '\r' | sed -n 's#^[Ll]ocation: .*/tag/##p')
    [ -n "$VERSION" ] || { red "Cannot find the latest release of $REPO."; exit 1; }
  fi
  echo "Downloading DNS-UI $VERSION ($ARCH)..."
  base="https://github.com/$REPO/releases/download/$VERSION"
  curl -fsSL -o "$tmp" "$base/dns-ui-linux-$ARCH"
  if sums=$(curl -fsSL "$base/sha256sums.txt" 2>/dev/null); then
    want=$(echo "$sums" | grep " dns-ui-linux-$ARCH\$" | cut -d' ' -f1)
    got=$(sha256sum "$tmp" | cut -d' ' -f1)
    [ -z "$want" ] || [ "$want" = "$got" ] || { red "Checksum mismatch, stopping."; exit 1; }
  fi
fi
chmod +x "$tmp"
"$tmp" version >/dev/null || { red "The binary does not run on this server."; exit 1; }

upgrade=0
[ -f "$DIR/dns-ui.db" ] || [ -f "$DIR/node/node.json" ] && upgrade=1
systemctl stop dns-ui >/dev/null 2>&1 || true
install -m 755 "$tmp" "$BIN"
mkdir -p "$DIR" && chmod 700 "$DIR"

cat > /etc/systemd/system/dns-ui.service <<'UNIT'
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

if [ "$upgrade" = 1 ]; then
  systemctl enable --now dns-ui >/dev/null 2>&1
  systemctl restart dns-ui
  green "Updated to $("$BIN" version)."
  exit 0
fi

# (no `tr </dev/urandom | head`: tr dies of SIGPIPE and pipefail stops the script)
rand() { local s; s=$(head -c 4096 /dev/urandom | LC_ALL=C tr -dc 'a-km-zA-HJ-NP-Z2-9'); printf '%s' "${s:0:$1}"; }
free_port() {
  local p
  for _ in $(seq 1 50); do
    p=$(( (RANDOM % 40000) + 10000 ))
    ss -ltn "( sport = :$p )" 2>/dev/null | grep -q LISTEN || { echo "$p"; return; }
  done
  echo 2053
}

mode=1
if [ "$RANDOM_ALL" = 0 ]; then
  echo
  bold "Sign-in and panel address"
  echo "  1) Random username, password, port and path (recommended)"
  echo "  2) Enter them myself"
  read -rp "Choose [1]: " mode </dev/tty || mode=1
  mode=${mode:-1}
fi

if [ "$mode" = 2 ]; then
  while :; do read -rp "Username: " USER_NAME </dev/tty; [ -n "$USER_NAME" ] && break; done
  while :; do
    read -rsp "Password (8 characters or more): " PASS </dev/tty; echo
    [ ${#PASS} -ge 8 ] || { red "Too short."; continue; }
    read -rsp "Password again: " PASS2 </dev/tty; echo
    [ "$PASS" = "$PASS2" ] && break || red "They do not match."
  done
  read -rp "Panel port [$(free_port)]: " PORT </dev/tty; PORT=${PORT:-$(free_port)}
  read -rp "Panel path, like /secret/ [random]: " WPATH </dev/tty
  [ -n "$WPATH" ] || WPATH="/$(rand 12)/"
else
  USER_NAME=$(rand 10); PASS=$(rand 16); PORT=$(free_port); WPATH="/$(rand 12)/"
fi
case "$WPATH" in /*) ;; *) WPATH="/$WPATH";; esac
case "$WPATH" in */) ;; *) WPATH="$WPATH/";; esac

"$BIN" setting --username "$USER_NAME" --password "$PASS" --port "$PORT" --path "$WPATH" >/dev/null
systemctl enable --now dns-ui >/dev/null 2>&1
sleep 2

IP=$(curl -fs4 -m 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
echo
green "DNS-UI is installed."
echo
echo "  Panel:     http://$IP:$PORT$WPATH"
echo "  Username:  $USER_NAME"
echo "  Password:  $PASS"
echo
echo "Save these now; the password is not shown again. Run dns-ui for the menu."
echo "Set a domain and a certificate in Settings > SSL, then use https."
if ss -lun 2>/dev/null | awk '{print $4}' | grep -Eq '(^|:)53$' && ! systemctl is-active --quiet dns-ui; then
  red "Something else uses port 53. Stop it so DNS-UI can answer DNS."
fi
