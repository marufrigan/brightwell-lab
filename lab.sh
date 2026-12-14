#!/usr/bin/env bash
# Brightwell Lab - start, stop and check the lab "mini internet" on this Kali machine.
# Usage: sudo ./lab.sh start | sudo ./lab.sh stop | ./lab.sh status
#        sudo ./lab.sh active   (Chapter 14 onwards: Brightwell when the active testing window opens)
#        sudo ./lab.sh passive  (back to the passive weeks, Chapters 2 to 13)
set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")" && pwd)"
STATE=/var/lib/brightwell-lab
IFACE=brightwell
RESOLVER=192.0.2.53
NOMINET=192.0.2.43
RIPE=192.0.2.44
HTTPS=192.0.2.80
CLOUD=192.0.2.90
MAIL=192.0.2.25
NS1=203.0.113.53
NS2=203.0.113.54
# Every lab address. All come from ranges reserved for documentation, so none is a real host.
ADDRS=(192.0.2.53 192.0.2.43 192.0.2.44 192.0.2.80 192.0.2.90 192.0.2.25
       203.0.113.10 203.0.113.24 203.0.113.53 203.0.113.54
       198.51.100.10 198.51.100.20 198.51.100.21 198.51.100.22 198.51.100.25 198.51.100.30
       198.51.100.65 198.51.100.66 198.51.100.67 198.51.100.69 198.51.100.70)
ACTIVE_JSON="$LAB_DIR/lab/data/active.json"
NFT_TABLE=brightwell_lab
CA_NAME=brightwell-lab-ca
WHOIS_CONF=/etc/whois.conf

say()  { printf '[+] %s\n' "$*"; }
fail() { printf '[!] %s\n' "$*" >&2; exit 1; }
need_root() { [ "$(id -u)" -eq 0 ] || fail "Run this with sudo: sudo ./lab.sh $1"; }

check_deps() {
  local missing=()
  for c in python3 openssl ip update-ca-certificates; do command -v "$c" >/dev/null || missing+=("$c"); done
  python3 -c 'import dnslib' 2>/dev/null || missing+=("python3-dnslib")
  [ ${#missing[@]} -eq 0 ] || fail "Missing: ${missing[*]}. Install with: sudo apt install -y python3-dnslib"
}

add_addresses() {
  if ip link add "$IFACE" type dummy 2>/dev/null; then
    ip link set "$IFACE" up
    echo "$IFACE" > "$STATE/iface"
  else
    echo lo > "$STATE/iface"        # fallback where dummy interfaces are not available
  fi
  local dev; dev=$(cat "$STATE/iface")
  for a in "${ADDRS[@]}"; do ip addr add "$a/32" dev "$dev" 2>/dev/null || true; done
}

remove_addresses() {
  local dev; dev=$(cat "$STATE/iface" 2>/dev/null || echo "$IFACE")
  if [ "$dev" = "$IFACE" ]; then
    ip link del "$IFACE" 2>/dev/null || true
  else
    for a in "${ADDRS[@]}"; do ip addr del "$a/32" dev lo 2>/dev/null || true; done
  fi
}

make_certs() {
  local d="$STATE/certs"
  mkdir -p "$d"
  # Python 3.13 and later check certificates strictly (theHarvester in Chapter 9 fails otherwise):
  # the CA needs a key usage extension. Older labs made the CA without one, so start again.
  if [ -f "$d/ca.crt" ] && ! openssl x509 -in "$d/ca.crt" -noout -text 2>/dev/null | grep -q 'Certificate Sign'; then
    rm -f "$d"/*.crt "$d"/*.key "$d"/*.csr "$d"/*.ext "$d"/*.srl
  fi
  if [ ! -f "$d/ca.crt" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=Brightwell Lab Root CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -addext "subjectKeyIdentifier=hash" -keyout "$d/ca.key" -out "$d/ca.crt" >/dev/null 2>&1
  fi
  # Re-issue the server certificate if it predates a stand-in (the passive DNS services were added
  # for Chapter 6, the search engine and the Wayback Machine for Chapter 7, Hunter for Chapter 9, codehub for Chapter 11).
  if [ -f "$d/server.crt" ] && ! openssl x509 -in "$d/server.crt" -noout -text 2>/dev/null | grep -q 'DNS:api.codehub.example'; then
    rm -f "$d/server.crt" "$d/server.key" "$d/server.csr"
  fi
  if [ ! -f "$d/server.crt" ]; then
    openssl req -newkey rsa:2048 -nodes -subj "/CN=rdap.nominet.uk" \
      -keyout "$d/server.key" -out "$d/server.csr" >/dev/null 2>&1
    printf 'subjectAltName=DNS:rdap.nominet.uk,DNS:rdap.db.ripe.net,DNS:data.iana.org,DNS:crt.sh,%s\nauthorityKeyIdentifier=keyid,issuer\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' \
      'DNS:api.hackertarget.com,DNS:anubisdb.com,DNS:crt.name,DNS:recon.cloud,DNS:scanmalware.com,DNS:api.subdomain.center,DNS:certificatedetails.com,DNS:api.driftnet.io,DNS:leakix.net,DNS:www.reconeer.com,DNS:ctl.shodan.io,DNS:api.sub.md,DNS:search.example,DNS:web.archive.org,DNS:codeanswers.example,DNS:forum.firewall-users.example,DNS:api.hunter.io,DNS:codehub.example,DNS:api.codehub.example' > "$d/san.ext"
    openssl x509 -req -in "$d/server.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial \
      -days 825 -extfile "$d/san.ext" -out "$d/server.crt" >/dev/null 2>&1
  fi
  make_web_certs "$d"
  make_cloud_cert "$d"
  make_mail_cert "$d"
  cp "$d/ca.crt" "/usr/local/share/ca-certificates/$CA_NAME.crt"
  update-ca-certificates >/dev/null 2>&1
}

make_web_certs() {   # one certificate for each Brightwell website, signed by the lab CA
  local d="$1" ip names
  while read -r ip names; do
    [ -f "$d/web-$ip.crt" ] && continue
    openssl req -newkey rsa:2048 -nodes -subj "/CN=${names%%,*}" \
      -keyout "$d/web-$ip.key" -out "$d/web-$ip.csr" >/dev/null 2>&1
    printf 'subjectAltName=%s\nauthorityKeyIdentifier=keyid,issuer\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$(sed 's/[^,]*/DNS:&/g' <<< "$names")" > "$d/web-$ip.ext"
    openssl x509 -req -in "$d/web-$ip.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial \
      -days 825 -extfile "$d/web-$ip.ext" -out "$d/web-$ip.crt" >/dev/null 2>&1
  done < <(python3 -c 'import json, sys
for s in json.load(open(sys.argv[1]))["sites"]:
    if s.get("https"): print(s["ip"], ",".join(s["names"]))' "$LAB_DIR/lab/data/web.json")
}

make_cloud_cert() {   # Chapter 12: one certificate for the cloud stand-ins on $CLOUD
  local d="$1"
  [ -f "$d/cloud.crt" ] && return 0
  openssl req -newkey rsa:2048 -nodes -subj "/CN=*.s3.amazonaws.com" \
    -keyout "$d/cloud.key" -out "$d/cloud.csr" >/dev/null 2>&1
  printf 'subjectAltName=%s\nauthorityKeyIdentifier=keyid,issuer\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' \
    'DNS:s3.amazonaws.com,DNS:*.s3.amazonaws.com,DNS:s3.eu-west-2.amazonaws.com,DNS:*.s3.eu-west-2.amazonaws.com,DNS:s3.us-east-1.amazonaws.com,DNS:*.s3.us-east-1.amazonaws.com,DNS:sts.amazonaws.com,DNS:sts.eu-west-2.amazonaws.com,DNS:sts.us-east-1.amazonaws.com,DNS:*.blob.core.windows.net,DNS:*.file.core.windows.net,DNS:*.queue.core.windows.net,DNS:*.table.core.windows.net,DNS:storage.googleapis.com,DNS:*.firebaseio.com,DNS:*.firebaseapp.com,DNS:*.appspot.com,DNS:*.cloudfunctions.net' > "$d/cloud.ext"
  openssl x509 -req -in "$d/cloud.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial \
    -days 825 -extfile "$d/cloud.ext" -out "$d/cloud.crt" >/dev/null 2>&1
}

make_mail_cert() {   # Chapter 13: the Microsoft 365 mail server stand-in on $MAIL (for STARTTLS)
  local d="$1"
  [ -f "$d/mail.crt" ] && return 0
  openssl req -newkey rsa:2048 -nodes -subj "/CN=mail.protection.outlook.com" \
    -keyout "$d/mail.key" -out "$d/mail.csr" >/dev/null 2>&1
  printf 'subjectAltName=%s\nauthorityKeyIdentifier=keyid,issuer\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' \
    'DNS:mail.protection.outlook.com,DNS:*.mail.protection.outlook.com' > "$d/mail.ext"
  openssl x509 -req -in "$d/mail.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial \
    -days 825 -extfile "$d/mail.ext" -out "$d/mail.crt" >/dev/null 2>&1
}

remove_certs() {
  rm -f "/usr/local/share/ca-certificates/$CA_NAME.crt"
  update-ca-certificates --fresh >/dev/null 2>&1 || true
}

set_resolver() {
  local up
  up=$(awk '/^nameserver/ {print $2; exit}' /etc/resolv.conf 2>/dev/null || true)
  [ "$up" = "$RESOLVER" ] && up=$(cat "$STATE/upstream" 2>/dev/null || true)
  echo "${up:-}" > "$STATE/upstream"
  rm -f "$STATE/resolv.link" "$STATE/resolv.conf.bak"
  if [ -L /etc/resolv.conf ]; then
    readlink /etc/resolv.conf > "$STATE/resolv.link"
    rm -f /etc/resolv.conf
  else
    cp /etc/resolv.conf "$STATE/resolv.conf.bak" 2>/dev/null || true
  fi
  # Write in place: inside containers /etc/resolv.conf is a mount point and cannot be replaced.
  printf '# Written by the Brightwell Lab. Restored by ./lab.sh stop\nnameserver %s\n' "$RESOLVER" > /etc/resolv.conf
}

restore_resolver() {
  if [ -f "$STATE/resolv.link" ]; then
    rm -f /etc/resolv.conf
    ln -s "$(cat "$STATE/resolv.link")" /etc/resolv.conf
    rm -f "$STATE/resolv.link"
  elif [ -f "$STATE/resolv.conf.bak" ]; then
    cat "$STATE/resolv.conf.bak" > /etc/resolv.conf
    rm -f "$STATE/resolv.conf.bak"
  fi
}

set_whois_conf() {
  touch "$WHOIS_CONF"
  sed -i '/# BEGIN brightwell-lab/,/# END brightwell-lab/d' "$WHOIS_CONF"
  cat >> "$WHOIS_CONF" <<'EOF'
# BEGIN brightwell-lab
# Send lab address ranges and AS numbers to the lab RIPE stand-in.
^198\.51\.100\.[0-9]+$ whois.ripe.net
^203\.0\.113\.[0-9]+$ whois.ripe.net
^192\.0\.2\.[0-9]+$ whois.ripe.net
^[Aa][Ss]64(49[6-9]|50[0-9]|51[01])$ whois.ripe.net
# END brightwell-lab
EOF
}

remove_whois_conf() {
  [ -f "$WHOIS_CONF" ] && sed -i '/# BEGIN brightwell-lab/,/# END brightwell-lab/d' "$WHOIS_CONF" || true
}

running() { [ -f "$STATE/labnet.pid" ] && [ -d "/proc/$(cat "$STATE/labnet.pid")" ]; }

start_labnet() {   # start the lab services; in the active phase, as on Monday 25 January 2027
  local extra=() wait=40
  if [ "$(cat "$STATE/phase" 2>/dev/null)" = active ]; then extra=(--active); wait=360; fi
  nohup python3 "$LAB_DIR/lab/labnet.py" --dns "$RESOLVER" "$NS1" "$NS2" \
    --nominet "$NOMINET" --ripe "$RIPE" --https "$HTTPS" \
    --cert "$STATE/certs/server.crt" --key "$STATE/certs/server.key" \
    --upstream "$(cat "$STATE/upstream")" --webcerts "$STATE/certs" \
    --cloud "$CLOUD" --cloudcert "$STATE/certs/cloud.crt" --cloudkey "$STATE/certs/cloud.key" \
    --mail "$MAIL" --mailcert "$STATE/certs/mail.crt" --mailkey "$STATE/certs/mail.key" \
    ${extra[@]+"${extra[@]}"} > "$STATE/labnet.log" 2>&1 &
  echo $! > "$STATE/labnet.pid"
  for _ in $(seq 1 "$wait"); do grep -q "labnet ready" "$STATE/labnet.log" 2>/dev/null && break; sleep 0.25; done
  running && grep -q "labnet ready" "$STATE/labnet.log" || fail "The lab services did not start. See $STATE/labnet.log"
}

stop_labnet() {
  if running; then
    local pid; pid=$(cat "$STATE/labnet.pid")
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 40); do [ -d "/proc/$pid" ] || break; sleep 0.25; done
  fi
  rm -f "$STATE/labnet.pid"
}

active_list() {   # active_list removed | rules: read lab/data/active.json
  python3 - "$ACTIVE_JSON" "$1" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
if sys.argv[2] == "removed":
    print(" ".join(a["removed"]))
else:
    fw = a["firewall"]
    print(", ".join(f"{ip} . {p}" for ip, ports in fw["open"].items() for p in ports))
    print(", ".join(fw["ranges"]))
PY
}

add_firewall() {   # drop everything sent to Brightwell's ranges except the open ports in active.json
  local rules allowed ranges
  rules=$(active_list rules); allowed=$(sed -n 1p <<< "$rules"); ranges=$(sed -n 2p <<< "$rules")
  nft delete table inet "$NFT_TABLE" 2>/dev/null || true
  nft -f - <<NFT
table inet $NFT_TABLE {
  chain input {
    type filter hook input priority -10; policy accept;
    ct state established,related accept
    ip daddr . tcp dport { $allowed } accept
    ip daddr { $ranges } drop
  }
}
NFT
}

remove_firewall() { if command -v nft >/dev/null; then nft delete table inet "$NFT_TABLE" 2>/dev/null || true; fi; }

start() {
  need_root start; check_deps
  running && { say "The lab is already running."; exit 0; }
  mkdir -p "$STATE"
  rm -f "$STATE/phase"
  say "Brightwell Lab: starting"
  add_addresses
  say "Network: ${#ADDRS[@]} lab addresses added to interface '$(cat "$STATE/iface")'"
  make_certs
  say "Lab certificate authority installed"
  set_resolver
  say "DNS resolver: $RESOLVER (other names forwarded to ${up_disp:-$(cat "$STATE/upstream")})"
  set_whois_conf
  start_labnet
  say "WHOIS stand-ins: whois.nic.uk, whois.ripe.net"
  say "RDAP stand-ins: rdap.nominet.uk, rdap.db.ripe.net, data.iana.org"
  say "Certificate search stand-in: crt.sh"
  say "Passive DNS stand-ins: api.hackertarget.com, anubisdb.com and 10 more"
  say "Search stand-ins: search.example (search engine), web.archive.org (Wayback Machine)"
  say "Code stand-in: codehub.example and api.codehub.example (in place of GitHub)"
  say "Cloud stand-ins: Amazon S3 and STS, Azure Storage, Google Cloud ($CLOUD)"
  say "Mail stand-in: Brightwell's Microsoft 365 mail server ($MAIL, port 25)"
  say "Brightwell web servers: $(sed -n 's/^web servers: //p' "$STATE/labnet.log")"
  say "Ready. Run 'sudo ./lab.sh stop' to remove everything."
}

active() {   # Chapter 14 onwards: Brightwell on Monday 25 January 2027
  need_root active; check_deps
  command -v nft >/dev/null || fail "Missing: nft. Install with: sudo apt install -y nftables"
  python3 -c 'import paramiko' 2>/dev/null || fail "Missing: python3-paramiko. Install with: sudo apt install -y python3-paramiko"
  running || start
  say "Brightwell Lab: switching to the active testing window (Monday 25 January 2027)"
  stop_labnet
  echo active > "$STATE/phase"
  local dev a; dev=$(cat "$STATE/iface")
  for a in $(active_list removed); do ip addr del "$a/32" dev "$dev" 2>/dev/null || true; done
  say "Old Exchange server (198.51.100.25) unplugged; Remote Desktop server (198.51.100.68) closed"
  add_firewall
  if [ "$dev" = "$IFACE" ]; then   # unused Brightwell addresses go nowhere, so they never answer
    ip route replace 198.51.100.0/27 dev "$IFACE"; ip route replace 198.51.100.64/28 dev "$IFACE"
  fi
  say "Firewall on: only Brightwell's published ports answer (nftables table '$NFT_TABLE')"
  say "Starting services (the first time takes up to a minute while lab keys are made)"
  start_labnet
  say "FortiGate VPNs on ports 443 and 10443, SSH on dev and git.dev"
  say "Ready for Nmap. Run 'sudo ./lab.sh passive' to go back to Chapters 2 to 13."
}

passive() {   # back to the passive weeks
  need_root passive
  running || { start; return; }
  say "Brightwell Lab: switching back to the passive weeks (Chapters 2 to 13)"
  stop_labnet
  rm -f "$STATE/phase"
  remove_firewall
  local dev a; dev=$(cat "$STATE/iface")
  if [ "$dev" = "$IFACE" ]; then ip route del 198.51.100.0/27 dev "$IFACE" 2>/dev/null || true; ip route del 198.51.100.64/28 dev "$IFACE" 2>/dev/null || true; fi
  for a in "${ADDRS[@]}"; do ip addr add "$a/32" dev "$dev" 2>/dev/null || true; done
  start_labnet
  say "Ready."
}

stop() {
  need_root stop
  say "Brightwell Lab: stopping"
  stop_labnet
  rm -f "$STATE/phase"
  remove_firewall
  restore_resolver; remove_whois_conf; remove_certs; remove_addresses
  say "Resolver, WHOIS settings, certificate and lab addresses removed."
}

status() {
  if running; then
    printf 'Brightwell Lab is running (pid %s)\n' "$(cat "$STATE/labnet.pid")"
    if [ "$(cat "$STATE/phase" 2>/dev/null)" = active ]; then
      printf '  %-10s %s\n' "Phase" "active testing window (Chapter 14 onwards)"
    else
      printf '  %-10s %s\n' "Phase" "passive weeks (Chapters 2 to 13)"
    fi
    printf '  %-10s %s (%s addresses)\n' "Interface" "$(cat "$STATE/iface")" "${#ADDRS[@]}"
    printf '  %-10s %s -> upstream %s\n' "Resolver" "$RESOLVER" "$(cat "$STATE/upstream")"
    for s in "DNS:$RESOLVER:53" "WHOIS:$NOMINET:43" "WHOIS:$RIPE:43" "HTTPS:$HTTPS:443" "CLOUD:$CLOUD:443" "SMTP:$MAIL:25" "WEB:198.51.100.20:443"; do
      IFS=: read -r name ip port <<< "$s"
      if (exec 3<>"/dev/tcp/$ip/$port") 2>/dev/null; then st=up; else st=DOWN; fi
      printf '  %-10s %-16s %s\n' "$name" "$ip:$port" "$st"
    done
  else
    echo "Brightwell Lab is not running. Start it with: sudo ./lab.sh start"
  fi
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  status) status ;;
  active) active ;;
  passive) passive ;;
  *) echo "Usage: sudo ./lab.sh start | stop | active | passive, or ./lab.sh status"; exit 1 ;;
esac
