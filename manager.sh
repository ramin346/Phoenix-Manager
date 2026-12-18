#!/bin/bash
set -eu
[[ $EUID == 0 ]] || { echo 'sudo phoenix'; exit 1; }
cd /etc/phoenix
umask 077
valid(){
 python3 - "$@" <<'PY'
import sys,ipaddress
mode,*args=sys.argv[1:]
if not args: sys.exit("Missing value")
for s in args:
 if mode=="endpoint":
  s,sep,p=s.rpartition(":")
  if not sep or not p.isdecimal() or not 1024<=int(p)<=65535:sys.exit("Invalid endpoint")
 if mode=="port":
  if not s.isdecimal() or not 1024<=int(s)<=65535 or str(int(s))!=s:sys.exit("Invalid port")
 else:ipaddress.IPv4Address(s)
PY
}
restart(){ systemctl enable phoenix; systemctl restart phoenix; sleep 1; systemctl status phoenix --no-pager -n 5; }
setup(){
 local role=$1 reuse=n p=18443
 if [[ -s peer.pem ]];then
  read -rp 'Keep existing peer certificate? [Y/n] ' reuse
  reuse=${reuse:-y}
 fi
 if [[ $role == exit || $reuse != n ]];then
  read -rp 'Service TCP ports [29985]: ' ports
  read -ra list <<< "${ports:-29985}";valid port "${list[@]}"
  ports="${list[*]}"
 fi
 if [[ $role == exit ]];then
  read -rp 'Tunnel TCP port [18443]: ' p
  p=${p:-18443};valid port "$p"
  if [[ " $ports " == *" $p "* ]];then echo 'Choose a different tunnel port';exit 1;fi
 elif [[ $reuse == n ]];then
  read -rp 'Exit IPv4 or IPv4:port [port 18443]: ' paths
  [[ $paths == *:* ]] || paths="$paths:18443"
  valid endpoint "$paths";p=${paths##*:}
 else
  read -rp 'Exit IPv4:port paths separated by spaces: ' paths
  read -ra list <<< "$paths";valid endpoint "${list[@]}"
 fi
 if [[ $role == entry ]];then
  read -rp 'Bind IPv4 [127.0.0.1 local only, 0.0.0.0 public]: ' bind
  bind=${bind:-127.0.0.1};valid ip "$bind"
 fi
 if [[ $reuse == n ]];then
  rm -f peer.tmp ports.tmp
  if [[ $role == exit ]];then
   echo "Open TCP $p from the entry IP. On entry run: phoenix 3"
   python3 /usr/local/bin/phoenix-pair.py exit "$p" "$ports"
  else
   python3 /usr/local/bin/phoenix-pair.py entry "$p" "${paths%:*}"
   ports=$(cat ports.tmp);rm -f ports.tmp
   read -ra list <<< "$ports";valid port "${list[@]}"
  fi
  chgrp phoenix peer.tmp;chmod 640 peer.tmp
  mv peer.tmp peer.pem
 fi
 echo "ROLE=$role" > new
 echo "PORTS='$ports'" >> new
 if [[ $role == entry ]];then
  echo "BIND=$bind" >> new
  echo "PATHS='$paths'" >> new
  for service in $ports;do
   grep -E "^PROXY_${service}=v[12]$" settings 2>/dev/null >> new || true
  done
  if grep -qs '^AUTO_BENCH=yes' settings;then echo AUTO_BENCH=yes >> new;fi
 else
  echo "LISTEN=0.0.0.0:$p" >> new
 fi
 mv new settings
 echo "Peer configured | $role | TCP $ports"
 restart
}
wire(){
 command -v wg >/dev/null || { echo 'apt install wireguard-tools';exit 1; }
 install -d -m700 /etc/wireguard
 cd /etc/wireguard
 if [[ ! -e phx0.key ]];then wg genkey > phx0.key;fi
 echo 'Share this PUBLIC key with peer';wg pubkey < phx0.key
 [[ ! -f phx0.conf ]] || { echo 'phx0 already configured';return; }
 read -rp 'Peer public key (blank to return): ' peer
 [[ -n "$peer" ]] || return 0
 [[ $peer =~ ^[a-zA-Z0-9+/]{43}=$ ]] || exit 1
 read -rp 'Role entry/exit: ' role
 endpoint=
 case "$role" in
 entry) localip=1;remote=2;read -rp 'Exit public IPv4: ' ip;valid ip "$ip";endpoint="Endpoint = $ip:51871";;
 exit) localip=2;remote=1;;
 *) exit 1;; esac
 cat > phx0.conf <<WG
[Interface]
PrivateKey = $(cat phx0.key)
Address = 10.203.77.$localip/32
ListenPort = 51871
[Peer]
PublicKey = $peer
AllowedIPs = 10.203.77.$remote/32
$endpoint
PersistentKeepalive = 25
WG
 systemctl enable --now wg-quick@phx0
}
menu(){
 local state role=unpaired ports=- color='' reset=''
 state=$(systemctl is-active phoenix 2>/dev/null || true)
 if [[ -f settings ]];then
  role=$(sed -n 's/^ROLE=//p' settings)
  ports=$(sed -n "s/^PORTS='\(.*\)'/\1/p" settings)
 fi
 if [[ -t 1 && -z ${NO_COLOR:-} ]];then color=$'\033[1;36m';reset=$'\033[0m';fi
 printf '\n%sPHOENIX  /  0.3%s     %s  |  %s\nTCP ports   %s\n' "$color" "$reset" "$role" "$state" "$ports"
 printf '\n%sPAIR SERVERS%s\n' "$color" "$reset"
 echo '  2   Exit  / Foreign   - create code first'
 echo '  3   Entry / Iran      - join with code'
 echo '  1   Certificate fingerprint'
 echo '  4   WireGuard link'
 printf '\n%sPORTS & DIAGNOSTICS%s\n' "$color" "$reset"
 echo '  5   Add port'
 echo '  6   Remove port'
 echo ' 16   PROXY protocol to backend (entry)'
 echo '  7   Live logs'
 echo '  8   Speed test'
 echo '  9   Health check'
 printf '\n%sMANAGE%s\n' "$color" "$reset"
 echo ' 10   Restart'
 echo ' 11   Telegram alerts'
 echo ' 12   Update'
 echo ' 13   Uninstall'
 echo ' 14   Stop'
 echo ' 15   Automatic speed samples'
 echo '  0   Quit'
}
if [[ $# == 0 ]];then
 while true;do
  menu
  read -rp 'Select > ' choice || exit 0
  [[ $choice != 0 ]] || exit 0
  [[ $choice =~ ^([1-9]|1[0-6])$ ]] || continue
  /usr/local/bin/phoenix "$choice" || echo 'Action failed. Check the message above.'
  if [[ ! -x /usr/local/bin/phoenix || $choice == 12 ]];then exit 0;fi
  read -rp 'Enter = menu  |  q = quit > ' again || exit 0
  [[ $again != q ]] || exit 0
 done
fi
choice=$1
case $choice in
1) openssl x509 -in cert.pem -noout -fingerprint -sha256 -enddate;;
16)
 grep -qs '^ROLE=entry$' settings || { echo 'Use this on entry (Iran) only';exit 1; }
 source settings
 echo "Configured TCP ports: $PORTS"
 grep -E '^PROXY_[0-9]+=' settings || echo 'PROXY disabled on all ports'
 p=${2:-}; mode=${3:-}
 [[ -n $p ]] || read -rp 'Service port: ' p
 valid port "$p"
 [[ " $PORTS " == *" $p "* ]] || { echo 'Port is not configured';exit 1; }
 [[ -n $mode ]] || read -rp 'Match Xray acceptProxyProtocol (v1/v2/off); restarts entry: ' mode
 case $mode in v1|v2|off) ;; *) echo 'Choose v1, v2 or off';exit 1;; esac
 if [[ ${4:-} != '' ]];then exit 1;fi
 tmp=$(mktemp ./settings.XXXXXX)
 trap 'rm -f "$tmp"' EXIT
 sed "/^PROXY_${p}=/d" settings > "$tmp"
 if [[ $mode != off ]];then echo "PROXY_${p}=$mode" >> "$tmp";fi
 if cmp -s "$tmp" settings;then echo 'Already configured';exit 0;fi
 mv "$tmp" settings
 echo "TCP $p -> PROXY $mode"
 systemctl restart phoenix
 sleep 1
 systemctl is-active phoenix;;
15) grep -qs '^ROLE=entry' settings || { echo 'Run on a paired entry';exit 1; }
 read -rp '8 MiB per path every 30 min. Enable and restart? [y/N] ' auto
 sed -i '/^AUTO_BENCH=/d' settings
 if [[ $auto == y ]];then echo AUTO_BENCH=yes >> settings;fi
 restart;;
2) setup exit;;
3) setup entry;;
4) wire;;
5|6) source settings;read -rp 'Service port: ' p;valid port "$p"
 list=();for i in $PORTS;do if [[ $p != "$i" ]];then list+=("$i");fi;done
 if [[ $choice == 5 ]];then list+=("$p");fi
 valid port "${list[@]}"
 if [[ $choice == 6 ]];then sed -i "/^PROXY_${p}=/d" settings;fi
 sed -i "s/^PORTS=.*/PORTS='${list[*]}'/" settings;restart;;
7) journalctl -u phoenix -f -n 12;;
8) set -a;source settings;set +a;[[ $ROLE == entry ]] || { echo 'Run on entry';exit 1; };exec runuser -u phoenix --preserve-environment -- /usr/local/bin/phoenix-core bench;;
9) cat settings;systemctl status phoenix --no-pager -n 8 || true
 if ip link show phx0 >/dev/null 2>&1;then wg show phx0;ping -c 5 -W 2 10.203.77.$([[ $(grep ^ROLE settings) == ROLE=entry ]] && echo 2 || echo 1);fi;;
10) restart;;
11) read -rsp 'Bot token (blank disables): ' token;echo
 if [[ -z $token ]];then :>alerts;else
 read -rp 'Chat ID: ' chat
 [[ $token =~ ^[0-9]+:[a-zA-Z0-9_-]+$ && $chat =~ ^-?[0-9]+$ ]] || exit 1
 printf 'BOT_TOKEN=%s\nCHAT_ID=%s\n' "$token" "$chat" >alerts;fi
 systemctl restart phoenix;;
12) cd /opt/Phoenix-Manager;git pull --ff-only;bash install.sh;;
13) read -rp 'Type REMOVE to uninstall and retain keys/config: ' yes
 [[ $yes == REMOVE ]] || exit 1
 systemctl disable --now phoenix
 if [[ -f /etc/wireguard/phx0.conf && -f /etc/wireguard/phx0.key ]];then systemctl disable --now wg-quick@phx0;fi
 rm -f /usr/local/bin/phoenix-pair.py /etc/systemd/system/phoenix.service /usr/local/bin/phoenix-core /usr/local/bin/phoenix
 systemctl daemon-reload;;
14) systemctl disable --now phoenix;;
*) exit 1;;
esac
