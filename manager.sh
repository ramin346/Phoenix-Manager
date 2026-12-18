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
 echo 'Paste the OTHER server public certificate (one line)'
 read -r cert
 echo "$cert" | base64 -d > peer.tmp
 openssl x509 -in peer.tmp -noout -fingerprint -sha256 -checkend 0
 if cmp -s cert.pem peer.tmp; then echo 'This is your own cert';exit 1;fi
 read -rp 'Service TCP ports, space separated (1024-65535): ' ports
 read -ra list <<< "$ports";valid port "${list[@]}"
 echo "ROLE=$1" > new
 echo "PORTS='${list[*]}'" >> new
 if [[ $1 == entry ]];then
 read -rp 'Exit IPv4:port paths separated by spaces: ' paths
 read -ra list <<< "$paths";valid endpoint "${list[@]}"
 read -rp 'Entry bind IPv4 [127.0.0.1]: ' bind
 bind=${bind:-127.0.0.1}; valid ip "$bind"
 read -rp "Use automatic speed samples every 30 min? 8 MiB/path each time [y/N]: " auto
 if [[ $auto == y ]];then echo AUTO_BENCH=yes >> new;fi
 echo "BIND=$bind" >> new
 echo "PATHS='${list[*]}'" >> new
 else
 read -rp 'Tunnel listen port [18443]: ' p
 p=${p:-18443};valid port "$p"
 echo "LISTEN=0.0.0.0:$p" >> new
 fi
 chgrp phoenix peer.tmp;chmod 640 peer.tmp
 mv peer.tmp peer.pem; mv new settings;restart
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
echo 'Phoenix Manager 0.1'
echo '1 Public certificate | 2 Exit setup | 3 Entry setup | 4 WireGuard'
echo '5 Add port | 6 Remove port | 7 Live monitor | 8 Speed test'
echo '9 Health | 10 Restart | 11 Telegram | 12 Update | 13 Uninstall | 14 Stop'
choice=${1:-}
[[ -n $choice ]] || read -rp '> ' choice
case $choice in
1) openssl x509 -in cert.pem -noout -fingerprint -sha256; base64 -w0 cert.pem;echo;;
2) setup exit;;
3) setup entry;;
4) wire;;
5|6) source settings;read -rp 'Service port: ' p;valid port "$p"
 list=();for i in $PORTS;do if [[ $p != "$i" ]];then list+=("$i");fi;done
 if [[ $choice == 5 ]];then list+=("$p");fi
 valid port "${list[@]}"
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
 rm -f /etc/systemd/system/phoenix.service /usr/local/bin/phoenix-core /usr/local/bin/phoenix
 systemctl daemon-reload;;
14) systemctl disable --now phoenix;;
*) exit 1;;
esac
