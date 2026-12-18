#!/bin/bash
umask 022
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo "Run sudo bash install.sh"; exit 1; }
command -v go >/dev/null && go version | grep -Eq 'go1\.(2[2-9]|[3-9][0-9])\.' || { echo 'Install Go 1.22+ (Ubuntu 24.04: apt install golang-go)'; exit 1; }
go build -buildvcs=false -trimpath -o /usr/local/bin/phoenix-core.new .
chmod 755 /usr/local/bin/phoenix-core.new
mv /usr/local/bin/phoenix-core.new /usr/local/bin/phoenix-core
install -m755 manager.sh /usr/local/bin/phoenix
install -m644 pair.py /usr/local/bin/phoenix-pair.py
install -m644 phoenix.service /etc/systemd/system/
id phoenix >/dev/null 2>&1 || useradd --system -M -d /nonexistent -s /usr/sbin/nologin phoenix
install -d -m750 -o root -g phoenix /etc/phoenix
cd /etc/phoenix
umask 077
if [[ ! -e key.pem && ! -e cert.pem ]]; then
 openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -x509 -days 730 \
 -subj /CN=phoenix.local -addext subjectAltName=DNS:phoenix.local -addext basicConstraints=critical,CA:FALSE -keyout key.pem -out cert.pem
fi
chgrp phoenix key.pem cert.pem
chmod 640 key.pem cert.pem
touch alerts
systemctl daemon-reload
if systemctl is-active --quiet phoenix; then systemctl restart phoenix; fi
echo "Run phoenix"
