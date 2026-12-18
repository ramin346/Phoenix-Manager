"""First pairing only. Exchange public certificates over pinned TLS 1.3."""
import base64
import getpass
import hashlib
import hmac
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import termios
import time
from pathlib import Path

CERT = Path('cert.pem')
PIN_SIZE = 16


def pin(der):
    return hashlib.sha256(der).digest()[:PIN_SIZE]


def der_cert():
    return ssl.PEM_cert_to_DER_cert(CERT.read_text())


def decode(text):
    text = ''.join(text.split())
    matches = re.findall(r'PHX-[a-zA-Z0-9_-]{43}', text)
    if not matches or len(set(matches)) != 1 or ''.join(matches) != text:
        raise ValueError('Expected one PHX- code')
    raw = base64.urlsafe_b64decode(matches[0][4:] + '=')
    return raw[:PIN_SIZE], raw[PIN_SIZE:]


def checked_peer(der):
    if der == der_cert():
        raise ValueError('Cannot pair with this same certificate')
    pem = ssl.DER_cert_to_PEM_cert(der).encode()
    result = subprocess.run(['openssl', 'x509', '-checkend', '0', '-noout'],
                            input=pem, capture_output=True)
    if result.returncode:
        raise ValueError('Invalid or expired peer certificate')
    return pem


def receive(stream):
    data = stream.readline(4097)
    if len(data) > 4096 or not data.endswith(b'\n'):
        raise ValueError('Incomplete pairing response')
    return data[:-1]


def offer(port, ports):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain('cert.pem', 'key.pem')
    secret = secrets.token_bytes(16)
    code = base64.urlsafe_b64encode(pin(der_cert()) + secret).decode().rstrip('=')
    end = time.monotonic() + 300
    with socket.create_server(('0.0.0.0', port)) as listener:
        print('Private one-time code | 5 minutes | keep this terminal open')
        print('PHX-' + code, flush=True)
        while time.monotonic() < end:
            listener.settimeout(max(.1, end - time.monotonic()))
            raw, _ = listener.accept()
            with raw:
                raw.settimeout(5)
                try:
                    with ctx.wrap_socket(raw, server_side=True) as conn, conn.makefile('rb') as stream:
                        if not hmac.compare_digest(receive(stream), secret.hex().encode()):
                            continue
                        pem = checked_peer(base64.b64decode(receive(stream), validate=True))
                        if time.monotonic() >= end:
                            break
                        conn.sendall(ports.encode() + b'\n')
                        if receive(stream) != b'READY':
                            continue
                        conn.sendall(b'OK\n')
                        return pem
                except (OSError, ValueError):
                    continue
    raise TimeoutError('Code expired; start again')


def join(ip, port, text):
    expected, secret = decode(text)
    # Authenticate the exact certificate by its out-of-band pin before sending any data.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((ip, port), timeout=10) as raw:
        with ctx.wrap_socket(raw) as conn, conn.makefile('rb') as stream:
            der = conn.getpeercert(binary_form=True)
            if not hmac.compare_digest(pin(der), expected):
                raise ValueError('Wrong server or code')
            pem = checked_peer(der)
            conn.sendall(secret.hex().encode() + b'\n' + base64.b64encode(der_cert()) + b'\n')
            ports = receive(stream).decode('ascii')
            if not re.fullmatch(r'[0-9]{4,5}( [0-9]{4,5})*', ports):
                raise ValueError('Invalid port list')
            if not all(1024 <= int(p) <= 65535 for p in ports.split()):
                raise ValueError('Invalid service port')
            print('Exit service ports:', ports, flush=True)
            conn.sendall(b'READY\n')
            if receive(stream) != b'OK':
                raise ValueError('Pairing declined')
            return pem, ports


def main():
    os.umask(0o077)
    role, port, arg = sys.argv[1:]
    if role == 'exit':
        pem = offer(int(port), arg)
    else:
        for _ in range(3):
            try:
                if sys.stdin.isatty():
                    text = getpass.getpass('Paste PHX- code (hidden), then Enter: ')
                    termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
                else:
                    text = input('Paste PHX- code: ')
                pem, ports = join(arg, int(port), text)
                break
            except ValueError as exc:
                print('Check the code:', exc)
        else:
            raise ValueError('Too many attempts')
        Path('ports.tmp').write_text(ports)
    Path('peer.tmp').write_bytes(pem)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, EOFError) as exc:
        sys.exit(f'Pairing failed ({exc}). Check the IP, TCP port and code.')
