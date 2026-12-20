#!/usr/bin/env python3
"""Which socket option really moves traffic off the system default route on this machine?

    python3 scripts/lab/pinning_probe.py wlan0

For one interface the script opens five TCP connections to an address-echo service and prints
the public address each one left through. On the machine MultiNet Local was built on (a tunnel
owns the default route, the process has no capabilities) the answer was:

    0. plain socket (system default)            exit=86.38.98.67   <- tunnel
    1. bind source only                         exit=86.38.98.67   <- tunnel
    2. IP_UNICAST_IF network order              exit=86.38.98.67   <- tunnel
    3. IP_UNICAST_IF network order + bind src   exit=86.38.98.67   <- tunnel
    4. IP_UNICAST_IF host order                 setsockopt failed: [Errno 99]
    5. SO_BINDTODEVICE (unprivileged)           exit=2.190.192.7   <- the interface

That is why MultiNet Local pins with SO_BINDTODEVICE only and refuses to work when the kernel
rejects it, instead of falling back to IP_UNICAST_IF.
"""
import socket
import struct
import subprocess
import sys

IF = sys.argv[1] if len(sys.argv) > 1 else "lo"
IDX = socket.if_nametoindex(IF)
ADDR = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", IF, "scope", "global"],
                      capture_output=True, text=True).stdout.split()[3].split("/")[0]
IP_UNICAST_IF, SO_BINDTODEVICE = 50, 25
HOST = socket.gethostbyname("checkip.amazonaws.com")


def run(label, prep):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(12)
    try:
        prep(s)
    except OSError as e:
        print(f"{label:44s} setsockopt failed: {e}")
        return
    try:
        s.connect((HOST, 80))
        s.sendall(b"GET / HTTP/1.1\r\nHost: checkip.amazonaws.com\r\nConnection: close\r\n\r\n")
        data = b""
        while chunk := s.recv(4096):
            data += chunk
        body = data.split(b"\r\n\r\n", 1)[-1].decode(errors="replace").strip()
        print(f"{label:44s} exit={body}")
    except OSError as e:
        print(f"{label:44s} error: {e}")
    finally:
        s.close()


def net_order(s):
    s.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", IDX))


def net_order_src(s):
    net_order(s)
    s.bind((ADDR, 0))


def host_order(s):
    s.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("=I", IDX))


def bind_dev(s):
    s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, IF.encode() + b"\0")


if IDX == 1 or not ADDR:
    sys.exit(f"{IF}: need a non-loopback interface with a global address")
print(f"interface {IF} index {IDX} address {ADDR}; capabilities: "
      f"{open('/proc/self/status').read().split('CapEff:')[1].split()[0]}")
run("0. plain socket (system default)", lambda s: None)
run("1. bind source only", lambda s: s.bind((ADDR, 0)))
run("2. IP_UNICAST_IF network order", net_order)
run("3. IP_UNICAST_IF network order + bind source", net_order_src)
run("4. IP_UNICAST_IF host order", host_order)
run("5. SO_BINDTODEVICE (as this user)", bind_dev)
