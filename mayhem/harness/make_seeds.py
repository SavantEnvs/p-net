#!/usr/bin/env python3
"""Regenerate the committed seed corpora (mayhem/<target>/testsuite) from the byte arrays in
upstream's unit tests (test/*.cpp): DCP/LLDP/cyclic/alarm Ethernet frames, DCE/RPC datagrams
(connect / write / read / control / release), and connect -> write -> PrmEnd -> ApplRdy ->
cyclic data sessions. Run from the repo root: python3 mayhem/harness/make_seeds.py"""
import hashlib
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ARR = re.compile(r"uint8_t\s+([a-z_0-9]+)\s*\[\]\s*=\s*\{(.*?)\};", re.S)


def arrays(path):
    src = re.sub(r"/\*.*?\*/|//[^\n]*", "", open(path).read(), flags=re.S)
    out = []
    for name, body in ARR.findall(src):
        try:
            vals = [int(v, 0) for v in body.replace("\n", " ").split(",") if v.strip()]
        except ValueError:
            continue
        if all(0 <= v < 256 for v in vals):
            out.append((name, bytes(vals)))
    return out


def write(target, data):
    d = os.path.join(ROOT, "mayhem", target, "testsuite")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, hashlib.sha1(data).hexdigest()[:16]), "wb") as f:
        f.write(data)


def rec(kind, data):
    return bytes([kind]) + struct.pack("<H", len(data)) + data


tests = sorted(os.path.join(ROOT, "test", f) for f in os.listdir(os.path.join(ROOT, "test"))
               if f.endswith(".cpp") and f != "test_snmp.cpp")
for t in tests:
    arrs = arrays(t)
    rpc = {n: b for n, b in arrs if len(b) >= 80 and b[0] == 0x04}
    eth = [b for n, b in arrs if n not in rpc and len(b) >= 14]
    for b in eth:
        write("fuzz-eth", b)
    for b in rpc.values():
        write("fuzz-rpc", b"\x00" + b)
    # A session in the order the tests drive it.
    order = [n for n in ("connect_req", "connect_req_siemens", "connect_frag_1_req", "connect_frag_2_req",
                         "write_req", "write_req_siemens", "prm_end_req", "prm_end_req_siemens")
             if n in rpc]
    if order:
        s = b"".join(rec(0, rpc[n]) for n in order)
        s += rec(2, struct.pack("<H", 20))
        if "appl_rdy_rsp" in rpc:
            s += rec(3, b"\x02" + rpc["appl_rdy_rsp"])
        s += rec(2, struct.pack("<H", 20))
        for b in eth:
            s += rec(1, b)
        for n in ("read_im0_req", "read_im1_req", "write_im1_req", "write_im2_req", "release_req"):
            if n in rpc:
                s += rec(0, rpc[n])
        write("fuzz-session", s)

# Persisted files, in the order pnet_init() loads them: IP suite (580), port 1 settings (272, twice),
# MRP (304, twice). Header = "PNET" magic + version 1, big-endian.
hdr = b"PNET" + struct.pack(">I", 1)
def f(n, fill=0):
    body = hdr + bytes([fill]) * n
    return struct.pack("<H", len(body)) + body
write("fuzz-file", f(580) + f(272) + f(272) + f(304) + f(304))
write("fuzz-file", f(580, 1) + f(272, 1) + f(272, 1) + f(304, 1) + f(304, 1))
write("fuzz-file", f(580))
