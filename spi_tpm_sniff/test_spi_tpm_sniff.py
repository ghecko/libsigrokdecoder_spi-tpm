#!/usr/bin/env python3
"""Standalone test harness for the spi_tpm_sniff decoder.

Mocks the libsigrokdecode engine (self.wait / self.put / self.has_channel) and
drives the decoder over a synthetic logic capture, so the framing logic can be
checked without a real libsigrok install.

The mock deliberately exposes ``self.matched`` as an INTEGER bitmask, matching
DSView's libsigrokdecode4DSL (upstream uses a tuple). The decoder must work
without depending on either representation.

    python3 test_spi_tpm_sniff.py
"""
import os
import sys
import types

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))

# ---------------------------------------------------------------- mock srd
srd = types.ModuleType("sigrokdecode")
srd.OUTPUT_ANN = 0
srd.SRD_CONF_SAMPLERATE = 1


class _Decoder:
    def register(self, *a, **k):
        return 0

    def has_channel(self, i):
        return self._connected[i]

    def put(self, ss, es, out, data):
        self._anns.append((ss, es, data[0], data[1]))

    def _match(self, cond, n, start):
        if "skip" in cond:
            return n == start + cond["skip"]
        for ch, kind in cond.items():
            cur = self._samples[n][ch]
            prev = self._samples[n - 1][ch] if n > 0 else cur
            ok = {"r": prev == 0 and cur == 1, "f": prev == 1 and cur == 0,
                  "e": prev != cur, "h": cur == 1, "l": cur == 0,
                  "s": prev == cur}[kind]
            if not ok:
                return False
        return True

    def wait(self, conds):
        if isinstance(conds, dict):
            conds = [conds]
        start = self._pos
        n = start + 1
        end = len(self._samples)
        while n < end:
            bits = 0
            for i, cond in enumerate(conds):
                if self._match(cond, n, start):
                    bits |= (1 << i)
            if bits:
                self._pos = n
                self.samplenum = n
                self.matched = bits           # integer bitmask, like DSView
                return self._samples[n]
            n += 1
        raise EOFError


srd.Decoder = _Decoder
sys.modules["sigrokdecode"] = srd

from spi_tpm_sniff import pd  # noqa: E402

# ---------------------------------------------------------------- waveform
SPB = 10  # samples per SPI clock period (=> 10 MHz clock at 100 MHz sampling)


def build(seq):
    s = []

    def idle(n, cs=1):
        for _ in range(n):
            s.append((0, 0, 0, cs))

    def spi(mosi_bytes, miso_bytes, cs=1):
        for mo, mi in zip(mosi_bytes, miso_bytes):
            for bit in range(8):
                mb = (mo >> (7 - bit)) & 1
                sb = (mi >> (7 - bit)) & 1
                for _ in range(SPB // 2):
                    s.append((0, mb, sb, cs))
                for _ in range(SPB - SPB // 2):
                    s.append((1, mb, sb, cs))
    for kind, args in seq:
        (idle if kind == "idle" else spi)(*args)
    return s


def run(samples, connected, **opts):
    o = {"tpm_version": "2.0", "cs_mode": "flash-active-low", "cpol": 0, "cpha": 0,
         "bitorder": "msb-first", "require_sig": "yes", "addr_hi": "0xd4",
         "gap": "auto", "gap_factor": 4}
    o.update(opts)
    d = pd.Decoder()
    d.options = o
    d._samples = samples
    d._connected = connected
    d._anns = []
    d._pos = 0
    d.samplenum = 0
    d.metadata(srd.SRD_CONF_SAMPLERATE, 100_000_000)
    d.start()
    try:
        d.decode()
    except EOFError:
        pass
    return d._anns


def fields(anns, *classes):
    return [t[0] for _, _, c, t in anns if c in classes]


# --- scenario 1: read, write, a flash tx to gate out, a wait-state read ------
s1 = build([
    ("idle", (100,)),
    ("spi", ([0x83, 0xD4, 0x00, 0x18, 0, 0, 0, 0],
             [1, 1, 1, 1, 0xDE, 0xAD, 0xBE, 0xEF])),      # read TPM_STS_0 -> deadbeef
    ("idle", (80,)),
    ("spi", ([0x00, 0xD4, 0x00, 0x24, 0xAB],
             [1, 1, 1, 1, 0x00])),                        # write TPM_DATA_FIFO_0 <- ab
    ("idle", (80,)),
    ("spi", ([0x03, 0xA0, 0x40, 0x00, 0xFF, 0xFF],
             [0xFF] * 6, 0)),                             # FLASH (cs asserted) -> ignore
    ("idle", (80,)),
    ("spi", ([0x80, 0xD4, 0x00, 0x24, 0, 0, 0],
             [1, 1, 1, 0x00, 0x00, 0x01, 0x2C])),         # read FIFO w/ wait -> 2c
    ("idle", (120,)),
])
a1 = run(s1, {0: True, 1: True, 2: True, 3: True})
addrs, datas = fields(a1, 2), fields(a1, 4)
reads, writes, waits = fields(a1, 0), fields(a1, 1), fields(a1, 3)
gaps = [1 for _, _, c, _ in a1 if c == 6]

# --- scenario 2: no CS; junk precedes header with no gap -> must re-align -----
s2 = build([
    ("idle", (100,)),
    ("spi", ([0xF1, 0x27, 0x83, 0xD4, 0x00, 0x18, 0, 0, 0, 0],
             [0, 0, 1, 1, 1, 1, 0x11, 0x22, 0x33, 0x44])),
    ("idle", (120,)),
])
a2 = run(s2, {0: True, 1: True, 2: True, 3: False})

checks = [
    ("2 reads + 1 write", len(reads) == 2 and len(writes) == 1),
    ("no flash leak", all("Unknown" not in a for a in addrs)),
    ("tx1 TPM_STS_0", "Register: TPM_STS_0" in addrs),
    ("tx1 deadbeef", "deadbeef" in datas),
    ("tx2 FIFO write", "Register: TPM_DATA_FIFO_0" in addrs),
    ("tx2 ab", "ab" in datas),
    ("tx4 wait state", len(waits) >= 1),
    ("tx4 2c", "2c" in datas),
    ("gaps >= 2", len(gaps) >= 2),
    ("no-CS re-align -> TPM_STS_0", "Register: TPM_STS_0" in fields(a2, 2)),
    ("no-CS re-align -> 11223344", "11223344" in fields(a2, 4)),
]

# --- scenario 3: VMK read via a locality-3 FIFO (header + 32 key bytes) ------
_hdr12 = [0x2c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x20, 0x00, 0x00]
_vmk32 = list(range(0x40, 0x60))
_mosi = [0xAC, 0xD4, 0x30, 0x24] + [0x00] * 45     # read 45 bytes from TPM_DATA_FIFO_3
_miso = [0x01, 0x01, 0x01, 0x01] + _hdr12 + _vmk32 + [0x00]
s3 = build([("idle", (100,)), ("spi", (_mosi, _miso)), ("idle", (120,))])
a3 = run(s3, {0: True, 1: True, 2: True, 3: True})
vmk_anns = fields(a3, 5)
_exp = "".join("%02x" % x for x in _vmk32)
checks.append(("FIFO decoded on locality 3", "Register: TPM_DATA_FIFO_3" in fields(a3, 2)))
checks.append(("VMK header detected", any("VMK header" in v for v in vmk_anns)))
checks.append(("VMK extracted (non-zero locality)", any(_exp in v for v in vmk_anns)))

# --- scenario 4: TPMandPIN VMK (header 5000000005000000 + 72 key bytes) ------
_pin_hdr = [0x50, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00]
_pin_key = list(range(0x80, 0x80 + 72))
_seq4 = [("idle", (60,))]
for _db in _pin_hdr + _pin_key + [0x00]:      # one-byte FIFO reads, 1.2-style flow
    _seq4.append(("spi", ([0x80, 0xD4, 0x30, 0x24, 0x00, 0x00],
                          [0xFF, 0xFF, 0xFF, 0xFE, 0x01, _db])))
    _seq4.append(("idle", (60,)))
a4 = run(build(_seq4), {0: True, 1: True, 2: True, 3: True})
_pin_anns = fields(a4, 5)
_exp_pin = "".join("%02x" % x for x in _pin_key)
checks.append(("TPMandPIN header detected", any("TPMandPIN VMK header" in v for v in _pin_anns)))
checks.append(("TPMandPIN key extracted", any("TPMandPIN VMK: " in v and _exp_pin in v for v in _pin_anns)))

ok = True
for name, res in checks:
    print("[%s] %s" % ("PASS" if res else "FAIL", name))
    ok = ok and res
print("\nRESULT:", "ALL PASS" if ok else "FAILURES PRESENT")
sys.exit(0 if ok else 1)
