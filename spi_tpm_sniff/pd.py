##
## This file is part of the libsigrokdecode project.
##
## Copyright (C) 2021 ghecko - Jordan Ovrè <ghecko78@gmail.com>
##
## This program is free software; you can redistribute it and/or modify
## it under the terms of the GNU General Public License as published by
## the Free Software Foundation; either version 2 of the License, or
## (at your option) any later version.
##
## This program is distributed in the hope that it will be useful,
## but WITHOUT ANY WARRANTY; without even the implied warranty of
## MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
## GNU General Public License for more details.
##
## You should have received a copy of the GNU General Public License
## along with this program; if not, see <http://www.gnu.org/licenses/>.
##

# Works with both upstream libsigrokdecode (sigrok-cli / PulseView) and
# DreamSourceLab's libsigrokdecode4DSL (DSView). To stay compatible with both,
# decode() relies only on self.wait([{clk: edge}]), self.samplenum,
# self.has_channel() and self.put() -- it does NOT use self.matched (which is a
# tuple upstream but an integer bitmask in DSView) nor 'skip' conditions.

import sigrokdecode as srd
import re
from collections import deque
from .lists import fifo_registers2, fifo_registers1


class SamplerateError(Exception):
    pass


class ChannelError(Exception):
    pass


class Op:
    """ TPM transaction direction (bit 7 of the first byte). """
    READ = 0x80
    WRITE = 0x00


class Tx:
    """ One reconstructed TPM SPI transaction. """
    def __init__(self):
        self.op = None
        self.size = 0
        self.address = bytearray()
        self.data = bytearray()
        self.wait_count = 0
        self.op_ss = self.op_es = 0
        self.addr_ss = self.addr_es = 0
        self.data_ss = self.data_es = 0


class Decoder(srd.Decoder):
    api_version = 3
    id = 'spi_tpm_sniff'
    name = 'SPI TPM sniff'
    longname = 'SPI TPM sniffer (no clean CS)'
    desc = 'Detect TPM transactions on a shared/noisy SPI bus without a dedicated chip-select.'
    license = 'gplv2+'
    inputs = ['logic']
    outputs = []
    tags = ['IC', 'TPM', 'BitLocker', 'Security']
    channels = (
        {'id': 'clk', 'name': 'CLK', 'desc': 'SPI clock'},
        {'id': 'mosi', 'name': 'MOSI', 'desc': 'Master out, slave in (holds the address)'},
    )
    optional_channels = (
        {'id': 'miso', 'name': 'MISO', 'desc': 'Master in, slave out (reads / wait states / VMK)'},
        {'id': 'cs', 'name': 'FLASH_CS#', 'desc': 'Chip-select of the shared flash (optional gate)'},
    )
    options = (
        {'id': 'tpm_version', 'desc': 'TPM version', 'default': '2.0',
         'values': ('2.0', '1.2')},
        {'id': 'cs_mode', 'desc': 'Flash CS gating', 'default': 'flash-active-low',
         'values': ('ignore', 'flash-active-low', 'flash-active-high')},
        {'id': 'cpol', 'desc': 'Clock polarity (CPOL)', 'default': 0, 'values': (0, 1)},
        {'id': 'cpha', 'desc': 'Clock phase (CPHA)', 'default': 0, 'values': (0, 1)},
        {'id': 'bitorder', 'desc': 'Bit order', 'default': 'msb-first',
         'values': ('msb-first', 'lsb-first')},
        {'id': 'require_sig', 'desc': 'Require 0xD4 header signature', 'default': 'yes',
         'values': ('yes', 'no')},
        {'id': 'addr_hi', 'desc': 'TPM address high byte (hex)', 'default': '0xd4'},
        {'id': 'gap', 'desc': 'Idle-gap threshold ("auto" or microseconds)', 'default': 'auto'},
        {'id': 'gap_factor', 'desc': 'Auto gap = N bit-periods', 'default': 4,
         'values': (2, 3, 4, 6, 8, 12, 16)},
    )
    annotations = (
        ('read', 'Read'),
        ('write', 'Write'),
        ('addr', 'Address'),
        ('wait', 'Wait'),
        ('data', 'Data'),
        ('vmk', 'VMK'),
        ('gap', 'Gap'),
        ('mosi-byte', 'MOSI byte'),
        ('miso-byte', 'MISO byte'),
    )
    annotation_rows = (
        ('fields', 'TPM transaction', (0, 1, 2, 3, 4)),
        ('framing', 'Framing', (6,)),
        ('bvmk', 'BitLocker VMK', (5,)),
        ('bytes', 'Raw bytes', (7, 8)),
    )

    def __init__(self):
        self.samplerate = None
        self.reset()

    def reset(self):
        # Framing / SPI state.
        self.state = 'hunt'
        self.tx = None
        self.hdr = deque(maxlen=4)
        self.bitcount = 0
        self.mosi_byte = 0
        self.miso_byte = 0
        self.byte_ss = 0
        self.last_edge = None
        self.samples_per_bit = None
        self.seen_activity = False
        # VMK recovery (ported from the stacked decoder).
        # Standard TPM-only: header 2c..., 32 key bytes.
        self.queue = deque(maxlen=12)
        self.s_queue = deque(maxlen=12)
        self.saving_vmk = False
        self.vmk = []
        self.vmk_ss = 0
        self.vmk_es = 0
        # TPMandPIN: header 5000000005000000 (8 bytes), 72 key bytes.
        self.pin_queue = deque(maxlen=8)
        self.pin_s_queue = deque(maxlen=8)
        self.saving_pin_vmk = False
        self.pin_vmk = []
        self.pin_vmk_ss = 0
        self.pin_vmk_es = 0

    def metadata(self, key, value):
        if key == srd.SRD_CONF_SAMPLERATE:
            self.samplerate = value

    def start(self):
        self.out_ann = self.register(srd.OUTPUT_ANN)
        if self.options['tpm_version'] == '2.0':
            self.fifo_registers = fifo_registers2
            self.wait_mask = 0x00
        else:
            self.fifo_registers = fifo_registers1
            self.wait_mask = 0xFE
        self.end_wait = 0x01
        self.addr_hi = int(str(self.options['addr_hi']), 16) & 0xff
        self.require_sig = self.options['require_sig'] == 'yes'
        self.msb = self.options['bitorder'] == 'msb-first'
        cpol = int(self.options['cpol'])
        cpha = int(self.options['cpha'])
        # SPI sampling edge: leading edge for CPHA=0, trailing for CPHA=1.
        if cpha == 0:
            self.sample_edge = 'r' if cpol == 0 else 'f'
        else:
            self.sample_edge = 'f' if cpol == 0 else 'r'
        self.cs_mode = self.options['cs_mode']
        self.gap_factor = int(self.options['gap_factor'])
        self.gap_opt = str(self.options['gap']).strip().lower()

    # ---------------------------------------------------------------- helpers

    def reg_name(self, addr_int):
        try:
            return self.fifo_registers[addr_int & 0xffff]
        except KeyError:
            return 'Unknown'

    def gap_threshold(self):
        """ Number of idle samples that delimit two transactions. """
        if self.gap_opt != 'auto':
            try:
                us = float(self.gap_opt)
                return max(2, int(self.samplerate * us / 1e6))
            except ValueError:
                pass
        if self.samples_per_bit:
            return max(3, self.gap_factor * self.samples_per_bit)
        # Bit period not learned yet: stay conservative so we do not split
        # a transaction before we know how fast the bus clocks.
        return max(3, int(self.samplerate * 50e-6))

    # ------------------------------------------------------------- VMK (port)

    def is_vmk_tx(self):
        # Match the TPM data FIFO on ANY locality (TPM_DATA_FIFO_0..4). The
        # original decoder hard-coded locality 0, so VMK reads issued through a
        # higher locality (e.g. TPM_DATA_FIFO_3) were silently ignored.
        try:
            reg = self.fifo_registers[int.from_bytes(self.tx.address, 'big') & 0xffff]
            return reg.startswith('TPM_DATA_FIFO')
        except KeyError:
            return False

    def check_vmk_header(self, es):
        if self.queue and self.queue[0] == 0x2c:
            h = ''.join('{:02x}'.format(x) for x in self.queue)
            if re.findall(r'2c000[0-6]000[1-9]000[0-1]000[0-5]200000', h):
                self.put(self.s_queue[0], es, self.out_ann,
                         [5, ['VMK header: {}'.format(h)]])
                self.saving_vmk = True

    def check_pin_vmk_header(self, es):
        # TPMandPIN key structure header.
        if self.pin_queue and self.pin_queue[0] == 0x50:
            h = ''.join('{:02x}'.format(x) for x in self.pin_queue)
            if re.findall(r'5000000005000000', h):
                self.put(self.pin_s_queue[0], es, self.out_ann,
                         [5, ['TPMandPIN VMK header: {}'.format(h)]])
                self.saving_pin_vmk = True
                self.pin_vmk = []

    def recover_vmk(self, miso, ss, es):
        # Runs only on TPM data-FIFO reads; both VMK formats share this stream.
        if not self.is_vmk_tx():
            return

        # --- Standard TPM-only VMK: header 2c..., 32 key bytes ---
        if not self.saving_vmk:
            self.queue.append(miso)
            self.s_queue.append(ss)
            self.check_vmk_header(es)
        else:
            if len(self.vmk) == 0:
                self.vmk_ss = ss
            if len(self.vmk) < 32:
                self.vmk.append(miso)
                self.vmk_es = es
            else:
                self.saving_vmk = False
                self.put(self.vmk_ss, self.vmk_es, self.out_ann,
                         [5, ['VMK: {}'.format(''.join('{:02x}'.format(x) for x in self.vmk))]])

        # --- TPMandPIN VMK: header 5000000005000000, 72 key bytes ---
        if not self.saving_pin_vmk:
            self.pin_queue.append(miso)
            self.pin_s_queue.append(ss)
            self.check_pin_vmk_header(es)
        else:
            if len(self.pin_vmk) == 0:
                self.pin_vmk_ss = ss
            if len(self.pin_vmk) < 72:
                self.pin_vmk.append(miso)
                self.pin_vmk_es = es
            else:
                self.saving_pin_vmk = False
                self.put(self.pin_vmk_ss, self.pin_vmk_es, self.out_ann,
                         [5, ['TPMandPIN VMK: {}'.format(''.join('{:02x}'.format(x) for x in self.pin_vmk))]])

    # ----------------------------------------------------------- transaction

    def flush_tx(self):
        self.state = 'hunt'
        self.tx = None
        self.hdr.clear()

    def start_tx(self, b0, addr_bytes, op_ss, op_es, addr_ss, addr_es, miso_last):
        self.tx = Tx()
        self.tx.op = Op.READ if (b0 & 0x80) else Op.WRITE
        self.tx.size = (b0 & 0x3f) + 1
        self.tx.address = bytearray(addr_bytes)
        self.tx.op_ss, self.tx.op_es = op_ss, op_es
        self.tx.addr_ss, self.tx.addr_es = addr_ss, addr_es
        # TPM flow control: the LSB of the flow byte is 0 while the TPM inserts
        # wait states, 1 once data is ready. Testing the LSB works for both TPM
        # 1.2 (wait byte 0xFE) and 2.0 (wait byte 0x00) regardless of the
        # tpm_version option, which otherwise only selects the register map.
        if self.have_miso and (miso_last & 0x01) == 0:
            self.state = 'wait'
        else:
            self.state = 'data'

    def emit_tx(self):
        t = self.tx
        name = self.reg_name(int.from_bytes(t.address, 'big'))
        if t.op == Op.READ:
            self.put(t.op_ss, t.op_es, self.out_ann, [0, ['Read', 'Rd', 'R']])
        else:
            self.put(t.op_ss, t.op_es, self.out_ann, [1, ['Write', 'Wr', 'W']])
        self.put(t.addr_ss, t.addr_es, self.out_ann,
                 [2, ['Register: {}'.format(name), name]])
        if t.wait_count > 0 and t.data_ss:
            self.put(t.addr_es, t.data_ss, self.out_ann, [3, ['Wait', 'Wt']])
        data_str = ''.join('{:02x}'.format(x) for x in t.data)
        self.put(t.data_ss, t.data_es, self.out_ann, [4, [data_str, data_str]])

    def handle_byte(self, mv, sv, ss, es):
        # Raw bytes (separate row; handy for tuning the gap threshold).
        self.put(ss, es, self.out_ann, [7, ['{:02x}'.format(mv)]])
        if self.have_miso:
            self.put(ss, es, self.out_ann, [8, ['{:02x}'.format(sv)]])

        if self.state == 'hunt':
            if self.require_sig:
                self.hdr.append((mv, sv, ss, es))
                if len(self.hdr) == 4:
                    b0 = self.hdr[0][0]
                    b1 = self.hdr[1][0]
                    # Valid TPM header: reserved bit6 == 0 and top address byte
                    # matches the TIS register window (0xD4 by default).
                    if (b0 & 0x40) == 0 and b1 == self.addr_hi:
                        addr_bytes = bytes([self.hdr[1][0], self.hdr[2][0], self.hdr[3][0]])
                        self.start_tx(b0, addr_bytes,
                                      self.hdr[0][2], self.hdr[0][3],
                                      self.hdr[1][2], self.hdr[3][3],
                                      self.hdr[3][1])
                        self.hdr.clear()
                    else:
                        # Slide one byte and keep looking (byte re-alignment).
                        self.hdr.popleft()
            else:
                # No signature check: first byte after a gap/gate is the header.
                self.tx = Tx()
                self.tx.op = Op.READ if (mv & 0x80) else Op.WRITE
                self.tx.size = (mv & 0x3f) + 1
                self.tx.op_ss, self.tx.op_es = ss, es
                self.state = 'addr'
            return

        if self.state == 'addr':
            if len(self.tx.address) == 0:
                self.tx.addr_ss = ss
            self.tx.address.append(mv)
            self.tx.addr_es = es
            if len(self.tx.address) == 3:
                if self.have_miso and (sv & 0x01) == 0:
                    self.state = 'wait'
                else:
                    self.state = 'data'
            return

        if self.state == 'wait':
            self.tx.wait_count += 1
            if self.have_miso and (sv & 0x01) == 1:
                self.state = 'data'
            return

        if self.state == 'data':
            if len(self.tx.data) == 0:
                self.tx.data_ss = ss
            if self.tx.op == Op.READ:
                b = sv
                self.recover_vmk(sv, ss, es)
            else:
                b = mv
            self.tx.data.append(b)
            self.tx.data_es = es
            if len(self.tx.data) == self.tx.size:
                self.emit_tx()
                self.flush_tx()
            return

    def bit_in(self, mbit, sbit, ss):
        if self.bitcount == 0:
            self.byte_ss = ss
        if self.msb:
            self.mosi_byte = ((self.mosi_byte << 1) | mbit) & 0xff
            self.miso_byte = ((self.miso_byte << 1) | sbit) & 0xff
        else:
            self.mosi_byte = ((self.mosi_byte >> 1) | (mbit << 7)) & 0xff
            self.miso_byte = ((self.miso_byte >> 1) | (sbit << 7)) & 0xff
        self.bitcount += 1
        if self.bitcount == 8:
            self.handle_byte(self.mosi_byte, self.miso_byte, self.byte_ss, self.samplenum)
            self.bitcount = 0
            self.mosi_byte = 0
            self.miso_byte = 0

    def reset_bits(self):
        self.bitcount = 0
        self.mosi_byte = 0
        self.miso_byte = 0

    # ------------------------------------------------------------------ main

    def decode(self):
        if not self.samplerate:
            raise SamplerateError('Cannot decode without samplerate.')
        if not self.has_channel(0) or not self.has_channel(1):
            raise ChannelError('CLK and MOSI pins are required.')
        self.have_miso = self.has_channel(2)
        self.have_cs = self.has_channel(3)

        # Prime the engine with the very first sample before waiting on edges.
        # Edge matching needs a previous sample to compare against, and the
        # bundled decoders seed wait() the same way. Without this, some
        # libsigrokdecode builds (notably DSView's) raise a SystemError on the
        # first edge wait.
        self.wait({})

        # Self-driven sampling: wait for each SPI sampling clock edge. Gaps are
        # detected from the sample distance since the previous edge, so we avoid
        # both 'skip' conditions and self.matched (whose semantics differ
        # between upstream libsigrokdecode and DSView's libsigrokdecode4DSL).
        while True:
            # Unpack immediately. DSView reuses a single pin tuple and refills it
            # each call with PyTuple_SetItem (which requires refcount 1), so we
            # must NOT keep a reference to the returned tuple across iterations.
            clk, mosi, miso, cs = self.wait([{0: self.sample_edge}])

            # Idle-clock gap => transaction boundary.
            if self.last_edge is not None:
                delta = self.samplenum - self.last_edge
                if delta > self.gap_threshold():
                    if self.seen_activity:
                        self.put(self.last_edge, self.samplenum, self.out_ann, [6, ['Gap', 'G']])
                        self.seen_activity = False
                    self.reset_bits()
                    self.flush_tx()
                elif delta > 0 and (self.samples_per_bit is None or delta < self.samples_per_bit):
                    # Learn the bit period (smallest gap between sampling edges).
                    self.samples_per_bit = delta
            self.last_edge = self.samplenum

            # Inverted flash-CS gating.
            if self.have_cs and self.cs_mode != 'ignore':
                if self.cs_mode == 'flash-active-low':
                    captured = (cs == 1)
                else:
                    captured = (cs == 0)
                if not captured:
                    # Flash is selected: this is flash traffic, drop it and
                    # abandon any half-built TPM transaction.
                    if self.state != 'hunt' or self.bitcount != 0:
                        self.reset_bits()
                        self.flush_tx()
                    continue

            mbit = 1 if mosi else 0
            sbit = 1 if (self.have_miso and miso) else 0
            self.bit_in(mbit, sbit, self.samplenum)
            self.seen_activity = True
