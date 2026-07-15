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

'''
Raw-wire TPM-over-SPI sniffer.

Unlike the 'spi_tpm' decoder (which stacks on top of the 'spi' PD and needs a
clean chip-select), this decoder reads the CLK/MOSI/MISO logic channels
directly. It is meant for sniffing a TPM that shares the SPI bus with the BIOS
flash, where the only chip-select you can easily tap is the flash's.

It separates TPM traffic from the rest of the bus with three combined filters:
  1. optional inverted flash-CS gating (capture only while flash is deselected),
  2. idle-clock gap framing (a quiet clock delimits transactions), and
  3. the TPM header signature (2nd address byte == 0xD4) with byte re-alignment.

BitLocker Volume Master Key (VMK) extraction is preserved.
'''

from .pd import Decoder
