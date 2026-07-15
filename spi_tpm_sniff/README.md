# spi_tpm_sniff — TPM-over-SPI sniffer without a dedicated chip-select

`spi_tpm_sniff` is a libsigrokdecode protocol decoder for capturing TPM
transactions on an SPI bus shared with the BIOS flash, where only the flash
chip-select is accessible. It reads the CLK, MOSI and MISO lines directly and
reconstructs TPM transaction boundaries without relying on the TPM's own
chip-select.

It complements the stacked `spi_tpm` decoder, which requires a clean
chip-select. Both extract the BitLocker Volume Master Key (VMK).

## How it works

Transaction boundaries are reconstructed from three combined filters:

1. **Inverted flash-CS gating** (optional) — samples are processed only while the
   shared flash chip-select is deasserted, i.e. when bus activity belongs to the
   TPM rather than the flash.
2. **Idle-gap framing** — an idle clock longer than a threshold delimits one
   transaction from the next and re-aligns byte counting at each start.
3. **0xD4 header signature** — a TPM transaction's second byte (the top address
   byte) is `0xD4`, the TIS register window. Candidates that do not match are
   rejected and the byte window slides until it locks on. This allows decoding
   even with no chip-select connected.

VMK extraction covers both BitLocker protector formats: TPM-only (`2c…` header,
32-byte key) and TPM+PIN (`5000000005000000` header, 72-byte key).

## Install

Copy this folder into the libsigrokdecode decoders directory, as a sibling of
`spi_tpm` (not nested inside it):

```
<libsigrokdecode>/decoders/spi_tpm_sniff/
    __init__.py
    pd.py
    lists.py
    RangeDict.py
```

It bundles its own copy of `lists.py` and `RangeDict.py` and runs independently
of `spi_tpm`.

## Channels

| Channel | Required | Description |
|---------|----------|-------------|
| `clk`   | yes      | SPI clock |
| `mosi`  | yes      | Master out — carries the TPM header/address |
| `miso`  | no       | Master in — required for read data, wait states and VMK |
| `cs`    | no       | Shared flash chip-select, used as an inverted gate |

## Options

| Option        | Default            | Description |
|---------------|--------------------|-------------|
| `tpm_version` | `2.0`              | `2.0` or `1.2`. Selects the register-name map; set to match the target TPM. |
| `cs_mode`     | `flash-active-low` | `flash-active-low`, `flash-active-high`, or `ignore`. Used only when `cs` is connected. |
| `cpol`/`cpha` | `0`/`0`            | SPI mode. TPM uses mode 0. |
| `bitorder`    | `msb-first`        | Bit order. |
| `require_sig` | `yes`              | Enforce the `0xD4` header signature and byte re-alignment. Set `no` to treat the first byte after each gap as a header. |
| `addr_hi`     | `0xd4`             | TPM address high byte. |
| `gap`         | `auto`             | Idle-gap threshold: `auto` or a value in microseconds. |
| `gap_factor`  | `4`                | In `auto` mode, gap = N bit-periods. |

## Usage

```
sigrok-cli -i capture.sr \
  -P spi_tpm_sniff:clk=2:mosi=1:miso=3:cs=0:cs_mode=flash-active-low:tpm_version=1.2 \
  -A spi_tpm_sniff
```

Extract only the VMK:

```
sigrok-cli -i capture.sr -P spi_tpm_sniff:clk=2:mosi=1:miso=3:tpm_version=1.2 -A spi_tpm_sniff=vmk
```

## Tuning

Enable the **Raw bytes** and **Framing** annotation rows to inspect framing. If
separate transactions are merged into one, lower `gap` (or `gap_factor`); if a
single transaction is split, raise it. Sample at least 4–10× the SPI clock so
edges and inter-transaction gaps remain clean (e.g. ≥100 MHz for a ~20 MHz bus).

## Compatibility

Runs on both upstream libsigrokdecode (sigrok-cli, PulseView) and DreamSourceLab
DSView (`libsigrokdecode4DSL`). A synthetic-capture test harness is provided in
`test_spi_tpm_sniff.py`.
