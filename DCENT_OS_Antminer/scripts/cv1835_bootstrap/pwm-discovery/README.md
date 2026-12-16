# CV1835 PWM and pad discovery

Original, standalone first-party diagnostics. This directory is unintegrated;
it does not change the frozen PWM provider, diagnostic image or boot inputs.
It requires Linux and Python 3.9+ with only the standard library.

`cv1835_pwm_discovery.py` reads standard sysfs metadata. It joins registered
providers by the exact held CV1835 DT compatible/resource and four local
channels, then reports held stock fan roles. A name such as `pwmchip8` is a
path, not identity: different global indices work. Duplicate resource
registrations are reported as ambiguous. Unregistered/possibly deferred
providers produce actionable observations, not a blanket silicon verdict.
The exact held trees have flat root-level PWM nodes, 64-bit address/size
cells and 4096-byte resources; other layouts are explicitly uninterpreted.
The historical varying `#pwm-cells` values are reported, not normalized.

```sh
python3 cv1835_pwm_discovery.py --sysfs-root /sys
```

Only already-exported channel state is read. Unexported does not mean
inactive; exported does not establish exclusive ownership. Individual state
files are sequential observations, not an atomic electrical snapshot. The
tool never exports/unexports, enables/disables, binds a driver, mounts a
filesystem or invokes vendor code. The current isolated laboratory provider
has no OF identity; without a separately reviewed OF/resource publication
contract this reader will report it as unidentified, not guess its route.

Optional offline pad interpretation requires a **regular file of exactly
4096 bytes**, explicit SHA-256, base `0x03001000`, and little endianness:

```sh
python3 cv1835_pwm_discovery.py --sysfs-root copied-sysfs \
  --pad-snapshot captured-pad-window.bin \
  --pad-snapshot-sha256 REPLACE_WITH_EXACT_LOWERCASE_SHA256 \
  --pad-snapshot-base 0x03001000 --pad-snapshot-endian little
```

No acquisition mechanism is provided; this does not authorize collecting
MMIO. The tool does not open `/dev/mem` or any device node. File reads are
bounded, special files/snapshot symlinks are rejected, and sysfs symlinks
must resolve within the selected root. This is diagnostic software, not a
privileged security boundary against concurrently replaced path ancestors.

Pad decoding uses the exact held `cvi_pinmux` tables, same-tree CV1835-only
headers and S37/Braiins script joins recorded in `CV_PINMUX_NEXT.md` and its
evidence. The low three bits select functions; raw full words and upper bits
remain visible and uninterpreted. The known stock PWM-tach and Braiins
GPIO-tach selector policies are distinguished from mixed/other states.
Neither a selector match nor all-zero pad bytes establish PWM-controller
OE, `+0x44`, polarity, reset, clock/pad ownership, physical freshness or safe
output state. The result always grants no runtime admission.

Tests use temporary filesystem trees and synthetic snapshots. The evidence
also replays actual held DT property bytes with deliberately changed global
indices. No hardware has been contacted. Run:

```sh
python3 -m unittest discover -s . -p test_discovery.py -v
```

[Support DCENT_OS development](https://d-central.tech/fund/)
