# Isolated CV1835 eight-pad pinctrl laboratory owner

Original first-party portable masked-update/ownership model and Linux 5.10
adapter. This directory is unintegrated. It changes no kernel config, DT,
image, frozen PWM provider or discovery component; no module is loaded.

The exact eight pads, relative offsets and low-three-bit selector fields are
bound to the held CV1835 utility and the pinned CV1835-only source headers in
`CV_PINMUX_NEXT.md`. Fourteen unique named functions describe sixteen valid
pad/function pairs. PWM14/15 each have two legal pad groups with different
selector values; a function number is not itself the hardware selector.
Groups and local pin numbers 0–7 are this provider's identifiers, not physical
GPIO numbers or borrowed pinctrl IDs. Only each pad's witnessed PWM and GPIO
selector is supported. No UART/I2C/native selector or other pad is invented.

## Laboratory admission

No OF table/alias, DT map parser, module parameter, platform-device creator,
GPIO range or board policy is provided. A future separately reviewed harness
must create `dcent-cv1835-pinctrl-lab` with the **exact** memory window
`0x03001000`/4096 bytes and versioned `pad-lab-platform.h` data, without an OF
node. It must externally establish CV1835 resource identity, exclusive fencing
of all eight pads/legacy users, valid readable masked-update semantics and
quiesced downstream consumers throughout mux transitions. It must manage the
consumer/platform-device lifetime, releasing all consumers before deleting
the platform device. The flags are caller assertions, not physical evidence.

Kernel resource ownership covers the whole declared pinmux window. No clock,
reset, pad state, electrical level or PWM initial-state condition is inferred.
The model admits without MMIO. It does not replay S37 or require pad words to
be zero. It never touches PWM-controller OE, `+0x44` or polarity registers.

## Accepted state and Linux ownership

Pinctrl request acquires one unowned local pad without I/O. Valid set_mux on
that lease reads its current 32-bit word and writes `(word & ~7U) | selector`,
in order under one controller mutex, preserving all other bits. Unsupported
pad/function combinations or selectors and unowned requests fail before I/O.
Free drops only the software lease and cached observation; it leaves the
configured pad value unchanged. There is no proven rollback/restore/safe-off
recipe, so free does not guess one. Reacquisition reads the current word.

Linux's pinned pinmux core tracks consumer names/use counts, calls the driver
request only for the first reference, and free only for the last reference.
The portable model therefore tracks one driver lease per pad rather than
duplicating the core's consumer reference counts. Tests replay exact core
request/free/enable/disable bodies to check this relationship and error unwind.

A read or possibly completed write error latches fault/unknown and blocks
further requests/MMIO on that model. Free and idle finish still balance
software ownership after failed set_mux. Fault persists and prevents re-admit;
there is no guessed hardware recovery. Actual readl/writel cannot report a
recoverable bus failure, so fake-I/O tests do not prove physical fault handling.

`strict=true` is deliberately scoped to requests that actually reach pinctrl.
The pinned GPIO DW-APB driver inherits `bgpio_request`, which only checks line
range and does **not** call `gpiochip_generic_request`/pinctrl. An added range
alone would not fix that. This adapter supplies no ineffective GPIO ranges;
routed GPIO request/direction callbacks return unsupported. Named XGPIOB mux
functions are accepted **pinctrl-owned selector changes**, not gpiolib line
ownership or GPIO direction/data operations. External fencing remains required.

The pinned core's `pinctrl_unregister` is void and has no active-consumer
busy gate. Normal module references are held per requested pin; sysfs
bind/unbind attributes are suppressed. The explicit lab creator must still
quiesce all consumers before platform-device deletion. Remove unregisters
(releasing any controller hogs), closes the idle model and logs a violated
lifetime contract; returning an error would not veto platform teardown.
Deliberate platform-device deletion with active consumers remains unsupported.
Suspend/freeze/poweroff are unsupported; no raw PM replay or shutdown claim.

## Build and tests

Kbuild produces only `dcent-cv1835-pinctrl.ko` from the adapter and the same
`pad-model.c` used by host tests. Compile against the exact pinned Sophgo 5.10
source/configuration in a **new private prepared-build copy**, using the real
existing built-in export set for external modpost. Do not alter sealed kernel
inputs or suppress missing imports.

Host tests check sixteen named mapping edges, eighty exact ordered RMW traces
across all eight pads, upper-bit/neighbor preservation, unsupported selectors,
ownership conflicts, read/write faults and balanced lifecycle. The separate
kernel lifecycle replay checks exact pinned core bodies with inert host stubs;
it does not execute GPIO/MMIO or qualify concurrency. Actual commands, pins,
results and remaining physical limitations are in `CV_PINCTRL_PROVIDER.md`
and its evidence. No GPIO namespace or board support is promoted here.

[Support DCENT_OS development](https://d-central.tech/fund/)
