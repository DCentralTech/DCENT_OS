# Isolated CV1835 PWM laboratory provider

This directory is original first-party source derived from the held CV183x
module's observed behavior, with a shared portable transition/count model.
It is **not integrated** into any kernel configuration, DT, Buildroot hook,
bootstrap producer or image. It has no OF compatible alias, module parameter,
new board binding or automatic hardware selection. No module has been loaded.

The held input and exact instruction references are in
. All relative register
offsets/order originate in that exact module. `+0x44` remains an unnamed raw
register; its latch semantics, reserved bits, readback, waveform levels and
endpoint behavior are not invented here. No CV180/181/182 constants are used.

## Admission and ownership

A future reviewed lab harness must explicitly create a platform device named
`dcent-cv183x-pwm-lab` with the exact CV1835 memory resource, unnamed input
clock and `pwm-lab-platform.h` data. No such harness or DT registration is
provided. The contract requires exclusive ownership of all four local
channels, externally verified inactive outputs, an owned stable clock and
externally established zero values for the complete shared `+0x44`, OE and
polarity state. The flags are caller assertions, not hardware proof. Physical
initial-state verification and pad ownership remain pending.

The adapter obtains kernel resource ownership and clock-rate exclusivity;
it does not read undocumented registers or attempt a reset/init recipe.
Only a successfully admitted model can emit output writes. All raw shared
masks remain consistent with its own transitions; capture and foreign users
are excluded. Initial nonzero state, partial channel ownership and unchecked
channel counts are outside this contract.

## Accepted transitions

Enabled normal-polarity states require `0 < duty < period <= INT_MAX` ns,
positive clock rate, checked 64-bit arithmetic, 2..U32_MAX period counts and
strictly interior quantized duty counts. There is no silent endpoint clamp.
All validation precedes writes. Accepted enable/update uses the exact held
five-write ordering: channel period, comparison, `+0x44` bit clear, OE bit set,
`+0x44` bit set. Other local channel bits come from the known owned mask.

Disabling an active channel uses the held four-write order: OE mask, `+0x44`
mask, period=1, comparison=2. This does not assert a measured electrical pad
level. An already inactive channel needs no writes. A disabled request may
carry zero duty; it does not represent an enabled 0% waveform. Capture,
inverted polarity and enabled 0/100% requests return explicit unsupported
errors before MMIO. All PM suspend/freeze/poweroff requests are unsupported;
there is no raw 512-byte register replay.

The caller serializes the core. The adapter uses one controller mutex and
ordered `writel`; it does not use relaxed stores or guessed read-modify-write
semantics. A detected clock-rate mismatch while any channel is active is a
retryable range rejection with no state/write changes; disabling all channels
allows a new rate in the portable model. Kernel clock-rate exclusivity should
prevent that mismatch under the admitted adapter contract.

A write callback failure can be partial: the model latches unknown/faulted,
does not commit a new mask/count state, and refuses further writes/re-admission
on that model. It never guesses a rollback. Real kernel `writel` has no
recoverable error return, so the mock fault coverage does not prove physical
bus-error recovery.

## Linux lifecycle

The adapter uses the pinned 5.10 `.apply` API, named 64-bit state fields and
per-chip local channel indices. Free explicitly disables a known active
channel. `.request` validates the model, and `.get_state` refreshes the PWM
framework from owned software state, including enabled=false after free.
This matters because the pinned `pwm_put` leaves its framework state cached,
and `pwm_apply_state` short-circuits identical cached requests. The state hook
reports the model's count-derived nanosecond values/known enabled mask, not
an undocumented register readback or measured waveform.

Snapshot period uses `ceil(N*1e9/rate)` and duty uses
`ceil(D*reported_period/N)`. Both values must explicitly reproduce the accepted
period/duty counts through the config equations **before any write**. An
unrepresentable snapshot is rejected. Tests include awkward prime and >1 GHz
synthetic clocks, integer period/count limits, reapply and free/reacquire;
round-trip math does not establish physical counter reload semantics.

Removal first unregisters the PWM chip, then quiesces any remaining owned
channels, releases the model and balances clock ownership. Once unregistered,
it completes resource cleanup and returns success, logging an unexpected
quiescence error rather than returning a contradictory unregister failure.
Such an error does not certify electrical safe-off. Busy registration removal
returns the framework error before teardown. No physical lifecycle is qualified.

## Build and checks

`Makefile` builds only the external `dcent-cv183x-pwm.ko` from the provider and
the **same** `pwm-model.c` used by host tests. Use a private module source copy
and private copy of the exact prepared Sophgo 5.10 build; never direct Kbuild
at the sealed producer output. An Image-only prepared build supplies
`vmlinux.symvers`; its existing built-in exports can be copied to the private
build's `Module.symvers` for this module's actual modpost symbol validation.
No missing-symbol warning override or fabricated exports are permitted.

`test-model.c` exercises accepted ordered traces on all four channels, neighbor
preservation, arithmetic/error boundaries, lifecycle and partial-write faults.
The investigation's host API replay also compiles the exact pinned kernel
request/put/apply functions with inert host stubs and a bridge to this same
model. It must reproduce the stale-cache problem without `.get_state` and
verify reacquisition with state synchronization. Host checks use strict
warnings plus AddressSanitizer/UndefinedBehaviorSanitizer. Actual commands,
source/header pins and results are in `CV_PWM_PROVIDER.md` and its evidence.

This is a compiled/testable source port and adapter boundary, not a published
firmware or a hardware-support promotion. Next evidence is exact CV1835 initial
state/pad ownership and measured accepted waveform/disable behavior, followed
by a reviewed lab admission producer. Broader endpoint/polarity/capture/PM
support requires its own register and lifecycle evidence.

[Support DCENT_OS development](https://d-central.tech/fund/)
