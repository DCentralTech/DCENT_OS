//! Boot-time hardware-watchdog custody protocol (adversarial campaign
//! 2026-11-03, finding B-02).
//!
//! Pure protocol SSOT shared by two independent implementers that must agree
//! byte-for-byte without sharing code:
//!
//! - the init-level custodian
//!   `br2_external_dcentos/board/common/rootfs-overlay/etc/init.d/S13watchdog_custody`
//!   (shell), which arms `/dev/watchdog` at S13 and feeds it until the mining
//!   daemon takes over, and
//! - `dcentrald`'s engine-admission watchdog open (`daemon.rs`
//!   `open_watchdog_with_custody_handoff`), which publishes the handoff
//!   request and retries its open while the single-open device is still held
//!   by the custodian's feeder.
//!
//! # Why a protocol at all
//!
//! `dcentrald` arms the watchdog only at mining-engine admission, which can be
//! minutes into boot and never happens on management-only images, on
//! `[watchdog] enabled = false` bring-up configs, or on crash-latched boots —
//! leaving the kernel-to-engine window and every management image
//! watchdog-silent (finding B-02). An init-level custodian closes that window,
//! but the Linux watchdog device is **single-open**: while the custodian's
//! feeder holds the descriptor, the daemon's open fails `EBUSY` and — worse —
//! the daemon's existing failure path merely *warns and continues without a
//! watchdog*. The custodian must therefore yield the descriptor *before* the
//! daemon's open settles, without a feed gap and without either side writing
//! the Linux magic-close byte `'V'` (a magic close disarms `WDIOF_MAGICCLOSE`
//! drivers; an unexpected plain close is the fail-safe that keeps them armed).
//!
//! # The exact law (see the S13 header for the shell-side wording)
//!
//! 1. The custodian arms early, guarded on the real existence of the device
//!    node, with a generous timeout (`CUSTODY_FEED_INTERVAL_S` feeding).
//! 2. Custodian feeding proves only box-level liveness. The daemon's
//!    stall-gated mining-liveness feed stays the only mining watchdog.
//! 3. The daemon publishes `handoff-request` (plus its pid in `owner`)
//!    immediately before its open and retries the open while `EBUSY` for up
//!    to `HANDOFF_OPEN_DEADLINE`. The custodian polls at
//!    `CUSTODIAN_POLL_INTERVAL_S`, then kills its feeder with SIGKILL
//!    (uncatchable: no signal handler can write `'V'`), so a
//!    `WDIOF_MAGICCLOSE` driver stays armed across the handoff and the
//!    daemon's open re-times the window and kicks immediately.
//! 4. When the daemon owner pid dies, the custodian re-takes box-level
//!    custody. Hardware re-admission stays the session latch's decision
//!    (finding B-01 — a separate lane that this protocol deliberately does
//!    not touch).
//! 5. Neither side ever writes `'V'` casually; the only closes are SIGKILL
//!    death, the deliberate handoff close, and the daemon's typed admitted
//!    teardown.
//!
//! Markers live under `/run` (tmpfs): per-boot by construction, never
//! persisted, and never visible to a stale daemon after a reboot.
//!
//! This module is a pure planner (registry law: common owns no I/O). The
//! daemon owns the marker writes; the shell script owns its own writes.

use std::time::Duration;

/// Custody marker directory (tmpfs `/run`, per-boot).
pub const CUSTODY_MARKER_DIR: &str = "/run/dcentos/watchdog-custody";

/// One-shot daemon-to-custodian trigger: "yield the device now".
///
/// The daemon writes this immediately before its watchdog open and removes it
/// once the open settles (success or give-up). The custodian only ever reads
/// and removes the stale `owner` copy; it never writes this marker.
pub const HANDOFF_REQUEST_MARKER: &str = "/run/dcentos/watchdog-custody/handoff-request";

/// The daemon pid that currently owns the device (`"<pid>\n"`).
///
/// Written by the daemon together with the request; retained for the whole
/// ownership so the custodian can watch owner liveness for the re-take law.
pub const OWNER_MARKER: &str = "/run/dcentos/watchdog-custody/owner";

/// How long the daemon retries its single-open while the device is `EBUSY`.
///
/// Must stay comfortably above the custodian's
/// [`CUSTODIAN_POLL_INTERVAL_S`] (poll + SIGKILL + this retry cadence is the
/// whole handoff latency); the source-contract test below pins that relation.
pub const HANDOFF_OPEN_DEADLINE: Duration = Duration::from_secs(10);

/// Delay between daemon open retries while `EBUSY`.
pub const HANDOFF_OPEN_RETRY_DELAY: Duration = Duration::from_millis(250);

/// Custodian poll cadence, in seconds (also the script's `sleep` argument).
///
/// Kept as `u64` seconds so the identical literal is pinned into the shell
/// script by the contract test.
pub const CUSTODIAN_POLL_INTERVAL_S: u64 = 1;

/// Custody feed cadence, in seconds (also the script's `-t` argument).
///
/// 5 s matches the proven stock-Amlogic / Braiins kick cadence and stays
/// inside the narrowest driver timeout clamp on shipped boards (meson ~8 s).
pub const CUSTODY_FEED_INTERVAL_S: u64 = 5;

/// Requested custody timeout, in seconds (also the script's `-T` argument).
///
/// B-02 fix lane asks for a generous `>= 90 s` window; drivers clamp to their
/// maximum and the feed cadence stays inside every clamp.
pub const CUSTODY_TIMEOUT_S: u64 = 120;

/// Pure retry decision for the daemon-side handoff open loop.
///
/// `Some(wait)` = the open is still inside the handoff window and the device
/// is busy: wait this long and open again. `None` = give up (the caller must
/// retire the markers and fall back to the existing warn-and-continue path).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyHandoffPolicy {
    pub open_deadline: Duration,
    pub retry_delay: Duration,
}

impl CustodyHandoffPolicy {
    pub const fn new(open_deadline: Duration, retry_delay: Duration) -> Self {
        Self {
            open_deadline,
            retry_delay,
        }
    }
}

impl Default for CustodyHandoffPolicy {
    fn default() -> Self {
        Self::new(HANDOFF_OPEN_DEADLINE, HANDOFF_OPEN_RETRY_DELAY)
    }
}

/// Decide the next daemon-side action after a busy open attempt.
///
/// `busy_elapsed` is time since the handoff request was published. A busy
/// device inside the deadline retries after [`HANDOFF_OPEN_RETRY_DELAY`];
/// a busy device past the deadline — and any non-busy error — gives up.
pub fn handoff_retry_wait(
    policy: &CustodyHandoffPolicy,
    busy_elapsed: Duration,
) -> Option<Duration> {
    if busy_elapsed < policy.open_deadline {
        Some(policy.retry_delay)
    } else {
        None
    }
}

/// Marker lifecycle decision for the daemon after its open settles.
///
/// On success the request marker is retired (the custodian stops waiting for
/// it) while the `owner` marker is kept (the custodian watches the pid for
/// the re-take law). On give-up both markers are removed so the custodian —
/// if it is still alive — resumes box-level feeding instead of waiting on a
/// daemon that never took the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffMarkerDisposition {
    /// Open succeeded: remove `handoff-request`, keep `owner`.
    RetainOwner,
    /// Open gave up: remove both markers.
    ClearAll,
}

/// Pure marker disposition for a settled handoff open.
pub fn handoff_marker_disposition(open_succeeded: bool) -> HandoffMarkerDisposition {
    if open_succeeded {
        HandoffMarkerDisposition::RetainOwner
    } else {
        HandoffMarkerDisposition::ClearAll
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCRIPT: &str = include_str!(
        "../../../br2_external_dcentos/board/common/rootfs-overlay/etc/init.d/S13watchdog_custody"
    );
    const DAEMON: &str = include_str!("../../dcentrald/src/daemon.rs");

    fn line_of(needle: &str) -> usize {
        SCRIPT
            .lines()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("S13watchdog_custody is missing {needle:?}"))
    }

    #[test]
    fn handoff_retry_wait_stops_at_the_deadline() {
        let policy = CustodyHandoffPolicy::default();
        assert_eq!(
            handoff_retry_wait(&policy, Duration::from_secs(0)),
            Some(HANDOFF_OPEN_RETRY_DELAY)
        );
        assert_eq!(
            handoff_retry_wait(&policy, HANDOFF_OPEN_DEADLINE - Duration::from_millis(1)),
            Some(HANDOFF_OPEN_RETRY_DELAY)
        );
        assert_eq!(handoff_retry_wait(&policy, HANDOFF_OPEN_DEADLINE), None);
        assert_eq!(
            handoff_retry_wait(&policy, HANDOFF_OPEN_DEADLINE + Duration::from_secs(1)),
            None
        );
    }

    #[test]
    fn marker_disposition_keeps_owner_only_on_success() {
        assert_eq!(
            handoff_marker_disposition(true),
            HandoffMarkerDisposition::RetainOwner
        );
        assert_eq!(
            handoff_marker_disposition(false),
            HandoffMarkerDisposition::ClearAll
        );
    }

    /// B-02 ordering pin: the custodian must run before the legacy PIC
    /// bootstrap (zynq S15pic_boot), before board setup (amlogic/beaglebone
    /// S37*), before S45persistent, and before the mining daemon supervisor
    /// (S82dcentrald) on every board's SysV sequence.
    #[test]
    fn custodian_sorts_before_every_mining_surface_script() {
        let name = "S13watchdog_custody";
        for later in [
            "S15pic_boot",
            "S37board_setup",
            "S37bitmainer_setup",
            "S45persistent",
            "S49s19k-postinstall-witness",
            "S82dcentrald",
            "S99upgrade",
            "S99verify",
        ] {
            assert!(
                name < later,
                "init ordering regression: {name} must sort before {later}"
            );
        }
    }

    /// Existence pin: the device guard must gate the ONLY path that can
    /// start a feeder (the single `dcent_custody_loop &` invocation sits
    /// after the guarded no-op exit), and node materialization must be a
    /// character-device check fed by sysfs-declared device numbers (never a
    /// blind mknod of guessed numbers).
    #[test]
    fn existence_guard_precedes_every_device_action() {
        let guard_helper = line_of("dcent_watchdog_node_ready() {");
        let loop_def = line_of("dcent_custody_loop() {");
        let guard_call = line_of("if ! dcent_watchdog_node_ready; then");
        let noop_exit = line_of("boot-time watchdog custody not assumed");
        let loop_spawn = line_of("dcent_custody_loop &");
        let applet_spawn = line_of("watchdog -T \"$CUSTODY_TIMEOUT_S\"");
        let fallback_open = line_of("exec 3>/dev/watchdog");

        // The loop (which owns both feeder spawns, inside its body) is
        // reachable ONLY through the one guarded invocation in `start)`.
        assert!(guard_helper < loop_def, "helpers precede the loop definition");
        assert_eq!(
            SCRIPT
                .lines()
                .filter(|line| line.contains("dcent_custody_loop &"))
                .count(),
            1,
            "exactly one loop invocation may exist"
        );
        assert!(
            guard_call < noop_exit && noop_exit < loop_spawn,
            "the no-op exit must sit between the guard and the loop spawn"
        );
        assert!(
            applet_spawn > loop_def && fallback_open > loop_def,
            "both feeder spawns must live inside the loop body"
        );
        // mknod only ever uses sysfs-declared major/minor, never a guess.
        for line in SCRIPT.lines() {
            let code = line.trim_start();
            if code.starts_with("mknod") {
                assert!(
                    code.contains("dcent_numbers"),
                    "blind mknod of guessed device numbers is forbidden: {code}"
                );
            }
        }
        assert!(SCRIPT.contains("mknod -m 600 /dev/watchdog c \"${dcent_numbers%:*}\""));
    }

    /// Handoff-marker pin: the script must bind exactly the shared marker
    /// directory (byte-equal to the daemon constant) and compose both marker
    /// files from it, and must publish neither of them itself.
    #[test]
    fn script_markers_match_the_daemon_side_constants() {
        assert!(SCRIPT.contains(&format!("CUSTODY_DIR=\"{CUSTODY_MARKER_DIR}\"")));
        let request_name = HANDOFF_REQUEST_MARKER
            .rsplit('/')
            .next()
            .unwrap_or("handoff-request");
        let owner_name = OWNER_MARKER.rsplit('/').next().unwrap_or("owner");
        assert!(SCRIPT.contains(&format!(
            "HANDOFF_REQUEST=\"$CUSTODY_DIR/{request_name}\""
        )));
        assert!(SCRIPT
            .contains(&format!("OWNER_MARKER=\"$CUSTODY_DIR/{owner_name}\"")));
        // The custodian reads/removes the request but never creates it.
        let request_writes = SCRIPT
            .lines()
            .any(|line| line.contains("> \"$HANDOFF_REQUEST\"")
                || line.contains("touch \"$HANDOFF_REQUEST\""));
        assert!(
            !request_writes,
            "the custodian must never publish the daemon's handoff request"
        );
    }

    /// Timing pin: the custodian poll cadence and the daemon retry window are
    /// coupled — the poll must fit inside the daemon deadline several times
    /// over, and the feed cadence/timeout literals must equal the constants.
    #[test]
    fn script_cadences_match_the_daemon_side_policy() {
        assert!(SCRIPT.contains("CUSTODY_POLL_INTERVAL_S=1"));
        assert_eq!(CUSTODIAN_POLL_INTERVAL_S, 1);
        assert!(
            HANDOFF_OPEN_DEADLINE.as_secs() >= 5 * CUSTODIAN_POLL_INTERVAL_S,
            "the daemon retry window must dwarf the custodian poll cadence"
        );
        assert!(SCRIPT.contains("CUSTODY_TIMEOUT_S=120"));
        assert!(SCRIPT.contains("CUSTODY_FEED_INTERVAL_S=5"));
        assert_eq!(CUSTODY_TIMEOUT_S, 120);
        assert_eq!(CUSTODY_FEED_INTERVAL_S, 5);
        assert!(CUSTODY_TIMEOUT_S >= 90, "B-02 fix lane asks for >= 90 s");
        assert!(CUSTODY_FEED_INTERVAL_S * 2 < CUSTODY_TIMEOUT_S);
    }

    /// Close-semantics pin: the feeder is only ever killed with SIGKILL, the
    /// only device write is the fallback's NUL keepalive byte, no line ever
    /// writes the letter V toward the device, and the stop path leaves the
    /// device to the kernel.
    #[test]
    fn feeder_death_is_uncatchable_and_magic_close_is_never_written() {
        assert!(SCRIPT.contains("kill -9 \"$(cat \"$FEEDER_PIDFILE\" 2>/dev/null)\""));
        assert!(!SCRIPT.contains("kill -TERM"));
        assert!(!SCRIPT.contains("kill -s TERM"));
        assert!(!SCRIPT.contains("kill -15"));
        // Every non-comment line that redirects into the device or the held
        // descriptor must be exactly the fallback's plain open or the
        // one-byte NUL keepalive; nothing else may ever write toward it.
        for line in SCRIPT.lines() {
            let code = line.trim_start();
            if code.starts_with('#') {
                continue;
            }
            let writes_device = code.contains(">/dev/watchdog")
                || code.contains("> /dev/watchdog")
                || code.contains(">&3");
            if writes_device {
                assert!(
                    code.contains("exec 3>/dev/watchdog")
                        || code.contains("printf '\\000' >&3"),
                    "unexpected device write in S13: {code}"
                );
            }
        }
        assert!(SCRIPT.contains("printf '\\000' >&3"));
        assert!(SCRIPT.contains("no magic close written"));
    }

    /// Daemon wiring pin: `prepare_watchdog_kicker` must route the open
    /// through the handoff protocol and use these constants for the markers,
    /// so a silent regression to a bare `Watchdog::open()` (EBUSY against the
    /// custodian, daemon left watchdog-less on mining images) fails here.
    #[test]
    fn daemon_open_is_routed_through_the_handoff_protocol() {
        assert!(DAEMON.contains("fn open_watchdog_with_custody_handoff"));
        assert!(DAEMON.contains("dcentrald_common::init_watchdog_custody"));
        assert!(DAEMON.contains("HANDOFF_REQUEST_MARKER"));
        assert!(DAEMON.contains("OWNER_MARKER"));
        assert!(DAEMON.contains("handoff_retry_wait"));
        assert!(DAEMON.contains("EBUSY"));
        // The bounded retry must retire the markers on BOTH outcomes so the
        // custodian never waits on a settled daemon.
        assert!(DAEMON.contains("handoff_marker_disposition"));
    }

    /// Platform pin: the custodian is shipped in the common overlay that all
    /// product defconfigs install first, so every family gets the guarded
    /// no-op even where no watchdog node exists.
    #[test]
    fn custodian_is_shipped_in_the_common_overlay() {
        assert!(SCRIPT.starts_with("#!/bin/sh"));
        assert!(!SCRIPT.contains("\r\n"));
    }
}
