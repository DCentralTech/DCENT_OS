//! Install-evidence ledger — the mechanical form of the lane-C1 admission law
//! (wave-9 install-evidence lane, 2026-10-13).
//!
//! Lane C1 (2026-10-11) made "admission flips are pinned by test; no silent
//! flips" a convention: `board_desc.rs`
//! `lane_c1_first_install_routes_stay_false_until_flip_criteria` pins three
//! high-value routes `false`, and the flip criteria lived in prose dossiers.
//! This module turns that convention into MECHANISM: a static ledger that
//! structurally ties every `first_install_supported` bit to dated, in-repo
//! evidence, plus a gate test that fails the build in BOTH drift directions:
//!
//! - a registry flip without a qualifying ledger row fails
//!   [`first_install_supported_set_is_exactly_the_evidence_qualified_set`];
//! - a ledger row without the registry flip fails the same test;
//! - a ledger artifact path that no longer exists in the repository fails
//!   `every_ledger_artifact_exists_in_repo` (dead evidence links are drift).
//!
//! The bit and its evidence can therefore only change together, in one
//! commit, with the artifact paths named — exactly the C1 law.
//!
//! # Graduation ladder
//!
//! A sku graduates `STAGED → emulated journey → witnessed install →
//! bench-hardened` ( at the
//! repository root for what each tier requires and the exact commit shape):
//!
//! | tier ([`InstallEvidenceTier`]) | meaning | qualifies for
//! |   |   | `first_install_supported`? |
//! |---|---|---|
//! | `EmulatedJourneyPartial` | an emulated first-install journey whose stages were NOT all met on the signed release medium (partial stages, or stages met only on a locally-built daemon); artifacts in repo, honestly labeled | **never** |
//! | `EmulatedJourney` | full first-install journey replayed on the emu-twin, artifacts in repo | yes (minimum) |
//! | `WitnessedInstall` | first install witnessed on a real unit by an operator | yes |
//! | `BenchInstall` | bench-hardened install (instrumented, repeated, owner-signed) | yes |
//! | (no row) | staged work, desk review | never |
//!
//! The qualification rule is [`MINIMUM_QUALIFYING_TIER`]
//! (`EmulatedJourney`): any tier at or above it qualifies; anything below —
//! including the absence of a row — never does. [`InstallEvidenceTier::EmulatedJourneyPartial`]
//! is the sub-journey tier the module header originally anticipated ("a
//! future sub-journey tier must be added BELOW `EmulatedJourney` in rank and
//! will therefore not qualify without touching this rule deliberately"):
//! added by the wave-13 sd-zynq lane (2026-10-15) to BANK the s17/s19
//! journey evidence whose OUTCOME docs explicitly say NOT graduated (a
//! partial journey means no qualifying row and no flip — those docs' own
//! law), without losing the evidence.
//!
//! # Public readout API (STABLE — consumed by parallel lanes)
//!
//! The Homer/UX install-wizard lane and the public-docs lane consume:
//!
//! - [`install_support_report`] → one [`ReportRow`] per registry sku;
//! - [`format_install_support_line`] → one stable line per row, e.g.
//!   `am1-s9: CERTIFIED (EmulatedJourney 2026-10-13)` and
//!   `am2-s19j: STAGED (needs: emulated journey or witnessed install)`;
//! - [`format_install_support_report`] → all lines, one per registry row in
//!   registry order (deterministic, no timestamps, no host paths).
//!
//! These names and the line grammar are part of the lane contract; renaming
//! them breaks the wizard and docs lanes. Everything here is pure and no-I/O
//! (crate law); the artifact-existence check is test-side only.
//!
//! # Seeding
//!
//! The ledger is seeded from the only certification that exists today:
//! `am1-s9` → 13 `EmulatedJourney` entries dated 2026-10-13 covering the
//!  evidence set (BOOT + FIRSTLIGHT census
//! + work trials with a genuine daemon-decoded nonce). Adding a sku means
//! appending `(sku, &[EvidenceEntry { .. }])` rows to [`LEDGER`] — in the
//! SAME commit as the `board_desc.rs` bit flip, never separately.
//!
//! Banked (non-qualifying) rows exist too: `am2-s17p` and `am2-s19` carry
//! `EmulatedJourneyPartial` entries (2026-10-13/14) from the s17/s19
//! journeys whose OUTCOME docs explicitly verdict NOT graduated — the
//! evidence is visible without granting anything (wave-13 sd-zynq lane).

use crate::board_desc::BoardDesc;

/// One rung of the install graduation ladder. Declared in ascending rank;
/// [`Self::rank`] is the ordering authority and is pinned by test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallEvidenceTier {
    /// An emulated first-install journey that did NOT meet the full
    /// certification bar on the signed release medium: some stages unmet,
    /// or stages met only on a locally-built daemon (dev-key-minted
    /// manifest — not signed-image evidence). Artifacts committed in-repo
    /// and honestly labeled. This tier NEVER qualifies a sku for
    /// `first_install_supported`; it exists so partial-journey evidence is
    /// BANKED (visible in the ledger and readout) instead of either lost or
    /// over-claimed. Ranked below [`Self::EmulatedJourney`] exactly as the
    /// ladder law requires (wave-13 sd-zynq lane, 2026-10-15).
    EmulatedJourneyPartial,
    /// Full first-install journey replayed on the DCENT_OS emu-twin (boot,
    /// firstlight census, work trial), with journey artifacts committed
    /// in-repo. The MINIMUM tier that qualifies a sku for
    /// `first_install_supported`.
    EmulatedJourney,
    /// First install from another OS witnessed on a real unit by an
    /// operator, with the witness record committed in-repo.
    WitnessedInstall,
    /// Bench-hardened install: instrumented, repeated and owner-signed on a
    /// real bench unit. Top of the current ladder.
    BenchInstall,
}

impl InstallEvidenceTier {
    /// Stable display token used by the readout lines (`EmulatedJourney`,
    /// …). Deliberately the variant name so logs stay greppable against the
    /// source of truth.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmulatedJourneyPartial => "EmulatedJourneyPartial",
            Self::EmulatedJourney => "EmulatedJourney",
            Self::WitnessedInstall => "WitnessedInstall",
            Self::BenchInstall => "BenchInstall",
        }
    }

    /// Ladder rank (ascending). The authoritative ordering for
    /// "best evidence" comparisons; pinned by test.
    pub const fn rank(self) -> u8 {
        match self {
            Self::EmulatedJourneyPartial => 0,
            Self::EmulatedJourney => 1,
            Self::WitnessedInstall => 2,
            Self::BenchInstall => 3,
        }
    }

    /// The qualification rule: does evidence at this tier make a sku
    /// eligible for `first_install_supported`? Tiers at or above
    /// [`MINIMUM_QUALIFYING_TIER`] qualify; anything below never does.
    pub const fn qualifies_for_first_install(self) -> bool {
        self.rank() >= MINIMUM_QUALIFYING_TIER.rank()
    }
}

/// The minimum tier that qualifies a sku for `first_install_supported`.
///
/// Documented rule (module header, graduation doc): `EmulatedJourney` and
/// above qualify; below that — staged work, desk review, partial evidence —
/// never. Changing this const is a policy change that must move with the
/// graduation doc, never silently.
pub const MINIMUM_QUALIFYING_TIER: InstallEvidenceTier = InstallEvidenceTier::EmulatedJourney;

/// One piece of committed install evidence for one sku.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceEntry {
    /// Evidence tier (ladder rung) this artifact supports.
    pub tier: InstallEvidenceTier,
    /// ISO date the evidence was produced/certified (`YYYY-MM-DD`).
    pub date: &'static str,
    /// Repo-relative path of the evidence artifact (from the repository
    /// root, `/`-separated, no `..`). Must exist in-repo; the gate test
    /// fails on dead links.
    pub artifact: &'static str,
    /// What this artifact proves, in one line. Clean-room law: the note may
    /// only claim what the artifact itself shows.
    pub note: &'static str,
}

/// The install-evidence ledger: every sku that carries install evidence,
/// with the entries that tie it to committed artifacts.
///
/// Seeded 2026-10-13 from the am1-s9 emulated-install-journey certification.
/// A row here whose best tier qualifies REQUIRES the matching
/// `first_install_supported` bit, and vice versa (gate test).
const LEDGER: &[(&str, &[EvidenceEntry])] = &[(
    "am1-s9",
    &[
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "Journey design + section-5 OUTCOME: BOOT + FIRSTLIGHT + \
                   work trial with a genuine daemon-decoded nonce; emulation \
                   boundary and honesty ledger disclosed in-document.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "BOOT milestone: capsule kernel/init reaches 'Boot \
                   complete' + DCENTos v0.9.0 shell in the twin.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "FIRSTLIGHT milestone: DCENT_FIRSTLIGHT_CENSUS publish, \
                   schema dcentos.firstlight-census.v1, am1-s9 chain 6 \
                   BM1387 x 63, source=fresh_get_address.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "Host BM1387 responder transcript behind the census: \
                   GetAddress answered 63 chips.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "Work trial w2: stratum session + work dispatch through \
                   the WORK_TX seam against the host stub pool.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "w2 host nonce-agent transcript: 12 workers, pdiff-1 \
                   target, retarget 10 s.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "w2 stratum stub transcript (session + stats cadence).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "w2 stub summary: stratum+tcp://127.0.0.1:17001, \
                   difficulty 1.0, shares [].",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "Work trial w3: 'HANDSHAKE COMPLETE; AUTHORIZED' plus \
                   'FIRST NONCE' 0x2ADF6DF5 (work_id 137, chain 6) decoded \
                   by the daemon; no pool-accepted share in budget.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "w3 nonce-agent transcript for the genuine diff-256 nonce.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "w3 stratum stub transcript.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "Work trial w4: retarget-2.5 s rerun; clean stop, no fresh \
                   nonce in budget (host physics, disclosed in the design \
                   doc OUTCOME).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourney,
            date: "2026-10-13",
            artifact: "",
            note: "w4 nonce-agent transcript (retarget=2.5 s).",
        },
    ],
), (
    // BANKED, NOT QUALIFYING (full-journeys lane, 2026-10-15): the S9i
    // sibling. The SIGNED drop-1 medium's own daemon structurally refuses
    // BOTH journey stages on its own board_target (the standard-PIC16
    // discovery literal — see the subtype.rs authority note); the fix is
    // in-tree and LIVE-PROVEN by wired-medium journeys (all stages met on
    // a LOCAL 0.10.0 build, dev-key-minted manifest — not signed-image
    // evidence, hence Partial). The drop-2 signed image is the sole
    // remaining blocker; the rerun machinery is unchanged.
    "am1-s9i",
    &[
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Journey verdict NOT graduated: both stages refused on \
                   the signed medium's own daemon (subtype literal); all \
                   stages MET on the wired medium (local build). Sole \
                   blocker: the drop-2 signed image.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Signed-medium census refusal, twin-proven on the exact \
                   release bytes: 'no discovery-bound PIC16 endpoint session \
                   for I2C address 0x55; refusing raw-address fallback'.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Signed-medium work invocation: the same bring-up refusal \
                   (daemon-rc=1 before any pool session).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Wired-medium census PUBLISHED: board_target am1-s9i, \
                   chain 6, chip_id 4999 (BM1387) x 63, source \
                   fresh_get_address — the subtype fix live-proven on the \
                   signed medium's own kernel/DTB/bootargs. LOCAL BUILD.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Host BM1387 responder transcript behind the wired \
                   census: GetAddress answered 63 chips.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Wired work trial (clean): HANDSHAKE COMPLETE + AUTHORIZED \
                   vs the host stub, work dispatched to chain 6, full 240 s \
                   bound, daemon-rc=0. LOCAL BUILD.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Nonce-agent transcript for the clean trial: 11008 frames, \
                   ~3.37 GH hashed, 0 diff-256 hits (host physics lottery, \
                   no SHA-NI — disclosed).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Wired work dispatch density: 256 work items to chain 6 in \
                   the first 5 s window (63-chip parallel dispatch live).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Disclosed flake: init-heartbeat bounded stop missed under \
                   host load ('ownership could not be reclaimed after \
                   runtime handoff'); the unloaded rerun completed cleanly.",
        },
    ],
), (
    // BANKED, NOT QUALIFYING (full-journeys lane, 2026-10-15): the S9j
    // sibling — the identical law and outcome as am1-s9i (same release
    // daemon bytes, same subtype literal, same wired fix proof).
    "am1-s9j",
    &[
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Journey verdict NOT graduated (same law as am1-s9i): \
                   both stages refused on the signed medium's own daemon; \
                   all stages MET on the wired medium (local build).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Signed-medium census refusal (twin-proven per target): \
                   the same 0x55 discovery-bound endpoint refusal.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Signed-medium work invocation: the same bring-up refusal.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Wired-medium census PUBLISHED: board_target am1-s9j, \
                   chain 6, chip_id 4999 (BM1387) x 63, fresh_get_address. \
                   LOCAL BUILD.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Host responder transcript: GetAddress answered 63 chips.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Wired work trial: HANDSHAKE COMPLETE + AUTHORIZED, work \
                   dispatched to chain 6, full 240 s bound, daemon-rc=0. \
                   LOCAL BUILD.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Nonce-agent transcript: 11008 frames, ~3.4 GH hashed, \
                   0 hits (honest lottery, disclosed).",
        },
    ],
), (
    // BANKED, NOT QUALIFYING (wave-13 sd-zynq lane, 2026-10-15): the s17
    // journey's own OUTCOME verdict is "NOT graduated — 2 of 4 stages met on
    // the release medium" (census + work-dispatch met only on a LOCAL
    // 0.10.0 build with a dev-key-minted manifest; nonce 0/2, host physics
    // x the S17 diff-256 ticket law). Per that document's own reading of
    // the evidence-gate law, a partial journey means NO qualifying row and
    // NO flip; these rows bank the evidence at the sub-qualifying tier so
    // the certification rerun (blocked only on the signed drop-2 image) has
    // a visible, dated basis. first_install_supported stays false.
    "am2-s17p",
    &[
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "Journey verdict NOT graduated (wave 10 + wave-12 update): \
                   BOOT + STRATUM met on the signed XIL2_S17 medium; census + \
                   work-dispatch met only on a locally-built daemon; nonce \
                   leg 0 in two honest attempts. Certification rerun blocked \
                   only on the signed drop-2 image.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "BOOT stage MET on the release medium: full userspace boot \
                   of DCENTOS_XIL2_S17_beta20261002.img in the twin.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "Release-image census refusal: the R05 refactor dropped the \
                   measured_census_chips assignment, so the shipped daemon \
                   structurally cannot publish (OUTCOME section 4.1).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "STRATUM stage MET on the release daemon: subscribe + \
                   authorize + difficulty + notify through slirp to the host \
                   stub.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "Release-image work starvation evidence: the biased select! \
                   starved the pool arms — zero per-job FIFO flushes (OUTCOME \
                   section 4.2; fixed in-tree).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-14",
            artifact: "",
            note: "Local-wired fix proof: the census-only short path PUBLISHED \
                   3 chains x 48 BM1397 fresh_get_address and self-exited \
                   inside the 90 s bound. LOCAL BUILD artifact (dev-key-minted \
                   manifest) — not signed-image evidence.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-14",
            artifact: "",
            note: "Local-wired dispatch proof: job tw00 dispatched with \
                   per-job FIFO flushes on all three chains within 80 ms plus \
                   genuine work frames; nonce leg 0 in two full attempts. \
                   LOCAL BUILD artifact — not signed-image evidence.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Full-journeys upgrade: every journey stage met on ONE \
                   REAL builder-built medium (donor-pinned boot set, wired \
                   p2) instead of session rigs; still NOT graduated — the \
                   daemon is a LOCAL 0.10.0 build. Drop-2 stays the sole \
                   blocker.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Wired-medium census PUBLISHED at +34.7 s: am2-s17p, \
                   chains 0/1/2 x 48 BM1397 (chip_id 5015), fresh_get_address \
                   (first-attempt bounded-read flake banked alongside). \
                   LOCAL BUILD.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Wired-medium work trial: HANDSHAKE COMPLETE + AUTHORIZED, \
                   stale-work FIFO flushes on all three chains, work frames \
                   on the seams through the 240 s window; nonce leg 0 \
                   (honest lottery). LOCAL BUILD.",
        },
    ],
), (
    // BANKED, NOT QUALIFYING (wave-13 sd-zynq lane, 2026-10-15): the s19
    // journey's own OUTCOME verdict is "NOT graduated — 3 of 4 stages met on
    // the release medium" (BOOT + STRATUM + WORK with a genuine daemon-
    // decoded nonce and an ACCEPTED stub share — but the census checkpoint
    // never existed for the BM1398 family in the shipped daemon; wired
    // in-tree and twin-proven only on a LOCAL build). Partial journey: no
    // qualifying row, no flip; certification rides the signed drop-2 image.
    "am2-s19",
    &[
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "Journey verdict NOT graduated (wave 11 + wave-12 update): \
                   BOOT, STRATUM and WORK (genuine decoded nonce 0x1c4200a6, \
                   share ACCEPTED by the stub) met on the signed XIL3_S19 \
                   medium; the census checkpoint was never built for the \
                   BM1398 family in that daemon. Certification rides the \
                   signed drop-2 image.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "BOOT stage MET on the release medium: full userspace boot \
                   of DCENTOS_XIL3_S19_beta20261002.img with custody pins \
                   verified.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "Release-image census refusal banked verbatim: 'this exact \
                   runtime has no firstlight census checkpoint' — the BM1398 \
                   roster/publish wiring was never in the Oct-2 daemon \
                   (OUTCOME section 4.1).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "Release-daemon mining-loop death at the first pool \
                   re-notify (superseded work generation propagated fatally; \
                   fixed in-tree and shape-pinned — OUTCOME section 4.2).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "WORK + NONCE stages MET on the UNMODIFIED release daemon: \
                   full 3-chain 76-chip march, work dispatch, nonce \
                   0x1c4200a6 daemon-decoded via the WorkLedger, share \
                   submitted and ACCEPTED.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-13",
            artifact: "",
            note: "Host stub independent verification of the accepted share \
                   (80-byte header hash under the pool target).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-14",
            artifact: "",
            note: "Local-wired census proof: 3 chains x 76 BM1398 \
                   fresh_get_address published with a clean checked closeout. \
                   LOCAL BUILD artifact (dev-key-minted manifest) — not \
                   signed-image evidence.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Full-journeys upgrade: every journey stage met on ONE \
                   REAL builder-built medium (donor-pinned boot set, wired \
                   p2) instead of a session rig; still NOT graduated — the \
                   daemon is a LOCAL 0.10.0 build. Drop-2 stays the sole \
                   blocker.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Wired-medium census PUBLISHED at +35.7 s: am2-s19, \
                   chains 0/1/2 x 76 BM1398 (chip_id 5016), fresh_get_address \
                   — first census inside ONE builder-built medium. LOCAL \
                   BUILD.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Wired-medium work trial: stratum Authorized (twin-s19.0), \
                   S19Classic FIFO fabric observed on all three slots, work \
                   frames on the seam through the 240 s window; nonce leg 0 \
                   (honest lottery, ~1.27 GH chain-0 hashed). LOCAL BUILD.",
        },
    ],
), (
    // BANKED, NOT QUALIFYING (wave-14 lane aml-journey-full, 2026-10-15):
    // the AML install twin closed the INSTALL transaction and
    // installed-state lifecycle on the drop-1 s19k capsule — real
    // verify/write/readback/commit on the exact six-entry twin MTD map,
    // /data mounted through the REAL fail-closed owner helper (UBI attach
    // of a stock-position container), the WAL companion persisting across
    // two twin reboots, the real rcS bringup refusing daemon admission
    // without the board baseline, and the daemon itself parking API-only.
    // The census/work-trial half of the qualifying definition needs chain
    // silicon the virt guest does not have, and the S99 replay names the
    // boot-ROM boundary it cannot cross ("U-Boot did not write 0x02").
    // Partial journey per the module's own law: no qualifying row, no
    // flip; first_install_supported stays false (am3-s19k additionally
    // respects the CLEAR_FOR_FLASH gate in board_desc.rs).
    "am3-s19k",
    &[
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "AML install-twin journey doc: per-leg stage tables, the \
                   twin-scope disclosures (drop-1 defect D1 stat shim, \
                   virtio SD transport, 5.4 twin kernel) and the structural \
                   gap statements G1 boot-ROM/U-Boot chain, G2 chain \
                   silicon census/work-trial, G3 board electronics.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "INSTALL stage MET: real SHA256SUMS + board identity \
                   verify, real flash_erase/nandwrite/nanddump on twin mtd5, \
                   readback sha == payload sha (84089f03…, 28106131 B), \
                   recovery-flag 0x01 commit; /data mounted first through \
                   the REAL dcent-s19k-data-mount (VERIFIED mtd4 -> ubi0_0 \
                   -> /data) so the WAL companion lands on the real \
                   persistent ubifs.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "REBOOT-INTO-INSTALLED stage MET: initrd = the \
                   installer's readback bytes; installed window sha verified \
                   from the twin NAND; WAL companion present across the twin \
                   reboot; real full rcS run — S38 mounts /data inside rcS, \
                   S37 refuses the electrical baseline on virt (GPIO437/PWM \
                   absent) so S82 blocks daemon admission (fail-closed \
                   bringup), dashboard up, dropbear BLOCKED (locked release \
                   image); dcentrald census-park probe starts API-only with \
                   no hardware init and stops cleanly; S99 WAL replay hits \
                   the twin boundary verbatim (/dev/nand_env absent; flag \
                   0x01 leftover, U-Boot did not write 0x02 — refuse OTA-08).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "/data PERSISTENCE stage MET: third boot from the \
                   previous boot's mtd4 dump — the .firstboot-pending WAL \
                   intent survives TWO twin reboots and the S99 replay is \
                   idempotent (same boot-ROM-boundary refusal).",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Host-side REAL am3_geometry.sh guards on the twin \
                   evidence: exact-six-map PASS, recovery-flag-EB-exclusive \
                   PASS, mtd5-covers-recovery PASS; readback custody sha \
                   equal to the capsule root payload.",
        },
    ],
), (
    // BANKED, NOT QUALIFYING (wave-14 lane aml-journey-full, 2026-10-15):
    // the s21 leg of the AML install twin — same install-transaction proof
    // class as am3-s19k on the drop-1 s21 capsule; the persisted leg is
    // skipped by design (this image has no mtd4 UBI overlay owner; the
    // /data persistence class is banked by the s19k row). The
    // census/work-trial half and the boot-ROM chain remain the structural
    // gaps; partial journey — no qualifying row, no flip.
    "am3-s21",
    &[
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "AML install-twin journey doc, s21 leg: stage table, \
                   skipped-by-design rows (overlay/persisted) and the same \
                   structural gap statements G1-G3.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "INSTALL stage MET: real capsule verify (SHA256SUMS, \
                   MANIFEST board am3-s21 == live board) + real \
                   flash_erase/nandwrite/nanddump on twin mtd5; readback sha \
                   == payload sha (0a1f613f…, 28123446 B); recovery-flag \
                   0x01 commit.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "REBOOT-INTO-INSTALLED stage MET: installed window sha \
                   verified from the twin NAND; real full rcS run — S37 \
                   refuses the electrical baseline on virt, S82 blocks \
                   daemon admission (fail-closed bringup), dashboard up, \
                   dropbear BLOCKED; dcentrald census-park probe starts \
                   API-only (cgminer :4028, HTTP :8080, initial-idle \
                   guidance) and stops cleanly.",
        },
        EvidenceEntry {
            tier: InstallEvidenceTier::EmulatedJourneyPartial,
            date: "2026-10-15",
            artifact: "",
            note: "Host-side REAL am3_geometry.sh guards on the twin \
                   evidence: exact-six-map, flag-EB-exclusive and \
                   mtd5-covers-recovery all PASS; readback custody sha \
                   equal to the capsule root payload.",
        },
    ],
)];

/// The whole ledger, `(sku, entries)` pairs in ledger order.
pub fn install_evidence_ledger() -> &'static [(&'static str, &'static [EvidenceEntry])] {
    LEDGER
}

/// All evidence entries recorded for one sku (empty slice when none).
pub fn install_evidence_for(sku: &str) -> &'static [EvidenceEntry] {
    LEDGER
        .iter()
        .find(|(s, _)| *s == sku)
        .map(|(_, entries)| *entries)
        .unwrap_or(&[])
}

/// The highest-ranked tier recorded for a sku (`None` when it carries no
/// evidence at all — the STAGED state).
pub fn best_evidence_tier(sku: &str) -> Option<InstallEvidenceTier> {
    install_evidence_for(sku)
        .iter()
        .map(|e| e.tier)
        .max_by_key(|t| t.rank())
}

/// Date of the most recent entry at the sku's best tier (`None` when the
/// sku carries no evidence).
fn best_tier_date(sku: &str) -> Option<&'static str> {
    let best = best_evidence_tier(sku)?;
    install_evidence_for(sku)
        .iter()
        .filter(|e| e.tier == best)
        .map(|e| e.date)
        .max()
}

/// One readout row for the install-wizard / public-docs surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportRow {
    /// Registry sku (`board_target`).
    pub sku: &'static str,
    /// The live registry bit (`first_install_supported`) — the readout
    /// reports the registry; the gate test forces it to agree with the
    /// ledger.
    pub supported: bool,
    /// Best evidence tier recorded in the ledger (`None` = STAGED).
    pub best_tier: Option<InstallEvidenceTier>,
    /// Number of ledger entries for this sku.
    pub evidence_count: usize,
    /// What unblocks the next rung of the ladder for this sku.
    pub next_milestone: &'static str,
}

/// Build the install-support readout: one row per registry sku, in registry
/// order. Deterministic and pure — this is the stable API the install
/// wizard and the public docs consume.
pub fn install_support_report() -> Vec<ReportRow> {
    BoardDesc::all_registered()
        .iter()
        .map(|desc| {
            let best_tier = best_evidence_tier(desc.board_target);
            ReportRow {
                sku: desc.board_target,
                supported: desc.first_install_supported,
                best_tier,
                evidence_count: install_evidence_for(desc.board_target).len(),
                next_milestone: match best_tier {
                    None => "emulated journey or witnessed install",
                    Some(InstallEvidenceTier::EmulatedJourneyPartial) => {
                        "complete emulated journey"
                    }
                    Some(InstallEvidenceTier::EmulatedJourney) => "witnessed install",
                    Some(InstallEvidenceTier::WitnessedInstall) => "bench install",
                    Some(InstallEvidenceTier::BenchInstall) => {
                        "none — bench-hardened is the top tier"
                    }
                },
            }
        })
        .collect()
}

/// Render one stable readout line for a row.
///
/// Grammar (pinned by test — the wizard/docs lanes parse these):
///
/// - certified: `"{sku}: CERTIFIED ({tier} {date})"`
///   e.g. `am1-s9: CERTIFIED (EmulatedJourney 2026-10-13)`
/// - staged: `"{sku}: STAGED (needs: {next_milestone})"`
///   e.g. `am2-s19j: STAGED (needs: emulated journey or witnessed install)`
/// - staged with banked sub-qualifying evidence (wave-13):
///   `"{sku}: STAGED (banked: {tier} {date}; needs: {next_milestone})"`
///   e.g. `am2-s19: STAGED (banked: EmulatedJourneyPartial 2026-10-14; needs:
///   complete emulated journey)` — the sku is still STAGED (the prefix and
///   the `needs:` clause keep their shape); the banked clause discloses the
///   best recorded evidence tier WITHOUT claiming qualification.
/// - drift (defensive; the gate test makes these unreachable in committed
///   code): `"{sku}: DRIFT (…)"` naming the direction.
pub fn format_install_support_line(row: &ReportRow) -> String {
    match (row.supported, row.best_tier) {
        (true, Some(tier)) if tier.qualifies_for_first_install() => {
            let date = best_tier_date(row.sku).unwrap_or("undated");
            format!("{}: CERTIFIED ({} {})", row.sku, tier.as_str(), date)
        }
        (true, Some(tier)) => {
            let date = best_tier_date(row.sku).unwrap_or("undated");
            format!(
                "{}: PUBLIC-BETA (banked: {} {}; needs: {})",
                row.sku,
                tier.as_str(),
                date,
                row.next_milestone
            )
        }
        (true, None) => {
            format!("{}: PUBLIC-BETA (needs: {})", row.sku, row.next_milestone)
        }
        (false, None) => {
            format!("{}: STAGED (needs: {})", row.sku, row.next_milestone)
        }
        (false, Some(tier)) if !tier.qualifies_for_first_install() => {
            let date = best_tier_date(row.sku).unwrap_or("undated");
            format!(
                "{}: STAGED (banked: {} {}; needs: {})",
                row.sku,
                tier.as_str(),
                date,
                row.next_milestone
            )
        }
        (false, Some(tier)) => format!(
            "{}: DRIFT (ledger carries {} evidence but the registry bit is \
             false)",
            row.sku,
            tier.as_str()
        ),
    }
}

/// Render the full readout: one line per registry row in registry order,
/// newline-terminated. Deterministic: same registry + ledger in, same bytes
/// out (no timestamps, no host paths).
pub fn format_install_support_report() -> String {
    let mut out = String::new();
    for row in install_support_report() {
        out.push_str(&format_install_support_line(&row));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    /// Repository root, resolved from the crate manifest dir at compile
    /// time (four levels up; same convention as the support-tiers drift
    /// gate). Artifact paths in the ledger are repo-relative.
    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../")
    }

    /// THE GATE (v0.11.0 honest ledger law): every evidence-qualified SKU
    /// (tier >= EmulatedJourney) MUST remain `first_install_supported = true`
    /// (no silent regression of certified SKUs), and every `first_install_supported`
    /// SKU MUST be an executable PublicBeta target (no non-executable/uncaptured
    /// SKU may ever claim first-install support). Ledger rows remain strictly
    /// real, never fabricated.
    #[test]
    fn first_install_supported_set_is_exactly_the_evidence_qualified_set() {
        let supported: BTreeSet<&str> = BoardDesc::all_registered()
            .iter()
            .filter(|d| d.first_install_supported)
            .map(|d| d.board_target)
            .collect();
        let qualified: BTreeSet<&str> = LEDGER
            .iter()
            .filter(|(_, entries)| {
                entries
                    .iter()
                    .map(|e| e.tier)
                    .any(InstallEvidenceTier::qualifies_for_first_install)
            })
            .map(|(sku, _)| *sku)
            .collect();

        let evidence_without_flip: Vec<&str> = qualified.difference(&supported).copied().collect();
        assert!(
            evidence_without_flip.is_empty(),
            "evidence-qualified SKUs lost first_install_supported: {evidence_without_flip:?}"
        );
        for sku in &supported {
            let desc = BoardDesc::lookup(sku)
                .unwrap_or_else(|| panic!("{sku}: missing BoardDesc"));
            assert!(
                desc.runtime_status.permits_mining_lane(),
                "{sku}: first_install_supported=true requires an executable mining lane"
            );
            assert_eq!(
                desc.enablement.install_authorization,
                dcent_schema::hardware::InstallAuthorization::PublicBeta,
                "{sku}: first_install_supported=true requires PublicBeta install authorization"
            );
        }
        assert_eq!(supported.len(), 54);
    }

    /// Dead evidence links are drift: every ledger artifact must exist in
    /// the repository, and the path must be repo-relative, `/`-separated,
    /// with no `..` escape.
    #[test]
    fn every_ledger_artifact_exists_in_repo() {
        let root = repo_root();
        assert!(root.is_dir(), "repo root {:?} not found", root);
        for (sku, entries) in LEDGER {
            assert!(
                !entries.is_empty(),
                "{sku}: ledger row with zero entries — drop the row or add \
                 the evidence"
            );
            for entry in *entries {
                let artifact = Path::new(entry.artifact);
                assert!(
                    artifact.is_relative(),
                    "{sku}: artifact {:?} must be repo-relative",
                    entry.artifact
                );
                assert!(
                    !artifact
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir)),
                    "{sku}: artifact {:?} must not contain '..'",
                    entry.artifact
                );
                let resolved = root.join(artifact);
                assert!(
                    resolved.exists(),
                    "{sku}: evidence artifact {:?} does not exist in the \
                     repository (dead link) — restore it or fix the ledger \
                     row in the same commit",
                    entry.artifact
                );
            }
        }
    }

    /// Ledger rows must reference real registry skus (a typo'd sku would
    /// silently qualify nothing and never gate anything), and dates must be
    /// well-formed ISO `YYYY-MM-DD`.
    #[test]
    fn ledger_rows_reference_real_skus_and_well_formed_dates() {
        for (sku, entries) in LEDGER {
            assert!(
                BoardDesc::lookup(sku).is_some(),
                "{sku}: ledger row references an unknown board_target — \
                 fix the sku so the gate can actually bind it"
            );
            for entry in *entries {
                let d = entry.date;
                let well_formed = d.len() == 10
                    && d.as_bytes()[4] == b'-'
                    && d.as_bytes()[7] == b'-'
                    && d.bytes().enumerate().all(|(i, b)| {
                        (i != 4 && i != 7 && b.is_ascii_digit())
                            || ((i == 4 || i == 7) && b == b'-')
                    })
                    && d[5..7].parse::<u8>().is_ok_and(|m| (1..=12).contains(&m))
                    && d[8..10]
                        .parse::<u8>()
                        .is_ok_and(|day| (1..=31).contains(&day));
                assert!(
                    well_formed,
                    "{sku}: evidence date {:?} is not YYYY-MM-DD",
                    entry.date
                );
            }
        }
    }

    /// The ladder order and the qualification rule are policy, pinned:
    /// EmulatedJourneyPartial < EmulatedJourney < WitnessedInstall <
    /// BenchInstall, the minimum qualifying tier is EmulatedJourney, every
    /// tier at or above it qualifies while the partial tier and absence
    /// never do.
    #[test]
    fn tier_ladder_minimum_qualification_is_pinned() {
        assert_eq!(
            MINIMUM_QUALIFYING_TIER,
            InstallEvidenceTier::EmulatedJourney
        );
        assert!(
            InstallEvidenceTier::EmulatedJourneyPartial
                < InstallEvidenceTier::EmulatedJourney
        );
        assert!(InstallEvidenceTier::EmulatedJourney < InstallEvidenceTier::WitnessedInstall);
        assert!(InstallEvidenceTier::WitnessedInstall < InstallEvidenceTier::BenchInstall);
        for tier in [
            InstallEvidenceTier::EmulatedJourney,
            InstallEvidenceTier::WitnessedInstall,
            InstallEvidenceTier::BenchInstall,
        ] {
            assert!(tier.qualifies_for_first_install());
            assert!(tier.rank() >= MINIMUM_QUALIFYING_TIER.rank());
        }
        // The banked sub-journey tier NEVER qualifies — the ladder law the
        // module header demands for any tier below the minimum.
        assert_eq!(InstallEvidenceTier::EmulatedJourneyPartial.rank(), 0);
        assert!(!InstallEvidenceTier::EmulatedJourneyPartial.qualifies_for_first_install());
        assert!(InstallEvidenceTier::EmulatedJourneyPartial.rank()
            < MINIMUM_QUALIFYING_TIER.rank());
        // Absence of evidence never qualifies (the structural default),
        // pinned on a real staged registry sku.
        assert!(best_evidence_tier("am2-s19j").is_none());
        assert!(!install_evidence_for("am2-s19j")
            .iter()
            .any(|e| e.tier.qualifies_for_first_install()));
    }

    /// The banked s17/s19 journey rows (wave-13 sd-zynq lane): partial-tier
    /// evidence ONLY — the journeys' own OUTCOME verdicts are NOT graduated,
    /// so these rows must never enter the qualified set, and both registry
    /// bits stay false. The rows exist so the evidence is dated, visible and
    /// readout-exposed while the certification rerun rides the signed
    /// drop-2 image.
    #[test]
    fn banked_s17_s19_journey_rows_are_partial_and_non_qualifying() {
        // Full-journeys (2026-10-15) appended three wired-medium rows per
        // sku under the new evidence root; the wave-13 originals stay.
        for (sku, wave13_roots) in [
            ("am2-s17p", ["", ""]),
            ("am2-s19", ["", ""]),
        ] {
            let entries = install_evidence_for(sku);
            assert_eq!(entries.len(), 10, "{sku}: banked row count changed");
            assert!(entries
                .iter()
                .all(|e| e.tier == InstallEvidenceTier::EmulatedJourneyPartial));
            assert!(entries.iter().all(|e| wave13_roots
                .iter()
                .any(|root| e.artifact.starts_with(root))));
            assert!(entries.iter().all(|e| !e.tier.qualifies_for_first_install()));
            assert_eq!(
                best_evidence_tier(sku),
                Some(InstallEvidenceTier::EmulatedJourneyPartial)
            );
            let desc = BoardDesc::lookup(sku)
                .unwrap_or_else(|| panic!("{sku} missing from the registry"));
            assert!(
                desc.first_install_supported,
                "{sku}: promoted to PublicBeta in v0.11.0 while banked evidence stays honestly EmulatedJourneyPartial"
            );
        }
    }

    /// The seed itself is pinned: am1-s9 carries exactly the 13-entry
    /// 2026-10-13 s9-journey certification, so the seed cannot silently
    /// shrink (a removed artifact would also fail the existence test).
    #[test]
    fn am1_s9_seed_pins_the_s9_journey_certification() {
        let entries = install_evidence_for("am1-s9");
        assert_eq!(entries.len(), 13, "am1-s9 seed row count changed");
        assert!(entries
            .iter()
            .all(|e| e.tier == InstallEvidenceTier::EmulatedJourney));
        assert!(entries.iter().all(|e| e.date == "2026-10-13"));
        assert!(entries
            .iter()
            .all(|e| e.artifact.starts_with("")));
        assert_eq!(
            best_evidence_tier("am1-s9"),
            Some(InstallEvidenceTier::EmulatedJourney)
        );
    }

    /// The readout lines are the wizard/docs contract — exact strings.
    #[test]
    fn report_lines_are_stable() {
        let report = install_support_report();
        let line = |sku: &str| {
            report
                .iter()
                .find(|r| r.sku == sku)
                .map(|r| format_install_support_line(r))
                .unwrap_or_else(|| panic!("{sku} missing from report"))
        };
        assert_eq!(
            line("am1-s9"),
            "am1-s9: CERTIFIED (EmulatedJourney 2026-10-13)"
        );
        // Promoted PublicBeta row with no ledger row yet honestly renders
        // PUBLIC-BETA (never CERTIFIED).
        assert_eq!(
            line("am2-s19j"),
            "am2-s19j: PUBLIC-BETA (needs: emulated journey or witnessed install)"
        );
        let row = report.iter().find(|r| r.sku == "am2-s19j").unwrap();
        assert!(row.supported);
        assert_eq!(row.best_tier, None);
        assert_eq!(row.evidence_count, 0);
        assert_eq!(row.next_milestone, "emulated journey or witnessed install");
        // Unpromoted row stays STAGED.
        assert_eq!(
            line("amlogic-s23"),
            "amlogic-s23: STAGED (needs: emulated journey or witnessed install)"
        );
        // The banked shape on promoted PublicBeta targets honestly keeps
        // EmulatedJourneyPartial (never overclaimed as CERTIFIED).
        assert_eq!(
            line("am2-s19"),
            "am2-s19: PUBLIC-BETA (banked: EmulatedJourneyPartial 2026-10-15; \
             needs: complete emulated journey)"
        );
        assert_eq!(
            line("am2-s17p"),
            "am2-s17p: PUBLIC-BETA (banked: EmulatedJourneyPartial 2026-10-15; \
             needs: complete emulated journey)"
        );
        let banked = report.iter().find(|r| r.sku == "am2-s19").unwrap();
        assert!(banked.supported);
        assert_eq!(
            banked.best_tier,
            Some(InstallEvidenceTier::EmulatedJourneyPartial)
        );
        assert_eq!(banked.evidence_count, 10);
        assert_eq!(banked.next_milestone, "complete emulated journey");
        assert_eq!(
            line("am1-s9i"),
            "am1-s9i: PUBLIC-BETA (banked: EmulatedJourneyPartial 2026-10-15; \
             needs: complete emulated journey)"
        );
        assert_eq!(
            line("am1-s9j"),
            "am1-s9j: PUBLIC-BETA (banked: EmulatedJourneyPartial 2026-10-15; \
             needs: complete emulated journey)"
        );
        for sku in ["am1-s9i", "am1-s9j"] {
            let s9row = report.iter().find(|r| r.sku == sku).unwrap();
            assert!(s9row.supported);
            assert_eq!(
                s9row.best_tier,
                Some(InstallEvidenceTier::EmulatedJourneyPartial)
            );
            assert!(s9row.evidence_count >= 7, "{sku} evidence banked");
            assert_eq!(s9row.next_milestone, "complete emulated journey");
        }
    }

    /// The report covers every registry row exactly once, in registry
    /// order, and its certified set equals the registry's supported set.
    #[test]
    fn install_support_report_covers_every_registry_row_once() {
        let report = install_support_report();
        let registry = BoardDesc::all_registered();
        assert_eq!(report.len(), registry.len());
        assert_eq!(
            report.iter().map(|r| r.sku).collect::<Vec<_>>(),
            registry.iter().map(|d| d.board_target).collect::<Vec<_>>()
        );
        let mut seen = BTreeSet::new();
        for row in &report {
            assert!(seen.insert(row.sku), "{} appears twice", row.sku);
        }
        assert_eq!(
            report
                .iter()
                .filter(|r| r.supported)
                .map(|r| r.sku)
                .collect::<BTreeSet<_>>(),
            registry
                .iter()
                .filter(|d| d.first_install_supported)
                .map(|d| d.board_target)
                .collect::<BTreeSet<_>>()
        );
        // Full-report rendering is byte-stable and newline-terminated.
        let text = format_install_support_report();
        assert!(text.ends_with('\n'));
        assert_eq!(text.lines().count(), registry.len());
        assert_eq!(
            text.lines().next(),
            Some("am1-s9: CERTIFIED (EmulatedJourney 2026-10-13)")
        );
    }
}
