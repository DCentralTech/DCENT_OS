// SPDX-License-Identifier: GPL-3.0-only
//! Reviewed capabilities for signed B6 SD trials. Disclosure and stock
//! inventory do not authorize an installed daemon or a boot-time power cut.
use crate::{ReleaseChannel, WorkEngineKind};

struct TrialRow {
    board_target: &'static str,
    channel: ReleaseChannel,
    engine: WorkEngineKind,
    boot_safeoff: bool,
    daemon_hardware: bool,
}

// Each entry needs its release adapter and WP-16 installed panic-cut review.
// The current B6 work models and passive descriptors supply neither authority.
const REVIEWED: &[TrialRow] = &[];

pub(super) fn facets(board: &crate::BoardDesc) -> (bool, bool) {
    REVIEWED
        .iter()
        .find(|row| {
            row.board_target == board.board_target
                && row.channel == board.release_channel
                && row.engine == board.work_engine
        })
        .map(|row| (row.boot_safeoff, row.daemon_hardware))
        .unwrap_or((false, false))
}

/// A signed stock association can contain multiple selectors and firmware
/// revisions. Each independently qualified work route needs its own entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialWorkBinding<'a> {
    pub stock_sha256: &'a str,
    pub member_sha256: &'a str,
    pub selector: &'a str,
    pub engine: &'a str,
    pub route: &'a str,
}

struct ReviewedWork {
    board_target: &'static str,
    channel: ReleaseChannel,
    engine: WorkEngineKind,
    binding: TrialWorkBinding<'static>,
}

impl ReviewedWork {
    fn matches(&self, board: &crate::BoardDesc, binding: TrialWorkBinding<'_>) -> bool {
        self.board_target == board.board_target
            && self.channel == board.release_channel
            && self.engine == board.work_engine
            && self.binding == binding
    }
}

// The board capability census above and each member/selector work review
// have separate approvals. Neither table inherits a row from the other.
const REVIEWED_WORK: &[ReviewedWork] = &[];

pub fn permits_sd_trial_work(board: &crate::BoardDesc, binding: TrialWorkBinding<'_>) -> bool {
    REVIEWED_WORK.iter().any(|row| row.matches(board, binding))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b6_reviewed_work_binds_the_exact_signed_member_and_route() {
        let board = crate::BoardDesc::am2_s21plus_hydro();
        let binding = TrialWorkBinding {
            stock_sha256: "stock-a",
            member_sha256: "member-a",
            selector: "H6HB70701",
            engine: "zynq-fifo",
            route: "sd-trial",
        };
        let reviewed = ReviewedWork {
            board_target: board.board_target,
            channel: board.release_channel,
            engine: board.work_engine,
            binding,
        };
        assert!(reviewed.matches(&board, binding));
        assert!(!reviewed.matches(&crate::BoardDesc::am2_s21plus_hydro_hv(), binding));
        for swapped in [
            TrialWorkBinding {
                stock_sha256: "stock-b",
                ..binding
            },
            TrialWorkBinding {
                member_sha256: "member-b",
                ..binding
            },
            TrialWorkBinding {
                selector: "H6HB70704",
                ..binding
            },
            TrialWorkBinding {
                engine: "stock-dma",
                ..binding
            },
            TrialWorkBinding {
                route: "persistent",
                ..binding
            },
        ] {
            assert!(!reviewed.matches(&board, swapped));
        }
        assert!(!permits_sd_trial_work(&board, binding));
    }
}
