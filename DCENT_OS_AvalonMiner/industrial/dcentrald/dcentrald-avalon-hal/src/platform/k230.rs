// SPDX-License-Identifier: GPL-3.0-or-later
//
// K230 Platform impls: the industrial scaffold + the home (Nano 3S) identity
// row added by the uart3 first-code lane (plan
//  §2.2, PR-9
// wiring — identity data only, NO authority).
//
// Industrial K230 (Avalon Q + A14xx/A15xx/A16xx) shares the K230 SoC and the
// SysV-msgq + 268-byte mm_pkg IPC with the home line (Nano 3/3S/Mini 3) —
// per `AVALON_MM_K230_INDUSTRIAL_RE.md` §3 and `AVALON_NANO3S_REPO_MAP.md` §5.
//
// Industrial-specific pieces (covered in next plan):
//   - TCA9546A 4-channel I2C mux for per-hashboard MCU access
//   - Custom Avalon PSU register set (NOT PMBus — see §11 of the industrial RE)
//   - PID fan controller with shmoo-tuned setpoint
//   - V/F auto-adjust per silicon binning
//   - A15_AC vs A15_HYDRO board variant detection

use super::{BoardType, Platform};

#[derive(Debug)]
pub struct K230Industrial {
    // No state in Phase 1.
}

impl K230Industrial {
    pub fn new() -> Self {
        Self {}
    }
}

impl Default for K230Industrial {
    fn default() -> Self {
        Self::new()
    }
}

impl Platform for K230Industrial {
    fn board_type(&self) -> BoardType {
        BoardType::K230Industrial
    }

    fn description(&self) -> &'static str {
        "K230 RISC-V industrial Avalon (Avalon Q / A14xx / A15xx / A16xx)"
    }
}

/// Nano 3S board identity facts for the uart3 chain (all DESK tier, every
/// row carrying its evidence path — plan §1.1/§1.3). PLANNING DATA ONLY:
/// nothing here opens, owns, or authorizes the UART; the engine lane's
/// admission gates (`dcent-avalon-a3197s::engine::admission`, sealed
/// `BenchChainAuthority`) own every capability question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nano3sBoardFacts {
    /// Device-tree node of the chain UART (`serial@91403000`, a Synopsys
    /// DW-APB UART: `reg-io-width=<4>`, `reg-shift=<2>`). Disabled in the
    /// stock DTB; OUR image enables it (one DTB edit, plan §1.1).
    pub chain_uart_node: &'static str,
    /// MMIO base of `serial@91403000`.
    pub chain_uart_base: usize,
    /// IRQ of `serial@91403000` (19 = 0x13).
    pub chain_uart_irq: u32,
    /// Linux device name once the alias lands: `aliases { serial3 = ... }`
    /// pins ttyS3 BY ALIAS, never probe order (the non-S lane's hardening
    /// lesson, plan §1.1).
    pub chain_uart_linux_name: &'static str,
    /// IOMUX controller base (one 4-byte register per pad, bits[5:0] = SEL).
    /// The SPECIFIC uart3 pad pair is gate B18 (bench iomux dump) — the worst
    /// case of a wrong mux is TX on a stray pad, so the engine's R0 begins
    /// with the read-only iomux confirmation (plan §1.3/§2.4).
    pub iomux_base: usize,
    /// APB fixed-clock feeding every UART (phandle 0x27 `apb-clk`, 50 MHz).
    pub apb_clock_hz: u32,
    /// Where these facts are pinned (the lane plan + our DTB).
    pub evidence_path: &'static str,
}

pub const NANO3S_BOARD: Nano3sBoardFacts = Nano3sBoardFacts {
    chain_uart_node: "serial@91403000",
    chain_uart_base: 0x9140_3000,
    chain_uart_irq: 19,
    chain_uart_linux_name: "/dev/ttyS3",
    iomux_base: 0x9110_5000,
    apb_clock_hz: 50_000_000,
    evidence_path:
        " (§1.1, our k230-nano3.dtb)",
};

/// The HOME K230 platform row (Avalon Nano 3S: 12x A3197S over uart3).
/// Identity data only — research-preview admission posture; the chain engine
/// and its authority gates live in the `dcent-avalon-a3197s` crate.
#[derive(Debug)]
pub struct K230Home {
    pub board: Nano3sBoardFacts,
}

impl K230Home {
    pub fn new() -> Self {
        Self {
            board: NANO3S_BOARD,
        }
    }
}

impl Default for K230Home {
    fn default() -> Self {
        Self::new()
    }
}

impl Platform for K230Home {
    fn board_type(&self) -> BoardType {
        BoardType::K230Home
    }

    fn description(&self) -> &'static str {
        "K230 RISC-V home Avalon (Nano 3S, 12x A3197S over uart3/ttyS3; research-preview)"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nano3s_board_facts_are_pinned_with_evidence() {
        let f = NANO3S_BOARD;
        assert_eq!(f.chain_uart_node, "serial@91403000");
        assert_eq!(f.chain_uart_base, 0x9140_3000);
        assert_eq!(f.chain_uart_irq, 19);
        assert_eq!(f.chain_uart_linux_name, "/dev/ttyS3");
        assert_eq!(f.iomux_base, 0x9110_5000);
        assert_eq!(f.apb_clock_hz, 50_000_000);
        assert!(f.evidence_path.contains("NANO3S-UART3-BRINGUP"));
    }

    #[test]
    fn home_platform_is_identity_only() {
        let p = K230Home::new();
        assert_eq!(p.board_type(), BoardType::K230Home);
        assert!(p.description().contains("research-preview"));
        // The row carries NO chain authority of any kind: it is data plus an
        // evidence pointer. The engine crate's admission gates own capability.
        assert_eq!(p.board.chain_uart_linux_name, "/dev/ttyS3");
    }
}
