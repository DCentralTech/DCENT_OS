// SPDX-License-Identifier: GPL-3.0-only
//! Signed stock provenance. An installed engine must independently match the
//! enumerated board and be admitted by its power and cooling owners.
use serde::Deserialize;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct B6Profile {
    pub stock_sha256: String,
    pub member_sha256: String,
    pub release: String,
    pub selector: String,
    pub controller: String,
    pub medium: String,
    pub engine: String,
    pub route: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StockRow<'a> {
    board_target: &'a str,
    stock_sha256: &'a str,
    member_sha256: &'a str,
    release: &'a str,
    selectors: Vec<&'a str>,
    controller: &'a str,
    medium: &'a str,
    engine: &'a str,
    route: &'a str,
}

fn stock_rows() -> Option<Vec<StockRow<'static>>> {
    serde_json::from_str(include_str!("b6_stock_profiles.json")).ok()
}

pub fn known_board(board: &str) -> bool {
    stock_rows().is_some_and(|rows| rows.iter().any(|row| row.board_target == board))
}

impl B6Profile {
    pub fn matches_stock(&self, board: &str) -> bool {
        let Some(rows) = stock_rows() else {
            return false;
        };
        rows.iter().any(|row| {
            row.board_target == board
                && row.stock_sha256 == self.stock_sha256
                && row.member_sha256 == self.member_sha256
                && row.release == self.release
                && row.selectors.contains(&self.selector.as_str())
                && row.controller == self.controller
                && row.medium == self.medium
                && row.engine == self.engine
                && row.route == self.route
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn b6_compiled_registry_matches_policy_bytes() {
        assert_eq!(
            dcentrald_common::runtime_policy::board_runtime_policy_json(),
            include_str!("../../../docs/architecture/board_runtime_policy.json")
        );
    }
}
