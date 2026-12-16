// SPDX-License-Identifier: GPL-3.0-only
//! Self-contained CV1835 hardware-safety guard test target.
//! Covers A6 individual 0x2C/0x34 write prohibition, EEPROM 0x50-0x57 write-deny,
//! WP-25/RG-40 pre-identity probe refusal, failed-cut custody latching, and
//! fail-closed selector admission without modifying  hot files.
#![allow(dead_code)]
#[path = "../src/platform/cv1835_mining/safety_guard.rs"]
mod safety_guard;
