// SPDX-License-Identifier: GPL-3.0-only
//! Exercise the owner component before the powercut lane registers it.
#![cfg(target_os = "linux")]
#![allow(dead_code)]
use dcentrald_hal::serial;
#[path = "../src/platform/cv1835_mining/tty.rs"]
mod tty;
