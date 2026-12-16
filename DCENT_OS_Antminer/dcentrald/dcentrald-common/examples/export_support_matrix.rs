//! Export the public support matrix markdown from the real `BoardDesc`
//! registry (supremacy master plan lane C2).
//!
//! Round-trips the actual code (`BoardDesc::all_registered()`) — this binary
//! never parses `board_desc.rs` text, so the page cannot drift from the
//! registry the daemon actually admits.
//!
//! Usage (from the `dcentrald/` workspace root):
//!
//! ```text
//! cargo run -p dcentrald-common --example export_support_matrix             # print to stdout
//! cargo run -p dcentrald-common --example export_support_matrix -- --write  # rewrite the committed file
//! ```
//!
//! The renderer lives in `tests/support_matrix_common/mod.rs` and is shared
//! with the drift gate `tests/support_matrix_generated.rs`, which pins the
//! committed copy (`DCENT_OS_Antminer/docs/SUPPORT_MATRIX_GENERATED.md`) to
//! this generator's output.

// Shared with tests/support_matrix_generated.rs — one markdown shape, two
// consumers (see the module doc there).
#[path = "../tests/support_matrix_common/mod.rs"]
mod support_matrix_common;

use std::path::{Path, PathBuf};

/// Atomic write (tmp file + rename), matching the export wrapper discipline:
/// a failed run must never leave a half-written committed page behind.
fn write_atomic(path: &Path, content: &str) -> std::io::Result<()> {
    let mut tmp: PathBuf = path.to_path_buf();
    let file_name = path
        .file_name()
        .map_or_else(|| ".generated.tmp".to_owned(), |name| {
            format!(".{}.tmp", name.to_string_lossy())
        });
    tmp.set_file_name(file_name);
    std::fs::write(&tmp, content)?;
    std::fs::rename(&tmp, path)
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        None => print!("{}", support_matrix_common::render_support_matrix_markdown()),
        Some("--write") => {
            // CARGO_MANIFEST_DIR is the dcentrald-common/ crate root; the
            // committed page lives two levels up, under DCENT_OS_Antminer/docs/.
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(support_matrix_common::GENERATED_FILE_RELATIVE);
            let content = support_matrix_common::render_support_matrix_markdown();
            if let Err(error) = write_atomic(&path, &content) {
                eprintln!("failed to write {}: {error}", path.display());
                std::process::exit(1);
            }
            println!("wrote {}", path.display());
        }
        Some(other) => {
            eprintln!("usage: export_support_matrix [--write]  (got {other:?})");
            std::process::exit(2);
        }
    }
}
