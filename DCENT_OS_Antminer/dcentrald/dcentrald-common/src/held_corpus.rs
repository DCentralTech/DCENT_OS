//! Shared held-corpus fixture access for lib tests (narrow self-skip).
//!
//! Twelve `dcentrald-common` lib tests pin exact bytes of held RE corpus
//! binaries under `vendor-inputs/` that git deliberately does not carry
//! (non-redistributable vendor artifacts; enumerated as asset class D in
//! `scripts/bootstrap-lane-worktree.sh`). In any tree without the held
//! corpus (fresh worktrees, CI) those reads ENOENT; these tests self-skip
//! with an unmistakable reason instead of failing, while keeping FULL
//! strictness whenever the fixture IS present (canonical checkout,
//! bootstrapped worktree).
//!
//! The skip stays narrow by construction: only genuine absence
//! (`ErrorKind::NotFound`) skips. A present-but-unreadable fixture, a
//! directory in place of a file, or any other I/O error still fails the
//! test, and every fixture that is present runs through the exact same
//! size/needle assertions as before.

/// Monorepo root, resolved from this crate's manifest dir (the shared
/// anchor every held-corpus test already used).
fn corpus_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../")
}

/// The one unmistakable skip reason, shared by every accessor below.
fn absent_reason(relative: &str) -> String {
    format!(
        "SKIP: held-corpus fixture {relative} absent — populate via \
         scripts/bootstrap-lane-worktree.sh or run in the canonical checkout"
    )
}

/// Read a held-corpus fixture as bytes, self-skipping the calling test when
/// it is absent.
///
/// Intended for the `let Some(bytes) = … else { return; };` shape at the
/// exact point where the test previously `.expect()`ed the read. Returns
/// `None` only for `NotFound` (after printing the skip reason); any other
/// I/O error panics.
pub(crate) fn held_corpus_bytes(relative: &str) -> Option<Vec<u8>> {
    let path = corpus_root().join(relative);
    match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("{}", absent_reason(relative));
            None
        }
        Err(error) => panic!("held-corpus fixture {relative}: {error}"),
    }
}

/// `read_to_string` variant with the same narrow self-skip contract as
/// [`held_corpus_bytes`].
pub(crate) fn held_corpus_text(relative: &str) -> Option<String> {
    let path = corpus_root().join(relative);
    match std::fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("{}", absent_reason(relative));
            None
        }
        Err(error) => panic!("held-corpus fixture {relative}: {error}"),
    }
}
