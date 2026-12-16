//! The first-run record spans multiple NVS keys. Keep the boot reader in
//! provisioning until both the configuration and the owner setup have committed.

pub fn requires_setup<E>(marker: Result<Option<u8>, E>) -> bool {
    !matches!(marker, Ok(None | Some(0)))
}

pub fn commit<S, E>(
    store: &mut S,
    hold: impl FnOnce(&mut S) -> Result<(), E>,
    save_config: impl FnOnce(&mut S) -> Result<(), E>,
    save_owner: impl FnOnce(&mut S) -> Result<(), E>,
    release: impl FnOnce(&mut S) -> Result<(), E>,
) -> Result<(), E> {
    hold(store)?;
    save_config(store)?;
    save_owner(store)?;
    release(store)
}

/// A synchronous error after the candidate config write can be compensated
/// while the portal still holds the NVS lock. A reset needs a durable journal.
pub fn commit_with_recovery<S, P, E>(
    store: &mut S,
    previous: P,
    hold: impl FnOnce(&mut S) -> Result<(), E>,
    write_config: impl FnOnce(&mut S) -> Result<(), E>,
    write_owner: impl FnOnce(&mut S) -> Result<(), E>,
    release: impl FnOnce(&mut S) -> Result<(), E>,
    restore: impl FnOnce(&mut S, &P) -> Result<(), E>,
) -> Result<(), E> {
    let mut attempted_config = false;
    let saved = commit(
        store,
        hold,
        |s| {
            attempted_config = true;
            write_config(s)
        },
        write_owner,
        release,
    );
    if saved.is_err() && attempted_config {
        restore(store, &previous)?;
    }
    saved
}
