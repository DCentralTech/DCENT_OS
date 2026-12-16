#[path = "../../dcentaxe/src/mqtt_session.rs"]
mod mqtt_session;

use mqtt_session::{usable_mac, Connection};

#[test]
fn production_session_reconnect() {
    assert!(!usable_mac(&[0; 6]));
    assert!(!usable_mac(&[0xff; 6]));
    assert!(usable_mac(&[2, 5, 9, 0, 0, 1]));
    let first = Connection::default();
    assert_eq!(first.ready(), Ok(false));
    first.connected();
    assert_eq!(first.ready(), Ok(true));
    first.disconnected();
    first.connected();
    assert!(first.ready().is_err());
    let second = Connection::default();
    assert_eq!(second.ready(), Ok(false));
    second.connected();
    assert_eq!(second.ready(), Ok(true));
}
