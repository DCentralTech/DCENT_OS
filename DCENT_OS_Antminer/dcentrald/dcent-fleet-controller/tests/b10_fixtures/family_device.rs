//! Loopback-only fixture for the v1 config-apply transport. Verification is the
//! simulator's independent signed-envelope validator. Its only mutable setting
//! here is a synthetic display label; the append log counts actual applications.
use dcent_fleet_controller::{Announce, FleetController, ANNOUNCE_PROFILE, ANNOUNCE_SCHEMA};
use dcent_fleet_sim::{envelope, httpd};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::{Path, PathBuf},
    sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub struct FamilyDevice {
    id: String,
    board: String,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    requests: Arc<AtomicUsize>,
    effects: PathBuf,
}

impl FamilyDevice {
    pub fn serve(root: &Path, id: &str, board: &str, operator: &str, read_only: bool, lose_first_ack: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let effects = root.join(format!("{id}.effects"));
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let key = envelope::parse_operator_pubkey(operator).unwrap();
        let thread_board = board.to_string();
        let count = Arc::clone(&requests);
        let stopping = Arc::clone(&stop);
        let file = effects.clone();
        let handle = thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(s) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => panic!("fixture accept: {e}"),
                };
                let req = httpd::read_request(&mut stream, envelope::MAX_CONFIG_PUSH_BYTES).unwrap();
                assert_eq!(req.method, "POST");
                assert_eq!(req.path, "/api/config/apply");
                let attempt = count.fetch_add(1, Ordering::SeqCst);
                let status = if read_only {
                    405
                } else {
                    match envelope::verify_signed_push(&req.body, &key, &thread_board) {
                        Ok(payload) => {
                            assert_eq!(payload.config.len(), 1);
                            let label = payload.config["display_label"].as_str().unwrap();
                            assert!(label == "north" || label == "south");
                            let mut log = OpenOptions::new().append(true).create(true).open(&file).unwrap();
                            writeln!(log, "{label}").unwrap();
                            log.sync_all().unwrap();
                            if lose_first_ack && attempt == 0 {
                                continue;
                            }
                            200
                        }
                        Err(envelope::ApplyRejection::BadSignature(_)) => 401,
                        Err(e) => panic!("unexpected fixture verification rejection: {e}"),
                    }
                };
                httpd::write_response(&mut stream, status, "Fixture", "application/json", b"{}").unwrap();
            }
        });
        Self { id: id.into(), board: board.into(), addr, effects, stop, handle: Some(handle), requests }
    }

    pub fn announce(&self, controller: &FleetController) {
        let event = Announce {
            profile: ANNOUNCE_PROFILE.into(), schema: ANNOUNCE_SCHEMA, device_id: self.id.clone(),
            model: self.board.clone(), hostname: self.id.clone(), ip: self.addr.ip().to_string(),
            api_port: self.addr.port(), mac: String::new(), board_target: self.board.clone(),
            sw_version: "sim".into(), enrolled: false, cert_sha256: String::new(),
        };
        let intake = controller.intake_addr().unwrap();
        assert!(intake.ip().is_loopback());
        let udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        udp.send_to(&serde_json::to_vec(&event).unwrap(), intake).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !controller.devices().iter().any(|d| d.device_id == self.id && d.api_port == self.addr.port()) {
            assert!(Instant::now() < deadline, "unicast device discovery timed out");
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    pub fn effects(&self) -> Vec<String> {
        match fs::read_to_string(&self.effects) {
            Ok(text) => text.lines().map(String::from).collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => panic!("effect log read failed: {e}"),
        }
    }
}

impl Drop for FamilyDevice {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.handle.take().unwrap().join().unwrap();
    }
}
