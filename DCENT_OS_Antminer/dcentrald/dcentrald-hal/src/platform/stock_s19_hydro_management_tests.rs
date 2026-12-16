use super::*;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{mpsc, Condvar};

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[derive(Default)]
struct RecordingState {
    writes: Vec<(u32, u32)>,
    reads: Vec<u32>,
    replies: BTreeMap<u8, VecDeque<u8>>,
    current: u32,
    version: u32,
    plug: u32,
    bad_completion: bool,
    block_at: Option<usize>,
    blocked: Option<mpsc::SyncSender<()>>,
    released: bool,
}
struct RecordingRegisters {
    state: Mutex<RecordingState>,
    release: Condvar,
}
impl RecordingRegisters {
    fn new(chains: &[u8], rounds: usize) -> Arc<Self> {
        let mut state = RecordingState {
            version: 0xc501,
            plug: chains.iter().fold(0, |mask, &chain| mask | (1 << chain)),
            current: 0x8000_0000,
            ..Default::default()
        };
        for &chain in chains {
            let mut bytes = VecDeque::new();
            for _ in 0..rounds {
                for (index, _) in SENSORS.iter().enumerate() {
                    bytes.extend([0x3b, 1]);
                    let reply = [7, 0x3c, 1, 30 + chain + index as u8 * 4, 0];
                    let sum: u16 = reply.iter().map(|&b| u16::from(b)).sum();
                    bytes.extend(reply);
                    bytes.extend(sum.to_be_bytes());
                }
            }
            state.replies.insert(chain, bytes);
        }
        Arc::new(Self {
            state: Mutex::new(state),
            release: Condvar::new(),
        })
    }
    fn unblock(&self) {
        self.state.lock().unwrap().released = true;
        self.release.notify_all();
    }
}
impl Registers for RecordingRegisters {
    fn read(&self, offset: u32) -> Result<u32, String> {
        let mut state = self.state.lock().unwrap();
        state.reads.push(offset);
        match offset {
            0 => Ok(state.version),
            8 => Ok(state.plug),
            0x30 | 0x34 => Ok(state.current),
            _ => Err("unexpected register read".into()),
        }
    }
    fn write(&self, offset: u32, word: u32) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        let index = state.writes.len();
        state.writes.push((offset, word));
        if state.block_at == Some(index) {
            if let Some(sent) = state.blocked.take() {
                sent.send(()).unwrap();
            }
            while !state.released {
                state = self.release.wait(state).unwrap();
            }
        }
        let byte = if word & 0x0200_0000 != 0 {
            let chain = ((word >> 16) & 7) as u8;
            state
                .replies
                .get_mut(&chain)
                .and_then(VecDeque::pop_front)
                .ok_or("injected short PIC read")?
        } else {
            0
        };
        state.current = if state.bad_completion {
            0xc000_0000
        } else {
            0x8000_0000 | u32::from(byte)
        };
        Ok(())
    }
}

#[derive(Default)]
struct RecordingDelay(Mutex<Vec<Duration>>);
impl Delay for RecordingDelay {
    fn pause(&self, duration: Duration, until: Instant) -> Result<(), String> {
        if Instant::now() >= until {
            return Err("test deadline elapsed".into());
        }
        self.0.lock().unwrap().push(duration);
        // Only source-requested sleeps are elided. Acquisitions still use
        // actual worker Instant::now(), not manufactured measurement stamps.
        Ok(())
    }
}
fn make_owner(registers: Arc<RecordingRegisters>) -> Arc<StockHydroPicOwner> {
    StockHydroPicOwner::observe(registers, Arc::new(RecordingDelay::default())).unwrap()
}

#[test]
fn actual_receipt_schema_binds_exact_source_target_and_current_boot() {
    let boot = "12345678-1234-1234-1234-123456789abc";
    let value = serde_json::json!({"schema":1,"boot_id":boot,"board_target":TARGET,"census_row":TARGET,"expected_board_name":BOARD,"fabric_profile":PROFILE,"bitstream_sha256":BITSTREAM,"load_completed":true,"prog_done":1,"observed_fclk0_hz":100000000});
    let receipt: BootReceipt = serde_json::from_value(value.clone()).unwrap();
    assert!(validate_boot(&receipt, boot, TARGET).is_ok());
    assert!(validate_boot(&receipt, "87654321-1234-1234-1234-123456789abc", TARGET).is_err());
    assert!(validate_boot(&receipt, boot, "am2-s19").is_err());
    for (field, wrong) in [
        (
            "bitstream_sha256",
            serde_json::json!("4e2f7a0bb5d65b8f7ad43bea1290c8646c5f7b49321c768418bdfdc9e04afe22"),
        ),
        ("expected_board_name", serde_json::json!("HHB28602")),
        ("load_completed", serde_json::json!(false)),
        ("prog_done", serde_json::json!(0)),
    ] {
        let mut bad = value.clone();
        bad[field] = wrong;
        assert!(validate_boot(&serde_json::from_value(bad).unwrap(), boot, TARGET).is_err());
    }
}

#[tokio::test]
async fn complete_four_chain_worker_pass_uses_exact_frames_and_real_acquisition_instants() {
    let registers = RecordingRegisters::new(&[0, 1, 2, 3], 1);
    let delays = Arc::new(RecordingDelay::default());
    let owner = StockHydroPicOwner::observe(registers.clone(), delays.clone()).unwrap();
    assert_eq!(owner.observation().chains(), &[0, 1, 2, 3]);
    assert_eq!(owner.observation().version(), 0xc501); // recording backend value, not a live ABI claim
    assert!(registers.state.lock().unwrap().writes.is_empty());
    let before = Instant::now();
    let pass = owner.acquire(deadline()).await.unwrap();
    let now = Instant::now();
    assert_eq!(pass.attempts().len(), 8);
    for (index, attempt) in pass.attempts().iter().enumerate() {
        let chain = index as u8 / 2;
        let sensor = SENSORS[index % 2];
        assert_eq!((attempt.chain(), attempt.sensor()), (chain, sensor));
        let sample = attempt.sample().unwrap();
        assert_eq!((sample.chain(), sample.sensor()), (chain, sensor));
        assert!(sample.acquired_at() >= before && sample.acquired_at() <= now);
        assert_eq!(
            sample.integer_celsius(),
            30 + i16::from(chain) + (index % 2) as i16 * 4
        );
    }
    let extrema = pass.extrema(&owner, now, Duration::from_secs(1)).unwrap();
    assert_eq!((extrema.minimum_c, extrema.maximum_c), (30, 37));
    assert_eq!(
        extrema.acquired_at,
        pass.attempts()[0].sample().unwrap().acquired_at()
    );
    let mut expected = Vec::new();
    for chain in 0..4_u8 {
        for sensor in SENSORS {
            // Independent literal protocol totals from original4c5c0/4da28.
            for byte in [0x55, 0xaa, 6, 0x3b, sensor, 0, 0, 0x41 + sensor] {
                expected.push((0x30, 0x0040_0000 | u32::from(chain) << 16 | u32::from(byte)));
            }
            expected.extend(std::iter::repeat_n(
                (0x30, 0x0248_0000 | u32::from(chain) << 16),
                2,
            ));
            for byte in [0x55, 0xaa, 6, 0x3c, sensor, 2, 0, 0x44 + sensor] {
                expected.push((0x30, 0x0040_0000 | u32::from(chain) << 16 | u32::from(byte)));
            }
            expected.extend(std::iter::repeat_n(
                (0x30, 0x0248_0000 | u32::from(chain) << 16),
                7,
            ));
        }
    }
    assert_eq!(registers.state.lock().unwrap().writes, expected);
    assert_eq!(
        *delays.0.lock().unwrap(),
        vec![Duration::from_millis(10); 56]
    );
    owner.drain(deadline()).await.unwrap();
    assert!(pass.extrema(&owner, now, Duration::from_secs(1)).is_err());
}

#[test]
fn register_tables_are_distinct_and_flat_slot_three_is_not_lost() {
    assert_eq!(RegisterTable::from_plug(8).iic_offset(), 0x30);
    assert_eq!(RegisterTable::from_plug(0x8000_0001).iic_offset(), 0x34);
    assert_eq!(portal_word(3, Some(0x55)), 0x0043_0055);
    assert_eq!(portal_word(3, None), 0x024b_0000);
    let flat = RecordingRegisters::new(&[3], 1);
    assert_eq!(make_owner(flat).observation().chains(), &[3]);
    let grouped = RecordingRegisters::new(&[0], 1);
    grouped.state.lock().unwrap().plug = 0x8000_0001;
    assert!(
        StockHydroPicOwner::observe(grouped.clone(), Arc::new(RecordingDelay::default())).is_err()
    );
    assert!(grouped.state.lock().unwrap().writes.is_empty());
}

#[tokio::test]
async fn invalid_checksum_keeps_actual_bytes_and_never_completes_the_population() {
    let registers = RecordingRegisters::new(&[0, 1], 1);
    *registers
        .state
        .lock()
        .unwrap()
        .replies
        .get_mut(&0)
        .unwrap()
        .back_mut()
        .unwrap() ^= 1;
    let owner = make_owner(registers.clone());
    let pass = owner.acquire(deadline()).await.unwrap();
    assert!(pass.attempts()[0].sample().is_some());
    assert_eq!(pass.attempts()[1].reply().len(), 7);
    assert!(pass.attempts()[1].sample().is_none());
    assert!(pass.attempts()[1].error().unwrap().contains("checksum"));
    assert!(pass.attempts()[2].started_at().is_none());
    assert!(pass
        .extrema(&owner, Instant::now(), Duration::from_secs(1))
        .is_err());
    assert!(owner.terminal());
    assert_eq!(registers.state.lock().unwrap().writes.len(), 50);
    assert!(owner.acquire(deadline()).await.is_err());
    assert_eq!(registers.state.lock().unwrap().writes.len(), 50);
    assert!(owner.drain(deadline()).await.is_err()); // fixed length alone is not parser cleanup
}

#[tokio::test]
async fn partial_reply_retains_prefix_and_quarantines_the_exact_owner() {
    let registers = RecordingRegisters::new(&[0], 1);
    registers
        .state
        .lock()
        .unwrap()
        .replies
        .get_mut(&0)
        .unwrap()
        .truncate(8);
    let owner = make_owner(registers.clone());
    let weak = Arc::downgrade(&owner);
    let pass = owner.acquire(deadline()).await.unwrap();
    assert_eq!(pass.attempts()[0].selector_reply(), &[0x3b, 1]);
    assert_eq!(pass.attempts()[0].reply().len(), 6);
    assert!(pass.attempts()[0].sample().is_none());
    assert!(pass.attempts()[1].started_at().is_none());
    assert!(owner
        .drain(deadline())
        .await
        .unwrap_err()
        .contains("retains"));
    drop(owner);
    assert!(
        weak.upgrade().is_some(),
        "caller drop must not release an unresolved mapped owner"
    );
}

#[tokio::test]
async fn done_with_error_bit_is_not_accepted_as_a_completed_byte() {
    let registers = RecordingRegisters::new(&[0], 1);
    registers.state.lock().unwrap().bad_completion = true;
    let owner = make_owner(registers.clone());
    let pass = owner.acquire(deadline()).await.unwrap();
    assert!(pass.attempts()[0].sample().is_none());
    assert!(pass.attempts()[0].error().unwrap().contains("exact10"));
    assert_eq!(registers.state.lock().unwrap().writes.len(), 1);
    assert!(owner.drain(deadline()).await.is_err());
}

#[tokio::test]
async fn stable_new_acquisitions_advance_and_cached_pass_keeps_original_age() {
    let registers = RecordingRegisters::new(&[0, 3], 2);
    let owner = make_owner(registers);
    let first = owner.acquire(deadline()).await.unwrap();
    let original = first
        .extrema(&owner, Instant::now(), Duration::from_secs(1))
        .unwrap();
    std::thread::sleep(Duration::from_millis(1));
    let second = owner.acquire(deadline()).await.unwrap();
    let now = Instant::now();
    let current = second.extrema(&owner, now, Duration::from_secs(1)).unwrap();
    assert_eq!(
        (original.minimum_c, original.maximum_c),
        (current.minimum_c, current.maximum_c)
    );
    assert!(current.acquired_at > original.acquired_at);
    assert_eq!(
        first
            .extrema(&owner, now, Duration::from_secs(1))
            .unwrap()
            .acquired_at,
        original.acquired_at
    );
    assert!(first
        .extrema(&owner, now + Duration::from_secs(2), Duration::from_secs(1))
        .is_err());
    let other = make_owner(RecordingRegisters::new(&[0, 3], 1));
    assert!(second.extrema(&other, now, Duration::from_secs(1)).is_err());
}

#[tokio::test]
async fn changed_census_and_expired_or_terminal_requests_send_no_query() {
    let registers = RecordingRegisters::new(&[0], 1);
    let owner = make_owner(registers.clone());
    registers.state.lock().unwrap().plug = 2;
    assert!(owner.acquire(deadline()).await.is_err());
    assert!(owner.terminal());
    assert!(registers.state.lock().unwrap().writes.is_empty());
    let registers = RecordingRegisters::new(&[0], 1);
    let owner = make_owner(registers.clone());
    assert!(owner
        .acquire(Instant::now() - Duration::from_secs(1))
        .await
        .is_err());
    assert!(registers.state.lock().unwrap().writes.is_empty());
    owner.latch_terminal();
    assert!(owner.acquire(deadline()).await.is_err());
    assert!(registers.state.lock().unwrap().writes.is_empty());
}

struct ReleaseOnDrop(Arc<RecordingRegisters>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.unblock();
    }
}

struct DescriptorRegisters {
    inner: Arc<RecordingRegisters>,
    _lease: File,
}
impl DescriptorRegisters {
    fn open(path: &std::path::Path, inner: Arc<RecordingRegisters>) -> Result<Arc<Self>, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path)
            .map_err(|e| e.to_string())?;
        // SAFETY: valid retained descriptor; a nonblocking exclusive flock
        // touches only this test's freshly-created private temporary file.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(Arc::new(Self {
            inner,
            _lease: file,
        }))
    }
}
impl Registers for DescriptorRegisters {
    fn read(&self, offset: u32) -> Result<u32, String> {
        self.inner.read(offset)
    }
    fn write(&self, offset: u32, word: u32) -> Result<(), String> {
        self.inner.write(offset, word)
    }
}
struct TestDirectory(std::path::PathBuf);
impl TestDirectory {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "dcent-hydro-descriptor-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for TestDirectory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[tokio::test]
async fn malformed_full_reply_retains_real_descriptor_and_excludes_replacement() {
    for bad_selector in [true, false] {
        let directory = TestDirectory::new();
        let path = directory.0.join("portal.lock");
        let recording = RecordingRegisters::new(&[0], 1);
        {
            let mut state = recording.state.lock().unwrap();
            let replies = state.replies.get_mut(&0).unwrap();
            if bad_selector {
                replies[0] ^= 1;
            } else {
                replies[8] ^= 1;
            }
        }
        let registers = DescriptorRegisters::open(&path, recording).unwrap();
        let owner =
            StockHydroPicOwner::observe(registers, Arc::new(RecordingDelay::default())).unwrap();
        let pass = owner.acquire(deadline()).await.unwrap();
        assert!(pass.attempts()[0].sample().is_none());
        assert_eq!(pass.attempts()[0].selector_reply().len(), 2);
        if !bad_selector {
            assert_eq!(pass.attempts()[0].reply().len(), 7);
        }
        assert!(owner.drain(deadline()).await.is_err());
        drop(owner);
        assert!(
            DescriptorRegisters::open(&path, RecordingRegisters::new(&[0], 1)).is_err(),
            "a new descriptor must not replace the quarantined mapping"
        );
    }
}

#[tokio::test]
async fn validated_complete_pair_and_join_allow_clean_descriptor_release() {
    let directory = TestDirectory::new();
    let path = directory.0.join("portal.lock");
    let registers = DescriptorRegisters::open(&path, RecordingRegisters::new(&[0], 1)).unwrap();
    let owner =
        StockHydroPicOwner::observe(registers, Arc::new(RecordingDelay::default())).unwrap();
    let pass = owner.acquire(deadline()).await.unwrap();
    assert!(pass.attempts().iter().all(|a| a.sample().is_some()));
    owner.drain(deadline()).await.unwrap();
    drop(owner);
    assert!(DescriptorRegisters::open(&path, RecordingRegisters::new(&[0], 1)).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_retains_current_pair_and_drain_joins_before_lease_can_drop() {
    let registers = RecordingRegisters::new(&[0, 1], 1);
    let release = ReleaseOnDrop(registers.clone());
    let (sent, received) = mpsc::sync_channel(1);
    {
        let mut state = registers.state.lock().unwrap();
        state.block_at = Some(3);
        state.blocked = Some(sent);
    }
    let owner = make_owner(registers.clone());
    let worker = owner.clone();
    let task = tokio::spawn(async move { worker.acquire(deadline()).await });
    tokio::task::spawn_blocking(move || received.recv_timeout(Duration::from_secs(1)).unwrap())
        .await
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(owner.terminal());
    let drainer = owner.clone();
    let drain = tokio::spawn(async move { drainer.drain(deadline()).await });
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(
        !drain.is_finished(),
        "drain cannot claim a blocked physical worker joined"
    );
    drop(release);
    drain.await.unwrap().unwrap();
    assert_eq!(
        registers.state.lock().unwrap().writes.len(),
        25,
        "only the already-admitted fixed pair may finish"
    );
    assert!(owner.acquire(deadline()).await.is_err());
}

#[tokio::test]
async fn retained_feed_publishes_real_chain_samples_without_refreshing_cached_age() {
    let registers = RecordingRegisters::new(&[0, 1, 2, 3], 2);
    let owner = make_owner(registers);
    let feed = PicFeed::new(owner.clone());
    assert!(Arc::ptr_eq(feed.owner(), &owner));
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(5))
        .is_err());
    feed.refresh(deadline()).await.unwrap();
    let first = feed
        .observe(Instant::now(), Duration::from_secs(5))
        .unwrap();
    assert_eq!(
        first
            .samples()
            .map(|s| (s.chain(), s.sensor()))
            .collect::<Vec<_>>(),
        vec![
            (0, 0x48),
            (0, 0x49),
            (1, 0x48),
            (1, 0x49),
            (2, 0x48),
            (2, 0x49),
            (3, 0x48),
            (3, 0x49)
        ]
    );
    assert_eq!(
        (first.extrema().minimum_c, first.extrema().maximum_c),
        (30, 37)
    );
    assert!(first.extrema().acquired_at >= feed.epoch());
    tokio::time::sleep(Duration::from_millis(2)).await;
    let cached = feed
        .observe(Instant::now(), Duration::from_secs(5))
        .unwrap();
    assert_eq!(cached.extrema().acquired_at, first.extrema().acquired_at);
    assert!(feed.observe(Instant::now(), Duration::ZERO).is_err());
    feed.refresh(deadline()).await.unwrap();
    let second = feed
        .observe(Instant::now(), Duration::from_secs(5))
        .unwrap();
    assert!(second.extrema().acquired_at > first.extrema().acquired_at);
    assert_eq!(second.extrema().minimum_c, first.extrema().minimum_c);
    feed.drain(deadline()).await.unwrap();
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(5))
        .is_err());
}

#[tokio::test]
async fn failed_new_read_revokes_previous_published_feed() {
    let registers = RecordingRegisters::new(&[3], 1);
    let owner = make_owner(registers.clone());
    let feed = PicFeed::new(owner.clone());
    feed.refresh(deadline()).await.unwrap();
    assert!(feed.observe(Instant::now(), Duration::from_secs(5)).is_ok());
    // There are no further injected bytes. This exercises the real worker's
    // failed-read/terminal path, rather than injecting a fabricated pass.
    assert!(feed.refresh(deadline()).await.is_err());
    assert!(owner.terminal());
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(5))
        .is_err());
}

#[tokio::test]
async fn complete_eeprom_then_pic_read_reuses_one_owner_and_retained_descriptor() {
    let directory = TestDirectory::new();
    let path = directory.0.join("portal.lock");
    let recording = RecordingRegisters::new(&[0, 1, 2, 3], 1);
    {
        let mut state = recording.state.lock().unwrap();
        for &chain in &[0, 1, 2, 3] {
            let replies = state.replies.get_mut(&chain).unwrap();
            let mut page: VecDeque<u8> = (0..=255).map(|b| (b as u8).wrapping_add(chain)).collect();
            page.append(replies);
            *replies = page;
        }
    }
    let registers = DescriptorRegisters::open(&path, recording.clone()).unwrap();
    let delays = Arc::new(RecordingDelay::default());
    let owner = StockHydroPicOwner::observe(registers, delays.clone()).unwrap();
    let start = Instant::now();
    let pass = owner.acquire_eeprom(deadline()).await.unwrap();
    let end = Instant::now();
    assert!(pass.complete_for(&owner));
    for (chain, attempt) in pass.attempts().iter().enumerate() {
        assert_eq!(attempt.chain(), chain as u8);
        assert_eq!(
            attempt.bytes(),
            &(0..=255)
                .map(|b| (b as u8).wrapping_add(chain as u8))
                .collect::<Vec<_>>()
        );
        assert!(attempt.started_at().unwrap() >= start);
        assert!(attempt.completed_at().unwrap() <= end);
        assert!(attempt.completed_at() >= attempt.started_at());
    }
    let writes = recording.state.lock().unwrap().writes.clone();
    assert_eq!(writes.len(), 1024);
    for (i, &(offset, word)) in writes.iter().enumerate() {
        let chain = (i / 256) as u32;
        assert_eq!(offset, 0x30);
        assert_eq!(
            word,
            0x03a8_0000 | (chain << 16) | (((i % 256) as u32) << 8)
        );
    }
    let pauses = delays.0.lock().unwrap().clone();
    assert_eq!(
        pauses
            .iter()
            .filter(|&&d| d == Duration::from_millis(10))
            .count(),
        1024
    );
    assert_eq!(
        pauses
            .iter()
            .filter(|&&d| d == Duration::from_millis(500))
            .count(),
        4
    );
    assert!(DescriptorRegisters::open(&path, RecordingRegisters::new(&[0], 1)).is_err());
    let feed = PicFeed::new(owner.clone());
    feed.refresh(deadline()).await.unwrap();
    assert_eq!(
        feed.observe(Instant::now(), Duration::from_secs(5))
            .unwrap()
            .samples()
            .count(),
        8
    );
    assert!(pass.complete_for(feed.owner()));
    feed.drain(deadline()).await.unwrap();
    drop(feed);
    drop(owner);
    assert!(DescriptorRegisters::open(&path, RecordingRegisters::new(&[0], 1)).is_ok());
}

#[tokio::test]
async fn partial_eeprom_read_keeps_raw_evidence_and_quarantines_descriptor() {
    let directory = TestDirectory::new();
    let path = directory.0.join("portal.lock");
    let recording = RecordingRegisters::new(&[3], 0);
    recording
        .state
        .lock()
        .unwrap()
        .replies
        .insert(3, VecDeque::from([0x11, 0x22, 0x33]));
    let owner = StockHydroPicOwner::observe(
        DescriptorRegisters::open(&path, recording).unwrap(),
        Arc::new(RecordingDelay::default()),
    )
    .unwrap();
    let pass = owner.acquire_eeprom(deadline()).await.unwrap();
    assert!(pass.same_owner(&owner));
    assert!(!pass.complete_for(&owner));
    assert_eq!(pass.attempts()[0].chain(), 3);
    assert_eq!(pass.attempts()[0].bytes(), &[0x11, 0x22, 0x33]);
    assert!(pass.attempts()[0].completed_at().is_none());
    assert!(pass.attempts()[0].error().is_some());
    assert!(owner.drain(deadline()).await.is_err());
    drop(owner);
    assert!(DescriptorRegisters::open(&path, RecordingRegisters::new(&[3], 1)).is_err());
}

#[tokio::test]
async fn decoded_factory_tuple_is_observed_through_the_same_actual_eeprom_worker() {
    // Existing Sep2 held NBP1901 encrypted span, with unused page padding.
    // This validates the acquisition/decode/owner join, not a Hydro model
    // identity or a newly captured complete physical factory page.
    let prefix = concat!(
        "11422213c85248cf1657052522c82540d466dda751d68d4d5cfe15d56138b98f",
        "8cd7565a7b393d3894ec7f42e1beeef92aeb6b75955ed63d80be85f6a8131757ade4"
    );
    let mut raw = [0xff; 256];
    for (i, pair) in prefix.as_bytes().chunks_exact(2).enumerate() {
        raw[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    let registers = RecordingRegisters::new(&[3], 0);
    registers
        .state
        .lock()
        .unwrap()
        .replies
        .insert(3, VecDeque::from(raw));
    let owner = make_owner(registers.clone());
    let before = Instant::now();
    let wire = owner.acquire_eeprom(deadline()).await.unwrap();
    let after = Instant::now();
    let factory = wire.decode_factory(&owner).unwrap();
    assert!(factory.belongs_to_active_owner(&owner));
    assert_eq!(factory.pages().len(), 1);
    let observed = &factory.pages()[0];
    assert_eq!(observed.chain(), 3);
    assert!(observed.started_at() >= before && observed.acquired_at() <= after);
    assert_eq!(observed.page().raw(), &raw);
    let old = dcentrald_api_types::hashboard_eeprom::decode_nbp1901_factory_page(&raw).unwrap();
    assert_eq!(
        observed.page().tuple().serial.as_deref(),
        Some(old.hashboard_sn.as_str())
    );
    assert_eq!(
        observed.page().tuple().factory_frequency_mhz,
        old.frequency_mhz
    );
    let other = make_owner(RecordingRegisters::new(&[3], 0));
    assert!(!factory.belongs_to_active_owner(&other));
    assert!(wire.decode_factory(&other).is_err());
    assert_eq!(registers.state.lock().unwrap().writes.len(), 256);
    owner.latch_terminal();
    assert!(!factory.belongs_to_active_owner(&owner));
    assert!(wire.decode_factory(&owner).is_err());
    assert_eq!(
        observed.page().raw(),
        &raw,
        "terminal state does not rewrite retained bytes"
    );
}

#[test]
fn pure_asic_sensor_plan_keeps_slot_three_and_same_owner_without_device_io() {
    let registers = RecordingRegisters::new(&[3], 0);
    let owner = make_owner(registers.clone());
    let before = registers.state.lock().unwrap().reads.len();
    let plan = owner
        .prepare_sensor_command(
            3,
            103,
            StockSensorCommandKind::Temperature(SensorChannel::Remote),
        )
        .unwrap();
    assert!(plan.belongs_to_active_owner(&owner));
    assert_eq!(plan.chain(), 3);
    assert_eq!(
        &plan.command().body()[..8],
        &[0x41, 9, 206, 0x1c, 1, 0x98, 1, 0]
    );
    let words = plan.port_data();
    assert_eq!(words[0], (0xc4, 0x4109ce1c));
    assert_eq!(words[1], (0xc8, 0x01980100));
    assert_eq!(words[2], (0xcc, u32::from(plan.command().body()[8]) << 24));
    assert_eq!(plan.control_after_read(0x12345678), 0x92b35678);
    let other = make_owner(RecordingRegisters::new(&[3], 0));
    assert!(!plan.belongs_to_active_owner(&other));
    assert!(owner
        .prepare_sensor_command(0, 103, StockSensorCommandKind::Manufacturer)
        .is_err());
    assert_eq!(registers.state.lock().unwrap().reads.len(), before);
    assert!(registers.state.lock().unwrap().writes.is_empty());
    owner.latch_terminal();
    assert!(!plan.belongs_to_active_owner(&owner));
    assert!(owner
        .prepare_sensor_command(3, 103, StockSensorCommandKind::Manufacturer)
        .is_err());
}

#[test]
fn stock_three_sensor_parts_and_extended_integer_codec_preserve_positive_data() {
    for (id, model, offset) in [
        (0x1a, StockSensorModel::Nct218, -10),
        (0x55, StockSensorModel::Tmp451, -14),
        (0x59, StockSensorModel::Ct7451, -12),
    ] {
        assert_eq!(
            StockSensorModel::from_manufacturer_result(0xfe00 | id).unwrap(),
            model
        );
        assert_eq!(model.manufacturer_id(), id as u8);
        assert_eq!(model.hydro_offset(), offset);
    }
    assert_eq!(
        SensorChannel::Local.decode_extended_result(0x62).unwrap(),
        34
    );
    assert_eq!(
        SensorChannel::Remote
            .decode_extended_result(0x017a)
            .unwrap(),
        58
    );
    assert_eq!(
        SensorChannel::Local.decode_extended_result(0x3f).unwrap(),
        -1
    );
    assert_eq!(
        SensorChannel::Local.decode_extended_result(0xff).unwrap(),
        191
    );
    for word in [0, 0xe0000062, 0x0162, 0x6200] {
        assert!(SensorChannel::Local.decode_extended_result(word).is_err());
    }
    assert!(StockSensorModel::from_manufacturer_result(0xfe7f).is_err());
}

#[test]
fn every_expected_profile_position_prepares_fixed_read_and_calibration_data_on_same_owner() {
    let registers = RecordingRegisters::new(&[0, 1, 2, 3], 0);
    let owner = make_owner(registers.clone());
    let before = registers.state.lock().unwrap().reads.len();
    let kinds = [
        StockSensorCommandKind::Manufacturer,
        StockSensorCommandKind::Temperature(SensorChannel::Local),
        StockSensorCommandKind::Temperature(SensorChannel::Remote),
        StockSensorCommandKind::ReadBridgeStatus,
        StockSensorCommandKind::EnableExtendedRange,
        StockSensorCommandKind::SetHydroOffset(StockSensorModel::Nct218),
        StockSensorCommandKind::SetHydroOffset(StockSensorModel::Tmp451),
        StockSensorCommandKind::SetHydroOffset(StockSensorModel::Ct7451),
    ];
    for &chain in owner.observation().chains() {
        for &index in dcentrald_common::hydro_cooling_feedback::S19_HYDRO_NCT218_ASIC_INDICES {
            for kind in kinds {
                let plan = owner.prepare_sensor_command(chain, index, kind).unwrap();
                assert_eq!(plan.command().asic_index(), index);
                assert_eq!(plan.command().body()[2], (index * 2) as u8);
                assert!(plan.belongs_to_active_owner(&owner));
            }
        }
    }
    assert!(owner
        .prepare_sensor_command(0, 104, StockSensorCommandKind::Manufacturer)
        .is_err());
    assert_eq!(registers.state.lock().unwrap().reads.len(), before);
    assert!(
        registers.state.lock().unwrap().writes.is_empty(),
        "pure plans never dispatch ASIC writes"
    );
}
