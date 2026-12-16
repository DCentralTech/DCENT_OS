//! Independent SRI crypto, frame and message codecs exercise the production client.
//! No DCENT mock-pool feature, local server codec or deterministic crypto bypass.
use binary_sv2::{from_bytes, GetSize, Serialize, Sv2Option};
use common_messages_sv2::*;
use dcentrald_stratum::{
    types::*,
    v2::{
        adapter::{extended_job_to_job_template, sv2_to_job_template, ExtendedJobAssembly},
        channel::{ChannelState, Sv2Event, Sv2MiningChannel},
        noise::NoiseSession,
        types as client_types,
    },
    work::validate_share,
    StratumV2Client, WorkBuilder,
};
use framing_sv2::{framing::Sv2Frame, header::Header};
use mining_sv2::*;
use noise_sv2::{NoiseEngine, Responder};
use secp256k1::{Keypair, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use std::{future::Future, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

const CHANNEL: u32 = 7;
const JOB: u32 = 42;
const NTIME: u32 = 1_783_000_000;
const VERSION: u32 = 0x2000_0000;

fn encode_sri<T: Serialize + GetSize>(message: T, kind: u8, channel: bool) -> Vec<u8> {
    let frame: Sv2Frame<T, Vec<u8>> = Sv2Frame::from_message(message, kind, 0, channel).unwrap();
    let mut bytes = vec![0; frame.encoded_length()];
    frame.serialize(&mut bytes).unwrap();
    bytes
}

// Both the in-process peer and encrypted TCP peer use the pinned upstream
// message structs and serializer. No DCENT encoder constructs these frames.
fn job_frame(extended: bool, id: u32, start: Option<u32>) -> Vec<u8> {
    if extended {
        let (prefix, suffix) = coinbase_parts();
        encode_sri(
            NewExtendedMiningJob {
                channel_id: CHANNEL,
                job_id: id,
                min_ntime: Sv2Option::new(start),
                version: VERSION,
                version_rolling_allowed: true,
                merkle_path: vec![].try_into().unwrap(),
                coinbase_tx_prefix: prefix.as_slice().try_into().unwrap(),
                coinbase_tx_suffix: suffix.as_slice().try_into().unwrap(),
            },
            MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB,
            true,
        )
    } else {
        encode_sri(
            NewMiningJob {
                channel_id: CHANNEL,
                job_id: id,
                min_ntime: Sv2Option::new(start),
                version: VERSION,
                merkle_root: (&[0x55; 32]).into(),
            },
            MESSAGE_TYPE_NEW_MINING_JOB,
            true,
        )
    }
}

fn prev_hash(salt: u8) -> [u8; 32] {
    std::array::from_fn(|i| (i as u8).wrapping_add(salt))
}

fn activation_frame(id: u32, time: u32, salt: u8) -> Vec<u8> {
    encode_sri(
        SetNewPrevHash {
            channel_id: CHANNEL,
            job_id: id,
            prev_hash: (&prev_hash(salt)).into(),
            min_ntime: time,
            nbits: 0x1d00ffff,
        },
        MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH,
        true,
    )
}

fn authority() -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[17; 32]).unwrap(),
    )
}

async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), f)
        .await
        .expect("SRI interop deadline")
}

struct ClientTask(tokio::task::JoinHandle<()>);
impl Drop for ClientTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Peer {
    socket: TcpStream,
    noise: NoiseEngine,
}
impl Peer {
    async fn accept(listener: &TcpListener) -> Self {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut act1 = [0; 64];
        socket.read_exact(&mut act1).await.unwrap();
        let (act2, noise) = Responder::new(authority(), 3600).step_1(act1).unwrap();
        // TCP does not preserve writes. Deliberately fragment the handshake.
        for part in act2.chunks(13) {
            socket.write_all(part).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Self { socket, noise }
    }

    async fn recv(&mut self, kind: u8, channel: bool) -> Vec<u8> {
        let mut header = vec![0; 22];
        self.socket.read_exact(&mut header).await.unwrap();
        self.noise.decrypt(&mut header).unwrap();
        let parsed = Header::from_bytes(&header).unwrap();
        assert_eq!(parsed.msg_type(), kind);
        assert_eq!(parsed.channel_msg(), channel);
        assert_eq!(parsed.ext_type_without_channel_msg(), 0);
        assert!(parsed.encrypted_len() <= 65_535, "bounded test peer");
        let mut payload = vec![0; parsed.encrypted_len()];
        self.socket.read_exact(&mut payload).await.unwrap();
        self.noise.decrypt(&mut payload).unwrap();
        payload
    }

    async fn send<T: Serialize + GetSize>(&mut self, message: T, kind: u8, channel: bool) {
        self.send_frame(encode_sri(message, kind, channel)).await;
    }

    async fn send_frame(&mut self, bytes: Vec<u8>) {
        let mut header = bytes[..6].to_vec();
        let mut payload = bytes[6..].to_vec();
        self.noise.encrypt(&mut header).unwrap();
        self.noise.encrypt(&mut payload).unwrap();
        header.extend(payload);
        // Exercise incremental encrypted-header and payload receive states too.
        for part in header.chunks(11) {
            self.socket.write_all(part).await.unwrap();
            tokio::task::yield_now().await;
        }
    }

    async fn open(&mut self, extended: bool) {
        self.open_with_target(extended, [255; 32]).await;
    }

    async fn open_with_target(&mut self, extended: bool, target_le: [u8; 32]) {
        self.open_with_target_filter(extended, target_le, |response| response)
            .await;
    }

    async fn open_with_target_filter<F: FnOnce(Vec<u8>) -> Vec<u8>>(
        &mut self,
        extended: bool,
        target_le: [u8; 32],
        filter: F,
    ) {
        let mut bytes = self.recv(MESSAGE_TYPE_SETUP_CONNECTION, false).await;
        let setup: SetupConnection = from_bytes(&mut bytes).unwrap();
        assert_eq!(setup.protocol, Protocol::MiningProtocol);
        assert_eq!((setup.min_version, setup.max_version), (2, 2));
        self.send(
            SetupConnectionSuccess {
                used_version: 2,
                flags: setup.flags,
            },
            MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS,
            false,
        )
        .await;
        let response = if extended {
            let mut bytes = self
                .recv(MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL, false)
                .await;
            let open: OpenExtendedMiningChannel = from_bytes(&mut bytes).unwrap();
            assert_eq!(open.nominal_hash_rate, 500_000_000_000.0);
            encode_sri(
                OpenExtendedMiningChannelSuccess {
                    request_id: open.request_id,
                    channel_id: CHANNEL,
                    target: (&target_le).into(),
                    extranonce_size: 4,
                    extranonce_prefix: (&[0xaa, 0xbb][..]).try_into().unwrap(),
                    group_channel_id: 99,
                },
                MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
                false,
            )
        } else {
            let mut bytes = self
                .recv(MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL, false)
                .await;
            let open: OpenStandardMiningChannel = from_bytes(&mut bytes).unwrap();
            assert_eq!(open.nominal_hash_rate, 500_000_000_000.0);
            encode_sri(
                OpenStandardMiningChannelSuccess {
                    request_id: open.request_id,
                    channel_id: CHANNEL,
                    target: (&target_le).into(),
                    extranonce_prefix: (&[0xaa, 0xbb][..]).try_into().unwrap(),
                    group_channel_id: 99,
                },
                MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS,
                false,
            )
        };
        self.send_frame(filter(response)).await;
    }

    async fn future_job(&mut self, extended: bool, id: u32) {
        self.send_frame(job_frame(extended, id, None)).await;
    }

    async fn active_job(&mut self, extended: bool, id: u32, time: u32) {
        self.send_frame(job_frame(extended, id, Some(time))).await;
    }

    async fn activate(&mut self, id: u32, time: u32, salt: u8) {
        self.send_frame(activation_frame(id, time, salt)).await;
    }
}

// A structurally valid coinbase with an 8-byte scriptSig: two fixed bytes,
// two pool-prefix bytes and four miner bytes; one OP_TRUE output.
fn coinbase_parts() -> (Vec<u8>, Vec<u8>) {
    let mut prefix = vec![1, 0, 0, 0, 1];
    prefix.extend([0; 32]);
    prefix.extend([255; 4]);
    prefix.extend([8, 1, 1]);
    let mut suffix = vec![255; 4];
    suffix.push(1);
    suffix.extend([0; 8]);
    suffix.extend([1, 0x51, 0, 0, 0, 0]);
    (prefix, suffix)
}

fn config(addr: std::net::SocketAddr, extended: bool) -> StratumConfig {
    let mut authority_payload = vec![1, 0];
    authority_payload.extend(authority().x_only_public_key().0.serialize());
    let key = bs58::encode(authority_payload).with_check().into_string();
    let url = format!("stratum2+tcp://{addr}/{key}");
    serde_json::from_value(serde_json::json!({
        "pool1": { "url": url, "sv2_url": url, "protocol": "sv2", "sv2_mining_dialect": "sri_min_ntime", "worker": "interop.worker", "password": "x" },
        "donation": { "enabled": false, "percent": 0.0, "pool_url": "", "worker": "", "password": "", "cycle_duration_s": 3600 },
        "version_rolling": extended, "version_rolling_mask": 0x1fffe000u32,
        "experimental_sv2_ack": true, "hash_on_disconnect": false, "nominal_hashrate_ghs": 500.0,
        "sv2_extended_channel": extended, "protocol": "sv2"
    })).unwrap()
}

fn share(job: &JobTemplate) -> ValidShare {
    ValidShare {
        work_generation: job.work_generation,
        pool_target_difficulty: job.pool_difficulty,
        worker_name: "interop.worker".into(),
        job_id: job.job_id.clone(),
        extranonce2: String::new(),
        ntime: format!("{:08x}", job.ntime),
        nonce: "12345678".into(),
        version_bits: None,
        version: job.version,
        achieved_difficulty: Some(1.0),
    }
}

fn check_header(job: &JobTemplate, time: u32, salt: u8) {
    let work = WorkBuilder::new().next_work(job).unwrap();
    assert_eq!(work.prev_block_hash, prev_hash(salt));
    assert_eq!(work.ntime, time);
    assert_eq!(work.version, VERSION);
    // Hash an independently assembled raw header, then check the real ASIC
    // midstate/tail path at that exact hash boundary.
    let nonce = 0x1234_5678u32;
    let mut header = VERSION.to_le_bytes().to_vec();
    header.extend(prev_hash(salt));
    header.extend(job.merkle_root);
    header.extend(time.to_le_bytes());
    header.extend(0x1d00ffffu32.to_le_bytes());
    header.extend(nonce.to_le_bytes());
    let mut target: [u8; 32] = Sha256::digest(Sha256::digest(header)).into();
    target.reverse();
    let mut tail = [0; 12];
    tail[..4].copy_from_slice(&work.merkle4);
    tail[4..8].copy_from_slice(&work.ntime.to_le_bytes());
    tail[8..].copy_from_slice(&work.nbits.to_le_bytes());
    assert!(validate_share(&work.midstates[0], &tail, nonce, &target));
}

async fn lifecycle(extended: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(addr.ip().is_loopback());
    eprintln!(
        "owned SRI {} peer fixture listening on {addr}",
        if extended { "extended" } else { "standard" }
    );
    let (job_tx, mut jobs) = mpsc::channel(32);
    let (shares, share_rx) = mpsc::channel(8);
    let (status_tx, mut statuses) = mpsc::channel(256);
    let client = StratumV2Client::new(config(addr, extended), 500.0, job_tx, share_rx, status_tx);
    let _client = ClientTask(tokio::spawn(client.run()));
    let mut peer = Peer::accept(&listener).await;
    peer.open(extended).await;
    peer.future_job(extended, JOB).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), jobs.recv())
            .await
            .is_err(),
        "future work must remain parked"
    );
    peer.activate(JOB, NTIME, 3).await;
    let job = loop {
        let job = jobs.recv().await.unwrap();
        if !job.is_flush_only() {
            break job;
        }
    };
    assert_eq!(job.job_id, JOB.to_string());
    assert_eq!(job.ntime, NTIME);
    assert_eq!(job.version, VERSION);
    check_header(&job, NTIME, 3);
    if extended {
        assert_eq!(job.extranonce1, [0xaa, 0xbb]);
        assert_eq!(job.extranonce2_size, 0); // header-only mining: client fixes one extranonce
        let (mut coinbase, suffix) = coinbase_parts();
        coinbase.extend([0xaa, 0xbb, 0, 0, 0, 0]);
        coinbase.extend(suffix);
        let expected: [u8; 32] = Sha256::digest(Sha256::digest(coinbase)).into();
        assert_eq!(job.merkle_root, expected);
    } else {
        assert_eq!(job.merkle_root, [0x55; 32]);
    }
    for accepted in [true, false] {
        shares.send(share(&job)).await.unwrap();
        let sequence = if extended {
            let mut bytes = peer.recv(MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED, true).await;
            let submit: SubmitSharesExtended = from_bytes(&mut bytes).unwrap();
            assert_eq!(
                (
                    submit.channel_id,
                    submit.job_id,
                    submit.nonce,
                    submit.ntime,
                    submit.version
                ),
                (CHANNEL, JOB, 0x12345678, NTIME, VERSION)
            );
            assert_eq!(submit.extranonce.as_ref(), [0, 0, 0, 0]);
            submit.sequence_number
        } else {
            let mut bytes = peer.recv(MESSAGE_TYPE_SUBMIT_SHARES_STANDARD, true).await;
            let submit: SubmitSharesStandard = from_bytes(&mut bytes).unwrap();
            assert_eq!(
                (
                    submit.channel_id,
                    submit.job_id,
                    submit.nonce,
                    submit.ntime,
                    submit.version
                ),
                (CHANNEL, JOB, 0x12345678, NTIME, VERSION)
            );
            submit.sequence_number
        };
        if accepted {
            peer.send(
                SubmitSharesSuccess {
                    channel_id: CHANNEL,
                    last_sequence_number: sequence,
                    new_submits_accepted_count: 1,
                    new_shares_sum: 1,
                },
                MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS,
                true,
            )
            .await;
        } else {
            peer.send(
                SubmitSharesError {
                    channel_id: CHANNEL,
                    sequence_number: sequence,
                    error_code: b"low-difficulty-share".as_slice().try_into().unwrap(),
                },
                MESSAGE_TYPE_SUBMIT_SHARES_ERROR,
                true,
            )
            .await;
        }
        loop {
            match statuses.recv().await.unwrap() {
                StratumStatus::ShareAccepted { .. } => {
                    assert!(accepted);
                    break;
                }
                StratumStatus::ShareRejected { .. } => {
                    assert!(!accepted);
                    break;
                }
                _ => {}
            }
        }
    }
    peer.future_job(extended, JOB + 1).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), jobs.recv())
            .await
            .is_err(),
        "future work after an existing tip must remain parked too"
    );
    peer.active_job(extended, 1, NTIME + 9).await;
    let active = jobs.recv().await.unwrap();
    assert_eq!(active.job_id, "1");
    assert_eq!(active.ntime, NTIME + 9);
    assert!(!active.clean_jobs);
    check_header(&active, NTIME + 9, 3);
    peer.activate(JOB + 1, NTIME + 20, 90).await;
    let next = loop {
        let job = jobs.recv().await.unwrap();
        if !job.is_flush_only() {
            break job;
        }
    };
    assert_eq!(next.job_id, (JOB + 1).to_string());
    assert!(next.clean_jobs);
    check_header(&next, NTIME + 20, 90);
    peer.activate(1, NTIME + 30, 120).await;
    assert!(
        jobs.recv().await.unwrap().is_flush_only(),
        "a tip switch without a matching future job must flush prior-tip work"
    );
}

// The same actual upstream encoders can be qualified even on a host whose
// sandbox forbids TCP sockets. These tests cover the production frame/channel
// parser and work builder; they do not claim TCP or Noise session coverage.
fn codec_channel(extended: bool) -> Sv2MiningChannel {
    let mut channel = Sv2MiningChannel::new("codec.peer", 500.0)
        .with_mining_dialect(Sv2MiningDialect::SriMinNtime);
    if extended {
        channel.enable_work_selection();
    }
    channel.make_setup_connection();
    assert!(matches!(
        channel
            .feed_data(&encode_sri(
                SetupConnectionSuccess {
                    used_version: 2,
                    flags: 0
                },
                MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS,
                false,
            ))
            .as_slice(),
        [Sv2Event::Connected]
    ));
    channel.make_open_channel();
    let frame = if extended {
        encode_sri(
            OpenExtendedMiningChannelSuccess {
                request_id: 1,
                channel_id: CHANNEL,
                target: (&[255; 32]).into(),
                extranonce_size: 4,
                extranonce_prefix: (&[0xaa, 0xbb][..]).try_into().unwrap(),
                group_channel_id: 99,
            },
            MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
            false,
        )
    } else {
        encode_sri(
            OpenStandardMiningChannelSuccess {
                request_id: 1,
                channel_id: CHANNEL,
                target: (&[255; 32]).into(),
                extranonce_prefix: (&[0xaa, 0xbb][..]).try_into().unwrap(),
                group_channel_id: 99,
            },
            MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS,
            false,
        )
    };
    channel.feed_data(&frame);
    assert_eq!(
        channel.state,
        ChannelState::Mining {
            channel_id: CHANNEL
        }
    );
    channel
}

fn codec_work(events: Vec<Sv2Event>, id: u32, time: u32, clean: bool, salt: u8) {
    assert_eq!(events.len(), 1, "exactly one work event: {events:?}");
    let mut job = match &events[0] {
        Sv2Event::NewJob {
            job_id,
            merkle_root,
            version,
            nbits,
            ntime,
            prev_hash,
            clean_jobs,
        } => {
            assert_eq!((*job_id, *ntime, *clean_jobs), (id, time, clean));
            sv2_to_job_template(
                &client_types::NewMiningJob {
                    channel_id: CHANNEL,
                    job_id: *job_id,
                    future_job: false,
                    version: *version,
                    merkle_root: *merkle_root,
                },
                &client_types::SetNewPrevHash {
                    channel_id: CHANNEL,
                    job_id: *job_id,
                    prev_hash: *prev_hash,
                    min_ntime: *ntime,
                    nbits: *nbits,
                },
                CHANNEL,
                &[0xaa, 0xbb],
                0,
                [255; 32],
            )
        }
        Sv2Event::NewExtendedJob {
            job_id,
            merkle_path,
            coinbase_tx_prefix,
            coinbase_tx_suffix,
            extranonce_prefix,
            version,
            version_rolling_allowed,
            nbits,
            ntime,
            prev_hash,
            clean_jobs,
        } => {
            assert_eq!((*job_id, *ntime, *clean_jobs), (id, time, clean));
            extended_job_to_job_template(ExtendedJobAssembly {
                job_id: *job_id,
                prev_hash: *prev_hash,
                version: *version,
                nbits: *nbits,
                ntime: *ntime,
                version_rolling_allowed: *version_rolling_allowed,
                merkle_path,
                coinbase_tx_prefix,
                coinbase_tx_suffix,
                extranonce_prefix: extranonce_prefix.as_deref().expect("modern job prefix"),
                extranonce: &[0; 4],
                version_mask: 0,
                share_target: [255; 32],
            })
        }
        other => panic!("unexpected codec peer event {other:?}"),
    };
    job.clean_jobs = clean;
    check_header(&job, time, salt);
}

fn codec_journey(extended: bool) {
    let mut channel = codec_channel(extended);
    assert!(channel
        .feed_data(&job_frame(extended, u32::MAX, None))
        .is_empty());
    codec_work(
        channel.feed_data(&activation_frame(u32::MAX, NTIME, 3)),
        u32::MAX,
        NTIME,
        true,
        3,
    );
    assert!(
        channel.feed_data(&job_frame(extended, 0, None)).is_empty(),
        "future after tip must remain parked"
    );
    codec_work(
        channel.feed_data(&job_frame(extended, 1, Some(NTIME + 9))),
        1,
        NTIME + 9,
        false,
        3,
    );
    codec_work(
        channel.feed_data(&activation_frame(0, NTIME + 20, 90)),
        0,
        NTIME + 20,
        true,
        90,
    );
    // An active job belongs to its current tip; it cannot stand in for a
    // previously announced future job when the peer announces another tip.
    let events = channel.feed_data(&activation_frame(1, NTIME + 30, 120));
    assert!(matches!(
        events.as_slice(),
        [Sv2Event::WorkInvalidated { .. }, Sv2Event::Disconnected(_)]
    ));
    assert!(!channel.is_mining());
}

#[test]
fn sri_standard_codec_future_active_and_header_journey() {
    codec_journey(false);
}

#[test]
fn sri_extended_codec_future_active_and_header_journey() {
    codec_journey(true);
}

fn known_bitcoin_header() -> [u8; 80] {
    // Independent published Bitcoin developer reference, shared with the
    // separately pinned production header regression, not a DCENT encoder.
    let hex = "02000000b6ff0b1b1680a2862a30ca44d346d9e8910d334beb48ca0c00000000000000009d10aa52ee949386ca9385695f04ede270dda20810decd12bc9b048aaab3147124d95a5430c31b18fe9f0864";
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
}

fn known_hash_targets() -> ([u8; 32], [u8; 32]) {
    let mut hash: [u8; 32] = Sha256::digest(Sha256::digest(known_bitcoin_header())).into();
    hash.reverse();
    let mut lower = hash;
    let mut upper = hash;
    // Published hash ends 0x28: no carry/borrow ambiguity at these exact
    // independently chosen neighboring integer thresholds.
    assert_eq!(hash[31], 0x28);
    lower[31] -= 1;
    upper[31] += 1;
    (lower, upper)
}

fn wire_target(mut be: [u8; 32]) -> [u8; 32] {
    be.reverse();
    be
}

async fn target_job(peer: &mut Peer, extended: bool, id: u32, start: Option<u32>) {
    if extended {
        peer.send_frame(job_frame(true, id, start)).await;
    } else {
        let header = known_bitcoin_header();
        let root: [u8; 32] = header[36..68].try_into().unwrap();
        peer.send(
            NewMiningJob {
                channel_id: CHANNEL,
                job_id: id,
                min_ntime: Sv2Option::new(start),
                version: 2,
                merkle_root: (&root).into(),
            },
            MESSAGE_TYPE_NEW_MINING_JOB,
            true,
        )
        .await;
    }
}

async fn target_activation(peer: &mut Peer, id: u32) {
    let header = known_bitcoin_header();
    let previous: [u8; 32] = header[4..36].try_into().unwrap();
    peer.send(
        SetNewPrevHash {
            channel_id: CHANNEL,
            job_id: id,
            prev_hash: (&previous).into(),
            min_ntime: u32::from_le_bytes(header[68..72].try_into().unwrap()),
            nbits: u32::from_le_bytes(header[72..76].try_into().unwrap()),
        },
        MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH,
        true,
    )
    .await;
}

fn assert_known_nonce(job: &JobTemplate, expected: bool) {
    let header = known_bitcoin_header();
    let work = WorkBuilder::new().next_work(job).unwrap();
    assert_eq!(work.prev_block_hash, header[4..36]);
    assert_eq!(work.merkle_root, header[36..68]);
    let mut tail = [0; 12];
    tail[..4].copy_from_slice(&work.merkle4);
    tail[4..8].copy_from_slice(&work.ntime.to_le_bytes());
    tail[8..].copy_from_slice(&work.nbits.to_le_bytes());
    let nonce = u32::from_le_bytes(header[76..80].try_into().unwrap());
    assert_eq!(
        validate_share(&work.midstates[0], &tail, nonce, &work.share_target),
        expected
    );
}

async fn target_custody(extended: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(addr.ip().is_loopback());
    eprintln!("owned SRI target peer extended={extended} listening on {addr}");
    let (job_tx, mut jobs) = mpsc::channel(32);
    let (_share_tx, share_rx) = mpsc::channel(8);
    let (status_tx, _status_rx) = mpsc::channel(256);
    let client = StratumV2Client::new(config(addr, extended), 500.0, job_tx, share_rx, status_tx);
    let _client = ClientTask(tokio::spawn(client.run()));
    let mut peer = Peer::accept(&listener).await;
    let (lower, upper) = known_hash_targets();
    peer.open_with_target(extended, wire_target(lower)).await;
    target_job(&mut peer, extended, JOB, None).await;
    target_activation(&mut peer, JOB).await;
    let first = jobs.recv().await.unwrap();
    assert_eq!(
        first.share_target, lower,
        "SRI initial U256 must retain all 256 target bits"
    );
    if !extended {
        assert_known_nonce(&first, false);
    }
    peer.send(
        SetTarget {
            channel_id: CHANNEL,
            maximum_target: (&wire_target(upper)).into(),
        },
        MESSAGE_TYPE_SET_TARGET,
        true,
    )
    .await;
    let time = u32::from_le_bytes(known_bitcoin_header()[68..72].try_into().unwrap());
    target_job(&mut peer, extended, JOB + 1, Some(time)).await;
    let active = jobs.recv().await.unwrap();
    assert_eq!(active.share_target, upper);
    assert!(!active.clean_jobs);
    assert_eq!(
        first.share_target, lower,
        "already active work keeps its original target"
    );
    if !extended {
        assert_known_nonce(&active, true);
        assert_known_nonce(&first, false);
    }
    target_job(&mut peer, extended, 0, None).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), jobs.recv())
            .await
            .is_err()
    );
    peer.send(
        SetTarget {
            channel_id: CHANNEL,
            maximum_target: (&wire_target(lower)).into(),
        },
        MESSAGE_TYPE_SET_TARGET,
        true,
    )
    .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), jobs.recv())
            .await
            .is_err()
    );
    assert_eq!(active.share_target, upper);
    target_activation(&mut peer, 0).await;
    let future = jobs.recv().await.unwrap();
    assert_eq!(
        future.share_target, lower,
        "parked jobs take latest target at activation"
    );
    assert!(future.clean_jobs);
    if !extended {
        assert_known_nonce(&future, false);
    }
}

#[tokio::test]
async fn sri_standard_exact_target_and_real_nonce_thresholds() {
    bounded(target_custody(false)).await;
}

#[tokio::test]
async fn sri_extended_exact_target_and_queued_job_updates() {
    bounded(target_custody(true)).await;
}

#[test]
fn sri_decodes_nonuniform_dcent_standard_open_target_as_little_endian_u256() {
    let (be, _) = known_hash_targets();
    let mut standard = client_types::OpenStandardMiningChannel {
        request_id: 5,
        user_identity: "oracle".into(),
        nominal_hash_rate: 500.0,
        max_target: be,
    }
    .to_bytes();
    let parsed: OpenStandardMiningChannel = from_bytes(&mut standard).unwrap();
    assert_eq!(parsed.max_target.as_ref(), wire_target(be));
}

#[test]
fn sri_decodes_nonuniform_dcent_extended_open_target_as_little_endian_u256() {
    let (be, _) = known_hash_targets();
    let mut extended = client_types::OpenExtendedMiningChannel {
        request_id: 5,
        user_identity: "oracle".into(),
        nominal_hash_rate: 500.0,
        max_target: be,
        min_extranonce_size: 4,
    }
    .to_bytes();
    let parsed: OpenExtendedMiningChannel = from_bytes(&mut extended).unwrap();
    assert_eq!(parsed.max_target.as_ref(), wire_target(be));
}

fn first_party_open_response(extended: bool, request: u32) -> Vec<u8> {
    if extended {
        encode_sri(
            OpenExtendedMiningChannelSuccess {
                request_id: request,
                channel_id: CHANNEL,
                target: (&[255; 32]).into(),
                extranonce_size: 4,
                extranonce_prefix: (&[][..]).try_into().unwrap(),
                group_channel_id: 99,
            },
            MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
            false,
        )
    } else {
        encode_sri(
            OpenStandardMiningChannelSuccess {
                request_id: request,
                channel_id: CHANNEL,
                target: (&[255; 32]).into(),
                extranonce_prefix: (&[][..]).try_into().unwrap(),
                group_channel_id: 99,
            },
            MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS,
            false,
        )
    }
}

fn assert_open_rejected(channel: &mut Sv2MiningChannel, bytes: &[u8]) {
    let events = channel.feed_data(bytes);
    assert!(
        matches!(events.as_slice(), [Sv2Event::Disconnected(reason)] if reason.contains("channel-open")),
        "{events:?}"
    );
    assert!(matches!(channel.state, ChannelState::Error(_)));
    assert!(!channel.is_mining());
    assert!(
        channel.feed_data(bytes).is_empty(),
        "terminal until explicit reset"
    );
}

fn open_admission_matrix(extended: bool) {
    let opening = || {
        let mut channel = Sv2MiningChannel::new("primary.open", 500.0)
            .with_mining_dialect(Sv2MiningDialect::SriMinNtime);
        if extended {
            channel.enable_work_selection();
        }
        channel.make_open_channel();
        channel
    };
    let valid = first_party_open_response(extended, 1);
    let mut channel = opening();
    assert!(matches!(
        channel.feed_data(&valid).as_slice(),
        [
            Sv2Event::TargetChanged { .. },
            Sv2Event::DifficultyChanged(_)
        ]
    ));
    assert_eq!(channel.channel_id(), Some(CHANNEL));
    assert_eq!(channel.group_channel_id(), Some(99));
    assert_open_rejected(&mut channel, &valid); // duplicate
    for length in 0..valid.len() - 6 {
        let mut truncated = valid[..6 + length].to_vec();
        truncated[3..6].copy_from_slice(&(length as u32).to_le_bytes()[..3]);
        assert_open_rejected(&mut opening(), &truncated);
    }
    assert_open_rejected(&mut opening(), &first_party_open_response(extended, 77));
    assert_open_rejected(&mut opening(), &first_party_open_response(!extended, 1));
    let mut extra = valid.clone();
    extra.push(0);
    let length = extra.len() - 6;
    extra[3..6].copy_from_slice(&(length as u32).to_le_bytes()[..3]);
    assert_open_rejected(&mut opening(), &extra);
    let mut channel = Sv2MiningChannel::new("no.request", 500.0)
        .with_mining_dialect(Sv2MiningDialect::SriMinNtime);
    assert_open_rejected(&mut channel, &valid);
    let mut channel = opening();
    let mut bad_then_valid = valid[..14].to_vec();
    bad_then_valid[3..6].copy_from_slice(&[8, 0, 0]);
    bad_then_valid.extend(valid.clone());
    assert_open_rejected(&mut channel, &bad_then_valid);
    channel.reset();
    channel.make_open_channel();
    assert!(matches!(
        channel.feed_data(&valid).as_slice(),
        [
            Sv2Event::TargetChanged { .. },
            Sv2Event::DifficultyChanged(_)
        ]
    ));
}

#[test]
fn sri_standard_open_admission_rejects_incomplete_unowned_and_duplicate_responses() {
    open_admission_matrix(false);
}

#[test]
fn sri_extended_open_admission_rejects_incomplete_unowned_and_duplicate_responses() {
    open_admission_matrix(true);
}

#[test]
fn sri_extended_negotiated_extranonce_must_fit_its_submit_wire_type() {
    for prefix_len in [0, 1, 32] {
        for size in [0u16, 32, 33, u16::MAX] {
            let prefix = vec![0xaa; prefix_len];
            let response = encode_sri(
                OpenExtendedMiningChannelSuccess {
                    request_id: 1,
                    channel_id: CHANNEL,
                    target: (&[255; 32]).into(),
                    extranonce_size: size,
                    extranonce_prefix: prefix.as_slice().try_into().unwrap(),
                    group_channel_id: 99,
                },
                MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
                false,
            );
            let mut channel = Sv2MiningChannel::new("primary.extranonce", 500.0)
                .with_mining_dialect(Sv2MiningDialect::SriMinNtime);
            channel.enable_work_selection();
            let request = channel.make_open_channel();
            let mut request_payload = request[6..].to_vec();
            let request: OpenExtendedMiningChannel = from_bytes(&mut request_payload).unwrap();
            assert_eq!(request.min_extranonce_size, 0);
            let extra = vec![0; usize::from(size)];
            let field: Result<binary_sv2::B032<'_>, _> = extra.as_slice().try_into();
            if size <= 32 {
                let submit = encode_sri(
                    SubmitSharesExtended {
                        channel_id: CHANNEL,
                        sequence_number: 1,
                        job_id: JOB,
                        nonce: 0,
                        ntime: NTIME,
                        version: VERSION,
                        extranonce: field.unwrap(),
                    },
                    MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED,
                    true,
                );
                let mut submit_payload = submit[6..].to_vec();
                let submit: SubmitSharesExtended = from_bytes(&mut submit_payload).unwrap();
                assert_eq!(submit.extranonce.as_ref().len(), usize::from(size));
                assert!(matches!(
                    channel.feed_data(&response).as_slice(),
                    [
                        Sv2Event::TargetChanged { .. },
                        Sv2Event::DifficultyChanged(_)
                    ]
                ));
                assert_eq!(channel.channel_extranonce_size(), size);
                assert_eq!(channel.channel_extranonce_prefix(), prefix);
                assert_eq!(
                    channel.fixed_custom_job_extranonce().unwrap().len(),
                    usize::from(size)
                );
            } else {
                assert!(field.is_err(), "no legal SRI submission can use this size");
                assert_open_rejected(&mut channel, &response);
                assert_eq!(channel.channel_extranonce_size(), 0);
                assert!(channel.channel_extranonce_prefix().is_empty());
            }
        }
    }
}

async fn rejected_open_disconnect(extended: bool, oversized_extranonce: Option<u16>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(addr.ip().is_loopback());
    eprintln!("owned SRI rejected-open peer extended={extended} oversized_extranonce={oversized_extranonce:?} listening on {addr}");
    let (job_tx, mut jobs) = mpsc::channel(32);
    let (_share_tx, share_rx) = mpsc::channel(8);
    let (status_tx, mut statuses) = mpsc::channel(256);
    let client = StratumV2Client::new(config(addr, extended), 500.0, job_tx, share_rx, status_tx);
    let _client = ClientTask(tokio::spawn(client.run()));
    let mut peer = Peer::accept(&listener).await;
    peer.open_with_target_filter(extended, [255; 32], |mut response| {
        if let Some(size) = oversized_extranonce {
            assert!(extended);
            // Use the actual SRI U16 success encoder for the semantic fault;
            // its primitive codec accepts values its B032 submit cannot carry.
            let mut payload = response[6..].to_vec();
            let mut success: OpenExtendedMiningChannelSuccess = from_bytes(&mut payload).unwrap();
            success.extranonce_size = size;
            encode_sri(
                success,
                MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
                false,
            )
        } else {
            response.truncate(14);
            response[3..6].copy_from_slice(&[8, 0, 0]);
            response
        }
    })
    .await;
    let mut byte = [0];
    let received = tokio::time::timeout(Duration::from_secs(2), peer.socket.read(&mut byte))
        .await
        .expect("rejected open must close this transport promptly")
        .unwrap();
    assert_eq!(received, 0, "client closed the rejected channel session");
    while let Ok(job) = jobs.try_recv() {
        assert!(job.is_flush_only(), "no work before an assigned target");
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match statuses.recv().await.expect("status owner remains present") {
                StratumStatus::StateChanged(StratumState::Disconnected) => break,
                StratumStatus::StateChanged(StratumState::Mining) => {
                    panic!("rejected open cannot reach mining")
                }
                _ => {}
            }
        }
    })
    .await
    .expect("existing client disconnect path reports terminal failure");
    while let Ok(job) = jobs.try_recv() {
        assert!(job.is_flush_only(), "no work before an assigned target");
    }
}

#[tokio::test]
async fn sri_standard_incomplete_open_closes_real_client_without_work() {
    bounded(rejected_open_disconnect(false, None)).await;
}

#[tokio::test]
async fn sri_extended_incomplete_open_closes_real_client_without_work() {
    bounded(rejected_open_disconnect(true, None)).await;
}

#[tokio::test]
async fn sri_extended_oversized_extranonce_closes_real_client_without_work() {
    for size in [33, u16::MAX] {
        bounded(rejected_open_disconnect(true, Some(size))).await;
    }
}

#[tokio::test]
async fn sri_standard_channel_lifecycle() {
    bounded(lifecycle(false)).await;
}
#[tokio::test]
async fn sri_extended_channel_lifecycle() {
    bounded(lifecycle(true)).await;
}

#[test]
fn sri_certificate_and_transport_authentication() {
    for wrong_authority in [false, true] {
        let mut client = NoiseSession::new();
        client.pool_authority_key = Some(if wrong_authority {
            Keypair::from_secret_key(
                &Secp256k1::new(),
                &SecretKey::from_slice(&[18; 32]).unwrap(),
            )
            .x_only_public_key()
            .0
            .serialize()
        } else {
            authority().x_only_public_key().0.serialize()
        });
        let act1 = client.initiator_handshake_start([33; 64]).unwrap();
        let (act2, mut peer) = Responder::new(authority(), 3600)
            .step_1(act1.try_into().unwrap())
            .unwrap();
        let result = client.initiator_handshake_finish(&act2);
        if wrong_authority {
            assert!(result.is_err());
            continue;
        }
        result.unwrap();
        let mut from_client = client.encrypt(b"independent client-to-SRI").unwrap();
        peer.decrypt(&mut from_client).unwrap();
        assert_eq!(from_client, b"independent client-to-SRI");
        let mut from_peer = b"independent SRI-to-client".to_vec();
        peer.encrypt(&mut from_peer).unwrap();
        assert_eq!(
            client.decrypt(&from_peer).unwrap(),
            b"independent SRI-to-client"
        );
        assert!(
            client.decrypt(&from_peer).is_err(),
            "replayed ciphertext must fail authentication"
        );
    }
}

#[test]
fn sri_expired_certificate_is_rejected() {
    let mut client = NoiseSession::new();
    client.pool_authority_key = Some(authority().x_only_public_key().0.serialize());
    let act1 = client.initiator_handshake_start([34; 64]).unwrap();
    let (act2, _) = Responder::new(authority(), 60)
        .step_1_with_now_rng(
            act1.try_into().unwrap(),
            1_000,
            &mut secp256k1::rand::thread_rng(),
        )
        .unwrap();
    let error = client.initiator_handshake_finish(&act2).unwrap_err();
    assert!(error.contains("validity"), "{error}");
}

async fn prospective_prefix_journey() {
    let mut mismatches = 0;
    for case in ["unchanged", "change_before_job", "change_after_future_job"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(addr.ip().is_loopback());
        eprintln!("owned SRI prefix-custody fixture case={case} listening on {addr}");
        let (job_tx, mut jobs) = mpsc::channel(32);
        let (shares, share_rx) = mpsc::channel(8);
        let (status_tx, _statuses) = mpsc::channel(256);
        let client = StratumV2Client::new(config(addr, true), 500.0, job_tx, share_rx, status_tx);
        let _client = ClientTask(tokio::spawn(client.run()));
        let mut peer = Peer::accept(&listener).await;
        peer.open(true).await;
        let send_prefix = || SetExtranoncePrefix {
            channel_id: CHANNEL,
            extranonce_prefix: (&[0xcc, 0xdd][..]).try_into().unwrap(),
        };
        if case == "change_before_job" {
            peer.send(send_prefix(), MESSAGE_TYPE_SET_EXTRANONCE_PREFIX, true)
                .await;
        }
        peer.future_job(true, JOB).await;
        assert!(tokio::time::timeout(Duration::from_millis(50), jobs.recv())
            .await
            .is_err());
        if case == "change_after_future_job" {
            peer.send(send_prefix(), MESSAGE_TYPE_SET_EXTRANONCE_PREFIX, true)
                .await;
        }
        peer.activate(JOB, NTIME, 3).await;
        let job = loop {
            let j = jobs.recv().await.unwrap();
            if !j.is_flush_only() {
                break j;
            }
        };
        let assigned_prefix = if case == "change_before_job" {
            [0xcc, 0xdd]
        } else {
            [0xaa, 0xbb]
        };
        shares.send(share(&job)).await.unwrap();
        let mut bytes = peer.recv(MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED, true).await;
        let submit: SubmitSharesExtended = from_bytes(&mut bytes).unwrap();
        assert_eq!(submit.job_id, JOB);
        assert_eq!(submit.extranonce.as_ref(), &[0; 4]);
        let (mut expected_coinbase, suffix) = coinbase_parts();
        expected_coinbase.extend(assigned_prefix);
        expected_coinbase.extend(submit.extranonce.as_ref());
        expected_coinbase.extend(suffix);
        let expected_root: [u8; 32] = Sha256::digest(Sha256::digest(expected_coinbase)).into();
        let work = WorkBuilder::new().next_work(&job).unwrap();
        assert_eq!(work.merkle_root, job.merkle_root);
        // Independent Python hashlib oracle from explicit raw coinbases and
        // complete 80-byte headers; no DCENT adapter builds these constants.
        // Evidence: sv2-future-prefix/independent-python-oracle.json SHA256
        // 4f6dfad93dcb0968a92f640255709e44dac6a025eeb9e32f9874d5567ac8b3c1.
        let (expected, expected_header): ([u8; 32], [u8; 80]) = if case == "change_before_job" {
            (
                [
                    143, 184, 239, 100, 181, 250, 137, 246, 198, 236, 148, 228, 181, 25, 203, 25,
                    87, 175, 245, 209, 250, 253, 46, 186, 24, 76, 10, 141, 70, 149, 80, 88,
                ],
                [
                    0, 0, 0, 32, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
                    21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 143, 184, 239, 100,
                    181, 250, 137, 246, 198, 236, 148, 228, 181, 25, 203, 25, 87, 175, 245, 209,
                    250, 253, 46, 186, 24, 76, 10, 141, 70, 149, 80, 88, 192, 107, 70, 106, 255,
                    255, 0, 29, 120, 86, 52, 18,
                ],
            )
        } else {
            (
                [
                    173, 120, 161, 70, 220, 124, 5, 104, 90, 25, 4, 206, 234, 78, 52, 141, 116, 62,
                    155, 32, 96, 24, 73, 153, 32, 200, 147, 146, 105, 19, 247, 190,
                ],
                [
                    0, 0, 0, 32, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
                    21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 173, 120, 161, 70, 220,
                    124, 5, 104, 90, 25, 4, 206, 234, 78, 52, 141, 116, 62, 155, 32, 96, 24, 73,
                    153, 32, 200, 147, 146, 105, 19, 247, 190, 192, 107, 70, 106, 255, 255, 0, 29,
                    120, 86, 52, 18,
                ],
            )
        };
        assert_eq!(
            expected_root, expected,
            "raw coinbase agrees with independent oracle"
        );
        let mut actual_header = work.version.to_le_bytes().to_vec();
        actual_header.extend(work.prev_block_hash);
        actual_header.extend(work.merkle_root);
        actual_header.extend(work.ntime.to_le_bytes());
        actual_header.extend(work.nbits.to_le_bytes());
        actual_header.extend(submit.nonce.to_le_bytes());
        let matches = job.merkle_root == expected_root && actual_header == expected_header;
        eprintln!(
            "PREFIX_OBSERVATION {}",
            serde_json::json!({"case":case,"job_id":submit.job_id,"submitted_extranonce":submit.extranonce.as_ref(),"assigned_prefix_at_job":assigned_prefix,"template_prefix":job.extranonce1,"expected_pool_merkle_root":expected_root,"actual_work_merkle_root":job.merkle_root,"header_matches_oracle":actual_header==expected_header,"matches":matches})
        );
        if !matches {
            mismatches += 1;
        }
    }
    assert_eq!(
        mismatches, 0,
        "prefix updates must not rewrite previously received future jobs"
    );
}

#[tokio::test]
async fn sri_extended_prefix_changes_are_prospective_for_real_client() {
    bounded(prospective_prefix_journey()).await;
}
