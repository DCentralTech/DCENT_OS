//! Default-feature component: actual UIO/BM1387 carrier through shared production RX data stages.
//! The same RX Source is called by production WorkDispatcher, but this test owns sequencing.
//! No WorkDispatcher::run, measured commit, main/image admission or physical authority is executed.
#![forbid(unsafe_code)]
#[cfg(not(all(target_os="linux",target_arch="arm",target_pointer_width="32",target_endian="little",target_env="musl")))]
compile_error!("private S9 UIO component requires exact ARM32 little-endian Linux musl target");
#[cfg(any(feature="sim-hal",feature="lab",feature="mqtt-tls"))]
compile_error!("private S9 UIO component requires ordinary default root-crate features only");

#[path = "f04_oracle/bitcoin_oracle.rs"]
mod bitcoin_oracle;
#[path = "../src/work_ledger.rs"]
mod work_ledger;
#[path = "../src/work_dispatcher_rx.rs"]
mod production_rx;

use anyhow::{bail, ensure, Context, Result};
use dcentrald_asic::drivers::{bm1387::Bm1387Driver, ChipDriver, FpgaNonceDecodeContext, MiningWork as AsicMiningWork};
use dcentrald_hal::fpga_chain::FpgaChain;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::time::Instant;
use dcentrald_stratum::{
    DonationConfig, PoolConfig, StratumConfig, StratumStatus, StratumV1Client, ValidShare,
    WorkBuilder,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const MASK: u32 = 0x1fff_e000;
const WORKER: &str = "component.bm1387";
const JOB: &str = "dcent-genesis-0";
const NTIME: &str = "495fab29";
const NONCE: u32 = 2_083_236_893;
const EXPECTED_FIRST_WORK_ID: u16 = 0;
const GENESIS_HASH: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

fn coinb1() -> String { format!("0100000001{}ffffffff4d", "00".repeat(32)) }
fn coinb2() -> &'static str {
    concat!("1d010445", "5468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e20",
        "6272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73",
        "ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909",
        "a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000")
}
fn target() -> [u8; 32] { let mut t = [0xff; 32]; t[..4].fill(0); t }
fn oracle_header(nonce: u32, version: u32) -> Result<bitcoin_oracle::BlockHeader> {
    // Entire literal subscription splice is in scriptSig and recreates block0.
    let merkle = bitcoin_oracle::stratum_coinbase_hash(
        &hex::decode(coinb1())?, &[0x04, 0xff, 0xff], &[0], &hex::decode(coinb2())?);
    let mut wire = [0; 80];
    wire[..4].copy_from_slice(&version.to_le_bytes());
    wire[36..68].copy_from_slice(&merkle);
    wire[68..72].copy_from_slice(&0x495f_ab29u32.to_le_bytes());
    wire[72..76].copy_from_slice(&0x1d00_ffffu32.to_le_bytes());
    wire[76..80].copy_from_slice(&nonce.to_le_bytes());
    bitcoin_oracle::BlockHeader::from_wire(&wire).map_err(|e| anyhow::anyhow!("F04 header: {e}"))
}
fn verify_submit(message: &Value) -> Result<()> {
    let p = message["params"].as_array().context("submit params")?;
    ensure!(message["method"] == "mining.submit" && p.len() == 6 && message["params"] == json!([
        WORKER, JOB, "00", NTIME, "7c2bac1d", "00000000"
    ]), "exact six-parameter BIP310 slot0 submit");
    let header = oracle_header(NONCE, 1)?;
    ensure!(hex::encode(header.display_hash()) == GENESIS_HASH && header.display_hash() <= target(),
        "independent scalar F04 header/hash and diff1 target");
    Ok(())
}

struct PoolEvidence { requests: Vec<Value>, verified_submits: usize, real_eof_budget_remaining: u64 }
async fn serve(listener: TcpListener, captured: Arc<Mutex<Vec<Value>>>) -> Result<PoolEvidence> {
    let (socket, _) = listener.accept().await?;
    let (read, mut write) = socket.into_split();
    let mut lines = BufReader::new(read.take(65_536)).lines();
    let (mut configured, mut subscribed, mut authorized, mut submits) = (false, false, false, 0);
    while let Some(line) = lines.next_line().await? {
        ensure!(line.len() <= 16_384 && captured.lock().unwrap().len() < 128, "bounded peer request");
        let message: Value = serde_json::from_str(&line)?;
        ensure!(message["id"].as_u64().is_some(), "typed client request id");
        captured.lock().unwrap().push(message.clone());
        let method = message["method"].as_str().context("method")?;
        let answer = match method {
            "mining.configure" => {
                ensure!(!configured, "one configure");
                let capabilities = message["params"][0].as_array().context("capabilities")?;
                ensure!(capabilities.contains(&json!("version-rolling"))
                    && capabilities.contains(&json!("subscribe-extranonce"))
                    && message["params"][1]["version-rolling.mask"] == "1fffe000"
                    && message["params"][1]["version-rolling.min-bit-count"] == 2, "real BIP310 request");
                configured = true;
                json!({"version-rolling":true,"version-rolling.mask":"1fffe000"})
            }
            "mining.subscribe" => { ensure!(configured && !subscribed, "one subscribe after configure"); subscribed = true; json!([[], "04ffff", 1]) }
            "mining.authorize" => {
                ensure!(subscribed && !authorized && message["params"] == json!([WORKER, "x"]), "one exact authorization");
                authorized = true; json!(true)
            }
            "mining.extranonce.subscribe" | "mining.suggest_difficulty" => { ensure!(subscribed, "advisory after subscribe"); json!(true) }
            "mining.submit" => {
                ensure!(configured && subscribed && authorized && submits == 0, "one submit after actual handshake");
                verify_submit(&message)?; submits += 1; json!(true)
            }
            _ => bail!("unexpected loopback method {method}"),
        };
        write.write_all(format!("{}\n", json!({"id":message["id"],"result":answer,"error":null})).as_bytes()).await?;
        if method == "mining.authorize" {
            let difficulty = json!({"id":null,"method":"mining.set_difficulty","params":[1]});
            let job = json!({"id":null,"method":"mining.notify","params":[
                JOB,"00".repeat(32),coinb1(),coinb2(),[],"00000001","1d00ffff",NTIME,true]});
            write.write_all(format!("{difficulty}\n{job}\n").as_bytes()).await?;
        }
    }
    // EOF must be actual socket EOF, not an exhausted Take/stripped-line proxy.
    let remaining = lines.into_inner().into_inner().limit();
    ensure!(remaining > 0 && authorized && submits == 1, "real EOF after one F04 verdict");
    write.shutdown().await?;
    let requests = captured.lock().unwrap().clone();
    Ok(PoolEvidence { requests, verified_submits: submits, real_eof_budget_remaining: remaining })
}

fn config(address: std::net::SocketAddr) -> StratumConfig {
    let mut donation = DonationConfig::default(); donation.enabled = false;
    StratumConfig {
        v1_policy: Default::default(),
        pool1: PoolConfig { url: format!("stratum+tcp://{address}"), worker: WORKER.into(), password: "x".into(), sv2_url: None, protocol: Some("sv1".into()), split_bps: None },
        pool2: None, pool3: None, routing_mode: "failover".into(), split_cycle_duration_s: 1800,
        primary_return_stability_secs: 900, no_notify_failover_secs: 300,
        reject_rate_failover_pct: 0, reject_rate_failover_min_samples: 100,
        smart_failover_enabled: false, smart_failover_drive: false, honor_fractional_difficulty: false,
        sv2_max_inbound_frame_bytes: 1_048_576, v1_max_inbound_line_bytes: 65_536, donation,
        version_rolling: true, version_rolling_mask: MASK, suggest_difficulty: None,
        experimental_sv2_ack: false,
        hash_on_disconnect: true, nominal_hashrate_ghs: 0.0, sv2_extended_channel: false,
        protocol: Some("sv1".into()),
    }
}

// Test-owned sequencing of the exact production data stages. Hardware read,
// driver context and carrier normalization precede lookup/admission/selection.
// The caller retains the same legacy hash primitive and direct channel send;
// this does not execute WorkDispatcher::run or its measured execution port.
struct QualifiedRx {
    share: ValidShare, work_id: u16, midstate_idx: u8, solution_id: u8,
    chip_index: u8, dispatch_serial: u64,
}
fn qualify_through_production_rx(
    ledgers: &[work_ledger::ChainWorkLedger<Arc<production_rx::WorkEntry>>],
    bookkeeping: &mut dcentrald_common::SerialMiningEngineBookkeeping,
    raw: [u32; 2], actual_midstate_count_log2: u8,
) -> Result<Option<QualifiedRx>> {
    let context = FpgaNonceDecodeContext::try_new(actual_midstate_count_log2).context("actual FPGA decode context")?;
    let mut decoded = Bm1387Driver::new().decode_nonce_with_context(&raw, context)?;
    let Some((work_id, slot)) = production_rx::normalize_fpga_work_id(
        0x1387, ((raw[1] >> 8) & 0xffff) as u16, actual_midstate_count_log2,
    ) else { return Ok(None); };
    decoded.work_id = work_id; decoded.midstate_idx = slot;
    let record = match production_rx::lookup_fresh_record(
        ledgers, 0, decoded.work_id, bookkeeping.dispatch_generation(), 256, 4,
    ) { Ok(record) => record, Err(_) => return Ok(None) };
    if !production_rx::admit_unique_nonce(bookkeeping, &record, &decoded) { return Ok(None); }
    let Some(selected) = production_rx::select_share_fields(&record.payload, decoded.midstate_idx) else { return Ok(None); };
    if !dcentrald_stratum::share_pipeline::validate_share(
        &record.payload.midstates[selected.midstate_index], &record.payload.header_tail,
        decoded.nonce, &record.payload.share_target,
    ) { return Ok(None); }
    let header = production_rx::dispatcher_build_header(&record.payload, selected.version, decoded.nonce);
    let achieved = production_rx::achieved_difficulty_from_header(&header);
    let share = production_rx::build_valid_share(&record.payload, WORKER, decoded.nonce, selected, achieved);
    Ok(Some(QualifiedRx { share, work_id: decoded.work_id, midstate_idx: decoded.midstate_idx,
        solution_id: decoded.solution_id, chip_index: decoded.chip_index, dispatch_serial: record.dispatch_serial }))
}
async fn join_owned<T>(mut task: JoinHandle<T>, label: &str) -> Result<T> {
    match tokio::time::timeout(Duration::from_secs(5), &mut task).await {
        Ok(result) => result.with_context(|| format!("normal {label} join")),
        Err(_) => { task.abort(); let _ = task.await; bail!("{label} did not join normally") }
    }
}

// A fixed private guest profile, never an arbitrary device/address API.
const GUEST_PROFILE: &[u8] = b"s9-private-uio-production-rx-f04-v1\n";
fn bounded(path: impl AsRef<Path>, cap: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new(); fs::File::open(path)?.take((cap + 1) as u64).read_to_end(&mut out)?;
    ensure!(out.len() <= cap, "bounded metadata"); Ok(out)
}
fn scalar(path: impl AsRef<Path>) -> Result<String> {
    let raw = String::from_utf8(bounded(path, 4096)?)?;
    let value = raw.strip_suffix('\n').context("complete scalar")?;
    ensure!(!value.is_empty() && value.is_ascii() && !value.bytes().any(|b|matches!(b,b'\n'|b'\r'|0)), "single ASCII scalar");
    Ok(value.to_owned())
}
fn pair(raw: &str) -> Result<(u64,u64)> {
    let parts: Vec<_> = raw.split(':').collect();
    ensure!(parts.len()==2 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|c|c.is_ascii_digit())), "major:minor");
    Ok((parts[0].parse()?,parts[1].parse()?))
}
fn hex_leaf(path: impl AsRef<Path>) -> Result<u64> {
    let text=scalar(path)?;let digits=text.strip_prefix("0x").context("hex prefix")?;
    ensure!(!digits.is_empty() && digits.len()<=8 && digits.bytes().all(|c|c.is_ascii_hexdigit()),"ARM32 sysfs hex");
    Ok(u64::from_str_radix(digits,16)?)
}
fn dev_parts(value:u64)->(u64,u64) { (((value>>32)&0xfffff000)|((value>>8)&0xfff),((value>>12)&0xffffff00)|(value&255)) }
struct Admission { base:u8, nodes:Vec<Value> }
fn admit_chain6() -> Result<Admission> {
    ensure!(bounded("/__s9/production-rx-component.profile",128)? == GUEST_PROFILE, "fixed explicit emulator test profile");
    ensure!(scalar("/proc/sys/kernel/osrelease")? == "4.4.0-xilinx-g3d0c3e6938c1-dirty", "selected held kernel only");
    ensure!(scalar("/proc/cmdline")? == "console=ttyPS0,115200 rdinit=/__s9/init panic=0", "selected private PID1 commandline");
    let registry=String::from_utf8(bounded("/proc/devices",65536)?)?;let mut character=false;let mut majors=std::collections::BTreeSet::new();
    for line in registry.lines() { match line.trim() { "Character devices:"=>character=true,"Block devices:"=>character=false,""=>{},_ if character=>{let w:Vec<_>=line.split_whitespace().collect();ensure!(w.len()==2,"character row");if w[1]=="uio" {majors.insert(w[0].parse::<u64>()?);}},_=>{} } }
    ensure!(majors.len()==1,"one observed uio major membership, repeated registrations allowed");let major=*majors.iter().next().unwrap();
    let mut census=Vec::new();
    for entry in fs::read_dir("/sys/class/uio")? {let entry=entry?;let name=entry.file_name().into_string().map_err(|_|anyhow::anyhow!("ASCII uio name"))?;let number=name.strip_prefix("uio").context("uio prefix")?.parse::<u8>()?;ensure!(name==format!("uio{number}") && census.len()<32,"canonical bounded uio census");let published=scalar(entry.path().join("name"))?;census.push((number,published));}
    census.sort();ensure!(!census.is_empty() && census.windows(2).all(|w|w[0].0!=w[1].0),"unique live census");
    let mut chosen=Vec::new();
    for alternatives in [vec!["chain6-common"],vec!["chain6-cmd","chain6-cmd-rx"],vec!["chain6-work-rx"],vec!["chain6-work-tx"]] {let matches:Vec<_>=census.iter().filter(|(_,name)|alternatives.contains(&name.as_str())).collect();ensure!(matches.len()==1,"unique live role");chosen.push((matches[0].0,matches[0].1.clone()));}
    let base=chosen[0].0;ensure!(base<=252,"four node indexes fit unchanged API");let mut nodes=Vec::new();
    for (i,(number,name)) in chosen.iter().enumerate() {ensure!(*number==base+i as u8,"live-name contiguous quartet");let root=std::path::PathBuf::from(format!("/sys/class/uio/uio{number}"));let dev=pair(&scalar(root.join("dev"))?)?;
        ensure!(dev.0==major && hex_leaf(root.join("maps/map0/addr"))?==0x43c00000+i as u64*4096 && hex_leaf(root.join("maps/map0/size"))?==4096 && hex_leaf(root.join("maps/map0/offset"))?==0,"selected S9 map/dev geometry");
        let driver=fs::read_link(root.join("device/driver"))?;ensure!(driver.file_name().and_then(|s|s.to_str())==Some("uio_pdrv_genirq"),"observed driver basename");
        let path=format!("/dev/uio{number}");let m=fs::symlink_metadata(&path)?;ensure!(m.file_type().is_char_device() && m.mode()&0xffff==0o20600 && m.uid()==0 && m.gid()==0 && m.nlink()==1 && dev_parts(m.rdev())==dev,"private root0600 character node identity");
        nodes.push(json!({"number":number,"name":name,"path":path,"dev":m.dev(),"ino":m.ino(),"rdev":m.rdev(),"major":dev.0,"minor":dev.1,"mode":m.mode(),"uid":m.uid(),"gid":m.gid(),"nlink":m.nlink()}));
    }
    for forbidden in ["/dev/mem","/dev/uio0"] {match fs::symlink_metadata(forbidden) {Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},other=>bail!("forbidden node not absent: {forbidden}: {other:?}")}}
    Ok(Admission {base,nodes})
}
fn selected_maps(raw:&str,paths:&[String])->Result<Vec<String>> {
    ensure!(raw.ends_with('\n') && raw.len()<=1_048_576,"whole bounded self maps");let mut selected=Vec::new();
    for line in raw.lines() {let words:Vec<_>=line.split_whitespace().collect();ensure!(words.len()>=5,"complete self map");if words.len()==6 && paths.iter().any(|p|p==words[5]) {let ends:Vec<_>=words[0].split('-').collect();ensure!(ends.len()==2,"map interval");let lo=u64::from_str_radix(ends[0],16)?;let hi=u64::from_str_radix(ends[1],16)?;ensure!(hi.checked_sub(lo)==Some(4096) && words[1]=="rw-s" && u64::from_str_radix(words[2],16)?==0,"actual selected map0 permissions/extent/offset");selected.push(line.to_owned());}}
    selected.sort();Ok(selected)
}
fn live_fd_evidence(fpga:&FpgaChain,admission:&Admission)->Result<Vec<Value>> {
    let devices=[&fpga.common,&fpga.cmd,&fpga.work_rx,&fpga.work_tx];let mut result=Vec::new();let mut seen=std::collections::BTreeSet::new();
    for (device,node) in devices.iter().zip(&admission.nodes) {let fd=device.raw_fd();ensure!(fd>=0 && seen.insert(fd),"four distinct owned UIO FDs");let path=format!("/proc/self/fd/{fd}");let target=fs::read_link(&path)?.into_os_string().into_string().map_err(|_|anyhow::anyhow!("FD link UTF8"))?;ensure!(Some(target.as_str())==node["path"].as_str(),"actual live FD link");
        // proc-FD metadata follows the kernel's live FD link; this is not a direct fstat syscall claim.
        let m=fs::metadata(&path)?;ensure!(m.file_type().is_char_device() && Some(m.dev())==node["dev"].as_u64() && Some(m.ino())==node["ino"].as_u64() && Some(m.rdev())==node["rdev"].as_u64() && m.mode()==0o20600 && m.uid()==0 && m.gid()==0 && m.nlink()==1,"live proc-FD identity joins admitted node");
        let info=String::from_utf8(bounded(format!("/proc/self/fdinfo/{fd}"),4096)?)?;let flag=info.lines().filter_map(|l|l.split_once(':')).filter(|(k,_)|k.trim()=="flags").map(|(_,v)|v.trim()).collect::<Vec<_>>();ensure!(flag.len()==1 && u64::from_str_radix(flag[0],8)?&3==2,"actual O_RDWR flags");result.push(json!({"fd":fd,"target":target,"dev":m.dev(),"ino":m.ino(),"rdev":m.rdev(),"mode":m.mode(),"uid":m.uid(),"gid":m.gid(),"nlink":m.nlink(),"fdinfo":info}));}
    Ok(result)
}
async fn command_roundtrip(fpga:&FpgaChain)->Result<[u32;2]> {
    ensure!(!fpga.cmd_rx_has_data(),"CMD initially empty");
    let command=dcentrald_asic::protocol::fifo_cmd_read_register(0,0x0c);ensure!(command==0x0c000544,"literal BM1387 register-read word");fpga.write_cmd(command);
    let end=Instant::now()+Duration::from_secs(2);let mut words=Vec::new();
    while words.len()<2 {ensure!(Instant::now()<end,"CMD pair deadline");if let Some(word)=fpga.read_cmd_response(){words.push(word);}else{tokio::time::sleep(Duration::from_millis(1)).await;}}
    ensure!(words==[0x22024080,0] && u32::from_be_bytes(words[0].to_le_bytes())==0x80400222 && !fpga.cmd_rx_has_data(),"exact modeled read reply/no orphan word; no physical PLL claim");Ok([words[0],words[1]])
}
async fn actual_nonce(fpga:&FpgaChain)->Result<[u32;2]> {
    let end=Instant::now()+Duration::from_secs(2);
    loop {ensure!(Instant::now()<end,"actual WORK_RX pair deadline");if let Some((a,b))=fpga.read_nonce(){ensure!(!fpga.work_rx_has_data(),"one complete RX event only");return Ok([a,b]);}tokio::time::sleep(Duration::from_millis(1)).await;}
}

// Source-authored data fixtures only. These subcases run inside the one
// selected component; they never acquire hardware or dispatcher admission.
const PURE_CASE_NAMES: [&str; 14] = [
    "chain_local_ownership_and_foreign_reservation",
    "failed_send_keeps_previous_record",
    "ring_capacity_reuse_guard_and_wrap",
    "missing_empty_out_of_range_lookup",
    "dispatch_serial_age_63_64_boundary",
    "divisor_zero_and_saturating_age",
    "duplicate_same_serial_and_new_serial",
    "active_inactive_slot_dedup_and_solution_byte",
    "clean_clears_ledgers_preserves_cursor_and_seen",
    "empty_candidate_consumes_dedup_before_reject",
    "hash_rejected_candidate_consumes_dedup_before_reject",
    "selected_fields_clamp_and_masked_version_pair",
    "valid_share_fields_preserve_payload_and_zero_bits",
    "wrong_target_or_header_rejected_before_publication",
];

fn pure_work() -> Result<dcentrald_stratum::MiningWork> {
    let merkle_root = bitcoin_oracle::stratum_coinbase_hash(
        &hex::decode(coinb1())?, &[0x04, 0xff, 0xff], &[0], &hex::decode(coinb2())?);
    let mut merkle4 = [0; 4]; merkle4.copy_from_slice(&merkle_root[28..32]);
    let mut midstates = Vec::new();
    for slot in 0..8 { midstates.push(oracle_header(NONCE, 1 + slot * 0x2000)?.midstate()); }
    Ok(dcentrald_stratum::MiningWork {
        work_generation: dcentrald_stratum::WorkGeneration { session: 7, job: 11 },
        pool_target_difficulty: 1.0, midstates, merkle4, ntime: 0x495f_ab29,
        nbits: 0x1d00_ffff, job_id: "pure-f04".into(), extranonce2: "00".into(),
        version: 1, version_mask: MASK, share_target: target(), merkle_root,
        prev_block_hash: [0; 32],
    })
}
fn pure_entry() -> Result<production_rx::WorkEntry> {
    let work = pure_work()?;
    let bits = production_rx::version_bits_per_midstate(0x1387, work.version, work.version_mask, work.midstates.len());
    Ok(production_rx::entry_from_work(&work, bits))
}
fn new_ledger(capacity: usize, key: usize) -> Result<work_ledger::ChainWorkLedger<Arc<production_rx::WorkEntry>>> {
    work_ledger::ChainWorkLedger::new(capacity, key).map_err(|_| anyhow::anyhow!("finite fixture ledger configuration"))
}
fn fixture_record(entry: production_rx::WorkEntry, serial: u64) -> Result<work_ledger::LedgerRecord<Arc<production_rx::WorkEntry>>> {
    let mut ledger = new_ledger(256, 0)?;
    let reservation = ledger.reserve(serial, Instant::now(), Duration::ZERO).context("fixture reserve")?;
    ensure!(reservation.work_id() == 0, "fixture first real ledger allocation");
    ledger.commit(reservation, Arc::new(entry)).map_err(|_| anyhow::anyhow!("fixture commit"))?;
    production_rx::lookup_fresh_record(&[ledger], 0, 0, serial, 256, 4)
        .map_err(|_| anyhow::anyhow!("fixture production lookup"))
}
fn pure_nonce(nonce: u32, slot: u8, solution: u8) -> Result<dcentrald_asic::drivers::NonceResult> {
    let raw = [nonce, (u32::from(slot) << 8) | u32::from(solution)];
    let context = FpgaNonceDecodeContext::try_new(2).context("fixture actual four-slot decode context")?;
    Bm1387Driver::new().decode_nonce_with_context(&raw, context).map_err(Into::into)
}
fn legacy_hash_accepts(entry: &production_rx::WorkEntry, nonce: u32, selected: &production_rx::SelectedShareFields) -> bool {
    dcentrald_stratum::share_pipeline::validate_share(
        &entry.midstates[selected.midstate_index], &entry.header_tail, nonce, &entry.share_target)
}

fn run_production_rx_pure_cases() -> Result<Value> {
    use dcentrald_common::SerialMiningEngineBookkeeping;
    use production_rx::RxLookupReject;
    use work_ledger::{LedgerCommitError, LedgerLookup};
    let guard = Duration::from_secs(5);
    let now = Instant::now();
    let mut results = Vec::new();

    {
        // Include a nonmining/empty vector slot so physical chain6 is not
        // confused with a dense tracker index or a logical hardware work ID.
        let mut left = new_ledger(256, 1)?; let mut right = new_ledger(256, 2)?;
        let a = Arc::new(pure_entry()?); let mut b = pure_entry()?;
        b.job_id = "other-chain".into(); b.extranonce2 = "01".into(); b.merkle_root[0] ^= 1;
        let b = Arc::new(b);
        let ra = left.reserve(10, now, guard).context("left reserve")?;
        let rb = right.reserve(11, now, guard).context("right reserve")?;
        ensure!(ra.work_id() == 0 && rb.work_id() == 0, "independent chain-local first IDs");
        left.commit(ra, a.clone()).map_err(|_| anyhow::anyhow!("left commit"))?;
        right.commit(rb, b.clone()).map_err(|_| anyhow::anyhow!("right commit"))?;
        let mut ledgers = vec![new_ledger(256, 0)?, left, right];
        ensure!(matches!(production_rx::lookup_fresh_record(&ledgers, 0, 0, 12, 256, 4), Err(RxLookupReject::Empty)), "nonmining slot stays empty");
        let la = production_rx::lookup_fresh_record(&ledgers, 1, 0, 12, 256, 4).map_err(|_| anyhow::anyhow!("left lookup"))?;
        let lb = production_rx::lookup_fresh_record(&ledgers, 2, 0, 12, 256, 4).map_err(|_| anyhow::anyhow!("right lookup"))?;
        ensure!(Arc::ptr_eq(&la.payload, &a) && Arc::ptr_eq(&lb.payload, &b) && la.dispatch_serial == 10 && lb.dispatch_serial == 11
            && la.payload.merkle_root != lb.payload.merkle_root, "same wire ID resolves only selected chain record/header");
        let foreign = ledgers[1].reserve(12, now, guard).context("foreign reserve")?;
        ensure!(matches!(ledgers[2].commit(foreign, a), Err(LedgerCommitError::ForeignReservation { expected: 2, observed: 1 })), "foreign reservation refuses");
        results.push(json!({"name":PURE_CASE_NAMES[0],"passed":true}));
    }
    {
        let mut ledger = new_ledger(1, 0)?; let old = Arc::new(pure_entry()?);
        let first = ledger.reserve(1, now, guard).context("first reserve")?;
        ledger.commit(first, old.clone()).map_err(|_| anyhow::anyhow!("first commit"))?;
        let refused_send_reservation = ledger.reserve(2, now + guard, guard).context("reusable reserve")?;
        ensure!(refused_send_reservation.work_id() == 0, "actual reused reservation");
        drop(refused_send_reservation); // Simulated refused send: never commit.
        match ledger.lookup(0) { LedgerLookup::Found(record) => ensure!(record.dispatch_serial == 1 && Arc::ptr_eq(&record.payload, &old), "old record survives dropped reservation"), _ => bail!("old record absent") }
        results.push(json!({"name":PURE_CASE_NAMES[1],"passed":true}));
    }
    {
        let mut ledger = new_ledger(256, 0)?; let payload = Arc::new(pure_entry()?);
        for serial in 0..256u64 {
            let r = ledger.reserve(serial, now, guard).context("fill reserve")?;
            ensure!(r.work_id() == serial as u16, "real 256-slot cursor allocation");
            ledger.commit(r, payload.clone()).map_err(|_| anyhow::anyhow!("fill commit"))?;
        }
        ensure!(ledger.occupancy() == 256 && ledger.reserve(256, now, guard).is_none()
            && ledger.reserve(256, now + guard - Duration::from_nanos(1), guard).is_none(), "all recent slots stall through guard-minus-one");
        let r = ledger.reserve(256, now + guard, guard).context("exact guard reusable")?;
        ensure!(r.work_id() == 0, "real cursor wraps to zero at reuse boundary");
        ledger.commit(r, payload).map_err(|_| anyhow::anyhow!("wrapped commit"))?;
        ensure!(matches!(ledger.lookup(0), LedgerLookup::Found(record) if record.dispatch_serial == 256), "wrapped commit replaces owned record");
        results.push(json!({"name":PURE_CASE_NAMES[2],"passed":true}));
    }
    {
        let ledgers = vec![new_ledger(256, 0)?];
        ensure!(matches!(production_rx::lookup_fresh_record(&ledgers, 1, 0, 0, 256, 4), Err(RxLookupReject::MissingChain)), "missing chain refuses");
        ensure!(matches!(production_rx::lookup_fresh_record(&ledgers, 0, 0, 0, 256, 4), Err(RxLookupReject::Empty)), "empty row refuses");
        ensure!(matches!(production_rx::lookup_fresh_record(&ledgers, 0, 256, 0, 256, 4), Err(RxLookupReject::OutOfRange { work_id: 256, capacity: 256 })), "checked out-of-range refuses");
        ensure!(production_rx::normalize_fpga_work_id(0x1387, 0xffff, 2) == Some((255, 3))
            && production_rx::normalize_fpga_work_id(0x1362, 0xffff, 0) == Some((65535, 0))
            && production_rx::normalize_fpga_work_id(0x1398, 0, 0).is_none(), "actual family normalization remains exact");
        results.push(json!({"name":PURE_CASE_NAMES[3],"passed":true}));
    }
    {
        let mut ledger = new_ledger(256, 0)?; let mut sibling = new_ledger(256, 1)?;
        let mut generations = SerialMiningEngineBookkeeping::work_dispatcher(); let first = generations.take_generation();
        let payload = Arc::new(pure_entry()?); let r = ledger.reserve(first, now, guard).context("age reserve")?;
        ledger.commit(r, payload.clone()).map_err(|_| anyhow::anyhow!("age commit"))?;
        for _ in 0..62 {
            let serial = generations.take_generation(); let r = sibling.reserve(serial, now, guard).context("sibling age reserve")?;
            sibling.commit(r, payload.clone()).map_err(|_| anyhow::anyhow!("sibling age commit"))?;
        }
        let mut ledgers = [ledger, sibling];
        ensure!(production_rx::lookup_fresh_record(&ledgers, 0, 0, generations.dispatch_generation(), 256, 4).is_ok(), "global age63 admitted");
        let serial = generations.take_generation(); let r = ledgers[1].reserve(serial, now, guard).context("boundary sibling reserve")?;
        ledgers[1].commit(r, payload).map_err(|_| anyhow::anyhow!("boundary sibling commit"))?;
        ensure!(matches!(production_rx::lookup_fresh_record(&ledgers, 0, 0, generations.dispatch_generation(), 256, 4), Err(RxLookupReject::Stale { age: 64, threshold: 64 })), "age64 refused even when intervening serials represent sibling traffic");
        results.push(json!({"name":PURE_CASE_NAMES[4],"passed":true}));
    }
    {
        let mut ledger = new_ledger(256, 0)?; let r = ledger.reserve(100, now, guard).context("saturation reserve")?;
        ledger.commit(r, Arc::new(pure_entry()?)).map_err(|_| anyhow::anyhow!("saturation commit"))?; let ledgers = [ledger];
        ensure!(production_rx::lookup_fresh_record(&ledgers, 0, 0, 0, 256, 0).is_ok(), "future serial subtraction saturates to zero");
        ensure!(production_rx::lookup_fresh_record(&ledgers, 0, 0, 355, 256, 0).is_ok(), "zero divisor clamps to one at age255");
        ensure!(matches!(production_rx::lookup_fresh_record(&ledgers, 0, 0, 356, 256, 0), Err(RxLookupReject::Stale { age: 256, threshold: 256 })), "zero divisor age256 boundary");
        ensure!(matches!(production_rx::lookup_fresh_record(&ledgers, 0, 0, 101, 256, u32::MAX), Err(RxLookupReject::Stale { age: 1, threshold: 1 })), "threshold has minimum one");
        results.push(json!({"name":PURE_CASE_NAMES[5],"passed":true}));
    }
    {
        let mut seen = SerialMiningEngineBookkeeping::work_dispatcher(); let serial = seen.take_generation();
        let record = fixture_record(pure_entry()?, serial)?; let nonce = pure_nonce(NONCE, 0, 0)?;
        ensure!(production_rx::admit_unique_nonce(&mut seen, &record, &nonce)
            && !production_rx::admit_unique_nonce(&mut seen, &record, &nonce), "same serial/nonce/slot dedup");
        let next = seen.take_generation(); let newer = fixture_record(pure_entry()?, next)?;
        ensure!(record.payload.work_generation == newer.payload.work_generation && next != serial
            && production_rx::admit_unique_nonce(&mut seen, &newer, &nonce), "dispatch serial, not wire ID or V1 generation, scopes uniqueness");
        results.push(json!({"name":PURE_CASE_NAMES[6],"passed":true}));
    }
    {
        let mut seen = SerialMiningEngineBookkeeping::work_dispatcher(); let serial = seen.take_generation();
        let active = fixture_record(pure_entry()?, serial)?;
        let zero = pure_nonce(NONCE, 0, 3)?; let one = pure_nonce(NONCE, 1, 0)?; let same_zero = pure_nonce(NONCE, 0, 7)?;
        ensure!(zero.midstate_idx == 0 && zero.solution_id == 3 && one.midstate_idx == 1, "real driver distinguishes slot from solution byte");
        ensure!(production_rx::admit_unique_nonce(&mut seen, &active, &zero)
            && production_rx::admit_unique_nonce(&mut seen, &active, &one)
            && !production_rx::admit_unique_nonce(&mut seen, &active, &same_zero), "active slots distinct, solution byte excluded");
        let mut inactive_entry = pure_entry()?; inactive_entry.pool_version_mask = 0;
        inactive_entry.version_bits_per_midstate = vec![None; 8]; inactive_entry.midstates = vec![inactive_entry.midstates[0]; 8];
        let inactive = fixture_record(inactive_entry, seen.take_generation())?;
        ensure!(production_rx::admit_unique_nonce(&mut seen, &inactive, &zero)
            && !production_rx::admit_unique_nonce(&mut seen, &inactive, &one), "inactive slots collapse to zero");
        // Characterize current narrow-mask behavior; do not repair slot-key policy.
        let mut narrow_entry = pure_entry()?; narrow_entry.pool_version_mask = 0x2000;
        narrow_entry.version_bits_per_midstate = production_rx::version_bits_per_midstate(0x1387, 1, 0x2000, 8);
        let narrow = fixture_record(narrow_entry, seen.take_generation())?; let two = pure_nonce(NONCE, 2, 0)?;
        ensure!(production_rx::select_share_fields(&narrow.payload, 0).context("narrow0")?.version == 1
            && production_rx::select_share_fields(&narrow.payload, 2).context("narrow2")?.version == 1
            && production_rx::admit_unique_nonce(&mut seen, &narrow, &zero)
            && production_rx::admit_unique_nonce(&mut seen, &narrow, &two), "current predicate keeps raw slots even when masked versions repeat");
        results.push(json!({"name":PURE_CASE_NAMES[7],"passed":true}));
    }
    {
        let mut ledger = new_ledger(4, 0)?; let mut seen = SerialMiningEngineBookkeeping::work_dispatcher();
        let serial = seen.take_generation(); let reservation = ledger.reserve(serial, now, guard).context("clean reserve")?;
        ledger.commit(reservation, Arc::new(pure_entry()?)).map_err(|_| anyhow::anyhow!("clean commit"))?;
        let record = production_rx::lookup_fresh_record(&[ledger], 0, 0, serial, 4, 1).map_err(|_| anyhow::anyhow!("clean initial lookup"))?;
        let nonce = pure_nonce(NONCE, 0, 0)?; ensure!(production_rx::admit_unique_nonce(&mut seen, &record, &nonce), "initial seen key");
        // Use a second owned ledger for observable clear/cursor behavior;
        // the production clean action is clear only, never on_clean_jobs().
        let mut ledger = new_ledger(4, 0)?; let reservation = ledger.reserve(serial, now, guard).context("clear reserve")?;
        ledger.commit(reservation, record.payload.clone()).map_err(|_| anyhow::anyhow!("clear commit"))?; ledger.clear();
        ensure!(matches!(ledger.lookup(0), LedgerLookup::Empty) && ledger.occupancy() == 0
            && ledger.reserve(serial + 1, now, guard).context("postclean reserve")?.work_id() == 1
            && !production_rx::admit_unique_nonce(&mut seen, &record, &nonce), "clear retains cursor and generation-scoped seen key");
        results.push(json!({"name":PURE_CASE_NAMES[8],"passed":true}));
    }
    {
        let mut entry = pure_entry()?; entry.midstates.clear(); let mut seen = SerialMiningEngineBookkeeping::work_dispatcher();
        let record = fixture_record(entry, seen.take_generation())?; let nonce = pure_nonce(NONCE, 0, 0)?;
        ensure!(production_rx::admit_unique_nonce(&mut seen, &record, &nonce)
            && production_rx::select_share_fields(&record.payload, nonce.midstate_idx).is_none()
            && !production_rx::admit_unique_nonce(&mut seen, &record, &nonce), "empty candidate consumed dedup before empty-vector refusal");
        results.push(json!({"name":PURE_CASE_NAMES[9],"passed":true}));
    }
    {
        let mut entry = pure_entry()?; entry.share_target = [0; 32]; let mut seen = SerialMiningEngineBookkeeping::work_dispatcher();
        let record = fixture_record(entry, seen.take_generation())?; let nonce = pure_nonce(NONCE, 0, 0)?;
        ensure!(production_rx::admit_unique_nonce(&mut seen, &record, &nonce), "hash candidate admitted first");
        let selected = production_rx::select_share_fields(&record.payload, 0).context("hash selected")?;
        ensure!(!legacy_hash_accepts(&record.payload, nonce.nonce, &selected)
            && !production_rx::admit_unique_nonce(&mut seen, &record, &nonce), "hash reject retains dedup insertion");
        results.push(json!({"name":PURE_CASE_NAMES[10],"passed":true}));
    }
    {
        let entry = pure_entry()?; let zero = production_rx::select_share_fields(&entry, 0).context("zero selected")?;
        let rolled = production_rx::select_share_fields(&entry, 1).context("rolled selected")?;
        let clamped = production_rx::select_share_fields(&entry, 255).context("clamped selected")?;
        ensure!(zero.midstate_index == 0 && zero.version_bits.as_deref() == Some("00000000") && zero.version == 1
            && rolled.midstate_index == 1 && rolled.version_bits.as_deref() == Some("00002000") && rolled.version == 0x2001
            && clamped.midstate_index == 7 && clamped.version_bits.as_deref() == Some("0000e000") && clamped.version == 0xe001, "exact masked pairs and existing oversized-slot clamp");
        let mut missing = entry.clone(); missing.version_bits_per_midstate.clear();
        let selected = production_rx::select_share_fields(&missing, 3).context("missing bits selected")?;
        ensure!(selected.midstate_index == 3 && selected.version_bits.is_none() && selected.version == missing.version, "existing missing-bits fallback");
        missing.version_bits_per_midstate = vec![Some("not-hex".into()); 8];
        ensure!(production_rx::select_share_fields(&missing, 0).context("malformed bits selected")?.version == missing.version, "existing malformed-bits parse fallback");
        results.push(json!({"name":PURE_CASE_NAMES[11],"passed":true}));
    }
    {
        let mut work = pure_work()?; work.pool_target_difficulty = 7.25; work.job_id = "pure-payload".into(); work.extranonce2 = "001122".into();
        let expected_bits = production_rx::version_bits_per_midstate(0x1387, work.version, work.version_mask, work.midstates.len());
        let entry = production_rx::entry_from_work(&work, expected_bits.clone());
        ensure!(entry.work_generation == work.work_generation && entry.pool_target_difficulty.to_bits() == work.pool_target_difficulty.to_bits()
            && entry.job_id == work.job_id && entry.extranonce2 == work.extranonce2 && entry.ntime == work.ntime
            && entry.version == work.version && entry.pool_version_mask == work.version_mask && entry.share_target == work.share_target
            && entry.midstates == work.midstates && entry.version_bits_per_midstate == expected_bits
            && entry.merkle_root == work.merkle_root && entry.prev_block_hash == work.prev_block_hash
            && entry.header_tail[..4] == work.merkle4 && entry.header_tail[4..8] == work.ntime.to_le_bytes()
            && entry.header_tail[8..12] == work.nbits.to_le_bytes(), "production entry preserves payload and tail bytes");
        let selected = production_rx::select_share_fields(&entry, 0).context("payload selected")?;
        let header = production_rx::dispatcher_build_header(&entry, selected.version, NONCE);
        ensure!(production_rx::full_header_hash_be(&header) == oracle_header(NONCE, 1)?.display_hash()
            && production_rx::achieved_difficulty_from_header(&header).is_some(), "shared production header/difficulty with independent F04 hash");
        let share = production_rx::build_valid_share(&entry, "rx.fixture", NONCE, selected, Some(42.5));
        ensure!(share.work_generation == work.work_generation && share.pool_target_difficulty.to_bits() == 7.25f64.to_bits()
            && share.worker_name == "rx.fixture" && share.job_id == "pure-payload" && share.extranonce2 == "001122"
            && share.ntime == "495fab29" && share.nonce == "7c2bac1d" && share.version == 1
            && share.version_bits.as_deref() == Some("00000000") && share.achieved_difficulty == Some(42.5), "all production ValidShare fields and Some-zero preserved");
        results.push(json!({"name":PURE_CASE_NAMES[12],"passed":true}));
    }
    {
        let entry = pure_entry()?; let selected = production_rx::select_share_fields(&entry, 0).context("winner selected")?;
        ensure!(legacy_hash_accepts(&entry, NONCE, &selected), "genuine F04 positive before negatives");
        let mut impossible_target = entry.clone(); impossible_target.share_target = [0; 32];
        ensure!(!legacy_hash_accepts(&impossible_target, NONCE, &selected), "wrong target refuses");
        ensure!(oracle_header(NONCE + 1, 1)?.display_hash() > target() && !legacy_hash_accepts(&entry, NONCE + 1, &selected), "independent known adjacent nonwinner refuses before publication");
        let mut wrong_header = entry.clone(); wrong_header.header_tail[4..8].copy_from_slice(&(entry.ntime + 1).to_le_bytes());
        ensure!(!legacy_hash_accepts(&wrong_header, NONCE, &selected), "altered header tail refuses before publication");
        results.push(json!({"name":PURE_CASE_NAMES[13],"passed":true}));
    }
    ensure!(results.len() == 14 && results.iter().zip(PURE_CASE_NAMES).all(|(r,n)| r["name"] == n && r["passed"] == true), "exact ordered fourteen executed results");
    Ok(json!({"expected_count":14,"executed_count":results.len(),"passed_count":14,"results":results,
        "Source_authored_memory_fixtures":true,"production_run_or_hardware_admission_executed":false,
        "narrow_mask_repeated_version_slot_key_characterized_without_fix":true,
        "caller_only_unsupported_version_drop_not_exercised":true}))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bm1387_default_uio_production_dispatcher_rx_ledger_v1_submit_and_clean_eof() -> Result<()> {
    let admitted=admit_chain6()?;
    let pure_adversarial_subcases=run_production_rx_pure_cases()?;
    let paths:Vec<String>=admitted.nodes.iter().map(|n|n["path"].as_str().unwrap().to_owned()).collect();
    let maps_before=String::from_utf8(bounded("/proc/self/maps",1_048_576)?)?;ensure!(selected_maps(&maps_before,&paths)?.is_empty(),"no selected maps before open");
    let mut fpga=FpgaChain::open(6,admitted.base)?;
    let owned_fds=live_fd_evidence(&fpga,&admitted)?;
    let maps_live=String::from_utf8(bounded("/proc/self/maps",1_048_576)?)?;let selected_live=selected_maps(&maps_live,&paths)?;ensure!(selected_live.len()==4,"four actual selected maps");
    ensure!(!fpga.uses_am2_register_layout() && fpga.read_version()==0x00901002 && fpga.read_ctrl()==0 && !fpga.work_rx_has_data(),"fresh admitted S9 FPGA context");
    let cmd_words=command_roundtrip(&fpga).await?;
    let mode=Bm1387Driver::new().ctrl_reg_value();ensure!(mode==0x0c,"BM1387 four-slot mode");fpga.write_ctrl(mode);let actual_ctrl=fpga.read_ctrl();let actual_midstate_cnt=(actual_ctrl>>1)&3;ensure!(actual_ctrl==mode && actual_midstate_cnt==2,"intentional emulated CTRL readback/live four-slot mode");
    let mut observed_nonce=None;
    let mut observed_dispatch_serial=None;
    let mut observed_committed_work=None;
    let mut observed_built_share=None;
    let mut production_duplicate_rejected=false;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let peer_requests = captured.clone();
    let pool = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(30), serve(listener, peer_requests)).await.context("pool lifetime")?
    });
    let (job_tx, mut jobs) = mpsc::channel(8);
    let (share_tx, shares) = mpsc::channel(8);
    let (status_tx, mut status_rx) = mpsc::channel(64);
    let client = StratumV1Client::new(config(address), job_tx, shares, status_tx);
    let stats = client.stats();
    let client = tokio::spawn(client.run());
    let statuses = tokio::spawn(async move {
        let mut events = Vec::new();
        while let Some(event) = status_rx.recv().await { ensure!(events.len() < 128, "bounded status drain"); events.push(event); }
        Ok::<_, anyhow::Error>(events)
    });
    let mut producer = Some(share_tx);
    let scenario = tokio::time::timeout(Duration::from_secs(20), async {
        let job = jobs.recv().await.context("actual V1 notify")?;
        ensure!(job.version_mask == MASK && job.extranonce2_size == 1 && job.job_id == JOB, "actual negotiated job");
        let mut builder = WorkBuilder::new(); builder.set_version_mask(job.version_mask);
        let work = builder.next_work(&job)?;
        let reference = oracle_header(NONCE, 1)?;
        ensure!(work.extranonce2 == "00" && work.midstates[0] == reference.midstate()
            && work.share_target == target() && hex::encode(reference.display_hash()) == GENESIS_HASH, "first finite-domain work matches F04");
        // Allocate the actual first per-chain ID and global dispatch serial.
        // No cursor setter, fake prior dispatches or fabricated hardware ticket.
        let mut bookkeeping = dcentrald_common::SerialMiningEngineBookkeeping::work_dispatcher();
        let serial = bookkeeping.take_generation();
        let mut ledger = work_ledger::ChainWorkLedger::new(256, 0)
            .map_err(|_| anyhow::anyhow!("actual component ledger configuration"))?;
        let bits = production_rx::version_bits_per_midstate(0x1387, work.version, work.version_mask, work.midstates.len());
        let pending_entry = Arc::new(production_rx::entry_from_work(&work, bits));
        ensure!(pending_entry.work_generation == work.work_generation && pending_entry.pool_target_difficulty == work.pool_target_difficulty,
            "actual V1 payload enters the shared production entry builder");
        ensure!(!fpga.work_tx_full(), "WORK_TX admits the single packet");
        let reservation = ledger.reserve(serial, Instant::now(), Duration::from_secs(5)).context("actual fresh reserve")?;
        let owned_work_id = reservation.work_id();
        ensure!(owned_work_id == EXPECTED_FIRST_WORK_ID && serial == 0, "real first ID0 and dispatch serial0");
        let committed_identity=json!({"work_generation":{"session":pending_entry.work_generation.session,"job":pending_entry.work_generation.job},
            "pool_target_difficulty":pending_entry.pool_target_difficulty,"worker_name":WORKER,"job_id":pending_entry.job_id.clone(),
            "extranonce2":pending_entry.extranonce2.clone(),"ntime":format!("{:08x}",pending_entry.ntime),
            "base_version":pending_entry.version,"pool_version_mask":pending_entry.pool_version_mask,
            "version_bits_per_midstate":pending_entry.version_bits_per_midstate.clone(),"midstate_count":pending_entry.midstates.len(),
            "dispatch_serial":serial,"work_id":owned_work_id,"chain_vector_index":0});
        let asic_work=AsicMiningWork { work_id:owned_work_id,fpga_midstate_cnt:actual_midstate_cnt as u8,version:work.version,nbits:work.nbits,ntime:work.ntime,merkle_tail:work.merkle4,midstates:work.midstates.clone(),merkle_root:work.merkle_root,prev_block_hash:work.prev_block_hash };
        // Synchronous send then commit; no await or second reservation intervenes.
        ensure!(Bm1387Driver::new().send_work(&mut fpga,&asic_work)?==owned_work_id,"actual production send_work ID");
        ledger.commit(reservation, pending_entry).map_err(|_| anyhow::anyhow!("actual send-success ledger commit"))?;
        observed_committed_work=Some(committed_identity);
        let ledgers = [ledger]; let hw = u32::from(owned_work_id) << actual_midstate_cnt;
        let raw=actual_nonce(&fpga).await?;
        ensure!(raw==[NONCE,hw<<8],"actual fixed-ID0 two-word modeled nonce");
        observed_nonce=Some(raw);
        let qualified=qualify_through_production_rx(&ledgers,&mut bookkeeping,raw,actual_midstate_cnt as u8)?.context("actual FIFO nonce accepted through shared production stages")?;
        ensure!(qualified.work_id==owned_work_id && qualified.midstate_idx==0 && qualified.solution_id==0 && qualified.chip_index==7 && qualified.dispatch_serial==serial,
            "actual chain-local ledger/work/slot/chip7 correlation");
        observed_dispatch_serial=Some(qualified.dispatch_serial);
        let share = qualified.share;
        ensure!(share.work_generation==work.work_generation && share.pool_target_difficulty==work.pool_target_difficulty
            && share.version_bits.as_deref()==Some("00000000") && share.achieved_difficulty.is_some(),"actual production ValidShare fields and finite achieved difficulty");
        observed_built_share=Some(share.clone());
        producer.as_ref().context("live producer")?.send(share.clone()).await?;
        loop { if stats.lock().await.shares_accepted == 1 { break; } tokio::task::yield_now().await; }
        // The shared dispatcher predicate suppresses the repeated actual raw
        // carrier before another ValidShare is built. Separately requeue the
        // already-built identity to retain the real V1 client's dedup check.
        ensure!(qualify_through_production_rx(&ledgers,&mut bookkeeping,raw,actual_midstate_cnt as u8)?.is_none(), "production dispatch-serial duplicate refused before share construction");
        production_duplicate_rejected=true;
        producer.as_ref().context("live producer")?.send(share).await?;
        Ok::<_, anyhow::Error>(())
    }).await.context("component scenario deadline").and_then(|r| r);
    drop(producer.take()); // The actual producer EOF drives production clean stop.
    let client_join = join_owned(client, "V1 client").await;
    let peer_join = join_owned(pool, "pool peer").await;
    let status_join = join_owned(statuses, "status consumer").await;
    // All three handles are settled before propagating scenario or assertion errors.
    scenario?; client_join?;
    let peer = peer_join??; let events = status_join??;
    let stats = stats.lock().await;
    ensure!(peer.verified_submits == 1 && peer.real_eof_budget_remaining > 0
        && stats.shares_submitted == 1 && stats.shares_accepted == 1 && stats.shares_rejected == 0
        && stats.shares_unresolved == 0 && stats.pending_submit_dropped == 0, "exact final production accounting and real EOF");
    let submits: Vec<_> = peer.requests.iter().filter(|v| v["method"] == "mining.submit").collect();
    ensure!(submits.len() == 1, "one serialized submit despite duplicate input"); verify_submit(submits[0])?;
    let accepted: Vec<_> = events.iter().filter_map(|event| match event {
        StratumStatus::ShareAccepted { job_id, pool_target_difficulty, meta, .. } => Some((job_id, pool_target_difficulty, meta)), _ => None,
    }).collect();
    ensure!(accepted.len() == 1 && accepted[0].0 == JOB && *accepted[0].1 == 1.0
        && !events.iter().any(|event| matches!(event, StratumStatus::ShareRejected { .. })), "actual correlated acceptance status");
    let credited = &accepted[0].2.as_ref().context("correlated share metadata")?.share;
    ensure!(credited.work_generation.session != 0 && credited.work_generation.job != 0
        && credited.job_id == JOB && credited.extranonce2 == "00" && credited.nonce == "7c2bac1d"
        && credited.version == 1 && credited.version_bits.as_deref() == Some("00000000"), "exact accepted share metadata");
    let built=observed_built_share.as_ref().context("actual built and enqueued production share")?;
    let achieved_equal=match (built.achieved_difficulty,credited.achieved_difficulty) {
        (Some(left),Some(right))=>left.to_bits()==right.to_bits(),(None,None)=>true,_=>false,
    };
    ensure!(credited.work_generation==built.work_generation && credited.pool_target_difficulty.to_bits()==built.pool_target_difficulty.to_bits()
        && credited.worker_name==built.worker_name && credited.job_id==built.job_id && credited.extranonce2==built.extranonce2
        && credited.ntime==built.ntime && credited.nonce==built.nonce && credited.version_bits==built.version_bits
        && credited.version==built.version && achieved_equal,"every credited ValidShare field equals the actual production-built enqueued share");
    let committed=observed_committed_work.as_ref().context("actual committed-work identity")?;
    ensure!(committed["work_generation"]==json!({"session":credited.work_generation.session,"job":credited.work_generation.job})
        && committed["pool_target_difficulty"]==json!(credited.pool_target_difficulty)
        && committed["worker_name"]==json!(credited.worker_name) && committed["job_id"]==json!(credited.job_id)
        && committed["extranonce2"]==json!(credited.extranonce2) && committed["ntime"]==json!(credited.ntime)
        && credited.achieved_difficulty.is_some(), "credited share preserves actual V1 WorkBuilder committed identity and raw pool target");
    let after=admit_chain6()?;ensure!(after.base==admitted.base && after.nodes==admitted.nodes,"private node/census identity retained");
    drop(fpga);
    // Observe each cached FD path BEFORE opening any post-drop collector File.
    let mut retired=Vec::new();for record in &owned_fds {let fd=record["fd"].as_i64().context("owned FD")?;match fs::read_link(format!("/proc/self/fd/{fd}")) {Err(e) if e.kind()==std::io::ErrorKind::NotFound=>retired.push(json!({"fd":fd,"proc_fd_absent_after_drop":true})),other=>bail!("owned FD path not retired: {other:?}")}}
    let maps_after_drop=String::from_utf8(bounded("/proc/self/maps",1_048_576)?)?;ensure!(selected_maps(&maps_after_drop,&paths)?==selected_live,"post-Drop snapshot retains the same four VMAs; parent owns final process retirement proof");
    ensure!(production_duplicate_rejected,"actual repeated raw carrier was rejected by shared production dedup");
    println!("BM1387_PRODUCTION_RX_COMPONENT_EVIDENCE {}",json!({"schema":"dcent-S9-BM1387-production-dispatcher-RX-component/v1",
        "nodes":admitted.nodes,"cmd_words":cmd_words,"actual_nonce_words":observed_nonce.context("observed FIFO result")?,
        "CTRL_mode":actual_ctrl,"actual_fpga_midstate_cnt":actual_midstate_cnt,"owned_fds_live":owned_fds,"proc_FD_retirement":retired,
        "direct_fstat_EBADF_claimed":false,"self_maps_before":maps_before,"self_maps_live":maps_live,"self_maps_after_drop":maps_after_drop,
        "selected_maps_live":selected_live,"post_drop_VMA_retention_observed":true,"parent_PID1_wait_and_process_retirement_required":true,
        "work_id":0,"midstate_slot":0,"chip_index":7,"chain_vector_index":0,"dispatch_serial":observed_dispatch_serial.context("observed dispatch serial")?,
        "actual_single_submit_accepted":true,"normal_task_joins":true,"known_vector_peer_injection":true,
        "production_RX_helpers_chain_ledger_and_ValidShare_builder_exercised":true,"test_controls_helper_sequence_and_local_share_publication":true,
        "production_duplicate_rejected_before_share_construction":production_duplicate_rejected,"real_V1_duplicate_input_suppressed":true,
        "pure_adversarial_subcases":pure_adversarial_subcases,
        "actual_committed_work":committed,
        "actual_production_share":{"work_generation":{"session":credited.work_generation.session,"job":credited.work_generation.job},
            "pool_target_difficulty":credited.pool_target_difficulty,"worker_name":credited.worker_name,"job_id":credited.job_id,
            "extranonce2":credited.extranonce2,"ntime":credited.ntime,"nonce":credited.nonce,"version_bits":credited.version_bits,
            "version":credited.version,"achieved_difficulty":credited.achieved_difficulty},
        "WorkDispatcher_run_measured_commit_main_image_admission":false,"physical_or_ASIC_mining_authority":false,"in_process_VMA_teardown_claimed":false}));
    println!("BM1387_PRODUCTION_RX_COMPONENT_OK actual_UIO_CMD_WORK production_RX_helpers chain_ledger ValidShare real_V1_accept1 duplicate_suppressed real_peer_eof normal_joins pure14; modeled_known_F04_nonce_test_controls_sequence_excludes_run_main_image_physical_authority");
    Ok(())
}
