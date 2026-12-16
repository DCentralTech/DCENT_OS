//! Default-feature component: actual BM1387 RX decode + Stratum work/hash + V1 socket.
//! Actual admitted private-guest UIO FIFO component; no WorkDispatcher/main/image or physical authority.
//! ValidShare construction below is an explicit test boundary after real hashing.
#![forbid(unsafe_code)]
#[cfg(not(all(target_os="linux",target_arch="arm",target_pointer_width="32",target_endian="little",target_env="musl")))]
compile_error!("private S9 UIO component requires exact ARM32 little-endian Linux musl target");
#[cfg(any(feature="sim-hal",feature="lab",feature="mqtt-tls"))]
compile_error!("private S9 UIO component requires ordinary default root-crate features only");

#[path = "f04_oracle/bitcoin_oracle.rs"]
mod bitcoin_oracle;

use anyhow::{bail, ensure, Context, Result};
use dcentrald_asic::drivers::{bm1387::Bm1387Driver, ChipDriver, MiningWork as AsicMiningWork};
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
const OWNED_WORK_ID: u16 = 17;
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

// This is a test-owned correlation/publication boundary, NOT WorkDispatcher's
// ledger or a production hardware ticket. Decode/hash themselves are genuine.
fn qualify_at_test_boundary(work: &dcentrald_stratum::MiningWork, raw: [u32; 2]) -> Result<Option<ValidShare>> {
    let decoded = Bm1387Driver::new().decode_nonce(&raw)?;
    if decoded.work_id != OWNED_WORK_ID || decoded.midstate_idx != 0 { return Ok(None); }
    ensure!(work.version_mask == MASK && work.midstates.len() == 8, "negotiated rolling work");
    let mut tail = [0; 12];
    tail[..4].copy_from_slice(&work.merkle4);
    tail[4..8].copy_from_slice(&work.ntime.to_le_bytes());
    tail[8..12].copy_from_slice(&work.nbits.to_le_bytes());
    if !dcentrald_stratum::validate_share(&work.midstates[0], &tail, decoded.nonce, &work.share_target) { return Ok(None); }
    Ok(Some(ValidShare {
        work_generation: work.work_generation, pool_target_difficulty: work.pool_target_difficulty,
        worker_name: WORKER.into(), job_id: work.job_id.clone(), extranonce2: work.extranonce2.clone(),
        ntime: format!("{:08x}", work.ntime), nonce: format!("{:08x}", decoded.nonce),
        version_bits: dcentrald_stratum::work::bip310_version_bits(work.version, work.version_mask),
        version: work.version, achieved_difficulty: None,
    }))
}
async fn join_owned<T>(mut task: JoinHandle<T>, label: &str) -> Result<T> {
    match tokio::time::timeout(Duration::from_secs(5), &mut task).await {
        Ok(result) => result.with_context(|| format!("normal {label} join")),
        Err(_) => { task.abort(); let _ = task.await; bail!("{label} did not join normally") }
    }
}

// A fixed private guest profile, never an arbitrary device/address API.
const GUEST_PROFILE: &[u8] = b"s9-private-uio-f04-component-v1\n";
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
    ensure!(bounded("/__s9/uio-fifo-component.profile",128)? == GUEST_PROFILE, "fixed explicit emulator test profile");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bm1387_default_uio_cmd_work_nonce_real_v1_submit_and_clean_eof() -> Result<()> {
    let admitted=admit_chain6()?;
    let paths:Vec<String>=admitted.nodes.iter().map(|n|n["path"].as_str().unwrap().to_owned()).collect();
    let maps_before=String::from_utf8(bounded("/proc/self/maps",1_048_576)?)?;ensure!(selected_maps(&maps_before,&paths)?.is_empty(),"no selected maps before open");
    let mut fpga=FpgaChain::open(6,admitted.base)?;
    let owned_fds=live_fd_evidence(&fpga,&admitted)?;
    let maps_live=String::from_utf8(bounded("/proc/self/maps",1_048_576)?)?;let selected_live=selected_maps(&maps_live,&paths)?;ensure!(selected_live.len()==4,"four actual selected maps");
    ensure!(!fpga.uses_am2_register_layout() && fpga.read_version()==0x00901002 && fpga.read_ctrl()==0 && !fpga.work_rx_has_data(),"fresh admitted S9 FPGA context");
    let cmd_words=command_roundtrip(&fpga).await?;
    let mode=Bm1387Driver::new().ctrl_reg_value();ensure!(mode==0x0c,"BM1387 four-slot mode");fpga.write_ctrl(mode);let actual_ctrl=fpga.read_ctrl();let actual_midstate_cnt=(actual_ctrl>>1)&3;ensure!(actual_ctrl==mode && actual_midstate_cnt==2,"intentional emulated CTRL readback/live four-slot mode");
    let mut observed_nonce=None;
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
        // Check two-word RX attribution separately; low8 solution byte is NOT slot.
        let hw = u32::from(OWNED_WORK_ID) << 2;
        let decoded = Bm1387Driver::new().decode_nonce(&[NONCE, (hw << 8) | 0x03])?;
        ensure!(decoded.work_id == OWNED_WORK_ID && decoded.midstate_idx == 0 && decoded.solution_id == 3, "real BM1387 fields");
        ensure!(qualify_at_test_boundary(&work, [NONCE, ((hw + 4) << 8)])?.is_none(), "foreign work id is not owned");
        ensure!(qualify_at_test_boundary(&work, [NONCE, ((hw | 1) << 8)])?.is_none(), "unselected slot is not owned");
        ensure!(oracle_header(NONCE + 1, 1)?.display_hash() > target()
            && qualify_at_test_boundary(&work, [NONCE + 1, hw << 8])?.is_none(), "adjacent nonwinner actually fails production hash gate");
        ensure!(!captured.lock().unwrap().iter().any(|v| v["method"] == "mining.submit"), "negative inputs emitted no submit");
        ensure!(!fpga.work_tx_full(), "WORK_TX admits the single packet");
        let asic_work=AsicMiningWork { work_id:OWNED_WORK_ID,fpga_midstate_cnt:2,version:work.version,nbits:work.nbits,ntime:work.ntime,merkle_tail:work.merkle4,midstates:work.midstates.clone(),merkle_root:work.merkle_root,prev_block_hash:work.prev_block_hash };
        ensure!(Bm1387Driver::new().send_work(&mut fpga,&asic_work)?==OWNED_WORK_ID,"actual production send_work ID");
        let raw=actual_nonce(&fpga).await?;let decoded=Bm1387Driver::new().decode_nonce(&raw)?;
        ensure!(raw==[NONCE,hw<<8] && decoded.work_id==OWNED_WORK_ID && decoded.midstate_idx==0 && decoded.solution_id==0 && decoded.chip_index==7 && decoded.chip_index<63,"actual two-word modeled nonce/work/slot/chip7 attribution");
        observed_nonce=Some(raw);
        let share = qualify_at_test_boundary(&work, raw)?.context("actual FIFO winning decoded nonce")?;
        ensure!(share.version_bits.as_deref() == Some("00000000"), "explicit zero rolling bits");
        producer.as_ref().context("live producer")?.send(share.clone()).await?;
        loop { if stats.lock().await.shares_accepted == 1 { break; } tokio::task::yield_now().await; }
        // Same complete identity must be suppressed by the REAL V1 client.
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
    let after=admit_chain6()?;ensure!(after.base==admitted.base && after.nodes==admitted.nodes,"private node/census identity retained");
    drop(fpga);
    // Observe each cached FD path BEFORE opening any post-drop collector File.
    let mut retired=Vec::new();for record in &owned_fds {let fd=record["fd"].as_i64().context("owned FD")?;match fs::read_link(format!("/proc/self/fd/{fd}")) {Err(e) if e.kind()==std::io::ErrorKind::NotFound=>retired.push(json!({"fd":fd,"proc_fd_absent_after_drop":true})),other=>bail!("owned FD path not retired: {other:?}")}}
    let maps_after_drop=String::from_utf8(bounded("/proc/self/maps",1_048_576)?)?;ensure!(selected_maps(&maps_after_drop,&paths)?==selected_live,"production Drop retains the same four VMAs until process exit");
    println!("BM1387_UIO_COMPONENT_EVIDENCE {}",json!({"schema":"dcent-S9-BM1387-default-UIO-FIFO-component/v1","nodes":admitted.nodes,"cmd_words":cmd_words,"actual_nonce_words":observed_nonce.context("observed FIFO result")?,"CTRL_mode":actual_ctrl,"actual_fpga_midstate_cnt":actual_midstate_cnt,"owned_fds_live":owned_fds,"proc_FD_retirement":retired,"direct_fstat_EBADF_claimed":false,"self_maps_before":maps_before,"self_maps_live":maps_live,"self_maps_after_drop":maps_after_drop,"selected_maps_live":selected_live,"post_drop_VMA_retention_observed":true,"parent_PID1_wait_and_process_retirement_required":true,"work_id":17,"midstate_slot":0,"chip_index":7,"actual_single_submit_accepted":true,"normal_task_joins":true,"known_vector_peer_injection":true,"WorkDispatcher_ledger_or_main_or_image_admission":false,"physical_or_ASIC_mining_authority":false,"in_process_VMA_teardown_claimed":false}));
    println!("BM1387_UIO_COMPONENT_OK actual_UIO_CMD_WORK production_BM1387_decode_hash real_V1_accept1 duplicate_suppressed real_peer_eof normal_joins; modeled_known_F04_nonce_excludes_dispatcher_main_image_physical_authority");
    Ok(())
}
