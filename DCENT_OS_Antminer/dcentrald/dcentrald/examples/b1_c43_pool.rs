//! One class-S share observer for the host guest. Uses the existing independent
//! Bitcoin header implementation and the actual serialized Stratum submission.
#[path = "../tests/sim_support/share_oracle.rs"]
mod oracle;

use std::io::Write;
use std::time::Duration;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    anyhow::ensure!(std::fs::read_dir("/sys/class/net")?.all(|d| d.is_ok_and(|v| v.file_name() == "lo")),
                    "isolated verifier loopback required");
    let worker = "b1.c43-guest";
    let (address, pool) = oracle::OraclePool::spawn_rolling_with_timeout(worker, Duration::from_secs(300)).await;
    println!("{}", serde_json::json!({"port": address.port(), "worker": worker}));
    std::io::stdout().flush()?;
    tokio::time::timeout(Duration::from_secs(300), async {
        while pool.accepted_shares() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await?;
    let requests: Vec<serde_json::Value> = pool.requests().iter()
        .map(|line| serde_json::from_str(line)).collect::<Result<_, _>>()?;
    anyhow::ensure!(requests.iter().any(|r| r["method"] == "mining.configure"), "no mask negotiation");
    // Select the request the independent oracle actually accepts. It may have
    // observed rejected traffic before the winning submission.
    let submission = requests.iter().find(|r| oracle::accepts_guest_submission(r, worker))
        .ok_or_else(|| anyhow::anyhow!("missing independent accepted request"))?;
    let params = submission["params"].as_array().unwrap();
    let bits = u32::from_str_radix(params[5].as_str().unwrap(), 16)?;
    let nonce = u32::from_str_radix(params[4].as_str().unwrap(), 16)?;
    let mut header = oracle::header(params[2].as_str().unwrap(), nonce).unwrap();
    header.version = (header.version & !oracle::VERSION_MASK) | bits;
    println!("{}", serde_json::json!({"accepted": true, "job": oracle::JOB_ID, "bits": bits,
        "mask": oracle::VERSION_MASK, "header": hex::encode(header.to_wire()),
        "display_hash": hex::encode(header.display_hash()), "share_target": hex::encode(oracle::target())}));
    std::io::stdout().flush()?;
    // Wait for the harness to observe source OFF and request the independent EOF check.
    tokio::task::spawn_blocking(|| {
        let mut release = String::new();
        std::io::stdin().read_line(&mut release)?;
        anyhow::ensure!(release.trim() == "closed", "guest teardown acknowledgement missing");
        Ok::<(), anyhow::Error>(())
    }).await??;
    anyhow::ensure!(pool.finish_after_client_eof().await, "client did not close its pool socket");
    Ok(())
}
