// Included by the genuine client.rs cfg(test) module in both compared sources.
// No sockets, DNS, TLS, miner, MMIO, SDK substitutes or extracted state machine.
mod bip310_session_regression {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

    struct Harness {
        client: StratumV1Client,
        jobs: mpsc::Receiver<JobTemplate>,
        shares: Option<mpsc::Sender<ValidShare>>,
        statuses: mpsc::Receiver<StratumStatus>,
    }

    struct Script {
        reply: Option<Value>,
        error: Value,
        late: bool,
        unsolicited: bool,
        masks: Vec<&'static str>,
        submit_bits: Option<Option<&'static str>>,
        header_override: Option<u32>,
        older_nonclean: bool,
        wrong_job_id: bool,
        expect_no_submit: bool,
    }

    fn reply(result: Value) -> Script {
        Script { reply: Some(result), error: Value::Null, late: false,
            unsolicited: false, masks: vec![], submit_bits: None, header_override: None,
            older_nonclean: false, wrong_job_id: false, expect_no_submit: false }
    }

    fn accepted(mask: &str) -> Script {
        reply(serde_json::json!({"version-rolling":true,"version-rolling.mask":mask}))
    }

    fn silent() -> Script {
        Script { reply: None, ..reply(Value::Null) }
    }

    fn harness(enabled: bool) -> Harness {
        let mut config = test_config();
        config.donation.enabled = false;
        config.version_rolling = enabled;
        config.version_rolling_mask = 0x00ff_e000;
        config.pool1.url = "stratum+tcp://bip310-fixture.invalid:3333".into();
        let (job_tx, jobs) = mpsc::channel(64);
        let (shares, share_rx) = mpsc::channel(8);
        let (status_tx, statuses) = mpsc::channel(64);
        Harness { client: StratumV1Client::new(config,job_tx,share_rx,status_tx),
            jobs, shares: Some(shares), statuses }
    }

    fn answer(id: u64, result: Value, error: Value) -> String {
        format!("{}\n",serde_json::json!({"id":id,"result":result,"error":error}))
    }

    // Ping/pong is a causal barrier: every earlier notification/response has
    // passed through the real client before this peer closes its duplex.
    async fn drive(stream: DuplexStream, script: Script,
        jobs: &mut mpsc::Receiver<JobTemplate>, shares: mpsc::Sender<ValidShare>)
        -> (Vec<JobTemplate>,Vec<Value>)
    {
        let (read,mut write) = tokio::io::split(stream);
        let mut read = BufReader::new(read);
        let mut requests = Vec::new();
        let mut observed = Vec::new();
        let mut pong = false;
        let mut submitted = false;
        let mut shares = Some(shares);
        loop {
            let mut line = String::new();
            let n = read.read_line(&mut line).await.expect("actual duplex request");
            if n == 0 && script.expect_no_submit {
                while let Ok(job) = jobs.try_recv() { observed.push(job); }
                return (observed,requests);
            }
            assert!(n > 0 && n <= 4096 && requests.len() < 64,"finite peer grammar");
            let value: Value = serde_json::from_str(&line).expect("real serialized request");
            match value.get("method").and_then(Value::as_str) {
                Some("mining.configure") => {
                    if !script.late {
                        if let Some(result) = &script.reply {
                            write.write_all(answer(ID_CONFIGURE,result.clone(),script.error.clone()).as_bytes()).await.unwrap();
                        }
                    }
                }
                Some("mining.subscribe") => {
                    if script.unsolicited {
                        write.write_all(answer(ID_CONFIGURE,script.reply.clone().unwrap(),script.error.clone()).as_bytes()).await.unwrap();
                    }
                    write.write_all(answer(ID_SUBSCRIBE,serde_json::json!([[],"deadbeef",4]),Value::Null).as_bytes()).await.unwrap();
                }
                Some("mining.authorize") => {
                    write.write_all(answer(ID_AUTHORIZE,Value::Bool(true),Value::Null).as_bytes()).await.unwrap();
                    // Four extranonce1 bytes + four extranonce2 bytes match
                    // notify_line's genuine eight-byte coinbase fixture.
                    write.write_all(notify_line("bip310-wave",true).as_bytes()).await.unwrap();
                    if script.late {
                        if let Some(result) = &script.reply {
                            write.write_all(answer(ID_CONFIGURE,result.clone(),script.error.clone()).as_bytes()).await.unwrap();
                        }
                    }
                    for mask in &script.masks {
                        write.write_all(set_version_mask_line(mask).as_bytes()).await.unwrap();
                    }
                    if let Some(bits) = script.submit_bits {
                        let job = jobs.recv().await.expect("real dispatched job before share");
                        if script.older_nonclean {
                            let mut newer: Value = serde_json::from_str(notify_line("newer-job",false).trim()).unwrap();
                            newer["params"][5] = serde_json::json!("20002000");
                            write.write_all(format!("{newer}\n").as_bytes()).await.unwrap();
                            let latest = jobs.recv().await.expect("different nonclean latest job");
                            assert_ne!(job.version,latest.version);
                            assert_eq!(job.work_generation.session,latest.work_generation.session);
                            assert!(latest.work_generation.job > job.work_generation.job);
                            observed.push(latest);
                        }
                        let mut share = test_share(&job.job_id,"12345678",bits);
                        share.work_generation = job.work_generation;
                        share.pool_target_difficulty = job.pool_difficulty;
                        share.version = script.header_override.unwrap_or(job.version);
                        if script.wrong_job_id { share.job_id = "unmatched-job-id".into(); }
                        shares.as_ref().unwrap().send(share).await.expect("genuine share input");
                        observed.push(job);
                        if script.expect_no_submit { drop(shares.take()); }
                    }
                    if !script.expect_no_submit {
                        write.write_all(b"{\"id\":900,\"method\":\"mining.ping\",\"params\":[]}\n").await.unwrap();
                    }
                }
                Some("mining.extranonce.subscribe") => {
                    let id = value["id"].as_u64().unwrap();
                    write.write_all(answer(id,Value::Bool(true),Value::Null).as_bytes()).await.unwrap();
                }
                Some("mining.submit") => {
                    assert!(script.submit_bits.is_some(),"no unexpected share");
                    submitted = true;
                    let id = value["id"].as_u64().unwrap();
                    write.write_all(answer(id,Value::Bool(true),Value::Null).as_bytes()).await.unwrap();
                }
                None if value == serde_json::json!({"id":900,"result":null,"error":null}) => pong = true,
                other => panic!("unexpected real request {other:?}: {value}"),
            }
            requests.push(value);
            if !script.expect_no_submit && pong && (script.submit_bits.is_none() || submitted) {
                while let Ok(job) = jobs.try_recv() { observed.push(job); }
                return (observed,requests);
            }
        }
    }

    async fn wave(h: &mut Harness, script: Script) -> (Vec<JobTemplate>,Vec<Value>) {
        let Harness { client,jobs,shares,.. } = h;
        let pool = client.config.pool1.clone();
        let (stream,peer) = tokio::io::duplex(64*1024);
        let conn = StratumConnection::from_test_stream(stream).unwrap();
        let expect_no_submit = script.expect_no_submit;
        let send = if expect_no_submit { shares.take().unwrap() } else { shares.as_ref().unwrap().clone() };
        tokio::time::timeout(Duration::from_secs(3),async {
            let (result,proof) = tokio::join!(
                client.run_session(conn,&pool,bounded_session_context(false)),
                drive(peer,script,jobs,send)
            );
            if expect_no_submit {
                assert!(matches!(&result,Ok(SessionEndReason::CleanStop)),"closed queue fully retired: {result:?}");
                assert!(client.pending_share.is_none() && client.share_rx.is_empty());
                assert!(!proof.1.iter().any(|v|v["method"]=="mining.submit"),"invalid header reached real submit serialization");
            } else {
                assert!(matches!(&result,Err(SessionError::Disconnected)),"real EOF retirement: {result:?}");
            }
            proof
        }).await.expect("finite genuine in-memory session")
    }

    #[tokio::test]
    async fn reused_client_dropped_configure_has_no_old_pool_mask() {
        let mut h = harness(true);
        let (first,_) = wave(&mut h,accepted("1fffe000")).await;
        assert_eq!(first[0].version_mask,0x00ff_e000);
        h.client.config.pool1.url = "stratum+tcp://second-fixture.invalid:3333".into();
        let (second,_) = wave(&mut h,silent()).await;
        assert_eq!(second.len(),1);
        assert!(second[0].work_generation.session > first[0].work_generation.session);
        assert_eq!(second[0].version_mask,0,"new connection must not inherit old authority");
        assert_eq!(h.client.version_mask,0);
    }

    #[tokio::test]
    async fn reused_client_false_reply_has_no_old_pool_mask() {
        let mut h = harness(true);
        wave(&mut h,accepted("1fffe000")).await;
        let (jobs,_) = wave(&mut h,reply(serde_json::json!({"version-rolling":false}))).await;
        assert_eq!(jobs[0].version_mask,0);
    }

    #[tokio::test]
    async fn false_plus_mask_does_not_activate() {
        let mut h = harness(true);
        let (jobs,_) = wave(&mut h,reply(serde_json::json!({"version-rolling":false,"version-rolling.mask":"1fffe000"}))).await;
        assert_eq!(jobs[0].version_mask,0);
    }

    #[tokio::test]
    async fn string_plus_mask_does_not_activate() {
        let mut h = harness(true);
        let (jobs,_) = wave(&mut h,reply(serde_json::json!({"version-rolling":"unsupported","version-rolling.mask":"1fffe000"}))).await;
        assert_eq!(jobs[0].version_mask,0);
    }

    #[tokio::test]
    async fn rpc_error_plus_mask_does_not_activate() {
        let mut h = harness(true);
        let mut script = accepted("1fffe000");
        script.error = serde_json::json!([20,"unsupported",null]);
        let (jobs,_) = wave(&mut h,script).await;
        assert_eq!(jobs[0].version_mask,0);
    }

    #[tokio::test]
    async fn missing_acceptance_plus_mask_does_not_activate() {
        let mut h = harness(true);
        let (jobs,_) = wave(&mut h,reply(serde_json::json!({"version-rolling.mask":"1fffe000"}))).await;
        assert_eq!(jobs[0].version_mask,0);
    }

    #[tokio::test]
    async fn disabled_config_ignores_unsolicited_configure() {
        let mut h = harness(false);
        let mut script = accepted("1fffe000"); script.unsolicited = true;
        let (jobs,requests) = wave(&mut h,script).await;
        assert!(!requests.iter().any(|v|v["method"]=="mining.configure"));
        assert_eq!(jobs[0].version_mask,0);
    }

    #[tokio::test]
    async fn rejected_configure_ignores_later_mask_notification() {
        let mut h = harness(true);
        let mut script = reply(serde_json::json!({"version-rolling":false}));
        script.masks = vec!["1fffe000"];
        let (jobs,_) = wave(&mut h,script).await;
        assert_eq!(jobs.len(),1,"unnegotiated notification must not rotate work");
        assert_eq!(jobs[0].version_mask,0);
    }

    #[tokio::test]
    async fn silent_configure_ignores_unsolicited_mask_notification() {
        let mut h = harness(true);
        let mut script = silent(); script.masks = vec!["1fffe000"];
        let (jobs,_) = wave(&mut h,script).await;
        assert_eq!(jobs.len(),1);
        assert_eq!(jobs[0].version_mask,0);
    }

    #[tokio::test]
    async fn active_mask_update_is_clamped_and_replay_is_idempotent() {
        let mut h = harness(true);
        let mut script = accepted("1fffe000");
        script.masks = vec!["0000e000","0000e000"];
        let (jobs,_) = wave(&mut h,script).await;
        assert_eq!(jobs.len(),2);
        assert_eq!(jobs[0].version_mask,0x00ff_e000);
        assert_eq!(jobs[1].version_mask,0x0000_e000);
        assert!(jobs[1].work_generation.job > jobs[0].work_generation.job);
        assert!(Arc::ptr_eq(jobs[0].v1_work_domain.as_ref().unwrap(),jobs[1].v1_work_domain.as_ref().unwrap()));
    }

    #[tokio::test]
    async fn accepted_zero_mask_can_receive_later_mask() {
        let mut h = harness(true);
        let mut script = accepted("00000000"); script.masks = vec!["0000e000"];
        let (jobs,_) = wave(&mut h,script).await;
        assert_eq!(jobs.len(),2);
        assert_eq!(jobs[0].version_mask,0);
        assert_eq!(jobs[1].version_mask,0x0000_e000);
    }

    #[tokio::test]
    async fn accepted_zero_mask_submit_has_explicit_sixth_zero() {
        let mut h = harness(true);
        let mut script = accepted("00000000"); script.submit_bits = Some(None);
        let (_,requests) = wave(&mut h,script).await;
        let submit = requests.iter().find(|v|v["method"]=="mining.submit").unwrap();
        assert_eq!(submit["params"].as_array().unwrap().len(),6);
        assert_eq!(submit["params"][5],"00000000");
    }

    #[tokio::test]
    async fn legacy_submit_keeps_five_parameters() {
        let mut h = harness(true);
        let mut script = silent(); script.submit_bits = Some(None);
        let (_,requests) = wave(&mut h,script).await;
        let submit = requests.iter().find(|v|v["method"]=="mining.submit").unwrap();
        assert_eq!(submit["params"].as_array().unwrap().len(),5);
    }

    #[tokio::test]
    async fn active_nonzero_submit_keeps_real_version_bits() {
        let mut h = harness(true);
        let mut script = accepted("1fffe000"); script.submit_bits = Some(Some("0000e000"));
        script.header_override = Some(0x2000_e000);
        let (jobs,requests) = wave(&mut h,script).await;
        let submit = requests.iter().find(|v|v["method"]=="mining.submit").unwrap();
        assert_eq!(submit["params"].as_array().unwrap().len(),6);
        assert_eq!(submit["params"][5],"0000e000");
        let bits = u32::from_str_radix(submit["params"][5].as_str().unwrap(),16).unwrap();
        assert_eq!((jobs[0].version & !jobs[0].version_mask) | (bits & jobs[0].version_mask),0x2000_e000);
    }

    #[tokio::test]
    async fn late_configure_success_refreshes_current_connection_work() {
        let mut h = harness(true);
        let mut script = accepted("1fffe000"); script.late = true;
        let (jobs,_) = wave(&mut h,script).await;
        assert_eq!(jobs.len(),2,"late genuine acceptance must not be discarded");
        assert_eq!(jobs[0].version_mask,0);
        assert_eq!(jobs[1].version_mask,0x00ff_e000);
        assert!(jobs[1].work_generation.job > jobs[0].work_generation.job);
        assert!(Arc::ptr_eq(jobs[0].v1_work_domain.as_ref().unwrap(),jobs[1].v1_work_domain.as_ref().unwrap()));
    }

    #[tokio::test]
    async fn malformed_mask_does_not_activate() {
        let mut h = harness(true);
        let (jobs,_) = wave(&mut h,accepted("not-hex")).await;
        assert_eq!(jobs.len(),1);
        assert_eq!(jobs[0].version_mask,0);
    }

    #[tokio::test]
    async fn legacy_submit_drops_stale_some_version_bits() {
        let mut h = harness(true);
        let mut script = silent(); script.submit_bits = Some(Some("0000e000"));
        let (_,requests) = wave(&mut h,script).await;
        let submit = requests.iter().find(|v|v["method"]=="mining.submit").unwrap();
        assert_eq!(submit["params"].as_array().unwrap().len(),5);
    }

    #[tokio::test]
    async fn accepted_zero_mask_normalizes_stale_some_to_zero() {
        let mut h = harness(true);
        let mut script = accepted("00000000"); script.submit_bits = Some(Some("0000e000"));
        let (_,requests) = wave(&mut h,script).await;
        let submit = requests.iter().find(|v|v["method"]=="mining.submit").unwrap();
        assert_eq!(submit["params"].as_array().unwrap().len(),6);
        assert_eq!(submit["params"][5],"00000000");
    }

    #[tokio::test]
    async fn legacy_latest_header_mismatch_is_not_rewritten() {
        let mut h = harness(true);
        let mut script = silent(); script.submit_bits = Some(Some("0000e000"));
        script.header_override = Some(0x2000_e000); script.expect_no_submit = true;
        wave(&mut h,script).await;
    }

    #[tokio::test]
    async fn accepted_zero_latest_header_mismatch_is_not_rewritten() {
        let mut h = harness(true);
        let mut script = accepted("00000000"); script.submit_bits = Some(None);
        script.header_override = Some(0x2000_e000); script.expect_no_submit = true;
        wave(&mut h,script).await;
    }

    #[tokio::test]
    async fn legacy_still_valid_older_nonclean_header_is_preserved() {
        let mut h = harness(true);
        let mut script = silent(); script.submit_bits = Some(None); script.older_nonclean = true;
        let (_,requests) = wave(&mut h,script).await;
        let submit = requests.iter().find(|v|v["method"]=="mining.submit").unwrap();
        assert_eq!(submit["params"][1],"bip310-wave");
        assert_eq!(submit["params"].as_array().unwrap().len(),5);
    }

    #[tokio::test]
    async fn accepted_zero_still_valid_older_nonclean_header_is_preserved() {
        let mut h = harness(true);
        let mut script = accepted("00000000"); script.submit_bits = Some(None); script.older_nonclean = true;
        let (jobs,requests) = wave(&mut h,script).await;
        let submit = requests.iter().find(|v|v["method"]=="mining.submit").unwrap();
        assert_eq!(submit["params"][1],"bip310-wave");
        assert_eq!(submit["params"].as_array().unwrap().len(),6);
        assert_eq!(submit["params"][5],"00000000");
        let original = jobs.iter().find(|job|job.job_id=="bip310-wave").unwrap();
        let bits = u32::from_str_radix(submit["params"][5].as_str().unwrap(),16).unwrap();
        assert_eq!((original.version & !original.version_mask) | (bits & original.version_mask),original.version);
    }

    #[tokio::test]
    async fn older_ambiguous_stale_fields_are_rejected_not_rewritten() {
        let mut h = harness(true);
        let mut script = silent(); script.submit_bits = Some(Some("0000e000"));
        script.older_nonclean = true; script.expect_no_submit = true;
        wave(&mut h,script).await;
    }

    #[tokio::test]
    async fn matching_generation_without_matching_job_id_is_not_trusted() {
        let mut h = harness(true);
        let mut script = silent(); script.submit_bits = Some(Some("0000e000"));
        script.wrong_job_id = true; script.expect_no_submit = true;
        wave(&mut h,script).await;
    }

    async fn assert_no_job_before_authorization(
        write: &mut tokio::io::WriteHalf<DuplexStream>,
        statuses: &mut mpsc::Receiver<StratumStatus>,
        jobs: &mut mpsc::Receiver<JobTemplate>,
    ) {
        // The client's difficulty status acknowledges all preceding handshake messages.
        write.write_all(b"{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[137]}\n").await.unwrap();
        loop {
            let status = statuses.recv().await.expect("session open before authorization");
            if matches!(status, StratumStatus::DifficultyChanged(137.0)) {
                break;
            }
        }
        assert!(matches!(jobs.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "published handshake work before authorization");
    }

    #[tokio::test]
    async fn handshake_notify_before_authorize_uses_final_configure_mask() {
        let mut h = harness(true);
        let Harness { client, jobs, statuses, .. } = &mut h;
        let pool = client.config.pool1.clone();
        let (stream, peer) = tokio::io::duplex(64 * 1024);
        let conn = StratumConnection::from_test_stream(stream).unwrap();
        let (observed, requests) = tokio::time::timeout(Duration::from_secs(3), async {
            let peer = async {
                let (read, mut write) = tokio::io::split(peer);
                let mut read = BufReader::new(read);
                let mut requests = Vec::new();
                let mut configured = false;
                let mut subscribed = false;
                loop {
                    let mut line = String::new();
                    let n = read.read_line(&mut line).await.expect("actual duplex request");
                    assert!(n > 0 && n <= 4096 && requests.len() < 64, "finite peer grammar");
                    let value: Value = serde_json::from_str(&line).expect("real serialized request");
                    match value.get("method").and_then(Value::as_str) {
                        Some("mining.configure") => {
                            assert!(!configured, "one genuine configure request");
                            configured = true; // Deliberately withhold its response.
                        }
                        Some("mining.subscribe") => {
                            assert!(configured && !subscribed);
                            write.write_all(answer(ID_SUBSCRIBE, serde_json::json!([[], "deadbeef", 4]), Value::Null).as_bytes()).await.unwrap();
                            write.write_all(notify_line("handshake-early-job", true).as_bytes()).await.unwrap();
                            subscribed = true;
                        }
                        Some("mining.authorize") => {
                            assert!(subscribed, "subscription and notify precede authorization");
                            write.write_all(answer(ID_CONFIGURE, serde_json::json!({"version-rolling": true, "version-rolling.mask": "1fffe000"}), Value::Null).as_bytes()).await.unwrap();
                            assert_no_job_before_authorization(&mut write, statuses, jobs).await;
                            write.write_all(answer(ID_AUTHORIZE, Value::Bool(true), Value::Null).as_bytes()).await.unwrap();
                            write.write_all(b"{\"id\":900,\"method\":\"mining.ping\",\"params\":[]}\n").await.unwrap();
                        }
                        Some("mining.extranonce.subscribe") => {
                            let id = value["id"].as_u64().unwrap();
                            write.write_all(answer(id, Value::Bool(true), Value::Null).as_bytes()).await.unwrap();
                        }
                        None if value == serde_json::json!({"id": 900, "result": null, "error": null}) => {
                            requests.push(value);
                            let mut observed = Vec::new();
                            while let Ok(job) = jobs.try_recv() { observed.push(job); }
                            return (observed, requests);
                        }
                        other => panic!("unexpected real request {other:?}: {value}"),
                    }
                    requests.push(value);
                }
            };
            let (result, proof) = tokio::join!(
                client.run_session(conn, &pool, bounded_session_context(false)), peer
            );
            assert!(matches!(&result, Err(SessionError::Disconnected)), "real EOF retirement: {result:?}");
            proof
        }).await.expect("finite genuine in-memory handshake session");
        assert_eq!(observed.len(), 1, "publish a single job after authorization");
        assert_eq!(observed[0].version_mask, 0x00ff_e000);
        assert_eq!(observed[0].job_id, "handshake-early-job");
        assert!(observed[0].v1_work_domain.is_some());
        assert!(!requests.iter().any(|value| value["method"] == "mining.submit"));
    }

    #[tokio::test]
    async fn handshake_mask_update_before_authorize_applies_to_first_published_work() {
        let mut h = harness(true);
        let Harness { client, jobs, statuses, .. } = &mut h;
        let pool = client.config.pool1.clone();
        let (stream, peer) = tokio::io::duplex(64 * 1024);
        let conn = StratumConnection::from_test_stream(stream).unwrap();
        let (observed, requests) = tokio::time::timeout(Duration::from_secs(3), async {
            let peer = async {
                let (read, mut write) = tokio::io::split(peer);
                let mut read = BufReader::new(read);
                let mut requests = Vec::new();
                let mut configured = false;
                let mut subscribed = false;
                loop {
                    let mut line = String::new();
                    let n = read.read_line(&mut line).await.expect("actual duplex request");
                    assert!(n > 0 && n <= 4096 && requests.len() < 64, "finite peer grammar");
                    let value: Value = serde_json::from_str(&line).expect("real serialized request");
                    match value.get("method").and_then(Value::as_str) {
                        Some("mining.configure") => {
                            assert!(!configured, "one genuine configure request");
                            configured = true;
                            write.write_all(answer(ID_CONFIGURE, serde_json::json!({"version-rolling": true, "version-rolling.mask": "00000000"}), Value::Null).as_bytes()).await.unwrap();
                        }
                        Some("mining.subscribe") => {
                            assert!(configured && !subscribed);
                            write.write_all(answer(ID_SUBSCRIBE, serde_json::json!([[], "deadbeef", 4]), Value::Null).as_bytes()).await.unwrap();
                            write.write_all(notify_line("handshake-mask-job", true).as_bytes()).await.unwrap();
                            subscribed = true;
                        }
                        Some("mining.authorize") => {
                            assert!(subscribed, "subscription and notify precede authorization");
                            write.write_all(set_version_mask_line("1fffe000").as_bytes()).await.unwrap();
                            write.write_all(set_version_mask_line("1fffe000").as_bytes()).await.unwrap();
                            assert_no_job_before_authorization(&mut write, statuses, jobs).await;
                            write.write_all(answer(ID_AUTHORIZE, Value::Bool(true), Value::Null).as_bytes()).await.unwrap();
                            write.write_all(b"{\"id\":900,\"method\":\"mining.ping\",\"params\":[]}\n").await.unwrap();
                        }
                        Some("mining.extranonce.subscribe") => {
                            let id = value["id"].as_u64().unwrap();
                            write.write_all(answer(id, Value::Bool(true), Value::Null).as_bytes()).await.unwrap();
                        }
                        None if value == serde_json::json!({"id": 900, "result": null, "error": null}) => {
                            requests.push(value);
                            let mut observed = Vec::new();
                            while let Ok(job) = jobs.try_recv() { observed.push(job); }
                            return (observed, requests);
                        }
                        other => panic!("unexpected real request {other:?}: {value}"),
                    }
                    requests.push(value);
                }
            };
            let (result, proof) = tokio::join!(
                client.run_session(conn, &pool, bounded_session_context(false)), peer
            );
            assert!(matches!(&result, Err(SessionError::Disconnected)), "real EOF retirement: {result:?}");
            proof
        }).await.expect("finite genuine in-memory mask-update handshake session");
        assert_eq!(observed.len(), 1, "publish a single job after authorization");
        assert_eq!(observed[0].version_mask, 0x00ff_e000);
        assert_eq!(observed[0].job_id, "handshake-mask-job");
        assert!(observed[0].v1_work_domain.is_some());
        assert!(!requests.iter().any(|value| value["method"] == "mining.submit"));
    }

    #[tokio::test]
    async fn version_matches_each_delivered_job_on_wire() {
        // WP-22: Verify delivered-job identity + wire reconstruction across:
        //  (1) nonclean A -> B with different base versions AND reused textual job_id
        //  (2) bad older A with absent bits under zero/inactive mask is dropped
        //      and does NOT consume the dedup slot for a subsequent valid A
        //  (3) active nonzero mask rejects bits/full-version mismatch and nonzero
        //      base-masked-bits mismatch, while accepting exact BIP310 reconstruction
        let mut h = harness(true);
        let Harness { client, jobs, shares, .. } = &mut h;
        let pool = client.config.pool1.clone();
        let (stream, peer) = tokio::io::duplex(64 * 1024);
        let conn = StratumConnection::from_test_stream(stream).unwrap();
        let mut share_tx = shares.take();

        let requests = tokio::time::timeout(Duration::from_secs(5), async {
            let peer_task = async {
                let (read, mut write) = tokio::io::split(peer);
                let mut read = BufReader::new(read);
                let mut submits: Vec<Value> = Vec::new();
                loop {
                    let mut line = String::new();
                    let n = read.read_line(&mut line).await.expect("duplex line");
                    if n == 0 {
                        return submits;
                    }
                    let value: Value = serde_json::from_str(&line).expect("json");
                    match value.get("method").and_then(Value::as_str) {
                        Some("mining.configure") => {
                            write
                                .write_all(
                                    answer(
                                        ID_CONFIGURE,
                                        serde_json::json!({
                                            "version-rolling": true,
                                            "version-rolling.mask": "0000e000"
                                        }),
                                        Value::Null,
                                    )
                                    .as_bytes(),
                                )
                                .await
                                .unwrap();
                        }
                        Some("mining.subscribe") => {
                            write
                                .write_all(
                                    answer(
                                        ID_SUBSCRIBE,
                                        serde_json::json!([[], "deadbeef", 4]),
                                        Value::Null,
                                    )
                                    .as_bytes(),
                                )
                                .await
                                .unwrap();
                        }
                        Some("mining.authorize") => {
                            write
                                .write_all(answer(ID_AUTHORIZE, Value::Bool(true), Value::Null).as_bytes())
                                .await
                                .unwrap();
                            // Job A: base version with nonzero masked bit 0x2000_4000
                            let mut job_a_json: Value =
                                serde_json::from_str(notify_line("reused-id", true).trim()).unwrap();
                            job_a_json["params"][5] = serde_json::json!("20004000");
                            write
                                .write_all(format!("{job_a_json}\n").as_bytes())
                                .await
                                .unwrap();
                            let job_a = jobs.recv().await.expect("job A");

                            // Nonclean Job B: SAME textual job_id "reused-id" but different base 0x2000_2000
                            let mut job_b_json: Value =
                                serde_json::from_str(notify_line("reused-id", false).trim()).unwrap();
                            job_b_json["params"][5] = serde_json::json!("20002000");
                            write
                                .write_all(format!("{job_b_json}\n").as_bytes())
                                .await
                                .unwrap();
                            let job_b = jobs.recv().await.expect("job B");
                            assert_ne!(job_a.work_generation, job_b.work_generation);

                            let tx = share_tx.take().expect("mining.authorize should happen once");

                            // Bad A #1: active-mask mismatch (version_bits "00002000" reconstructs 0x20002000 != 0x20006000)
                            let mut bad_a_active = test_share(&job_a.job_id, "aaaaaaaa", Some("00002000"));
                            bad_a_active.work_generation = job_a.work_generation;
                            bad_a_active.version = 0x2000_6000;
                            tx.send(bad_a_active).await.unwrap();

                            // Bad A #2: version_bits sets bit outside sparse mask 0x0000_e000
                            let mut bad_a_oob = test_share(&job_a.job_id, "aaaaaaaa", Some("00010000"));
                            bad_a_oob.work_generation = job_a.work_generation;
                            bad_a_oob.version = 0x2001_0000;
                            tx.send(bad_a_oob).await.unwrap();

                            // Good A: SAME nonce "aaaaaaaa" with exact BIP310 bits "00006000" ->
                            // proves earlier rejected attempts did NOT consume the dedup key!
                            let mut good_a = test_share(&job_a.job_id, "aaaaaaaa", Some("00006000"));
                            good_a.work_generation = job_a.work_generation;
                            good_a.version = 0x2000_6000;
                            tx.send(good_a).await.unwrap();

                            // Good B (reused textual job_id, newer generation, base 0x2000_2000 -> rolled 0x2000_a000)
                            let mut good_b = test_share(&job_b.job_id, "bbbbbbbb", Some("0000a000"));
                            good_b.work_generation = job_b.work_generation;
                            good_b.version = 0x2000_a000;
                            tx.send(good_b).await.unwrap();

                            // Bad unknown identity (wrong job_id for job_b's generation)
                            let mut bad_id = test_share("wrong-id", "cccccccc", Some("0000a000"));
                            bad_id.work_generation = job_b.work_generation;
                            bad_id.version = 0x2000_a000;
                            tx.send(bad_id).await.unwrap();

                            drop(tx);
                        }
                        Some("mining.extranonce.subscribe") => {
                            let id = value["id"].as_u64().unwrap();
                            write
                                .write_all(answer(id, Value::Bool(true), Value::Null).as_bytes())
                                .await
                                .unwrap();
                        }
                        Some("mining.submit") => {
                            let id = value["id"].as_u64().unwrap();
                            submits.push(value);
                            write
                                .write_all(answer(id, Value::Bool(true), Value::Null).as_bytes())
                                .await
                                .unwrap();
                        }
                        _ => {}
                    }
                }
            };
            let (result, submits) = tokio::join!(
                client.run_session(conn, &pool, bounded_session_context(false)),
                peer_task
            );
            assert!(
                matches!(&result, Ok(SessionEndReason::CleanStop)),
                "clean retirement after draining shares: {result:?}"
            );
            submits
        })
        .await
        .expect("bounded active-mask session");

        assert_eq!(
            requests.len(),
            2,
            "exactly the two valid shares (good_a and good_b) should reach mining.submit: {requests:?}"
        );
        assert_eq!(requests[0]["params"][4], "aaaaaaaa");
        assert_eq!(requests[0]["params"][5], "00006000");
        assert_eq!(requests[1]["params"][4], "bbbbbbbb");
        assert_eq!(requests[1]["params"][5], "0000a000");

        // Zero-mask / older nonclean check: bad older A with absent bits MUST drop!
        let mut h_zero = harness(true);
        let mut bad_older = accepted("00000000");
        bad_older.submit_bits = Some(None);
        bad_older.older_nonclean = true;
        bad_older.header_override = Some(0x2000_2000);
        bad_older.expect_no_submit = true;
        wave(&mut h_zero, bad_older).await;
    }
}
