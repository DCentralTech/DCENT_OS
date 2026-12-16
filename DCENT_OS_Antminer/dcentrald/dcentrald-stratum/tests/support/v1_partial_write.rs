// Included only by client.rs's cfg(test) module. No production behavior.
mod partial_write_regression {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};

    const PREFIX_BYTES: usize = 13;
    const TASK_BOUND: Duration = Duration::from_secs(3);

    struct SubmitPrefixThenBrokenPipe {
        stream: DuplexStream,
        armed: Arc<AtomicBool>,
        forwarded: Arc<AtomicUsize>,
        offered: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
        prefix_written: bool,
    }

    impl AsyncRead for SubmitPrefixThenBrokenPipe {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for SubmitPrefixThenBrokenPipe {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if !this.armed.load(Ordering::SeqCst) {
                return Pin::new(&mut this.stream).poll_write(cx, bytes);
            }
            if this.prefix_written {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "authored submit failure after observed strict prefix",
                )));
            }
            let request = serde_json::from_slice::<Value>(bytes);
            if bytes.len() <= PREFIX_BYTES
                || bytes.len() > 4096
                || !matches!(request, Ok(ref value) if value["method"] == "mining.submit")
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "fault armed for something other than one bounded mining.submit",
                )));
            }
            match Pin::new(&mut this.stream).poll_write(cx, &bytes[..PREFIX_BYTES]) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    this.prefix_written = true;
                    this.forwarded.store(n, Ordering::SeqCst);
                    *this.offered.lock().unwrap() = Some(bytes.to_vec());
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().stream).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
        }
    }

    #[derive(Debug)]
    struct PeerProof {
        methods: Vec<String>,
        prefix: Vec<u8>,
        real_stream_eof: bool,
    }

    async fn peer_session(stream: DuplexStream) -> Result<PeerProof, String> {
        let (read, mut write) = tokio::io::split(stream);
        let mut read = BufReader::new(read);
        let mut methods = Vec::new();
        let mut subscribed = false;
        let mut authorized = false;
        loop {
            let mut line = String::new();
            let n = read.read_line(&mut line).await.map_err(|e| e.to_string())?;
            if n == 0 || n > 4096 || methods.len() >= 8 {
                return Err("handshake ended or exceeded bounded fixture grammar".into());
            }
            let value: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
            let method = value["method"].as_str().ok_or("method absent")?;
            let result = match method {
                "mining.configure" => json!({"version-rolling": false}),
                "mining.subscribe" => {
                    subscribed = true;
                    json!([[], "deadbeef", 8])
                }
                "mining.authorize" if subscribed && value["params"][0] == "user.worker" => {
                    authorized = true;
                    json!(true)
                }
                "mining.extranonce.subscribe" if subscribed && authorized => json!(true),
                _ => return Err(format!("unexpected fixture handshake method {method}")),
            };
            let id = value["id"].as_u64().ok_or("request id absent")?;
            write
                .write_all(response_line(id, result).as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            methods.push(method.to_string());
            if method == "mining.authorize" {
                let difficulty = json!({"id":null,"method":"mining.set_difficulty","params":[1]});
                // fixture_coinbase takes the TOTAL splice: deadbeef is4 bytes
                // and the negotiated extranonce2 is8 bytes. Keep en2_size8.
                let notify = notify_line_with_size("partial-write", "66112233", true, 4 + 8);
                write
                    .write_all(format!("{difficulty}\n{notify}").as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
            }
            if method == "mining.extranonce.subscribe" {
                break;
            }
        }
        // A limit reader is deliberately NOT used: n==0 is actual stream EOF,
        // while every received nonempty byte is independently length-bounded.
        let mut prefix = Vec::new();
        loop {
            let mut buf = [0; 64];
            let n = read.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            prefix.extend_from_slice(&buf[..n]);
            if prefix.len() > PREFIX_BYTES {
                return Err("more than strict submit prefix reached peer".into());
            }
        }
        Ok(PeerProof {
            methods,
            prefix,
            real_stream_eof: true,
        })
    }

    // A timeout is failed cleanup, never a passing observation. Every spawned
    // task must return normally before the enclosing test may pass.
    async fn joined<T>(task: &mut JoinHandle<T>) -> Result<T, String> {
        match tokio::time::timeout(TASK_BOUND, &mut *task).await {
            Ok(value) => value.map_err(|e| format!("task did not return normally: {e}")),
            Err(_) => {
                task.abort();
                let cleanup = task.await;
                Err(format!(
                    "task deadline; abort+join cleanup={:?}",
                    cleanup.err()
                ))
            }
        }
    }

    #[tokio::test]
    async fn actual_partial_submit_attempts_are_counted_once_across_sessions() {
        let (job_tx, job_rx) = mpsc::channel::<JobTemplate>(8);
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, mut status_rx) = mpsc::channel(128);
        let mut config = test_config();
        config.donation.enabled = false;
        config.version_rolling = false;
        let mut client = Some(StratumV1Client::new(config, job_tx, share_rx, status_tx));
        let mut jobs = Some(job_rx);
        let mut status_task =
            tokio::spawn(async move { while status_rx.recv().await.is_some() {} });
        let mut failures = Vec::new();
        let mut proofs = Vec::new();
        let mut generations = Vec::new();
        let mut request_ids = Vec::new();
        for attempt in 1..=2u64 {
            let (stream, peer) = tokio::io::duplex(16 * 1024);
            let armed = Arc::new(AtomicBool::new(false));
            let forwarded = Arc::new(AtomicUsize::new(0));
            let offered = Arc::new(std::sync::Mutex::new(None));
            let conn = StratumConnection::from_test_stream(SubmitPrefixThenBrokenPipe {
                stream,
                armed: armed.clone(),
                forwarded: forwarded.clone(),
                offered: offered.clone(),
                prefix_written: false,
            })
            .expect("unchanged stream constructor");
            let mut peer_task = tokio::spawn(peer_session(peer));
            let mut owned = client.take().unwrap();
            let pool = owned.config.pool1.clone();
            let failure_stats = owned.stats();
            let mut client_task = tokio::spawn(async move {
                let result = owned
                    .run_session(conn, &pool, bounded_session_context(false))
                    .await;
                (owned, result)
            });
            let mut receiver = jobs.take().unwrap();
            let send = share_tx.clone();
            let mut feeder_task = tokio::spawn(async move {
                let job = receiver.recv().await.ok_or("notify was not delivered")?;
                if job.job_id != "partial-write" || job.extranonce2_size != 8 {
                    return Err("unexpected actual notification".to_string());
                }
                let generation = job.work_generation;
                let mut candidate = test_share(&job.job_id, "12345678", None);
                candidate.work_generation = generation;
                candidate.extranonce2 = "0000000000000000".to_string();
                candidate.pool_target_difficulty = job.pool_difficulty;
                armed.store(true, Ordering::SeqCst);
                send.send(candidate).await.map_err(|e| e.to_string())?;
                Ok((receiver, generation))
            });
            let outcome = joined(&mut client_task).await;
            let peer = joined(&mut peer_task).await;
            let fed = joined(&mut feeder_task).await;
            let stats_diagnostic = {
                let stats = failure_stats.lock().await;
                json!({"submitted":stats.shares_submitted,"accepted":stats.shares_accepted,
                    "rejected":stats.shares_rejected,"unresolved":stats.shares_unresolved})
            };
            let offered_diagnostic = offered.lock().unwrap().clone();
            let joined_diagnostic = format!(
                "attempt{attempt}: peer={peer:?}; feeder={fed:?}; forwarded={}; offered={offered_diagnostic:?}; stats={stats_diagnostic}",
                forwarded.load(Ordering::SeqCst),
            );
            // Every task is joined before inspecting outcomes or recording a
            // failing assertion; no runtime-drop path can count as success.
            let (returned, result) = match outcome {
                Ok(value) => value,
                Err(error) => {
                    failures.push(format!("{error}; {joined_diagnostic}"));
                    break;
                }
            };
            client = Some(returned);
            if !matches!(&result, Err(SessionError::Connection(ConnectionError::Io(e))) if e.kind()==io::ErrorKind::BrokenPipe)
            {
                failures.push(format!(
                    "attempt {attempt} expected actual BrokenPipe, got {result:?}"
                ));
            }
            let (receiver, generation) = match fed {
                Ok(Ok(value)) => value,
                other => {
                    failures.push(format!("feeder {other:?}; {joined_diagnostic}"));
                    break;
                }
            };
            jobs = Some(receiver);
            generations.push(generation);
            let peer = match peer {
                Ok(Ok(value)) => value,
                other => {
                    failures.push(format!("peer {other:?}; {joined_diagnostic}"));
                    break;
                }
            };
            let offered = offered.lock().unwrap().clone();
            let Some(offered) = offered else {
                failures.push("no submit was offered to faulty AsyncWrite".into());
                break;
            };
            let wire: Value =
                serde_json::from_slice(&offered).expect("fault guards parseable submitted JSON");
            let expected_params = json!([
                "user.worker",
                "partial-write",
                "0000000000000000",
                "66112233",
                "12345678"
            ]);
            if wire["method"] != "mining.submit"
                || wire["params"] != expected_params
                || forwarded.load(Ordering::SeqCst) != PREFIX_BYTES
                || peer.prefix != offered[..PREFIX_BYTES]
                || peer.prefix.len() >= offered.len()
                || !peer.real_stream_eof
                || !peer.methods.iter().any(|m| m == "mining.subscribe")
                || !peer.methods.iter().any(|m| m == "mining.authorize")
                || !peer
                    .methods
                    .iter()
                    .any(|m| m == "mining.extranonce.subscribe")
            {
                failures.push(format!("wire/prefix/protocol mismatch: {wire:?}; {peer:?}"));
            }
            request_ids.push(wire["id"].as_u64().unwrap());
            let current = client.as_ref().unwrap();
            let held = current.pending_share.as_ref().map(|p| p.transmission);
            if current.unresolved_share_count() != attempt
                || !current.pending_submits.is_empty()
                || held != Some(PendingShareTransmission::WriteOutcomeUnknown)
            {
                failures.push(format!(
                    "attempt {attempt} lost/doubled unresolved or held candidate"
                ));
            }
            let stats = current.stats.lock().await;
            if (
                stats.shares_submitted,
                stats.shares_accepted,
                stats.shares_rejected,
            ) != (0, 0, 0)
            {
                failures.push("partial writes fabricated a confirmed submission or verdict".into());
            }
            drop(stats);
            proofs.push(format!(
                "attempt {attempt}: strict{}byte prefix, real stream EOF, BrokenPipe, unresolved{}",
                peer.prefix.len(),
                current.unresolved_share_count()
            ));
        }
        drop(share_tx);
        if let Some(current) = client.as_mut() {
            if current.flush_dispatcher_for_pool_switch(false, None).await != Err(V1RunEnd::PipelineClosed) {
                failures.push("closed producer permitted a pool switch".into());
            }
            current.note_disconnected_pipeline_stop().await;
            current.note_disconnected_pipeline_stop().await;
            let stats = current.stats.lock().await;
            if current.pending_share.is_some()
                || current.unresolved_share_count() != 2
                || stats.shares_unresolved != 2
                || stats.failover.shares_unresolved != 2
                || stats.failover.pending_share_preserved
                || (
                    stats.shares_submitted,
                    stats.shares_accepted,
                    stats.shares_rejected,
                ) != (0, 0, 0)
            {
                failures
                    .push("switch/terminal disposal recharged or erased failed attempts".into());
            }
        }
        drop(client);
        let status = joined(&mut status_task).await;
        if let Err(error) = status {
            failures.push(error);
        }
        if generations.len() != 2
            || generations[1].session <= generations[0].session
            || request_ids.len() != 2
            || request_ids[1] <= request_ids[0]
        {
            failures.push(format!(
                "no distinct second valid-generation attempt: {generations:?}/{request_ids:?}"
            ));
        }
        assert!(failures.is_empty(), "{failures:?}; observed {proofs:?}");
    }
}
