// Actual quota-drain connection/verdict code over authored in-memory transport.
// No socket, DNS, live pool, hardware, or wall-clock sleep over one second.
mod quota_drain_regression {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn fixture(
        capacity: usize,
    ) -> (
        StratumV1Client,
        mpsc::Sender<ValidShare>,
        mpsc::Receiver<JobTemplate>,
        mpsc::Receiver<StratumStatus>,
    ) {
        let mut config = quota_config();
        config.quota_rotation_min_interval_secs = 0;
        config.v1_policy.submit_response_timeout_secs = 1;
        let (job_tx, job_rx) = mpsc::channel(capacity);
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, status_rx) = mpsc::channel(64);
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        client.session_generation = 42;
        client.minimum_valid_job_generation = 1;
        (client, share_tx, job_rx, status_rx)
    }

    fn old_share(nonce: u32) -> ValidShare {
        let mut share = test_share("old-route-job", &format!("{nonce:08x}"), None);
        share.work_generation = WorkGeneration {
            session: 42,
            job: 1,
        };
        share
    }

    fn pending(client: &mut StratumV1Client, id: u64, sent: Instant) {
        client.pending_submits.push(PendingSubmitResponse::new(
            id,
            sent,
            old_share(id as u32),
            "original.worker".into(),
            false,
        ));
    }

    fn decision() -> QuotaDecision {
        QuotaDecision {
            pool_index: 1,
            kind: QuotaDecisionKind::Rotation,
        }
    }

    fn connection() -> (StratumConnection, DuplexStream) {
        let (local, peer) = tokio::io::duplex(8192);
        (StratumConnection::from_test_stream(local).unwrap(), peer)
    }

    async fn reply(peer: &mut DuplexStream, id: u64, result: Value, error: Value) {
        let message = json!({"id":id,"result":result,"error":error});
        peer.write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn quota_drain_overlapping_replies_finish_despite_continuous_share_pressure() {
        let (mut client, share_tx, mut jobs, _statuses) = fixture(8);
        pending(&mut client, 101, Instant::now());
        pending(&mut client, 102, Instant::now());
        let (mut conn, mut peer) = connection();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let producer_tx = share_tx.clone();
        let producer = tokio::spawn(async move {
            let mut produced = 0;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => return produced,
                    result = producer_tx.send(old_share(1000 + produced)) => {
                        if result.is_err() { return produced; }
                        produced += 1;
                    }
                }
                tokio::task::yield_now().await;
            }
        });
        let peer_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            reply(&mut peer, 101, json!(true), Value::Null).await;
            // Every source of new job publication must remain quiesced.
            let notify = notify_line_with_size("must-not-dispatch", "66112233", true, 12);
            peer.write_all(format!("{notify}\n{{\"id\":null,\"method\":\"mining.set_extranonce\",\"params\":[\"cafebabe\",8]}}\n{{\"id\":null,\"method\":\"mining.set_version_mask\",\"params\":[\"1fffe000\"]}}\n").as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            reply(&mut peer, 102, json!(true), Value::Null).await;
            let mut written = Vec::new();
            peer.read_to_end(&mut written).await.unwrap();
            written
        });
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            client.drain_for_quota_rotation(&mut conn, decision()),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(
            result,
            SessionEndReason::QuotaRotation { target: 1, .. }
        ));
        stop_tx.send(()).unwrap();
        let produced = producer.await.unwrap();
        assert!(produced > 8, "sustained submission pressure was exercised");
        assert!(client.pending_submits.is_empty());
        assert_eq!(
            client.current_pool_index, 0,
            "old route remains authoritative through every verdict"
        );
        assert_eq!(client.quota_scheduler.as_ref().unwrap().accepted(0), 2);
        assert_eq!(client.quota_scheduler.as_ref().unwrap().accepted(1), 0);
        assert_eq!(client.stats.lock().await.shares_accepted, 2);
        assert!(jobs.try_recv().unwrap().job_id.is_empty());
        assert!(
            jobs.try_recv().is_err(),
            "drain notifications cannot publish new work"
        );
        // At most the final channel capacity can race after the finite snapshot.
        // All other produced candidates were explicitly retired, never submitted.
        assert!(produced as usize > client.share_rx.len());
        drop(conn);
        assert!(
            peer_task.await.unwrap().is_empty(),
            "no new submit is admitted during drain"
        );
        drop(share_tx);
    }

    #[tokio::test]
    async fn quota_drain_reject_then_accept_keeps_exact_old_route_credit() {
        let (mut client, _shares, _jobs, _statuses) = fixture(8);
        pending(&mut client, 101, Instant::now());
        pending(&mut client, 102, Instant::now());
        let (mut conn, mut peer) = connection();
        reply(
            &mut peer,
            101,
            Value::Null,
            json!([23, "low difficulty", null]),
        )
        .await;
        reply(&mut peer, 102, json!(true), Value::Null).await;
        let result = client
            .drain_for_quota_rotation(&mut conn, decision())
            .await
            .unwrap();
        assert!(matches!(
            result,
            SessionEndReason::QuotaRotation { target: 1, .. }
        ));
        let stats = client.stats.lock().await;
        assert_eq!((stats.shares_accepted, stats.shares_rejected), (1, 1));
        assert_eq!(client.quota_scheduler.as_ref().unwrap().accepted(0), 1);
        assert_eq!(client.quota_scheduler.as_ref().unwrap().accepted(1), 0);
    }

    #[tokio::test]
    async fn quota_drain_absolute_deadline_survives_oldest_ack_and_unrelated_traffic() {
        let (mut client, _shares, _jobs, _statuses) = fixture(8);
        pending(
            &mut client,
            101,
            Instant::now() - Duration::from_millis(950),
        );
        pending(&mut client, 102, Instant::now());
        let (mut conn, mut peer) = connection();
        reply(&mut peer, 101, json!(true), Value::Null).await;
        let talker = tokio::spawn(async move {
            loop {
                if peer
                    .write_all(b"{\"id\":9999,\"result\":true,\"error\":null}\n")
                    .await
                    .is_err()
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_millis(500),
            client.drain_for_quota_rotation(&mut conn, decision()),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(SessionError::SubmitResponseTimeout)));
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(client.stats.lock().await.shares_accepted, 1);
        assert_eq!(client.pending_submits.len(), 1);
        assert_eq!(
            client.clear_orphaned_pending_submits("quota drain timeout"),
            1
        );
        assert_eq!(client.unresolved_share_count(), 1);
        assert_eq!(client.current_pool_index, 0);
        drop(conn);
        talker.await.unwrap();
    }

    #[tokio::test]
    async fn quota_drain_auth_revoke_retains_other_unanswered_metadata() {
        let (mut client, _shares, _jobs, _statuses) = fixture(8);
        pending(&mut client, 101, Instant::now());
        pending(&mut client, 102, Instant::now());
        let (mut conn, mut peer) = connection();
        reply(
            &mut peer,
            101,
            Value::Null,
            json!([24, "unauthorized", null]),
        )
        .await;
        let result = client
            .drain_for_quota_rotation(&mut conn, decision())
            .await
            .unwrap();
        assert!(matches!(result, SessionEndReason::Clean));
        assert_eq!(client.stats.lock().await.shares_rejected, 1);
        assert_eq!(client.pending_submits.len(), 1);
        assert_eq!(
            client.clear_orphaned_pending_submits("quota auth revoke"),
            1
        );
        assert_eq!(client.unresolved_share_count(), 1);
        assert_eq!(client.current_pool_index, 0);
    }

    #[tokio::test]
    async fn quota_drain_connection_loss_keeps_unanswered_as_unresolved() {
        let (mut client, _shares, _jobs, _statuses) = fixture(8);
        pending(&mut client, 101, Instant::now());
        let (mut conn, peer) = connection();
        drop(peer);
        assert!(matches!(
            client.drain_for_quota_rotation(&mut conn, decision()).await,
            Err(SessionError::Disconnected)
        ));
        assert_eq!(client.clear_orphaned_pending_submits("quota EOF"), 1);
        assert_eq!(client.unresolved_share_count(), 1);
        assert_eq!(client.stats.lock().await.shares_accepted, 0);
    }

    #[tokio::test]
    async fn quota_drain_closed_producer_wins_over_full_dispatcher_and_buffered_shares() {
        let (mut client, shares, _jobs, _statuses) = fixture(1);
        client
            .job_tx
            .try_send(JobTemplate::flush_only(1.0))
            .unwrap();
        pending(&mut client, 101, Instant::now());
        shares.send(old_share(1)).await.unwrap();
        let (mut conn, mut peer) = connection();
        let closer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            reply(&mut peer, 101, json!(true), Value::Null).await;
            drop(shares);
            let mut bytes = Vec::new();
            peer.read_to_end(&mut bytes).await.unwrap();
        });
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            client.drain_for_quota_rotation(&mut conn, decision()),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(result, SessionEndReason::CleanStop));
        assert!(
            !client.last_stale_jobs_flushed_on_switch,
            "undelivered pause is not a successful flush"
        );
        assert_eq!(client.stats.lock().await.shares_accepted, 1);
        assert_eq!(client.current_pool_index, 0);
        closer.await.unwrap();
    }

    #[tokio::test]
    async fn quota_drain_failed_pause_cannot_reenter_unbounded_cleanup_flush() {
        let (mut client, shares, _jobs, _statuses) = fixture(1);
        client
            .job_tx
            .try_send(JobTemplate::flush_only(1.0))
            .unwrap();
        pending(
            &mut client,
            101,
            Instant::now() - Duration::from_millis(970),
        );
        let (mut conn, _peer) = connection();
        assert!(matches!(
            client.drain_for_quota_rotation(&mut conn, decision()).await,
            Err(SessionError::DispatcherUnavailable)
        ));
        let deadline = client.quota_rotation_flush_deadline;
        assert_eq!(tokio::time::timeout(
            Duration::from_millis(100),
            client.flush_dispatcher_for_pool_switch(false, None),
        ).await.unwrap(), Err(V1RunEnd::DeadlineElapsed));
        assert!(!shares.is_closed());
        assert_eq!(client.quota_rotation_flush_deadline, deadline);
        assert!(!client.last_stale_jobs_flushed_on_switch);
        assert_eq!(client.pending_submits.len(), 1);
    }

    #[tokio::test]
    async fn quota_drain_cancel_before_verdict_preserves_metadata_for_same_route_resume() {
        let (mut client, _shares, _jobs, _statuses) = fixture(8);
        pending(&mut client, 101, Instant::now());
        let (mut conn, mut peer) = connection();
        assert!(tokio::time::timeout(
            Duration::from_millis(10),
            client.drain_for_quota_rotation(&mut conn, decision())
        )
        .await
        .is_err());
        assert_eq!(client.pending_submits.len(), 1);
        assert_eq!(client.stats.lock().await.shares_accepted, 0);
        assert_eq!(client.current_pool_index, 0);
        reply(&mut peer, 101, json!(true), Value::Null).await;
        assert!(matches!(
            client
                .drain_for_quota_rotation(&mut conn, decision())
                .await
                .unwrap(),
            SessionEndReason::QuotaRotation { target: 1, .. }
        ));
        assert_eq!(client.quota_scheduler.as_ref().unwrap().accepted(0), 1);
    }

    #[tokio::test]
    async fn quota_drain_received_accept_finishes_credit_even_if_observability_crosses_deadline() {
        let (mut client, _shares, _jobs, _statuses) = fixture(8);
        pending(
            &mut client,
            101,
            Instant::now() - Duration::from_millis(950),
        );
        // Existing send_status completes bounded delivery without cancelling
        // verdict accounting after the pending record has already been removed.
        for _ in 0..64 {
            client
                .status_tx
                .try_send(StratumStatus::StateChanged(StratumState::Mining))
                .unwrap();
        }
        let (mut conn, mut peer) = connection();
        reply(&mut peer, 101, json!(true), Value::Null).await;
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            client.drain_for_quota_rotation(&mut conn, decision()),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(
            result,
            SessionEndReason::QuotaRotation { target: 1, .. }
        ));
        assert_eq!(client.stats.lock().await.shares_accepted, 1);
        assert_eq!(client.quota_scheduler.as_ref().unwrap().accepted(0), 1);
        assert!(client.pending_submits.is_empty());
    }

    #[tokio::test]
    async fn quota_drain_old_queued_generation_is_never_relabelled_on_next_pool() {
        let (mut client, shares, mut jobs, _statuses) = fixture(8);
        client.config.pool3 = None;
        client.config.pool2.as_mut().unwrap().worker = "next.worker".into();
        client.quota_scheduler =
            Some(QuotaScheduler::new(&[1, 1], Duration::ZERO, Duration::from_secs(120)).unwrap());
        pending(&mut client, 101, Instant::now());
        let (mut old_conn, mut old_peer) = connection();
        reply(&mut old_peer, 101, json!(true), Value::Null).await;
        assert!(matches!(
            client
                .drain_for_quota_rotation(&mut old_conn, decision())
                .await
                .unwrap(),
            SessionEndReason::QuotaRotation { target: 1, .. }
        ));
        client.current_pool_index = 1;
        shares.send(old_share(17)).await.unwrap();
        let (new_conn, peer) = connection();
        let received = Arc::new(tokio::sync::Notify::new());
        let peer_received = received.clone();
        let server = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(peer);
            let mut lines = tokio::io::BufReader::new(read).lines();
            let mut submits = Vec::new();
            while let Some(line) = lines.next_line().await.unwrap() {
                let message: Value = serde_json::from_str(&line).unwrap();
                let id = message["id"].clone();
                let result = match message["method"].as_str().unwrap_or_default() {
                    "mining.configure" => json!({"version-rolling":false}),
                    "mining.subscribe" => json!([[], "cafebabe", 4]),
                    "mining.authorize" => {
                        assert_eq!(message["params"][0], "next.worker");
                        json!(true)
                    }
                    "mining.submit" => {
                        submits.push(message.clone());
                        peer_received.notify_one();
                        json!(true)
                    }
                    _ => json!(true),
                };
                write
                    .write_all(
                        format!("{}\n", json!({"id":id,"result":result,"error":null})).as_bytes(),
                    )
                    .await
                    .unwrap();
                if message["method"] == "mining.authorize" {
                    let notify = notify_line_with_size("reused-job-id", "66112233", true, 8);
                    write.write_all(format!("{{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[1]}}\n{notify}\n").as_bytes()).await.unwrap();
                }
            }
            submits
        });
        let producer = tokio::spawn(async move {
            let job = loop {
                let job = jobs.recv().await.unwrap();
                if !job.job_id.is_empty() {
                    break job;
                }
            };
            assert_eq!(job.work_generation.session, 43);
            let mut stale = old_share(33);
            stale.job_id = job.job_id.clone();
            stale.ntime = format!("{:08x}", job.ntime);
            stale.version = job.version;
            stale.extranonce2 = "00000000".into();
            stale.pool_target_difficulty = job.pool_difficulty;
            shares.send(stale.clone()).await.unwrap();
            let mut valid = stale;
            valid.work_generation = job.work_generation;
            valid.nonce = "00000022".into();
            shares.send(valid).await.unwrap();
            received.notified().await;
            drop(shares);
        });
        let pool = client.get_pool_config(1);
        let outcome = tokio::time::timeout(
            Duration::from_secs(3),
            client.run_session(
                new_conn,
                &pool,
                SessionContext {
                    donation_phase_remaining: Duration::ZERO,
                    user_split_remaining: Duration::ZERO,
                    is_donation: false,
                    active_pool_index: 1,
                    sv2_retry_remaining: None,
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(outcome, SessionEndReason::CleanStop));
        producer.await.unwrap();
        let submits = server.await.unwrap();
        assert_eq!(
            submits.len(),
            1,
            "old-generation candidates never reach the next pool"
        );
        assert_eq!(submits[0]["params"][0], "next.worker");
        assert_eq!(submits[0]["params"][1], "reused-job-id");
        assert_eq!(submits[0]["params"][4], "00000022");
        assert_eq!(
            client
                .quota_scheduler
                .as_ref()
                .unwrap()
                .snapshot()
                .accepted_shares,
            vec![1, 1]
        );
        assert_eq!(client.stats.lock().await.shares_accepted, 2);
    }

    #[tokio::test]
    async fn quota_drain_empty_ledger_with_evicted_wire_history_must_fault() {
        let (mut client, _shares, _jobs, _statuses) = fixture(8);
        client.evicted_unanswered_at = Some(Instant::now() - Duration::from_millis(970));
        client.retired_unresolved = 2;
        let (mut conn, _peer) = connection();
        let outcome = tokio::time::timeout(
            Duration::from_millis(500),
            client.drain_for_quota_rotation(&mut conn, decision()),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, Err(SessionError::SubmitResponseTimeout)));
        assert_eq!(client.unresolved_share_count(), 2);
        assert_eq!(
            client.clear_orphaned_pending_submits("quota evicted-only timeout"),
            0
        );
        assert_eq!(client.unresolved_share_count(), 2);
        assert_eq!(client.current_pool_index, 0);
    }

    #[tokio::test]
    async fn quota_drain_answered_ledger_does_not_erase_evicted_absolute_deadline() {
        let (mut client, _shares, _jobs, _statuses) = fixture(8);
        client.evicted_unanswered_at = Some(Instant::now() - Duration::from_millis(970));
        client.retired_unresolved = 1;
        pending(&mut client, 101, Instant::now());
        let (mut conn, mut peer) = connection();
        reply(&mut peer, 101, json!(true), Value::Null).await;
        let outcome = tokio::time::timeout(
            Duration::from_millis(500),
            client.drain_for_quota_rotation(&mut conn, decision()),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, Err(SessionError::SubmitResponseTimeout)));
        assert!(client.pending_submits.is_empty());
        assert_eq!(client.stats.lock().await.shares_accepted, 1);
        assert_eq!(client.quota_scheduler.as_ref().unwrap().accepted(0), 1);
        assert_eq!(client.unresolved_share_count(), 1);
        assert_eq!(client.current_pool_index, 0);
    }
}
