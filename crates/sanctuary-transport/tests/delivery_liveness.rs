//! Delivery-liveness, burst-coalescing, nonblocking `drain`, persistent
//! `wait --stream`, and `model_only` core-to-shell seam equivalence tests.

mod common;
use common::*;
use sanctuary_core::{
    self as core, AccessMode, Fence, GuardCommand, InputState, MailboxState, SessionGuardState,
};
use sanctuary_transport::{DrainResult, WaitResult, WaitStreamEvent};
use sanctuary_wire::{
    Notice, Request, Response, WireAccessMode, WireFence, WireInputState, WireInteractiveBackend,
    WireInteractiveDelivery, WireMode, WireRecordState,
};
use std::time::{Duration, Instant};

async fn wait_for_waiters(cfg: &sanctuary_transport::HostConfig, n: i64) -> TestResult {
    wait_state(cfg, Duration::from_secs(10), |s| s.wait_subscribers >= n).await?;
    Ok(())
}

async fn rpc(cfg: &sanctuary_transport::HostConfig, op: &str) -> Result<sanctuary_wire::Response, Box<dyn std::error::Error>> {
    let st = status(cfg).await?.state;
    Ok(client(cfg)
        .request(&Request {
            op: op.to_owned(),
            execution: st.execution,
            epoch: st.epoch,
            ..Request::default()
        })
        .await?)
}

// Claim: two notices arriving 80ms apart coalesce into one WaitDelivery batch
// within the 300ms idle window (waking at deadline without a third arrival),
// while an `--interrupt` notice bypasses the burst timer immediately.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burst_coalescing_pairs_notices_and_interrupt_bypasses() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "burst-pair")?).await?;
    let c = client(&host.cfg);
    let waiter = tokio::spawn(async move { c.wait("burst-pair", Duration::from_secs(10)).await });
    wait_for_waiters(&host.cfg, 1).await?;

    let t0 = Instant::now();
    assert_eq!(enqueue(&host.cfg, "b1", "first receipt").await?.code, "ok");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(enqueue(&host.cfg, "b2", "paired wakehook").await?.code, "ok");

    match waiter.await?? {
        WaitResult::Delivered { delivery, state } => {
            let elapsed = t0.elapsed();
            assert_eq!(delivery.items.len(), 2, "expected both notices coalesced: {:?}", delivery.items);
            assert!(delivery.combined.contains("first receipt"));
            assert!(delivery.combined.contains("paired wakehook"));
            assert!(elapsed >= Duration::from_millis(320), "delivered too early ({elapsed:?})");
            assert!(state.pending_interactive.is_empty());
        }
        WaitResult::Timeout { .. } => return Err("expected coalesced delivery".into()),
    }

    // Positive control for `--interrupt`: bypasses the 300ms burst timer.
    let c2 = client(&host.cfg);
    let waiter2 = tokio::spawn(async move { c2.wait("burst-pair", Duration::from_secs(10)).await });
    wait_for_waiters(&host.cfg, 1).await?;
    let st = status(&host.cfg).await?.state;
    let t_int = Instant::now();
    let resp = client(&host.cfg)
        .request(&Request {
            op: "enqueue".into(),
            execution: st.execution,
            epoch: st.epoch,
            notice: Notice {
                id: "int-fast".into(),
                reference: "int-fast".into(),
                prompt: "urgent interrupt".into(),
                urgent: true,
                interrupt: true,
                ..Notice::default()
            },
            ..Request::default()
        })
        .await?;
    assert_eq!(resp.code, "ok");
    match waiter2.await?? {
        WaitResult::Delivered { delivery, .. } => {
            assert_eq!(delivery.items.len(), 1);
            assert!(delivery.items[0].interrupt);
            assert!(
                t_int.elapsed() < Duration::from_millis(250),
                "interrupt did not bypass burst window: {:?}",
                t_int.elapsed()
            );
        }
        WaitResult::Timeout { .. } => return Err("expected immediate interrupt delivery".into()),
    }

    stop(host).await?;
    Ok(())
}

// Claim: `drain` is strictly nonblocking (`Empty` when queue empty, immediate
// two-phase delivery when queued), and persistent `wait --stream` emits an
// explicit `armed` frame before backlog inspection and stays registered across
// multiple ACKs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nonblocking_drain_and_persistent_wait_stream_armed() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "drain-stream")?).await?;
    let c = client(&host.cfg);

    let stale = c
        .request(&Request {
            op: "drain".into(),
            execution: "drain-stream".into(),
            epoch: u64::MAX,
            ..Request::default()
        })
        .await?;
    assert_eq!(stale.code, "stale_session");
    for frame in [
        br#"{"op":"drain","execution":"drain-stream"}"#.as_slice(),
        br#"{"op":"drain","execution":"drain-stream","epoch":0}"#.as_slice(),
    ] {
        assert_eq!(c.raw_request(frame).await?.code, "empty");
    }

    // 1. Nonblocking drain on empty queue returns immediately.
    let t0 = Instant::now();
    match c.drain("drain-stream").await? {
        DrainResult::Empty { state } => {
            assert_eq!(state.execution, "drain-stream");
            assert!(t0.elapsed() < Duration::from_secs(1));
        }
        DrainResult::Delivered { .. } => return Err("expected empty drain".into()),
    }

    // 2. Open persistent wait_stream: receives `armed` immediately.
    let mut stream = c
        .wait_stream("drain-stream", Duration::from_secs(10))
        .await?;
    assert_eq!(stream.armed_state().execution, "drain-stream");
    wait_for_waiters(&host.cfg, 1).await?;

    // 3. Deliver batch 1, ACK, stay registered, deliver batch 2, ACK.
    assert_eq!(enqueue(&host.cfg, "s1", "stream batch one").await?.code, "ok");
    let Some(WaitStreamEvent::Batch { delivery: d1, .. }) = stream.next_event().await? else {
        return Err("expected first stream batch".into());
    };
    assert_eq!(d1.combined, "stream batch one");
    let after_ack1 = stream.ack(&d1.delivery_id).await?;
    assert!(after_ack1.pending_interactive.is_empty());
    assert!(after_ack1.wait_subscribers >= 1, "stream dropped registration after ACK");

    assert_eq!(enqueue(&host.cfg, "s2", "stream batch two").await?.code, "ok");
    let Some(WaitStreamEvent::Batch { delivery: d2, .. }) = stream.next_event().await? else {
        return Err("expected second stream batch".into());
    };
    assert_eq!(d2.combined, "stream batch two");
    let after_ack2 = stream.ack(&d2.delivery_id).await?;
    assert!(after_ack2.pending_interactive.is_empty());
    drop(stream);
    wait_state(&host.cfg, Duration::from_secs(5), |s| s.wait_subscribers == 0).await?;

    // 4. Pre-existing backlog queued while fence held: `armed` frame carries
    // compact state (no leaked backlog), unacked stream drop preserves the
    // item for replay, and `drain_begin` preserves on drop until ACKed.
    assert_eq!(rpc(&host.cfg, "hold").await?.code, "ok");
    let c_bg = client(&host.cfg);
    let waiter = tokio::spawn(async move { c_bg.wait("drain-stream", Duration::from_millis(200)).await });
    wait_for_waiters(&host.cfg, 1).await?;
    assert_eq!(enqueue(&host.cfg, "d1", "drain backlog item").await?.code, "ok");
    let _ = waiter.await?; // times out while fence held, leaving item queued
    // Compact `empty` response while fence held must not leak queued items.
    match c.drain_begin("drain-stream").await? {
        Err(st) => assert!(st.pending_interactive.is_empty()),
        Ok(_) => return Err("fence held should not claim drain".into()),
    }
    assert_eq!(rpc(&host.cfg, "release").await?.code, "ok");

    // Pre-existing backlog on wait_stream: `armed` arrives first (compact),
    // then batch arrives; dropping without ACK replays cleanly.
    let mut s_pre = c
        .wait_stream("drain-stream", Duration::from_secs(10))
        .await?;
    assert!(s_pre.armed_state().pending_interactive.is_empty());
    let Some(WaitStreamEvent::Batch { delivery: unacked, .. }) = s_pre.next_event().await? else {
        return Err("expected pre-existing backlog batch".into());
    };
    assert_eq!(unacked.combined, "drain backlog item");
    drop(s_pre); // Drop WITHOUT ACK!
    wait_state(&host.cfg, Duration::from_secs(5), |s| s.wait_subscribers == 0).await?;

    // Unacked two-phase `drain_begin` drop also preserves the item.
    match c.drain_begin("drain-stream").await? {
        Ok(offer) => {
            assert_eq!(offer.delivery().combined, "drain backlog item");
            drop(offer); // Drop WITHOUT ACK!
        }
        Err(_) => return Err("unacked stream item was lost".into()),
    }
    // Unacked two-phase `drain_begin` drop also preserves the item. Allow the
    // server's socket EOF handler to release the dropped drain claim before
    // asserting the unacked item is re-offered (avoids single-test scheduling race).
    let reclaim_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match c.drain_begin("drain-stream").await? {
            Ok(offer) => {
                assert_eq!(offer.delivery().combined, "drain backlog item");
                let state = offer.ack().await?;
                assert!(state.pending_interactive.is_empty());
                break;
            }
            Err(_) if Instant::now() < reclaim_deadline => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(_) => return Err("unacked drain offer was lost".into()),
        }
    }

    // 5. Orderly host shutdown sends an explicit terminal `"shutdown"` frame so
    // `wait --stream` exits cleanly (`Ok(None)`) rather than as a disconnect.
    let mut s_shutdown = c
        .wait_stream("drain-stream", Duration::from_secs(10))
        .await?;
    wait_for_waiters(&host.cfg, 1).await?;
    let stop_task = tokio::spawn(async move { stop(host).await.map_err(|e| e.to_string()) });
    let end_ev = s_shutdown.next_event().await?;
    assert!(
        end_ev.is_none(),
        "expected clean Ok(None) on orderly host shutdown, got {end_ev:?}"
    );
    stop_task.await?.map_err(std::io::Error::other)?;
    Ok(())
}

// Seam equivalence test (`model_only` proof binding): live Host guard RPCs
// (`hold`, `release`, `freeze`, `unfreeze`, `stop`) match
// `sanctuary_core::fence::apply_guard_command` field-for-field.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seam_apply_guard_command_matches_host_guard_ops() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "seam-guard")?).await?;
    let initial = status(&host.cfg).await?.state;
    let mut model = SessionGuardState {
        fence: initial.fence.unwrap_or_default().into(),
        pre_freeze_fence: initial.pre_freeze_fence.unwrap_or(WireFence::Open).into(),
        input_state: initial.input_state.unwrap_or_default().into(),
        access_mode: initial.access_mode.unwrap_or_default().into(),
        frozen: initial.frozen,
        stop_requested: initial.stop_requested,
        security_stopped: initial.security_stopped,
    };

    let check_eq = |s: &sanctuary_wire::State, g: SessionGuardState, step: &str| {
        assert_eq!(Fence::from(s.fence.unwrap_or_default()), g.fence, "{step}: fence");
        let wire_pre: Fence = s.pre_freeze_fence.unwrap_or(WireFence::Open).into();
        if g.frozen {
            assert_eq!(wire_pre, g.pre_freeze_fence, "{step}: pre_freeze_fence");
        }
        assert_eq!(InputState::from(s.input_state.unwrap_or_default()), g.input_state, "{step}: input_state");
        assert_eq!(s.frozen, g.frozen, "{step}: frozen");
        assert_eq!(s.stop_requested, g.stop_requested, "{step}: stop_requested");
        assert_eq!(s.security_stopped, g.security_stopped, "{step}: security_stopped");
        assert_eq!(AccessMode::from(s.access_mode.unwrap_or_default()), g.access_mode, "{step}: access");
    };

    // Hold -> Freeze -> Unfreeze (restores Held) -> Release (opens) -> Stop.
    model = core::apply_guard_command(model, GuardCommand::HoldFence)
        .map_err(|e| format!("{e:?}"))?;
    let r = rpc(&host.cfg, "hold").await?;
    assert_eq!(r.code, "ok");
    check_eq(&r.state, model, "hold");

    model = core::apply_guard_command(model, GuardCommand::Freeze)
        .map_err(|e| format!("{e:?}"))?;
    let r = rpc(&host.cfg, "freeze").await?;
    assert_eq!(r.code, "ok");
    check_eq(&r.state, model, "freeze");

    // Release while frozen must fail identically in core and host.
    assert!(core::apply_guard_command(model, GuardCommand::ReleaseFence).is_err());
    assert_eq!(rpc(&host.cfg, "release").await?.code, "session_frozen");

    model = core::apply_guard_command(model, GuardCommand::Unfreeze)
        .map_err(|e| format!("{e:?}"))?;
    let r = rpc(&host.cfg, "unfreeze").await?;
    assert_eq!(r.code, "ok");
    check_eq(&r.state, model, "unfreeze");
    assert_eq!(r.state.fence, Some(WireFence::Held));

    model = core::apply_guard_command(model, GuardCommand::ReleaseFence)
        .map_err(|e| format!("{e:?}"))?;
    let r = rpc(&host.cfg, "release").await?;
    assert_eq!(r.code, "ok");
    check_eq(&r.state, model, "release");
    assert_eq!(r.state.fence, Some(WireFence::Open));

    // RequestStop matches `stop` RPC and refuses subsequent delivery.
    model = core::apply_guard_command(model, GuardCommand::RequestStop)
        .map_err(|e| format!("{e:?}"))?;
    let r = rpc(&host.cfg, "stop").await?;
    assert_eq!(r.code, "ok");
    check_eq(&r.state, model, "stop");
    assert!(core::admit_delivery(model).is_err());

    let _ = host.handle.await;

    // Live Host security-stop seam: boot a security-stopped host and confirm
    // persisted guard fields and live `release` refusal match
    // `core::apply_guard_command(TriggerSecurityStop)` + `ReleaseFence`.
    let home_sec = tmp_home()?;
    let mut sec_cfg = cfg(home_sec.path(), "seam-sec")?;
    sec_cfg.input_state = Some(WireInputState::SecurityStop);
    let host_sec = start(sec_cfg).await?;
    let sec_model = core::apply_guard_command(
        SessionGuardState {
            fence: Fence::Open,
            pre_freeze_fence: Fence::Open,
            input_state: InputState::Idle,
            access_mode: AccessMode::Local,
            frozen: false,
            stop_requested: false,
            security_stopped: false,
        },
        GuardCommand::TriggerSecurityStop,
    )
    .map_err(|e| format!("{e:?}"))?;
    let sec_status = status(&host_sec.cfg).await?;
    assert_eq!(sec_status.code, "ok");
    check_eq(&sec_status.state, sec_model, "live-security-stop");
    assert!(core::apply_guard_command(sec_model, GuardCommand::ReleaseFence).is_err());
    assert_eq!(rpc(&host_sec.cfg, "release").await?.code, "security_stopped");
    stop(host_sec).await?;

    // Live Host locked-access seam: boot a `Locked` host, stop it, then
    // restart from the persisted locked state requesting wider modes (`Local`
    // and `Remote`) — the live host MUST refuse with `access_locked` matching
    // `core::apply_guard_command` AND retain `access_mode == "locked"` on disk.
    let home_lock = tmp_home()?;
    let mut lock_cfg = cfg(home_lock.path(), "seam-locked")?;
    lock_cfg.access_mode = WireAccessMode::Locked;
    let state_file = lock_cfg.state_dir.join("state.json");
    let host_lock = start(lock_cfg).await?;
    let lock_model = SessionGuardState {
        fence: Fence::Open,
        pre_freeze_fence: Fence::Open,
        input_state: InputState::Idle,
        access_mode: AccessMode::Locked,
        frozen: false,
        stop_requested: false,
        security_stopped: false,
    };
    let lock_status = status(&host_lock.cfg).await?;
    assert_eq!(lock_status.code, "ok");
    check_eq(&lock_status.state, lock_model, "live-locked-access");
    stop(host_lock).await?;

    for wider in [WireAccessMode::Local, WireAccessMode::Remote] {
        assert!(
            core::apply_guard_command(
                lock_model,
                GuardCommand::SetAccessMode {
                    requested: wider.into(),
                    global_max: AccessMode::Remote,
                }
            )
            .is_err()
        );
        let mut widen_cfg = cfg(home_lock.path(), "seam-locked")?;
        widen_cfg.access_mode = wider;
        let err = match sanctuary_transport::run_host(widen_cfg).await {
            Ok(()) => return Err(format!("live host allowed widening Locked -> {wider:?}").into()),
            Err(e) => e,
        };
        assert_eq!(
            err.code(),
            "locked_access_immutable",
            "expected locked_access_immutable refusal when widening Locked -> {wider:?}, got {err}"
        );
        let persisted: sanctuary_wire::State =
            serde_json::from_slice(&std::fs::read(&state_file)?)?;
        assert_eq!(
            persisted.access_mode,
            Some(WireAccessMode::Locked),
            "on-disk state.json lost Locked mode after rejected widening"
        );
    }
    Ok(())
}

/// Project the contiguous evictable prefix. A later Applied record cannot
/// compensate for an earlier gap or for a still-referenced input.
fn projected_mailbox(state: &sanctuary_wire::State) -> Res<MailboxState> {
    let pending = state.protocol.as_ref().map(|p| p.pending.as_slice()).unwrap_or_default();
    let mut prefix = 0;
    for record in state.records.iter() {
        if record.state != WireRecordState::Applied
            || pending.iter().any(|action| action.input_id == record.notice.id)
        {
            break;
        }
        prefix += 1;
    }
    Ok(MailboxState {
        sequence: state.sequence,
        record_count: u32::try_from(state.records.len())?,
        applied_count: prefix,
        max_records: u32::try_from(sanctuary_wire::MAX_RECORDS)?,
        notification_active: state.notification.is_some(),
    })
}

// Seam equivalence test (`model_only` proof binding): headless Host mailbox
// compaction evicts exactly 1 `Applied` record when full, matching
// `sanctuary_core::mailbox::compact_one_applied` + `enqueue_record`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seam_compact_one_applied_matches_host_mailbox_eviction() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "seam-mbx")?).await?;
    for i in 1..=32u32 {
        let r = enqueue(&host.cfg, &format!("m-{i}"), &format!("msg {i}")).await?;
        assert_eq!(r.code, "ok", "enqueue {i}");
    }
    let full = wait_state(&host.cfg, Duration::from_secs(10), |s| {
        s.records.len() == 32 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    let before = projected_mailbox(&full)?;
    let compacted = core::compact_one_applied(before).map_err(|e| format!("{e:?}"))?;
    assert_eq!(compacted.record_count, 31);
    assert_eq!(compacted.applied_count, 31);
    assert_eq!(compacted.sequence, before.sequence);

    let expected = core::enqueue_record(before).map_err(|e| format!("{e:?}"))?;
    assert_eq!(expected.evicted_applied, 1);

    let r33 = enqueue(&host.cfg, "m-33", "msg 33").await?;
    assert_eq!(r33.code, "ok");
    assert_eq!(r33.state.sequence, expected.assigned_sequence);
    assert_eq!(r33.state.records.len(), usize::try_from(expected.state.record_count)?);
    assert_eq!(r33.state.records.first().map(|r| r.sequence), Some(2));
    assert_eq!(r33.state.records.last().map(|r| r.sequence), Some(33));

    // Mixed-state & zero-evictable refusal seam check: hold fence on a fresh
    // host after 1 Applied record, fill remaining 31 slots with Queued records
    // (total 32 = 1 Applied + 31 Queued), verify enqueue #33 evicts ONLY the
    // 1 Applied record (preserving all 31 Queued), and enqueue #34 refuses
    // identically to `core::compact_one_applied` / `core::enqueue_record`!
    stop(host).await?;
    let home2 = tmp_home()?;
    let host2 = start(cfg(home2.path(), "seam-mbx-mixed")?).await?;
    assert_eq!(enqueue(&host2.cfg, "mx-1", "applied one").await?.code, "ok");
    wait_state(&host2.cfg, Duration::from_secs(10), |s| {
        s.records.len() == 1 && s.records[0].state == WireRecordState::Applied
    })
    .await?;
    assert_eq!(rpc(&host2.cfg, "hold").await?.code, "ok");
    for i in 2..=32u32 {
        assert_eq!(
            enqueue(&host2.cfg, &format!("mx-{i}"), &format!("queued {i}"))
                .await?
                .code,
            "ok"
        );
    }
    let mixed = status(&host2.cfg).await?.state;
    let mixed_before = projected_mailbox(&mixed)?;
    assert_eq!(mixed_before.applied_count, 1);
    let mixed_compacted =
        core::compact_one_applied(mixed_before).map_err(|e| format!("{e:?}"))?;
    assert_eq!(mixed_compacted.record_count, 31);
    assert_eq!(mixed_compacted.applied_count, 0);
    let mixed_enq = core::enqueue_record(mixed_before).map_err(|e| format!("{e:?}"))?;
    assert_eq!(mixed_enq.evicted_applied, 1);

    let r_mx33 = enqueue(&host2.cfg, "mx-33", "queued 33").await?;
    assert_eq!(r_mx33.code, "ok");
    assert_eq!(r_mx33.state.sequence, mixed_enq.assigned_sequence);
    assert_eq!(r_mx33.state.records.len(), 32);
    assert_eq!(r_mx33.state.records.first().map(|r| r.sequence), Some(2));
    assert!(
        r_mx33
            .state
            .records
            .iter()
            .all(|r| r.state == WireRecordState::Queued),
        "live Queued record was erroneously evicted"
    );

    // Now 0 Applied records remain: BOTH core and live host MUST refuse #34.
    let zero_evict = projected_mailbox(&r_mx33.state)?;
    assert_eq!(zero_evict.applied_count, 0);
    assert!(core::compact_one_applied(zero_evict).is_err());
    assert!(core::enqueue_record(zero_evict).is_err());
    let r_mx34 = enqueue(&host2.cfg, "mx-34", "overflow 34").await?;
    assert_ne!(r_mx34.code, "ok", "full queued mailbox must refuse compaction");

    let config = host2.cfg.clone();
    stop(host2).await?;

    // Restore successive checkpoints of out-of-order reconciliation with
    // delivery held. Record 3 settles first but remains referenced by a
    // pending action until the final checkpoint. Record 5 has no pending
    // reference, but queued record 4 keeps it outside the evictable prefix.
    use sanctuary_wire::{ProtocolState, WireAction};
    use sha2::{Digest, Sha256};
    let mut checkpoint = mixed;
    checkpoint.records[0].state = WireRecordState::Queued;
    checkpoint.records[2].state = WireRecordState::Applied;
    checkpoint.records[4].state = WireRecordState::Applied;
    let data = b"pending".to_vec();
    checkpoint.protocol = Some(ProtocolState {
        wire_sequence: 1,
        pending: vec![WireAction {
            sequence: 1,
            key: "pending-3".into(),
            input_id: checkpoint.records[2].notice.id.clone(),
            digest: hex::encode(Sha256::digest(&data)),
            data: data.into(),
            ..Default::default()
        }].into(),
        ..Default::default()
    });
    for expected_prefix in 0..=3u32 {
        match expected_prefix {
            1 => checkpoint.records[0].state = WireRecordState::Applied,
            2 => checkpoint.records[1].state = WireRecordState::Applied,
            3 => checkpoint.protocol.as_mut().ok_or("missing protocol")?.pending.make_mut().clear(),
            _ => {}
        }
        sanctuary_store::SessionStore::open(&config.state_dir)?.write(&checkpoint)?;
        let running = start(config.clone()).await?;
        let mut current = status(&running.cfg).await?.state;
        assert_eq!(current.records, checkpoint.records);
        assert_eq!(projected_mailbox(&current)?.applied_count, expected_prefix);
        for remaining in (0..=expected_prefix).rev() {
            let projection = projected_mailbox(&current)?;
            assert_eq!(projection.applied_count, remaining);
            let compacted = core::compact_one_applied(projection);
            let expected = core::enqueue_record(projection);
            let next = enqueue(&running.cfg, &format!("next-{remaining}"), "new").await?;
            if remaining == 0 {
                assert!(compacted.is_err() && expected.is_err());
                assert_eq!(next.code, "queue_capacity_exceeded");
                let unchanged = status(&running.cfg).await?.state;
                assert_eq!(unchanged.records, current.records);
                assert_eq!(unchanged.sequence, current.sequence);
                break;
            }
            let compacted = compacted.map_err(|e| format!("{e:?}"))?;
            let expected = expected.map_err(|e| format!("{e:?}"))?;
            assert_eq!(next.code, "ok");
            assert_eq!(next.state.sequence, expected.assigned_sequence);
            assert_eq!(next.state.protocol, current.protocol);
            assert_eq!(&next.state.records[..31], &current.records[1..]);
            assert_eq!(projected_mailbox(&next.state)?.applied_count, compacted.applied_count);
            current = next.state;
        }
        stop(running).await?;
    }
    Ok(())
}

#[tokio::test]
async fn drain_releases_rpc_permit_before_delayed_ack() -> TestResult {
    use sanctuary_wire::MAX_CONCURRENT_RPC;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let home = tmp_home()?;
    let mut c = cfg(home.path(), "drain-permits")?;
    c.mode = WireMode::Interactive;
    c.interactive_backend = WireInteractiveBackend::Native;
    c.interactive_delivery = WireInteractiveDelivery::WaitOnly;
    c.io_timeout = Duration::from_secs(4);
    c.cmd = Some("exec /bin/cat".into());
    let host = start(c).await?;
    assert_eq!(enqueue(&host.cfg, "d-1", "hold me").await?.code, "ok");

    // Hold a single in-flight unacked drain (claims the item) while saturating
    // the remaining `MAX_CONCURRENT_RPC - 1` (31) ordinary RPC permits with
    // simultaneous open silent connections blocked inside `read_frame`.
    let stream = UnixStream::connect(&host.cfg.host_socket).await?;
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let req = serde_json::to_vec(&Request {
        op: "drain".into(),
        execution: host.cfg.execution.clone(),
        ..Request::default()
    })?;
    w.write_all(&req).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await??;
    let offer: Response = serde_json::from_str(&line)?;
    assert_eq!(offer.code, "ok");
    let delivery_id = offer
        .wait_delivery
        .as_ref()
        .ok_or("expected drain offer")?
        .delivery_id
        .clone();

    let mut held_conns = Vec::with_capacity(MAX_CONCURRENT_RPC);
    for _ in 0..(MAX_CONCURRENT_RPC - 1) {
        let mut s = UnixStream::connect(&host.cfg.host_socket).await?;
        // Partial JSON line without `\n`: server accepts, acquires 1 RPC permit,
        // and holds it inside `ipc::read_frame` until closed or `io_timeout`.
        s.write_all(b"{").await?;
        s.flush().await?;
        held_conns.push(s);
    }
    // Give the accept loop a brief tick so all 31 silent clients hold permits.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // With 31 permits held + 1 delayed drain active, an additional ordinary
    // `status` RPC MUST complete immediately using the 32nd permit — proving
    // `serve_drain` released its ordinary RPC permit before awaiting ACK!
    let resp = tokio::time::timeout(Duration::from_secs(1), status(&host.cfg))
        .await
        .map_err(|_| std::io::Error::other("ordinary status blocked while 31 permits + drain active"))??;
    assert_eq!(resp.code, "ok");

    // Positive control: hold one more (32nd) ordinary permit simultaneously;
    // now all `MAX_CONCURRENT_RPC` slots are genuinely occupied, so an ordinary
    // `status` RPC MUST NOT complete within 250ms until a slot frees.
    let mut slot32 = UnixStream::connect(&host.cfg.host_socket).await?;
    slot32.write_all(b"{").await?;
    slot32.flush().await?;
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(250), status(&host.cfg))
            .await
            .is_err(),
        "expected status to block when all 32 RPC permits are held"
    );
    drop(slot32);
    drop(held_conns);

    // Complete the delayed ACK cleanly.
    let ack = serde_json::to_vec(&serde_json::json!({ "delivery_id": delivery_id }))?;
    w.write_all(&ack).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;
    line.clear();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await??;
    let acked: Response = serde_json::from_str(&line)?;
    assert_eq!(acked.code, "acked");

    stop(host).await?;
    Ok(())
}

#[tokio::test]
async fn shutdown_waits_for_inflight_drain_ack_before_closing_storage() -> TestResult {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let home = tmp_home()?;
    let mut c = cfg(home.path(), "drain-shutdown")?;
    c.mode = WireMode::Interactive;
    c.interactive_backend = WireInteractiveBackend::Native;
    c.interactive_delivery = WireInteractiveDelivery::WaitOnly;
    c.io_timeout = Duration::from_secs(3);
    c.cmd = Some("exec /bin/cat".into());
    let host = start(c).await?;
    assert_eq!(enqueue(&host.cfg, "ds-1", "settle before shutdown").await?.code, "ok");

    // Open a drain stream and claim the item without sending WaitAck yet.
    let stream = UnixStream::connect(&host.cfg.host_socket).await?;
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let req = serde_json::to_vec(&Request {
        op: "drain".into(),
        execution: host.cfg.execution.clone(),
        ..Request::default()
    })?;
    w.write_all(&req).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await??;
    let offer: Response = serde_json::from_str(&line)?;
    assert_eq!(offer.code, "ok");
    let delivery_id = offer
        .wait_delivery
        .as_ref()
        .ok_or("expected drain offer")?
        .delivery_id
        .clone();

    // Initiate orderly shutdown while drain ACK is still in flight.
    let stop_resp = call(&host.cfg, "stop", |_| {}).await?;
    assert_eq!(stop_resp.code, "ok");

    // Give the accept loop time to exit and enter shutdown wait; the daemon
    // task must STILL be alive waiting on `StreamTracker` for our drain ACK.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !host.handle.is_finished(),
        "daemon exited before active drain ACK settled"
    );

    // Send the WaitAck; the daemon must settle and persist it before exiting.
    let ack = serde_json::to_vec(&serde_json::json!({ "delivery_id": delivery_id }))?;
    w.write_all(&ack).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;
    line.clear();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await??;
    let acked: Response = serde_json::from_str(&line)?;
    assert_eq!(acked.code, "acked");
    assert!(acked.state.pending_interactive.is_empty());

    // Now the daemon finishes cleanly, and persisted storage reflects the ACK.
    let state_dir = host.cfg.state_dir.clone();
    tokio::time::timeout(Duration::from_secs(5), host.handle)
        .await
        .map_err(|_| std::io::Error::other("daemon did not exit after drain settled"))???;
    let persisted = sanctuary_store::SessionStore::open(&state_dir)?
        .read()?
        .ok_or("missing persisted state after shutdown")?;
    assert!(
        persisted.pending_interactive.is_empty(),
        "drain ACK was not persisted before storage teardown"
    );
    Ok(())
}

struct ChildGuard(Option<std::process::Child>);
impl ChildGuard {
    fn kill_and_wait(&mut self) -> std::io::Result<()> {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        Ok(())
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// `SPEC-005` (`AS-DELIV-005`) / `CONF-001` V5 / `DIR-318`:
/// Mixed normal (`wake-*`) + urgent + keyed escalation (`normal -> urgent` and
/// `normal -> interrupt`) + normal/urgent keyed stability + real `json-fixture`
/// runner delivery order & strictly increasing ACK sequences.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dir318_headless_urgent_preemption_keyed_escalation_and_runner_acks() -> TestResult {
    use sanctuary_wire::digest_notice_mode;

    let home = tmp_home()?;

    let c1 = cfg(home.path(), "hl-urgent-order")?;
    let h1 = start(c1.clone()).await?;
    // Deliver 1 baseline Applied record (`seq=1`) so runner `last_seq == 1`.
    assert_eq!(enqueue(&c1, "app-1", "baseline applied").await?.code, "ok");
    wait_state(&c1, Duration::from_secs(5), |s| {
        s.records.len() == 1 && s.records[0].state == WireRecordState::Applied
    })
    .await?;

    // Hold fence to build a mixed queued backlog:
    assert_eq!(call(&c1, "hold", |_| {}).await?.code, "ok");
    assert_eq!(enqueue(&c1, "wake-1", "wake notice 1").await?.code, "ok");
    assert_eq!(enqueue(&c1, "norm-2", "normal notice 2").await?.code, "ok");
    // Keyed normal records: `k-esc` (seq=4), `k-int-esc` (seq=5), and `k-stay` (seq=6).
    assert_eq!(
        call(&c1, "enqueue", |r| {
            r.notice = Notice {
                coalesce_key: "k-esc".into(),
                prompt: "keyed-initial-normal".into(),
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    let kint_init = call(&c1, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "k-int-esc".into(),
            prompt: "keyed-int-initial-normal".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(kint_init.code, "ok");
    assert_eq!(kint_init.state.records.len(), 5);
    assert_eq!(kint_init.state.records[4].notice.coalesce_key, "k-int-esc");
    assert_eq!(kint_init.state.records[4].sequence, 5);
    assert!(!kint_init.state.records[4].effective_urgent);
    assert!(!kint_init.state.records[4].effective_interrupt);
    assert_eq!(
        call(&c1, "enqueue", |r| {
            r.notice = Notice {
                coalesce_key: "k-stay".into(),
                prompt: "keyed-stay-1".into(),
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    // Non-keyed `--urgent` #1 (`u-1`) preempts ALL queued normals while leaving `app-1(1)` immutable.
    assert_eq!(
        call(&c1, "enqueue", |r| {
            r.notice = Notice {
                id: "u-1".into(),
                reference: "u-1".into(),
                prompt: "urgent 1".into(),
                urgent: true,
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    // Non-keyed `--interrupt` (`u-2`, implies urgent) stays FIFO after `u-1`, ahead of normals.
    assert_eq!(
        call(&c1, "enqueue", |r| {
            r.notice = Notice {
                id: "u-2".into(),
                reference: "u-2".into(),
                prompt: "interrupt 2".into(),
                interrupt: true,
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    // Normal keyed update to `k-stay` MUST remain in-place among normals (exact sequence preserved).
    let stay_resp = call(&c1, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "k-stay".into(),
            prompt: "keyed-stay-2".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(stay_resp.code, "ok");
    assert_eq!(stay_resp.state.sequence, 8);
    assert_eq!(stay_resp.state.records[7].notice.coalesce_key, "k-stay");
    assert_eq!(stay_resp.state.records[7].sequence, 8);
    assert_eq!(stay_resp.state.records[7].notice.coalesced_count, 1);
    assert_eq!(stay_resp.state.coalesced_total, 1);

    // Escalate `k-esc` (`normal -> urgent`): assert IMMEDIATELY on `esc_resp` BEFORE any subsequent
    // enqueue so replacement reordering cannot be masked by later insertions (`P2-2`)!
    let esc_resp = call(&c1, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "k-esc".into(),
            prompt: "keyed-escalated-urgent".into(),
            urgent: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(esc_resp.code, "ok");
    assert_eq!(esc_resp.state.sequence, 8);
    assert_eq!(esc_resp.state.coalesced_total, 2);
    assert_eq!(
        esc_resp
            .state
            .records
            .iter()
            .map(|r| (
                if r.notice.coalesce_key.is_empty() {
                    r.notice.id.as_str()
                } else {
                    r.notice.coalesce_key.as_str()
                },
                r.sequence
            ))
            .collect::<Vec<_>>(),
        vec![
            ("app-1", 1),
            ("u-1", 2),
            ("u-2", 3),
            ("k-esc", 4),
            ("wake-1", 5),
            ("norm-2", 6),
            ("k-int-esc", 7),
            ("k-stay", 8),
        ]
    );
    assert_eq!(esc_resp.state.records[3].notice.coalesced_count, 1);
    assert!(esc_resp.state.records[3].effective_urgent && esc_resp.state.records[3].notice.urgent);
    assert!(!esc_resp.state.records[3].effective_interrupt);
    assert_eq!(
        esc_resp.state.records[3].digest,
        digest_notice_mode(
            &esc_resp.state.notice_mode,
            &esc_resp.state.records[3].notice,
            &esc_resp.state.selection,
        )
    );

    // Subsequent normal update to already-urgent `k-esc` preserves OR-merged `effective_urgent`
    // and keeps its EXACT urgent slot (index 3, seq 4) without dropping back to normal!
    let post_esc = call(&c1, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "k-esc".into(),
            prompt: "keyed-escalated-v2".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(post_esc.code, "ok");
    assert_eq!(post_esc.state.sequence, 8);
    assert_eq!(post_esc.state.coalesced_total, 3);
    assert_eq!(post_esc.state.records[3].notice.coalesce_key, "k-esc");
    assert_eq!(post_esc.state.records[3].sequence, 4);
    assert_eq!(post_esc.state.records[3].notice.prompt, "keyed-escalated-v2");
    assert_eq!(post_esc.state.records[3].notice.coalesced_count, 2);
    assert!(post_esc.state.records[3].effective_urgent && !post_esc.state.records[3].notice.urgent);
    assert_eq!(
        post_esc.state.records[3].digest,
        digest_notice_mode(
            &post_esc.state.notice_mode,
            &post_esc.state.records[3].notice,
            &post_esc.state.selection,
        )
    );

    // Distinct `normal -> interrupt` keyed escalation on `k-int-esc` (`urgent: false, interrupt: true`):
    // assert IMMEDIATELY on `kint_esc_resp` that it jumped from seq=7 to seq=5 (index 4), with
    // exact digest, flags (`effective_urgent && effective_interrupt && !notice.urgent && notice.interrupt`),
    // and counters (`coalesced_count == 1`, `coalesced_total == 4`, `state.sequence == 8`)!
    let kint_esc_resp = call(&c1, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "k-int-esc".into(),
            prompt: "keyed-escalated-interrupt".into(),
            interrupt: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(kint_esc_resp.code, "ok");
    assert_eq!(kint_esc_resp.state.sequence, 8);
    assert_eq!(kint_esc_resp.state.coalesced_total, 4);
    assert_eq!(
        kint_esc_resp
            .state
            .records
            .iter()
            .map(|r| (
                if r.notice.coalesce_key.is_empty() {
                    r.notice.id.as_str()
                } else {
                    r.notice.coalesce_key.as_str()
                },
                r.sequence
            ))
            .collect::<Vec<_>>(),
        vec![
            ("app-1", 1),
            ("u-1", 2),
            ("u-2", 3),
            ("k-esc", 4),
            ("k-int-esc", 5),
            ("wake-1", 6),
            ("norm-2", 7),
            ("k-stay", 8),
        ]
    );
    let rec_int_esc = &kint_esc_resp.state.records[4];
    assert_eq!(rec_int_esc.notice.coalesce_key, "k-int-esc");
    assert_eq!(rec_int_esc.notice.prompt, "keyed-escalated-interrupt");
    assert_eq!(rec_int_esc.notice.coalesced_count, 1);
    assert!(rec_int_esc.effective_urgent && rec_int_esc.effective_interrupt);
    assert!(!rec_int_esc.notice.urgent && rec_int_esc.notice.interrupt);
    assert_eq!(
        rec_int_esc.digest,
        digest_notice_mode(
            &kint_esc_resp.state.notice_mode,
            &rec_int_esc.notice,
            &kint_esc_resp.state.selection,
        )
    );

    // Fresh keyed `--interrupt` (`k-int`) inserts FIFO right after `k-int-esc`, ahead of all normals.
    let kint_resp = call(&c1, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "k-int".into(),
            prompt: "keyed-interrupt-new".into(),
            interrupt: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(kint_resp.code, "ok");

    let recs = &kint_resp.state.records;
    assert_eq!(recs.len(), 9);
    assert_eq!(kint_resp.state.sequence, 9);
    let seqs: Vec<u64> = recs.iter().map(|r| r.sequence).collect();
    assert_eq!(seqs, vec![1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(recs[0].notice.id, "app-1");
    assert_eq!(recs[0].state, WireRecordState::Applied);
    assert_eq!(recs[1].notice.id, "u-1");
    assert_eq!(recs[2].notice.id, "u-2");
    assert_eq!(recs[3].notice.coalesce_key, "k-esc");
    assert_eq!(recs[3].notice.prompt, "keyed-escalated-v2");
    assert_eq!(recs[3].notice.coalesced_count, 2);
    assert!(recs[3].effective_urgent && !recs[3].notice.urgent);
    assert_eq!(recs[4].notice.coalesce_key, "k-int-esc");
    assert!(recs[4].effective_urgent && recs[4].effective_interrupt);
    assert_eq!(recs[5].notice.coalesce_key, "k-int");
    assert!(recs[5].effective_urgent && recs[5].effective_interrupt);
    assert_eq!(recs[6].notice.id, "wake-1");
    assert_eq!(recs[7].notice.id, "norm-2");
    assert_eq!(recs[8].notice.coalesce_key, "k-stay");
    assert_eq!(recs[8].notice.prompt, "keyed-stay-2");
    assert_eq!(recs[8].notice.coalesced_count, 1);
    assert_eq!(kint_resp.state.coalesced_total, 4);

    // Release fence -> real runner MUST apply all 8 remaining records in EXACT urgent-first order
    // (`u-1`, `u-2`, `k-esc`, `k-int-esc`, `k-int`, `wake-1`, `norm-2`, `k-stay`) with strictly
    // increasing runner sequences (`2..=9`) and `fence == Open`.
    assert_eq!(call(&c1, "release", |_| {}).await?.code, "ok");
    let settled1 = wait_state(&c1, Duration::from_secs(6), |s| {
        s.records.len() == 9 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    assert_eq!(settled1.fence, Some(WireFence::Open));
    assert_eq!(settled1.sequence, 9);

    // Inspect actual runner stdout order (`observe`) to prove real delivery order!
    let obs1 = call(&c1, "observe", |_| {}).await?;
    let out1 = obs1
        .runner
        .as_ref()
        .map(|r| String::from_utf8_lossy(&r.data).into_owned())
        .unwrap_or_default();
    let expected_ids: Vec<&str> = vec![
        "app-1",
        "u-1",
        "u-2",
        &settled1.records[3].notice.id,
        &settled1.records[4].notice.id,
        &settled1.records[5].notice.id,
        "wake-1",
        "norm-2",
        &settled1.records[8].notice.id,
    ];
    let mut prev_pos = 0usize;
    for id in &expected_ids {
        let needle = format!("\"id\":\"{id}\"");
        let pos = out1[prev_pos..]
            .find(&needle)
            .ok_or_else(|| format!("missing runner ack for {id} in output:\n{out1}"))?;
        prev_pos += pos + needle.len();
    }
    stop(h1).await?;
    Ok(())
}

/// `SPEC-005` (`AS-DELIV-005`) / `DIR-318`:
/// Frozen queue crash-restart recovery (with RAII child cleanup) plus unsorted
/// BASE-compatible frozen snapshot `[N1@1, U1@2]` startup normalization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dir318_headless_urgent_frozen_crash_and_base_unsorted_restart() -> TestResult {
    use sanctuary_store::SessionStore;
    use sanctuary_wire::{Record, State, digest_notice_mode};

    let home = tmp_home()?;

    // 2. Frozen queue + real crash-restart recovery: urgent enqueued while
    //    frozen stays at front across real host process SIGKILL + SessionStore
    //    reopen + restart reclaim, never delivers while frozen, and delivers
    //    urgent first immediately upon `unfreeze`.
    let c2 = cfg(home.path(), "hl-frozen-restart")?;
    let fx2 = write_fixture(
        home.path(),
        &serde_json::json!({"execution": "hl-frozen-restart", "home": home.path()}),
    )?;
    let mut child2 = ChildGuard(Some(
        std::process::Command::new(fixture_bin())
            .arg("host")
            .arg(&fx2)
            .spawn()?,
    ));
    wait_ready(&c2, Duration::from_secs(10)).await?;
    assert_eq!(call(&c2, "freeze", |r| r.reason = "maint".into()).await?.code, "ok");
    assert_eq!(enqueue(&c2, "wake-frz-1", "normal frozen 1").await?.code, "ok");
    assert_eq!(enqueue(&c2, "norm-frz-2", "normal frozen 2").await?.code, "ok");
    assert_eq!(
        call(&c2, "enqueue", |r| {
            r.notice = Notice {
                id: "urg-frz".into(),
                reference: "urg-frz".into(),
                prompt: "urgent while frozen".into(),
                urgent: true,
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    let frz_st = status(&c2).await?.state;
    assert!(frz_st.frozen);
    assert!(frz_st.records.iter().all(|r| r.state == WireRecordState::Queued));
    assert_eq!(
        frz_st.records.iter().map(|r| (r.notice.id.as_str(), r.sequence)).collect::<Vec<_>>(),
        vec![("urg-frz", 1), ("wake-frz-1", 2), ("norm-frz-2", 3)]
    );
    child2.kill_and_wait()?;

    // Reopen durable `state.json` directly via `SessionStore::read()` (`validate_state` check!).
    let reopened2 = SessionStore::open(&c2.state_dir)?
        .read()?
        .ok_or("missing persisted state after frozen crash")?;
    assert!(reopened2.frozen);
    assert!(!reopened2.stop_requested);
    assert_eq!(
        reopened2.records.iter().map(|r| (r.notice.id.as_str(), r.sequence)).collect::<Vec<_>>(),
        vec![("urg-frz", 1), ("wake-frz-1", 2), ("norm-frz-2", 3)]
    );

    // Restart host (reclaiming stale socket): still frozen, still urgent-first;
    // `unfreeze` delivers `urg-frz` FIRST with strictly increasing runner sequences!
    let h2b = start(c2.clone()).await?;
    let st2b = status(&c2).await?.state;
    assert!(st2b.frozen && !st2b.stop_requested);
    assert_eq!(call(&c2, "unfreeze", |_| {}).await?.code, "ok");
    let settled2 = wait_state(&c2, Duration::from_secs(5), |s| {
        s.records.len() == 3 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    assert_eq!(settled2.fence, Some(WireFence::Open));
    let obs2 = call(&c2, "observe", |_| {}).await?;
    let out2 = obs2
        .runner
        .as_ref()
        .map(|r| String::from_utf8_lossy(&r.data).into_owned())
        .unwrap_or_default();
    let p_urg = out2.find("\"id\":\"urg-frz\"").ok_or("missing urg-frz ack")?;
    let p_w1 = out2.find("\"id\":\"wake-frz-1\"").ok_or("missing wake-frz-1 ack")?;
    let p_n2 = out2.find("\"id\":\"norm-frz-2\"").ok_or("missing norm-frz-2 ack")?;
    assert!(p_urg < p_w1 && p_w1 < p_n2, "wrong post-unfreeze order:\n{out2}");
    stop(h2b).await?;

    // -------------------------------------------------------------------------
    // 2b. Unsorted BASE-compatible frozen snapshot `[N1@1, U1@2]` (`P1-1`):
    //     Startup reconciliation MUST normalize eligible queued slots to
    //     `[U1@1, N1@2]` even before any urgent enqueue; enqueuing normal `N2`
    //     and unfreezing MUST deliver `U1` first (`U1`, `N1`, `N2`).
    // -------------------------------------------------------------------------
    let c2c = cfg(home.path(), "hl-base-unsorted")?;
    let mk_base = |id: &str, seq: u64, urgent: bool| {
        let notice = Notice {
            id: id.into(),
            reference: id.into(),
            prompt: id.into(),
            urgent,
            ..Notice::default()
        };
        let digest = digest_notice_mode("", &notice, &c2c.selection);
        Record {
            notice,
            digest,
            sequence: seq,
            state: WireRecordState::Queued,
            ..Record::default()
        }
    };
    {
        let st = SessionStore::open(&c2c.state_dir)?;
        st.write(&State {
            version: 1,
            execution: c2c.execution.clone(),
            adapter: c2c.adapter.clone(),
            selection: c2c.selection.clone(),
            epoch: 1,
            sequence: 2,
            fence: Some(WireFence::Held),
            pre_freeze_fence: Some(WireFence::Open),
            frozen: true,
            input_state: Some(WireInputState::Idle),
            access_mode: Some(WireAccessMode::Local),
            mode: Some(WireMode::Headless),
            records: vec![mk_base("base-n1", 1, false), mk_base("base-u1", 2, true)].into(),
            ..State::default()
        })?;
    }
    let h2c = start(c2c.clone()).await?;
    let st2c = status(&c2c).await?.state;
    assert!(st2c.frozen);
    assert_eq!(
        st2c.records
            .iter()
            .map(|r| (r.notice.id.as_str(), r.sequence))
            .collect::<Vec<_>>(),
        vec![("base-u1", 1), ("base-n1", 2)],
        "startup reconciliation must normalize unsorted BASE-compatible queued suffix"
    );
    assert_eq!(enqueue(&c2c, "base-n2", "normal after restart").await?.code, "ok");
    assert_eq!(call(&c2c, "unfreeze", |_| {}).await?.code, "ok");
    let settled2c = wait_state(&c2c, Duration::from_secs(5), |s| {
        s.records.len() == 3 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    assert_eq!(settled2c.fence, Some(WireFence::Open));
    let obs2c = call(&c2c, "observe", |_| {}).await?;
    let out2c = obs2c
        .runner
        .as_ref()
        .map(|r| String::from_utf8_lossy(&r.data).into_owned())
        .unwrap_or_default();
    let p_bu1 = out2c.find("\"id\":\"base-u1\"").ok_or("missing base-u1 ack")?;
    let p_bn1 = out2c.find("\"id\":\"base-n1\"").ok_or("missing base-n1 ack")?;
    let p_bn2 = out2c.find("\"id\":\"base-n2\"").ok_or("missing base-n2 ack")?;
    assert!(p_bu1 < p_bn1 && p_bn1 < p_bn2, "wrong BASE-restart delivery order:\n{out2c}");
    stop(h2c).await?;
    Ok(())
}

/// `SPEC-005` (`AS-DELIV-005`) / `DIR-318`:
/// Restart recovery with immutable `Unknown` in-flight record + delayed runner
/// ACK reconciling BOTH `fence = Open` and `input_state = Idle` into real
/// urgent-first delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dir318_headless_unknown_recovery_delayed_ack_and_delivery() -> TestResult {
    use sanctuary_store::SessionStore;
    use sanctuary_wire::{GoSlice, Record, RunnerPlan, State, digest_notice_mode};

    let home = tmp_home()?;

    let mut c3 = cfg(home.path(), "hl-unknown-recovery")?;
    let ack_gate3 = home.path().join("ack-unk-2.gate");
    let trace3 = home.path().join("trace-unk-recovery.log");
    let script3 = format!(
        r#"gate="{gate}"; trace="{trace}"
while [ ! -f "$gate" ]; do /bin/sleep 0.05; done
printf '{{"kind":"applied","notice":{{"id":"unk-2"}}}}\n'
while IFS= read -r line; do
  rest=${{line#*\"id\":\"}}
  [ "$rest" = "$line" ] && continue
  id=${{rest%%\"*}}
  [ -z "$id" ] && continue
  printf '%s\n' "$id" >> "$trace"
  printf '{{"kind":"applied","notice":{{"id":"%s"}}}}\n' "$id"
done
"#,
        gate = ack_gate3.display(),
        trace = trace3.display()
    );
    c3.plan = Some(RunnerPlan {
        binary: "/bin/sh".into(),
        args: GoSlice::from(vec!["-c".into(), script3]),
        cwd: home.path().to_string_lossy().into_owned(),
        env: GoSlice::from(vec!["PATH=/usr/bin:/bin".into()]),
    });
    let mk_stored = |id: &str, seq: u64, state: WireRecordState| {
        let notice = Notice {
            id: id.into(),
            reference: id.into(),
            prompt: id.into(),
            ..Notice::default()
        };
        let digest = digest_notice_mode("", &notice, &c3.selection);
        Record {
            notice,
            digest,
            sequence: seq,
            state,
            ..Record::default()
        }
    };
    {
        if let Some(parent) = c3.state_dir.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let st = SessionStore::open(&c3.state_dir)?;
        st.write(&State {
            version: 1,
            execution: c3.execution.clone(),
            adapter: c3.adapter.clone(),
            selection: c3.selection.clone(),
            epoch: 2,
            sequence: 4,
            fence: Some(WireFence::Unknown),
            input_state: Some(WireInputState::Unknown),
            access_mode: Some(WireAccessMode::Local),
            mode: Some(WireMode::Headless),
            records: vec![
                mk_stored("a-1", 1, WireRecordState::Applied),
                mk_stored("unk-2", 2, WireRecordState::Unknown),
                mk_stored("q-n1", 3, WireRecordState::Queued),
                mk_stored("q-n2", 4, WireRecordState::Queued),
            ]
            .into(),
            ..State::default()
        })?;
    }
    let h3 = start(c3.clone()).await?;
    let st3_boot = status(&c3).await?.state;
    assert_eq!(st3_boot.fence, Some(WireFence::Unknown));
    assert_eq!(st3_boot.input_state, Some(WireInputState::Unknown));
    let u3_resp = call(&c3, "enqueue", |r| {
        r.notice = Notice {
            id: "u-rec".into(),
            reference: "u-rec".into(),
            prompt: "urgent during unknown fence".into(),
            urgent: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(u3_resp.code, "ok");
    let got3: Vec<(&str, u64, WireRecordState)> = u3_resp
        .state
        .records
        .iter()
        .map(|r| (r.notice.id.as_str(), r.sequence, r.state))
        .collect();
    assert_eq!(
        got3,
        vec![
            ("a-1", 1, WireRecordState::Applied),
            ("unk-2", 2, WireRecordState::Unknown),
            ("u-rec", 3, WireRecordState::Queued),
            ("q-n1", 4, WireRecordState::Queued),
            ("q-n2", 5, WireRecordState::Queued),
        ]
    );
    let raw3 = std::fs::read(c3.state_dir.join("state.json"))?;
    let persisted3: State = serde_json::from_slice(&raw3)?;
    sanctuary_store::validate_state(&persisted3)?;
    assert_eq!(persisted3.records[1].notice.id, "unk-2");
    assert_eq!(persisted3.records[1].sequence, 2);
    assert_eq!(persisted3.records[2].notice.id, "u-rec");
    assert_eq!(persisted3.records[2].sequence, 3);

    // Emit the delayed `unk-2` ACK from the live runner -> `apply_reconciled_records` MUST
    // reopen `fence = Open`, reconcile `input_state = Idle`, and deliver `u-rec`, `q-n1`, `q-n2`!
    std::fs::write(&ack_gate3, b"go")?;
    let settled3 = wait_state(&c3, Duration::from_secs(6), |s| {
        s.records.len() == 5 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    assert_eq!(settled3.fence, Some(WireFence::Open));
    assert_eq!(settled3.input_state, Some(WireInputState::Idle));
    let trace3_lines: Vec<String> = std::fs::read_to_string(&trace3)?
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(trace3_lines, vec!["u-rec", "q-n1", "q-n2"]);
    stop(h3).await?;
    let reopened3 = SessionStore::open(&c3.state_dir)?
        .read()?
        .ok_or("missing persisted reconciled state")?;
    assert_eq!(reopened3.fence, Some(WireFence::Open));
    assert_eq!(reopened3.input_state, Some(WireInputState::Idle));
    assert!(reopened3.records.iter().all(|r| r.state == WireRecordState::Applied));
    Ok(())
}

/// `SPEC-005` (`AS-DELIV-005`) / `DIR-318`:
/// `MAX_RECORDS = 32` compaction + interleaved suppressed obsolete goal/reminder
/// records (`Applied`, `suppressed: true`) remaining immutable across urgent
/// preemption and real runner ACKs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dir318_headless_max_records_suppressed_compaction() -> TestResult {
    use sanctuary_wire::{GoSlice, GoalControl, GoalStep};

    let home = tmp_home()?;

    let c4 = cfg(home.path(), "hl-compact-suppressed")?;
    let h4 = start(c4.clone()).await?;
    // First apply 2 records (`seq=1, 2`), then hold fence.
    for i in 1..=2 {
        assert_eq!(enqueue(&c4, &format!("seed-{i}"), "seed").await?.code, "ok");
    }
    wait_state(&c4, Duration::from_secs(5), |s| {
        s.records.len() == 2 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    assert_eq!(call(&c4, "hold", |_| {}).await?.code, "ok");
    // Queue `wake-a` (`seq=3`), fire an event-triggered reminder (`seq=4`), then remove the
    // reminder (marking `seq=4` `Applied` + `suppressed=true` WITHOUT writing to runner!),
    // fill records up to `MAX_RECORDS` (`32`), then enqueue urgent #33 -> evicts `seed-1(1)`
    // while keeping `seed-2(2)` and suppressed reminder record at `seq=4` IMMUTABLE!
    assert_eq!(enqueue(&c4, "wake-a", "wake a").await?.code, "ok");
    assert_eq!(
        call(&c4, "reminder.add", |r| {
            r.reminder = Some(sanctuary_wire::Reminder {
                id: "rem-sup".into(),
                prompt: "temp reminder".into(),
                trigger_event: "goal_step".into(),
                enabled: true,
                once: false,
                ..Default::default()
            });
        })
        .await?
        .code,
        "ok"
    );
    assert_eq!(
        call(&c4, "goal.set", |r| {
            r.goal = Some(GoalControl {
                objective: "temp goal".into(),
                steps: GoSlice::from(vec![
                    GoalStep {
                        objective: "s1".into(),
                        check_cmd: "true".into(),
                        ..GoalStep::default()
                    },
                    GoalStep {
                        objective: "s2".into(),
                        check_cmd: "false".into(),
                        ..GoalStep::default()
                    },
                ]),
                grace_ms: 60_000,
                max_nudges: 1,
                ..GoalControl::default()
            });
        })
        .await?
        .code,
        "ok"
    );
    assert_eq!(call(&c4, "goal.advance", |_| {}).await?.code, "ok");
    let after_rem = wait_state(&c4, Duration::from_secs(5), |s| {
        s.records
            .iter()
            .any(|r| r.internal_origin.as_ref().is_some_and(|o| o.kind == "reminder"))
    })
    .await?;
    let sup_goal = after_rem
        .records
        .iter()
        .find(|r| r.internal_origin.as_ref().is_some_and(|o| o.kind == "goal_step"))
        .map(|r| (r.notice.id.clone(), r.sequence))
        .ok_or("expected queued goal step notice")?;
    let sup_rem = after_rem
        .records
        .iter()
        .find(|r| r.internal_origin.as_ref().is_some_and(|o| o.kind == "reminder"))
        .map(|r| (r.notice.id.clone(), r.sequence))
        .ok_or("expected queued reminder notice")?;
    assert_eq!((sup_goal.1, sup_rem.1), (4, 5));
    assert_eq!(
        call(&c4, "reminder.remove", |r| r.reminder_id = "rem-sup".into())
            .await?
            .code,
        "ok"
    );
    assert_eq!(call(&c4, "goal.clear", |_| {}).await?.code, "ok");
    let after_clear = status(&c4).await?.state;
    assert!(
        after_clear.records.iter().any(|r| {
            r.notice.id == sup_goal.0
                && r.sequence == 4
                && r.state == WireRecordState::Applied
                && r.suppressed
        }) && after_clear.records.iter().any(|r| {
            r.notice.id == sup_rem.0
                && r.sequence == 5
                && r.state == WireRecordState::Applied
                && r.suppressed
        }),
        "goal.clear + reminder.remove must mark seq=4,5 Applied+suppressed"
    );
    // Fill remaining 27 normal queued slots (`seq=6..=32`) to reach `MAX_RECORDS = 32`.
    for i in 6..=32 {
        assert_eq!(enqueue(&c4, &format!("fill-{i}"), "fill").await?.code, "ok");
    }
    assert_eq!(status(&c4).await?.state.records.len(), 32);

    // Enqueue urgent #33 -> MUST evict `seed-1(1)` via `core::enqueue_record`, place `urg-33` at
    // `seq=3` (ahead of `wake-a` and `fill-6..=32`), keep `seed-2(2)` and suppressed `seq=4,5` IMMUTABLE!
    let r33 = call(&c4, "enqueue", |r| {
        r.notice = Notice {
            id: "urg-33".into(),
            reference: "urg-33".into(),
            prompt: "urgent at compaction".into(),
            urgent: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(r33.code, "ok");
    assert_eq!(r33.state.records.len(), 32);
    assert_eq!(r33.state.sequence, 33);
    assert_eq!(r33.state.records[0].notice.id, "seed-2");
    assert_eq!(r33.state.records[0].sequence, 2);
    assert_eq!(r33.state.records[1].notice.id, "urg-33");
    assert_eq!(r33.state.records[1].sequence, 3);
    assert_eq!(r33.state.records[2].notice.id, sup_goal.0);
    assert_eq!(r33.state.records[2].sequence, 4);
    assert!(r33.state.records[2].suppressed);
    assert_eq!(r33.state.records[3].notice.id, sup_rem.0);
    assert_eq!(r33.state.records[3].sequence, 5);
    assert!(r33.state.records[3].suppressed);
    assert_eq!(r33.state.records[4].notice.id, "wake-a");
    assert_eq!(r33.state.records[4].sequence, 6);
    assert_eq!(r33.state.records[31].notice.id, "fill-32");
    assert_eq!(r33.state.records[31].sequence, 33);

    // Release fence -> runner writes `seq=3 (urg-33)`, skips suppressed `seq=4,5`, then writes
    // `seq=6 (wake-a)..=33 (fill-32)` with ZERO `write_refused` and `fence == Open`!
    assert_eq!(call(&c4, "release", |_| {}).await?.code, "ok");
    let settled4 = wait_state(&c4, Duration::from_secs(10), |s| {
        s.records.len() == 32 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    assert_eq!(settled4.fence, Some(WireFence::Open));
    let obs4 = call(&c4, "observe", |_| {}).await?;
    let out4 = obs4
        .runner
        .as_ref()
        .map(|r| String::from_utf8_lossy(&r.data).into_owned())
        .unwrap_or_default();
    let p_u33 = out4.find("\"id\":\"urg-33\"").ok_or("missing urg-33 ack")?;
    let p_wa = out4.find("\"id\":\"wake-a\"").ok_or("missing wake-a ack")?;
    let p_f32 = out4.find("\"id\":\"fill-32\"").ok_or("missing fill-32 ack")?;
    assert!(p_u33 < p_wa && p_wa < p_f32, "wrong post-compaction order:\n{out4}");
    assert!(
        !out4.contains(&format!("\"id\":\"{}\"", sup_goal.0))
            && !out4.contains(&format!("\"id\":\"{}\"", sup_rem.0)),
        "suppressed goal/reminder notices must never be written to runner"
    );
    stop(h4).await?;
    Ok(())
}

/// `SPEC-005` (`AS-DELIV-005`) / `DIR-318`:
/// Concurrent delayed runner ACK + prefix eviction (`MAX_RECORDS = 32`) shifting
/// the in-flight `Unknown` record's index (`1 -> 0`) + urgent insertion, proving
/// ID-specific settlement and subsequent monotonic urgent-first writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dir318_headless_concurrent_delayed_ack_compaction() -> TestResult {
    use sanctuary_wire::{GoSlice, RunnerPlan};

    let home = tmp_home()?;

    let mut c5 = cfg(home.path(), "hl-delayed-ack-compact")?;
    c5.io_timeout = Duration::from_secs(4);
    let gate5 = home.path().join("delayed-ack-5.gate");
    let trace5 = home.path().join("trace-5.log");
    let script5 = format!(
        r#"gate="{gate}"; trace="{trace}"
while IFS= read -r line; do
  rest=${{line#*\"id\":\"}}
  [ "$rest" = "$line" ] && continue
  id=${{rest%%\"*}}
  [ -z "$id" ] && continue
  printf '%s\n' "$id" >> "$trace"
  if [ "$id" = "in-flight-2" ]; then
    while [ ! -f "$gate" ]; do /bin/sleep 0.05; done
  fi
  printf '{{"kind":"applied","notice":{{"id":"%s"}}}}\n' "$id"
done
"#,
        gate = gate5.display(),
        trace = trace5.display()
    );
    c5.plan = Some(RunnerPlan {
        binary: "/bin/sh".into(),
        args: GoSlice::from(vec!["-c".into(), script5]),
        cwd: home.path().to_string_lossy().into_owned(),
        env: GoSlice::from(vec!["PATH=/usr/bin:/bin".into()]),
    });
    let h5 = start(c5.clone()).await?;
    assert_eq!(enqueue(&c5, "app-1", "applied seed").await?.code, "ok");
    wait_state(&c5, Duration::from_secs(5), |s| {
        s.records.len() == 1 && s.records[0].state == WireRecordState::Applied
    })
    .await?;
    // Enqueue `in-flight-2` and wait until `deliver_one` commits it `Unknown` (awaiting `gate5`).
    assert_eq!(enqueue(&c5, "in-flight-2", "delayed ack").await?.code, "ok");
    wait_state(&c5, Duration::from_secs(5), |s| {
        s.records.len() == 2
            && s.records[1].notice.id == "in-flight-2"
            && s.records[1].state == WireRecordState::Unknown
    })
    .await?;
    // While `in-flight-2` is STILL `Unknown` inside `drive_runner`, fill to `MAX_RECORDS = 32`
    // and enqueue urgent `urg-33` -> MUST evict `app-1(1)` (shifting `in-flight-2` to index 0!)
    // and place `urg-33` at index 1 / `seq=3`.
    for i in 3..=32 {
        assert_eq!(enqueue(&c5, &format!("q-{i}"), "backlog").await?.code, "ok");
    }
    let u5 = call(&c5, "enqueue", |r| {
        r.notice = Notice {
            id: "urg-33".into(),
            reference: "urg-33".into(),
            prompt: "urgent during delayed ack".into(),
            urgent: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(u5.code, "ok");
    assert_eq!(u5.state.records.len(), 32);
    assert_eq!(u5.state.sequence, 33);
    assert_eq!(u5.state.records[0].notice.id, "in-flight-2");
    assert_eq!(u5.state.records[0].sequence, 2);
    assert_eq!(u5.state.records[0].state, WireRecordState::Unknown);
    assert_eq!(u5.state.records[1].notice.id, "urg-33");
    assert_eq!(u5.state.records[1].sequence, 3);
    assert_eq!(u5.state.records[1].state, WireRecordState::Queued);
    assert_eq!(u5.state.records[2].notice.id, "q-3");
    assert_eq!(u5.state.records[2].sequence, 4);
    assert_eq!(u5.state.records[31].notice.id, "q-32");
    assert_eq!(u5.state.records[31].sequence, 33);

    // Release delayed ACK -> `deliver_one` settles `in-flight-2` by ID at index 0, then delivers
    // `urg-33(3)`, `q-3(4)`..`q-32(33)` in exact monotonic urgent-first order!
    std::fs::write(&gate5, b"go")?;
    let settled5 = wait_state(&c5, Duration::from_secs(10), |s| {
        s.records.len() == 32 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    assert_eq!(settled5.fence, Some(WireFence::Open));
    let trace5_lines: Vec<String> = std::fs::read_to_string(&trace5)?
        .lines()
        .map(str::to_owned)
        .collect();
    let mut expected5 = vec!["app-1".to_owned(), "in-flight-2".to_owned(), "urg-33".to_owned()];
    for i in 3..=32 {
        expected5.push(format!("q-{i}"));
    }
    assert_eq!(trace5_lines, expected5);
    stop(h5).await?;
    Ok(())
}

/// `SPEC-005` (`AS-DELIV-005`) / `DIR-318`:
/// Headless `--interrupt` delivery ownership on an external runner:
/// (a) idle runner `--interrupt` NEVER sends SIGINT to the interrupt notice's own child;
/// (b) busy runner `--interrupt` sends SIGINT ONLY to the previous turn's child and
/// delivers the interrupt notice ahead of queued normal backlog.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dir318_headless_interrupt_preempt_delivery_ownership() -> TestResult {
    use sanctuary_wire::{GoSlice, RunnerPlan};

    let home = tmp_home()?;

    let mut c6 = cfg(home.path(), "hl-interrupt-owner")?;
    let log6 = home.path().join("interrupt-owner.log");
    let ready6 = home.path().join("work-old.ready");
    let script6 = format!(
        r#"log="{log}"; ready="{ready}"
while IFS= read -r line; do
  rest=${{line#*\"id\":\"}}
  [ "$rest" = "$line" ] && continue
  id=${{rest%%\"*}}
  [ -z "$id" ] && continue
  printf '{{"kind":"applied","notice":{{"id":"%s"}}}}\n' "$id"
  if [ "$id" = "work-old" ]; then
    /bin/sh -c 'echo "STARTED:$1" >> "$2"; echo "$$" > "$3.tmp" && mv "$3.tmp" "$3"; exec /bin/sleep 10' _ "$id" "$log" "$ready"
  else
    /bin/sh -c 'echo "STARTED:$1" >> "$2"; exec /bin/sleep 0.25' _ "$id" "$log"
  fi
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "SIGINT:$id:$rc" >> "$log"
  else
    echo "DONE:$id" >> "$log"
  fi
done
"#,
        log = log6.display(),
        ready = ready6.display()
    );
    c6.plan = Some(RunnerPlan {
        binary: "/bin/sh".into(),
        args: GoSlice::from(vec!["-c".into(), script6]),
        cwd: home.path().to_string_lossy().into_owned(),
        env: GoSlice::from(vec!["PATH=/usr/bin:/bin".into()]),
    });
    let h6 = start(c6.clone()).await?;
    let wait_log_contains = |path: std::path::PathBuf, needle: &'static str, timeout: Duration| async move {
        let deadline = Instant::now() + timeout;
        loop {
            let content = std::fs::read_to_string(&path).unwrap_or_default();
            if content.contains(needle) {
                return Ok::<String, Box<dyn std::error::Error>>(content);
            }
            if Instant::now() > deadline {
                return Err(format!("timed out waiting for `{needle}` in log:\n{content}").into());
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    };

    // Part (a): two consecutive `--interrupt` notices on an idle external runner.
    for id in ["int-idle-1", "int-idle-2"] {
        assert_eq!(
            call(&c6, "enqueue", |r| {
                r.notice = Notice {
                    id: id.into(),
                    reference: id.into(),
                    prompt: "idle interrupt".into(),
                    interrupt: true,
                    ..Notice::default()
                };
            })
            .await?
            .code,
            "ok"
        );
        let done_marker: &'static str = if id == "int-idle-1" {
            "DONE:int-idle-1"
        } else {
            "DONE:int-idle-2"
        };
        let log_now = wait_log_contains(log6.clone(), done_marker, Duration::from_secs(6)).await?;
        assert!(
            !log_now.contains(&format!("SIGINT:{id}:")),
            "idle interrupt notice must NEVER SIGINT its own child:\n{log_now}"
        );
    }

    // Part (b): busy external runner executing `work-old` with normal backlog `norm-behind`,
    // preempted by `int-preempt`.
    assert_eq!(enqueue(&c6, "work-old", "long running old turn").await?.code, "ok");
    let ready_deadline = Instant::now() + Duration::from_secs(6);
    while !ready6.exists() {
        if Instant::now() > ready_deadline {
            return Err("timed out waiting for work-old descendant child".into());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(enqueue(&c6, "norm-behind", "queued normal behind old").await?.code, "ok");
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mid6 = status(&c6).await?.state;
    assert!(
        mid6.records
            .iter()
            .any(|r| r.notice.id == "norm-behind" && r.state == WireRecordState::Queued),
        "norm-behind should remain queued while work-old descendant is active"
    );
    let preempt_t0 = Instant::now();
    assert_eq!(
        call(&c6, "enqueue", |r| {
            r.notice = Notice {
                id: "int-preempt".into(),
                reference: "int-preempt".into(),
                prompt: "interrupt busy turn".into(),
                interrupt: true,
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    let final_log6 = wait_log_contains(log6.clone(), "DONE:norm-behind", Duration::from_secs(8)).await?;
    assert!(
        preempt_t0.elapsed() < Duration::from_secs(6),
        "work-old should have been interrupted immediately rather than sleeping 10s (elapsed={:?}):\n{final_log6}",
        preempt_t0.elapsed()
    );
    assert!(
        final_log6.contains("SIGINT:work-old:"),
        "work-old descendant must receive SIGINT:\n{final_log6}"
    );
    assert!(
        !final_log6.contains("SIGINT:int-preempt:") && !final_log6.contains("SIGINT:norm-behind:"),
        "interrupt must NEVER hit int-preempt's or norm-behind's own child:\n{final_log6}"
    );
    let p_sig_old = final_log6.find("SIGINT:work-old:").ok_or("missing SIGINT:work-old")?;
    let p_start_int = final_log6.find("STARTED:int-preempt").ok_or("missing STARTED:int-preempt")?;
    let p_done_int = final_log6.find("DONE:int-preempt").ok_or("missing DONE:int-preempt")?;
    let p_start_norm = final_log6.find("STARTED:norm-behind").ok_or("missing STARTED:norm-behind")?;
    assert!(
        p_sig_old < p_start_int && p_start_int < p_done_int && p_done_int < p_start_norm,
        "wrong preemption timeline:\n{final_log6}"
    );
    stop(h6).await?;
    Ok(())
}

/// `SPEC-005` (`AS-DELIV-005`) / `DIR-318` Gate-2 R2 (`P1-2` + `P1-3`):
/// (a) Restoring a held, unsorted BASE-compatible journal `[N1@1, U1@2]` through
///     native interactive startup and switching to headless normalizes the
///     eligible queued suffix atomically (`[U1@1, N1@2]`) and delivers `U1` first;
/// (b) Switching `headless -> native -> headless` republishes the actual
///     reclaimed headless runner PID & instance (never retaining the stale
///     interactive child PID in `state.runner_pid`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dir318_headless_mode_switch_normalizes_unsorted_journal_and_republishes_runner_identity()
-> TestResult {
    use sanctuary_store::SessionStore;
    use sanctuary_wire::{GoSlice, Record, RunnerPlan, State, digest_notice_mode};

    let home = tmp_home()?;

    // Part (a): Held unsorted BASE journal restored in native interactive mode ->
    // `switch_mode` to headless MUST normalize `[N1@1, U1@2]` -> `[U1@1, N1@2]` atomically!
    let mut c_ms = cfg(home.path(), "hl-mode-switch-norm")?;
    c_ms.mode = WireMode::Interactive;
    c_ms.interactive_backend = WireInteractiveBackend::Native;
    c_ms.cmd = Some("/bin/sleep 30".into());
    if let Some(parent) = c_ms.state_dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mk_unsorted = |id: &str, key: &str, seq: u64, urgent: bool| {
        let notice = Notice {
            id: id.into(),
            reference: if key.is_empty() { id.into() } else { String::new() },
            prompt: id.into(),
            coalesce_key: key.into(),
            urgent,
            ..Notice::default()
        };
        let digest = digest_notice_mode("", &notice, &c_ms.selection);
        Record {
            notice,
            digest,
            sequence: seq,
            state: WireRecordState::Queued,
            effective_urgent: urgent && !key.is_empty(),
            ..Record::default()
        }
    };
    {
        let st = SessionStore::open(&c_ms.state_dir)?;
        st.write(&State {
            version: 1,
            execution: c_ms.execution.clone(),
            adapter: c_ms.adapter.clone(),
            selection: c_ms.selection.clone(),
            epoch: 1,
            sequence: 2,
            fence: Some(WireFence::Held),
            input_state: Some(WireInputState::Idle),
            access_mode: Some(WireAccessMode::Local),
            mode: Some(WireMode::Interactive),
            interactive_backend: Some(WireInteractiveBackend::Native),
            records: vec![
                mk_unsorted("ms-n1", "", 1, false),
                mk_unsorted("ms-u1", "k-ms", 2, true),
            ]
            .into(),
            ..State::default()
        })?;
    }
    let h_ms = start(c_ms.clone()).await?;
    let sw = call(&c_ms, "switch_mode", |r| {
        r.mode = "headless".into();
    })
    .await?;
    assert_eq!(sw.code, "ok");
    assert_eq!(
        sw.state
            .records
            .iter()
            .map(|r| (
                if r.notice.coalesce_key.is_empty() {
                    r.notice.id.as_str()
                } else {
                    r.notice.coalesce_key.as_str()
                },
                r.sequence
            ))
            .collect::<Vec<_>>(),
        vec![("k-ms", 1), ("ms-n1", 2)],
        "entering headless via switch_mode must normalize eligible queued suffix atomically"
    );
    // Unchanged-priority urgent replacement on `k-ms` now preserves exact `seq=1`!
    let rep = call(&c_ms, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "k-ms".into(),
            prompt: "ms-u1-v2".into(),
            urgent: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(rep.code, "ok");
    assert_eq!(rep.state.records[0].notice.coalesce_key, "k-ms");
    assert_eq!(rep.state.records[0].sequence, 1);
    let k_ms_id = rep.state.records[0].notice.id.clone();
    assert_eq!(call(&c_ms, "release", |_| {}).await?.code, "ok");
    wait_state(&c_ms, Duration::from_secs(5), |s| {
        s.records.len() == 2 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    let obs_ms = call(&c_ms, "observe", |_| {}).await?;
    let out_ms = obs_ms
        .runner
        .as_ref()
        .map(|r| String::from_utf8_lossy(&r.data).into_owned())
        .unwrap_or_default();
    let p_u = out_ms
        .find(&format!("\"id\":\"{k_ms_id}\""))
        .ok_or("missing k-ms ack")?;
    let p_n = out_ms
        .find("\"id\":\"ms-n1\"")
        .ok_or("missing ms-n1 ack")?;
    assert!(p_u < p_n, "wrong mode-switch delivery order:\n{out_ms}");
    stop(h_ms).await?;

    // Part (b): `headless -> native -> headless` MUST republish actual headless
    // runner PID & instance on reclaim (never retaining the interactive child PID!).
    let mut c_id = cfg(home.path(), "hl-reclaim-runner-id")?;
    c_id.cmd = Some("/bin/sleep 30".into());
    c_id.plan = Some(RunnerPlan {
        binary: "/bin/sh".into(),
        args: GoSlice::from(vec![
            "-c".into(),
            "while IFS= read -r line; do rest=${line#*\\\"id\\\":\\\"}; [ \"$rest\" = \"$line\" ] && continue; id=${rest%%\\\"*}; printf '{\"kind\":\"applied\",\"notice\":{\"id\":\"%s\"}}\\n' \"$id\"; done".into(),
        ]),
        cwd: home.path().to_string_lossy().into_owned(),
        env: GoSlice::from(vec!["PATH=/usr/bin:/bin".into()]),
    });
    let h_id = start(c_id.clone()).await?;
    let st_hl1 = status(&c_id).await?.state;
    let orig_runner_pid = st_hl1.runner_pid;
    let orig_runner_inst = st_hl1.runner_instance.clone();
    assert!(orig_runner_pid > 1 && !orig_runner_inst.is_empty());

    assert_eq!(
        call(&c_id, "switch_mode", |r| {
            r.mode = "interactive".into();
            r.interactive_backend = "native".into();
        })
        .await?
        .code,
        "ok"
    );
    let st_nat = status(&c_id).await?.state;
    assert_ne!(
        st_nat.runner_pid, orig_runner_pid,
        "native interactive mode should publish its own PTY child PID"
    );

    assert_eq!(
        call(&c_id, "switch_mode", |r| {
            r.mode = "headless".into();
        })
        .await?
        .code,
        "ok"
    );
    let st_hl2 = status(&c_id).await?.state;
    assert_eq!(
        st_hl2.runner_pid, orig_runner_pid,
        "switching back to headless must republish reclaimed headless runner PID (not stale native PID)"
    );
    assert_eq!(st_hl2.runner_instance, orig_runner_inst);
    stop(h_id).await?;
    Ok(())
}

/// `SPEC-005` / `DIR-318` Gate-2 R2 (`P1-4`):
/// Buffered delayed runner ACK evidence for an `Unknown` record MUST NOT be
/// consumed/discarded when `release` is called while frozen (or when `freeze`
/// runs while the ACK is buffered); after `unfreeze`, the preserved ACK
/// reconciles `Unknown -> Applied`, reopens `fence = Open` + `input_state = Idle`,
/// and delivers remaining queued notices in urgent-first order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dir318_headless_delayed_ack_preserved_across_frozen_release_and_unfreeze() -> TestResult {
    use sanctuary_store::SessionStore;
    use sanctuary_wire::{GoSlice, Record, RunnerPlan, State, digest_notice_mode};

    let home = tmp_home()?;
    let mut c = cfg(home.path(), "hl-frozen-ack-preserve")?;
    let ack_emitted = home.path().join("ack-emitted.flag");
    let trace = home.path().join("frozen-ack-trace.log");
    let script = format!(
        r#"emitted="{emitted}"; trace="{trace}"
printf '{{"kind":"applied","notice":{{"id":"unk-frz-2"}}}}\n'
: > "$emitted"
while IFS= read -r line; do
  rest=${{line#*\"id\":\"}}
  [ "$rest" = "$line" ] && continue
  id=${{rest%%\"*}}
  [ -z "$id" ] && continue
  printf '%s\n' "$id" >> "$trace"
  printf '{{"kind":"applied","notice":{{"id":"%s"}}}}\n' "$id"
done
"#,
        emitted = ack_emitted.display(),
        trace = trace.display()
    );
    c.plan = Some(RunnerPlan {
        binary: "/bin/sh".into(),
        args: GoSlice::from(vec!["-c".into(), script]),
        cwd: home.path().to_string_lossy().into_owned(),
        env: GoSlice::from(vec!["PATH=/usr/bin:/bin".into()]),
    });
    if let Some(parent) = c.state_dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mk = |id: &str, seq: u64, state: WireRecordState, urgent: bool| {
        let notice = Notice {
            id: id.into(),
            reference: id.into(),
            prompt: id.into(),
            urgent,
            ..Notice::default()
        };
        let digest = digest_notice_mode("", &notice, &c.selection);
        Record {
            notice,
            digest,
            sequence: seq,
            state,
            ..Record::default()
        }
    };
    // Seed a legacy frozen snapshot with `fence = Unknown` + `pre_freeze_fence = Unknown`
    // + `input_state = Unknown` so calling `release` while frozen directly enters
    // `op_fence`'s `fence == Unknown` branch (`host.rs:10991`)!
    {
        let st = SessionStore::open(&c.state_dir)?;
        st.write(&State {
            version: 1,
            execution: c.execution.clone(),
            adapter: c.adapter.clone(),
            selection: c.selection.clone(),
            epoch: 2,
            sequence: 4,
            fence: Some(WireFence::Unknown),
            pre_freeze_fence: Some(WireFence::Unknown),
            frozen: true,
            input_state: Some(WireInputState::Unknown),
            access_mode: Some(WireAccessMode::Local),
            mode: Some(WireMode::Headless),
            records: vec![
                mk("a-1", 1, WireRecordState::Applied, false),
                mk("unk-frz-2", 2, WireRecordState::Unknown, false),
                mk("q-n1", 3, WireRecordState::Queued, false),
                mk("q-u2", 4, WireRecordState::Queued, true),
            ]
            .into(),
            ..State::default()
        })?;
    }
    let h = start(c.clone()).await?;
    let flag_deadline = Instant::now() + Duration::from_secs(5);
    while !ack_emitted.exists() {
        if Instant::now() > flag_deadline {
            return Err("runner never emitted buffered delayed ACK".into());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    // Let ticker poll while frozen AND explicitly issue `release` while frozen:
    // MUST refuse `session_frozen` WITHOUT consuming the buffered ACK from the runner!
    tokio::time::sleep(Duration::from_millis(200)).await;
    let rel_frozen = call(&c, "release", |_| {}).await?;
    assert_eq!(rel_frozen.code, "session_frozen");
    let st_frozen = status(&c).await?.state;
    assert!(st_frozen.frozen);
    assert_eq!(st_frozen.records[1].state, WireRecordState::Unknown);
    assert_eq!(
        st_frozen.records[2].notice.id, "q-u2",
        "startup normalized q-u2 ahead of q-n1 even while frozen"
    );

    // Unfreeze -> preserved buffered ACK MUST immediately reconcile `unk-frz-2`,
    // reopen `fence = Open` + `input_state = Idle`, and deliver `q-u2` then `q-n1`!
    assert_eq!(call(&c, "unfreeze", |_| {}).await?.code, "ok");
    let settled = wait_state(&c, Duration::from_secs(6), |s| {
        s.records.len() == 4 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    assert_eq!(settled.fence, Some(WireFence::Open));
    assert_eq!(settled.input_state, Some(WireInputState::Idle));
    let trace_lines: Vec<String> = std::fs::read_to_string(&trace)?
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(trace_lines, vec!["q-u2", "q-n1"]);
    stop(h).await?;
    Ok(())
}

/// `DIR-318` Gate-2 R3 (`P1-1`, `P1-2`, `P1-3`, `P1-4`):
/// (a) `> 68 KiB` non-ACK output before delayed ACK drains proven non-ACK
///     prefixes across polls without livelock or stalling the producer (`P1-1`).
/// (b) `output_ended == true && at_tail == false` chunk boundary ending on
///     `applied\ta` inside `applied\tab\trest\n` MUST NOT falsely settle `"a"`,
///     while settling `"ab"` (`P1-2`).
/// (c) Runner closing stdout (`output_ended == true`, `blocked == true`) while
///     process stays alive (`exited == false`) promotes matched EOF ACK without
///     reopening the blocked runner (`P1-3`).
/// (d) Diagnostics emitted while an `Unknown` record has no matching ACK appear
///     immediately in `observe` without duplication (`P1-4`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dir318_r3_recovery_large_prefix_eof_tail_blocked_runner_and_diagnostics() -> TestResult {
    use sanctuary_store::SessionStore;
    use sanctuary_wire::{GoSlice, Record, RunnerPlan, State, digest_notice_mode};

    let home = tmp_home()?;
    let mk_rec = |adapter: &str, sel: &sanctuary_wire::Selection, id: &str, seq: u64, state: WireRecordState| {
        let _ = adapter;
        let notice = Notice {
            id: id.into(),
            reference: id.into(),
            prompt: id.into(),
            ..Notice::default()
        };
        let digest = digest_notice_mode("", &notice, sel);
        Record {
            notice,
            digest,
            sequence: seq,
            state,
            ..Record::default()
        }
    };

    // (a) `> 68 KiB` (~72 KiB) non-ACK output before ACK (`P1-1`).
    {
        let mut c = cfg(home.path(), "hl-r3-large-prefix")?;
        let trace = home.path().join("r3-large-trace.log");
        let script = format!(
            r#"trace="{trace}"
i=0
while [ "$i" -lt 1200 ]; do
  printf 'noise-line-%04d-0123456789abcdefghijklmnopqrstuvwxyz0123456789\n' "$i"
  i=$((i + 1))
done
printf '{{"kind":"applied","notice":{{"id":"unk-big-2"}}}}\n'
while IFS= read -r line; do
  rest=${{line#*\"id\":\"}}
  [ "$rest" = "$line" ] && continue
  id=${{rest%%\"*}}
  [ -z "$id" ] && continue
  printf '%s\n' "$id" >> "$trace"
  printf '{{"kind":"applied","notice":{{"id":"%s"}}}}\n' "$id"
done
"#,
            trace = trace.display()
        );
        c.plan = Some(RunnerPlan {
            binary: "/bin/sh".into(),
            args: GoSlice::from(vec!["-c".into(), script]),
            cwd: home.path().to_string_lossy().into_owned(),
            env: GoSlice::from(vec!["PATH=/usr/bin:/bin".into()]),
        });
        if let Some(parent) = c.state_dir.parent() {
            std::fs::create_dir_all(parent)?;
        }
        {
            let st = SessionStore::open(&c.state_dir)?;
            st.write(&State {
                version: 1,
                execution: c.execution.clone(),
                adapter: c.adapter.clone(),
                selection: c.selection.clone(),
                epoch: 2,
                sequence: 3,
                fence: Some(WireFence::Unknown),
                input_state: Some(WireInputState::Unknown),
                access_mode: Some(WireAccessMode::Local),
                mode: Some(WireMode::Headless),
                records: vec![
                    mk_rec(&c.adapter, &c.selection, "a-1", 1, WireRecordState::Applied),
                    mk_rec(&c.adapter, &c.selection, "unk-big-2", 2, WireRecordState::Unknown),
                    mk_rec(&c.adapter, &c.selection, "q-after", 3, WireRecordState::Queued),
                ]
                .into(),
                ..State::default()
            })?;
        }
        let h = start(c.clone()).await?;
        let settled = wait_state(&c, Duration::from_secs(10), |s| {
            s.records.len() == 3 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
        })
        .await?;
        assert_eq!(settled.fence, Some(WireFence::Open));
        assert_eq!(settled.input_state, Some(WireInputState::Idle));
        assert_eq!(std::fs::read_to_string(&trace)?.trim(), "q-after");
        stop(h).await?;
    }

    // (b) `output_ended == true && at_tail == false` boundary split on `applied\ta`
    //     inside `applied\tab\trest\n` MUST NOT falsely settle `"a"` (`P1-2`).
    {
        let mut c = cfg(home.path(), "hl-r3-eof-split")?;
        c.adapter = "line-fixture".into();
        // Pad exactly 4087 bytes (`63 * 64 + 55 = 4087`) so bytes `4087..4096`
        // (end of 4096-byte chunk 1) are literally `applied\ta`, while byte
        // `4096..` continues `b\trest\n`, then process exits (`output_ended=true`)!
        let script = r#"
i=0
while [ "$i" -lt 63 ]; do
  printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n'
  i=$((i + 1))
done
printf '0123456789abcdef0123456789abcdef0123456789abcdef012345\n'
printf 'applied\tab\trest\n'
exec >&-
/bin/sleep 10
"#;
        c.plan = Some(RunnerPlan {
            binary: "/bin/sh".into(),
            args: GoSlice::from(vec!["-c".into(), script.into()]),
            cwd: home.path().to_string_lossy().into_owned(),
            env: GoSlice::from(vec!["PATH=/usr/bin:/bin".into()]),
        });
        {
            let st = SessionStore::open(&c.state_dir)?;
            st.write(&State {
                version: 1,
                execution: c.execution.clone(),
                adapter: c.adapter.clone(),
                selection: c.selection.clone(),
                epoch: 2,
                sequence: 3,
                fence: Some(WireFence::Unknown),
                input_state: Some(WireInputState::Unknown),
                access_mode: Some(WireAccessMode::Local),
                mode: Some(WireMode::Headless),
                records: vec![
                    mk_rec(&c.adapter, &c.selection, "a-1", 1, WireRecordState::Applied),
                    mk_rec(&c.adapter, &c.selection, "a", 2, WireRecordState::Unknown),
                    mk_rec(&c.adapter, &c.selection, "ab", 3, WireRecordState::Unknown),
                ]
                .into(),
                ..State::default()
            })?;
        }
        let h = start(c.clone()).await?;
        let st_after = wait_state(&c, Duration::from_secs(6), |s| {
            s.records
                .iter()
                .any(|r| r.notice.id == "ab" && r.state == WireRecordState::Applied)
        })
        .await?;
        assert_eq!(
            st_after.records[1].state,
            WireRecordState::Unknown,
            "chunk-boundary split `applied\\ta` inside `applied\\tab` must NEVER settle `a`"
        );
        assert_eq!(st_after.fence, Some(WireFence::Unknown));
        stop(h).await?;
    }

    // (c) Closed stdout (`output_ended == true`, `blocked == true`) with live
    //     process (`exited == false`): promotes newline-terminated ACK without
    //     reopening the blocked runner (`P1-3`).
    {
        let mut c = cfg(home.path(), "hl-r3-eof-blocked")?;
        let script = r#"printf '{"kind":"applied","notice":{"id":"unk-eof-2"}}\n'; exec >&-; /bin/sleep 10"#;
        c.plan = Some(RunnerPlan {
            binary: "/bin/sh".into(),
            args: GoSlice::from(vec!["-c".into(), script.into()]),
            cwd: home.path().to_string_lossy().into_owned(),
            env: GoSlice::from(vec!["PATH=/usr/bin:/bin".into()]),
        });
        {
            let st = SessionStore::open(&c.state_dir)?;
            st.write(&State {
                version: 1,
                execution: c.execution.clone(),
                adapter: c.adapter.clone(),
                selection: c.selection.clone(),
                epoch: 2,
                sequence: 3,
                fence: Some(WireFence::Unknown),
                input_state: Some(WireInputState::Unknown),
                access_mode: Some(WireAccessMode::Local),
                mode: Some(WireMode::Headless),
                records: vec![
                    mk_rec(&c.adapter, &c.selection, "a-1", 1, WireRecordState::Applied),
                    mk_rec(&c.adapter, &c.selection, "unk-eof-2", 2, WireRecordState::Unknown),
                    mk_rec(&c.adapter, &c.selection, "q-blocked", 3, WireRecordState::Queued),
                ]
                .into(),
                ..State::default()
            })?;
        }
        let h = start(c.clone()).await?;
        let st_eof = wait_state(&c, Duration::from_secs(6), |s| {
            s.records
                .iter()
                .any(|r| r.notice.id == "unk-eof-2" && r.state == WireRecordState::Applied)
        })
        .await?;
        assert_eq!(
            st_eof.fence,
            Some(WireFence::Unknown),
            "stdout-closed blocked runner must NOT reopen fence even while process is alive"
        );
        assert_eq!(st_eof.records[2].state, WireRecordState::Queued);
        let rel = call(&c, "release", |_| {}).await?;
        assert_eq!(
            rel.code, "reconciliation_required",
            "release must refuse blocked stdout-closed runner"
        );
        stop(h).await?;
    }

    // (d) Diagnostics emitted while an `Unknown` record has no matching ACK
    //     MUST still surface immediately in `observe` without duplication (`P1-4`).
    {
        let mut c = cfg(home.path(), "hl-r3-diag-unknown")?;
        let script = r#"printf 'Error: diagnostic-while-unknown-42\n'; /bin/sleep 10"#;
        c.plan = Some(RunnerPlan {
            binary: "/bin/sh".into(),
            args: GoSlice::from(vec!["-c".into(), script.into()]),
            cwd: home.path().to_string_lossy().into_owned(),
            env: GoSlice::from(vec!["PATH=/usr/bin:/bin".into()]),
        });
        {
            let st = SessionStore::open(&c.state_dir)?;
            st.write(&State {
                version: 1,
                execution: c.execution.clone(),
                adapter: c.adapter.clone(),
                selection: c.selection.clone(),
                epoch: 2,
                sequence: 2,
                fence: Some(WireFence::Unknown),
                input_state: Some(WireInputState::Unknown),
                access_mode: Some(WireAccessMode::Local),
                mode: Some(WireMode::Headless),
                records: vec![
                    mk_rec(&c.adapter, &c.selection, "a-1", 1, WireRecordState::Applied),
                    mk_rec(&c.adapter, &c.selection, "unk-diag-2", 2, WireRecordState::Unknown),
                ]
                .into(),
                ..State::default()
            })?;
        }
        let h = start(c.clone()).await?;
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            let obs = call(&c, "observe", |_| {}).await?;
            let observed = obs
                .runner
                .as_ref()
                .map(|r| String::from_utf8_lossy(&r.data).into_owned())
                .unwrap_or_default();
            if observed.contains("Error: diagnostic-while-unknown-42") {
                break;
            }
            if Instant::now() > deadline {
                return Err(format!("missing diagnostic in observe while Unknown:\n{observed}").into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Let additional ticker polls run and verify ZERO duplicate diagnostic observation!
        tokio::time::sleep(Duration::from_millis(250)).await;
        let obs2 = call(&c, "observe", |_| {}).await?;
        let observed2 = obs2
            .runner
            .as_ref()
            .map(|r| String::from_utf8_lossy(&r.data).into_owned())
            .unwrap_or_default();
        assert_eq!(
            observed2.matches("Error: diagnostic-while-unknown-42").count(),
            1,
            "diagnostic must be observed exactly once:\n{observed2}"
        );
        assert_eq!(status(&c).await?.state.records[1].state, WireRecordState::Unknown);
        stop(h).await?;
    }

    Ok(())
}
