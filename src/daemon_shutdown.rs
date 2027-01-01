//! Graceful shutdown, rotated node-key persistence watcher, and boot retry loop for `keelscaled`.

use super::*;

pub(super) async fn shutdown_and_sync_keys(
    ctx: &Arc<DaemonCtx>,
    device: Device,
    timeout: Duration,
    active_control_url: Option<&str>,
) -> bool {
    let persist_rx = device.watch_persist_state();
    let clean = device.shutdown(Some(timeout)).await;
    let latest_keys = persist_rx.borrow().clone();
    sync_persist_state_if_changed(ctx, latest_keys, active_control_url).await;
    clean
}

pub(super) async fn stop_key_persist_watcher(
    cancel_tx: &watch::Sender<bool>,
    persist_ack: &keelscale_engine::PersistAckGuard,
    task: tokio::task::JoinHandle<()>,
) {
    let _ = cancel_tx.send(true);
    persist_ack.cancel();
    drop(task.await);
}

pub(super) fn spawn_key_persist_watcher(
    ctx: Arc<DaemonCtx>,
    mut persist_rx: keelscale_engine::PersistSyncedReceiver,
    mut cancel_rx: watch::Receiver<bool>,
    cross_server_committed: Arc<AtomicBool>,
    active_control_url: String,
) -> tokio::task::JoinHandle<()> {
    let mut shutdown_rx = ctx.shutdown_rx.clone();
    tokio::spawn(async move {
        while !*shutdown_rx.borrow() && !*cancel_rx.borrow() {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = cancel_rx.changed() => break,
                res = persist_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    let write_guard = Arc::clone(&ctx.state_write_lock).lock_owned().await;
                    if *cancel_rx.borrow() || *shutdown_rx.borrow() {
                        break;
                    }
                    // Read `(seq, next_keys)` atomically after acquiring `state_write_lock` so rapid
                    // rotation + confirmation updates coalesce into a single `fsync`, and commit
                    // in-memory `st.keys` + `ack_seq(seq)` ONLY after `save_state_atomic` succeeds
                    // (or call `nack_seq(seq)` immediately on failure so `/machine/register` is
                    // withheld without waiting for timeout).
                    let (seq, next_keys) = persist_rx.borrow_and_update();
                    if !cross_server_committed.load(Ordering::Acquire) {
                        persist_rx.nack_seq(seq);
                        tracing::warn!(
                            "withholding cross-server node-key rotation before initial session commit"
                        );
                        continue;
                    }
                    let candidate = {
                        let st = ctx
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if persist_keys_equal(&st.keys, &next_keys) {
                            None
                        } else {
                            let mut next = st.clone();
                            let has_anchor = next_keys.old_node_key.is_some()
                                || next_keys.old_node_private_key.is_some();
                            next.keys = next_keys.clone();
                            if !next.prefs.has_logged_in && has_anchor {
                                next.prefs.control_url = active_control_url.trim().to_string();
                            }
                            Some((next, has_anchor))
                        }
                    };
                    match candidate {
                        None => {
                            persist_rx.ack_seq(seq);
                        }
                        Some((st, sync_url)) => {
                            let state_path = state_file_path(&ctx.args.state_dir);
                            let ctx_for_write = Arc::clone(&ctx);
                            let next_keys_for_commit = next_keys.clone();
                            let url_for_commit =
                                (sync_url && !st.prefs.has_logged_in).then(|| st.prefs.control_url.clone());
                            let write_res = tokio::task::spawn_blocking(move || {
                                let _guard = write_guard;
                                let res = save_state_atomic(&state_path, &st);
                                if res.is_ok() {
                                    let mut guard = ctx_for_write
                                        .state
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    guard.keys = next_keys_for_commit;
                                    if !guard.prefs.has_logged_in
                                        && let Some(url) = url_for_commit
                                    {
                                        guard.prefs.control_url = url;
                                    }
                                    ctx_for_write.state.clear_poison();
                                    drop(guard);
                                }
                                res
                            })
                            .await;
                            match write_res {
                                Ok(Ok(())) => {
                                    persist_rx.ack_seq(seq);
                                    tracing::info!("persisted rotated node key state to disk");
                                }
                                Ok(Err(err)) => {
                                    persist_rx.nack_seq(seq);
                                    tracing::warn!(
                                        error = %err,
                                        "persisting rotated node key state failed"
                                    );
                                }
                                Err(err) => {
                                    persist_rx.nack_seq(seq);
                                    tracing::warn!(
                                        error = %err,
                                        "key persistence blocking task panicked"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

pub(super) async fn shutdown_device_without_dns_reconcile(
    ctx: &Arc<DaemonCtx>,
    preserve_standby: Option<&PersistedPrefs>,
) -> bool {
    let old = {
        let mut guard = ctx.device.write().await;
        let taken = guard.take();
        taken.map(|r| {
            let old_qh = r.device.query_handle();
            let snap = old_qh.acl_drops();
            let mut m = ctx
                .metrics_state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            m.live_handle = None;
            m.prior_acl_drops = m.prior_acl_drops.saturating_add(snap);
            (r, old_qh, snap)
        })
    };
    if let Some((running, old_qh, pre_drain_snap)) = old {
        stop_key_persist_watcher(
            &running.key_persist_cancel_tx,
            &running.persist_ack,
            running.key_persist_task,
        )
        .await;
        crate::daemon_exit_guard::configure_device_standby_on_shutdown(
            &running.device,
            &ctx.args,
            preserve_standby,
        );
        crate::daemon_exit_guard::pre_pin_standby_dns_before_teardown(&ctx.args, preserve_standby);
        // Sync after `device.shutdown` completes so any registration confirmation or rollback
        // finalized during runner teardown is captured on disk, and `HostGuard::drop` restores
        // transient openresolv/resolvectl/dnsmasq state BEFORE standby DNS is pinned (`[H-19]`).
        let clean = shutdown_and_sync_keys(
            ctx,
            running.device,
            Duration::from_secs(5),
            Some(&running.control_url),
        )
        .await;
        let drain_delta = old_qh.acl_drops().saturating_sub(pre_drain_snap);
        if drain_delta > 0 {
            let mut m = ctx
                .metrics_state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            m.prior_acl_drops = m.prior_acl_drops.saturating_add(drain_delta);
        }
        if !clean {
            tracing::warn!("engine shutdown timed out after 5s");
        }
        clean
    } else {
        true
    }
}

pub(super) async fn shutdown_device_preserving(
    ctx: &Arc<DaemonCtx>,
    preserve_standby: Option<&PersistedPrefs>,
) {
    if preserve_standby.is_none() {
        let _ = teardown_device_and_exit_guard_non_preserving(ctx, None).await;
        return;
    }
    let _ = shutdown_device_without_dns_reconcile(ctx, preserve_standby).await;
    crate::daemon_exit_guard::reconcile_standby_dns(&ctx.args, preserve_standby);
}

pub(super) async fn teardown_device_and_exit_guard_non_preserving(
    ctx: &Arc<DaemonCtx>,
    fallback_prefs: Option<&PersistedPrefs>,
) -> bool {
    let clean = shutdown_device_without_dns_reconcile(ctx, None).await;
    let has_exit_fallback = fallback_prefs.is_some_and(|p| {
        crate::daemon_exit_guard::standby_exit_host_routes(&ctx.args, p).is_some()
    });
    let active = ctx
        .exit_guard
        .teardown_and_probe_active(ctx.args.tun_name.as_deref())
        || (!clean && has_exit_fallback);
    if active {
        let (st_prefs, poisoned) = lock_state_recover_prefs(ctx);
        let fallback_accept = if poisoned { true } else { st_prefs.accept_dns };
        crate::daemon_exit_guard::reconcile_standby_dns_fail_closed(
            &ctx.args,
            fallback_prefs,
            true,
            fallback_accept,
        );
        true
    } else {
        crate::daemon_exit_guard::reconcile_standby_dns(&ctx.args, None);
        false
    }
}

pub(super) fn read_authkey_env() -> Option<SecretString> {
    for var in ["KEEL_AUTHKEY", "TS_AUTHKEY"] {
        if let Ok(mut val) = std::env::var(var) {
            let trimmed = val.trim().to_string();
            val.zeroize();
            if !trimmed.is_empty() {
                return Some(SecretString::from(trimmed));
            }
        }
    }
    None
}

fn jitter_backoff_pm20(base: Duration) -> Duration {
    let mut bytes = [0u8; 8];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).is_err() {
        return base;
    }
    jitter_backoff_pm20_with_sample(base, u64::from_le_bytes(bytes))
}

fn jitter_backoff_pm20_with_sample(base: Duration, sample: u64) -> Duration {
    let base_ms = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    if base_ms == 0 {
        return base;
    }
    // Uniform ±20% jitter in [0.80, 1.20] using integer permille in [800, 1200].
    let factor_permille = 800 + (sample % 401);
    Duration::from_millis(base_ms.saturating_mul(factor_permille) / 1000)
}

pub(super) fn spawn_boot_retry_loop(ctx: Arc<DaemonCtx>, auth: Option<SecretString>) {
    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        loop {
            if ctx.auto_boot_cancelled.load(Ordering::Acquire) {
                return;
            }
            let res = {
                let _guard = ctx.lifecycle_lock.lock().await;
                if *ctx.shutdown_rx.borrow()
                    || ctx.auto_boot_cancelled.load(Ordering::Acquire)
                    || ctx.device.read().await.is_some()
                {
                    return;
                }
                let (should_boot, attempt_auth) = {
                    let st = ctx
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let boot = (st.prefs.has_logged_in && st.prefs.want_running)
                        || (!st.prefs.has_logged_in && auth.is_some());
                    let a = if st.prefs.has_logged_in {
                        None
                    } else {
                        auth.clone()
                    };
                    (boot, a)
                };
                if !should_boot {
                    return;
                }
                start_or_replace_device(&ctx, attempt_auth).await
            };

            match res {
                Ok(()) => return,
                Err(err) if is_permanent_boot_error(&err) => {
                    tracing::error!(
                        error = %err,
                        "auto-booting tailnet session failed permanently; staying up for `keel up`"
                    );
                    return;
                }
                Err(err) => {
                    if ctx.auto_boot_cancelled.load(Ordering::Acquire) {
                        return;
                    }
                    let sleep_dur = jitter_backoff_pm20(backoff);
                    tracing::warn!(
                        error = %err,
                        retry_in_ms = sleep_dur.as_millis() as u64,
                        "auto-booting tailnet session failed; retrying"
                    );
                    let mut shutdown_rx = ctx.shutdown_rx.clone();
                    tokio::select! {
                        _ = tokio::time::sleep(sleep_dur) => {}
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(15));
                }
            }
        }
    });
}

pub(crate) async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        drop(tokio::signal::ctrl_c().await);
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
