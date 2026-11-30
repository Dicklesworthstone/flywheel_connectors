//! Per-command ownership for native connector RPCs.
//!
//! Queue admission, cancellation and response settlement share one state lock.
//! A selected command that loses its reply boundary retains the actual child
//! until a nonblocking wait confirms exit. An abandoned HTTP future therefore
//! cannot release its operation ID while its selected child is still live.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use fcp_async_core::CancellationToken;
use fcp_async_core::channel::mpsc;
use fcp_async_core::process::Child;
use fcp_core::{InvokeResponse, ShutdownRequest};
use fcp_host::{
    CancellationController, CancellationEvidence, CancellationRegistration, CancellationTerminator,
    HostError, HostResult,
};
use futures_util::future::{Either, select};

use super::{
    CONNECTOR_RPC_IO_TIMEOUT, ConnectorProcessRunner, ConnectorRpcRequest, InventoryDispatchFence,
    deployment_evidence::DeploymentDispatchGuard, live_authority::LiveAuthorityDispatchGuard,
};

#[path = "native_invocation.rs"]
mod invocation;

const MAX_NATIVE_INVOCATION_LIFETIME: Duration = Duration::from_secs(60);
const RETIREMENT_GRACE: Duration = Duration::from_secs(2);
// Physical exit still needs a nonblocking child probe. Ordinary cancellation
// must not use this interval: async-core sleep creates a thread for every wait.
const RETIREMENT_POLL: Duration = Duration::from_millis(20);
/// Host-owned queue control; this method is never sent to a connector.
pub(super) const RETIRE_RUNTIME_METHOD: &str = "__fcp_host_retire_runtime";

fn deadline_after(started_at: Instant, timeout: Duration) -> Instant {
    started_at.checked_add(timeout).unwrap_or(started_at)
}

/// Interpret the request's relative deadline once, before session preparation.
#[must_use]
pub(super) fn invocation_deadline(started_at: Instant, deadline_ms: Option<u64>) -> Instant {
    let timeout = deadline_ms
        .map(Duration::from_millis)
        .unwrap_or(MAX_NATIVE_INVOCATION_LIFETIME)
        .min(MAX_NATIVE_INVOCATION_LIFETIME);
    deadline_after(started_at, timeout)
}

/// One notification subscription and one absolute-deadline timer per waiter.
/// Subscribing before checking the sticky state closes cancellation-before-poll
/// and cancellation-during-registration races without a polling timer.
async fn cancellation_or_deadline(signal: &CancellationToken, deadline: Instant) {
    let mut listener = signal.subscribe();
    let remaining = deadline.saturating_duration_since(Instant::now());
    if listener.is_cancelled() || remaining.is_zero() {
        return;
    }
    let _ = fcp_async_core::time::timeout(remaining, listener.cancelled()).await;
}

enum RpcPhase {
    Queued,
    Active,
    Retiring(Child),
    Settled,
}

struct RpcState {
    phase: RpcPhase,
    cancel_requested: bool,
    transport_retired: bool,
    inventory_rejected: bool,
    deployment_rejected: bool,
    authority_rejected: bool,
}

/// One physical request, never a lookup of whichever command is running now.
#[derive(Clone)]
pub(super) struct NativeRpc {
    deadline: Instant,
    state: Arc<Mutex<RpcState>>,
    inventory_fence: Option<InventoryDispatchFence>,
    deployment_guard: Option<DeploymentDispatchGuard>,
    authority_guard: Option<LiveAuthorityDispatchGuard>,
    effect_rpc: bool,
    // Notification only: selection and settlement still consult the state lock.
    cancellation: CancellationToken,
}

/// Retain the exact process retirement across dispatcher failure and retained
/// connector references. An ended task or a closed channel alone is not proof
/// that its child has exited.
#[derive(Clone, Debug, Default)]
pub(super) struct NativeRuntimeRetirement {
    terminal: Arc<Mutex<Option<NativeRpc>>>,
}

impl NativeRuntimeRetirement {
    pub(super) fn record(&self, rpc: NativeRpc) {
        let mut terminal = self
            .terminal
            .lock()
            .expect("native runtime retirement lock");
        // One dispatcher owns exactly one child. Preserve the first custody
        // record even if a later teardown path observes the same transport.
        if terminal.is_none() {
            *terminal = Some(rpc);
        }
    }

    pub(super) fn is_exited(&self) -> bool {
        let terminal = self
            .terminal
            .lock()
            .expect("native runtime retirement lock")
            .clone();
        terminal.is_some_and(|rpc| rpc.transport_retired() && rpc.is_settled())
    }

    pub(super) async fn wait_for_exit(&self, deadline: Instant) -> HostResult<()> {
        loop {
            if self.is_exited() {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(HostError::Unavailable(
                    "native connector runtime retirement has not confirmed process exit"
                        .to_string(),
                ));
            }
            fcp_async_core::time::sleep(RETIREMENT_POLL.min(remaining)).await;
        }
    }
}

/// A control handle for one physical process, retained even after a warm-pool
/// entry is checked out, evicted, or abandoned during startup.
#[derive(Clone)]
pub(super) struct NativeRuntimeControl {
    sender: mpsc::Sender<ConnectorRpcRequest>,
    retirement: NativeRuntimeRetirement,
}

impl NativeRuntimeControl {
    pub(super) fn new(
        sender: mpsc::Sender<ConnectorRpcRequest>,
        retirement: NativeRuntimeRetirement,
    ) -> Self {
        Self { sender, retirement }
    }

    pub(super) async fn retire(&self, deadline: Instant) -> HostResult<()> {
        if self.retirement.is_exited() {
            return Ok(());
        }
        let rpc = NativeRpc::new(deadline);
        let _waiter = rpc.waiter();
        let (response_tx, response_rx) = fcp_async_core::channel::oneshot::channel();
        let retirement = async {
            if self
                .sender
                .send(ConnectorRpcRequest {
                    method: RETIRE_RUNTIME_METHOD.to_owned(),
                    params: serde_json::json!({}),
                    response_tx,
                    rpc: rpc.clone(),
                })
                .await
                .is_ok()
            {
                // A reply or a closed queue is not proof of physical exit.
                let _ = response_rx.await;
            }
            self.retirement.wait_for_exit(deadline).await
        };
        fcp_async_core::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            retirement,
        )
        .await
        .map_err(|_| {
            HostError::Unavailable(
                "native connector runtime retirement deadline expired before confirmed process exit"
                    .to_owned(),
            )
        })?
    }
}

#[derive(Default)]
struct NativePoolState {
    closed: bool,
    spawning: usize,
    runtimes: Vec<NativeRuntimeControl>,
}

/// Pool-wide custody is separate from the idle-entry vector: checked-out and
/// evicted workers must still be proven stopped before lifecycle publication.
#[derive(Default)]
pub(super) struct NativePoolRetirement {
    state: Mutex<NativePoolState>,
    launches_drained: CancellationToken,
}

pub(super) struct NativePoolSpawn<'a> {
    pool: &'a NativePoolRetirement,
}

impl NativePoolRetirement {
    pub(super) fn require_open(&self) -> HostResult<()> {
        if self
            .state
            .lock()
            .expect("native pool lifecycle lock")
            .closed
        {
            return Err(HostError::Unavailable(
                "native warm pool is retiring or retired; enable a replacement before dispatch"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub(super) fn begin_spawn(&self) -> HostResult<NativePoolSpawn<'_>> {
        let mut state = self.state.lock().expect("native pool lifecycle lock");
        if state.closed {
            return Err(HostError::Unavailable(
                "native warm pool is retiring or retired; worker creation is closed".to_owned(),
            ));
        }
        state.spawning = state.spawning.checked_add(1).ok_or_else(|| {
            HostError::Unavailable("native warm-pool launch capacity exhausted".to_owned())
        })?;
        Ok(NativePoolSpawn { pool: self })
    }

    pub(super) async fn retire(&self, deadline: Instant) -> HostResult<()> {
        if Instant::now() >= deadline {
            return Err(HostError::Unavailable(
                "native warm-pool retirement deadline expired".to_owned(),
            ));
        }
        let launches_drained = {
            let mut state = self.state.lock().expect("native pool lifecycle lock");
            state.closed = true;
            state.spawning == 0
        };
        if launches_drained {
            self.launches_drained.cancel();
        }
        let mut drained = self.launches_drained.subscribe();
        fcp_async_core::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            drained.cancelled(),
        )
        .await
        .map_err(|_| {
            HostError::Unavailable(
                "native warm-pool retirement is waiting for admitted worker creation".to_owned(),
            )
        })?;
        let runtimes = self
            .state
            .lock()
            .expect("native pool lifecycle lock")
            .runtimes
            .clone();
        // Send every stop concurrently. A busy worker must not keep unrelated
        // idle processes alive while its own selected operation drains.
        let results =
            futures_util::future::join_all(runtimes.iter().map(|runtime| runtime.retire(deadline)))
                .await;
        for result in results {
            result?;
        }
        if Instant::now() >= deadline {
            return Err(HostError::Unavailable(
                "native warm-pool retirement deadline expired before confirmed pool exit"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

impl NativePoolSpawn<'_> {
    /// Record custody immediately after the OS creates the child, before any
    /// fallible transport setup or awaited configure/handshake work.
    pub(super) fn record(
        &self,
        sender: mpsc::Sender<ConnectorRpcRequest>,
        retirement: NativeRuntimeRetirement,
    ) {
        let mut state = self.pool.state.lock().expect("native pool lifecycle lock");
        state
            .runtimes
            .retain(|runtime| !runtime.retirement.is_exited());
        state
            .runtimes
            .push(NativeRuntimeControl::new(sender, retirement));
    }
}

impl Drop for NativePoolSpawn<'_> {
    fn drop(&mut self) {
        let launches_drained = {
            let mut state = self.pool.state.lock().expect("native pool lifecycle lock");
            state.spawning -= 1;
            state.closed && state.spawning == 0
        };
        if launches_drained {
            self.pool.launches_drained.cancel();
        }
    }
}

impl std::fmt::Debug for NativeRpc {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeRpc")
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl NativeRpc {
    #[must_use]
    pub(super) fn new(deadline: Instant) -> Self {
        Self {
            deadline,
            state: Arc::new(Mutex::new(RpcState {
                phase: RpcPhase::Queued,
                cancel_requested: false,
                transport_retired: false,
                inventory_rejected: false,
                deployment_rejected: false,
                authority_rejected: false,
            })),
            inventory_fence: None,
            deployment_guard: None,
            authority_guard: None,
            effect_rpc: false,
            cancellation: CancellationToken::new(),
        }
    }

    #[must_use]
    pub(super) fn for_io() -> Self {
        Self::new(deadline_after(Instant::now(), CONNECTOR_RPC_IO_TIMEOUT))
    }

    /// Teardown of an idle actor still needs durable in-memory child custody.
    /// This ticket can only retire a child; it is never admitted to a queue or
    /// used to authorize connector execution.
    pub(super) fn for_retirement() -> Self {
        let rpc = Self::for_io();
        rpc.state.lock().expect("native RPC state lock").phase = RpcPhase::Active;
        rpc
    }

    #[must_use]
    pub(super) fn waiter(&self) -> NativeRpcWaiter {
        NativeRpcWaiter(self.clone())
    }

    #[must_use]
    pub(super) fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    #[must_use]
    pub(super) fn is_cancelled(&self) -> bool {
        let state = self.state.lock().expect("native RPC state lock");
        state.cancel_requested || Instant::now() >= self.deadline
    }

    #[must_use]
    pub(super) fn transport_retired(&self) -> bool {
        self.state
            .lock()
            .expect("native RPC state lock")
            .transport_retired
    }

    pub(super) fn authority_rejected(&self) -> bool {
        self.state
            .lock()
            .expect("native RPC state lock")
            .authority_rejected
    }

    #[cfg(test)]
    #[must_use]
    pub(super) fn is_active(&self) -> bool {
        let state = self.state.lock().expect("native RPC state lock");
        matches!(state.phase, RpcPhase::Active)
    }

    /// Linearizes actor selection against queue abandonment, expiration and
    /// inventory publication and live deployment/capability authority. Already
    /// active work is never revoked by this gate.
    #[must_use]
    pub(super) fn try_begin(&self) -> bool {
        {
            let state = self.state.lock().expect("native RPC state lock");
            if !matches!(state.phase, RpcPhase::Queued) {
                return false;
            }
        }
        // Filesystem reads and signature verification must never hold the
        // ownership mutex: cancellation and settlement remain independently
        // available while the observer file/verifier is being consulted.
        let deployment_permit = self
            .deployment_guard
            .as_ref()
            .map(DeploymentDispatchGuard::refresh)
            .transpose();
        let authority_permit = self
            .authority_guard
            .as_ref()
            .map(LiveAuthorityDispatchGuard::refresh)
            .transpose();
        let mut state = self.state.lock().expect("native RPC state lock");
        if !matches!(state.phase, RpcPhase::Queued) {
            return false;
        }
        if self
            .inventory_fence
            .as_ref()
            .is_some_and(|fence| !fence.is_current())
        {
            state.inventory_rejected = true;
            state.phase = RpcPhase::Settled;
            return false;
        }
        if state.cancel_requested || Instant::now() >= self.deadline {
            state.phase = RpcPhase::Settled;
            return false;
        }
        // Acquiring the selection mutex can itself wait. Recheck the exact
        // authenticated monotonic deadline immediately before becoming Active.
        if !deployment_permit
            .as_ref()
            .is_ok_and(|permit| permit.as_ref().is_none_or(|permit| permit.is_current()))
        {
            state.deployment_rejected = true;
            state.phase = RpcPhase::Settled;
            return false;
        }
        if !authority_permit
            .as_ref()
            .is_ok_and(|permit| permit.as_ref().is_none_or(|permit| permit.is_current()))
        {
            state.authority_rejected = true;
            state.phase = RpcPhase::Settled;
            return false;
        }
        if self.effect_rpc
            && let Some(guard) = &self.authority_guard
        {
            guard.mark_effect_started();
        }
        state.phase = RpcPhase::Active;
        true
    }

    /// A matched response preserves the transport only if it wins cancellation.
    #[must_use]
    pub(super) fn try_settle_reply(&self) -> bool {
        let mut state = self.state.lock().expect("native RPC state lock");
        if !matches!(state.phase, RpcPhase::Active)
            || state.cancel_requested
            || Instant::now() >= self.deadline
        {
            return false;
        }
        state.phase = RpcPhase::Settled;
        true
    }

    pub(super) fn cancel(&self) {
        let mut state = self.state.lock().expect("native RPC state lock");
        if matches!(state.phase, RpcPhase::Settled) || state.cancel_requested {
            return;
        }
        state.cancel_requested = true;
        if matches!(state.phase, RpcPhase::Queued) {
            // The actor cannot select this ticket after this transition.
            state.phase = RpcPhase::Settled;
        }
        // A wake callback can re-enter host code. Publish the transition first
        // and never invoke it while holding the command's ownership lock.
        drop(state);
        self.cancellation.cancel();
    }

    /// Discard a command that its queue owner will never dispatch. Unlike
    /// cancellation, a failed transport candidate must not stop a logical
    /// invocation that can still try another worker. Never settle active work.
    fn reject_queued(&self) {
        let mut state = self.state.lock().expect("native RPC state lock");
        if matches!(state.phase, RpcPhase::Queued) {
            state.phase = RpcPhase::Settled;
        }
    }

    /// Transfer process custody before clearing the runner's active command.
    /// Child::Drop alone only requests asynchronous reaping, not confirmed exit.
    pub(super) fn retire(&self, mut child: Child) {
        // A cooperative lifecycle shutdown may already have reaped this child.
        // Do not send a forced signal after observing its natural exit.
        let exited = child.try_wait().is_ok_and(|status| status.is_some());
        if !exited && let Err(error) = child.start_kill() {
            tracing::warn!(%error, "native connector termination signal failed");
        }
        let mut state = self.state.lock().expect("native RPC state lock");
        if matches!(state.phase, RpcPhase::Active) {
            state.transport_retired = true;
            state.phase = if exited {
                RpcPhase::Settled
            } else {
                RpcPhase::Retiring(child)
            };
        }
    }

    /// Publish an exit already observed while this ticket owned the runner.
    /// asupersync's `try_wait` consumes the OS handle on success, so probing it
    /// again would lose the only successful observation and strand custody.
    fn settle_observed_exit(&self, child: Child) {
        let mut state = self.state.lock().expect("native RPC state lock");
        if matches!(state.phase, RpcPhase::Active) {
            state.transport_retired = true;
            state.phase = RpcPhase::Settled;
        }
        drop(state);
        drop(child);
    }

    /// This callback is nonblocking and must run outside controller map locks.
    #[must_use]
    pub(super) fn is_settled(&self) -> bool {
        let mut state = self.state.lock().expect("native RPC state lock");
        let exited = if let RpcPhase::Retiring(child) = &mut state.phase {
            match child.try_wait() {
                Ok(Some(_)) => true,
                Ok(None) | Err(_) => {
                    // Preserve custody on either outcome. A failed signal or
                    // wait can be retried by the host's next retirement sweep.
                    let _ = child.start_kill();
                    false
                }
            }
        } else {
            false
        };
        if exited {
            state.phase = RpcPhase::Settled;
        }
        matches!(state.phase, RpcPhase::Settled)
    }

    pub(super) fn stop_error(&self) -> std::io::Error {
        let (inventory_rejected, deployment_rejected, authority_rejected) = {
            let state = self.state.lock().expect("native RPC state lock");
            (
                state.inventory_rejected,
                state.deployment_rejected,
                state.authority_rejected,
            )
        };
        if authority_rejected {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "live capability, approval or revocation authority rejected queued RPC before dispatch",
            )
        } else if inventory_rejected {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "connector inventory changed after admission; queued RPC was not dispatched",
            )
        } else if deployment_rejected {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "deployment authority expired or was withdrawn; queued RPC was not dispatched",
            )
        } else if Instant::now() >= self.deadline {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connector RPC absolute queue and IO deadline expired",
            )
        } else {
            std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "connector RPC caller cancelled or abandoned the request",
            )
        }
    }

    async fn cancelled(&self) {
        if !self.is_cancelled() {
            cancellation_or_deadline(&self.cancellation, self.deadline).await;
        }
    }

    async fn wait_for_settlement(&self) {
        let deadline = deadline_after(Instant::now(), RETIREMENT_GRACE);
        while !self.is_settled() && Instant::now() < deadline {
            fcp_async_core::time::sleep(
                RETIREMENT_POLL.min(deadline.saturating_duration_since(Instant::now())),
            )
            .await;
        }
    }
}

/// Dropping a receiver must also revoke queued work, not just its reply channel.
pub(super) struct NativeRpcWaiter(NativeRpc);

impl Drop for NativeRpcWaiter {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Own undispatched requests through actor failure, cancellation and shutdown.
/// Closing admission before draining makes cleanup finite even with concurrent
/// senders. No child wait or active-ticket settlement belongs to this guard.
struct NativeRpcQueue(mpsc::Receiver<ConnectorRpcRequest>);

impl NativeRpcQueue {
    async fn recv(&mut self) -> Option<ConnectorRpcRequest> {
        self.0.recv().await
    }

    fn close(&mut self) {
        self.0.close();
        while let Ok(request) = self.0.try_recv() {
            request.rpc.reject_queued();
            let error = if request.rpc.is_cancelled() {
                request.rpc.stop_error()
            } else {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "native connector dispatcher stopped before selecting this RPC",
                )
            };
            // Publish settlement before waking a caller. Its next candidate
            // must not inherit an unsettled ticket for work that never began.
            let _ = request.response_tx.send(Err(error));
        }
    }
}

impl Drop for NativeRpcQueue {
    fn drop(&mut self) {
        self.close();
    }
}

/// Give an explicitly retired stateless runtime a bounded chance to drain its
/// connector resources. The queue is already sealed and the runner retains its
/// exact child throughout every await; cancellation or actor destruction still
/// falls back to the ordinary forced-retirement custody path.
///
/// A shutdown reply alone is never exit evidence or canonical-state evidence.
/// Both the reply and actual process exit must fit one graceful deadline, with
/// time reserved inside the original caller budget for forced cleanup.
async fn cooperative_shutdown(runner: &mut ConnectorProcessRunner, rpc: &NativeRpc) {
    let remaining = rpc.remaining();
    let cleanup_reserve = RETIREMENT_GRACE.min(remaining / 2);
    let grace = remaining
        .saturating_sub(cleanup_reserve)
        .min(CONNECTOR_RPC_IO_TIMEOUT);
    if rpc.is_cancelled() || grace.as_millis() == 0 {
        return;
    }
    let deadline = deadline_after(Instant::now(), grace).min(rpc.deadline);
    let request = ShutdownRequest {
        r#type: "shutdown".to_owned(),
        deadline_ms: u64::try_from(grace.as_millis()).unwrap_or(u64::MAX),
        drain: true,
        reason: Some("host runtime retirement".to_owned()),
    };
    let Ok(params) = serde_json::to_value(request) else {
        return;
    };
    let shutdown = async {
        let response = runner
            .request_with_timeout(
                "shutdown",
                params,
                deadline.saturating_duration_since(Instant::now()),
            )
            .await?;
        if response.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0")
            || response.get("error").is_some()
            || !response
                .get("result")
                .is_some_and(serde_json::Value::is_object)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "native shutdown did not return a successful protocol response",
            ));
        }
        runner
            .event_transport
            .close_stdin(deadline.saturating_duration_since(Instant::now()))
            .await?;
        loop {
            let child = runner.child.as_mut().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "native shutdown no longer owns its child",
                )
            })?;
            if child.try_wait()?.is_some() {
                // Preserve the successful observation before another poll or
                // Drop path can touch the consumed asupersync child handle.
                let child = runner.child.take().expect("observed native child exit");
                runner.runtime_retirement.record(rpc.clone());
                rpc.settle_observed_exit(child);
                runner.active_rpc = None;
                return Ok(());
            }
            fcp_async_core::time::sleep(
                RETIREMENT_POLL.min(deadline.saturating_duration_since(Instant::now())),
            )
            .await;
        }
    };
    let cancelled = pin!(rpc.cancelled());
    let shutdown = pin!(fcp_async_core::time::timeout(
        deadline.saturating_duration_since(Instant::now()),
        shutdown,
    ));
    if matches!(
        select(cancelled, shutdown).await,
        Either::Right((Ok(Ok(())), _))
    ) {
        tracing::debug!(
            event = "native_runtime_graceful_exit",
            "native connector acknowledged shutdown and exited"
        );
    } else {
        // Do not log provider-controlled reply/error content during cleanup.
        tracing::debug!(
            event = "native_runtime_forced_retirement",
            "native connector did not finish cooperative shutdown; retaining forced-exit custody"
        );
    }
}

/// The production actor owns one command through response or child retirement.
pub(super) fn run_dispatcher(
    mut runner: ConnectorProcessRunner,
    receiver: mpsc::Receiver<ConnectorRpcRequest>,
) -> impl Future<Output = ()> {
    // Construct outside the async block: failed task admission or dropping an
    // unpolled actor must also close and settle all buffered request custody.
    let mut receiver = NativeRpcQueue(receiver);
    async move {
        loop {
            let request = {
                let failed = pin!(runner.event_transport.failed());
                let next = pin!(receiver.recv());
                match select(failed, next).await {
                    Either::Left(_) => None,
                    Either::Right((request, _)) => request,
                }
            };
            let Some(request) = request else {
                receiver.close();
                break;
            };
            let rpc = request.rpc;
            if !rpc.try_begin() {
                let _ = request.response_tx.send(Err(rpc.stop_error()));
                continue;
            }
            // No await separates selection from publishing the exact active ticket.
            runner.active_rpc = Some(rpc.clone());
            if request.method == RETIRE_RUNTIME_METHOD {
                // A lifecycle stop waits behind already selected work. Once
                // selected, it closes admission before requesting bounded
                // cooperative shutdown. Retained Arc callers cannot revive
                // this dispatcher, including while shutdown is in progress.
                receiver.close();
                cooperative_shutdown(&mut runner, &rpc).await;
                runner.retire_child();
                rpc.wait_for_settlement().await;
                let response = if runner.runtime_retirement.is_exited() {
                    Ok(serde_json::json!({ "result": {} }))
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "native runtime retirement has not confirmed process exit",
                    ))
                };
                let _ = request.response_tx.send(response);
                break;
            }
            let response = {
                let mut cancelled = pin!(rpc.cancelled());
                // cancelled() already enforces the ticket's absolute deadline;
                // wrapping the request in another timeout would duplicate its timer.
                // The ticket already includes queueing and session work in
                // its absolute invocation budget. A fresh 10-second default
                // here would terminate valid longer-running invocations.
                let mut operation = pin!(runner.request_with_timeout(
                    &request.method,
                    request.params,
                    rpc.remaining(),
                ));
                match select(cancelled.as_mut(), operation.as_mut()).await {
                    Either::Left(_) => Err(rpc.stop_error()),
                    Either::Right((response, _)) => response,
                }
            };
            if response.is_ok() && rpc.try_settle_reply() {
                // A late waiter drop can affect only the now-settled old ticket.
                runner.active_rpc = None;
                let _ = request.response_tx.send(response);
                continue;
            }

            // This transport cannot serve another request. Reject its backlog
            // before awaiting child retirement, and unblock senders waiting for
            // queue capacity so other invocations can choose healthy workers.
            receiver.close();

            // Ambiguous IO, expiration and selected cancellation retire the
            // transport. Keep the Child in the ticket even if the actor is dropped
            // while waiting for exit or the request receiver has disappeared.
            runner.retire_child();
            rpc.wait_for_settlement().await;
            let error = response.err().unwrap_or_else(|| rpc.stop_error());
            let _ = request.response_tx.send(Err(error));
            break;
        }
    }
}

struct InvocationCommands {
    stop_requested: bool,
    rpcs: Vec<NativeRpc>,
}

struct InvocationState {
    deadline: Instant,
    inventory_fence: OnceLock<InventoryDispatchFence>,
    deployment_guard: OnceLock<DeploymentDispatchGuard>,
    authority_guard: OnceLock<LiveAuthorityDispatchGuard>,
    commands: Mutex<InvocationCommands>,
    cancellation: CancellationToken,
    waiter_finished: AtomicBool,
    registration: OnceLock<(Weak<CancellationController>, CancellationRegistration)>,
    retirement_deadline: OnceLock<Instant>,
}

/// One logical invoke, including its introspect/handshake/zone-lock work.
#[derive(Clone)]
pub(super) struct NativeInvocationTermination {
    state: Arc<InvocationState>,
}

impl NativeInvocationTermination {
    #[must_use]
    pub(super) fn new(deadline: Instant) -> Self {
        Self {
            state: Arc::new(InvocationState {
                deadline,
                inventory_fence: OnceLock::new(),
                deployment_guard: OnceLock::new(),
                authority_guard: OnceLock::new(),
                commands: Mutex::new(InvocationCommands {
                    stop_requested: false,
                    rpcs: Vec::new(),
                }),
                cancellation: CancellationToken::new(),
                waiter_finished: AtomicBool::new(false),
                registration: OnceLock::new(),
                retirement_deadline: OnceLock::new(),
            }),
        }
    }

    /// Bind before handing the invocation to a runtime. Every later session
    /// and effect ticket retains this generation, including warm workers.
    pub(super) fn bind_inventory_fence(&self, fence: InventoryDispatchFence) {
        assert!(
            self.state.inventory_fence.set(fence).is_ok(),
            "native invocation inventory authority cannot be rebound"
        );
    }

    pub(super) fn require_current_inventory(&self) -> HostResult<()> {
        self.state
            .inventory_fence
            .get()
            .map_or(Ok(()), InventoryDispatchFence::require_current)
    }

    /// Bind the resolved operation tier before any session or effect ticket is
    /// created. Every ticket then rereads the observer's live evidence.
    pub(super) fn bind_deployment_guard(&self, guard: DeploymentDispatchGuard) {
        assert!(
            self.state.deployment_guard.set(guard).is_ok(),
            "native invocation deployment requirements cannot be rebound"
        );
    }

    pub(super) fn require_current_deployment(&self) -> HostResult<()> {
        if let Some(guard) = self.state.deployment_guard.get() {
            guard.refresh()?.require_current()?;
        }
        Ok(())
    }

    pub(super) fn bind_authority_guard(&self, guard: LiveAuthorityDispatchGuard) {
        assert!(
            self.state.authority_guard.set(guard).is_ok(),
            "native invocation capability authority cannot be rebound"
        );
    }

    pub(super) fn require_current_authority(&self) -> HostResult<()> {
        if let Some(guard) = self.state.authority_guard.get() {
            guard.refresh()?.require_current()?;
        }
        Ok(())
    }

    /// Preserve a definitive refusal when instance selection fails before the
    /// effect RPC. The shared marker still retains uncertainty if dispatch
    /// already began, so this cannot erase evidence of possible effects.
    pub(super) fn record_dispatch_refusal(&self) {
        if let Some(guard) = self.state.authority_guard.get() {
            guard.record_dispatch_refusal();
        }
    }

    pub(super) fn bind_registration(
        &self,
        controller: &Arc<CancellationController>,
        registration: CancellationRegistration,
    ) {
        assert!(
            self.state
                .registration
                .set((Arc::downgrade(controller), registration))
                .is_ok(),
            "native invocation registration cannot be rebound"
        );
    }

    #[must_use]
    pub(super) fn terminator(&self) -> CancellationTerminator {
        let stop = self.clone();
        let finished = self.clone();
        CancellationTerminator::new(move || stop.cancel(), move || finished.is_finished())
    }

    /// Keep existing control-ticket tests on the lifecycle registration path.
    #[cfg(test)]
    #[must_use]
    pub(super) fn register_rpc(&self) -> NativeRpc {
        self.register_rpc_for_method("introspect")
    }

    /// Invocation RPCs share the original absolute deadline, including time
    /// already spent in the queue and session preparation. Lifecycle calls
    /// additionally retain their shorter IO cap. Registration and the stop
    /// latch share a lock so cancellation cannot miss a newly created ticket.
    #[must_use]
    pub(super) fn register_rpc_for_method(&self, method: &str) -> NativeRpc {
        let deadline = if matches!(method, "invoke" | "simulate") {
            self.state.deadline
        } else {
            self.state
                .deadline
                .min(deadline_after(Instant::now(), CONNECTOR_RPC_IO_TIMEOUT))
        };
        let mut rpc = NativeRpc::new(deadline);
        rpc.inventory_fence = self.state.inventory_fence.get().cloned();
        rpc.deployment_guard = self.state.deployment_guard.get().cloned();
        rpc.authority_guard = self.state.authority_guard.get().cloned();
        rpc.effect_rpc = method == "invoke";
        let mut commands = self.state.commands.lock().expect("native invocation lock");
        let cancel = commands.stop_requested
            || self.state.waiter_finished.load(Ordering::SeqCst)
            || Instant::now() >= self.state.deadline;
        commands.rpcs.push(rpc.clone());
        drop(commands);
        if cancel {
            rpc.cancel();
        }
        rpc
    }

    #[must_use]
    pub(super) fn is_cancel_requested(&self) -> bool {
        self.state
            .commands
            .lock()
            .expect("native invocation lock")
            .stop_requested
            || Instant::now() >= self.state.deadline
    }

    pub(super) fn cancel(&self) {
        let rpcs = {
            let mut commands = self.state.commands.lock().expect("native invocation lock");
            if commands.stop_requested {
                return;
            }
            commands.stop_requested = true;
            commands.rpcs.clone()
        };
        // Any concurrently registered command observes the stop latch before
        // leaving register_rpc. Wake only outside both ownership locks.
        for rpc in rpcs {
            rpc.cancel();
        }
        self.state.cancellation.cancel();
    }

    fn cancel_pending_rpcs(&self) {
        let rpcs = self
            .state
            .commands
            .lock()
            .expect("native invocation lock")
            .rpcs
            .clone();
        for rpc in rpcs {
            rpc.cancel();
        }
    }

    fn rpcs_settled(&self) -> bool {
        let rpcs = self
            .state
            .commands
            .lock()
            .expect("native invocation lock")
            .rpcs
            .clone();
        rpcs.iter().all(NativeRpc::is_settled)
    }

    fn is_finished(&self) -> bool {
        self.state.waiter_finished.load(Ordering::SeqCst) && self.rpcs_settled()
    }

    async fn cancelled(&self) {
        if !self.is_cancel_requested() {
            cancellation_or_deadline(&self.state.cancellation, self.state.deadline).await;
        }
    }

    /// Drain any selected command before a warm worker can be handed back.
    /// A retirement record that still owns a child remains attached to this
    /// capture so the host reaper can continue probing after the waiter ends.
    pub(super) async fn ensure_settled(&self) -> HostResult<()> {
        if !self.rpcs_settled() {
            // Draining an earlier rejected warm candidate must not cancel a
            // later successful invocation. Only explicit cancellation or
            // waiter abandonment sets the logical stop latch.
            self.cancel_pending_rpcs();
            let deadline = *self
                .state
                .retirement_deadline
                .get_or_init(|| deadline_after(Instant::now(), RETIREMENT_GRACE));
            while !self.rpcs_settled() && Instant::now() < deadline {
                fcp_async_core::time::sleep(
                    RETIREMENT_POLL.min(deadline.saturating_duration_since(Instant::now())),
                )
                .await;
            }
        }
        if !self.rpcs_settled() {
            return Err(HostError::RegistryError(
                "native connector process retirement is still pending".to_string(),
            ));
        }
        Ok(())
    }
}

struct NativeInvocationWaiter {
    invocation: NativeInvocationTermination,
    returned: bool,
    /// Set by the result-producing cancellation path, not by a late stop latch.
    cancelled: bool,
    /// Set only after settlement and the final cancellation check both succeed.
    returned_normally: bool,
}

impl Drop for NativeInvocationWaiter {
    fn drop(&mut self) {
        let cancelled = self.cancelled || !self.returned;
        if !self.returned {
            self.invocation.cancel();
        }
        if self.returned_normally
            && let Some((controller, registration)) = self.invocation.state.registration.get()
            && let Some(controller) = controller.upgrade()
        {
            // Publish the known result BEFORE waiter_finished becomes visible.
            // Otherwise a late reaper can acknowledge forced cancellation in
            // the gap between exposing settlement and completing the tracker.
            let _ = controller.record_returned_registration(registration);
        }
        // No RPC can be registered after the waiter closes. Registration
        // checks this flag while holding the same command-admission lock.
        let commands = self
            .invocation
            .state
            .commands
            .lock()
            .expect("native invocation lock");
        self.invocation
            .state
            .waiter_finished
            .store(true, Ordering::SeqCst);
        drop(commands);
        if let Some((controller, registration)) = self.invocation.state.registration.get()
            && let Some(controller) = controller.upgrade()
        {
            // This proves stopping the invocation, not provider rollback or a
            // persisted checkpoint. Pending remains until owned RPCs retire.
            if !cancelled
                || !controller.complete_cancelled_registration_when_settled(
                    registration,
                    CancellationEvidence::default(),
                )
            {
                controller.complete_registration_when_settled(registration);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment_fixture() -> (
        tempfile::TempDir,
        std::path::PathBuf,
        Arc<crate::deployment_evidence::DeploymentEvidenceService>,
        fcp_crypto::ed25519::Ed25519SigningKey,
    ) {
        let directory = tempfile::tempdir().expect("deployment queue fixture");
        let path = directory.path().join("evidence.json");
        let key = fcp_crypto::ed25519::Ed25519SigningKey::generate();
        let service = Arc::new(
            crate::deployment_evidence::DeploymentEvidenceService::new(
                "host-queued-rpc".to_owned(),
                fcp_core::ZoneId::work(),
                key.verifying_key(),
                path.clone(),
                fcp_host::MIN_HEALTHY_MESH_PEERS_FOR_ACTIVE,
            )
            .expect("deployment evidence service"),
        );
        (directory, path, service, key)
    }

    fn publish_deployment_fixture(
        path: &std::path::Path,
        service: &crate::deployment_evidence::DeploymentEvidenceService,
        key: &fcp_crypto::ed25519::Ed25519SigningKey,
        generation: u64,
    ) {
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let evidence = fcp_host::SignedDeploymentEvidence::sign(
            service.challenge(),
            fcp_host::MeshQuorumSignals::fully_active(2),
            generation,
            now,
            now + 30_000,
            key,
        )
        .expect("signed deployment observation");
        std::fs::write(path, serde_json::to_vec(&evidence).unwrap()).unwrap();
    }

    #[test]
    fn deployment_withdrawal_rejects_queued_tickets_without_revoking_active_work() {
        for active_method in ["handshake", "invoke"] {
            let (directory, path, service, key) = deployment_fixture();
            publish_deployment_fixture(&path, &service, &key, 1);
            let invocation =
                NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
            invocation.bind_deployment_guard(DeploymentDispatchGuard::new(
                Some(Arc::clone(&service)),
                fcp_core::ZoneId::work(),
                fcp_core::SafetyTier::Risky,
            ));
            let active = invocation.register_rpc_for_method(active_method);
            assert!(active.try_begin());
            let queued = invocation.register_rpc_for_method("invoke");

            std::fs::rename(&path, directory.path().join("withdrawn.json")).unwrap();
            assert!(invocation.require_current_deployment().is_err());
            assert!(!active.try_begin(), "selection never reopens active work");
            assert!(active.is_active());
            assert!(!active.is_cancelled());
            assert!(active.try_settle_reply());
            assert!(!active.transport_retired());
            assert!(!invocation.is_cancel_requested());
            assert!(!queued.try_begin());
            assert!(queued.is_settled());
            assert_eq!(
                queued.stop_error().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            assert!(
                queued
                    .stop_error()
                    .to_string()
                    .contains("deployment authority")
            );

            // An earlier session ticket cannot authorize a later effect after
            // the independent observer has withdrawn its evidence.
            let later = invocation.register_rpc_for_method("invoke");
            assert!(!later.try_begin());
            assert!(later.is_settled());
            publish_deployment_fixture(&path, &service, &key, 2);
            let fresh = NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
            fresh.bind_deployment_guard(DeploymentDispatchGuard::new(
                Some(service),
                fcp_core::ZoneId::work(),
                fcp_core::SafetyTier::Risky,
            ));
            let next = fresh.register_rpc_for_method("invoke");
            assert!(next.try_begin());
            assert!(next.try_settle_reply());
        }
    }

    #[test]
    fn malformed_deployment_replacement_rejects_every_session_and_effect_ticket() {
        let (_directory, path, service, key) = deployment_fixture();
        publish_deployment_fixture(&path, &service, &key, 1);
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        invocation.bind_deployment_guard(DeploymentDispatchGuard::new(
            Some(service),
            fcp_core::ZoneId::work(),
            fcp_core::SafetyTier::Risky,
        ));
        invocation.require_current_deployment().unwrap();
        let tickets = [
            "configure",
            "introspect",
            "handshake",
            "health",
            "invoke",
            "simulate",
        ]
        .map(|method| invocation.register_rpc_for_method(method));
        std::fs::write(&path, b"malformed replacement").unwrap();
        for ticket in tickets {
            assert!(!ticket.try_begin());
            assert!(ticket.is_settled());
            assert_eq!(
                ticket.stop_error().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
        assert!(!invocation.is_cancel_requested());
    }

    #[fcp_async_core::runtime::test]
    async fn deployment_withdrawal_refuses_warm_fallback_before_process_spawn() {
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        invocation.bind_deployment_guard(DeploymentDispatchGuard::new(
            None,
            fcp_core::ZoneId::work(),
            fcp_core::SafetyTier::Risky,
        ));
        let config = crate::tests::dispatcher_test_config("fcp.test.expired-warm:utility:1.0.0");
        let error = crate::SubprocessConnector::spawn_with_placement_and_termination(
            config,
            Arc::new(crate::ResilienceLayer::default()),
            None,
            crate::PlacementOperationClass::BulkPrewarm,
            Some(&invocation),
            None,
            None,
            None,
        )
        .await
        .err()
        .expect("withdrawn deployment must be rejected before launching an executable");
        assert!(error.to_string().contains("deployment evidence"), "{error}");
        assert!(!invocation.is_cancel_requested());
    }

    #[test]
    fn inventory_publication_rejects_queued_tickets_without_revoking_active_work() {
        use std::sync::atomic::AtomicU64;

        for active_method in ["handshake", "invoke"] {
            let version = Arc::new(AtomicU64::new(7));
            let invocation =
                NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
            invocation.bind_inventory_fence(InventoryDispatchFence {
                version: Arc::clone(&version),
                shutting_down: Arc::new(AtomicBool::new(false)),
                admitted_generation: 7,
            });
            let active = invocation.register_rpc_for_method(active_method);
            assert!(active.try_begin());
            let queued = invocation.register_rpc_for_method("invoke");

            version.store(8, Ordering::SeqCst);
            assert!(!active.is_cancelled());
            assert!(active.try_settle_reply());
            assert!(!active.transport_retired());
            assert!(!invocation.is_cancel_requested());
            assert!(invocation.require_current_inventory().is_err());
            assert!(!queued.try_begin());
            assert!(queued.is_settled());
            assert_eq!(
                queued.stop_error().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            assert!(
                queued
                    .stop_error()
                    .to_string()
                    .contains("inventory changed")
            );

            // An earlier handshake cannot authorize a later effect ticket
            // after the inventory that admitted it has been replaced.
            let later = invocation.register_rpc_for_method("invoke");
            assert!(!later.try_begin());
            assert!(later.is_settled());
            let fresh = NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
            fresh.bind_inventory_fence(InventoryDispatchFence {
                version: Arc::clone(&version),
                shutting_down: Arc::new(AtomicBool::new(false)),
                admitted_generation: 8,
            });
            let next = fresh.register_rpc_for_method("invoke");
            assert!(next.try_begin());
            assert!(next.try_settle_reply());
        }
    }

    #[fcp_async_core::runtime::test]
    async fn inventory_publication_refuses_obsolete_warm_fallback_before_process_spawn() {
        use std::sync::atomic::AtomicU64;

        let version = Arc::new(AtomicU64::new(1));
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        invocation.bind_inventory_fence(InventoryDispatchFence {
            version: Arc::clone(&version),
            shutting_down: Arc::new(AtomicBool::new(false)),
            admitted_generation: 1,
        });
        version.store(2, Ordering::SeqCst);
        let config = crate::tests::dispatcher_test_config("fcp.test.revoked-warm:utility:1.0.0");
        let error = crate::SubprocessConnector::spawn_with_placement_and_termination(
            config,
            Arc::new(crate::ResilienceLayer::default()),
            None,
            crate::PlacementOperationClass::BulkPrewarm,
            Some(&invocation),
            None,
            None,
            None,
        )
        .await
        .err()
        .expect("obsolete worker must be refused before trying the unavailable executable");
        assert!(error.to_string().contains("inventory changed"), "{error}");
        assert!(!invocation.is_cancel_requested());
    }

    #[test]
    fn production_registration_preserves_invocation_deadline_and_lifecycle_cap() {
        let started_at = Instant::now();
        let deadline = invocation_deadline(started_at, Some(120_000));
        assert_eq!(
            deadline,
            deadline_after(started_at, Duration::from_secs(60))
        );
        let invocation = NativeInvocationTermination::new(deadline);
        for method in ["invoke", "simulate"] {
            let rpc = invocation.register_rpc_for_method(method);
            assert_eq!(rpc.deadline, deadline, "{method} lost the admitted budget");
            assert!(rpc.try_begin());
            assert!(rpc.try_settle_reply());
        }
        for method in [
            "configure",
            "introspect",
            "handshake",
            "health",
            "self_check",
            "shutdown",
        ] {
            let rpc = invocation.register_rpc_for_method(method);
            assert!(
                rpc.deadline < deadline,
                "{method} must keep the lifecycle cap"
            );
            assert!(rpc.deadline <= deadline_after(Instant::now(), CONNECTOR_RPC_IO_TIMEOUT));
        }

        let short_deadline = deadline_after(Instant::now(), Duration::from_secs(2));
        let short = NativeInvocationTermination::new(short_deadline);
        for method in ["invoke", "simulate", "handshake"] {
            assert_eq!(
                short.register_rpc_for_method(method).deadline,
                short_deadline
            );
        }
        invocation.cancel();
        for method in ["invoke", "simulate", "handshake"] {
            let rpc = invocation.register_rpc_for_method(method);
            assert!(rpc.is_settled());
            assert!(!rpc.try_begin());
        }
    }

    #[test]
    fn abandoned_queued_ticket_cannot_be_selected_or_affect_another_command() {
        let first = NativeRpc::for_io();
        let abandoned = NativeRpc::for_io();
        let stale = abandoned.clone();
        assert!(first.try_begin());
        drop(abandoned.waiter());
        assert!(abandoned.is_settled());
        assert!(!abandoned.try_begin());
        assert!(!first.is_cancelled());
        assert!(first.try_settle_reply());

        let next = NativeRpc::for_io();
        assert!(next.try_begin());
        stale.cancel();
        assert!(!next.is_cancelled());
        assert!(next.try_settle_reply());
    }

    #[test]
    fn expired_queue_deadline_is_not_reset_on_actor_selection() {
        let expired = NativeRpc::new(Instant::now());
        assert!(!expired.try_begin());
        assert!(expired.is_settled());
        assert!(!expired.try_settle_reply());
    }

    #[test]
    fn active_cancellation_requires_retirement_instead_of_reply_settlement() {
        let rpc = NativeRpc::for_io();
        assert!(rpc.try_begin());
        rpc.cancel();
        assert!(!rpc.try_settle_reply());
        assert!(!rpc.is_settled());
    }

    #[test]
    fn cancelled_invocation_cannot_enqueue_a_later_handshake_rpc() {
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        let introspect = invocation.register_rpc();
        assert!(introspect.try_begin());
        assert!(introspect.try_settle_reply());
        invocation.cancel();

        let handshake = invocation.register_rpc();
        assert!(handshake.is_settled());
        assert!(!handshake.try_begin());
        assert!(!invocation.is_finished());
        drop(NativeInvocationWaiter {
            invocation: invocation.clone(),
            returned: false,
            cancelled: false,
            returned_normally: false,
        });
        assert!(invocation.is_finished());
    }

    #[cfg(unix)]
    async fn wait_for_fixture_file(path: &std::path::Path) {
        fcp_async_core::time::timeout(Duration::from_secs(5), async {
            while !path.exists() {
                fcp_async_core::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("native fixture must reach the requested command");
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn production_actor_skips_abandoned_queue_work_and_preserves_rpc_error_transport() {
        use fcp_async_core::channel::oneshot;
        use fcp_async_core::task;
        use serde_json::json;
        use std::collections::BTreeMap;

        let directory = tempfile::tempdir().unwrap();
        let calls = directory.path().join("calls");
        let ready_first = directory.path().join("ready-first");
        let release_first = directory.path().join("release-first");
        let ready_next = directory.path().join("ready-next");
        let release_next = directory.path().join("release-next");
        let environment = BTreeMap::from([
            (
                "NATIVE_RPC_CALLS".to_string(),
                calls.to_string_lossy().into_owned(),
            ),
            (
                "NATIVE_RPC_READY_FIRST".to_string(),
                ready_first.to_string_lossy().into_owned(),
            ),
            (
                "NATIVE_RPC_RELEASE_FIRST".to_string(),
                release_first.to_string_lossy().into_owned(),
            ),
            (
                "NATIVE_RPC_READY_NEXT".to_string(),
                ready_next.to_string_lossy().into_owned(),
            ),
            (
                "NATIVE_RPC_RELEASE_NEXT".to_string(),
                release_next.to_string_lossy().into_owned(),
            ),
        ]);
        let script = r#"
IFS= read -r first || exit 1
printf '%s\n' "$first" > "$NATIVE_RPC_CALLS"
: > "$NATIVE_RPC_READY_FIRST"
while [ ! -f "$NATIVE_RPC_RELEASE_FIRST" ]; do sleep 0.01; done
printf '%s\n' '{"jsonrpc":"2.0","id":"0:0","error":{"code":-32000,"message":"request rejected"}}'
IFS= read -r next || exit 1
printf '%s\n' "$next" >> "$NATIVE_RPC_CALLS"
: > "$NATIVE_RPC_READY_NEXT"
while [ ! -f "$NATIVE_RPC_RELEASE_NEXT" ]; do sleep 0.01; done
printf '%s\n' '{"jsonrpc":"2.0","id":"0:1","result":{"healthy":true}}'
exec sleep 30
"#;
        let runner = ConnectorProcessRunner::spawn(
            "/bin/sh",
            &["-c".to_string(), script.to_string()],
            &environment,
        )
        .await
        .unwrap();
        let (sender, receiver) = mpsc::channel(4);
        let actor = task::try_spawn(run_dispatcher(runner, receiver)).unwrap();

        let first = NativeRpc::for_io();
        let _first_waiter = first.waiter();
        let (first_tx, first_rx) = oneshot::channel();
        sender
            .send(ConnectorRpcRequest {
                method: "first".to_string(),
                params: json!({}),
                response_tx: first_tx,
                rpc: first.clone(),
            })
            .await
            .unwrap();
        wait_for_fixture_file(&ready_first).await;

        let abandoned = NativeRpc::for_io();
        let abandoned_waiter = abandoned.waiter();
        let (abandoned_tx, abandoned_rx) = oneshot::channel();
        sender
            .send(ConnectorRpcRequest {
                method: "abandoned".to_string(),
                params: json!({}),
                response_tx: abandoned_tx,
                rpc: abandoned.clone(),
            })
            .await
            .unwrap();
        drop(abandoned_waiter);
        assert!(abandoned.is_settled());
        assert!(!first.is_cancelled());
        std::fs::write(&release_first, b"").unwrap();
        assert!(first_rx.await.unwrap().unwrap().get("error").is_some());
        assert!(abandoned_rx.await.unwrap().is_err());

        let next = NativeRpc::for_io();
        let _next_waiter = next.waiter();
        let (next_tx, next_rx) = oneshot::channel();
        sender
            .send(ConnectorRpcRequest {
                method: "next".to_string(),
                params: json!({}),
                response_tx: next_tx,
                rpc: next.clone(),
            })
            .await
            .unwrap();
        wait_for_fixture_file(&ready_next).await;
        abandoned.cancel();
        assert!(!next.is_cancelled());
        std::fs::write(&release_next, b"").unwrap();
        assert_eq!(
            next_rx.await.unwrap().unwrap()["result"],
            json!({"healthy": true})
        );
        assert!(!first.transport_retired());
        assert!(!next.transport_retired());
        let methods: Vec<String> = std::fs::read_to_string(calls)
            .unwrap()
            .lines()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line).unwrap()["method"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(methods, vec!["first".to_string(), "next".to_string()]);
        actor.abort();
        let _ = actor.await;
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn draining_rejected_candidate_preserves_fresh_success_and_stop_latch() {
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        let rejected = invocation.register_rpc();
        assert!(rejected.try_begin());
        let mut command = fcp_async_core::process::Command::new("/bin/sh");
        command.args(["-c", "exec sleep 30"]).kill_on_drop(true);
        let child = command.spawn().unwrap();

        let response = invocation.invoke(async {
            let fresh = invocation.register_rpc();
            assert!(fresh.try_begin());
            assert!(fresh.try_settle_reply());
            invocation.ensure_settled().await?;
            assert!(!invocation.is_cancel_requested());
            Ok(InvokeResponse::ok(
                fcp_core::RequestId::random(),
                serde_json::json!({"fresh": true}),
            ))
        });
        let retirement = async {
            // Keep the old candidate Active until the drain actually requests
            // physical cancellation, making the stop-latch regression decisive.
            while !rejected.is_cancelled() {
                fcp_async_core::time::sleep(Duration::from_millis(1)).await;
            }
            rejected.retire(child);
        };
        let (response, ()) = fcp_async_core::time::timeout(
            Duration::from_secs(5),
            futures_util::future::join(response, retirement),
        )
        .await
        .unwrap();
        assert_eq!(
            response.unwrap().result,
            Some(serde_json::json!({"fresh": true}))
        );
        assert!(rejected.is_settled());
        assert!(rejected.transport_retired());
        assert!(!invocation.is_cancel_requested());
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn abandoned_invocation_retains_registration_until_its_child_exits() {
        use fcp_host::{
            CancelReason, CancellationOutcome, CancellationRequest, CancellationScope,
            CleanupBehavior, ConnectorArchetype,
        };

        let controller = Arc::new(CancellationController::new());
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        let registration = controller
            .track_operation(
                "native-drop",
                Some("owner"),
                CancellationScope::new("native", ConnectorArchetype::RequestResponse)
                    .with_deadline_override_ms(Some(60_000))
                    .with_terminator(invocation.terminator()),
            )
            .unwrap();
        invocation.bind_registration(&controller, registration);
        let selected = invocation.register_rpc();
        assert!(selected.try_begin());
        let mut command = fcp_async_core::process::Command::new("/bin/sh");
        command.args(["-c", "exec sleep 30"]).kill_on_drop(true);
        let child = command.spawn().unwrap();
        let request = CancellationRequest {
            operation_id: "native-drop".into(),
            reason: CancelReason::UserRequested,
            cleanup: CleanupBehavior::Checkpoint,
            return_partial: true,
            capability_token: None,
        };
        assert_eq!(
            controller
                .cancel(&request, Some("owner"), chrono::Utc::now())
                .unwrap()
                .outcome,
            CancellationOutcome::Pending
        );
        drop(NativeInvocationWaiter {
            invocation: invocation.clone(),
            returned: false,
            cancelled: false,
            returned_normally: false,
        });
        assert!(selected.is_cancelled());
        let pending = controller
            .cancel(&request, Some("owner"), chrono::Utc::now())
            .unwrap();
        assert_eq!(pending.outcome, CancellationOutcome::Pending);
        assert!(pending.partial_result.is_none());
        assert!(pending.checkpoint.is_none());
        assert!(pending.cleanup_result.is_none());
        assert!(
            controller
                .track_operation(
                    "native-drop",
                    Some("replacement"),
                    CancellationScope::new("new", ConnectorArchetype::RequestResponse),
                )
                .is_err()
        );

        selected.retire(child);
        fcp_async_core::time::timeout(Duration::from_secs(5), selected.wait_for_settlement())
            .await
            .expect("owned child must be observed exited");
        assert!(selected.is_settled());
        assert!(selected.transport_retired());
        assert!(controller.reap_expired(Instant::now()).is_empty());
        let completed = controller
            .cancel(&request, Some("owner"), chrono::Utc::now())
            .unwrap();
        assert_eq!(completed.outcome, CancellationOutcome::Cancelled);
        assert!(completed.partial_result.is_none());
        assert!(completed.checkpoint.is_none());
        assert!(completed.cleanup_result.is_none());
        controller
            .track_operation(
                "native-drop",
                Some("replacement"),
                CancellationScope::new("new", ConnectorArchetype::RequestResponse),
            )
            .unwrap();
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn child_exit_is_required_before_active_retirement_settles() {
        let mut command = fcp_async_core::process::Command::new("/bin/sh");
        command.args(["-c", "exec sleep 30"]).kill_on_drop(true);
        let child = command.spawn().expect("spawn native retirement fixture");
        let rpc = NativeRpc::for_io();
        assert!(rpc.try_begin());
        rpc.cancel();
        assert!(!rpc.is_settled());
        rpc.retire(child);
        rpc.wait_for_settlement().await;
        assert!(rpc.is_settled(), "child must be observed exited");
    }
}

#[cfg(test)]
mod notification_tests {
    use std::future::pending;
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Context, Poll, Wake, Waker};

    use super::*;

    struct WakeProbe {
        wakes: AtomicUsize,
        ownership_locks_free: AtomicBool,
        rpc: Option<Weak<Mutex<RpcState>>>,
        invocation: Option<Weak<InvocationState>>,
    }

    impl WakeProbe {
        fn new(
            rpc: Option<&NativeRpc>,
            invocation: Option<&NativeInvocationTermination>,
        ) -> Arc<Self> {
            Arc::new(Self {
                wakes: AtomicUsize::new(0),
                ownership_locks_free: AtomicBool::new(true),
                rpc: rpc.map(|rpc| Arc::downgrade(&rpc.state)),
                invocation: invocation.map(|invocation| Arc::downgrade(&invocation.state)),
            })
        }

        fn observe(&self) {
            let rpc_free = self
                .rpc
                .as_ref()
                .and_then(Weak::upgrade)
                .is_none_or(|state| state.try_lock().is_ok());
            let invocation_free = self
                .invocation
                .as_ref()
                .and_then(Weak::upgrade)
                .is_none_or(|state| state.commands.try_lock().is_ok());
            self.ownership_locks_free
                .fetch_and(rpc_free && invocation_free, Ordering::SeqCst);
            self.wakes.fetch_add(1, Ordering::SeqCst);
        }

        fn assert_notified(&self) {
            assert!(
                self.wakes.load(Ordering::SeqCst) > 0,
                "cancellation must wake a parked task"
            );
            assert!(
                self.ownership_locks_free.load(Ordering::SeqCst),
                "wake ran under an ownership lock"
            );
        }
    }

    impl Wake for WakeProbe {
        fn wake(self: Arc<Self>) {
            self.observe();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.observe();
        }
    }

    fn poll_once<F: Future>(future: Pin<&mut F>, probe: &Arc<WakeProbe>) -> Poll<F::Output> {
        let waker = Waker::from(Arc::clone(probe));
        future.poll(&mut Context::from_waker(&waker))
    }

    #[fcp_async_core::runtime::test]
    async fn rpc_cancel_notifies_all_parked_listeners_without_timer_progress() {
        let rpc = NativeRpc::new(invocation_deadline(Instant::now(), None));
        assert!(rpc.try_begin());
        let first_probe = WakeProbe::new(Some(&rpc), None);
        let second_probe = WakeProbe::new(Some(&rpc), None);
        let mut first = Box::pin(rpc.cancelled());
        let mut second = Box::pin(rpc.cancelled());
        assert!(poll_once(first.as_mut(), &first_probe).is_pending());
        assert!(poll_once(second.as_mut(), &second_probe).is_pending());

        rpc.cancel();
        first_probe.assert_notified();
        second_probe.assert_notified();
        assert!(poll_once(first.as_mut(), &first_probe).is_ready());
        assert!(poll_once(second.as_mut(), &second_probe).is_ready());
        assert!(!rpc.try_settle_reply());
        assert!(!rpc.is_settled(), "notification is not physical retirement");
    }

    #[fcp_async_core::runtime::test]
    async fn logical_cancel_notifies_command_and_invocation_outside_both_locks() {
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        let rpc = invocation.register_rpc();
        assert!(rpc.try_begin());
        let command_probe = WakeProbe::new(Some(&rpc), Some(&invocation));
        let invocation_probe = WakeProbe::new(Some(&rpc), Some(&invocation));
        let mut command = Box::pin(rpc.cancelled());
        let mut logical = Box::pin(invocation.cancelled());
        assert!(poll_once(command.as_mut(), &command_probe).is_pending());
        assert!(poll_once(logical.as_mut(), &invocation_probe).is_pending());

        invocation.cancel();
        command_probe.assert_notified();
        invocation_probe.assert_notified();
        assert!(poll_once(command.as_mut(), &command_probe).is_ready());
        assert!(poll_once(logical.as_mut(), &invocation_probe).is_ready());
        assert!(!invocation.register_rpc().try_begin());
        let command_wakes = command_probe.wakes.load(Ordering::SeqCst);
        let invocation_wakes = invocation_probe.wakes.load(Ordering::SeqCst);
        invocation.cancel();
        rpc.cancel();
        assert_eq!(command_probe.wakes.load(Ordering::SeqCst), command_wakes);
        assert_eq!(
            invocation_probe.wakes.load(Ordering::SeqCst),
            invocation_wakes
        );
    }

    #[fcp_async_core::runtime::test]
    async fn cancellation_before_subscription_is_sticky() {
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        let rpc = invocation.register_rpc();
        invocation.cancel();
        let probe = WakeProbe::new(Some(&rpc), Some(&invocation));
        let mut command = Box::pin(rpc.cancelled());
        let mut logical = Box::pin(invocation.cancelled());
        assert!(poll_once(command.as_mut(), &probe).is_ready());
        assert!(poll_once(logical.as_mut(), &probe).is_ready());
        assert!(rpc.is_settled());
        assert!(!rpc.try_begin());
    }

    #[fcp_async_core::runtime::test]
    async fn late_cancellation_does_not_signal_a_settled_ticket() {
        let rpc = NativeRpc::new(invocation_deadline(Instant::now(), None));
        assert!(rpc.try_begin());
        assert!(rpc.try_settle_reply());
        let probe = WakeProbe::new(Some(&rpc), None);
        let mut cancelled = Box::pin(rpc.cancelled());
        assert!(poll_once(cancelled.as_mut(), &probe).is_pending());
        rpc.cancel();
        assert!(!rpc.cancellation.is_cancelled());
        assert!(!rpc.is_cancelled());
        assert_eq!(probe.wakes.load(Ordering::SeqCst), 0);
    }

    #[fcp_async_core::runtime::test]
    async fn candidate_drain_does_not_signal_logical_cancellation() {
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        let rejected = invocation.register_rpc();
        let probe = WakeProbe::new(Some(&rejected), Some(&invocation));
        let mut logical = Box::pin(invocation.cancelled());
        assert!(poll_once(logical.as_mut(), &probe).is_pending());
        invocation.cancel_pending_rpcs();
        assert!(rejected.cancellation.is_cancelled());
        assert!(rejected.is_settled());
        assert!(!invocation.state.cancellation.is_cancelled());
        assert!(!invocation.is_cancel_requested());
        assert_eq!(probe.wakes.load(Ordering::SeqCst), 0);
        let fresh = invocation.register_rpc();
        assert!(fresh.try_begin());
        assert!(fresh.try_settle_reply());
    }

    #[fcp_async_core::runtime::test]
    async fn cancel_releases_a_parked_invocation_and_its_owned_future() {
        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Dropped(Arc::clone(&dropped));
        let mut running = Box::pin(invocation.invoke(async move {
            let _guard = guard;
            pending::<HostResult<InvokeResponse>>().await
        }));
        let probe = WakeProbe::new(None, Some(&invocation));
        assert!(poll_once(running.as_mut(), &probe).is_pending());
        invocation.cancel();
        probe.assert_notified();
        assert!(matches!(
            poll_once(running.as_mut(), &probe),
            Poll::Ready(Err(_))
        ));
        assert!(dropped.load(Ordering::SeqCst));
        assert!(invocation.is_finished());
    }

    #[fcp_async_core::runtime::test]
    async fn waiter_abandonment_wakes_only_its_exact_queued_command() {
        let abandoned = NativeRpc::new(invocation_deadline(Instant::now(), None));
        let other = NativeRpc::new(invocation_deadline(Instant::now(), None));
        let abandoned_probe = WakeProbe::new(Some(&abandoned), None);
        let other_probe = WakeProbe::new(Some(&other), None);
        let mut abandoned_stop = Box::pin(abandoned.cancelled());
        let mut other_stop = Box::pin(other.cancelled());
        assert!(poll_once(abandoned_stop.as_mut(), &abandoned_probe).is_pending());
        assert!(poll_once(other_stop.as_mut(), &other_probe).is_pending());
        drop(abandoned.waiter());
        abandoned_probe.assert_notified();
        assert!(abandoned.is_settled());
        assert!(!abandoned.try_begin());
        assert_eq!(other_probe.wakes.load(Ordering::SeqCst), 0);
        assert!(other.try_begin());
        assert!(other.try_settle_reply());
    }

    #[test]
    fn racing_registration_cannot_escape_logical_cancellation() {
        for _ in 0..64 {
            let invocation =
                NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
            let cancelling = invocation.clone();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let other_barrier = Arc::clone(&barrier);
            let thread = std::thread::spawn(move || {
                other_barrier.wait();
                cancelling.cancel();
            });
            barrier.wait();
            let rpc = invocation.register_rpc();
            thread.join().unwrap();
            assert!(rpc.is_settled());
            assert!(rpc.cancellation.is_cancelled());
            assert!(!rpc.try_begin());
        }
    }

    #[fcp_async_core::runtime::test]
    async fn absolute_deadlines_still_wake_without_explicit_cancellation() {
        let deadline = deadline_after(Instant::now(), Duration::from_millis(30));
        let rpc = NativeRpc::new(deadline);
        let invocation = NativeInvocationTermination::new(deadline);
        fcp_async_core::time::timeout(
            Duration::from_secs(3),
            futures_util::future::join(rpc.cancelled(), invocation.cancelled()),
        )
        .await
        .expect("absolute deadline must release both parked waiters");
        assert!(rpc.is_cancelled());
        assert!(invocation.is_cancel_requested());
        assert!(
            !rpc.cancellation.is_cancelled(),
            "deadline is not an explicit cancellation"
        );
        assert!(!invocation.state.cancellation.is_cancelled());
        assert!(!rpc.try_begin());
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn production_dispatcher_honors_longer_invocation_budget() {
        use fcp_async_core::channel::oneshot;
        use std::collections::BTreeMap;

        let script = r#"
IFS= read -r request || exit 1
sleep 11
printf '%s\n' '{"jsonrpc":"2.0","id":"0:0","result":{"completed":true}}'
while IFS= read -r request; do :; done
"#;
        let runner = ConnectorProcessRunner::spawn(
            "/bin/sh",
            &["-c".to_string(), script.to_string()],
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let (sender, receiver) = mpsc::channel(1);
        let actor = fcp_async_core::task::try_spawn(run_dispatcher(runner, receiver)).unwrap();
        // Use the same registration path as rpc_with_termination; a manually
        // constructed ticket would miss an accidental lifecycle cap here.
        let invocation = NativeInvocationTermination::new(deadline_after(
            Instant::now(),
            Duration::from_secs(15),
        ));
        let rpc = invocation.register_rpc_for_method("invoke");
        let _waiter = rpc.waiter();
        let (response_tx, response_rx) = oneshot::channel();
        sender
            .send(ConnectorRpcRequest {
                method: "invoke".to_string(),
                params: serde_json::json!({"operation":"long.running"}),
                response_tx,
                rpc: rpc.clone(),
            })
            .await
            .unwrap();
        let response = fcp_async_core::time::timeout(Duration::from_secs(17), response_rx)
            .await
            .unwrap()
            .unwrap()
            .expect("an 11-second operation fits the admitted 15-second deadline");
        assert_eq!(response["result"]["completed"], true);
        assert!(!rpc.transport_retired());
        assert!(rpc.is_settled());
        drop(sender);
        fcp_async_core::time::timeout(Duration::from_secs(3), actor)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn production_dispatcher_keeps_deadline_and_child_retirement_without_duplicate_timeout() {
        use fcp_async_core::channel::oneshot;
        use std::collections::BTreeMap;

        let runner = ConnectorProcessRunner::spawn(
            "/bin/sh",
            &[
                "-c".to_owned(),
                "IFS= read -r request || exit 1; exec sleep 30".to_owned(),
            ],
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let (sender, receiver) = mpsc::channel(1);
        let actor = fcp_async_core::task::try_spawn(run_dispatcher(runner, receiver)).unwrap();
        let rpc = NativeRpc::new(deadline_after(Instant::now(), Duration::from_secs(1)));
        let _waiter = rpc.waiter();
        let (response_tx, response_rx) = oneshot::channel();
        sender
            .send(ConnectorRpcRequest {
                method: "blocked".to_owned(),
                params: serde_json::json!({}),
                response_tx,
                rpc: rpc.clone(),
            })
            .await
            .unwrap();
        let error = fcp_async_core::time::timeout(Duration::from_secs(5), response_rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        fcp_async_core::time::timeout(Duration::from_secs(3), actor)
            .await
            .unwrap()
            .unwrap();
        assert!(
            rpc.transport_retired(),
            "selected timeout must retire its transport"
        );
        assert!(rpc.is_settled(), "actual child exit is still required");
    }
}

#[cfg(test)]
mod queue_shutdown_tests {
    use fcp_async_core::channel::oneshot;
    use std::io::ErrorKind;

    use super::*;

    fn request(
        rpc: &NativeRpc,
    ) -> (
        ConnectorRpcRequest,
        oneshot::Receiver<std::io::Result<serde_json::Value>>,
    ) {
        let (response_tx, response_rx) = oneshot::channel();
        (
            ConnectorRpcRequest {
                method: "queued".to_owned(),
                params: serde_json::json!({}),
                response_tx,
                rpc: rpc.clone(),
            },
            response_rx,
        )
    }

    #[test]
    fn close_settles_backlog_without_cancelling_a_retry_or_settling_active_work() {
        let (sender, receiver) = mpsc::channel(3);
        let mut queue = NativeRpcQueue(receiver);
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        let queued = invocation.register_rpc();
        let cancelled = NativeRpc::for_io();
        cancelled.cancel();
        let expired = NativeRpc::new(Instant::now());
        let (queued_request, mut queued_response) = request(&queued);
        let (cancelled_request, mut cancelled_response) = request(&cancelled);
        let (expired_request, mut expired_response) = request(&expired);
        sender.try_send(queued_request).unwrap();
        sender.try_send(cancelled_request).unwrap();
        sender.try_send(expired_request).unwrap();
        assert!(!queued.is_settled());

        let active = NativeRpc::for_io();
        assert!(active.try_begin());
        active.reject_queued();
        assert!(
            !active.is_settled(),
            "queue rejection cannot release process custody"
        );
        queue.close();
        assert!(sender.is_closed());
        assert!(sender.is_empty());
        assert!(queued.is_settled() && cancelled.is_settled() && expired.is_settled());
        assert_eq!(
            queued_response.try_recv().unwrap().unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        assert_eq!(
            cancelled_response.try_recv().unwrap().unwrap_err().kind(),
            ErrorKind::Interrupted
        );
        assert_eq!(
            expired_response.try_recv().unwrap().unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        assert!(!queued.transport_retired());
        assert!(!invocation.is_cancel_requested());
        let retry = invocation.register_rpc();
        assert!(
            retry.try_begin(),
            "a rejected worker must not poison the logical invoke"
        );
        assert!(retry.try_settle_reply());
        assert!(active.try_settle_reply());
        queue.close();
        assert!(!queued.try_begin());
    }

    #[fcp_async_core::runtime::test]
    async fn closing_full_queue_rejects_a_parked_sender_without_admitting_its_request() {
        let (sender, receiver) = mpsc::channel(1);
        let queue = NativeRpcQueue(receiver);
        let buffered = NativeRpc::for_io();
        let (buffered_request, buffered_response) = request(&buffered);
        sender.try_send(buffered_request).unwrap();
        let waiting = NativeRpc::for_io();
        let waiter = waiting.waiter();
        let (waiting_request, waiting_response) = request(&waiting);
        let mut send = Box::pin(sender.send(waiting_request));
        assert!(futures_util::poll!(send.as_mut()).is_pending());
        drop(queue);
        let failure = fcp_async_core::time::timeout(Duration::from_secs(1), send)
            .await
            .unwrap()
            .unwrap_err();
        assert!(!failure.0.rpc.is_active());
        drop(failure);
        drop(waiter);
        assert!(waiting.is_settled());
        assert!(waiting_response.await.is_err());
        assert!(buffered.is_settled());
        assert_eq!(
            buffered_response.await.unwrap().unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        assert!(sender.is_closed());
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn dropping_an_unpolled_dispatcher_settles_and_replies_to_queued_work() {
        let runner = ConnectorProcessRunner::spawn(
            "/bin/sh",
            &[
                "-c".to_owned(),
                "IFS= read -r request || exit 0; exit 1".to_owned(),
            ],
            &std::collections::BTreeMap::new(),
        )
        .await
        .unwrap();
        let (sender, receiver) = mpsc::channel(1);
        let rpc = NativeRpc::for_io();
        let (queued, response) = request(&rpc);
        sender.try_send(queued).unwrap();
        let actor = run_dispatcher(runner, receiver);
        drop(actor);
        assert!(
            rpc.is_settled(),
            "cleanup must not require the first actor poll"
        );
        assert!(
            !rpc.transport_retired(),
            "undispatched work never owned the child"
        );
        assert!(sender.is_closed());
        assert_eq!(
            response.await.unwrap().unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn retiring_production_actor_rejects_backlog_and_releases_queued_registration() {
        use fcp_host::{CancellationScope, ConnectorArchetype};

        let directory = tempfile::tempdir().unwrap();
        let ready = directory.path().join("selected");
        let environment = std::collections::BTreeMap::from([(
            "NATIVE_RPC_SELECTED".to_owned(),
            ready.to_string_lossy().into_owned(),
        )]);
        let runner = ConnectorProcessRunner::spawn(
            "/bin/sh",
            &[
                "-c".to_owned(),
                "IFS= read -r request || exit 1; : > \"$NATIVE_RPC_SELECTED\"; exec sleep 30"
                    .to_owned(),
            ],
            &environment,
        )
        .await
        .unwrap();
        let (sender, receiver) = mpsc::channel(2);
        let actor = fcp_async_core::task::try_spawn(run_dispatcher(runner, receiver)).unwrap();
        let active = NativeRpc::for_io();
        let _active_waiter = active.waiter();
        let (selected, selected_response) = request(&active);
        sender.send(selected).await.unwrap();
        fcp_async_core::time::timeout(Duration::from_secs(5), async {
            while !ready.exists() {
                fcp_async_core::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("fixture must receive the selected command");

        let controller = Arc::new(CancellationController::new());
        let invocation =
            NativeInvocationTermination::new(invocation_deadline(Instant::now(), None));
        let registration = controller
            .track_operation(
                "queue-retirement",
                Some("owner"),
                CancellationScope::new("native", ConnectorArchetype::RequestResponse)
                    .with_terminator(invocation.terminator()),
            )
            .unwrap();
        invocation.bind_registration(&controller, registration);
        let queued = invocation.register_rpc();
        let (queued_request, queued_response) = request(&queued);
        sender.send(queued_request).await.unwrap();
        let no_receiver = invocation.register_rpc();
        let (discarded_request, discarded_response) = request(&no_receiver);
        sender.send(discarded_request).await.unwrap();
        drop(discarded_response);
        assert!(!queued.is_settled());
        assert!(!no_receiver.is_settled());
        assert!(active.is_active());
        active.cancel();

        let failure = fcp_async_core::time::timeout(Duration::from_secs(3), queued_response)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.kind(), ErrorKind::BrokenPipe);
        fcp_async_core::time::timeout(Duration::from_secs(5), actor)
            .await
            .unwrap()
            .unwrap();
        assert!(queued.is_settled() && no_receiver.is_settled());
        assert!(!queued.transport_retired() && !no_receiver.transport_retired());
        assert!(!invocation.is_cancel_requested());
        assert!(sender.is_closed());
        assert!(selected_response.await.unwrap().is_err());
        assert!(active.transport_retired());
        assert!(
            active.is_settled(),
            "active custody requires observed child exit"
        );
        drop(NativeInvocationWaiter {
            invocation,
            returned: true,
            cancelled: false,
            returned_normally: true,
        });
        controller
            .track_operation(
                "queue-retirement",
                Some("replacement"),
                CancellationScope::new("replacement", ConnectorArchetype::RequestResponse),
            )
            .expect("undispatched backlog must not strand its operation registration");
    }
}

#[cfg(all(test, unix))]
mod runtime_retirement_tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use fcp_async_core::channel::oneshot;
    use fcp_async_core::task;
    use serde_json::json;

    use super::*;

    async fn wait_for_file(path: &Path) {
        fcp_async_core::time::timeout(Duration::from_secs(5), async {
            while !path.exists() {
                fcp_async_core::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("native fixture reached its observable boundary");
    }

    async fn connector(
        script: &str,
        environment: &BTreeMap<String, String>,
    ) -> Arc<crate::SubprocessConnector> {
        let runner = ConnectorProcessRunner::spawn(
            "/bin/sh",
            &["-c".to_owned(), script.to_owned()],
            environment,
        )
        .await
        .expect("spawn native retirement fixture");
        let retirement = runner.runtime_retirement.clone();
        let events = runner.event_transport.clone();
        let (sender, receiver) = mpsc::channel(4);
        let actor = task::try_spawn(run_dispatcher(runner, receiver)).expect("native actor");
        let mut connector = crate::tests::dispatcher_test_connector(
            "fcp.test.runtime-retirement:utility:1.0.0",
            sender,
            actor,
        );
        let fixture = Arc::get_mut(&mut connector).expect("exclusive connector fixture");
        fixture.runtime_retirement = retirement;
        fixture.event_transport = Some(events);
        connector
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn idle_native_retirement_drains_then_closes_stdin_and_confirms_exit() {
        let directory = tempfile::tempdir().unwrap();
        let ready = directory.path().join("ready");
        let calls = directory.path().join("calls");
        let exited = directory.path().join("exited");
        let environment = BTreeMap::from([
            ("READY".to_owned(), ready.to_string_lossy().into_owned()),
            ("CALLS".to_owned(), calls.to_string_lossy().into_owned()),
            ("EXITED".to_owned(), exited.to_string_lossy().into_owned()),
        ]);
        let connector = connector(
            r#"
: > "$READY"
IFS= read -r request || exit 1
printf '%s\n' "$request" > "$CALLS"
printf '%s\n' '{"jsonrpc":"2.0","id":"0:0","result":{"status":"shutdown"}}'
while IFS= read -r request; do printf '%s\n' "$request" >> "$CALLS"; done
: > "$EXITED"
"#,
            &environment,
        )
        .await;
        let retained = Arc::clone(&connector);
        wait_for_file(&ready).await;
        assert!(!connector.runtime_retirement.is_exited());
        connector
            .retire_runtime(Instant::now() + Duration::from_secs(5))
            .await
            .expect("retirement requires observed process exit");
        assert!(connector.runtime_retirement.is_exited());
        assert!(connector.runner_tx.is_closed());
        assert!(
            exited.exists(),
            "the child must observe input EOF and exit naturally before forced cleanup"
        );
        let calls_before = std::fs::read_to_string(&calls).unwrap();
        let frames: Vec<serde_json::Value> = calls_before
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(frames.len(), 1, "only one shutdown request is permitted");
        assert_eq!(frames[0]["jsonrpc"], "2.0");
        assert_eq!(frames[0]["id"], "0:0");
        assert_eq!(frames[0]["method"], "shutdown");
        let shutdown: ShutdownRequest =
            serde_json::from_value(frames[0]["params"].clone()).unwrap();
        assert_eq!(shutdown.r#type, "shutdown");
        assert!(shutdown.drain);
        assert!(shutdown.deadline_ms > 0 && shutdown.deadline_ms <= 3_000);
        assert_eq!(shutdown.reason.as_deref(), Some("host runtime retirement"));
        retained
            .retire_runtime(Instant::now() + Duration::from_secs(1))
            .await
            .expect("confirmed retirement remains idempotent through retained references");
        fcp_async_core::time::timeout(Duration::from_secs(2), retained.rpc("invoke", json!({})))
            .await
            .expect("a retained reference must fail promptly")
            .expect_err("retained references cannot revive a stopped dispatcher");
        retained
            .event_transport
            .as_ref()
            .unwrap()
            .close_stream("retained-stream")
            .await
            .expect_err("retained stream controls cannot write after shutdown");
        assert_eq!(std::fs::read_to_string(&calls).unwrap(), calls_before);
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn native_retirement_forces_exit_after_failed_or_incomplete_shutdown() {
        for response in [
            None,
            Some("not-json"),
            Some(r#"{"jsonrpc":"2.0","id":"0:0","error":{"code":-32601}}"#),
            Some(r#"{"jsonrpc":"2.0","id":"0:0","result":null}"#),
            Some(r#"{"jsonrpc":"2.0","id":"0:0","result":{},"error":{}}"#),
            Some(r#"{"jsonrpc":"2.0","id":"wrong","result":{}}"#),
            // A correct acknowledgement also fails to prove process exit.
            Some(r#"{"jsonrpc":"2.0","id":"0:0","result":{}}"#),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let calls = directory.path().join("calls");
            let mut environment =
                BTreeMap::from([("CALLS".to_owned(), calls.to_string_lossy().into_owned())]);
            if let Some(response) = response {
                environment.insert("RESPONSE".to_owned(), response.to_owned());
            }
            let connector = connector(
                r#"
IFS= read -r request || exit 1
printf '%s\n' "$request" > "$CALLS"
if [ -n "$RESPONSE" ]; then printf '%s\n' "$RESPONSE"; fi
exec sleep 30
"#,
                &environment,
            )
            .await;
            fcp_async_core::time::timeout(
                Duration::from_secs(2),
                connector.retire_runtime(Instant::now() + Duration::from_millis(750)),
            )
            .await
            .expect("retirement must not renew the original caller deadline")
            .expect("failed shutdown falls back to confirmed physical exit");
            assert!(connector.runtime_retirement.is_exited());
            assert!(connector.runner_tx.is_closed());
            let frame: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&calls).unwrap()).unwrap();
            assert_eq!(frame["method"], "shutdown");
            assert_eq!(frame["params"]["drain"], true);
            assert!(frame["params"]["deadline_ms"].as_u64().unwrap() <= 375);
            connector
                .rpc("invoke", json!({}))
                .await
                .expect_err("forced cleanup cannot reopen a failed dispatcher");
        }
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn native_retirement_accepts_eof_only_after_confirming_physical_exit() {
        let directory = tempfile::tempdir().unwrap();
        let exited = directory.path().join("exited");
        let connector = connector(
            "IFS= read -r request || exit 1; : > \"$EXITED\"; exit 0",
            &BTreeMap::from([("EXITED".to_owned(), exited.to_string_lossy().into_owned())]),
        )
        .await;
        connector
            .retire_runtime(Instant::now() + Duration::from_secs(2))
            .await
            .expect("EOF without an acknowledgement can only succeed with physical exit proof");
        assert!(exited.exists());
        assert!(connector.runtime_retirement.is_exited());
        assert!(connector.runner_tx.is_closed());
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn abandoning_cooperative_shutdown_forces_cleanup_without_reopening_admission() {
        for acknowledge in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let ready = directory.path().join("shutdown-selected");
            let environment = BTreeMap::from([
                ("READY".to_owned(), ready.to_string_lossy().into_owned()),
                ("ACKNOWLEDGE".to_owned(), acknowledge.to_string()),
            ]);
            let connector = connector(
                r#"
IFS= read -r request || exit 1
if [ "$ACKNOWLEDGE" = true ]; then
  printf '%s\n' '{"jsonrpc":"2.0","id":"0:0","result":{}}'
fi
: > "$READY"
exec sleep 30
"#,
                &environment,
            )
            .await;
            let mut stop =
                Box::pin(connector.retire_runtime(Instant::now() + Duration::from_secs(30)));
            assert!(futures_util::poll!(stop.as_mut()).is_pending());
            wait_for_file(&ready).await;
            assert!(connector.runner_tx.is_closed());
            assert!(
                !connector.runtime_retirement.is_exited(),
                "an acknowledgement must not masquerade as a stopped process"
            );
            drop(stop);
            connector
                .runtime_retirement
                .wait_for_exit(Instant::now() + Duration::from_secs(2))
                .await
                .expect("caller cancellation must interrupt the graceful wait immediately");
            assert!(connector.runner_tx.is_closed());
            connector
                .retire_runtime(Instant::now() + Duration::from_secs(1))
                .await
                .expect("a retry observes the same completed retirement");
        }
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn failed_and_naturally_exited_actors_keep_confirmed_retirement_evidence() {
        let failed = connector(
            "IFS= read -r request || exit 1; printf '%s\\n' 'malformed response'; exec sleep 30",
            &BTreeMap::new(),
        )
        .await;
        failed
            .rpc("probe", json!({}))
            .await
            .expect_err("a malformed response must poison and retire its actual child");
        failed
            .retire_runtime(Instant::now() + Duration::from_secs(5))
            .await
            .expect("closed dispatch channel is usable only with retained exit evidence");
        assert!(failed.runtime_retirement.is_exited());
        assert!(failed.runner_tx.is_closed());

        let exited = connector("exit 0", &BTreeMap::new()).await;
        exited
            .runtime_retirement
            .wait_for_exit(Instant::now() + Duration::from_secs(5))
            .await
            .expect("idle dispatcher EOF must transfer and confirm child custody");
        exited
            .retire_runtime(Instant::now() + Duration::from_secs(1))
            .await
            .expect("an already exited actor is a confirmed stop");
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn native_retirement_queue_timeout_never_claims_to_have_stopped_active_work() {
        let directory = tempfile::tempdir().unwrap();
        let ready = directory.path().join("active");
        let release = directory.path().join("release");
        let calls = directory.path().join("calls");
        let environment = BTreeMap::from([
            ("READY".to_owned(), ready.to_string_lossy().into_owned()),
            ("RELEASE".to_owned(), release.to_string_lossy().into_owned()),
            ("CALLS".to_owned(), calls.to_string_lossy().into_owned()),
        ]);
        let script = r#"
IFS= read -r request || exit 1
printf '%s\n' "$request" > "$CALLS"
: > "$READY"
while [ ! -f "$RELEASE" ]; do sleep 0.01; done
printf '%s\n' '{"jsonrpc":"2.0","id":"0:0","result":{"completed":true}}'
IFS= read -r request || exit 1
printf '%s\n' "$request" >> "$CALLS"
printf '%s\n' '{"jsonrpc":"2.0","id":"0:1","result":{"alive":true}}'
IFS= read -r request || exit 0
printf '%s\n' "$request" >> "$CALLS"
printf '%s\n' '{"jsonrpc":"2.0","id":"0:2","result":{}}'
while IFS= read -r request; do exit 2; done
"#;
        let connector = connector(script, &environment).await;
        let active = Arc::clone(&connector);
        let active = task::try_spawn(async move { active.rpc("hold", json!({})).await }).unwrap();
        wait_for_file(&ready).await;
        connector
            .retire_runtime(Instant::now() + Duration::from_millis(30))
            .await
            .expect_err("a queued stop cannot claim an active process already exited");
        assert!(!connector.runtime_retirement.is_exited());
        assert!(!connector.runner_tx.is_closed());
        std::fs::write(&release, b"").unwrap();
        assert_eq!(active.await.unwrap().unwrap(), json!({"completed": true}));
        assert_eq!(
            connector.rpc("ping", json!({})).await.unwrap(),
            json!({"alive": true})
        );
        let methods: Vec<String> = std::fs::read_to_string(&calls)
            .unwrap()
            .lines()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line).unwrap()["method"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(methods, ["hold", "ping"]);
        connector
            .retire_runtime(Instant::now() + Duration::from_secs(5))
            .await
            .expect("a later explicit stop can retire the now-idle process");
        assert!(connector.runtime_retirement.is_exited());
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn dropping_selected_retirement_waiter_and_actor_preserves_exact_child_custody() {
        let runner = ConnectorProcessRunner::spawn(
            "/bin/sh",
            &["-c".to_owned(), "exec sleep 30".to_owned()],
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let retirement = runner.runtime_retirement.clone();
        let (sender, receiver) = mpsc::channel(1);
        let rpc = NativeRpc::new(Instant::now() + Duration::from_secs(5));
        let waiter = rpc.waiter();
        let (response_tx, response_rx) = oneshot::channel();
        sender
            .try_send(ConnectorRpcRequest {
                method: RETIRE_RUNTIME_METHOD.to_owned(),
                params: json!({}),
                response_tx,
                rpc: rpc.clone(),
            })
            .unwrap();
        let mut actor = Box::pin(run_dispatcher(runner, receiver));
        let _ = futures_util::poll!(actor.as_mut());
        assert!(
            rpc.is_active(),
            "the graceful shutdown retains active ownership until exit or forced retirement"
        );
        assert!(
            sender.is_closed(),
            "selection must seal queue admission first"
        );
        drop(response_rx);
        drop(waiter);
        drop(actor);
        assert!(
            rpc.transport_retired(),
            "actor loss must transfer exact child custody"
        );
        retirement
            .wait_for_exit(Instant::now() + Duration::from_secs(5))
            .await
            .expect("caller and dispatcher loss cannot erase exact process custody");
        assert!(retirement.is_exited());
        assert!(rpc.is_settled());
        assert!(sender.is_closed());
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn dropping_unpolled_idle_actor_still_records_and_confirms_process_exit() {
        let runner = ConnectorProcessRunner::spawn(
            "/bin/sh",
            &["-c".to_owned(), "exec sleep 30".to_owned()],
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let retirement = runner.runtime_retirement.clone();
        let (sender, receiver) = mpsc::channel(1);
        drop(run_dispatcher(runner, receiver));
        retirement
            .wait_for_exit(Instant::now() + Duration::from_secs(5))
            .await
            .expect("unpolled actor destruction must retain and reap the idle child");
        assert!(retirement.is_exited());
        assert!(sender.is_closed());
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn native_pool_retirement_stops_retained_and_evicted_processes() {
        let pool = NativePoolRetirement::default();
        let launch = pool.begin_spawn().unwrap();
        let control = connector("exec sleep 30", &BTreeMap::new()).await;
        let checked_out = connector("exec sleep 30", &BTreeMap::new()).await;
        let evicted = connector("exec sleep 30", &BTreeMap::new()).await;
        let evicted_retirement = evicted.runtime_retirement.clone();
        for runtime in [&control, &checked_out, &evicted] {
            launch.record(
                runtime.runner_tx.clone(),
                runtime.runtime_retirement.clone(),
            );
        }
        drop(launch);
        drop(evicted);
        pool.retire(Instant::now() + Duration::from_secs(5))
            .await
            .expect("idle membership is not needed to account for every child");
        assert!(control.runtime_retirement.is_exited());
        assert!(checked_out.runtime_retirement.is_exited());
        assert!(evicted_retirement.is_exited());
        assert!(pool.require_open().is_err());
        assert!(pool.begin_spawn().is_err());
        assert!(control.rpc("health", json!({})).await.is_err());
        assert!(checked_out.rpc("health", json!({})).await.is_err());
        pool.retire(Instant::now() + Duration::from_secs(1))
            .await
            .expect("retained references can repeat a confirmed pool stop");
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn native_pool_retirement_tracks_launches_that_finish_after_an_interrupted_stop() {
        for cancel_waiter in [false, true] {
            let pool = NativePoolRetirement::default();
            let launch = pool.begin_spawn().unwrap();
            let mut stop = Box::pin(pool.retire(Instant::now() + Duration::from_millis(30)));
            assert!(futures_util::poll!(stop.as_mut()).is_pending());
            assert!(pool.require_open().is_err());
            assert!(pool.begin_spawn().is_err());
            if cancel_waiter {
                drop(stop);
            } else {
                stop.await
                    .expect_err("admitted startup still owns launch permission");
            }

            // This launch was admitted before closure. Record its actual child
            // even though the stop waiter has already timed out or disappeared.
            let (sender, receiver) = mpsc::channel(1);
            let runner = ConnectorProcessRunner::spawn_with_pool_tracking(
                std::ffi::OsStr::new("/bin/sh"),
                &["-c".to_owned(), "exec sleep 30".to_owned()],
                &BTreeMap::new(),
                None,
                Some((&launch, sender)),
            )
            .await
            .unwrap();
            let retirement = runner.runtime_retirement.clone();
            drop(run_dispatcher(runner, receiver));
            drop(launch);
            pool.retire(Instant::now() + Duration::from_secs(5))
                .await
                .expect("retry accounts for the late child and waits for physical exit");
            assert!(retirement.is_exited());
            assert!(pool.require_open().is_err());
        }
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn native_pool_retirement_drains_idle_workers_while_preserving_active_results() {
        let directory = tempfile::tempdir().unwrap();
        let ready = directory.path().join("active");
        let release = directory.path().join("release");
        let environment = BTreeMap::from([
            ("READY".to_owned(), ready.to_string_lossy().into_owned()),
            ("RELEASE".to_owned(), release.to_string_lossy().into_owned()),
        ]);
        let active = connector(
            r#"
IFS= read -r request || exit 1
: > "$READY"
while [ ! -f "$RELEASE" ]; do sleep 0.01; done
printf '%s\n' '{"jsonrpc":"2.0","id":"0:0","result":{"completed":true}}'
while IFS= read -r request; do :; done
"#,
            &environment,
        )
        .await;
        let idle = connector("exec sleep 30", &BTreeMap::new()).await;
        let pool = NativePoolRetirement::default();
        let launch = pool.begin_spawn().unwrap();
        for runtime in [&active, &idle] {
            launch.record(
                runtime.runner_tx.clone(),
                runtime.runtime_retirement.clone(),
            );
        }
        drop(launch);
        let caller = Arc::clone(&active);
        let call = task::try_spawn(async move { caller.rpc("hold", json!({})).await }).unwrap();
        wait_for_file(&ready).await;
        let mut stop = Box::pin(pool.retire(Instant::now() + Duration::from_secs(5)));
        assert!(futures_util::poll!(stop.as_mut()).is_pending());
        idle.runtime_retirement
            .wait_for_exit(Instant::now() + Duration::from_secs(4))
            .await
            .expect("one active worker must not hold idle worker retirement behind it");
        assert!(!active.runtime_retirement.is_exited());
        drop(stop);
        assert!(pool.require_open().is_err());
        std::fs::write(&release, b"").unwrap();
        assert_eq!(call.await.unwrap().unwrap(), json!({"completed": true}));
        pool.retire(Instant::now() + Duration::from_secs(5))
            .await
            .expect("a retry closes the same pool after its original work completes");
        assert!(active.runtime_retirement.is_exited());
        assert!(idle.runtime_retirement.is_exited());
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn native_pool_retirement_accounts_for_failed_transport_setup_and_expired_calls() {
        let pool = NativePoolRetirement::default();
        pool.retire(Instant::now())
            .await
            .expect_err("an already expired stop cannot change admission");
        pool.require_open().unwrap();
        let launch = pool.begin_spawn().unwrap();
        let mut command = fcp_async_core::process::Command::new("/bin/sh");
        command.args(["-c", "exec sleep 30"]).kill_on_drop(true);
        let retirement = NativeRuntimeRetirement::default();
        let custody = crate::NativeLaunchCustody {
            child: Some(command.spawn().unwrap()),
            retirement: retirement.clone(),
        };
        let (sender, receiver) = mpsc::channel(1);
        launch.record(sender, retirement.clone());
        // Exercise the same guard that handles stdin/reader/task-admission
        // failures before a ConnectorProcessRunner can be constructed.
        drop(custody);
        drop(receiver);
        drop(launch);
        pool.retire(Instant::now() + Duration::from_secs(5))
            .await
            .expect("partial transport setup still has exact process-exit custody");
        assert!(retirement.is_exited());
    }
}
