//! Owner-authenticated activation of the policy actually used by this host.
//!
//! A bounded, owned worker completes admitted disk transactions even if an HTTP
//! client disconnects. Reads and dispatch fences use the same store as budgets.

use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    routing::{get, post},
};
use fcp_async_core::channel::oneshot;
use fcp_core::ZoneId;
use fcp_host::{
    HostError, HostResult, SignedPolicyActivation, SignedPolicyActivationResult,
    SignedPolicyStatus, SignedPolicyStore,
};

use super::{AppState, map_host_error};

const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const ACTIVATE_BUDGET: Duration = Duration::from_secs(10);

struct ActivationJob {
    request: SignedPolicyActivation,
    queued_at: Instant,
    reply: oneshot::Sender<HostResult<SignedPolicyActivationResult>>,
}

struct Service {
    source: Arc<SignedPolicyStore>,
    writer: mpsc::SyncSender<ActivationJob>,
}

/// These routes must be merged into the existing owner-admin route group.
pub(super) fn routes(source: Option<Arc<SignedPolicyStore>>) -> HostResult<Router<Arc<AppState>>> {
    let Some(source) = source else {
        return Ok(Router::new());
    };
    let (writer, work) = mpsc::sync_channel::<ActivationJob>(8);
    let worker_source = Arc::clone(&source);
    std::thread::Builder::new()
        .name("fcp-policy-activation".to_owned())
        .spawn(move || {
            while let Ok(job) = work.recv() {
                let result = if job.queued_at.elapsed() >= ACTIVATE_BUDGET {
                    Err(HostError::Unavailable(
                        "policy activation expired before persistence began".to_owned(),
                    ))
                } else {
                    worker_source.activate(job.request)
                };
                // A disconnected client never rolls back a durable activation.
                let _ = job.reply.send(result);
            }
        })
        .map_err(|_| {
            HostError::Unavailable("policy activation worker could not start".to_owned())
        })?;
    let service = Arc::new(Service { source, writer });
    Ok(Router::new()
        .route("/rpc/admin/policies/apply", post(apply))
        .route("/rpc/admin/policies/{zone_id}", get(status))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(service))
}

async fn apply(
    State(service): State<Arc<Service>>,
    Json(request): Json<SignedPolicyActivation>,
) -> Result<Json<SignedPolicyActivationResult>, (StatusCode, String)> {
    let (reply, completed) = oneshot::channel();
    service
        .writer
        .try_send(ActivationJob {
            request,
            queued_at: Instant::now(),
            reply,
        })
        .map_err(|_| {
            map_host_error(HostError::Unavailable(
                "policy activation queue is full or unavailable".to_owned(),
            ))
        })?;
    let result = fcp_async_core::time::timeout(ACTIVATE_BUDGET, completed)
        .await
        .map_err(|_| acknowledgement_unavailable())?
        .map_err(|_| acknowledgement_unavailable())?
        .map_err(map_host_error)?;
    Ok(Json(result))
}

fn acknowledgement_unavailable() -> (StatusCode, String) {
    map_host_error(HostError::Unavailable(
        "policy activation acknowledgement unavailable; inspect active policy before retrying"
            .to_owned(),
    ))
}

async fn status(
    State(service): State<Arc<Service>>,
    Path(zone): Path<String>,
) -> Result<Json<SignedPolicyStatus>, (StatusCode, String)> {
    let zone: ZoneId = zone
        .parse()
        .map_err(|_| map_host_error(HostError::InvalidFilter("invalid policy zone".to_owned())))?;
    service
        .source
        .status(&zone)
        .map(Json)
        .map_err(map_host_error)
}

/// An admission and its reserved budget belong to one active policy revision.
/// A subsequent activation invalidates queued work and later host-egress use.
#[derive(Clone)]
pub(super) struct PolicyRevisionFence {
    source: Arc<SignedPolicyStore>,
    zone: ZoneId,
    revision: u64,
}

impl PolicyRevisionFence {
    pub(super) fn capture(state: &AppState, zone: &ZoneId) -> HostResult<Option<Self>> {
        let Some(source) = state.budget.signed_policies() else {
            return Ok(None);
        };
        if !source.manages_zone(zone) {
            return Ok(None);
        }
        let status = source.status(zone)?;
        if !status.initialized || !status.usable || status.revision == 0 {
            return Err(refused());
        }
        // Bind usability to the observed revision without cloning a policy.
        source.require_revision(zone, status.revision)?;
        Ok(Some(Self {
            source: Arc::clone(source),
            zone: zone.clone(),
            revision: status.revision,
        }))
    }

    pub(super) fn require_current(&self) -> HostResult<()> {
        self.source.require_revision(&self.zone, self.revision)
    }
}

fn refused() -> HostError {
    HostError::PreflightFailed(
        "signed zone policy changed or became unavailable after admission".to_owned(),
    )
}

#[cfg(test)]
mod tests;
