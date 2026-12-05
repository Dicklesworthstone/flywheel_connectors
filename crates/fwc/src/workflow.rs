use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, SecondsFormat, Utc};
use fcp_host::{InvocationQueryResponse, InvocationResultBinding, RetainedInvocationResult};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    intent::{self, CompiledIntent, IntentMode, WorkflowTruth},
    readiness::CommandAvailability,
    task_reconcile::{
        self, TaskInvocationAttempt, TaskInvocationCompletion, TaskInvocationCompletionSource,
    },
};

const TASK_SCHEMA_VERSION: u32 = 1;
const PAYLOAD_PLACEHOLDER: &str = "./intent-payload.json";
const TASK_SUBCOMMANDS: &[&str] = &[
    "create",
    "show",
    "list",
    "resolve",
    "ask",
    "advance",
    "bind",
    "approve",
    "run",
    "resume",
    "reconcile",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkflowRequest {
    pub intent: String,
    pub connector_override: Option<String>,
    pub zone_override: Option<String>,
}

impl WorkflowRequest {
    #[must_use]
    pub fn compile(&self, approved: bool) -> CompiledIntent {
        intent::compile(&intent::IntentRequest {
            intent: self.intent.clone(),
            connector_override: self.connector_override.clone(),
            zone_override: self.zone_override.clone(),
            mode: if approved {
                IntentMode::DoApprove
            } else {
                IntentMode::DoSimulate
            },
            host_url: None,
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ApprovalState {
    pub workflow: bool,
    pub approved_at: Option<String>,
    /// Commits approval to the executable steps, bindings and snapshotted input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<TaskDestination>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskDestination {
    pub host: String,
    pub default_zone: String,
}

pub(crate) fn resolve_task_destination(
    compiled: &CompiledIntent,
    explicit_host: Option<&str>,
) -> Result<Option<TaskDestination>> {
    let Some(host) = crate::resolve_host_config(explicit_host)? else {
        return Ok(None);
    };
    let default_zone = crate::resolved_zone(compiled.zone.as_deref(), &host);
    default_zone
        .parse::<fcp_core::ZoneId>()
        .context("invalid workflow zone")?;
    Ok(Some(TaskDestination {
        host: crate::normalize_host_endpoint(&host.endpoint)?,
        default_zone,
    }))
}

fn validate_task_approval_destination(
    compiled: &intent::CompiledIntent,
    bindings: &BTreeMap<String, String>,
    destination: &TaskDestination,
) -> Result<(), TaskAccessError> {
    let refusal = || {
        TaskAccessError::ApprovalInput(
            "A workflow step cannot be bound to the selected host and zone.".to_owned(),
        )
    };
    for step in &compiled.steps {
        let (argv, _) = crate::resolve_step_argv(step, Some(bindings));
        let parsed = <crate::Cli as clap::Parser>::try_parse_from(argv).map_err(|_| refusal())?;
        if let Some(host) = parsed.host
            && crate::normalize_host_endpoint(&host).ok().as_deref() != Some(destination.host.as_str())
        {
            return Err(refusal());
        }
        if let crate::Commands::Invoke(request) | crate::Commands::Simulate(crate::SimulateArgs { request, .. }) =
            parsed.command
            && request
                .zone
                .as_deref()
                .is_some_and(|zone| zone != destination.default_zone.as_str())
        {
            return Err(refusal());
        }
    }
    Ok(())
}

pub(crate) fn approval_plan_digest(
    compiled: &CompiledIntent,
    bindings: &BTreeMap<String, String>,
    payload: Option<&str>,
) -> Result<String> {
    let steps: Vec<_> = compiled
        .steps
        .iter()
        .map(|step| {
            (
                step.ordinal,
                &step.command,
                &step.argv,
                step.side_effecting,
                step.approval_required,
            )
        })
        .collect();
    let encoded = zeroize::Zeroizing::new(serde_json::to_vec(&(
        compiled.chosen_connector.as_ref().map(|connector| &connector.id),
        &compiled.zone,
        steps,
        bindings,
        payload,
    ))?);
    let mut hasher = blake3::Hasher::new_derive_key("fcp.fwc.task-approval-plan.v1");
    hasher.update(&encoded);
    Ok(hasher.finalize().to_hex().to_string())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    /// Revision of the capsule that produced this evidence. Older receipts
    /// remain inspectable after a binding change without driving current state.
    #[serde(default)]
    pub revision: u64,
    pub recorded_at: String,
    pub trigger: String,
    pub mode: String,
    pub status: String,
    pub executed_count: usize,
    pub withheld_count: usize,
    pub stopped_before_side_effect: bool,
    pub execution: Value,
}

/// A capsule is one execution, not an implicit retry instruction. This fence
/// is synced before materialization and survives process interruption, even
/// when the host observed a result the CLI never received.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskExecutionFence {
    pub attempt_id: String,
    pub started_at: String,
    pub trigger: String,
    pub mode: String,
    pub revision: u64,
    pub state: TaskExecutionState,
    /// Resume never starts a new attempt. This generation fences tickets held
    /// before an explicit continuation of the same durable execution.
    #[serde(default)]
    pub resume_generation: u64,
    /// A resume contract is established before the first primitive. Older
    /// attempts remain inspectable but cannot infer a contract after dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_binding: Option<TaskResumeBinding>,
    /// Older capsules retain their fence without inventing a recoverable
    /// identity for requests that may already have reached a host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal: Option<TaskExecutionJournal>,
}

impl TaskExecutionFence {
    /// Public task views retain proof metadata without disclosing explicitly
    /// recovered provider bodies from the private capsule.
    #[must_use]
    pub fn redacted_view(&self) -> Value {
        let mut value = json!({
            "attempt_id": self.attempt_id,
            "started_at": self.started_at,
            "trigger": self.trigger,
            "mode": self.mode,
            "revision": self.revision,
            "state": self.state,
            "resume_generation": self.resume_generation,
            "resume_binding": self.resume_binding,
        });
        if let Some(journal) = &self.journal {
            value["journal"] = json!({
                "steps": journal.steps.iter().map(TaskStepExecution::redacted_view).collect::<Vec<_>>()
            });
        }
        value
    }
}

/// Payload-free commitment to the execution plan, snapshotted input, selected
/// host and zone. Runtime credentials are supplied afresh, never retained here.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskResumeBinding {
    pub version: u32,
    pub plan_digest: String,
    pub host: String,
    pub default_zone: String,
}

impl TaskResumeBinding {
    pub fn new(plan: &Value, host: String, default_zone: String) -> Result<Self> {
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(plan)?);
        let mut hasher = blake3::Hasher::new_derive_key("fcp.fwc.task-resume-plan.v1");
        hasher.update(&bytes);
        let binding = Self {
            version: 1,
            plan_digest: hasher.finalize().to_hex().to_string(),
            host,
            default_zone,
        };
        binding.validate()?;
        Ok(binding)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 1
                && self.plan_digest.len() == 64
                && self
                    .plan_digest
                    .bytes()
                    .all(|byte| { byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) })
                && crate::normalize_host_endpoint(&self.host)
                    .is_ok_and(|normalized| normalized == self.host)
                && self.default_zone.parse::<fcp_core::ZoneId>().is_ok(),
            "workflow resume contract is invalid"
        );
        Ok(())
    }
}

/// Ordered, durable progress for one exact capsule attempt. The plan snapshot
/// remains stable if a later CLI version compiles the same intent differently.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskExecutionJournal {
    pub steps: Vec<TaskStepExecution>,
}

impl TaskExecutionJournal {
    fn matches_plan(&self, plan: &CompiledIntent) -> bool {
        self.steps.len() == plan.steps.len()
            && self.steps.iter().zip(&plan.steps).all(|(saved, planned)| {
                saved.ordinal == planned.ordinal
                    && saved.command == planned.command
                    && saved.side_effecting == planned.side_effecting
            })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskStepExecution {
    pub ordinal: usize,
    pub command: String,
    pub side_effecting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation: Option<TaskInvocationBinding>,
    /// The first exact host observation pins the journal and generation even
    /// while the result remains active, missing, or otherwise uncertain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_attempt: Option<TaskInvocationAttempt>,
    /// Completion metadata supplements the original receipt. It never replaces
    /// a lost result body or supplies input for undispatched downstream work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation: Option<TaskInvocationCompletion>,
    /// Exact response transferred from private host custody only on explicit
    /// output recovery. This never changes the original receipt or permits replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_recovery: Option<TaskRecoveredOutput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// The executor supplies its redacted primitive receipt, never argv with
    /// runtime authority or the request's raw capability token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
}

impl TaskStepExecution {
    fn redacted_view(&self) -> Value {
        let mut value = json!({
            "ordinal": self.ordinal,
            "command": self.command,
            "side_effecting": self.side_effecting,
        });
        if let Some(started_at) = &self.started_at {
            value["started_at"] = json!(started_at);
        }
        if let Some(invocation) = &self.invocation {
            value["invocation"] = json!(invocation);
        }
        if let Some(observed_attempt) = &self.observed_attempt {
            value["observed_attempt"] = json!(observed_attempt);
        }
        if let Some(reconciliation) = &self.reconciliation {
            value["reconciliation"] = json!(reconciliation);
        }
        if let Some(output_recovery) = &self.output_recovery {
            value["output_recovery"] = output_recovery.summary();
        }
        if let Some(finished_at) = &self.finished_at {
            value["finished_at"] = json!(finished_at);
        }
        if let Some(receipt) = &self.receipt {
            value["receipt"] = receipt.clone();
        }
        value
    }

    fn is_untouched(&self) -> bool {
        self.started_at.is_none()
            && self.invocation.is_none()
            && self.observed_attempt.is_none()
            && self.reconciliation.is_none()
            && self.output_recovery.is_none()
            && self.finished_at.is_none()
            && self.receipt.is_none()
    }

    /// The invoke executor durably reserves its request before any effectful
    /// I/O. Only a finished, explicit refusal before that boundary can be
    /// retried. Other primitives qualify only if dispatch never began.
    fn has_retryable_pre_dispatch_failure(&self) -> bool {
        if self.started_at.is_none()
            || self.finished_at.is_none()
            || self.invocation.is_some()
            || self.observed_attempt.is_some()
            || self.reconciliation.is_some()
            || self.output_recovery.is_some()
        {
            return false;
        }
        let Some(receipt) = &self.receipt else {
            return false;
        };
        if validate_step_receipt(self, receipt).is_err() || receipt["status"] != "failed" {
            return false;
        }
        let result = &receipt["result"];
        if result["invoke_attempted"] == true
            || result["execution_fence_retained"] == true
            || result["phase"] == "execution"
            || result.get("response").is_some()
            || result.get("outcome").is_some()
            || result["error"]["type"] == "invoke-outcome-unknown"
        {
            return false;
        }
        if receipt["primitive_dispatched"] == false {
            return true;
        }
        self.command == "invoke"
            && (result["invoke_attempted"] == false
                || (result["phase"] == "preflight" && result["preflight"]["allowed"] == false)
                || (result["phase"] == "input-authoring" && result["status"] == "error")
                || matches!(
                    result["error"]["type"].as_str(),
                    Some(
                        "missing-host-endpoint"
                            | "missing-capability-token"
                            | "invalid-capability-token"
                            | "invalid-approval-token"
                            | "invalid-holder-proof"
                            | "invalid-workflow-auth"
                            | "invalid-workflow-input"
                            | "conflicting-input-sources"
                            | "unreadable-input-file"
                            | "invalid-input-file"
                            | "invalid-inline-input"
                            | "parse-error"
                    )
                ))
    }

    /// A retained refusal or definitive connector failure cannot be replaced
    /// with a later successful host observation.
    #[must_use]
    pub fn completion_conflicts_with_receipt(&self) -> bool {
        receipt_contradicts_completion(self.receipt.as_ref())
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        step_succeeded(self)
            || self.reconciliation.as_ref().is_some_and(|completion| {
                self.invocation.is_some()
                    && self.observed_attempt.as_ref() == Some(&completion.attempt())
                    && !receipt_contradicts_completion(self.receipt.as_ref())
            })
    }
}

/// Private custody of an exact completed response. Host retention expiry limits
/// the transfer, not the lifetime of data already saved by the operator.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRecoveredOutput {
    pub recovered_at: DateTime<Utc>,
    pub result: RetainedInvocationResult,
}

impl TaskRecoveredOutput {
    #[must_use]
    pub fn summary(&self) -> Value {
        json!({
            "version": self.result.version,
            "request_id": self.result.binding.ticket.operation_id,
            "attempt_id": self.result.binding.ticket.attempt_id,
            "response_digest": self.result.response_digest,
            "retained_at": self.result.retained_at,
            "expires_at": self.result.expires_at,
            "recovered_at": self.recovered_at,
            "output_available": true,
        })
    }
}

impl std::fmt::Debug for TaskRecoveredOutput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TaskRecoveredOutput")
            .field("metadata", &self.summary())
            .finish_non_exhaustive()
    }
}

pub use crate::task_reconcile::TaskInvocationBinding;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskExecutionState {
    Pending,
    NeedsReview,
    Completed,
}

impl TaskExecutionState {
    #[must_use]
    pub const fn status(self) -> &'static str {
        match self {
            Self::Pending => "execution-pending",
            Self::NeedsReview => "execution-needs-review",
            Self::Completed => "materialized",
        }
    }
}

#[derive(Debug)]
pub enum TaskAccessError {
    Busy,
    ApprovalInput(String),
    ExecutionBlocked(TaskExecutionState),
}

impl std::fmt::Display for TaskAccessError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApprovalInput(message) => formatter.write_str(message),
            Self::Busy => formatter.write_str("the workflow capsule is already in use"),
            Self::ExecutionBlocked(TaskExecutionState::Completed) => formatter.write_str(
                "this workflow capsule has already executed; inspect its evidence and explicitly create a new task for new work",
            ),
            Self::ExecutionBlocked(_) => formatter.write_str(
                "this workflow capsule may have dispatched effects; reconcile its retained evidence before explicitly resuming untouched remaining work or creating a new task",
            ),
        }
    }
}

impl std::error::Error for TaskAccessError {}

/// A ticket cannot be constructed from CLI input. Finalization must match the
/// exact pending attempt and revision while an exclusive lease is held.
#[derive(Debug)]
pub struct TaskExecutionTicket {
    attempt_id: String,
    revision: u64,
    resume_generation: u64,
    completed_prefix: Vec<TaskStepExecution>,
}

impl TaskExecutionTicket {
    #[must_use]
    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }

    #[must_use]
    pub fn completed_prefix(&self) -> &[TaskStepExecution] {
        &self.completed_prefix
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentifierCandidate {
    pub binding: String,
    pub query: String,
    pub status: String,
    pub connector: Option<String>,
    pub operation_hint: Option<String>,
    pub rationale: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClarificationPrompt {
    pub key: String,
    pub question: String,
    pub rationale: String,
    pub examples: Vec<String>,
    pub suggested_bindings: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolutionReceipt {
    pub recorded_at: String,
    pub trigger: String,
    pub mode: String,
    pub status: String,
    pub status_before: String,
    pub status_after: String,
    pub stop_reason: String,
    pub pass_count: usize,
    pub safe_step_count: usize,
    pub changed: bool,
    pub added_draft_bindings: Vec<String>,
    pub identifier_candidates_added: usize,
    pub evidence_added: usize,
    pub pending_question_key: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ResolutionState {
    pub draft_bindings: BTreeMap<String, String>,
    pub identifier_candidates: Vec<IdentifierCandidate>,
    pub evidence: Vec<String>,
    pub pending_question: Option<ClarificationPrompt>,
    pub history: Vec<ResolutionReceipt>,
}

#[derive(Clone, Debug, Default)]
pub struct ResolutionPatch {
    pub draft_bindings: BTreeMap<String, String>,
    pub identifier_candidates: Vec<IdentifierCandidate>,
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkflowTask {
    pub schema_version: u32,
    #[serde(default)]
    pub revision: u64,
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub capsule_status: String,
    pub request: WorkflowRequest,
    pub bindings: BTreeMap<String, String>,
    pub approval: ApprovalState,
    pub compiled: CompiledIntent,
    pub unresolved_bindings: Vec<String>,
    pub next_actions: Vec<String>,
    #[serde(default)]
    pub resolution: ResolutionState,
    #[serde(default)]
    pub execution_history: Vec<ExecutionReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_fence: Option<TaskExecutionFence>,
}

impl WorkflowTask {
    #[must_use]
    pub fn has_side_effects(&self) -> bool {
        self.compiled.steps.iter().any(|step| step.side_effecting)
    }

    #[must_use]
    pub fn last_execution(&self) -> Option<&ExecutionReceipt> {
        self.execution_history
            .iter()
            .rev()
            .find(|receipt| receipt.revision == self.revision)
    }

    /// Inspect every retained revision. Rebinding a capsule must never hide a
    /// completed or uncertain effect, including evidence written before fences
    /// were introduced.
    #[must_use]
    pub fn execution_blocker(&self) -> Option<TaskExecutionState> {
        self.execution_fence
            .as_ref()
            .map(|fence| fence.state)
            .or_else(|| {
                self.execution_history
                    .iter()
                    .find_map(|receipt| execution_fence_after(&receipt.execution))
            })
    }

    #[must_use]
    pub fn last_resolution(&self) -> Option<&ResolutionReceipt> {
        self.resolution.history.last()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskOverview {
    pub id: String,
    pub capsule_status: String,
    pub workflow_truth: WorkflowTruth,
    pub intent: String,
    pub chosen_connector: Option<String>,
    pub approval_required: bool,
    pub approved: bool,
    pub unresolved_bindings: usize,
    pub pending_question: bool,
    pub resolution_history_count: usize,
    pub last_execution_status: Option<String>,
    pub updated_at: String,
}

#[derive(Clone, Debug)]
pub struct TaskStore {
    root_dir: PathBuf,
}

/// Exclusive ownership of a task from its initial read through final receipt
/// persistence. Every store mutation takes the same stable companion lock.
/// Dropping the lease releases ownership, but never clears a persisted fence.
#[derive(Debug)]
pub struct TaskLease<'a> {
    store: &'a TaskStore,
    task_id: String,
    _lock: File,
}

#[derive(Clone, Debug)]
pub struct AppliedResolution {
    pub task: WorkflowTask,
    pub receipt: ResolutionReceipt,
}

impl TaskStore {
    pub fn discover() -> Result<Self> {
        Ok(Self {
            root_dir: default_state_root()?,
        })
    }

    #[cfg(test)]
    #[must_use]
    pub const fn at_path(path: PathBuf) -> Self {
        Self { root_dir: path }
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Acquire an exclusive OS lock for one canonical task ID without waiting.
    /// Keep the returned lease alive across execution, not only across writes.
    pub fn lock_task(&self, task_id: &str) -> Result<TaskLease<'_>> {
        validate_task_id(task_id)?;
        self.ensure_tasks_dir()?;
        let lock_path = self.task_path(task_id).with_extension("lock");
        ensure_regular_task_file(&lock_path)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(&lock_path)
            .context("could not open workflow capsule lock")?;
        ensure!(
            lock.metadata()?.is_file(),
            "workflow capsule lock must be a regular file"
        );
        ensure_regular_task_file(&lock_path)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(TaskAccessError::Busy.into()),
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(error).context("could not acquire workflow capsule lock");
            }
        }
        Ok(TaskLease {
            store: self,
            task_id: task_id.to_owned(),
            _lock: lock,
        })
    }

    pub fn create(&self, request: WorkflowRequest) -> Result<WorkflowTask> {
        self.ensure_tasks_dir()?;
        let task_id = self.allocate_task_id()?;
        let _lease = self.lock_task(&task_id)?;
        ensure!(
            !self.task_path(&task_id).exists(),
            "workflow capsule already exists"
        );
        let mut task = WorkflowTask {
            schema_version: TASK_SCHEMA_VERSION,
            revision: 0,
            id: task_id,
            created_at: now_rfc3339(),
            updated_at: now_rfc3339(),
            capsule_status: "new".to_owned(),
            compiled: request.compile(false),
            request,
            bindings: BTreeMap::new(),
            approval: ApprovalState::default(),
            unresolved_bindings: Vec::new(),
            next_actions: Vec::new(),
            resolution: ResolutionState::default(),
            execution_history: Vec::new(),
            execution_fence: None,
        };
        recompute_task(&mut task, true);
        self.save(&task)?;
        Ok(task)
    }

    pub fn load(&self, task_id: &str) -> Result<Option<WorkflowTask>> {
        validate_task_id(task_id)?;
        let path = self.task_path(task_id);
        ensure_regular_task_file(&path)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to read workflow capsule `{task_id}`"));
            }
        };
        let mut task: WorkflowTask = serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse workflow capsule `{task_id}`"))?;
        ensure!(
            task.id == task_id,
            "workflow capsule identity does not match its path"
        );
        ensure!(
            task.schema_version == TASK_SCHEMA_VERSION,
            "unsupported workflow capsule schema"
        );
        ensure!(
            task.execution_history
                .iter()
                .all(|receipt| receipt.revision <= task.revision),
            "workflow capsule contains evidence from a future revision"
        );
        if let Some(fence) = &task.execution_fence {
            ensure!(
                fence.revision == task.revision && !fence.attempt_id.is_empty(),
                "workflow execution fence does not match its capsule revision"
            );
            if let Some(binding) = &fence.resume_binding {
                binding.validate()?;
            }
            ensure!(
                fence.resume_generation == 0 || fence.resume_binding.is_some(),
                "resumed workflow execution is missing its original contract"
            );
            if let Some(journal) = &fence.journal {
                validate_execution_journal(journal)?;
                if journal
                    .steps
                    .iter()
                    .any(|step| step.output_recovery.is_some())
                {
                    self.require_private_output_storage(task_id)?;
                }
            }
        }
        recompute_task(&mut task, false);
        Ok(Some(task))
    }

    pub fn list(&self, limit: usize, status_filter: Option<&str>) -> Result<Vec<TaskOverview>> {
        let tasks_dir = self.tasks_dir();
        if !tasks_dir.exists() {
            return Ok(Vec::new());
        }

        let mut tasks = fs::read_dir(&tasks_dir)
            .with_context(|| format!("failed to read task store `{}`", tasks_dir.display()))?
            .filter_map(std::result::Result::ok)
            .filter_map(|entry| {
                entry
                    .file_type()
                    .ok()
                    .filter(std::fs::FileType::is_file)
                    .filter(|_| {
                        entry
                            .path()
                            .extension()
                            .is_some_and(|ext| ext == std::ffi::OsStr::new("json"))
                    })
                    .map(|_| entry)
            })
            .filter_map(|entry| {
                let task_id = entry
                    .path()
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().replace('_', ":"))?;
                self.load(&task_id).ok().flatten()
            })
            .filter(|task| status_filter.is_none_or(|status| task.capsule_status == status))
            .map(|task| {
                let approval_required = task.has_side_effects();
                let last_execution_status =
                    task.last_execution().map(|receipt| receipt.status.clone());
                let unresolved_bindings = task.unresolved_bindings.len();
                let workflow_truth = current_workflow_truth(&task);
                let id = task.id;
                let capsule_status = task.capsule_status;
                let intent = task.request.intent;
                let chosen_connector = task.compiled.chosen_connector.map(|candidate| candidate.id);
                let approved = task.approval.workflow;
                let pending_question = task.resolution.pending_question.is_some();
                let resolution_history_count = task.resolution.history.len();
                let updated_at = task.updated_at;
                TaskOverview {
                    id,
                    capsule_status,
                    workflow_truth,
                    intent,
                    chosen_connector,
                    approval_required,
                    approved,
                    unresolved_bindings,
                    pending_question,
                    resolution_history_count,
                    last_execution_status,
                    updated_at,
                }
            })
            .collect::<Vec<_>>();

        tasks.sort_by(|left, right| right.updated_at.cmp(&left.updated_at));
        tasks.truncate(limit);
        Ok(tasks)
    }

    pub fn bind(
        &self,
        task_id: &str,
        bindings: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Option<WorkflowTask>> {
        self.lock_task(task_id)?.bind(bindings)
    }

    fn bind_locked(
        &self,
        task_id: &str,
        bindings: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Option<WorkflowTask>> {
        let Some(mut task) = self.load(task_id)? else {
            return Ok(None);
        };
        require_unfenced(&task)?;
        let previous_effective_bindings = effective_bindings(&task);
        let mut invalidated_resolution = false;
        let mut approval_should_reset = false;
        let mut execution_should_reset = false;

        for (key, value) in bindings {
            match key.as_str() {
                "connector" => {
                    if task.request.connector_override.as_ref() != Some(&value) {
                        task.request.connector_override = Some(value);
                        invalidated_resolution = true;
                        approval_should_reset = true;
                        execution_should_reset = true;
                    }
                }
                "zone" => {
                    if task.request.zone_override.as_ref() != Some(&value) {
                        task.request.zone_override = Some(value);
                        invalidated_resolution = true;
                        approval_should_reset = true;
                        execution_should_reset = true;
                    }
                }
                _ => {
                    clear_conflicting_payload_bindings(&mut task, &key);
                    task.resolution.draft_bindings.remove(&key);
                    task.resolution
                        .identifier_candidates
                        .retain(|candidate| candidate.binding != key);
                    if previous_effective_bindings.get(&key) != Some(&value) {
                        approval_should_reset = true;
                        execution_should_reset = true;
                    }
                    task.bindings.insert(key, value);
                }
            }
        }

        if invalidated_resolution {
            reset_resolution_state(&mut task);
        }
        if approval_should_reset {
            reset_approval(&mut task);
        }
        if execution_should_reset {
            advance_revision(&mut task)?;
        }

        recompute_task(&mut task, true);
        self.save(&task)?;
        Ok(Some(task))
    }

    pub fn append_resolution(
        &self,
        task_id: &str,
        trigger: &str,
        mode: &str,
        pass_count: usize,
        safe_step_count: usize,
        patch: ResolutionPatch,
    ) -> Result<Option<AppliedResolution>> {
        self.lock_task(task_id)?.append_resolution(
            trigger,
            mode,
            pass_count,
            safe_step_count,
            patch,
        )
    }

    fn append_resolution_locked(
        &self,
        task_id: &str,
        trigger: &str,
        mode: &str,
        pass_count: usize,
        safe_step_count: usize,
        patch: ResolutionPatch,
    ) -> Result<Option<AppliedResolution>> {
        let Some(mut task) = self.load(task_id)? else {
            return Ok(None);
        };
        require_unfenced(&task)?;

        let status_before = task.capsule_status.clone();
        let previous_effective_bindings = effective_bindings(&task);
        let mut changed = false;
        let mut added_draft_bindings = Vec::new();
        let mut identifier_candidates_added = 0;
        let mut evidence_added = 0;

        for (key, value) in patch.draft_bindings {
            if task.bindings.contains_key(&key) {
                continue;
            }
            if task.resolution.draft_bindings.get(&key) == Some(&value) {
                continue;
            }
            task.resolution.draft_bindings.insert(key.clone(), value);
            added_draft_bindings.push(key);
            changed = true;
        }

        for candidate in patch.identifier_candidates {
            if task.bindings.contains_key(&candidate.binding) {
                continue;
            }
            if task
                .resolution
                .identifier_candidates
                .iter()
                .any(|existing| {
                    identifier_candidate_key(existing) == identifier_candidate_key(&candidate)
                })
            {
                continue;
            }
            task.resolution.identifier_candidates.push(candidate);
            identifier_candidates_added += 1;
            changed = true;
        }

        for evidence in patch.evidence {
            if task
                .resolution
                .evidence
                .iter()
                .any(|existing| existing == &evidence)
            {
                continue;
            }
            task.resolution.evidence.push(evidence);
            evidence_added += 1;
            changed = true;
        }

        recompute_task(&mut task, true);
        if changed {
            if effective_bindings(&task) != previous_effective_bindings {
                advance_revision(&mut task)?;
            }
            reset_approval(&mut task);
            recompute_task(&mut task, true);
        }

        let receipt = ResolutionReceipt {
            recorded_at: now_rfc3339(),
            trigger: trigger.to_owned(),
            mode: mode.to_owned(),
            status: if changed {
                "updated".to_owned()
            } else {
                "no-change".to_owned()
            },
            status_before,
            status_after: task.capsule_status.clone(),
            stop_reason: resolution_stop_reason(&task, changed),
            pass_count,
            safe_step_count,
            changed,
            added_draft_bindings,
            identifier_candidates_added,
            evidence_added,
            pending_question_key: task
                .resolution
                .pending_question
                .as_ref()
                .map(|question| question.key.clone()),
        };
        task.resolution.history.push(receipt.clone());
        self.save(&task)?;

        Ok(Some(AppliedResolution { task, receipt }))
    }

    pub fn approve(&self, task_id: &str) -> Result<Option<WorkflowTask>> {
        self.lock_task(task_id)?.approve()
    }

    fn approve_locked(
        &self,
        task_id: &str,
        explicit_host: Option<&str>,
    ) -> Result<Option<WorkflowTask>> {
        let Some(mut task) = self.load(task_id)? else {
            return Ok(None);
        };
        require_unfenced(&task)?;

        task.approval.workflow = true;
        task.approval.approved_at = Some(now_rfc3339());
        recompute_task(&mut task, true);
        let bindings = effective_bindings(&task);
        let payload = crate::load_compiled_workflow_payload(Some(&bindings))
            .map_err(|error| TaskAccessError::ApprovalInput(error.message))?;
        task.approval.destination = resolve_task_destination(&task.compiled, explicit_host)
            .map_err(|_| TaskAccessError::ApprovalInput(
                "The selected workflow host or default zone is invalid.".to_owned(),
            ))?;
        if let Some(destination) = &task.approval.destination {
            validate_task_approval_destination(&task.compiled, &bindings, destination)?;
        }
        task.approval.plan_digest = Some(approval_plan_digest(
            &task.compiled,
            &bindings,
            payload.as_deref(),
        )?);
        self.save(&task)?;
        Ok(Some(task))
    }

    pub fn refresh(&self, task_id: &str) -> Result<Option<WorkflowTask>> {
        self.lock_task(task_id)?.refresh()
    }

    fn refresh_locked(&self, task_id: &str) -> Result<Option<WorkflowTask>> {
        let Some(mut task) = self.load(task_id)? else {
            return Ok(None);
        };

        recompute_task(&mut task, true);
        self.save(&task)?;
        Ok(Some(task))
    }

    pub fn append_execution(
        &self,
        task_id: &str,
        trigger: &str,
        mode: &str,
        execution: Value,
    ) -> Result<Option<WorkflowTask>> {
        self.lock_task(task_id)?
            .append_execution(trigger, mode, execution)
    }

    fn append_execution_locked(
        &self,
        task_id: &str,
        trigger: &str,
        mode: &str,
        execution: Value,
    ) -> Result<Option<WorkflowTask>> {
        let Some(mut task) = self.load(task_id)? else {
            return Ok(None);
        };
        require_unfenced(&task)?;
        append_execution_receipt(&mut task, trigger, mode, execution);
        recompute_task(&mut task, true);
        self.save(&task)?;
        Ok(Some(task))
    }

    fn allocate_task_id(&self) -> Result<String> {
        for _ in 0..8 {
            let candidate = format!("w:{}", &Uuid::new_v4().simple().to_string()[..8]);
            if !self.task_path(&candidate).exists() {
                return Ok(candidate);
            }
        }

        bail!("failed to allocate a unique workflow capsule id after multiple attempts")
    }

    fn save(&self, task: &WorkflowTask) -> Result<()> {
        validate_task_id(&task.id)?;
        self.ensure_tasks_dir()?;
        if task
            .execution_fence
            .as_ref()
            .and_then(|fence| fence.journal.as_ref())
            .is_some_and(|journal| {
                journal
                    .steps
                    .iter()
                    .any(|step| step.output_recovery.is_some())
            })
        {
            self.require_private_output_storage(&task.id)?;
        }
        let final_path = self.task_path(&task.id);
        ensure_regular_task_file(&final_path)?;
        let temp_path = final_path.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&temp_path).with_context(|| {
            format!(
                "failed to create temporary workflow capsule file `{}`",
                temp_path.display()
            )
        })?;
        let mut writer = std::io::BufWriter::new(&file);
        serde_json::to_writer_pretty(&mut writer, task)
            .with_context(|| format!("failed to serialize workflow capsule `{}`", task.id))?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        file.sync_all()?;
        drop(writer);
        drop(file);
        ensure_regular_task_file(&final_path)?;
        fs::rename(&temp_path, &final_path).with_context(|| {
            format!(
                "failed to atomically persist workflow capsule `{}` to `{}`",
                task.id,
                final_path.display()
            )
        })?;
        // A synced temporary file alone does not make its rename durable.
        #[cfg(unix)]
        File::open(self.tasks_dir())?
            .sync_all()
            .context("could not sync workflow capsule directory")?;
        Ok(())
    }

    fn ensure_tasks_dir(&self) -> Result<()> {
        fs::create_dir_all(self.tasks_dir()).with_context(|| {
            format!(
                "failed to create workflow task directory `{}`",
                self.tasks_dir().display()
            )
        })
    }

    /// Output custody requires private regular files and a directory which
    /// another local user cannot replace. Existing public capsules must be
    /// secured explicitly before an authenticated result is requested.
    fn require_private_output_storage(&self, task_id: &str) -> Result<()> {
        validate_task_id(task_id)?;
        ensure!(
            cfg!(unix),
            "task output recovery requires private Unix storage"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};

            let directory = fs::symlink_metadata(self.tasks_dir())?;
            ensure!(
                directory.is_dir() && directory.permissions().mode() & 0o022 == 0,
                "task output recovery requires a protected task directory"
            );
            let task_path = self.task_path(task_id);
            for path in [&task_path, &task_path.with_extension("lock")] {
                let metadata = fs::symlink_metadata(path)?;
                ensure!(
                    metadata.is_file()
                        && !metadata.file_type().is_symlink()
                        && metadata.permissions().mode() & 0o077 == 0
                        && metadata.nlink() == 1,
                    "task output recovery requires private capsule and lock files without additional hard links"
                );
            }
        }
        Ok(())
    }

    fn task_path(&self, task_id: &str) -> PathBuf {
        self.tasks_dir()
            .join(format!("{}.json", task_id.replace(':', "_")))
    }

    fn tasks_dir(&self) -> PathBuf {
        self.root_dir.join("tasks")
    }
}

impl TaskLease<'_> {
    pub fn load(&self) -> Result<Option<WorkflowTask>> {
        self.store.load(&self.task_id)
    }

    pub fn refresh(&self) -> Result<Option<WorkflowTask>> {
        self.store.refresh_locked(&self.task_id)
    }

    pub fn bind(
        &self,
        bindings: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Option<WorkflowTask>> {
        self.store.bind_locked(&self.task_id, bindings)
    }

    pub fn approve(&self) -> Result<Option<WorkflowTask>> {
        self.store.approve_locked(&self.task_id, None)
    }

    pub(crate) fn approve_at_host(&self, host: &str) -> Result<Option<WorkflowTask>> {
        self.store.approve_locked(&self.task_id, Some(host))
    }

    pub fn append_resolution(
        &self,
        trigger: &str,
        mode: &str,
        pass_count: usize,
        safe_step_count: usize,
        patch: ResolutionPatch,
    ) -> Result<Option<AppliedResolution>> {
        self.store.append_resolution_locked(
            &self.task_id,
            trigger,
            mode,
            pass_count,
            safe_step_count,
            patch,
        )
    }

    pub fn append_execution(
        &self,
        trigger: &str,
        mode: &str,
        execution: Value,
    ) -> Result<Option<WorkflowTask>> {
        self.store
            .append_execution_locked(&self.task_id, trigger, mode, execution)
    }

    /// Persist the uncertainty fence before any primitive is dispatched. A
    /// failed write never grants permission to execute. All subsequent task
    /// mutations and new executions remain blocked until this exact attempt is
    /// finalized while the exclusive lease is held.
    pub fn begin_execution(&self, trigger: &str, mode: &str) -> Result<TaskExecutionTicket> {
        self.begin_execution_with_context(trigger, mode, None)
    }

    /// Save the input/host contract and the first fence in the same atomic
    /// write. A crash before the first primitive still has a resumable identity.
    pub fn begin_execution_with_context(
        &self,
        trigger: &str,
        mode: &str,
        binding: Option<&TaskResumeBinding>,
    ) -> Result<TaskExecutionTicket> {
        if let Some(binding) = binding {
            binding.validate()?;
        }
        let mut task = self
            .load()?
            .context("workflow capsule disappeared before execution")?;
        require_unfenced(&task)?;
        ensure!(
            ready_for_execution(&task),
            "workflow capsule is not ready for execution"
        );
        ensure!(
            matches!(trigger, "advance" | "run"),
            "invalid workflow execution trigger"
        );
        ensure!(
            matches!(mode, "simulate" | "approve"),
            "invalid workflow execution mode"
        );
        ensure!(
            mode != "approve" || !task.has_side_effects() || task.approval.workflow,
            "workflow capsule requires approval before side effects"
        );
        let ticket = TaskExecutionTicket {
            attempt_id: Uuid::new_v4().to_string(),
            revision: task.revision,
            resume_generation: 0,
            completed_prefix: Vec::new(),
        };
        task.execution_fence = Some(TaskExecutionFence {
            attempt_id: ticket.attempt_id.clone(),
            started_at: now_rfc3339(),
            trigger: trigger.to_owned(),
            mode: mode.to_owned(),
            revision: task.revision,
            state: TaskExecutionState::Pending,
            resume_generation: 0,
            resume_binding: binding.cloned(),
            journal: Some(TaskExecutionJournal {
                steps: task
                    .compiled
                    .steps
                    .iter()
                    .map(|step| TaskStepExecution {
                        ordinal: step.ordinal,
                        command: step.command.clone(),
                        side_effecting: step.side_effecting,
                        started_at: None,
                        invocation: None,
                        observed_attempt: None,
                        reconciliation: None,
                        output_recovery: None,
                        finished_at: None,
                        receipt: None,
                    })
                    .collect(),
            }),
        });
        recompute_task(&mut task, true);
        self.store.save(&task)?;
        Ok(ticket)
    }

    /// Establish the full resume contract before any work can start. A resumed
    /// caller must match it exactly; an interrupted legacy attempt cannot add
    /// one retroactively to authorize its remaining effects.
    pub fn bind_execution_context(
        &self,
        ticket: &TaskExecutionTicket,
        binding: &TaskResumeBinding,
    ) -> Result<()> {
        binding.validate()?;
        let mut task = self.pending_execution(ticket)?;
        let fence = task
            .execution_fence
            .as_mut()
            .expect("pending fence checked");
        if let Some(original) = &fence.resume_binding {
            ensure!(original == binding, "workflow execution context changed");
            return Ok(());
        }
        ensure!(
            fence.resume_generation == 0
                && fence.journal.as_ref().is_some_and(|journal| {
                    journal.steps.iter().all(|step| step.started_at.is_none())
                }),
            "workflow resume contract must precede every primitive"
        );
        fence.resume_binding = Some(binding.clone());
        self.store.save(&task)
    }

    /// Recover the aggregate after the last safe simulation receipt was saved.
    /// The effect and its entire suffix must still be unstarted.
    pub fn finish_interrupted_simulation(
        &self,
        binding: &TaskResumeBinding,
    ) -> Result<WorkflowTask> {
        binding.validate()?;
        let mut task = self.load()?.context("workflow capsule disappeared")?;
        let fence = task
            .execution_fence
            .as_ref()
            .context("missing simulation fence")?;
        ensure!(
            fence.mode == "simulate"
                && fence.trigger == "advance"
                && fence.state == TaskExecutionState::Pending
                && fence.resume_generation == 0
                && fence.resume_binding.as_ref() == Some(binding)
                && task.execution_history.iter().all(|receipt| {
                    execution_fence_after(&receipt.execution).is_none()
                }),
            "simulation recovery requires the unchanged original pending attempt"
        );
        let journal = fence
            .journal
            .as_ref()
            .context("missing simulation journal")?;
        ensure!(
            journal.matches_plan(&task.compiled),
            "simulation recovery requires the original primitive plan"
        );
        let first_effect = journal
            .steps
            .iter()
            .position(|step| step.side_effecting)
            .context("simulation has no withheld effect")?;
        let (prefix, withheld) = journal.steps.split_at(first_effect);
        ensure!(
            prefix.iter().all(|step| {
                matches!(
                    step.command.as_str(),
                    "list" | "search" | "show" | "ops" | "schema" | "examples" | "simulate"
                ) && step.invocation.is_none()
                    && step_succeeded(step)
            }) && withheld.iter().all(|step| step.started_at.is_none()),
            "simulation recovery requires every safe prefix receipt and an untouched effect suffix"
        );
        let receipts = prefix
            .iter()
            .filter_map(|step| step.receipt.as_ref())
            .collect::<Vec<_>>();
        let withheld_steps = withheld
            .iter()
            .map(|step| {
                json!({
                    "ordinal": step.ordinal,
                    "command": step.command,
                    "side_effecting": step.side_effecting,
                    "status": "withheld",
                })
            })
            .collect::<Vec<_>>();
        let execution = json!({
            "status": "simulated",
            "attempt_id": fence.attempt_id,
            "exit_code": 0,
            "executed_steps": receipts,
            "executed_count": prefix.len(),
            "withheld_steps": withheld_steps,
            "withheld_count": withheld.len(),
            "stopped_before_side_effect": true,
            "recovered_simulation": true,
            "newly_executed_count": 0,
            "automatic_retry_allowed": false,
        });
        ensure!(
            journal_matches_execution(journal, &execution)
                && execution_fence_after(&execution).is_none(),
            "simulation receipts contain uncertain effects"
        );
        task.execution_fence = None;
        append_execution_receipt(&mut task, "resume", "simulate", execution);
        recompute_task(&mut task, true);
        self.store.save(&task)?;
        Ok(task)
    }

    /// Continue the unchanged attempt without replaying completed effects.
    /// An explicit resume may retry only the next primitive's proven
    /// pre-dispatch failure; its original receipt remains in execution history.
    pub fn resume_execution(&self, binding: &TaskResumeBinding) -> Result<TaskExecutionTicket> {
        binding.validate()?;
        let mut task = self
            .load()?
            .context("workflow capsule disappeared before resume")?;
        ensure!(
            task.compiled.status == "ready"
                && task.unresolved_bindings.is_empty()
                && task.resolution.pending_question.is_none(),
            "workflow capsule is not ready to continue"
        );
        ensure!(
            !task.has_side_effects() || task.approval.workflow,
            "workflow capsule requires its original approval before continuation"
        );
        let fence = task
            .execution_fence
            .as_mut()
            .context("workflow capsule has no execution to resume")?;
        ensure!(
            fence.state != TaskExecutionState::Completed
                && fence.mode == "approve"
                && fence.revision == task.revision
                && fence.resume_binding.as_ref() == Some(binding),
            "workflow resume requires an unfinished approved attempt with an unchanged original plan, input, host and zone"
        );
        let journal = fence
            .journal
            .as_mut()
            .context("legacy workflow execution cannot resume")?;
        ensure!(
            journal.matches_plan(&task.compiled),
            "workflow continuation no longer matches its retained primitive plan"
        );
        let prefix_len = journal
            .steps
            .iter()
            .take_while(|step| step.is_complete())
            .count();
        ensure!(
            prefix_len < journal.steps.len(),
            "workflow resume requires remaining work"
        );
        let retry_failed_step = journal.steps[prefix_len].has_retryable_pre_dispatch_failure();
        ensure!(
            prefix_len > 0 || fence.state == TaskExecutionState::Pending || retry_failed_step,
            "workflow resume requires a pending attempt, a proven prefix or a pre-dispatch refusal"
        );
        let untouched_start = prefix_len + usize::from(retry_failed_step);
        ensure!(
            journal.steps[untouched_start..]
                .iter()
                .all(TaskStepExecution::is_untouched),
            "workflow resume can retry only a proven pre-dispatch refusal; reconcile started or uncertain work first"
        );
        fence.resume_generation = fence
            .resume_generation
            .checked_add(1)
            .context("workflow resume generation exhausted")?;
        let restarted_step = retry_failed_step.then(|| {
            let step = &mut journal.steps[prefix_len];
            let previous = step.redacted_view();
            // Archive and reopen in the same atomic save. An interrupted save
            // cannot erase the refusal while leaving an older ticket usable.
            step.started_at = None;
            step.finished_at = None;
            step.receipt = None;
            previous
        });
        fence.state = TaskExecutionState::Pending;
        let ticket = TaskExecutionTicket {
            attempt_id: fence.attempt_id.clone(),
            revision: fence.revision,
            resume_generation: fence.resume_generation,
            completed_prefix: journal.steps[..prefix_len].to_vec(),
        };
        append_execution_receipt(
            &mut task,
            "resume",
            "approve",
            json!({
                "status": "execution-pending",
                "attempt_id": ticket.attempt_id,
                "resume_generation": ticket.resume_generation,
                "completed_prefix_count": prefix_len,
                "retry_after_pre_dispatch_failure": restarted_step,
                "automatic_retry_allowed": false,
            }),
        );
        recompute_task(&mut task, true);
        self.store.save(&task)?;
        Ok(ticket)
    }

    /// Sync the next primitive's identity before even a non-invoke primitive
    /// can run. An interrupted unsupported effect remains visible and fenced.
    pub fn record_step_started(&self, ticket: &TaskExecutionTicket, ordinal: usize) -> Result<()> {
        let mut task = self.pending_execution(ticket)?;
        let journal = pending_journal_mut(&mut task)?;
        let index = journal
            .steps
            .iter()
            .position(|step| step.ordinal == ordinal)
            .context("workflow primitive is not in the retained execution plan")?;
        ensure!(
            journal.steps[..index]
                .iter()
                .all(TaskStepExecution::is_complete),
            "workflow primitive cannot run before earlier receipts are durably successful"
        );
        let step = &mut journal.steps[index];
        ensure!(
            step.started_at.is_none(),
            "workflow primitive has already started; it cannot be dispatched again"
        );
        step.started_at = Some(now_rfc3339());
        recompute_task(&mut task, true);
        self.store.save(&task)
    }

    /// This successful sync is the last permission gate before the caller may
    /// dispatch an invoke. A failed write leaves the capsule fenced and must
    /// prevent the request from being sent.
    pub fn record_invocation_binding(
        &self,
        ticket: &TaskExecutionTicket,
        ordinal: usize,
        binding: TaskInvocationBinding,
    ) -> Result<()> {
        validate_invocation_binding(&binding)?;
        let mut task = self.pending_execution(ticket)?;
        let journal = pending_journal_mut(&mut task)?;
        ensure!(
            journal.steps.iter().all(|step| {
                step.invocation
                    .as_ref()
                    .is_none_or(|existing| existing.request_id != binding.request_id)
            }),
            "workflow request identity is already bound to a primitive"
        );
        let step = journal
            .steps
            .iter_mut()
            .find(|step| step.ordinal == ordinal)
            .context("workflow primitive is not in the retained execution plan")?;
        ensure!(
            step.command == "invoke"
                && step.started_at.is_some()
                && step.finished_at.is_none()
                && step.invocation.is_none(),
            "workflow invocation can only bind once to its pending invoke primitive"
        );
        step.invocation = Some(binding);
        recompute_task(&mut task, true);
        self.store.save(&task)
    }

    /// Save the executor's redacted outcome before the next primitive can run.
    /// The original request binding remains available even when the outcome is
    /// uncertain or the final aggregate workflow receipt is lost.
    pub fn record_step_finished(
        &self,
        ticket: &TaskExecutionTicket,
        ordinal: usize,
        receipt: Value,
    ) -> Result<()> {
        let mut task = self.pending_execution(ticket)?;
        let step = pending_journal_mut(&mut task)?
            .steps
            .iter_mut()
            .find(|step| step.ordinal == ordinal)
            .context("workflow primitive is not in the retained execution plan")?;
        ensure!(
            step.started_at.is_some() && step.finished_at.is_none() && step.receipt.is_none(),
            "workflow primitive receipt does not own an unfinished primitive"
        );
        validate_step_receipt(step, &receipt)?;
        step.finished_at = Some(now_rfc3339());
        step.receipt = Some(receipt);
        recompute_task(&mut task, true);
        self.store.save(&task)
    }

    fn pending_execution(&self, ticket: &TaskExecutionTicket) -> Result<WorkflowTask> {
        let task = self
            .load()?
            .context("workflow capsule disappeared during execution")?;
        let fence = task
            .execution_fence
            .as_ref()
            .context("workflow execution fence is missing")?;
        ensure!(
            fence.state == TaskExecutionState::Pending
                && fence.attempt_id == ticket.attempt_id
                && fence.revision == ticket.revision
                && fence.resume_generation == ticket.resume_generation
                && task.revision == ticket.revision,
            "workflow execution attempt no longer owns the capsule"
        );
        Ok(task)
    }

    /// Pin the first identity-matching host journal and generation before the
    /// caller interprets completion. A pending or unsuccessful observation is
    /// still retained, so a later lookup cannot silently select another attempt.
    pub fn record_invocation_observation(
        &self,
        expected_task_attempt_id: &str,
        ordinal: usize,
        observation: TaskInvocationAttempt,
    ) -> Result<()> {
        let mut task = self.reconciliation_task(expected_task_attempt_id)?;
        let completed = task.execution_fence.as_ref().expect("fence checked").state
            == TaskExecutionState::Completed;
        let step = reconciliation_step_mut(&mut task, ordinal)?;
        ensure!(
            observation.attempt_id > 0,
            "workflow host observation has an invalid attempt generation"
        );
        if let Some(previous) = &step.observed_attempt {
            ensure!(
                previous == &observation,
                "workflow host observation changed its pinned journal or attempt"
            );
            return Ok(());
        }
        ensure!(
            !completed,
            "completed workflow evidence cannot acquire a different host observation"
        );
        step.observed_attempt = Some(observation);
        recompute_task(&mut task, true);
        self.store.save(&task)
    }

    /// Attach already-verified, payload-free completion to the exact pinned
    /// invocation. Original receipts, including lost-response diagnostics, are
    /// preserved. The entire plan must be covered before its fence completes.
    pub fn record_invocation_completion(
        &self,
        expected_task_attempt_id: &str,
        ordinal: usize,
        completion: TaskInvocationCompletion,
    ) -> Result<WorkflowTask> {
        let mut task = self.reconciliation_task(expected_task_attempt_id)?;
        let completed = task.execution_fence.as_ref().expect("fence checked").state
            == TaskExecutionState::Completed;
        let step = reconciliation_step_mut(&mut task, ordinal)?;
        validate_step_completion(step, &completion)?;
        if let Some(previous) = &step.reconciliation {
            ensure!(
                previous == &completion,
                "workflow completion evidence changed after it was retained"
            );
            return Ok(task);
        }
        ensure!(
            !completed,
            "completed workflow evidence cannot acquire a different completion proof"
        );
        step.reconciliation = Some(completion);
        self.save_reconciliation(task, true)
    }

    /// Check output storage before reading or transmitting any admin authority.
    pub fn prepare_output_recovery(&self) -> Result<()> {
        self.store.require_private_output_storage(&self.task_id)
    }

    /// Bind a private result lookup to fresh, unchanged local completion. This
    /// is a read permission only; it cannot authorize another invocation.
    pub fn output_recovery_binding(
        &self,
        expected_task_attempt_id: &str,
        ordinal: usize,
        selected_host: &str,
        observation: &InvocationQueryResponse,
    ) -> Result<InvocationResultBinding> {
        let mut task = self.reconciliation_task(expected_task_attempt_id)?;
        let step = reconciliation_step_mut(&mut task, ordinal)?;
        let completion = step
            .reconciliation
            .as_ref()
            .context("task output recovery requires confirmed completion")?;
        ensure!(
            completion.source == TaskInvocationCompletionSource::LocalFinalized,
            "task output recovery requires executor-local history"
        );
        let actual = task_reconcile::verify_completion(
            step.invocation.as_ref().expect("invocation checked"),
            selected_host,
            &completion.attempt(),
            observation,
        )?;
        ensure!(
            &actual == completion,
            "task completion changed before output recovery"
        );
        InvocationResultBinding::from_record(
            observation
                .invocation
                .as_ref()
                .context("task result has no local invocation record")?,
        )
        .map_err(Into::into)
    }

    /// Transfer a verified response into the capsule without replacing original
    /// receipts, widening authority, or clearing the execution fence.
    pub fn record_invocation_output(
        &self,
        expected_task_attempt_id: &str,
        ordinal: usize,
        selected_host: &str,
        observation: &InvocationQueryResponse,
        result: &RetainedInvocationResult,
    ) -> Result<WorkflowTask> {
        self.prepare_output_recovery()?;
        let binding = self.output_recovery_binding(
            expected_task_attempt_id,
            ordinal,
            selected_host,
            observation,
        )?;
        let recovered_at = Utc::now();
        result.validate(&binding, recovered_at)?;
        let mut task = self.reconciliation_task(expected_task_attempt_id)?;
        let saved_at: DateTime<Utc> = task
            .updated_at
            .parse()
            .context("task output recovery requires a valid save timestamp")?;
        ensure!(
            recovered_at >= saved_at,
            "task output recovery clock moved backward"
        );
        let step = reconciliation_step_mut(&mut task, ordinal)?;
        if let Some(previous) = &step.output_recovery {
            ensure!(
                previous.result.binding == binding
                    && previous.result.response_digest == result.response_digest,
                "task output recovery cannot replace a previous result"
            );
            return Ok(task);
        }
        step.output_recovery = Some(TaskRecoveredOutput {
            recovered_at,
            result: result.clone(),
        });
        validate_step_output(step)?;
        validate_recovered_output_size(pending_journal_mut(&mut task)?)?;
        self.save_reconciliation(task, true)
    }

    /// Finish from retained evidence only. This also recovers a lost aggregate
    /// receipt when every primitive outcome was already saved successfully.
    /// Unstarted, unsupported, or uncertain steps remain fenced for review.
    pub fn finish_reconciliation(&self, expected_task_attempt_id: &str) -> Result<WorkflowTask> {
        let task = self.reconciliation_task(expected_task_attempt_id)?;
        if task.execution_fence.as_ref().expect("fence checked").state
            == TaskExecutionState::Completed
        {
            return Ok(task);
        }
        self.save_reconciliation(task, false)
    }

    fn reconciliation_task(&self, expected_task_attempt_id: &str) -> Result<WorkflowTask> {
        let task = self
            .load()?
            .context("workflow capsule disappeared before reconciliation")?;
        let fence = task
            .execution_fence
            .as_ref()
            .context("workflow capsule has no retained execution attempt")?;
        ensure!(
            fence.attempt_id == expected_task_attempt_id && fence.revision == task.revision,
            "workflow reconciliation no longer owns the retained attempt and revision"
        );
        ensure!(
            fence.journal.is_some(),
            "legacy workflow execution has no exact primitive identities to reconcile"
        );
        Ok(task)
    }

    fn save_reconciliation(
        &self,
        mut task: WorkflowTask,
        force_write: bool,
    ) -> Result<WorkflowTask> {
        let fence = task.execution_fence.as_ref().expect("fence checked");
        let journal = fence.journal.as_ref().expect("journal checked");
        let completed_count = journal
            .steps
            .iter()
            .filter(|step| step.is_complete())
            .count();
        let unresolved_count = journal.steps.len() - completed_count;
        let recovered_count = journal
            .steps
            .iter()
            .filter(|step| step.output_recovery.is_some())
            .count();
        let completed = unresolved_count == 0;
        let state = if completed {
            TaskExecutionState::Completed
        } else {
            TaskExecutionState::NeedsReview
        };
        let executed_steps = journal
            .steps
            .iter()
            .filter_map(|step| step.receipt.as_ref())
            .collect::<Vec<_>>();
        let reconciled_steps = journal
            .steps
            .iter()
            .filter_map(|step| {
                step.reconciliation.as_ref().map(|completion| {
                    json!({
                        "ordinal": step.ordinal,
                        "command": step.command,
                        "request_id": step.invocation.as_ref().map(|binding| &binding.request_id),
                        "host": step.invocation.as_ref().map(|binding| &binding.host),
                        "completion": completion,
                        "output_recovery": step.output_recovery.as_ref().map(TaskRecoveredOutput::summary),
                    })
                })
            })
            .collect::<Vec<_>>();
        let unresolved_steps = journal
            .steps
            .iter()
            .filter(|step| !step.is_complete())
            .map(|step| {
                json!({
                    "ordinal": step.ordinal,
                    "command": step.command,
                    "side_effecting": step.side_effecting,
                    "started": step.started_at.is_some(),
                    "request_id": step.invocation.as_ref().map(|binding| &binding.request_id),
                    "observed_attempt": step.observed_attempt,
                })
            })
            .collect::<Vec<_>>();
        let execution = json!({
            "status": if completed { "materialized" } else { "execution-needs-review" },
            "reconciliation_status": if completed { "completed" } else if completed_count > 0 { "partial" } else { "unresolved" },
            "attempt_id": fence.attempt_id,
            "planned_count": journal.steps.len(),
            "completed_count": completed_count,
            "unresolved_count": unresolved_count,
            "executed_count": executed_steps.len(),
            "executed_steps": executed_steps,
            "reconciled_steps": reconciled_steps,
            "unresolved_steps": unresolved_steps,
            "automatic_retry_allowed": false,
            "completion_only": recovered_count == 0,
            "outputs_reconstructed": false,
            "recovered_output_count": recovered_count,
        });
        let unchanged = fence.state == state
            && task.last_execution().is_some_and(|receipt| {
                receipt.trigger == "reconcile" && receipt.execution == execution
            });
        if force_write || !unchanged {
            task.execution_fence.as_mut().expect("fence checked").state = state;
            append_execution_receipt(&mut task, "reconcile", "observe", execution);
            recompute_task(&mut task, true);
            self.store.save(&task)?;
        }
        Ok(task)
    }

    /// Save the terminal evidence and the fence transition in one atomic write.
    /// A complete materialized result consumes the capsule. Unknown or partial
    /// effects require review; a definite pre-effect failure or simulation may
    /// be corrected and tried again. This does not prove provider rollback or
    /// provide an external exactly-once guarantee.
    pub fn finish_execution(
        &self,
        ticket: &TaskExecutionTicket,
        execution: Value,
    ) -> Result<Option<WorkflowTask>> {
        let Some(mut task) = self.load()? else {
            return Ok(None);
        };
        let fence = task
            .execution_fence
            .as_ref()
            .context("workflow execution fence is missing")?;
        ensure!(
            fence.state == TaskExecutionState::Pending
                && fence.attempt_id == ticket.attempt_id
                && fence.revision == ticket.revision
                && fence.resume_generation == ticket.resume_generation
                && task.revision == ticket.revision,
            "workflow execution attempt no longer owns the capsule"
        );
        let trigger = fence.trigger.clone();
        let mode = fence.mode.clone();
        let mut next_state = execution_fence_after(&execution);
        if let Some(journal) = &fence.journal
            && ((next_state == Some(TaskExecutionState::Completed)
                && (!journal.steps.iter().all(TaskStepExecution::is_complete)
                    || !journal_matches_execution(journal, &execution)))
                || (journal.steps.iter().any(|step| step.started_at.is_some())
                    && !journal_matches_execution(journal, &execution)))
        {
            // A lost incremental receipt or contradictory aggregate must not
            // hide already-dispatched work or falsely complete a partial plan.
            next_state = Some(TaskExecutionState::NeedsReview);
        }
        if next_state.is_none() && ticket.resume_generation > 0 {
            next_state = Some(TaskExecutionState::NeedsReview);
        }
        if let Some(state) = next_state {
            task.execution_fence
                .as_mut()
                .expect("fence checked above")
                .state = state;
        } else {
            task.execution_fence = None;
        }
        append_execution_receipt(
            &mut task,
            if ticket.resume_generation > 0 {
                "resume"
            } else {
                &trigger
            },
            &mode,
            execution,
        );
        recompute_task(&mut task, true);
        self.store.save(&task)?;
        Ok(Some(task))
    }
}

fn pending_journal_mut(task: &mut WorkflowTask) -> Result<&mut TaskExecutionJournal> {
    task.execution_fence
        .as_mut()
        .and_then(|fence| fence.journal.as_mut())
        .context("workflow execution has no retained primitive identities")
}

fn reconciliation_step_mut(
    task: &mut WorkflowTask,
    ordinal: usize,
) -> Result<&mut TaskStepExecution> {
    let step = pending_journal_mut(task)?
        .steps
        .iter_mut()
        .find(|step| step.ordinal == ordinal)
        .context("workflow reconciliation primitive is not in the retained plan")?;
    ensure!(
        step.command == "invoke" && step.started_at.is_some() && step.invocation.is_some(),
        "workflow primitive has no exact dispatched invocation to reconcile"
    );
    Ok(step)
}

fn step_succeeded(step: &TaskStepExecution) -> bool {
    step.receipt.as_ref().is_some_and(|receipt| {
        receipt["status"] == "executed"
            && receipt["exit_code"] == 0
            && receipt["primitive_dispatched"] == true
            && (step.command != "invoke"
                || (receipt["result"]["error"]["type"] != "invoke-outcome-unknown"
                    && !matches!(
                        receipt["result"]["outcome"].as_str(),
                        Some("unknown" | "outcome_unknown")
                    )
                    && !receipt_contradicts_completion(Some(receipt))))
    })
}

fn receipt_contradicts_completion(receipt: Option<&Value>) -> bool {
    let Some(receipt) = receipt else {
        return false;
    };
    let result = &receipt["result"];
    let unknown = result["error"]["type"] == "invoke-outcome-unknown"
        || matches!(
            result["outcome"].as_str(),
            Some("unknown" | "outcome_unknown")
        );
    receipt["primitive_dispatched"] == false
        || result["invoke_attempted"] == false
        || matches!(
            result["phase"].as_str(),
            Some("preflight" | "input-authoring")
        )
        || result["response"]["status"] == "error"
        || result["response"]
            .get("error")
            .is_some_and(|error| !error.is_null())
        || (result["phase"] == "execution" && result["status"] == "error" && !unknown)
}

fn validate_step_completion(
    step: &TaskStepExecution,
    completion: &TaskInvocationCompletion,
) -> Result<()> {
    ensure!(
        step.command == "invoke"
            && step.invocation.is_some()
            && step.started_at.is_some()
            && completion.attempt_id > 0
            && step.observed_attempt.as_ref() == Some(&completion.attempt())
            && completion.finished_at >= completion.admitted_at,
        "workflow completion does not match its durably pinned invocation attempt"
    );
    ensure!(
        !receipt_contradicts_completion(step.receipt.as_ref()),
        "workflow completion contradicts a retained definitive primitive outcome"
    );
    ensure!(
        [
            completion.receipt_id.as_deref(),
            completion.audit_event_id.as_deref()
        ]
        .into_iter()
        .flatten()
        .all(|value| {
            !value.trim().is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
        }),
        "workflow completion contains invalid evidence references"
    );
    Ok(())
}

fn validate_step_output(step: &TaskStepExecution) -> Result<()> {
    let recovery = step
        .output_recovery
        .as_ref()
        .context("task output recovery is missing its retained response")?;
    let invocation = step
        .invocation
        .as_ref()
        .context("task output recovery has no original invocation binding")?;
    let completion = step
        .reconciliation
        .as_ref()
        .context("task output recovery has no confirmed completion")?;
    validate_step_completion(step, completion)?;
    let binding = &recovery.result.binding;
    ensure!(
        completion.source == TaskInvocationCompletionSource::LocalFinalized
            && binding.ticket.operation_id == invocation.request_id
            && binding.ticket.attempt_id == completion.attempt_id
            && binding.admitted_at == completion.admitted_at
            && binding.finished_at == completion.finished_at
            && Some(&binding.audit_event_id) == completion.audit_event_id.as_ref()
            && binding.connector_id == invocation.connector_id
            && binding.operation == invocation.operation
            && binding.zone_id == invocation.zone_id
            && invocation
                .principal
                .as_ref()
                .is_none_or(|principal| principal == &binding.principal)
            && binding.transport_idempotency == invocation.transport_idempotency
            && recovery
                .result
                .response
                .receipt_id
                .as_ref()
                .map(ToString::to_string)
                == completion.receipt_id,
        "task recovered output does not match its confirmed invocation"
    );
    recovery.result.validate(binding, recovery.recovered_at)?;
    Ok(())
}

fn validate_recovered_output_size(journal: &TaskExecutionJournal) -> Result<()> {
    let mut bytes = 0_u64;
    for output in journal
        .steps
        .iter()
        .filter_map(|step| step.output_recovery.as_ref())
    {
        let encoded = serde_json::to_vec(output)?;
        bytes = bytes
            .checked_add(u64::try_from(encoded.len())?)
            .context("task recovered output size overflow")?;
        ensure!(
            bytes <= fcp_host::INVOCATION_RESULT_MAX_TOTAL_BYTES,
            "task recovered output exceeds the aggregate custody limit"
        );
    }
    Ok(())
}

fn validate_invocation_binding(binding: &TaskInvocationBinding) -> Result<()> {
    let valid_metadata = |value: &str| {
        !value.trim().is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
    };
    ensure!(
        [
            binding.request_id.as_str(),
            binding.host.as_str(),
            binding.connector_id.as_str(),
            binding.operation.as_str(),
            binding.zone_id.as_str(),
        ]
        .into_iter()
        .all(valid_metadata)
            && binding.principal.as_deref().is_none_or(valid_metadata),
        "workflow invocation binding contains invalid identity metadata"
    );
    ensure!(
        crate::normalize_host_endpoint(&binding.host)
            .is_ok_and(|normalized| normalized == binding.host),
        "workflow invocation binding requires a normalized credential-free host endpoint"
    );
    ensure!(
        [
            &binding.transport_idempotency.scope_digest,
            &binding.transport_idempotency.effect_digest,
        ]
        .into_iter()
        .all(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }),
        "workflow invocation binding has invalid transport digests"
    );
    Ok(())
}

fn validate_step_receipt(step: &TaskStepExecution, receipt: &Value) -> Result<()> {
    ensure!(
        receipt["ordinal"].as_u64() == u64::try_from(step.ordinal).ok()
            && receipt["command"] == step.command
            && receipt["side_effecting"] == step.side_effecting
            && receipt["primitive_dispatched"].is_boolean()
            && receipt["result"].is_object(),
        "workflow primitive receipt does not match its retained identity"
    );
    let status = receipt["status"].as_str();
    ensure!(
        receipt["exit_code"].as_u64().is_some_and(|code| {
            code <= u64::from(u8::MAX)
                && ((status == Some("executed") && code == 0)
                    || (status == Some("failed") && code != 0))
        }),
        "workflow primitive receipt has inconsistent outcome metadata"
    );
    if let Some(binding) = &step.invocation {
        // Normal invokes retain the request identity inside `request` and the
        // response envelope. Unknown outcomes also repeat it at the top level
        // and in the inspection hint. Every present identity must agree.
        let request_ids = [
            "/result/request_id",
            "/result/request/request_id",
            "/result/response/id",
            "/result/inspection/operation_id",
        ]
        .into_iter()
        .filter_map(|pointer| receipt.pointer(pointer))
        .collect::<Vec<_>>();
        ensure!(
            receipt["primitive_dispatched"] == true
                && !request_ids.is_empty()
                && request_ids
                    .iter()
                    .all(|id| id.as_str() == Some(binding.request_id.as_str())),
            "workflow primitive receipt contradicts its dispatched request identity"
        );
    }
    Ok(())
}

fn validate_execution_journal(journal: &TaskExecutionJournal) -> Result<()> {
    let mut ordinals = BTreeSet::new();
    let mut request_ids = BTreeSet::new();
    for step in &journal.steps {
        ensure!(
            ordinals.insert(step.ordinal)
                && !step.command.is_empty()
                && (step.started_at.is_some()
                    || (step.invocation.is_none() && step.finished_at.is_none()))
                && step.finished_at.is_some() == step.receipt.is_some(),
            "workflow execution journal has inconsistent primitive state"
        );
        if let Some(binding) = &step.invocation {
            ensure!(
                step.command == "invoke" && request_ids.insert(binding.request_id.as_str()),
                "workflow execution journal has an ambiguous invocation identity"
            );
            validate_invocation_binding(binding)?;
        }
        if let Some(observation) = &step.observed_attempt {
            ensure!(
                step.invocation.is_some() && observation.attempt_id > 0,
                "workflow execution journal has an invalid host attempt pin"
            );
        }
        if let Some(completion) = &step.reconciliation {
            validate_step_completion(step, completion)?;
        }
        if step.output_recovery.is_some() {
            validate_step_output(step)?;
        }
        if let Some(receipt) = &step.receipt {
            validate_step_receipt(step, receipt)?;
        }
    }
    validate_recovered_output_size(journal)?;
    Ok(())
}

fn journal_matches_execution(journal: &TaskExecutionJournal, execution: &Value) -> bool {
    if journal
        .steps
        .iter()
        .any(|step| step.started_at.is_some() && step.receipt.is_none() && !step.is_complete())
    {
        return false;
    }
    let Some(executed) = execution["executed_steps"].as_array() else {
        return false;
    };
    journal
        .steps
        .iter()
        .filter_map(|step| step.receipt.as_ref())
        .eq(executed)
}

fn validate_task_id(task_id: &str) -> Result<()> {
    ensure!(
        task_id.strip_prefix("w:").is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix.len() <= 64
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }),
        "invalid workflow capsule id; expected w:<lowercase-id>"
    );
    Ok(())
}

fn ensure_regular_task_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "workflow capsule artifacts must be regular files, not symlinks"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("could not inspect workflow capsule artifact"),
    }
    Ok(())
}

fn require_unfenced(task: &WorkflowTask) -> Result<()> {
    if let Some(state) = task.execution_blocker() {
        return Err(TaskAccessError::ExecutionBlocked(state).into());
    }
    Ok(())
}

fn append_execution_receipt(task: &mut WorkflowTask, trigger: &str, mode: &str, execution: Value) {
    task.execution_history.push(ExecutionReceipt {
        revision: task.revision,
        recorded_at: now_rfc3339(),
        trigger: trigger.to_owned(),
        mode: mode.to_owned(),
        status: execution["status"].as_str().unwrap_or("unknown").to_owned(),
        executed_count: execution["executed_count"]
            .as_u64()
            .and_then(|count| usize::try_from(count).ok())
            .unwrap_or_default(),
        withheld_count: execution["withheld_count"]
            .as_u64()
            .and_then(|count| usize::try_from(count).ok())
            .unwrap_or_default(),
        stopped_before_side_effect: execution["stopped_before_side_effect"]
            .as_bool()
            .unwrap_or(false),
        execution,
    });
}

fn execution_fence_after(execution: &Value) -> Option<TaskExecutionState> {
    match execution["status"].as_str() {
        Some("materialized") => return Some(TaskExecutionState::Completed),
        Some("simulated" | "stopped-on-primitive-error") => {}
        _ => return Some(TaskExecutionState::NeedsReview),
    }
    let Some(steps) = execution["executed_steps"].as_array() else {
        // Historical simulation receipts did not always retain the full
        // primitive array. An incomplete failed execution is not safe to retry.
        return (execution["status"] != "simulated"
            && execution["executed_count"].as_u64() != Some(0))
        .then_some(TaskExecutionState::NeedsReview);
    };
    if execution["executed_count"]
        .as_u64()
        .is_some_and(|count| count != steps.len() as u64)
    {
        return Some(TaskExecutionState::NeedsReview);
    }
    for step in steps {
        let result = &step["result"];
        // A deadline refusal after durable reservation keeps its exact
        // identity and fence even though this attempt sent no invocation.
        if result["execution_fence_retained"] == true
            || result["error"]["type"] == "invoke-outcome-unknown"
            || result["outcome"] == "unknown"
        {
            return Some(TaskExecutionState::NeedsReview);
        }
        if step["primitive_dispatched"] == false {
            if result["phase"] == "execution" || result.get("response").is_some() {
                return Some(TaskExecutionState::NeedsReview);
            }
            continue;
        }
        let (Some(side_effecting), Some(command)) =
            (step["side_effecting"].as_bool(), step["command"].as_str())
        else {
            return Some(TaskExecutionState::NeedsReview);
        };
        let effectful = side_effecting || command == "invoke";
        if !effectful {
            continue;
        }
        if execution["status"] == "simulated"
            && step["side_effecting"] == false
            && result["status"] == "ok"
        {
            continue;
        }
        if result["phase"] == "execution" || result.get("response").is_some() {
            return Some(TaskExecutionState::NeedsReview);
        }
        // Refuse malformed/unknown evidence by default. Only known pre-effect
        // refusals can release the fence; a connector error is not a rollback.
        let refused = result["invoke_attempted"] == false
            || (result["phase"] == "preflight" && result["preflight"]["allowed"] == false)
            || (result["phase"] == "input-authoring" && result["status"] == "error")
            || matches!(
                result["error"]["type"].as_str(),
                Some(
                    "missing-host-endpoint"
                        | "missing-capability-token"
                        | "invalid-capability-token"
                        | "invalid-approval-token"
                        | "invalid-holder-proof"
                        | "invalid-workflow-auth"
                        | "invalid-workflow-input"
                        | "conflicting-input-sources"
                        | "unreadable-input-file"
                        | "invalid-input-file"
                        | "invalid-inline-input"
                        | "parse-error"
                )
            );
        if !refused {
            return Some(TaskExecutionState::NeedsReview);
        }
    }
    None
}

pub fn validate_binding_entries(entries: &[String]) -> Result<Vec<(String, String)>> {
    if entries.is_empty() {
        bail!("at least one `key=value` binding is required");
    }

    let bindings = entries
        .iter()
        .map(|entry| {
            let Some((key, value)) = entry.split_once('=') else {
                bail!("binding `{entry}` is missing `=`; expected `key=value`")
            };
            let key = key.trim();
            let value = value.trim();
            if key.is_empty() || value.is_empty() {
                bail!("binding `{entry}` must include both a non-empty key and value");
            }
            Ok((key.to_owned(), value.to_owned()))
        })
        .collect::<Result<Vec<_>>>()?;

    let has_payload_json = bindings.iter().any(|(key, _)| key == "payload_json");
    let has_payload_file = bindings.iter().any(|(key, _)| key == "payload_file");
    if has_payload_json && has_payload_file {
        bail!(
            "`payload_json=` and `payload_file=` are mutually exclusive; bind only one payload source at a time"
        );
    }

    Ok(bindings)
}

pub const fn task_subcommands() -> &'static [&'static str] {
    TASK_SUBCOMMANDS
}

#[must_use]
pub fn effective_bindings(task: &WorkflowTask) -> BTreeMap<String, String> {
    let mut bindings = task.resolution.draft_bindings.clone();
    bindings.extend(task.bindings.clone());
    if task.bindings.contains_key("payload_file") && !task.bindings.contains_key("payload_json") {
        bindings.remove("payload_json");
    }
    if task.bindings.contains_key("payload_json") && !task.bindings.contains_key("payload_file") {
        bindings.remove("payload_file");
    }
    if !bindings.contains_key("payload_json") && !bindings.contains_key("payload_file") {
        if let Some(payload_json) = synthesized_payload_json(&task.compiled) {
            bindings.insert("payload_json".to_owned(), payload_json);
        }
    }
    bindings
}

#[must_use]
pub fn ready_for_execution(task: &WorkflowTask) -> bool {
    task.execution_blocker().is_none()
        && task.compiled.status == "ready"
        && task.unresolved_bindings.is_empty()
        && task.resolution.pending_question.is_none()
}

fn recompute_task(task: &mut WorkflowTask, touch_updated_at: bool) {
    task.compiled = task.request.compile(task.approval.workflow);
    let effective_bindings = effective_bindings(task);
    apply_binding_awareness(&mut task.compiled, &effective_bindings);
    task.unresolved_bindings = unresolved_bindings(&task.compiled, &effective_bindings);
    task.resolution.pending_question = derive_pending_question(task, &effective_bindings);
    task.capsule_status = derive_capsule_status(task);
    task.next_actions = build_task_next_actions(task);
    if touch_updated_at {
        task.updated_at = now_rfc3339();
    }
}

fn reset_resolution_state(task: &mut WorkflowTask) {
    task.resolution = ResolutionState::default();
}

fn reset_approval(task: &mut WorkflowTask) {
    task.approval = ApprovalState::default();
}

fn advance_revision(task: &mut WorkflowTask) -> Result<()> {
    task.revision = task
        .revision
        .checked_add(1)
        .context("workflow capsule revision exhausted")?;
    Ok(())
}

fn clear_conflicting_payload_bindings(task: &mut WorkflowTask, key: &str) {
    match key {
        "payload_json" => {
            task.bindings.remove("payload_file");
            task.resolution.draft_bindings.remove("payload_file");
        }
        "payload_file" => {
            task.bindings.remove("payload_json");
            task.resolution.draft_bindings.remove("payload_json");
        }
        _ => {}
    }
}

fn resolution_stop_reason(task: &WorkflowTask, changed: bool) -> String {
    if ready_for_execution(task) {
        "ready".to_owned()
    } else if task.resolution.pending_question.is_some() {
        "pending-question".to_owned()
    } else if changed {
        "state-updated".to_owned()
    } else {
        "no-further-progress".to_owned()
    }
}

pub(crate) fn current_workflow_truth(task: &WorkflowTask) -> WorkflowTruth {
    if matches!(
        task.execution_blocker(),
        Some(TaskExecutionState::Pending | TaskExecutionState::NeedsReview)
    ) {
        return WorkflowTruth::from_execution_receipt(
            CommandAvailability::Unknown,
            false,
            false,
            "A prior task execution may have dispatched effects; inspect retained evidence before creating another task.".to_owned(),
        );
    }
    if let Some(receipt) = task.last_execution()
        && let Some(truth) = execution_receipt_truth(receipt)
    {
        return truth;
    }

    task.compiled.workflow_truth.clone()
}

pub(crate) fn execution_receipt_truth(receipt: &ExecutionReceipt) -> Option<WorkflowTruth> {
    (receipt.status == "stopped-on-primitive-error")
        .then(|| execution_failure_truth(&receipt.execution))
        .flatten()
}

fn execution_failure_truth(execution: &Value) -> Option<WorkflowTruth> {
    let availability_payload = execution
        .get("executed_steps")?
        .as_array()?
        .last()?
        .get("result")?
        .get("availability")?;
    let availability_tag = availability_payload.get("availability")?.as_str()?;
    let availability = parse_command_availability(availability_tag)?;
    let authoritative = availability_payload
        .get("authoritative")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| availability.is_authoritative());
    let recoverable = availability_payload
        .get("recoverable")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| availability.is_recoverable());
    let explanation = availability_payload
        .get("explanation")
        .and_then(Value::as_str)
        .map_or_else(|| availability.explanation().to_owned(), str::to_owned);
    Some(WorkflowTruth::from_execution_receipt(
        availability,
        authoritative,
        recoverable,
        explanation,
    ))
}

fn parse_command_availability(tag: &str) -> Option<CommandAvailability> {
    Some(match tag {
        "live-runtime" => CommandAvailability::LiveRuntime,
        "offline-artifact" => CommandAvailability::OfflineArtifact,
        "unsupported" => CommandAvailability::Unsupported,
        "planned" => CommandAvailability::Planned,
        "unavailable" => CommandAvailability::Unavailable,
        "denied" => CommandAvailability::Denied,
        "unknown" => CommandAvailability::Unknown,
        _ => return None,
    })
}

fn execution_failure_capsule_status(execution: &Value) -> Option<&'static str> {
    match execution_failure_truth(execution)?.availability {
        CommandAvailability::Denied => Some("denied"),
        CommandAvailability::Unavailable => Some("unavailable"),
        CommandAvailability::Unsupported => Some("unsupported"),
        CommandAvailability::Planned => Some("planned"),
        CommandAvailability::Unknown => Some("unknown"),
        CommandAvailability::LiveRuntime | CommandAvailability::OfflineArtifact => None,
    }
}

fn derive_capsule_status(task: &WorkflowTask) -> String {
    if let Some(state) = task.execution_blocker() {
        return state.status().to_owned();
    }
    if task.compiled.status != "ready" {
        return task.compiled.status.clone();
    }

    if !task.unresolved_bindings.is_empty() {
        return "needs-bindings".to_owned();
    }

    if task.resolution.pending_question.is_some() {
        return "needs-answer".to_owned();
    }

    if let Some(last) = task.last_execution() {
        if last.status == "stopped-on-primitive-error" {
            if let Some(status) = execution_failure_capsule_status(&last.execution) {
                return status.to_owned();
            }
            return "execution-error".to_owned();
        }
        if last.mode == "approve" && last.status == "materialized" {
            return "materialized".to_owned();
        }
        if last.mode == "simulate" && last.status == "simulated" {
            return if task.has_side_effects() {
                "ready-to-approve".to_owned()
            } else {
                "simulated".to_owned()
            };
        }
    }

    if task.has_side_effects() && task.approval.workflow {
        return "approved".to_owned();
    }

    if task.has_side_effects() {
        "ready-to-simulate".to_owned()
    } else {
        "ready".to_owned()
    }
}

fn build_task_next_actions(task: &WorkflowTask) -> Vec<String> {
    if let Some(state) = task.execution_blocker() {
        if state == TaskExecutionState::Pending
            && task.execution_fence.as_ref().is_some_and(|fence| {
                fence.mode == "simulate" && fence.journal.is_some() && fence.resume_binding.is_some()
            })
        {
            return vec![
                format!("Inspect the saved simulation receipts with `fwc task show {}`.", task.id),
                format!(
                    "If the read-only prefix finished and every effect was withheld, recover its receipt with `fwc task resume {}` using the original input, host and zone. This requires no runtime credentials.",
                    task.id
                ),
            ];
        }
        let mut actions = vec![
            format!(
                "Inspect the retained execution evidence with `fwc task show {}`.",
                task.id
            ),
            if state == TaskExecutionState::Completed {
                "This capsule has executed. Explicitly create a new task if you intend new work."
                    .to_owned()
            } else {
                "Reconcile any completed or unknown host/provider effects before explicitly creating a new task. Rebinding or approving this capsule cannot make a retry safe.".to_owned()
            },
        ];
        if state != TaskExecutionState::Completed
            && task
                .execution_fence
                .as_ref()
                .is_some_and(|fence| fence.journal.is_some())
        {
            actions.push(format!(
                "Inspect completion without repeating work with `fwc task reconcile {} --host <original-host> --admin-token-file <path>`.",
                task.id
            ));
            if task
                .execution_fence
                .as_ref()
                .is_some_and(|fence| fence.mode == "approve" && fence.resume_binding.is_some())
            {
                actions.push(format!(
                    "Continue after the confirmed successful prefix with `fwc task resume {}` and fresh runtime credentials. The next step may be retried only if its retained refusal proves dispatch never began. Keep the original payload, selected host/context and zone unchanged; use --host only if it preserves the original zone selection.",
                    task.id
                ));
            }
        }
        return actions;
    }
    let mut actions = Vec::new();

    if task.compiled.status != "ready" {
        actions.push(format!(
            "Run `fwc task ask {}` to surface the smallest blocking clarification question.",
            task.id
        ));
        actions.extend(task.compiled.next_actions.iter().take(4).cloned());
        if task.compiled.status == "ambiguous" {
            actions.push(format!(
                "Bind a connector explicitly with `fwc task bind {} connector=<id>`.",
                task.id
            ));
        }
        actions.push(format!(
            "Inspect the current capsule state with `fwc task show {}`.",
            task.id
        ));
        return dedup(actions);
    }

    if task.resolution.pending_question.is_some() {
        actions.push(format!(
            "Run `fwc task ask {}` to inspect the current blocking question.",
            task.id
        ));
        if let Some(question) = task.resolution.pending_question.as_ref() {
            if let Some(binding) = question.suggested_bindings.first() {
                actions.push(format!(
                    "Answer the capsule with `fwc task bind {} {binding}`.",
                    task.id
                ));
            }
        }
        actions.push(format!(
            "Inspect the latest capsule state with `fwc task show {}`.",
            task.id
        ));
        return dedup(actions);
    }

    if !task.unresolved_bindings.is_empty() {
        let example_bindings = task
            .unresolved_bindings
            .iter()
            .take(2)
            .map(|name| format!("{name}=..."))
            .collect::<Vec<_>>()
            .join(" ");
        actions.push(format!(
            "Bind the missing values with `fwc task bind {} {}`.",
            task.id, example_bindings
        ));
    }

    if task.resolution.history.is_empty() {
        actions.push(format!(
            "Run `fwc task resolve {} --until-ready` to persist draft bindings, evidence, and any remaining question.",
            task.id
        ));
    }

    if task.last_execution().is_none() {
        actions.push(format!(
            "Run `fwc task advance {}` to materialize the next safe step.",
            task.id
        ));
    }

    if task.has_side_effects() && !task.approval.workflow {
        actions.push(format!(
            "Approve the capsule with `fwc task approve {}` before `run`.",
            task.id
        ));
    }

    if !task.has_side_effects() || task.approval.workflow {
        actions.push(format!(
            "Run `fwc task run {}` to execute the current capsule workflow.",
            task.id
        ));
    }

    actions.push(format!(
        "Inspect the latest capsule state with `fwc task show {}`.",
        task.id
    ));
    actions.extend(task.compiled.next_actions.iter().take(2).cloned());
    dedup(actions)
}

fn unresolved_bindings(
    compiled: &CompiledIntent,
    bindings: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut unresolved = BTreeSet::new();

    for step in &compiled.steps {
        let mut index = 0;
        while index < step.argv.len() {
            if step.argv[index] == "--file"
                && step
                    .argv
                    .get(index + 1)
                    .is_some_and(|value| value == PAYLOAD_PLACEHOLDER)
                && !bindings.contains_key("payload_file")
                && !bindings.contains_key("payload_json")
            {
                unresolved.insert("payload_file".to_owned());
            }

            if let Some(name) = placeholder_name(&step.argv[index])
                && bindings.get(name).is_none_or(|value| value.trim().is_empty())
            {
                unresolved.insert(name.to_owned());
            }
            index += 1;
        }
    }

    unresolved.into_iter().collect()
}

pub(crate) fn apply_binding_awareness(
    compiled: &mut CompiledIntent,
    bindings: &BTreeMap<String, String>,
) {
    let missing_before = compiled.missing_information.len();
    if bindings.contains_key("payload_json") || bindings.contains_key("payload_file") {
        compiled
            .missing_information
            .retain(|message| !payload_related_message(message));
    }

    if compiled.template == "config"
        && compiled.steps.iter().any(|step| {
            matches!(step.argv.as_slice(), [cmd, group, verb, ..]
                if cmd == "fwc" && group == "config" && verb == "set")
                && step.argv.iter().filter_map(|arg| placeholder_name(arg)).all(|name| {
                    bindings.get(name).is_some_and(|value| !value.trim().is_empty())
                })
        })
    {
        compiled
            .missing_information
            .retain(|message| message != intent::CONFIG_SET_INPUT_REQUIRED);
    }

    compiled.status = if !compiled.ambiguities.is_empty() {
        "ambiguous".to_owned()
    } else if !compiled.unsupported_reasons.is_empty()
        || matches!(
            compiled.status.as_str(),
            "unsupported" | "planned" | "offline-only" | "live-runtime-required"
        )
    {
        compiled.status.clone()
    } else if compiled.chosen_connector.is_some() && compiled.missing_information.is_empty() {
        "ready".to_owned()
    } else {
        "needs-clarification".to_owned()
    };
    if compiled.missing_information.len() != missing_before {
        compiled.workflow_truth = intent::compiled_workflow_truth(
            &compiled.status,
            &compiled.steps,
            &compiled.missing_information,
            &compiled.unsupported_reasons,
            &compiled.ambiguities,
        );
    }
}

fn payload_related_message(message: &str) -> bool {
    let message = message.to_lowercase();
    message.contains("payload")
        || message.contains("message body")
        || message.contains("comment body")
        || message.contains("issue title")
        || message.contains("content that should be appended")
}

#[must_use]
pub fn resolution_patch(task: &WorkflowTask) -> ResolutionPatch {
    let mut patch = ResolutionPatch::default();
    let bindings = effective_bindings(task);
    let has_persisted_payload = task.bindings.contains_key("payload_json")
        || task.bindings.contains_key("payload_file")
        || task.resolution.draft_bindings.contains_key("payload_json")
        || task.resolution.draft_bindings.contains_key("payload_file");

    if !has_persisted_payload {
        if let Some(payload_json) = resolution_payload_json(task) {
            patch
                .draft_bindings
                .insert("payload_json".to_owned(), payload_json);
            patch.evidence.push(
                "Drafted `payload_json` directly from the intent so the capsule can stay self-contained by default."
                    .to_owned(),
            );
        }
    }

    if let Some(query) = resolution_lookup_query(task) {
        if let Some(query_binding) = lookup_binding_name(task)
            && !bindings.contains_key(&query_binding)
        {
            patch
                .draft_bindings
                .insert(query_binding.clone(), query.clone());
            patch.evidence.push(format!(
                "Preserved the current lookup text as `{query_binding}` so the capsule keeps a compact, reusable search query."
            ));
        }

        if needs_identifier_resolution(task)
            && let Some(identifier_binding) = identifier_binding_name(task)
            && !bindings.contains_key(&identifier_binding)
        {
            patch.identifier_candidates.push(IdentifierCandidate {
                binding: identifier_binding.clone(),
                query: query.clone(),
                status: "needs-search".to_owned(),
                connector: task
                    .compiled
                    .chosen_connector
                    .as_ref()
                    .map(|candidate| candidate.id.clone()),
                operation_hint: task.compiled.operation_hint.clone(),
                rationale: format!(
                    "The capsule has a human-readable target (`{query}`), but `{identifier_binding}` still needs the concrete identifier that the connector operation will expect."
                ),
            });
            patch.evidence.push(format!(
                "Recorded `{query}` as an identifier lookup candidate for `{identifier_binding}`."
            ));
        }
    }

    patch
}

#[must_use]
pub fn resolution_patch_would_change(task: &WorkflowTask, patch: &ResolutionPatch) -> bool {
    patch.draft_bindings.iter().any(|(key, value)| {
        !task.bindings.contains_key(key) && task.resolution.draft_bindings.get(key) != Some(value)
    }) || patch.identifier_candidates.iter().any(|candidate| {
        !task.bindings.contains_key(&candidate.binding)
            && !task
                .resolution
                .identifier_candidates
                .iter()
                .any(|existing| {
                    identifier_candidate_key(existing) == identifier_candidate_key(candidate)
                })
    }) || patch.evidence.iter().any(|evidence| {
        !task
            .resolution
            .evidence
            .iter()
            .any(|existing| existing == evidence)
    })
}

fn derive_pending_question(
    task: &WorkflowTask,
    bindings: &BTreeMap<String, String>,
) -> Option<ClarificationPrompt> {
    if !task.compiled.ambiguities.is_empty() {
        let candidates = task
            .compiled
            .chosen_connector
            .iter()
            .chain(task.compiled.alternative_connectors.iter())
            .map(|candidate| format!("connector={}", candidate.id))
            .take(4)
            .collect::<Vec<_>>();
        return Some(ClarificationPrompt {
            key: "connector".to_owned(),
            question: "Which connector should this capsule target?".to_owned(),
            rationale: task.compiled.ambiguities.first().map_or_else(
                || {
                    "Multiple connectors fit the current intent and the compiler needs an explicit choice."
                        .to_owned()
                },
                |ambiguity| ambiguity.message.clone(),
            ),
            examples: candidates.clone(),
            suggested_bindings: candidates,
        });
    }

    if let Some(candidate) = task
        .resolution
        .identifier_candidates
        .iter()
        .find(|candidate| !bindings.contains_key(&candidate.binding))
    {
        let suggested = format!("{}=<resolved-id>", candidate.binding);
        return Some(ClarificationPrompt {
            key: candidate.binding.clone(),
            question: format!(
                "Which exact `{}` should `{}` resolve to?",
                candidate.binding, candidate.query
            ),
            rationale: candidate.rationale.clone(),
            examples: vec![
                suggested.clone(),
                format!("{}=rec_1234567890", candidate.binding),
            ],
            suggested_bindings: vec![suggested],
        });
    }

    if task
        .unresolved_bindings
        .iter()
        .any(|binding| binding == "payload_file")
        && !bindings.contains_key("payload_json")
        && !bindings.contains_key("payload_file")
    {
        let payload_example =
            resolution_payload_json(task).unwrap_or_else(|| json!({ "input": "..." }).to_string());
        return Some(ClarificationPrompt {
            key: "payload_json".to_owned(),
            question: "What request payload should this capsule use?".to_owned(),
            rationale: task
                .compiled
                .missing_information
                .iter()
                .find(|message| payload_related_message(message))
                .cloned()
                .unwrap_or_else(|| {
                    "The compiler still needs a request body before the workflow can run."
                        .to_owned()
                }),
            examples: vec![
                format!("payload_json={payload_example}"),
                "payload_file=payload.json".to_owned(),
            ],
            suggested_bindings: vec![
                format!("payload_json={payload_example}"),
                "payload_file=payload.json".to_owned(),
            ],
        });
    }

    if task.compiled.template == "config"
        && let Some(binding) = task.unresolved_bindings.iter().find(|name| {
            matches!(name.as_str(), "key" | "value")
        })
    {
        let (question, example) = if binding == "key" {
            ("Which configuration key path should change?", "key=request_timeout_ms")
        } else {
            ("What value or secret reference should this configuration key use?", "value=30000")
        };
        return Some(ClarificationPrompt {
            key: binding.clone(),
            question: question.to_owned(),
            rationale: "The config set primitive needs this positional argument.".to_owned(),
            examples: vec![example.to_owned()],
            suggested_bindings: vec![example.to_owned()],
        });
    }

    task.compiled
        .missing_information
        .first()
        .cloned()
        .map(|message| ClarificationPrompt {
            key: "input".to_owned(),
            question: message,
            rationale:
                "The compiler still reports one missing fact that blocks deterministic execution."
                    .to_owned(),
            examples: task
                .compiled
                .suggested_command_lines
                .iter()
                .take(2)
                .cloned()
                .collect(),
            suggested_bindings: Vec::new(),
        })
}

fn resolution_payload_json(task: &WorkflowTask) -> Option<String> {
    if let Some(payload_json) = synthesized_payload_json(&task.compiled) {
        return Some(payload_json);
    }

    let (_, payload) = split_append_lookup_payload(task.compiled.lookup_literal.as_deref()?)?;
    serde_json::to_string(&json!({ "content": payload })).ok()
}

fn resolution_lookup_query(task: &WorkflowTask) -> Option<String> {
    task.compiled
        .lookup_literal
        .as_deref()
        .and_then(|lookup| split_append_lookup_payload(lookup).map(|(resolved, _)| resolved))
        .or_else(|| {
            task.compiled
                .lookup_literal
                .as_deref()
                .map(trim_literal_fragment)
                .filter(|lookup| !lookup.is_empty())
        })
}

fn split_append_lookup_payload(query: &str) -> Option<(String, String)> {
    let lower = query.to_lowercase();
    for marker in [" and append ", " then append ", " append "] {
        let Some(index) = lower.find(marker) else {
            continue;
        };
        let left = trim_literal_fragment(&query[..index]);
        let right = trim_literal_fragment(&query[index + marker.len()..]);
        if !left.is_empty() && !right.is_empty() {
            return Some((left, right));
        }
    }
    None
}

fn trim_literal_fragment(raw: &str) -> String {
    raw.trim()
        .trim_matches(|ch| matches!(ch, '"' | '\''))
        .trim_end_matches('.')
        .trim()
        .to_owned()
}

fn lookup_binding_name(task: &WorkflowTask) -> Option<String> {
    if !task
        .compiled
        .steps
        .iter()
        .any(|step| step.command == "search")
    {
        return None;
    }

    Some(match task.compiled.action.resource.as_deref() {
        Some("page") => "page_query".to_owned(),
        Some("issue") => "issue_query".to_owned(),
        Some(resource) => format!("{}_query", resource.replace('-', "_")),
        None => "resource_query".to_owned(),
    })
}

fn identifier_binding_name(task: &WorkflowTask) -> Option<String> {
    task.compiled.chosen_connector.as_ref()?;

    Some(match task.compiled.action.resource.as_deref() {
        Some("page") => "page_id".to_owned(),
        Some("issue") => "issue_id".to_owned(),
        Some("message") => "message_id".to_owned(),
        Some(resource) => format!("{}_id", resource.replace('-', "_")),
        None => "resource_id".to_owned(),
    })
}

fn needs_identifier_resolution(task: &WorkflowTask) -> bool {
    task.compiled
        .steps
        .iter()
        .any(|step| step.command == "search")
}

fn identifier_candidate_key(candidate: &IdentifierCandidate) -> String {
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}",
        candidate.binding,
        candidate.query,
        candidate.connector.as_deref().unwrap_or_default(),
        candidate.operation_hint.as_deref().unwrap_or_default(),
    )
}

fn synthesized_payload_json(compiled: &CompiledIntent) -> Option<String> {
    let payload = compiled.payload_literal.as_deref()?;
    let body = match (
        compiled.action.verb.as_str(),
        compiled.action.resource.as_deref().unwrap_or("object"),
    ) {
        ("create", "issue") => json!({ "title": payload }),
        ("send", "message") => json!({ "text": payload }),
        ("comment", _) => json!({ "body": payload }),
        ("append", "page") => json!({ "content": payload }),
        _ => json!({ "input": payload }),
    };

    serde_json::to_string(&body).ok()
}

fn dedup(actions: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    actions
        .into_iter()
        .filter(|action| seen.insert(action.clone()))
        .collect()
}

fn default_state_root() -> Result<PathBuf> {
    if let Some(override_dir) = env::var_os("FWC_STATE_DIR") {
        return Ok(PathBuf::from(override_dir));
    }

    #[cfg(test)]
    if let Some(tmpdir) = env::var_os("CARGO_TARGET_TMPDIR") {
        return Ok(PathBuf::from(tmpdir).join(format!("fwc-tests-{}", std::process::id())));
    }

    if let Some(state_home) = env::var_os("XDG_STATE_HOME") {
        return Ok(PathBuf::from(state_home).join("fwc"));
    }

    if let Some(home) = env::var_os("HOME") {
        return Ok(PathBuf::from(home).join(".local").join("state").join("fwc"));
    }

    env::current_dir()
        .map(|cwd| cwd.join(".fwc-state"))
        .context("failed to derive a default workflow capsule state directory")
}

fn placeholder_name(segment: &str) -> Option<&str> {
    segment.strip_prefix('<')?.strip_suffix('>')
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::{
        ResolutionPatch, TaskStore, WorkflowRequest, current_workflow_truth, effective_bindings,
        execution_failure_capsule_status, execution_failure_truth, parse_command_availability,
        ready_for_execution, resolution_patch, resolution_patch_would_change,
        validate_binding_entries,
    };
    use crate::readiness::CommandAvailability;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::fs;
    use uuid::Uuid;

    fn store() -> TaskStore {
        TaskStore::at_path(
            std::env::temp_dir().join(format!("fwc-workflow-tests-{}", Uuid::new_v4())),
        )
    }

    #[test]
    fn create_persists_and_reloads_capsule() {
        let store = store();
        let created = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC: add workflow macros\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let reloaded = store
            .load(&created.id)
            .expect("load should succeed")
            .expect("task should exist");

        assert_eq!(reloaded.id, created.id);
        assert_eq!(
            reloaded
                .compiled
                .chosen_connector
                .map(|candidate| candidate.id),
            Some("github".to_owned())
        );
        assert_eq!(reloaded.capsule_status, "ready-to-simulate");
    }

    fn ready_task(store: &TaskStore) -> super::WorkflowTask {
        let task = store
            .create(WorkflowRequest {
                intent: "search GitHub issues for auth".to_owned(),
                connector_override: Some("github".to_owned()),
                zone_override: Some("z:work".to_owned()),
            })
            .expect("create executable task");
        assert!(ready_for_execution(&task));
        task
    }

    fn successful_step_receipt(step: &super::TaskStepExecution) -> serde_json::Value {
        json!({
            "ordinal": step.ordinal,
            "command": step.command,
            "side_effecting": step.side_effecting,
            "primitive_dispatched": true,
            "status": "executed",
            "exit_code": 0,
            "result": {"status": "ok", "phase": "execution"},
        })
    }

    fn invocation_binding(request_id: &str) -> super::TaskInvocationBinding {
        super::TaskInvocationBinding {
            request_id: request_id.to_owned(),
            host: "https://host.example.test".to_owned(),
            connector_id: "github".to_owned(),
            operation: "github.search_issues".to_owned(),
            zone_id: "z:work".to_owned(),
            principal: None,
            transport_idempotency: fcp_host::InvocationIdempotency {
                scope_digest: "a".repeat(64),
                effect_digest: "b".repeat(64),
            },
        }
    }

    fn pending_invoke(
        store: &TaskStore,
    ) -> (
        super::WorkflowTask,
        super::TaskLease<'_>,
        super::TaskExecutionTicket,
        super::TaskStepExecution,
    ) {
        let task = ready_task(store);
        let lease = store.lock_task(&task.id).unwrap();
        let ticket = lease.begin_execution("run", "approve").unwrap();
        let journal = lease
            .load()
            .unwrap()
            .unwrap()
            .execution_fence
            .unwrap()
            .journal
            .unwrap();
        for step in journal.steps {
            lease.record_step_started(&ticket, step.ordinal).unwrap();
            if step.command == "invoke" {
                lease
                    .record_invocation_binding(
                        &ticket,
                        step.ordinal,
                        invocation_binding("req-reconcile"),
                    )
                    .unwrap();
                return (task, lease, ticket, step);
            }
            lease
                .record_step_finished(&ticket, step.ordinal, successful_step_receipt(&step))
                .unwrap();
        }
        panic!("ready search workflow must contain an invocation");
    }

    fn completion_proof(attempt_id: u64) -> crate::task_reconcile::TaskInvocationCompletion {
        crate::task_reconcile::TaskInvocationCompletion {
            source: crate::task_reconcile::TaskInvocationCompletionSource::LocalFinalized,
            attempt_id,
            admitted_at: "2026-05-01T12:00:00Z".parse().unwrap(),
            finished_at: "2026-05-01T12:00:01Z".parse().unwrap(),
            receipt_id: Some("receipt:reconciled".to_owned()),
            audit_event_id: Some("audit:reconciled".to_owned()),
        }
    }

    fn resume_binding(task: &super::WorkflowTask) -> super::TaskResumeBinding {
        super::TaskResumeBinding::new(
            &json!({ "compiled": task.compiled, "bindings": super::effective_bindings(task) }),
            "https://host.example.test".to_owned(),
            "z:work".to_owned(),
        )
        .unwrap()
    }

    #[test]
    fn task_resume_after_initial_fence_never_replays_a_started_first_step() {
        let store = store();
        let task = ready_task(&store);
        let binding = resume_binding(&task);
        let lease = store.lock_task(&task.id).unwrap();
        let original = lease
            .begin_execution_with_context("run", "approve", Some(&binding))
            .unwrap();
        drop(lease);

        let lease = store.lock_task(&task.id).unwrap();
        let mut changed = binding.clone();
        changed.host = "https://other.example.test".to_owned();
        assert!(lease.resume_execution(&changed).is_err());
        assert!(lease.begin_execution("run", "approve").is_err());
        let resumed = lease.resume_execution(&binding).unwrap();
        assert_eq!(resumed.attempt_id(), original.attempt_id());
        assert!(resumed.completed_prefix().is_empty());
        let first = task.compiled.steps[0].ordinal;
        assert!(lease.record_step_started(&original, first).is_err());
        lease.record_step_started(&resumed, first).unwrap();
        drop(lease);

        let lease = store.lock_task(&task.id).unwrap();
        assert!(lease.resume_execution(&binding).is_err());
    }

    #[test]
    fn resume_recovers_only_a_finished_simulation_without_promoting_approval() {
        for start_effect in [false, true] {
            let store = store();
            let task = store
                .create(WorkflowRequest {
                    intent: "create a GitHub issue titled \"test\"".to_owned(),
                    connector_override: Some("github".to_owned()),
                    zone_override: Some("z:work".to_owned()),
                })
                .unwrap();
            let task = store
                .bind(
                    &task.id,
                    [(
                        "payload_json".to_owned(),
                        json!({"title": "test"}).to_string(),
                    )],
                )
                .unwrap()
                .unwrap();
            assert!(ready_for_execution(&task));
            let binding = resume_binding(&task);
            let lease = store.lock_task(&task.id).unwrap();
            let ticket = lease
                .begin_execution_with_context("advance", "simulate", Some(&binding))
                .unwrap();
            let steps = lease
                .load()
                .unwrap()
                .unwrap()
                .execution_fence
                .unwrap()
                .journal
                .unwrap()
                .steps;
            let first_effect = steps.iter().position(|step| step.side_effecting).unwrap();
            assert!(first_effect > 0);
            assert!(lease.finish_interrupted_simulation(&binding).is_err());
            for step in &steps[..first_effect] {
                lease.record_step_started(&ticket, step.ordinal).unwrap();
                assert!(lease.finish_interrupted_simulation(&binding).is_err());
                lease
                    .record_step_finished(&ticket, step.ordinal, successful_step_receipt(step))
                    .unwrap();
            }
            if start_effect {
                lease
                    .record_step_started(&ticket, steps[first_effect].ordinal)
                    .unwrap();
            }
            drop(lease);

            let lease = store.lock_task(&task.id).unwrap();
            let mut changed = binding.clone();
            changed.plan_digest = "a".repeat(64);
            assert!(lease.finish_interrupted_simulation(&changed).is_err());
            if start_effect {
                assert!(lease.finish_interrupted_simulation(&binding).is_err());
                assert!(lease.approve().is_err());
                continue;
            }
            let saved = lease.finish_interrupted_simulation(&binding).unwrap();
            assert_eq!(saved.capsule_status, "ready-to-approve");
            assert!(saved.execution_fence.is_none());
            assert!(!saved.approval.workflow);
            let receipt = &saved.last_execution().unwrap().execution;
            assert_eq!(receipt["attempt_id"], ticket.attempt_id());
            assert_eq!(receipt["executed_count"], first_effect);
            assert_eq!(receipt["withheld_count"], steps.len() - first_effect);
            assert_eq!(receipt["newly_executed_count"], 0);
            assert!(lease.begin_execution("run", "approve").is_err());
            assert!(lease.approve().unwrap().unwrap().approval.workflow);
        }
    }

    #[test]
    fn task_resume_preserves_attempt_and_receipts_and_fences_older_tickets() {
        let store = store();
        let task = ready_task(&store);
        let lease = store.lock_task(&task.id).unwrap();
        let original = lease.begin_execution("run", "approve").unwrap();
        let binding = resume_binding(&task);
        lease.bind_execution_context(&original, &binding).unwrap();
        let journal = lease
            .load()
            .unwrap()
            .unwrap()
            .execution_fence
            .unwrap()
            .journal
            .unwrap();
        let first = &journal.steps[0];
        lease.record_step_started(&original, first.ordinal).unwrap();
        let receipt = successful_step_receipt(first);
        lease
            .record_step_finished(&original, first.ordinal, receipt.clone())
            .unwrap();
        let resumed = lease.resume_execution(&binding).unwrap();
        assert_eq!(resumed.attempt_id(), original.attempt_id());
        assert_eq!(resumed.resume_generation, 1);
        assert_eq!(resumed.completed_prefix().len(), 1);
        assert_eq!(
            resumed.completed_prefix()[0].receipt.as_ref(),
            Some(&receipt)
        );
        assert!(
            lease
                .record_step_started(&original, journal.steps[1].ordinal)
                .is_err()
        );
        assert!(lease.record_step_started(&resumed, first.ordinal).is_err());
        let repeated = lease.resume_execution(&binding).unwrap();
        assert_eq!(repeated.resume_generation, 2);
        assert!(
            lease
                .record_step_started(&resumed, journal.steps[1].ordinal)
                .is_err()
        );
        let mut receipts = vec![receipt];
        for step in &journal.steps[1..] {
            lease.record_step_started(&repeated, step.ordinal).unwrap();
            let receipt = successful_step_receipt(step);
            lease
                .record_step_finished(&repeated, step.ordinal, receipt.clone())
                .unwrap();
            receipts.push(receipt);
        }
        let finished = lease.finish_execution(&repeated, json!({
            "status":"materialized", "executed_count":receipts.len(), "executed_steps":receipts,
        })).unwrap().unwrap();
        assert_eq!(
            finished.execution_fence.as_ref().unwrap().state,
            super::TaskExecutionState::Completed
        );
        assert!(lease.resume_execution(&binding).is_err());
        assert!(lease.begin_execution("run", "approve").is_err());
        assert_eq!(finished.execution_history.last().unwrap().trigger, "resume");
    }

    #[test]
    fn task_resume_refuses_changed_context_legacy_and_any_started_suffix() {
        for change in [
            "legacy", "digest", "host", "zone", "started", "failed", "simulate",
        ] {
            let store = store();
            let task = ready_task(&store);
            let lease = store.lock_task(&task.id).unwrap();
            let original = lease
                .begin_execution(
                    "run",
                    if change == "simulate" {
                        "simulate"
                    } else {
                        "approve"
                    },
                )
                .unwrap();
            let binding = resume_binding(&task);
            if change != "legacy" {
                lease.bind_execution_context(&original, &binding).unwrap();
            }
            let journal = lease
                .load()
                .unwrap()
                .unwrap()
                .execution_fence
                .unwrap()
                .journal
                .unwrap();
            lease
                .record_step_started(&original, journal.steps[0].ordinal)
                .unwrap();
            lease
                .record_step_finished(
                    &original,
                    journal.steps[0].ordinal,
                    successful_step_receipt(&journal.steps[0]),
                )
                .unwrap();
            if matches!(change, "started" | "failed") {
                let next = &journal.steps[1];
                lease.record_step_started(&original, next.ordinal).unwrap();
                if change == "failed" {
                    let mut failure = successful_step_receipt(next);
                    failure["status"] = json!("failed");
                    failure["exit_code"] = json!(1);
                    lease
                        .record_step_finished(&original, next.ordinal, failure)
                        .unwrap();
                }
            }
            let mut candidate = binding.clone();
            match change {
                "digest" => candidate.plan_digest = "d".repeat(64),
                "host" => candidate.host = "https://other.example.test".to_owned(),
                "zone" => candidate.default_zone = "z:other".to_owned(),
                _ => {}
            }
            let before = fs::read(store.task_path(&task.id)).unwrap();
            assert!(lease.resume_execution(&candidate).is_err(), "{change}");
            assert_eq!(
                fs::read(store.task_path(&task.id)).unwrap(),
                before,
                "{change}"
            );
            if change == "legacy" {
                assert!(lease.bind_execution_context(&original, &binding).is_err());
            }
        }
    }

    #[test]
    fn task_resume_archives_pre_dispatch_refusal_without_clearing_prior_progress() {
        let store = store();
        let task = ready_task(&store);
        let lease = store.lock_task(&task.id).unwrap();
        let original = lease.begin_execution("run", "approve").unwrap();
        let binding = resume_binding(&task);
        lease.bind_execution_context(&original, &binding).unwrap();
        let journal = lease
            .load()
            .unwrap()
            .unwrap()
            .execution_fence
            .unwrap()
            .journal
            .unwrap();
        let first = &journal.steps[0];
        lease.record_step_started(&original, first.ordinal).unwrap();
        let receipt = successful_step_receipt(first);
        lease
            .record_step_finished(&original, first.ordinal, receipt.clone())
            .unwrap();
        let resumed = lease.resume_execution(&binding).unwrap();
        let next = &journal.steps[1];
        lease.record_step_started(&resumed, next.ordinal).unwrap();
        let mut failure = successful_step_receipt(next);
        failure["status"] = json!("failed");
        failure["exit_code"] = json!(1);
        failure["primitive_dispatched"] = json!(false);
        failure["result"] = json!({"invoke_attempted":false, "phase":"preflight"});
        lease
            .record_step_finished(&resumed, next.ordinal, failure.clone())
            .unwrap();
        let finished = lease.finish_execution(&resumed, json!({
            "status":"stopped-on-primitive-error", "executed_count":2,
            "executed_steps":[receipt.clone(),failure.clone()],
        })).unwrap().unwrap();
        assert_eq!(
            finished.execution_fence.as_ref().unwrap().state,
            super::TaskExecutionState::NeedsReview
        );
        drop(lease);

        let lease = store.lock_task(&task.id).unwrap();
        let retry = lease.resume_execution(&binding).unwrap();
        assert_eq!(retry.attempt_id(), original.attempt_id());
        assert_eq!(retry.resume_generation, 2);
        assert_eq!(retry.completed_prefix().len(), 1);
        assert_eq!(retry.completed_prefix()[0].receipt.as_ref(), Some(&receipt));
        let pending = lease.load().unwrap().unwrap();
        let archive = &pending.last_execution().unwrap().execution
            ["retry_after_pre_dispatch_failure"];
        assert_eq!(archive["ordinal"], next.ordinal);
        assert_eq!(archive["receipt"], failure);
        assert!(archive["started_at"].is_string());
        assert!(archive["finished_at"].is_string());
        let pending_steps = &pending.execution_fence.as_ref().unwrap().journal.as_ref().unwrap().steps;
        assert_eq!(pending_steps[0].receipt.as_ref(), Some(&receipt));
        assert!(pending_steps[1].is_untouched());
        assert_eq!(
            pending.execution_history[pending.execution_history.len() - 2].execution,
            finished.last_execution().unwrap().execution
        );
        assert!(lease.record_step_started(&original, next.ordinal).is_err());
        assert!(lease.record_step_started(&resumed, next.ordinal).is_err());
        assert!(lease.record_step_started(&retry, first.ordinal).is_err());
        assert!(lease.begin_execution("run", "approve").is_err());
        lease.record_step_started(&retry, next.ordinal).unwrap();
    }

    #[test]
    fn task_resume_recovers_pre_dispatch_failures_without_an_aggregate_receipt() {
        for refusal in ["preflight", "credentials", "deadline", "local-input"] {
            let store = store();
            let task = ready_task(&store);
            let binding = resume_binding(&task);
            let lease = store.lock_task(&task.id).unwrap();
            let original = lease
                .begin_execution_with_context("run", "approve", Some(&binding))
                .unwrap();
            let journal = lease.load().unwrap().unwrap().execution_fence.unwrap().journal.unwrap();
            let (invoke, prefix) = journal.steps.split_last().unwrap();
            assert_eq!(invoke.command, "invoke");
            let mut receipts = Vec::new();
            for step in prefix {
                lease.record_step_started(&original, step.ordinal).unwrap();
                let receipt = successful_step_receipt(step);
                lease.record_step_finished(&original, step.ordinal, receipt.clone()).unwrap();
                receipts.push(receipt);
            }
            lease.record_step_started(&original, invoke.ordinal).unwrap();
            let mut failure = successful_step_receipt(invoke);
            failure["status"] = json!("failed");
            failure["exit_code"] = json!(2);
            failure["primitive_dispatched"] = json!(refusal != "local-input");
            failure["result"] = match refusal {
                "preflight" => json!({
                    "status":"denied", "phase":"preflight", "preflight":{"allowed":false},
                    "error":{"type":"policy-denied"},
                }),
                "credentials" => json!({
                    "status":"error", "error":{"type":"invalid-capability-token"},
                }),
                "deadline" => json!({
                    "status":"error", "phase":"preflight", "invoke_attempted":false,
                    "error":{"type":"execution-deadline-exceeded"},
                }),
                _ => json!({
                    "status":"error", "error":{"type":"invalid-workflow-input"},
                }),
            };
            lease.record_step_finished(&original, invoke.ordinal, failure.clone()).unwrap();
            // The process stopped before saving the aggregate receipt. The
            // incremental refusal is enough, and must survive the continuation.
            drop(lease);
            let lease = store.lock_task(&task.id).unwrap();
            let retry = lease.resume_execution(&binding).unwrap();
            assert_eq!(retry.attempt_id(), original.attempt_id(), "{refusal}");
            assert_eq!(retry.completed_prefix().len(), prefix.len(), "{refusal}");
            assert!(lease.record_step_started(&original, invoke.ordinal).is_err());
            assert!(lease.record_step_started(&retry, prefix[0].ordinal).is_err());
            let pending = lease.load().unwrap().unwrap();
            assert_eq!(
                pending.last_execution().unwrap().execution
                    ["retry_after_pre_dispatch_failure"]["receipt"],
                failure,
                "{refusal}"
            );
            lease.record_step_started(&retry, invoke.ordinal).unwrap();
            lease.record_invocation_binding(
                &retry, invoke.ordinal, invocation_binding("req-after-refusal")
            ).unwrap();
            let mut success = successful_step_receipt(invoke);
            success["result"]["request_id"] = json!("req-after-refusal");
            lease.record_step_finished(&retry, invoke.ordinal, success.clone()).unwrap();
            receipts.push(success);
            let complete = lease.finish_execution(&retry, json!({
                "status":"materialized", "executed_count":receipts.len(), "executed_steps":receipts,
            })).unwrap().unwrap();
            assert_eq!(
                complete.execution_fence.as_ref().unwrap().state,
                super::TaskExecutionState::Completed
            );
            assert!(complete.execution_history.iter().any(|receipt|
                receipt.execution["retry_after_pre_dispatch_failure"]["receipt"] == failure
            ));
            assert!(lease.resume_execution(&binding).is_err());
        }
    }

    #[test]
    fn task_resume_keeps_bound_uncertain_or_contradictory_refusals_fenced() {
        for evidence in [
            "reservation", "unknown", "unknown-error", "response", "execution",
            "attempted", "retained-fence", "unrecognized",
        ] {
            let store = store();
            let task = ready_task(&store);
            let binding = resume_binding(&task);
            let lease = store.lock_task(&task.id).unwrap();
            let original = lease
                .begin_execution_with_context("run", "approve", Some(&binding))
                .unwrap();
            let journal = lease.load().unwrap().unwrap().execution_fence.unwrap().journal.unwrap();
            let (invoke, prefix) = journal.steps.split_last().unwrap();
            assert_eq!(invoke.command, "invoke");
            for step in prefix {
                lease.record_step_started(&original, step.ordinal).unwrap();
                lease.record_step_finished(&original, step.ordinal, successful_step_receipt(step)).unwrap();
            }
            lease.record_step_started(&original, invoke.ordinal).unwrap();
            let mut failure = successful_step_receipt(invoke);
            failure["status"] = json!("failed");
            failure["exit_code"] = json!(3);
            failure["result"] = json!({
                "status":"denied", "phase":"preflight", "preflight":{"allowed":false},
                "request_id":"req-fenced-refusal",
            });
            match evidence {
                "reservation" => {
                    lease.record_invocation_binding(
                        &original, invoke.ordinal, invocation_binding("req-fenced-refusal")
                    ).unwrap();
                    failure["result"]["invoke_attempted"] = json!(false);
                }
                "unknown" => failure["result"]["outcome"] = json!("outcome_unknown"),
                "unknown-error" => {
                    failure["result"]["error"] = json!({"type":"invoke-outcome-unknown"});
                }
                "response" => failure["result"]["response"] = serde_json::Value::Null,
                "execution" => failure["result"]["phase"] = json!("execution"),
                "attempted" => failure["result"]["invoke_attempted"] = json!(true),
                "retained-fence" => failure["result"]["execution_fence_retained"] = json!(true),
                _ => failure["result"] = json!({"status":"error"}),
            }
            lease.record_step_finished(&original, invoke.ordinal, failure).unwrap();
            let before = fs::read(store.task_path(&task.id)).unwrap();
            assert!(lease.resume_execution(&binding).is_err(), "{evidence}");
            assert_eq!(fs::read(store.task_path(&task.id)).unwrap(), before, "{evidence}");
        }
    }

    #[test]
    fn task_reconcile_recovers_lost_response_and_preserves_original_evidence() {
        let store = store();
        let (task, lease, ticket, step) = pending_invoke(&store);
        let mut unknown = successful_step_receipt(&step);
        unknown["status"] = json!("failed");
        unknown["exit_code"] = json!(1);
        unknown["result"] = json!({
            "request_id":"req-reconcile", "phase":"execution", "status":"error",
            "error":{"type":"invoke-outcome-unknown"}, "outcome":"outcome_unknown",
        });
        lease
            .record_step_finished(&ticket, step.ordinal, unknown.clone())
            .unwrap();
        drop(lease);

        let reopened = TaskStore::at_path(store.root_dir().to_path_buf());
        let lease = reopened.lock_task(&task.id).unwrap();
        let proof = completion_proof(3);
        lease
            .record_invocation_observation(ticket.attempt_id(), step.ordinal, proof.attempt())
            .unwrap();
        let recovered = lease
            .record_invocation_completion(ticket.attempt_id(), step.ordinal, proof.clone())
            .unwrap();
        assert_eq!(recovered.capsule_status, "materialized");
        let saved_step = recovered
            .execution_fence
            .as_ref()
            .unwrap()
            .journal
            .as_ref()
            .unwrap()
            .steps
            .iter()
            .find(|saved| saved.ordinal == step.ordinal)
            .unwrap();
        assert_eq!(saved_step.receipt.as_ref(), Some(&unknown));
        assert_eq!(saved_step.reconciliation.as_ref(), Some(&proof));
        assert!(saved_step.is_complete());
        let receipt = recovered.last_execution().unwrap();
        assert_eq!(receipt.execution["reconciliation_status"], "completed");
        assert_eq!(receipt.execution["automatic_retry_allowed"], false);
        assert_eq!(receipt.execution["outputs_reconstructed"], false);
        let repeated = lease
            .record_invocation_completion(ticket.attempt_id(), step.ordinal, proof.clone())
            .unwrap();
        assert_eq!(
            repeated.execution_history.len(),
            recovered.execution_history.len()
        );
        let mut changed = proof;
        changed.receipt_id = Some("receipt:different".to_owned());
        assert!(
            lease
                .record_invocation_completion(ticket.attempt_id(), step.ordinal, changed)
                .is_err()
        );
        assert!(lease.record_step_started(&ticket, step.ordinal).is_err());
        assert!(lease.begin_execution("run", "approve").is_err());
    }

    #[test]
    fn task_reconcile_persists_attempt_selection_before_completion_is_proven() {
        let store = store();
        let (task, lease, ticket, step) = pending_invoke(&store);
        let proof = completion_proof(7);
        assert!(
            lease
                .record_invocation_completion(ticket.attempt_id(), step.ordinal, proof.clone())
                .is_err(),
            "completion cannot be accepted before its attempt pin is durable"
        );
        lease
            .record_invocation_observation(ticket.attempt_id(), step.ordinal, proof.attempt())
            .unwrap();
        drop(lease);
        let reopened = TaskStore::at_path(store.root_dir().to_path_buf());
        let lease = reopened.lock_task(&task.id).unwrap();
        let retained = lease.load().unwrap().unwrap();
        let bound = retained
            .execution_fence
            .unwrap()
            .journal
            .unwrap()
            .steps
            .into_iter()
            .find(|saved| saved.ordinal == step.ordinal)
            .unwrap();
        assert_eq!(bound.observed_attempt, Some(proof.attempt()));
        assert!(bound.reconciliation.is_none());
        assert!(bound.receipt.is_none());
        for changed in [
            completion_proof(8).attempt(),
            crate::task_reconcile::TaskInvocationAttempt {
                source: crate::task_reconcile::TaskInvocationSource::Mesh,
                attempt_id: 7,
            },
        ] {
            assert!(
                lease
                    .record_invocation_observation(ticket.attempt_id(), step.ordinal, changed)
                    .is_err()
            );
        }
        assert!(
            lease
                .record_invocation_completion(
                    ticket.attempt_id(),
                    step.ordinal,
                    completion_proof(8)
                )
                .is_err()
        );
        let unresolved = lease.finish_reconciliation(ticket.attempt_id()).unwrap();
        assert_eq!(unresolved.capsule_status, "execution-needs-review");
        assert!(
            lease
                .finish_reconciliation("different-task-attempt")
                .is_err()
        );
    }

    #[test]
    fn task_reconcile_does_not_resume_unstarted_or_unsupported_downstream_work() {
        let store = store();
        let (_task, lease, ticket, mut downstream) = pending_invoke(&store);
        let invoke_ordinal = downstream.ordinal;
        downstream.ordinal += 1;
        downstream.command = "unsupported-effect".to_owned();
        downstream.side_effecting = true;
        let mut interrupted = lease.load().unwrap().unwrap();
        interrupted
            .execution_fence
            .as_mut()
            .unwrap()
            .journal
            .as_mut()
            .unwrap()
            .steps
            .push(downstream.clone());
        store.save(&interrupted).unwrap();
        let proof = completion_proof(2);
        lease
            .record_invocation_observation(ticket.attempt_id(), invoke_ordinal, proof.attempt())
            .unwrap();
        let partial = lease
            .record_invocation_completion(ticket.attempt_id(), invoke_ordinal, proof)
            .unwrap();
        assert_eq!(partial.capsule_status, "execution-needs-review");
        let receipt = partial.last_execution().unwrap();
        assert_eq!(receipt.execution["reconciliation_status"], "partial");
        assert_eq!(receipt.execution["unresolved_count"], 1);
        assert_eq!(receipt.execution["unresolved_steps"][0]["started"], false);
        let repeated = lease.finish_reconciliation(ticket.attempt_id()).unwrap();
        assert_eq!(
            repeated.execution_history.len(),
            partial.execution_history.len()
        );
        assert!(
            lease
                .record_invocation_observation(
                    ticket.attempt_id(),
                    downstream.ordinal,
                    completion_proof(3).attempt(),
                )
                .is_err()
        );
        assert!(lease.approve().is_err());
        assert!(lease.begin_execution("run", "approve").is_err());
    }

    #[test]
    fn resumed_journal_finishes_after_reconciled_prefix_without_original_receipt() {
        let store = store();
        let (task, lease, original, mut suffix) = pending_invoke(&store);
        let invoke_ordinal = suffix.ordinal;
        let original_binding = resume_binding(&task);
        suffix.ordinal += 1;
        suffix.command = "show".to_owned();
        suffix.side_effecting = false;
        let mut interrupted = lease.load().unwrap().unwrap();
        interrupted
            .execution_fence
            .as_mut()
            .unwrap()
            .journal
            .as_mut()
            .unwrap()
            .steps
            .push(suffix.clone());
        store.save(&interrupted).unwrap();
        assert!(
            lease
                .record_step_started(&original, suffix.ordinal)
                .is_err(),
            "an uncertain predecessor must fence the suffix"
        );
        let proof = completion_proof(7);
        lease
            .record_invocation_observation(original.attempt_id(), invoke_ordinal, proof.attempt())
            .unwrap();
        let mut reconciled = lease
            .record_invocation_completion(original.attempt_id(), invoke_ordinal, proof.clone())
            .unwrap();
        assert_eq!(
            resume_binding(&reconciled),
            original_binding,
            "recomputation after receipts/reconciliation must preserve the compiled plan digest"
        );

        // The current intent compiler puts its sole invoke last. This synthetic
        // post-admission journal exercises aggregation for a multi-operation
        // plan without weakening production resume admission or introducing a
        // test-only dispatch path. CLI admission and wire counts have separate
        // coverage using the compiler's real natural-intent plan.
        let fence = reconciled.execution_fence.as_mut().unwrap();
        fence.resume_binding = Some(original_binding);
        fence.resume_generation = 1;
        fence.state = super::TaskExecutionState::Pending;
        let journal = fence.journal.as_ref().unwrap();
        let prefix = journal.steps[..journal.steps.len() - 1].to_vec();
        let resumed = super::TaskExecutionTicket {
            attempt_id: original.attempt_id().to_owned(),
            revision: original.revision,
            resume_generation: 1,
            completed_prefix: prefix,
        };
        store.save(&reconciled).unwrap();
        let completed_invoke = resumed.completed_prefix().last().unwrap();
        assert_eq!(completed_invoke.command, "invoke");
        assert!(completed_invoke.receipt.is_none());
        assert!(completed_invoke.finished_at.is_none());
        assert!(completed_invoke.is_complete());
        assert_eq!(completed_invoke.reconciliation.as_ref(), Some(&proof));
        assert!(
            lease.record_step_started(&resumed, invoke_ordinal).is_err(),
            "reconciliation never permits a second dispatch of the completed invoke"
        );
        assert!(
            lease
                .record_step_started(&original, suffix.ordinal)
                .is_err(),
            "the pre-resume ticket must remain fenced"
        );
        lease.record_step_started(&resumed, suffix.ordinal).unwrap();
        let suffix_receipt = successful_step_receipt(&suffix);
        lease
            .record_step_finished(&resumed, suffix.ordinal, suffix_receipt.clone())
            .unwrap();
        let mut receipts = resumed
            .completed_prefix()
            .iter()
            .filter_map(|step| step.receipt.clone())
            .collect::<Vec<_>>();
        receipts.push(suffix_receipt);
        let finished = lease.finish_execution(&resumed, json!({
            "status":"materialized", "executed_count":receipts.len(), "executed_steps":receipts,
            "resumed_count":resumed.completed_prefix().len(), "newly_executed_count":1,
            "retained_completed_steps":[{"ordinal":invoke_ordinal,"completion":proof,"replayed":false}],
        })).unwrap().unwrap();
        let fence = finished.execution_fence.as_ref().unwrap();
        assert_eq!(fence.state, super::TaskExecutionState::Completed);
        assert_eq!(fence.attempt_id, original.attempt_id());
        let retained = fence
            .journal
            .as_ref()
            .unwrap()
            .steps
            .iter()
            .find(|step| step.ordinal == invoke_ordinal)
            .unwrap();
        assert!(
            retained.receipt.is_none(),
            "never fabricate the lost result body"
        );
        assert!(retained.finished_at.is_none());
        assert_eq!(retained.reconciliation.as_ref(), Some(&proof));
        assert_eq!(retained.observed_attempt, Some(proof.attempt()));
        assert_eq!(
            finished.last_execution().unwrap().execution["retained_completed_steps"][0]["completion"],
            json!(proof)
        );
    }

    #[test]
    fn task_reconcile_cannot_overwrite_a_definitive_connector_error() {
        let store = store();
        let (_task, lease, ticket, step) = pending_invoke(&store);
        let mut failed = successful_step_receipt(&step);
        failed["status"] = json!("failed");
        failed["exit_code"] = json!(1);
        failed["result"] = json!({
            "phase":"execution", "status":"error",
            "request":{"request_id":"req-reconcile"},
            "response":{"id":"req-reconcile", "status":"error", "error":{"code":"denied"}},
        });
        lease
            .record_step_finished(&ticket, step.ordinal, failed.clone())
            .unwrap();
        let proof = completion_proof(4);
        lease
            .record_invocation_observation(ticket.attempt_id(), step.ordinal, proof.attempt())
            .unwrap();
        assert!(
            lease
                .record_invocation_completion(ticket.attempt_id(), step.ordinal, proof.clone())
                .is_err()
        );
        let retained = lease.finish_reconciliation(ticket.attempt_id()).unwrap();
        assert_eq!(retained.capsule_status, "execution-needs-review");
        let saved_step = retained
            .execution_fence
            .unwrap()
            .journal
            .unwrap()
            .steps
            .into_iter()
            .find(|saved| saved.ordinal == step.ordinal)
            .unwrap();
        assert_eq!(saved_step.receipt, Some(failed));
        assert_eq!(saved_step.observed_attempt, Some(proof.attempt()));
        assert!(saved_step.reconciliation.is_none());
    }

    #[test]
    fn task_reconcile_recovers_a_lost_aggregate_from_saved_successes() {
        let store = store();
        let task = ready_task(&store);
        let lease = store.lock_task(&task.id).unwrap();
        let ticket = lease.begin_execution("run", "approve").unwrap();
        let journal = lease
            .load()
            .unwrap()
            .unwrap()
            .execution_fence
            .unwrap()
            .journal
            .unwrap();
        for step in &journal.steps {
            lease.record_step_started(&ticket, step.ordinal).unwrap();
            lease
                .record_step_finished(&ticket, step.ordinal, successful_step_receipt(step))
                .unwrap();
        }
        let completed = lease.finish_reconciliation(ticket.attempt_id()).unwrap();
        assert_eq!(completed.capsule_status, "materialized");
        assert_eq!(
            completed.last_execution().unwrap().execution["reconciled_steps"],
            json!([])
        );
        let repeated = lease.finish_reconciliation(ticket.attempt_id()).unwrap();
        assert_eq!(
            repeated.execution_history.len(),
            completed.execution_history.len()
        );
        assert!(lease.begin_execution("run", "approve").is_err());
    }

    #[test]
    fn task_execution_journal_uses_existing_host_transport_shapes() {
        let mut binding = invocation_binding("req-binding");
        assert!(super::validate_invocation_binding(&binding).is_ok());
        #[cfg(unix)]
        for endpoint in ["unix:///tmp/fcp-task.sock", "/tmp/fcp-task.sock"] {
            binding.host = endpoint.to_owned();
            assert!(super::validate_invocation_binding(&binding).is_ok());
        }
        binding.host = "https://user:SECRET@host.example.test".to_owned();
        let error = super::validate_invocation_binding(&binding).unwrap_err();
        assert!(!format!("{error:#}").contains("SECRET"));
        binding.host = "https://host.example.test".to_owned();
        binding.transport_idempotency.scope_digest = "A".repeat(64);
        assert!(super::validate_invocation_binding(&binding).is_err());
    }

    #[test]
    fn task_execution_journal_retains_request_identity_and_progress_after_interruption() {
        let store = store();
        let task = ready_task(&store);
        let lease = store.lock_task(&task.id).unwrap();
        let ticket = lease.begin_execution("run", "approve").unwrap();
        let journal = lease
            .load()
            .unwrap()
            .unwrap()
            .execution_fence
            .unwrap()
            .journal
            .unwrap();
        let invoke = journal
            .steps
            .iter()
            .find(|step| step.command == "invoke")
            .expect("ready search workflow has a live invocation");
        for step in &journal.steps {
            lease.record_step_started(&ticket, step.ordinal).unwrap();
            if step.ordinal == invoke.ordinal {
                lease
                    .record_invocation_binding(
                        &ticket,
                        step.ordinal,
                        invocation_binding("req-crash"),
                    )
                    .unwrap();
                break;
            }
            lease
                .record_step_finished(&ticket, step.ordinal, successful_step_receipt(step))
                .unwrap();
        }
        let attempt = ticket.attempt_id().to_owned();
        drop(lease);

        let reopened = TaskStore::at_path(store.root_dir().to_path_buf());
        let snapshot = reopened.load(&task.id).unwrap().unwrap();
        let fence = snapshot.execution_fence.unwrap();
        assert_eq!(fence.attempt_id, attempt);
        assert_eq!(fence.state, super::TaskExecutionState::Pending);
        let saved = fence.journal.unwrap();
        let bound = saved
            .steps
            .iter()
            .find(|step| step.ordinal == invoke.ordinal)
            .unwrap();
        assert_eq!(bound.invocation, Some(invocation_binding("req-crash")));
        assert!(bound.started_at.is_some());
        assert!(bound.receipt.is_none());
        assert!(
            saved
                .steps
                .iter()
                .take_while(|step| step.ordinal != invoke.ordinal)
                .all(super::step_succeeded)
        );
        assert!(snapshot.execution_history.is_empty());
        assert!(
            reopened
                .lock_task(&task.id)
                .unwrap()
                .begin_execution("run", "approve")
                .is_err()
        );
    }

    #[test]
    fn task_execution_journal_enforces_order_attempt_and_receipt_identity() {
        let store = store();
        let task = ready_task(&store);
        let lease = store.lock_task(&task.id).unwrap();
        let ticket = lease.begin_execution("run", "approve").unwrap();
        let journal = lease
            .load()
            .unwrap()
            .unwrap()
            .execution_fence
            .unwrap()
            .journal
            .unwrap();
        assert!(journal.steps.len() > 1);
        assert!(
            lease
                .record_step_started(&ticket, journal.steps[1].ordinal)
                .is_err(),
            "a successor cannot outrun a missing durable predecessor receipt"
        );
        let first = &journal.steps[0];
        let foreign = super::TaskExecutionTicket {
            attempt_id: "a-different-attempt".to_owned(),
            revision: ticket.revision,
            resume_generation: ticket.resume_generation,
            completed_prefix: Vec::new(),
        };
        assert!(lease.record_step_started(&foreign, first.ordinal).is_err());
        lease.record_step_started(&ticket, first.ordinal).unwrap();
        assert!(lease.record_step_started(&ticket, first.ordinal).is_err());
        let mut wrong_receipt = successful_step_receipt(first);
        wrong_receipt["command"] = json!("another-primitive");
        assert!(
            lease
                .record_step_finished(&ticket, first.ordinal, wrong_receipt)
                .is_err()
        );
        let receipt = successful_step_receipt(first);
        lease
            .record_step_finished(&ticket, first.ordinal, receipt.clone())
            .unwrap();
        assert!(
            lease
                .record_step_finished(&ticket, first.ordinal, receipt)
                .is_err(),
            "a saved outcome cannot be replaced"
        );
        lease
            .record_step_started(&ticket, journal.steps[1].ordinal)
            .unwrap();
    }

    #[test]
    fn task_execution_journal_prevents_aggregate_from_hiding_unfinished_work() {
        for aggregate in [
            json!({"status":"materialized", "executed_count":0, "executed_steps":[]}),
            json!({"status":"stopped-on-primitive-error", "executed_count":0, "executed_steps":[]}),
        ] {
            let store = store();
            let task = ready_task(&store);
            let lease = store.lock_task(&task.id).unwrap();
            let ticket = lease.begin_execution("run", "approve").unwrap();
            lease
                .record_step_started(&ticket, task.compiled.steps[0].ordinal)
                .unwrap();
            let saved = lease.finish_execution(&ticket, aggregate).unwrap().unwrap();
            assert_eq!(
                saved.execution_blocker(),
                Some(super::TaskExecutionState::NeedsReview)
            );
            assert!(
                saved.execution_fence.unwrap().journal.unwrap().steps[0]
                    .receipt
                    .is_none()
            );
        }
    }

    #[test]
    fn task_execution_journal_rejects_completion_before_any_primitive_started() {
        let store = store();
        let task = ready_task(&store);
        let lease = store.lock_task(&task.id).unwrap();
        let ticket = lease.begin_execution("run", "approve").unwrap();
        let saved = lease
            .finish_execution(
                &ticket,
                json!({"status":"materialized", "executed_count":0, "executed_steps":[]}),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            saved.execution_blocker(),
            Some(super::TaskExecutionState::NeedsReview)
        );
        assert!(
            saved
                .execution_fence
                .unwrap()
                .journal
                .unwrap()
                .steps
                .iter()
                .all(|step| { step.started_at.is_none() && step.receipt.is_none() })
        );
    }

    #[test]
    fn task_execution_journal_checks_normal_and_unknown_invocation_identities() {
        for unknown in [false, true] {
            let store = store();
            let task = ready_task(&store);
            let lease = store.lock_task(&task.id).unwrap();
            let ticket = lease.begin_execution("run", "approve").unwrap();
            let journal = lease
                .load()
                .unwrap()
                .unwrap()
                .execution_fence
                .unwrap()
                .journal
                .unwrap();
            for step in &journal.steps {
                lease.record_step_started(&ticket, step.ordinal).unwrap();
                if step.command != "invoke" {
                    lease
                        .record_step_finished(&ticket, step.ordinal, successful_step_receipt(step))
                        .unwrap();
                    continue;
                }
                lease
                    .record_invocation_binding(
                        &ticket,
                        step.ordinal,
                        invocation_binding("req-bound"),
                    )
                    .unwrap();
                let mut receipt = successful_step_receipt(step);
                assert!(
                    lease
                        .record_step_finished(&ticket, step.ordinal, receipt.clone())
                        .is_err(),
                    "a bound invocation cannot accept an anonymous outcome"
                );
                if unknown {
                    receipt["status"] = json!("failed");
                    receipt["exit_code"] = json!(1);
                    receipt["result"] = json!({
                        "phase":"execution", "status":"error",
                        "request_id":"req-bound", "request":{"request_id":"req-bound"},
                        "inspection":{"operation_id":"req-bound"},
                        "error":{"type":"invoke-outcome-unknown"},
                    });
                } else {
                    receipt["result"] = json!({
                        "phase":"execution", "status":"ok",
                        "request":{"request_id":"req-bound"},
                        "response":{"id":"req-bound", "status":"ok"},
                    });
                }
                for pointer in [
                    "/result/request_id",
                    "/result/request/request_id",
                    "/result/response/id",
                    "/result/inspection/operation_id",
                ] {
                    let mut contradictory = receipt.clone();
                    let Some(value) = contradictory.pointer_mut(pointer) else {
                        continue;
                    };
                    *value = json!("req-different");
                    assert!(
                        lease
                            .record_step_finished(&ticket, step.ordinal, contradictory)
                            .is_err()
                    );
                }
                lease
                    .record_step_finished(&ticket, step.ordinal, receipt)
                    .unwrap();
                break;
            }
        }
    }

    #[test]
    fn task_execution_journal_preserves_complete_incremental_evidence() {
        let store = store();
        let task = ready_task(&store);
        let lease = store.lock_task(&task.id).unwrap();
        let ticket = lease.begin_execution("run", "approve").unwrap();
        let journal = lease
            .load()
            .unwrap()
            .unwrap()
            .execution_fence
            .unwrap()
            .journal
            .unwrap();
        let mut receipts = Vec::new();
        for step in &journal.steps {
            lease.record_step_started(&ticket, step.ordinal).unwrap();
            let receipt = successful_step_receipt(step);
            lease
                .record_step_finished(&ticket, step.ordinal, receipt.clone())
                .unwrap();
            receipts.push(receipt);
        }
        let saved = lease
            .finish_execution(
                &ticket,
                json!({"status":"materialized", "executed_count":receipts.len(),
                    "executed_steps":receipts, "withheld_count":0}),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            saved.execution_blocker(),
            Some(super::TaskExecutionState::Completed)
        );
        assert!(
            saved
                .execution_fence
                .unwrap()
                .journal
                .unwrap()
                .steps
                .iter()
                .all(super::step_succeeded)
        );
    }

    #[test]
    fn task_execution_legacy_fence_does_not_invent_recoverable_identities() {
        let store = store();
        let task = ready_task(&store);
        let lease = store.lock_task(&task.id).unwrap();
        lease.begin_execution("run", "approve").unwrap();
        let mut legacy = serde_json::to_value(lease.load().unwrap().unwrap()).unwrap();
        legacy["execution_fence"]
            .as_object_mut()
            .unwrap()
            .remove("journal");
        std::fs::write(
            store.task_path(&task.id),
            serde_json::to_vec(&legacy).unwrap(),
        )
        .unwrap();
        let loaded = lease.load().unwrap().unwrap();
        assert!(loaded.execution_fence.as_ref().unwrap().journal.is_none());
        assert!(
            lease
                .finish_reconciliation(&loaded.execution_fence.as_ref().unwrap().attempt_id)
                .is_err()
        );
        assert_eq!(
            loaded.execution_blocker(),
            Some(super::TaskExecutionState::Pending)
        );
        assert!(lease.begin_execution("run", "approve").is_err());
    }

    #[test]
    fn task_execution_lock_covers_read_dispatch_and_every_mutation() {
        let store = store();
        let task = ready_task(&store);
        let other = TaskStore::at_path(store.root_dir().to_path_buf());
        let lease = store.lock_task(&task.id).expect("first task owner");
        assert!(
            other.load(&task.id).unwrap().is_some(),
            "atomic snapshots remain readable"
        );
        for failure in [
            other.lock_task(&task.id).unwrap_err(),
            other.approve(&task.id).unwrap_err(),
            other.refresh(&task.id).unwrap_err(),
            other
                .bind(&task.id, [("zone".to_owned(), "z:private".to_owned())])
                .unwrap_err(),
            other
                .append_resolution(
                    &task.id,
                    "resolve",
                    "single-pass",
                    1,
                    0,
                    ResolutionPatch::default(),
                )
                .unwrap_err(),
            other
                .append_execution(&task.id, "run", "approve", json!({"status":"materialized"}))
                .unwrap_err(),
        ] {
            assert!(matches!(
                failure.downcast_ref::<super::TaskAccessError>(),
                Some(super::TaskAccessError::Busy)
            ));
        }
        let pending = lease
            .begin_execution("run", "approve")
            .expect("persist pending fence");
        let snapshot = other.load(&task.id).unwrap().unwrap();
        assert_eq!(snapshot.capsule_status, "execution-pending");
        assert_eq!(
            snapshot.execution_fence.as_ref().unwrap().attempt_id,
            pending.attempt_id
        );
        assert!(
            lease.approve().is_err(),
            "owning the lock does not bypass the durable fence"
        );
        assert!(
            lease
                .bind([("zone".to_owned(), "z:private".to_owned())])
                .is_err()
        );
        drop(lease);
        let reopened = other
            .lock_task(&task.id)
            .expect("OS lock releases with owner");
        assert!(matches!(
            reopened
                .begin_execution("run", "approve")
                .unwrap_err()
                .downcast_ref::<super::TaskAccessError>(),
            Some(super::TaskAccessError::ExecutionBlocked(
                super::TaskExecutionState::Pending
            ))
        ));
        let refreshed = reopened.refresh().unwrap().unwrap();
        assert_eq!(refreshed.capsule_status, "execution-pending");
        assert!(!ready_for_execution(&refreshed));
        assert_eq!(
            current_workflow_truth(&refreshed).availability,
            CommandAvailability::Unknown
        );
        assert!(
            refreshed
                .next_actions
                .iter()
                .all(|action| !action.contains("task run"))
        );
    }

    #[test]
    fn task_execution_completed_capsule_cannot_be_rebound_or_reapproved() {
        let store = store();
        let task = ready_task(&store);
        let lease = store.lock_task(&task.id).unwrap();
        let ticket = lease.begin_execution("advance", "approve").unwrap();
        let journal = lease
            .load()
            .unwrap()
            .unwrap()
            .execution_fence
            .unwrap()
            .journal
            .unwrap();
        let mut receipts = Vec::new();
        for step in &journal.steps {
            lease.record_step_started(&ticket, step.ordinal).unwrap();
            let receipt = successful_step_receipt(step);
            lease
                .record_step_finished(&ticket, step.ordinal, receipt.clone())
                .unwrap();
            receipts.push(receipt);
        }
        let result = json!({
            "status":"materialized", "executed_count":receipts.len(), "withheld_count":0,
            "executed_steps":receipts,
        });
        let finished = lease
            .finish_execution(&ticket, result.clone())
            .unwrap()
            .unwrap();
        assert_eq!(finished.capsule_status, "materialized");
        assert_eq!(
            finished.execution_blocker(),
            Some(super::TaskExecutionState::Completed)
        );
        assert_eq!(finished.execution_history[0].execution, result);
        assert!(
            lease
                .finish_execution(&ticket, json!({"status":"simulated"}))
                .is_err()
        );
        drop(lease);
        assert!(
            store
                .bind(&task.id, [("payload_json".to_owned(), "{}".to_owned())])
                .is_err()
        );
        assert!(store.approve(&task.id).is_err());
        assert!(
            store
                .append_resolution(
                    &task.id,
                    "resolve",
                    "single-pass",
                    1,
                    0,
                    ResolutionPatch::default()
                )
                .is_err()
        );
        assert!(
            store
                .append_execution(
                    &task.id,
                    "advance",
                    "simulate",
                    json!({"status":"simulated"})
                )
                .is_err()
        );
        let reloaded = store.load(&task.id).unwrap().unwrap();
        assert_eq!(reloaded.execution_history.len(), 1);
        assert!(
            ready_for_execution(&ready_task(&store)),
            "new work receives a new capsule"
        );
    }

    #[test]
    fn task_execution_uncertain_and_partial_results_stay_fenced() {
        for execution in [
            json!({"status":"stopped-on-primitive-error", "executed_count":1,
                "executed_steps":[{"command":"invoke", "side_effecting":true,
                    "result":{"error":{"type":"invoke-outcome-unknown"}, "request_id":"req-uncertain"}}]}),
            json!({"status":"stopped-on-primitive-error", "executed_count":2,
                "executed_steps":[
                    {"command":"invoke", "side_effecting":true, "result":{"phase":"execution", "status":"ok"}},
                    {"command":"invoke", "side_effecting":true, "primitive_dispatched":false,
                        "result":{"error":{"type":"invalid-workflow-auth"}}}]}),
            json!({"status":"stopped-on-primitive-error", "executed_count":1,
                "executed_steps":[{"command":"invoke", "side_effecting":true,
                    "result":{"phase":"execution", "status":"error", "invoke_attempted":false}}]}),
            json!({"status":"stopped-on-primitive-error", "executed_count":1,
                "executed_steps":[{"command":"invoke", "side_effecting":true,
                    "primitive_dispatched":false,
                    "result":{"error":{"type":"invoke-outcome-unknown"}}}]}),
            json!({"status":"stopped-on-primitive-error", "executed_count":1,
                "executed_steps":[{"result":{"status":"error"}}]}),
            json!({"status":"stopped-on-primitive-error", "executed_count":1, "executed_steps":[]}),
            json!({"status":"stopped-on-primitive-error"}),
            json!({"status":"stopped-on-primitive-error", "executed_count":1}),
            json!({"status":"unexpected"}),
        ] {
            let store = store();
            let task = ready_task(&store);
            let lease = store.lock_task(&task.id).unwrap();
            let ticket = lease.begin_execution("run", "approve").unwrap();
            let finished = lease
                .finish_execution(&ticket, execution.clone())
                .unwrap()
                .unwrap();
            assert_eq!(
                finished.execution_blocker(),
                Some(super::TaskExecutionState::NeedsReview),
                "{execution}"
            );
            assert_eq!(finished.capsule_status, "execution-needs-review");
            drop(lease);
            let retained = store.load(&task.id).unwrap().unwrap();
            assert_eq!(retained.execution_history[0].execution, execution);
            assert!(store.approve(&task.id).is_err());
        }
    }

    #[test]
    fn task_execution_definite_pre_effect_failures_and_simulation_allow_correction() {
        for execution in [
            json!({"status":"simulated", "executed_count":1, "executed_steps":[
                {"command":"invoke", "side_effecting":false,
                    "result":{"phase":"execution", "status":"ok"}}]}),
            json!({"status":"stopped-on-primitive-error", "executed_count":1,
                "executed_steps":[{"command":"invoke", "side_effecting":true,
                    "primitive_dispatched":false, "result":{"error":{"type":"argument-parse"}}}]}),
            json!({"status":"stopped-on-primitive-error", "executed_count":1,
                "executed_steps":[{"command":"invoke", "side_effecting":true,
                    "result":{"phase":"preflight", "status":"denied", "preflight":{"allowed":false}}}]}),
            json!({"status":"stopped-on-primitive-error", "executed_count":0, "executed_steps":[]}),
        ] {
            let store = store();
            let task = ready_task(&store);
            let lease = store.lock_task(&task.id).unwrap();
            let old_ticket = lease.begin_execution("run", "approve").unwrap();
            let finished = lease
                .finish_execution(&old_ticket, execution.clone())
                .unwrap()
                .unwrap();
            assert!(finished.execution_blocker().is_none(), "{execution}");
            let new_ticket = lease.begin_execution("run", "approve").unwrap();
            assert_ne!(old_ticket.attempt_id, new_ticket.attempt_id);
            assert!(
                lease
                    .finish_execution(&old_ticket, json!({"status":"simulated"}))
                    .is_err(),
                "stale finalizers cannot release a new attempt's fence"
            );
            assert_eq!(
                lease
                    .load()
                    .unwrap()
                    .unwrap()
                    .execution_fence
                    .unwrap()
                    .attempt_id,
                new_ticket.attempt_id
            );
        }
    }

    #[test]
    fn task_execution_lost_receipt_retains_pending_fence_after_store_recovery() {
        let store = store();
        let task = ready_task(&store);
        let lease = store.lock_task(&task.id).unwrap();
        let ticket = lease.begin_execution("run", "approve").unwrap();
        // Model a disappeared task store without destroying its durable data.
        let archived = store.root_dir().join("interrupted-tasks");
        std::fs::rename(store.tasks_dir(), &archived).unwrap();
        assert!(
            lease
                .finish_execution(&ticket, json!({"status":"materialized"}))
                .unwrap()
                .is_none()
        );
        std::fs::rename(&archived, store.tasks_dir()).unwrap();
        drop(lease);
        let pending = store.load(&task.id).unwrap().unwrap();
        assert_eq!(
            pending.execution_blocker(),
            Some(super::TaskExecutionState::Pending)
        );
        assert!(pending.execution_history.is_empty());
        assert!(
            store
                .lock_task(&task.id)
                .unwrap()
                .begin_execution("run", "approve")
                .is_err()
        );
    }

    #[test]
    fn task_execution_legacy_effect_evidence_cannot_be_hidden_by_rebinding() {
        let store = store();
        let task = ready_task(&store);
        let completed = store
            .append_execution(
                &task.id,
                "run",
                "approve",
                json!({
                    "status":"materialized", "executed_count":1,
                }),
            )
            .unwrap()
            .unwrap();
        // Existing capsules have no revision or fence fields. Loading them
        // must retain the already-executed meaning of their original receipt.
        let mut legacy = serde_json::to_value(&completed).unwrap();
        legacy.as_object_mut().unwrap().remove("revision");
        legacy.as_object_mut().unwrap().remove("execution_fence");
        legacy["execution_history"][0]
            .as_object_mut()
            .unwrap()
            .remove("revision");
        std::fs::write(
            store.task_path(&task.id),
            serde_json::to_vec(&legacy).unwrap(),
        )
        .unwrap();
        let completed = store.load(&task.id).unwrap().unwrap();
        assert_eq!(completed.revision, 0);
        assert_eq!(completed.execution_history[0].revision, 0);
        assert!(
            completed.execution_fence.is_none(),
            "legacy evidence has no new fence field"
        );
        assert_eq!(
            completed.execution_blocker(),
            Some(super::TaskExecutionState::Completed)
        );
        assert!(
            store
                .bind(&task.id, [("zone".to_owned(), "z:private".to_owned())])
                .is_err()
        );
        assert!(!ready_for_execution(
            &store.load(&task.id).unwrap().unwrap()
        ));
    }

    #[test]
    fn task_execution_lock_ids_cannot_alias_paths_or_other_capsules() {
        let store = store();
        for id in [
            "../w:test",
            "w:../test",
            "w_test",
            "w:a:b",
            "w:a_b",
            "w:A",
            "w:",
        ] {
            assert!(store.lock_task(id).is_err(), "{id}");
            assert!(store.load(id).is_err(), "{id}");
        }
        let task = ready_task(&store);
        let mut mismatched = task.clone();
        mismatched.id = "w:different".to_owned();
        std::fs::write(
            store.task_path(&task.id),
            serde_json::to_vec(&mismatched).unwrap(),
        )
        .unwrap();
        assert!(store.load(&task.id).is_err());
    }

    #[test]
    fn bind_updates_overrides_and_unresolved_bindings() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "send a message to a channel".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let rebound = store
            .bind(
                &task.id,
                vec![
                    ("connector".to_owned(), "slack".to_owned()),
                    ("payload_json".to_owned(), "{\"text\":\"hello\"}".to_owned()),
                ],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        assert_eq!(rebound.request.connector_override.as_deref(), Some("slack"));
        assert_eq!(rebound.compiled.status, "ready");
        assert!(rebound.unresolved_bindings.is_empty());
    }

    #[test]
    fn configuration_task_becomes_executable_after_binding_its_actual_positionals() {
        let store = store();
        for (description, value_in_intent) in [
            ("configure the webhook for github", false),
            (r#"configure the webhook for github with "existing value""#, true),
        ] {
            let created = store
                .create(WorkflowRequest {
                    intent: description.to_owned(),
                    connector_override: Some("github".to_owned()),
                    zone_override: None,
                })
                .unwrap();
            assert_eq!(created.compiled.template, "config");
            assert_eq!(created.resolution.pending_question.as_ref().unwrap().key, "key");
            let keyed = store
                .bind(&created.id, [("key".to_owned(), "setting".to_owned())])
                .unwrap()
                .unwrap();
            let (ready, expected) = if value_in_intent {
                (keyed, "existing value")
            } else {
                assert!(!ready_for_execution(&keyed));
                assert_eq!(keyed.unresolved_bindings, vec!["value"]);
                assert_eq!(keyed.resolution.pending_question.as_ref().unwrap().key, "value");
                let ready = store
                    .bind(&created.id, [("value".to_owned(), "--host".to_owned())])
                    .unwrap()
                    .unwrap();
                (ready, "--host")
            };
            assert!(ready_for_execution(&ready));
            assert!(ready.compiled.missing_information.is_empty());
            assert!(ready.has_side_effects());
            assert!(!ready.approval.workflow);
            let approved = store
                .lock_task(&ready.id)
                .unwrap()
                .approve_at_host("http://127.0.0.1:8420")
                .unwrap()
                .unwrap();
            let step = approved.compiled.steps.iter().find(|step| step.side_effecting).unwrap();
            let (argv, _) = crate::resolve_step_argv(step, Some(&effective_bindings(&approved)));
            let parsed = <crate::Cli as clap::Parser>::try_parse_from(argv).unwrap();
            let crate::Commands::Config(crate::ConfigArgs {
                command: crate::ConfigCommand::Set(args),
                ..
            }) = parsed.command else {
                panic!("expected the live config set primitive");
            };
            assert_eq!(args.key, "setting");
            assert_eq!(args.value, expected);
            assert!(ready_for_execution(&store.load(&ready.id).unwrap().unwrap()));
        }
    }

    #[test]
    fn bind_payload_file_replaces_drafted_payload_json() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC: add workflow macros\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        let applied = store
            .append_resolution(
                &task.id,
                "resolve",
                "single-pass",
                1,
                4,
                resolution_patch(&task),
            )
            .expect("resolution should persist")
            .expect("task should exist");

        assert!(
            applied
                .task
                .resolution
                .draft_bindings
                .contains_key("payload_json")
        );

        let rebound = store
            .bind(
                &task.id,
                vec![("payload_file".to_owned(), "payload.json".to_owned())],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        assert_eq!(
            rebound.bindings.get("payload_file").map(String::as_str),
            Some("payload.json")
        );
        assert!(!rebound.bindings.contains_key("payload_json"));
        assert!(
            !rebound
                .resolution
                .draft_bindings
                .contains_key("payload_json")
        );
        assert!(!effective_bindings(&rebound).contains_key("payload_json"));
    }

    #[test]
    fn bind_payload_file_replaces_existing_payload_json() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC: add workflow macros\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        let rebound = store
            .bind(
                &task.id,
                vec![(
                    "payload_json".to_owned(),
                    "{\"title\":\"custom\"}".to_owned(),
                )],
            )
            .expect("first bind should succeed")
            .expect("task should exist");

        assert!(rebound.bindings.contains_key("payload_json"));

        let switched = store
            .bind(
                &task.id,
                vec![("payload_file".to_owned(), "payload.json".to_owned())],
            )
            .expect("second bind should succeed")
            .expect("task should exist");

        assert_eq!(
            switched.bindings.get("payload_file").map(String::as_str),
            Some("payload.json")
        );
        assert!(!switched.bindings.contains_key("payload_json"));
        assert!(!effective_bindings(&switched).contains_key("payload_json"));
    }

    #[test]
    fn append_execution_updates_capsule_status() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC: add workflow macros\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let updated = store
            .append_execution(
                &task.id,
                "advance",
                "simulate",
                json!({
                    "status": "simulated",
                    "executed_count": 1,
                    "withheld_count": 2,
                    "stopped_before_side_effect": true,
                }),
            )
            .expect("execution receipt should persist")
            .expect("task should exist");

        assert_eq!(updated.capsule_status, "ready-to-approve");
        assert_eq!(updated.execution_history.len(), 1);
    }

    #[test]
    fn append_execution_surfaces_denied_capsule_status_from_primitive_payload() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC: denied\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let updated = store
            .append_execution(
                &task.id,
                "run",
                "approve",
                json!({
                    "status": "stopped-on-primitive-error",
                    "executed_count": 1,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                    "executed_steps": [{
                        "command": "show",
                        "side_effecting": false,
                        "result": {
                            "availability": {
                                "availability": "denied",
                                "authoritative": false,
                                "recoverable": true,
                                "explanation": "The operation was blocked by policy."
                            }
                        }
                    }]
                }),
            )
            .expect("execution should persist")
            .expect("task should exist");

        assert_eq!(updated.capsule_status, "denied");
        assert_eq!(
            current_workflow_truth(&updated).availability,
            CommandAvailability::Denied
        );
    }

    #[test]
    fn append_execution_surfaces_unavailable_capsule_status_from_primitive_payload() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC: unavailable\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let updated = store
            .append_execution(
                &task.id,
                "run",
                "approve",
                json!({
                    "status": "stopped-on-primitive-error",
                    "executed_count": 1,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                    "executed_steps": [{
                        "command": "show",
                        "side_effecting": false,
                        "result": {
                            "availability": {
                                "availability": "unavailable",
                                "authoritative": false,
                                "recoverable": true,
                                "explanation": "The live host was unreachable."
                            }
                        }
                    }]
                }),
            )
            .expect("execution should persist")
            .expect("task should exist");

        assert_eq!(updated.capsule_status, "unavailable");
        assert_eq!(
            current_workflow_truth(&updated).availability,
            CommandAvailability::Unavailable
        );
    }

    #[test]
    fn create_preserves_unsupported_capsule_status_for_missing_real_primitive() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "defragment the database shards across all zones".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        assert_eq!(task.compiled.status, "unsupported");
        assert_eq!(task.capsule_status, "unsupported");
        assert!(!ready_for_execution(&task));
        assert!(task.next_actions.iter().any(|action| {
            action.contains("supported real primitive") || action.contains("unsupported request")
        }));
        assert!(
            task.next_actions
                .iter()
                .all(|action| !action.contains("fwc task run")
                    && !action.contains("fwc task advance"))
        );
    }

    #[test]
    fn bind_does_not_promote_unsupported_capsule_to_ready() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "defragment the shard topology".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        assert_eq!(task.compiled.status, "unsupported");

        let rebound = store
            .bind(
                &task.id,
                vec![("connector".to_owned(), "github".to_owned())],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        assert_eq!(rebound.compiled.status, "unsupported");
        assert_eq!(rebound.capsule_status, "unsupported");
        assert!(!ready_for_execution(&rebound));
    }

    #[test]
    fn resolution_patch_drafts_payload_for_github_issue_capsule() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC: add workflow macros\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = resolution_patch(&task);

        assert_eq!(
            patch.draft_bindings.get("payload_json"),
            Some(&"{\"title\":\"FWC: add workflow macros\"}".to_owned())
        );
        assert!(resolution_patch_would_change(&task, &patch));
    }

    #[test]
    fn resolution_patch_salvages_append_lookup_and_identifier_candidate() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "find the Notion page named Roadmap and append Summary".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = resolution_patch(&task);

        assert_eq!(
            patch.draft_bindings.get("payload_json"),
            Some(&"{\"content\":\"Summary\"}".to_owned())
        );
        assert_eq!(
            patch.draft_bindings.get("page_query"),
            Some(&"Roadmap".to_owned())
        );
        assert_eq!(patch.identifier_candidates.len(), 1);
        assert_eq!(patch.identifier_candidates[0].binding, "page_id");
        assert_eq!(patch.identifier_candidates[0].query, "Roadmap");
    }

    #[test]
    fn append_resolution_turns_salvaged_append_into_single_question() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "find the Notion page named Roadmap and append Summary".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = resolution_patch(&task);
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 5, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        assert_eq!(applied.task.capsule_status, "needs-answer");
        assert_eq!(
            applied
                .task
                .resolution
                .pending_question
                .as_ref()
                .map(|question| question.key.as_str()),
            Some("page_id")
        );
        assert!(!ready_for_execution(&applied.task));
    }

    #[test]
    fn binding_identifier_clears_pending_question_and_restores_readiness() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "find the Notion page named Roadmap and append Summary".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = resolution_patch(&task);
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 5, patch)
            .expect("resolution should persist")
            .expect("task should exist");
        let rebound = store
            .bind(
                &applied.task.id,
                vec![("page_id".to_owned(), "notion-page-123".to_owned())],
            )
            .expect("binding should succeed")
            .expect("task should exist");

        assert_eq!(rebound.capsule_status, "ready-to-simulate");
        assert!(rebound.resolution.pending_question.is_none());
        assert!(rebound.resolution.identifier_candidates.is_empty());
        assert!(ready_for_execution(&rebound));
    }

    #[test]
    fn binding_connector_resets_stale_resolution_state() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "find the Notion page named Roadmap and append Summary".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let applied = store
            .append_resolution(
                &task.id,
                "resolve",
                "single-pass",
                1,
                5,
                resolution_patch(&task),
            )
            .expect("resolution should persist")
            .expect("task should exist");
        let rebound = store
            .bind(
                &applied.task.id,
                vec![("connector".to_owned(), "slack".to_owned())],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        assert!(rebound.resolution.draft_bindings.is_empty());
        assert!(rebound.resolution.identifier_candidates.is_empty());
        assert!(rebound.resolution.evidence.is_empty());
        assert!(rebound.resolution.history.is_empty());
    }

    #[test]
    fn bind_resets_approval_when_effective_state_changes() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC: add workflow macros\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        let approved = store
            .approve(&task.id)
            .expect("approve should succeed")
            .expect("task should exist");

        assert!(approved.approval.workflow);

        let rebound = store
            .bind(
                &task.id,
                vec![(
                    "payload_json".to_owned(),
                    "{\"title\":\"changed\"}".to_owned(),
                )],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        assert!(!rebound.approval.workflow);
        assert!(rebound.approval.approved_at.is_none());
    }

    #[test]
    fn bind_preserves_evidence_but_excludes_prior_revision_from_current_state() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC: add workflow macros\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        let simulated = store
            .append_execution(
                &task.id,
                "advance",
                "simulate",
                json!({
                    "status": "simulated",
                    "executed_count": 4,
                    "withheld_count": 1,
                    "stopped_before_side_effect": true,
                }),
            )
            .expect("execution should persist")
            .expect("task should exist");

        assert_eq!(simulated.capsule_status, "ready-to-approve");

        let rebound = store
            .bind(
                &task.id,
                vec![(
                    "payload_json".to_owned(),
                    "{\"title\":\"changed\"}".to_owned(),
                )],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        assert_eq!(rebound.execution_history.len(), 1);
        assert_eq!(rebound.execution_history[0].revision, simulated.revision);
        assert_eq!(rebound.revision, simulated.revision + 1);
        assert!(rebound.last_execution().is_none());
        assert_eq!(rebound.capsule_status, "ready-to-simulate");
    }

    #[test]
    fn append_resolution_resets_approval_when_resolution_changes_state() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "find the Notion page named Roadmap and append Summary".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        let approved = store
            .approve(&task.id)
            .expect("approve should succeed")
            .expect("task should exist");

        assert!(approved.approval.workflow);

        let applied = store
            .append_resolution(
                &task.id,
                "resolve",
                "single-pass",
                1,
                5,
                resolution_patch(&approved),
            )
            .expect("resolution should persist")
            .expect("task should exist");

        assert!(!applied.task.approval.workflow);
        assert!(applied.task.approval.approved_at.is_none());
        assert_eq!(applied.receipt.stop_reason, "pending-question");
    }

    #[test]
    fn append_resolution_preserves_prior_revision_execution_evidence() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue".to_owned(),
                connector_override: Some("github".to_owned()),
                zone_override: None,
            })
            .expect("task should be created");
        let simulated = store
            .append_execution(
                &task.id,
                "advance",
                "simulate",
                json!({
                    "status": "simulated",
                    "executed_count": 4,
                    "withheld_count": 1,
                    "stopped_before_side_effect": true,
                }),
            )
            .expect("execution should persist")
            .expect("task should exist");

        assert_eq!(simulated.capsule_status, "needs-clarification");

        let applied = store
            .append_resolution(
                &task.id,
                "resolve",
                "single-pass",
                1,
                4,
                ResolutionPatch {
                    draft_bindings: BTreeMap::from([(
                        "payload_json".to_owned(),
                        "{\"title\":\"FWC draft\"}".to_owned(),
                    )]),
                    identifier_candidates: Vec::new(),
                    evidence: vec!["Drafted payload_json".to_owned()],
                },
            )
            .expect("resolution should persist")
            .expect("task should exist");

        assert_eq!(applied.task.execution_history.len(), 1);
        assert_eq!(
            applied.task.execution_history[0].revision,
            simulated.revision
        );
        assert_eq!(applied.task.revision, simulated.revision + 1);
        assert!(applied.task.last_execution().is_none());
        assert_eq!(applied.task.capsule_status, "ready-to-simulate");
    }

    #[test]
    fn binding_validation_rejects_malformed_entries() {
        let error = validate_binding_entries(&["payload_json".to_owned()])
            .expect_err("missing equals sign should fail");
        assert!(error.to_string().contains("expected `key=value`"));
    }

    #[test]
    fn binding_validation_rejects_multiple_payload_sources() {
        let error = validate_binding_entries(&[
            "payload_json={\"title\":\"hello\"}".to_owned(),
            "payload_file=payload.json".to_owned(),
        ])
        .expect_err("multiple payload sources should fail");
        assert!(error.to_string().contains("mutually exclusive"));
    }

    // ── validate_binding_entries ──────────────────────────────────────

    #[test]
    fn validate_binding_entries_rejects_empty_input() {
        let error = validate_binding_entries(&[]).expect_err("empty input should fail");
        assert!(error.to_string().contains("at least one"));
    }

    #[test]
    fn validate_binding_entries_single_valid() {
        let bindings = validate_binding_entries(&["key=value".to_owned()])
            .expect("single valid entry should succeed");
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0], ("key".to_owned(), "value".to_owned()));
    }

    #[test]
    fn validate_binding_entries_multiple_valid() {
        let bindings = validate_binding_entries(&[
            "alpha=one".to_owned(),
            "beta=two".to_owned(),
            "gamma=three".to_owned(),
        ])
        .expect("multiple valid entries should succeed");
        assert_eq!(bindings.len(), 3);
        assert_eq!(bindings[0].0, "alpha");
        assert_eq!(bindings[1].0, "beta");
        assert_eq!(bindings[2].0, "gamma");
    }

    #[test]
    fn validate_binding_entries_trims_whitespace() {
        let bindings = validate_binding_entries(&["  key  =  value  ".to_owned()])
            .expect("whitespace-padded entry should succeed");
        assert_eq!(bindings[0], ("key".to_owned(), "value".to_owned()));
    }

    #[test]
    fn validate_binding_entries_rejects_empty_key() {
        let error =
            validate_binding_entries(&["=value".to_owned()]).expect_err("empty key should fail");
        assert!(error.to_string().contains("non-empty key and value"));
    }

    #[test]
    fn validate_binding_entries_rejects_empty_value() {
        let error =
            validate_binding_entries(&["key=".to_owned()]).expect_err("empty value should fail");
        assert!(error.to_string().contains("non-empty key and value"));
    }

    #[test]
    fn validate_binding_entries_rejects_no_equals_sign() {
        let error = validate_binding_entries(&["no-equals".to_owned()])
            .expect_err("missing equals should fail");
        assert!(error.to_string().contains("expected `key=value`"));
    }

    #[test]
    fn validate_binding_entries_allows_equals_in_value() {
        let bindings = validate_binding_entries(&["key=a=b=c".to_owned()])
            .expect("equals inside value should be allowed");
        assert_eq!(bindings[0], ("key".to_owned(), "a=b=c".to_owned()));
    }

    #[test]
    fn validate_binding_entries_payload_json_alone_is_ok() {
        let bindings = validate_binding_entries(&["payload_json={\"title\":\"hello\"}".to_owned()])
            .expect("payload_json alone should succeed");
        assert_eq!(bindings[0].0, "payload_json");
    }

    #[test]
    fn validate_binding_entries_payload_file_alone_is_ok() {
        let bindings = validate_binding_entries(&["payload_file=body.json".to_owned()])
            .expect("payload_file alone should succeed");
        assert_eq!(bindings[0].0, "payload_file");
    }

    // ── effective_bindings ───────────────────────────────────────────

    #[test]
    fn effective_bindings_draft_overridden_by_explicit() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        // Add a draft binding via resolution
        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::from([("repo".to_owned(), "draft-repo".to_owned())]),
            identifier_candidates: Vec::new(),
            evidence: vec!["test evidence".to_owned()],
        };
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 1, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        // Now bind the same key explicitly
        let rebound = store
            .bind(
                &applied.task.id,
                vec![("repo".to_owned(), "explicit-repo".to_owned())],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        let eff = effective_bindings(&rebound);
        assert_eq!(eff.get("repo").map(String::as_str), Some("explicit-repo"));
    }

    #[test]
    fn effective_bindings_payload_file_removes_draft_payload_json() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        // Draft payload_json via resolution
        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::from([(
                "payload_json".to_owned(),
                "{\"title\":\"test\"}".to_owned(),
            )]),
            identifier_candidates: Vec::new(),
            evidence: vec!["drafted payload".to_owned()],
        };
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 1, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        // Bind payload_file explicitly — should remove payload_json from effective
        let rebound = store
            .bind(
                &applied.task.id,
                vec![("payload_file".to_owned(), "body.json".to_owned())],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        let eff = effective_bindings(&rebound);
        assert!(eff.contains_key("payload_file"));
        assert!(!eff.contains_key("payload_json"));
    }

    #[test]
    fn effective_bindings_synthesizes_payload_when_none_set() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"my title\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        // No explicit or draft payload bindings — synthesized payload should appear
        let eff = effective_bindings(&task);
        assert!(
            eff.contains_key("payload_json"),
            "synthesized payload_json should be present"
        );
        let payload_str = eff.get("payload_json").unwrap();
        assert!(payload_str.contains("my title"));
    }

    #[test]
    fn effective_bindings_merges_draft_and_explicit() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::from([("draft_key".to_owned(), "draft_val".to_owned())]),
            identifier_candidates: Vec::new(),
            evidence: vec!["evidence".to_owned()],
        };
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 1, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        let rebound = store
            .bind(
                &applied.task.id,
                vec![("explicit_key".to_owned(), "explicit_val".to_owned())],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        let eff = effective_bindings(&rebound);
        assert_eq!(eff.get("draft_key").map(String::as_str), Some("draft_val"));
        assert_eq!(
            eff.get("explicit_key").map(String::as_str),
            Some("explicit_val")
        );
    }

    // ── ready_for_execution ──────────────────────────────────────────

    #[test]
    fn ready_for_execution_true_when_compiled_and_no_unresolved() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        // github issue with title already resolves the payload
        assert_eq!(task.compiled.status, "ready");
        assert!(task.unresolved_bindings.is_empty());
        assert!(task.resolution.pending_question.is_none());
        assert!(ready_for_execution(&task));
    }

    #[test]
    fn ready_for_execution_false_with_unresolved_bindings() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "send a message to a channel".to_owned(),
                connector_override: Some("slack".to_owned()),
                zone_override: None,
            })
            .expect("task should be created");

        // This intent is missing payload — should have unresolved bindings
        if !task.unresolved_bindings.is_empty() {
            assert!(!ready_for_execution(&task));
        }
    }

    #[test]
    fn ready_for_execution_false_with_pending_question() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "find the Notion page named Roadmap and append Summary".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = super::resolution_patch(&task);
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 5, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        // The task has a pending question for page_id
        assert!(applied.task.resolution.pending_question.is_some());
        assert!(!ready_for_execution(&applied.task));
    }

    #[test]
    fn ready_for_execution_false_with_non_ready_status() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "do something vague".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        // Vague intent likely yields needs-clarification
        if task.compiled.status != "ready" {
            assert!(!ready_for_execution(&task));
        }
    }

    // NOTE: blocking_workflow_availability was removed because it changed
    // pre-existing behavior. Tests that depended on it are removed.

    // ── task_subcommands ─────────────────────────────────────────────

    #[test]
    fn task_subcommands_non_empty() {
        let subs = super::task_subcommands();
        assert!(!subs.is_empty());
    }

    #[test]
    fn task_subcommands_contains_create() {
        let subs = super::task_subcommands();
        assert!(subs.contains(&"create"));
    }

    #[test]
    fn task_subcommands_contains_show() {
        let subs = super::task_subcommands();
        assert!(subs.contains(&"show"));
    }

    #[test]
    fn task_subcommands_contains_list() {
        let subs = super::task_subcommands();
        assert!(subs.contains(&"list"));
    }

    #[test]
    fn task_subcommands_contains_resolve() {
        let subs = super::task_subcommands();
        assert!(subs.contains(&"resolve"));
    }

    #[test]
    fn task_subcommands_contains_approve_and_run() {
        let subs = super::task_subcommands();
        assert!(subs.contains(&"approve"));
        assert!(subs.contains(&"run"));
    }

    // ── TaskStore::list ──────────────────────────────────────────────

    #[test]
    fn list_empty_store() {
        let store = store();
        let tasks = store.list(50, None).expect("list should succeed");
        assert!(tasks.is_empty());
    }

    #[test]
    fn list_returns_created_tasks() {
        let store = store();
        store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"alpha\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"beta\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let tasks = store.list(50, None).expect("list should succeed");
        assert_eq!(tasks.len(), 2);
    }

    #[test]
    fn list_respects_limit() {
        let store = store();
        for i in 0..5 {
            store
                .create(WorkflowRequest {
                    intent: format!("create a GitHub issue titled \"task {i}\""),
                    connector_override: None,
                    zone_override: None,
                })
                .expect("task should be created");
        }

        let tasks = store.list(3, None).expect("list should succeed");
        assert_eq!(tasks.len(), 3);
    }

    #[test]
    fn list_filters_by_status() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"FWC\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let matched = store
            .list(50, Some(&task.capsule_status))
            .expect("list should succeed");
        assert_eq!(matched.len(), 1);

        let unmatched = store
            .list(50, Some("nonexistent-status"))
            .expect("list should succeed");
        assert!(unmatched.is_empty());
    }

    #[test]
    fn list_sorted_by_updated_at_descending() {
        let store = store();
        let t1 = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"first\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        // Touch the second task slightly later
        let t2 = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"second\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let tasks = store.list(50, None).expect("list should succeed");
        assert_eq!(tasks.len(), 2);
        // Most recently updated should be first
        assert!(tasks[0].updated_at >= tasks[1].updated_at);
        // The second created task should have a later or equal updated_at
        assert!(t2.updated_at >= t1.updated_at);
    }

    // ── TaskStore::load ──────────────────────────────────────────────

    #[test]
    fn load_non_existent_returns_none() {
        let store = store();
        let result = store.load("w:nonexistent").expect("load should not error");
        assert!(result.is_none());
    }

    // ── TaskStore::approve ───────────────────────────────────────────

    #[test]
    fn approve_sets_workflow_and_approved_at() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        assert!(!task.approval.workflow);
        assert!(task.approval.approved_at.is_none());

        let approved = store
            .approve(&task.id)
            .expect("approve should succeed")
            .expect("task should exist");

        assert!(approved.approval.workflow);
        assert!(approved.approval.approved_at.is_some());
    }

    #[test]
    fn selected_task_destination_is_persisted_and_rebinding_clears_it() {
        let store = store();
        let created = store
            .create(WorkflowRequest {
                intent: "restart the github connector".to_owned(),
                connector_override: Some("github".to_owned()),
                zone_override: Some("z:work".to_owned()),
            })
            .unwrap();
        store
            .lock_task(&created.id)
            .unwrap()
            .approve_at_host("tcp://127.0.0.1:8420")
            .unwrap()
            .unwrap();
        let persisted = store.load(&created.id).unwrap().unwrap();
        let target = persisted.approval.destination.unwrap();
        assert_eq!(target.host, "http://127.0.0.1:8420");
        assert_eq!(target.default_zone, "z:work");
        let rebound = store
            .bind(&created.id, [("zone".to_owned(), "z:other".to_owned())])
            .unwrap()
            .unwrap();
        assert!(!rebound.approval.workflow);
        assert!(rebound.approval.destination.is_none());
    }

    #[test]
    fn approve_non_existent_returns_none() {
        let store = store();
        let result = store
            .approve("w:nonexistent")
            .expect("approve should not error");
        assert!(result.is_none());
    }

    #[test]
    fn approve_changes_capsule_status_for_side_effecting_task() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        // Side-effecting tasks should go from ready-to-simulate to approved after approve
        if task.has_side_effects() {
            let approved = store
                .approve(&task.id)
                .expect("approve should succeed")
                .expect("task should exist");
            assert_eq!(approved.capsule_status, "approved");
        }
    }

    // ── TaskStore::refresh ───────────────────────────────────────────

    #[test]
    fn refresh_preserves_data() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let refreshed = store
            .refresh(&task.id)
            .expect("refresh should succeed")
            .expect("task should exist");

        assert_eq!(refreshed.id, task.id);
        assert_eq!(refreshed.request.intent, task.request.intent);
        assert_eq!(refreshed.compiled.status, task.compiled.status);
    }

    #[test]
    fn refresh_non_existent_returns_none() {
        let store = store();
        let result = store
            .refresh("w:nonexistent")
            .expect("refresh should not error");
        assert!(result.is_none());
    }

    // ── WorkflowTask methods ─────────────────────────────────────────

    #[test]
    fn has_side_effects_true_for_mutating_intent() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        assert!(task.has_side_effects());
    }

    #[test]
    fn has_side_effects_false_for_read_only_intent() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "list GitHub issues".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        // list is a read-only operation — no side effects
        assert!(!task.has_side_effects());
    }

    #[test]
    fn last_execution_none_when_no_history() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        assert!(task.last_execution().is_none());
    }

    #[test]
    fn last_execution_returns_latest() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let first = store
            .append_execution(
                &task.id,
                "advance",
                "simulate",
                json!({
                    "status": "simulated",
                    "executed_count": 1,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                }),
            )
            .expect("execution should persist")
            .expect("task should exist");

        let second = store
            .append_execution(
                &task.id,
                "advance",
                "approve",
                json!({
                    "status": "materialized",
                    "executed_count": 2,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                }),
            )
            .expect("execution should persist")
            .expect("task should exist");

        let last = second.last_execution().expect("should have execution");
        assert_eq!(last.status, "materialized");
        assert_eq!(first.execution_history.len(), 1);
        assert_eq!(second.execution_history.len(), 2);
    }

    #[test]
    fn last_resolution_none_when_no_history() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        assert!(task.last_resolution().is_none());
    }

    #[test]
    fn last_resolution_returns_latest() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let applied = store
            .append_resolution(
                &task.id,
                "resolve",
                "single-pass",
                1,
                4,
                super::resolution_patch(&task),
            )
            .expect("resolution should persist")
            .expect("task should exist");

        let last = applied
            .task
            .last_resolution()
            .expect("should have resolution");
        assert_eq!(last.trigger, "resolve");
        assert_eq!(last.mode, "single-pass");
    }

    // ── resolution_patch_would_change ────────────────────────────────

    #[test]
    fn resolution_patch_would_change_false_for_identical() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = super::resolution_patch(&task);
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 4, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        // Apply the same patch again — should not change
        let same_patch = super::resolution_patch(&applied.task);
        assert!(
            !resolution_patch_would_change(&applied.task, &same_patch),
            "applying the same patch again should not change state"
        );
    }

    #[test]
    fn resolution_patch_would_change_true_for_new_evidence() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::new(),
            identifier_candidates: Vec::new(),
            evidence: vec!["brand new evidence".to_owned()],
        };
        assert!(resolution_patch_would_change(&task, &patch));
    }

    #[test]
    fn resolution_patch_would_change_false_for_empty_patch() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let empty_patch = ResolutionPatch::default();
        assert!(!resolution_patch_would_change(&task, &empty_patch));
    }

    // ── TaskOverview construction ────────────────────────────────────

    #[test]
    fn task_overview_from_new_task() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"overview test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let overviews = store.list(50, None).expect("list should succeed");
        assert_eq!(overviews.len(), 1);
        let overview = &overviews[0];
        assert_eq!(overview.id, task.id);
        assert!(overview.intent.contains("overview test"));
        assert_eq!(overview.chosen_connector, Some("github".to_owned()));
        assert!(overview.approval_required); // create issue is side-effecting
        assert!(!overview.approved);
        assert_eq!(overview.unresolved_bindings, 0);
        assert!(!overview.pending_question);
        assert_eq!(overview.resolution_history_count, 0);
        assert!(overview.last_execution_status.is_none());
    }

    #[test]
    fn task_overview_reflects_approval() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"approve test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        store.approve(&task.id).expect("approve should succeed");

        let overviews = store.list(50, None).expect("list should succeed");
        let overview = overviews
            .iter()
            .find(|o| o.id == task.id)
            .expect("task should be in list");
        assert!(overview.approved);
    }

    #[test]
    fn task_overview_reflects_execution_status() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"exec test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        store
            .append_execution(
                &task.id,
                "advance",
                "simulate",
                json!({
                    "status": "simulated",
                    "executed_count": 1,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                }),
            )
            .expect("execution should persist");

        let overviews = store.list(50, None).expect("list should succeed");
        let overview = overviews
            .iter()
            .find(|o| o.id == task.id)
            .expect("task should be in list");
        assert_eq!(overview.last_execution_status.as_deref(), Some("simulated"));
        assert_eq!(
            overview.workflow_truth.availability,
            CommandAvailability::LiveRuntime
        );
    }

    #[test]
    fn task_overview_reflects_pending_question() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "find the Notion page named Roadmap and append Summary".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = super::resolution_patch(&task);
        store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 5, patch)
            .expect("resolution should persist");

        let overviews = store.list(50, None).expect("list should succeed");
        let overview = overviews
            .iter()
            .find(|o| o.id == task.id)
            .expect("task should be in list");
        assert!(overview.pending_question);
        assert_eq!(overview.resolution_history_count, 1);
    }

    #[test]
    fn task_overview_uses_execution_receipt_truth_when_latest_run_failed() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"overview denied\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        store
            .append_execution(
                &task.id,
                "run",
                "approve",
                json!({
                    "status": "stopped-on-primitive-error",
                    "executed_count": 1,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                    "executed_steps": [{
                        "command": "show",
                        "side_effecting": false,
                        "result": {
                            "availability": {
                                "availability": "denied",
                                "authoritative": false,
                                "recoverable": true,
                                "explanation": "Approval was rejected."
                            }
                        }
                    }]
                }),
            )
            .expect("execution should persist");

        let overviews = store.list(50, None).expect("list should succeed");
        let overview = overviews
            .iter()
            .find(|o| o.id == task.id)
            .expect("task should be in list");
        assert_eq!(overview.capsule_status, "denied");
        assert_eq!(
            overview.workflow_truth.availability,
            CommandAvailability::Denied
        );
        assert_eq!(
            overview.workflow_truth.source_of_truth,
            "workflow-execution-receipt"
        );
    }

    // ── ApprovalState default ────────────────────────────────────────

    #[test]
    fn approval_state_default_values() {
        let state = super::ApprovalState::default();
        assert!(!state.workflow);
        assert!(state.approved_at.is_none());
    }

    // ── Serde round-trips ────────────────────────────────────────────

    #[test]
    fn workflow_request_serde_round_trip() {
        let request = WorkflowRequest {
            intent: "create a GitHub issue titled \"serde test\"".to_owned(),
            connector_override: Some("github".to_owned()),
            zone_override: Some("z:work".to_owned()),
        };
        let json_str = serde_json::to_string(&request).expect("serialize should succeed");
        let deserialized: WorkflowRequest =
            serde_json::from_str(&json_str).expect("deserialize should succeed");
        assert_eq!(deserialized.intent, request.intent);
        assert_eq!(deserialized.connector_override, request.connector_override);
        assert_eq!(deserialized.zone_override, request.zone_override);
    }

    #[test]
    fn workflow_request_serde_no_overrides() {
        let request = WorkflowRequest {
            intent: "list issues".to_owned(),
            connector_override: None,
            zone_override: None,
        };
        let json_str = serde_json::to_string(&request).expect("serialize should succeed");
        let deserialized: WorkflowRequest =
            serde_json::from_str(&json_str).expect("deserialize should succeed");
        assert_eq!(deserialized.intent, "list issues");
        assert!(deserialized.connector_override.is_none());
        assert!(deserialized.zone_override.is_none());
    }

    #[test]
    fn approval_state_serde_round_trip() {
        let state = super::ApprovalState {
            workflow: true,
            approved_at: Some("2026-03-07T12:00:00Z".to_owned()),
            ..Default::default()
        };
        let json_str = serde_json::to_string(&state).expect("serialize should succeed");
        let deserialized: super::ApprovalState =
            serde_json::from_str(&json_str).expect("deserialize should succeed");
        assert!(deserialized.workflow);
        assert_eq!(
            deserialized.approved_at.as_deref(),
            Some("2026-03-07T12:00:00Z")
        );
    }

    #[test]
    fn execution_receipt_serde_round_trip() {
        let receipt = super::ExecutionReceipt {
            revision: 0,
            recorded_at: "2026-03-07T12:00:00Z".to_owned(),
            trigger: "advance".to_owned(),
            mode: "simulate".to_owned(),
            status: "simulated".to_owned(),
            executed_count: 3,
            withheld_count: 1,
            stopped_before_side_effect: true,
            execution: json!({ "status": "simulated" }),
        };
        let json_str = serde_json::to_string(&receipt).expect("serialize should succeed");
        let deserialized: super::ExecutionReceipt =
            serde_json::from_str(&json_str).expect("deserialize should succeed");
        assert_eq!(deserialized.trigger, "advance");
        assert_eq!(deserialized.executed_count, 3);
        assert_eq!(deserialized.withheld_count, 1);
        assert!(deserialized.stopped_before_side_effect);
    }

    #[test]
    fn resolution_receipt_serde_round_trip() {
        let receipt = super::ResolutionReceipt {
            recorded_at: "2026-03-07T12:00:00Z".to_owned(),
            trigger: "resolve".to_owned(),
            mode: "single-pass".to_owned(),
            status: "updated".to_owned(),
            status_before: "new".to_owned(),
            status_after: "needs-answer".to_owned(),
            stop_reason: "pending-question".to_owned(),
            pass_count: 1,
            safe_step_count: 4,
            changed: true,
            added_draft_bindings: vec!["payload_json".to_owned()],
            identifier_candidates_added: 1,
            evidence_added: 2,
            pending_question_key: Some("page_id".to_owned()),
        };
        let json_str = serde_json::to_string(&receipt).expect("serialize should succeed");
        let deserialized: super::ResolutionReceipt =
            serde_json::from_str(&json_str).expect("deserialize should succeed");
        assert_eq!(deserialized.trigger, "resolve");
        assert!(deserialized.changed);
        assert_eq!(deserialized.pass_count, 1);
        assert_eq!(deserialized.safe_step_count, 4);
        assert_eq!(
            deserialized.pending_question_key.as_deref(),
            Some("page_id")
        );
    }

    // ── Data structure construction ──────────────────────────────────

    #[test]
    fn identifier_candidate_construction() {
        let candidate = super::IdentifierCandidate {
            binding: "page_id".to_owned(),
            query: "Roadmap".to_owned(),
            status: "needs-search".to_owned(),
            connector: Some("notion".to_owned()),
            operation_hint: Some("search".to_owned()),
            rationale: "Need the concrete page ID".to_owned(),
        };
        assert_eq!(candidate.binding, "page_id");
        assert_eq!(candidate.query, "Roadmap");
        assert_eq!(candidate.connector.as_deref(), Some("notion"));
        assert_eq!(candidate.operation_hint.as_deref(), Some("search"));
    }

    #[test]
    fn clarification_prompt_construction() {
        let prompt = super::ClarificationPrompt {
            key: "connector".to_owned(),
            question: "Which connector?".to_owned(),
            rationale: "Ambiguous".to_owned(),
            examples: vec!["connector=slack".to_owned()],
            suggested_bindings: vec!["connector=slack".to_owned()],
        };
        assert_eq!(prompt.key, "connector");
        assert_eq!(prompt.question, "Which connector?");
        assert_eq!(prompt.examples.len(), 1);
        assert_eq!(prompt.suggested_bindings.len(), 1);
    }

    #[test]
    fn resolution_state_default_is_empty() {
        let state = super::ResolutionState::default();
        assert!(state.draft_bindings.is_empty());
        assert!(state.identifier_candidates.is_empty());
        assert!(state.evidence.is_empty());
        assert!(state.pending_question.is_none());
        assert!(state.history.is_empty());
    }

    #[test]
    fn resolution_patch_default_is_empty() {
        let patch = ResolutionPatch::default();
        assert!(patch.draft_bindings.is_empty());
        assert!(patch.identifier_candidates.is_empty());
        assert!(patch.evidence.is_empty());
    }

    // ── WorkflowRequest::compile ─────────────────────────────────────

    #[test]
    fn compile_simulate_mode_when_not_approved() {
        let request = WorkflowRequest {
            intent: "create a GitHub issue titled \"test\"".to_owned(),
            connector_override: None,
            zone_override: None,
        };
        let compiled = request.compile(false);
        assert_eq!(compiled.mode, "do-simulate");
    }

    #[test]
    fn compile_approve_mode_when_approved() {
        let request = WorkflowRequest {
            intent: "create a GitHub issue titled \"test\"".to_owned(),
            connector_override: None,
            zone_override: None,
        };
        let compiled = request.compile(true);
        assert_eq!(compiled.mode, "do-approve");
    }

    #[test]
    fn compile_respects_connector_override() {
        let request = WorkflowRequest {
            intent: "send a message".to_owned(),
            connector_override: Some("slack".to_owned()),
            zone_override: None,
        };
        let compiled = request.compile(false);
        assert_eq!(compiled.connector_override.as_deref(), Some("slack"));
    }

    #[test]
    fn compile_respects_zone_override() {
        let request = WorkflowRequest {
            intent: "create an issue".to_owned(),
            connector_override: None,
            zone_override: Some("z:work".to_owned()),
        };
        let compiled = request.compile(false);
        assert_eq!(compiled.zone.as_deref(), Some("z:work"));
    }

    // ═══════════════════════════════════════════════════════════════════
    // Bead 29.7.2: Workflow truth — execution failure parsing tests
    // ═══════════════════════════════════════════════════════════════════

    #[test]
    fn parse_all_seven_availability_tags() {
        let tags = [
            ("live-runtime", CommandAvailability::LiveRuntime),
            ("offline-artifact", CommandAvailability::OfflineArtifact),
            ("unsupported", CommandAvailability::Unsupported),
            ("planned", CommandAvailability::Planned),
            ("unavailable", CommandAvailability::Unavailable),
            ("denied", CommandAvailability::Denied),
            ("unknown", CommandAvailability::Unknown),
        ];
        for (tag, expected) in &tags {
            assert_eq!(
                parse_command_availability(tag),
                Some(*expected),
                "Failed to parse tag '{tag}'",
            );
        }
    }

    #[test]
    fn parse_invalid_availability_tag_returns_none() {
        assert!(parse_command_availability("invalid").is_none());
        assert!(parse_command_availability("").is_none());
        assert!(parse_command_availability("LIVE-RUNTIME").is_none());
    }

    #[test]
    fn execution_failure_truth_extracts_denied() {
        let execution = serde_json::json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "denied",
                        "authoritative": false,
                        "recoverable": true,
                        "explanation": "Policy blocks this operation"
                    }
                }
            }]
        });
        let truth = execution_failure_truth(&execution).unwrap();
        assert_eq!(truth.availability, CommandAvailability::Denied);
        assert!(!truth.authoritative);
        assert!(truth.recoverable);
        assert!(truth.explanation.contains("Policy"));
    }

    #[test]
    fn execution_failure_truth_extracts_unavailable() {
        let execution = serde_json::json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "unavailable",
                        "authoritative": false,
                        "recoverable": true,
                        "explanation": "Host unreachable"
                    }
                }
            }]
        });
        let truth = execution_failure_truth(&execution).unwrap();
        assert_eq!(truth.availability, CommandAvailability::Unavailable);
        assert!(truth.recoverable);
    }

    #[test]
    fn execution_failure_truth_extracts_unsupported() {
        let execution = serde_json::json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "unsupported",
                        "authoritative": false,
                        "recoverable": false,
                        "explanation": "Not supported"
                    }
                }
            }]
        });
        let truth = execution_failure_truth(&execution).unwrap();
        assert_eq!(truth.availability, CommandAvailability::Unsupported);
        assert!(!truth.recoverable);
    }

    #[test]
    fn execution_failure_truth_returns_none_for_empty_steps() {
        let execution = serde_json::json!({"executed_steps": []});
        assert!(execution_failure_truth(&execution).is_none());
    }

    #[test]
    fn execution_failure_truth_returns_none_for_missing_availability() {
        let execution = serde_json::json!({
            "executed_steps": [{"result": {"data": "ok"}}]
        });
        assert!(execution_failure_truth(&execution).is_none());
    }

    #[test]
    fn execution_failure_capsule_status_denied() {
        let execution = serde_json::json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "denied",
                        "recoverable": true,
                        "explanation": "Blocked"
                    }
                }
            }]
        });
        assert_eq!(execution_failure_capsule_status(&execution), Some("denied"));
    }

    #[test]
    fn execution_failure_capsule_status_unavailable() {
        let execution = serde_json::json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "unavailable",
                        "recoverable": true,
                        "explanation": "Timeout"
                    }
                }
            }]
        });
        assert_eq!(
            execution_failure_capsule_status(&execution),
            Some("unavailable")
        );
    }

    #[test]
    fn execution_failure_capsule_status_live_runtime_returns_none() {
        let execution = serde_json::json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "live-runtime",
                        "authoritative": true,
                        "recoverable": false,
                        "explanation": "Success"
                    }
                }
            }]
        });
        // Success states don't produce a failure capsule status
        assert!(execution_failure_capsule_status(&execution).is_none());
    }

    #[test]
    fn execution_failure_defaults_authoritative_from_availability() {
        // When authoritative is missing, should default from availability
        let execution = serde_json::json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "live-runtime",
                        "explanation": "Host responded"
                    }
                }
            }]
        });
        let truth = execution_failure_truth(&execution).unwrap();
        // LiveRuntime.is_authoritative() == true
        assert!(truth.authoritative);
    }

    // ═══════════════════════════════════════════════════════════════════
    // Bead 29.8.4: Truthfulness snapshot/invariant expansion
    // ═══════════════════════════════════════════════════════════════════

    #[test]
    fn parse_availability_round_trips_with_tag() {
        let tags = [
            "live-runtime",
            "offline-artifact",
            "unsupported",
            "planned",
            "unavailable",
            "denied",
            "unknown",
        ];
        for tag in &tags {
            let parsed = parse_command_availability(tag);
            assert!(parsed.is_some(), "Failed to parse '{}'", tag);
            assert_eq!(
                parsed.unwrap().tag(),
                *tag,
                "Round-trip failed for '{}'",
                tag
            );
        }
    }

    #[test]
    fn parse_availability_whitespace_returns_none() {
        assert!(parse_command_availability(" live-runtime").is_none());
        assert!(parse_command_availability("live-runtime ").is_none());
        assert!(parse_command_availability("").is_none());
    }

    #[test]
    fn parse_availability_case_sensitive() {
        assert!(parse_command_availability("Live-Runtime").is_none());
        assert!(parse_command_availability("DENIED").is_none());
        assert!(parse_command_availability("Unknown").is_none());
    }

    #[test]
    fn execution_failure_truth_extracts_planned() {
        let execution = json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "planned",
                        "explanation": "Not yet implemented"
                    }
                }
            }]
        });
        let truth = execution_failure_truth(&execution).unwrap();
        assert!(matches!(truth.availability, CommandAvailability::Planned));
    }

    #[test]
    fn execution_failure_truth_extracts_unknown() {
        let execution = json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "unknown",
                        "explanation": "Cannot determine"
                    }
                }
            }]
        });
        let truth = execution_failure_truth(&execution).unwrap();
        assert!(matches!(truth.availability, CommandAvailability::Unknown));
    }

    #[test]
    fn execution_failure_truth_extracts_offline_artifact() {
        let execution = json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "offline-artifact",
                        "explanation": "From local cache"
                    }
                }
            }]
        });
        let truth = execution_failure_truth(&execution).unwrap();
        assert!(matches!(
            truth.availability,
            CommandAvailability::OfflineArtifact
        ));
    }

    #[test]
    fn execution_failure_truth_extracts_live_runtime() {
        let execution = json!({
            "executed_steps": [{
                "result": {
                    "availability": {
                        "availability": "live-runtime",
                        "explanation": "Live host"
                    }
                }
            }]
        });
        let truth = execution_failure_truth(&execution).unwrap();
        assert!(matches!(
            truth.availability,
            CommandAvailability::LiveRuntime
        ));
        assert!(truth.authoritative);
    }

    #[test]
    fn execution_failure_truth_authoritative_defaults_from_availability() {
        let all_tags = [
            ("live-runtime", true),
            ("offline-artifact", false),
            ("unsupported", false),
            ("planned", false),
            ("unavailable", false),
            ("denied", false),
            ("unknown", false),
        ];
        for (tag, expected_auth) in &all_tags {
            let execution = json!({
                "executed_steps": [{
                    "result": {
                        "availability": {
                            "availability": tag,
                            "explanation": "test"
                        }
                    }
                }]
            });
            if let Some(truth) = execution_failure_truth(&execution) {
                assert_eq!(
                    truth.authoritative, *expected_auth,
                    "authoritative mismatch for tag '{}'",
                    tag,
                );
            }
        }
    }

    #[test]
    fn execution_failure_truth_returns_none_for_wrong_key() {
        let execution = json!({
            "steps": [{ "result": { "availability": { "availability": "denied" } } }]
        });
        assert!(execution_failure_truth(&execution).is_none());
    }

    #[test]
    fn execution_failure_truth_uses_last_step() {
        let execution = json!({
            "executed_steps": [
                { "result": { "availability": { "availability": "live-runtime", "explanation": "first" } } },
                { "result": { "availability": { "availability": "denied", "explanation": "second" } } }
            ]
        });
        let truth = execution_failure_truth(&execution).unwrap();
        assert!(matches!(truth.availability, CommandAvailability::Denied));
    }

    #[test]
    fn execution_failure_capsule_status_unsupported() {
        let execution = json!({
            "executed_steps": [{
                "result": {
                    "availability": { "availability": "unsupported", "explanation": "test" }
                }
            }]
        });
        let status = execution_failure_capsule_status(&execution);
        assert!(status.is_some());
        assert!(status.unwrap().contains("unsupported"));
    }

    #[test]
    fn execution_failure_capsule_status_planned() {
        let execution = json!({
            "executed_steps": [{
                "result": {
                    "availability": { "availability": "planned", "explanation": "test" }
                }
            }]
        });
        let status = execution_failure_capsule_status(&execution);
        assert!(status.is_some());
        assert!(status.unwrap().contains("planned"));
    }

    #[test]
    fn execution_failure_capsule_status_unknown() {
        let execution = json!({
            "executed_steps": [{
                "result": {
                    "availability": { "availability": "unknown", "explanation": "test" }
                }
            }]
        });
        let status = execution_failure_capsule_status(&execution);
        assert!(status.is_some());
    }

    #[test]
    fn execution_failure_capsule_status_offline_returns_none() {
        let execution = json!({
            "executed_steps": [{
                "result": {
                    "availability": { "availability": "offline-artifact", "explanation": "test" }
                }
            }]
        });
        // Success state: no failure capsule
        let status = execution_failure_capsule_status(&execution);
        assert!(status.is_none());
    }

    #[test]
    fn execution_failure_capsule_status_empty_steps_returns_none() {
        let execution = json!({ "executed_steps": [] });
        assert!(execution_failure_capsule_status(&execution).is_none());
    }

    // ── Additional parse_command_availability edge cases ─────────────

    #[test]
    fn parse_command_availability_partial_match_returns_none() {
        assert!(parse_command_availability("live").is_none());
        assert!(parse_command_availability("runtime").is_none());
        assert!(parse_command_availability("live_runtime").is_none());
    }

    #[test]
    fn parse_command_availability_all_seven_variants_tag_roundtrip() {
        let pairs = [
            ("live-runtime", "live-runtime"),
            ("offline-artifact", "offline-artifact"),
            ("unsupported", "unsupported"),
            ("planned", "planned"),
            ("unavailable", "unavailable"),
            ("denied", "denied"),
            ("unknown", "unknown"),
        ];
        for (tag, expected_tag) in pairs {
            let parsed = parse_command_availability(tag).unwrap();
            assert_eq!(parsed.tag(), expected_tag);
        }
    }

    // ── current_workflow_truth — various execution scenarios ─────────

    #[test]
    fn current_workflow_truth_live_runtime_when_no_failure() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"truth test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let updated = store
            .append_execution(
                &task.id,
                "advance",
                "simulate",
                json!({
                    "status": "simulated",
                    "executed_count": 1,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                }),
            )
            .expect("execution should persist")
            .expect("task should exist");

        let truth = current_workflow_truth(&updated);
        assert_eq!(truth.availability, CommandAvailability::LiveRuntime);
    }

    #[test]
    fn current_workflow_truth_uses_compiled_when_no_execution() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"truth no exec\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        // No execution history — truth should come from compiled (ready = LiveRuntime)
        let truth = current_workflow_truth(&task);
        assert_eq!(truth.availability, CommandAvailability::LiveRuntime);
    }

    #[test]
    fn current_workflow_truth_for_lifecycle_intent() {
        // "disable slack" is now a supported lifecycle intent (added in the
        // intent/readiness/recovery expansion commit). The compiler maps it to
        // a lifecycle command, which requires a live host for execution.
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "disable the slack connector in z:work".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        let truth = current_workflow_truth(&task);
        assert_eq!(truth.availability, CommandAvailability::LiveRuntime);
    }

    #[test]
    fn current_workflow_truth_planned_from_execution() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"planned\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let updated = store
            .append_execution(
                &task.id,
                "run",
                "approve",
                json!({
                    "status": "stopped-on-primitive-error",
                    "executed_count": 1,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                    "executed_steps": [{
                        "command": "show",
                        "side_effecting": false,
                        "result": {
                            "availability": {
                                "availability": "planned",
                                "explanation": "Coming soon"
                            }
                        }
                    }]
                }),
            )
            .expect("execution should persist")
            .expect("task should exist");

        let truth = current_workflow_truth(&updated);
        assert_eq!(truth.availability, CommandAvailability::Planned);
    }

    #[test]
    fn current_workflow_truth_unknown_from_execution() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"unknown\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let updated = store
            .append_execution(
                &task.id,
                "run",
                "approve",
                json!({
                    "status": "stopped-on-primitive-error",
                    "executed_count": 1,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                    "executed_steps": [{
                        "command": "show",
                        "side_effecting": false,
                        "result": {
                            "availability": {
                                "availability": "unknown",
                                "explanation": "Could not determine"
                            }
                        }
                    }]
                }),
            )
            .expect("execution should persist")
            .expect("task should exist");

        let truth = current_workflow_truth(&updated);
        assert_eq!(truth.availability, CommandAvailability::Unknown);
    }

    // ── effective_bindings boundary conditions ───────────────────────

    #[test]
    fn effective_bindings_empty_task_has_no_payload_file() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "list GitHub issues".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        let eff = effective_bindings(&task);
        assert!(!eff.contains_key("payload_file"));
    }

    #[test]
    fn effective_bindings_payload_json_explicit_wins_over_draft() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"conflict\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::from([(
                "payload_json".to_owned(),
                "{\"title\":\"draft\"}".to_owned(),
            )]),
            identifier_candidates: Vec::new(),
            evidence: Vec::new(),
        };
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 1, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        let rebound = store
            .bind(
                &applied.task.id,
                vec![(
                    "payload_json".to_owned(),
                    "{\"title\":\"explicit\"}".to_owned(),
                )],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        let eff = effective_bindings(&rebound);
        assert_eq!(
            eff.get("payload_json").map(String::as_str),
            Some("{\"title\":\"explicit\"}")
        );
    }

    #[test]
    fn effective_bindings_both_draft_and_explicit_merge() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"both\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::from([
                ("key_a".to_owned(), "draft_a".to_owned()),
                ("key_b".to_owned(), "draft_b".to_owned()),
            ]),
            identifier_candidates: Vec::new(),
            evidence: Vec::new(),
        };
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 1, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        let rebound = store
            .bind(
                &applied.task.id,
                vec![("key_b".to_owned(), "explicit_b".to_owned())],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        let eff = effective_bindings(&rebound);
        // draft key_a is still visible
        assert_eq!(eff.get("key_a").map(String::as_str), Some("draft_a"));
        // explicit key_b wins
        assert_eq!(eff.get("key_b").map(String::as_str), Some("explicit_b"));
    }

    // ── resolution_patch edge cases ──────────────────────────────────

    #[test]
    fn resolution_patch_empty_for_list_intent() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "list GitHub issues".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = super::resolution_patch(&task);
        assert!(!patch.draft_bindings.contains_key("payload_json"));
    }

    #[test]
    fn resolution_patch_skips_already_explicit_bound_key() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"skip test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = super::resolution_patch(&task);
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 4, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        let rebound = store
            .bind(
                &applied.task.id,
                vec![(
                    "payload_json".to_owned(),
                    "{\"title\":\"custom\"}".to_owned(),
                )],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        let patch2 = super::resolution_patch(&rebound);
        assert!(!patch2.draft_bindings.contains_key("payload_json"));
    }

    // ── resolution_patch_would_change deeper coverage ────────────────

    #[test]
    fn resolution_patch_would_change_true_for_new_draft_binding() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"change test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::from([("new_key".to_owned(), "new_value".to_owned())]),
            identifier_candidates: Vec::new(),
            evidence: Vec::new(),
        };
        assert!(resolution_patch_would_change(&task, &patch));
    }

    #[test]
    fn resolution_patch_would_change_false_if_binding_already_explicit() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"bound test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let rebound = store
            .bind(&task.id, vec![("my_key".to_owned(), "my_value".to_owned())])
            .expect("bind should succeed")
            .expect("task should exist");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::from([("my_key".to_owned(), "my_value".to_owned())]),
            identifier_candidates: Vec::new(),
            evidence: Vec::new(),
        };
        // Key already in bindings — no change
        assert!(!resolution_patch_would_change(&rebound, &patch));
    }

    #[test]
    fn resolution_patch_would_change_true_for_new_identifier_candidate() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"id test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let candidate = super::IdentifierCandidate {
            binding: "issue_id".to_owned(),
            query: "My Issue".to_owned(),
            status: "needs-search".to_owned(),
            connector: Some("github".to_owned()),
            operation_hint: Some("search".to_owned()),
            rationale: "Need identifier".to_owned(),
        };
        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::new(),
            identifier_candidates: vec![candidate],
            evidence: Vec::new(),
        };
        assert!(resolution_patch_would_change(&task, &patch));
    }

    #[test]
    fn resolution_patch_would_change_false_for_duplicate_evidence() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"evidence test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::new(),
            identifier_candidates: Vec::new(),
            evidence: vec!["existing evidence".to_owned()],
        };
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 1, patch.clone())
            .expect("resolution should persist")
            .expect("task should exist");

        assert!(!resolution_patch_would_change(&applied.task, &patch));
    }

    // ── ready_for_execution more edge cases ──────────────────────────

    #[test]
    fn ready_for_execution_true_for_read_only_list_task() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "list GitHub issues".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        if task.compiled.status == "ready" {
            assert!(ready_for_execution(&task));
        }
    }

    // ── validate_binding_entries more cases ──────────────────────────

    #[test]
    fn validate_binding_entries_many_valid_entries() {
        let entries: Vec<String> = (0..10).map(|i| format!("key{i}=value{i}")).collect();
        let bindings = validate_binding_entries(&entries).expect("should succeed");
        assert_eq!(bindings.len(), 10);
        for (i, (key, value)) in bindings.iter().enumerate() {
            assert_eq!(key.as_str(), format!("key{i}").as_str());
            assert_eq!(value.as_str(), format!("value{i}").as_str());
        }
    }

    #[test]
    fn validate_binding_entries_first_eq_used_as_split() {
        let bindings = validate_binding_entries(&["x=y=z".to_owned()]).expect("should succeed");
        assert_eq!(bindings[0].0, "x");
        assert_eq!(bindings[0].1, "y=z");
    }

    #[test]
    fn validate_binding_entries_whitespace_only_key_rejected() {
        let err = validate_binding_entries(&["   =value".to_owned()])
            .expect_err("empty-after-trim key should fail");
        assert!(err.to_string().contains("non-empty key and value"));
    }

    #[test]
    fn validate_binding_entries_whitespace_only_value_rejected() {
        let err = validate_binding_entries(&["key=   ".to_owned()])
            .expect_err("empty-after-trim value should fail");
        assert!(err.to_string().contains("non-empty key and value"));
    }

    // ── task_subcommands full coverage ───────────────────────────────

    #[test]
    fn task_subcommands_contains_all_expected() {
        let subs = super::task_subcommands();
        for expected in &[
            "create",
            "show",
            "list",
            "resolve",
            "ask",
            "advance",
            "bind",
            "approve",
            "run",
            "resume",
            "reconcile",
        ] {
            assert!(subs.contains(expected), "missing subcommand '{}'", expected);
        }
    }

    #[test]
    fn task_subcommands_count_is_eleven() {
        assert_eq!(super::task_subcommands().len(), 11);
    }

    // ── TaskStore::bind — zone override path ─────────────────────────

    #[test]
    fn bind_zone_override_resets_resolution_and_approval() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"zone test\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::from([(
                "payload_json".to_owned(),
                "{\"title\":\"x\"}".to_owned(),
            )]),
            identifier_candidates: Vec::new(),
            evidence: vec!["some evidence".to_owned()],
        };
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 4, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        let rebound = store
            .bind(
                &applied.task.id,
                vec![("zone".to_owned(), "z:personal".to_owned())],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        assert!(rebound.resolution.draft_bindings.is_empty());
        assert!(rebound.resolution.identifier_candidates.is_empty());
        assert!(rebound.resolution.evidence.is_empty());
        assert_eq!(rebound.request.zone_override.as_deref(), Some("z:personal"));
    }

    #[test]
    fn bind_same_connector_does_not_reset_resolution() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"no reset\"".to_owned(),
                connector_override: Some("github".to_owned()),
                zone_override: None,
            })
            .expect("task should be created");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::from([(
                "payload_json".to_owned(),
                "{\"title\":\"draft\"}".to_owned(),
            )]),
            identifier_candidates: Vec::new(),
            evidence: vec!["evidence".to_owned()],
        };
        let applied = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 4, patch)
            .expect("resolution should persist")
            .expect("task should exist");

        let rebound = store
            .bind(
                &applied.task.id,
                vec![("connector".to_owned(), "github".to_owned())],
            )
            .expect("bind should succeed")
            .expect("task should exist");

        // Same connector — resolution should NOT have been reset
        assert!(!rebound.resolution.draft_bindings.is_empty());
    }

    // ── append_resolution — no-change path ──────────────────────────

    #[test]
    fn append_resolution_no_change_status_for_empty_patch() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"no change\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let applied = store
            .append_resolution(
                &task.id,
                "resolve",
                "single-pass",
                1,
                4,
                ResolutionPatch::default(),
            )
            .expect("resolution should persist")
            .expect("task should exist");

        assert_eq!(applied.receipt.status, "no-change");
        assert!(!applied.receipt.changed);
    }

    #[test]
    fn append_resolution_non_existent_returns_none() {
        let store = store();
        let result = store
            .append_resolution(
                "w:nonexistent",
                "resolve",
                "single-pass",
                1,
                0,
                ResolutionPatch::default(),
            )
            .expect("should not error");
        assert!(result.is_none());
    }

    #[test]
    fn append_resolution_deduplicates_evidence() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"dedup\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::new(),
            identifier_candidates: Vec::new(),
            evidence: vec!["unique evidence item".to_owned()],
        };
        let applied1 = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 1, patch.clone())
            .expect("should succeed")
            .expect("task should exist");

        assert_eq!(applied1.receipt.evidence_added, 1);
        assert_eq!(applied1.task.resolution.evidence.len(), 1);

        let applied2 = store
            .append_resolution(&task.id, "resolve", "single-pass", 1, 1, patch)
            .expect("should succeed")
            .expect("task should exist");

        assert_eq!(applied2.receipt.evidence_added, 0);
        assert_eq!(applied2.task.resolution.evidence.len(), 1);
    }

    // ── append_execution edge cases ──────────────────────────────────

    #[test]
    fn append_execution_non_existent_returns_none() {
        let store = store();
        let result = store
            .append_execution(
                "w:nonexistent",
                "advance",
                "simulate",
                json!({"status": "simulated"}),
            )
            .expect("should not error");
        assert!(result.is_none());
    }

    #[test]
    fn append_execution_missing_status_defaults_to_unknown() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"unk status\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let updated = store
            .append_execution(
                &task.id,
                "advance",
                "simulate",
                json!({}), // no "status" key
            )
            .expect("should succeed")
            .expect("task should exist");

        let last = updated.last_execution().unwrap();
        assert_eq!(last.status, "unknown");
    }

    #[test]
    fn append_execution_counts_parsed_correctly() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"counts\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let updated = store
            .append_execution(
                &task.id,
                "advance",
                "simulate",
                json!({
                    "status": "simulated",
                    "executed_count": 7,
                    "withheld_count": 3,
                    "stopped_before_side_effect": true,
                }),
            )
            .expect("should succeed")
            .expect("task should exist");

        let last = updated.last_execution().unwrap();
        assert_eq!(last.executed_count, 7);
        assert_eq!(last.withheld_count, 3);
        assert!(last.stopped_before_side_effect);
    }

    #[test]
    fn append_execution_materialized_sets_capsule_status() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"materialized\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let approved = store.approve(&task.id).expect("approve").expect("exist");

        let updated = store
            .append_execution(
                &approved.id,
                "run",
                "approve",
                json!({
                    "status": "materialized",
                    "executed_count": 1,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                }),
            )
            .expect("should succeed")
            .expect("task should exist");

        assert_eq!(updated.capsule_status, "materialized");
    }

    // ── TaskStore::bind — non-existent task ─────────────────────────

    #[test]
    fn bind_non_existent_returns_none() {
        let store = store();
        let result = store
            .bind("w:nonexistent", vec![("key".to_owned(), "val".to_owned())])
            .expect("should not error");
        assert!(result.is_none());
    }

    // ── TaskStore::root_dir ─────────────────────────────────────────

    #[test]
    fn task_store_root_dir_reflects_at_path() {
        let path = std::path::PathBuf::from("/tmp/fwc-test-root-dir");
        let store = TaskStore::at_path(path.clone());
        assert_eq!(store.root_dir(), path.as_path());
    }

    // ── IdentifierCandidate serde roundtrip ──────────────────────────

    #[test]
    fn identifier_candidate_serde_roundtrip() {
        let candidate = super::IdentifierCandidate {
            binding: "issue_id".to_owned(),
            query: "FWC Bug".to_owned(),
            status: "needs-search".to_owned(),
            connector: Some("github".to_owned()),
            operation_hint: Some("search_issues".to_owned()),
            rationale: "Need the issue ID".to_owned(),
        };
        let json = serde_json::to_string(&candidate).expect("serialize");
        let deserialized: super::IdentifierCandidate =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(deserialized.binding, "issue_id");
        assert_eq!(deserialized.query, "FWC Bug");
        assert_eq!(deserialized.connector.as_deref(), Some("github"));
        assert_eq!(
            deserialized.operation_hint.as_deref(),
            Some("search_issues")
        );
    }

    #[test]
    fn identifier_candidate_no_connector_serde() {
        let candidate = super::IdentifierCandidate {
            binding: "page_id".to_owned(),
            query: "Roadmap".to_owned(),
            status: "needs-search".to_owned(),
            connector: None,
            operation_hint: None,
            rationale: "Need page id".to_owned(),
        };
        let json = serde_json::to_string(&candidate).expect("serialize");
        let deserialized: super::IdentifierCandidate =
            serde_json::from_str(&json).expect("deserialize");
        assert!(deserialized.connector.is_none());
        assert!(deserialized.operation_hint.is_none());
    }

    // ── ClarificationPrompt serde roundtrip ──────────────────────────

    #[test]
    fn clarification_prompt_serde_roundtrip() {
        let prompt = super::ClarificationPrompt {
            key: "payload_json".to_owned(),
            question: "What payload?".to_owned(),
            rationale: "Need request body".to_owned(),
            examples: vec!["payload_json={\"x\":1}".to_owned()],
            suggested_bindings: vec!["payload_file=body.json".to_owned()],
        };
        let json = serde_json::to_string(&prompt).expect("serialize");
        let deserialized: super::ClarificationPrompt =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(deserialized.key, "payload_json");
        assert_eq!(deserialized.examples.len(), 1);
        assert_eq!(deserialized.suggested_bindings.len(), 1);
    }

    // ── ResolutionState serde roundtrip ──────────────────────────────

    #[test]
    fn resolution_state_serde_roundtrip() {
        let state = super::ResolutionState {
            draft_bindings: BTreeMap::from([("k".to_owned(), "v".to_owned())]),
            identifier_candidates: Vec::new(),
            evidence: vec!["e1".to_owned()],
            pending_question: None,
            history: Vec::new(),
        };
        let json = serde_json::to_string(&state).expect("serialize");
        let deserialized: super::ResolutionState =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(deserialized.evidence.len(), 1);
        assert_eq!(
            deserialized.draft_bindings.get("k").map(String::as_str),
            Some("v")
        );
    }

    // ── AppliedResolution fields ─────────────────────────────────────

    #[test]
    fn applied_resolution_receipt_matches_task_id_and_counts() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"applied\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let patch = ResolutionPatch {
            draft_bindings: BTreeMap::new(),
            identifier_candidates: Vec::new(),
            evidence: vec!["applied evidence".to_owned()],
        };
        let applied = store
            .append_resolution(&task.id, "resolve-test", "multi-pass", 3, 7, patch)
            .expect("should succeed")
            .expect("task should exist");

        assert_eq!(applied.receipt.trigger, "resolve-test");
        assert_eq!(applied.receipt.mode, "multi-pass");
        assert_eq!(applied.receipt.pass_count, 3);
        assert_eq!(applied.receipt.safe_step_count, 7);
        assert_eq!(applied.task.id, task.id);
    }

    // ── capsule status derivation ────────────────────────────────────

    #[test]
    fn capsule_status_not_ready_when_unresolved() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "send a Slack message to a channel".to_owned(),
                connector_override: Some("slack".to_owned()),
                zone_override: None,
            })
            .expect("task should be created");

        // When there are unresolved bindings the status must not be "ready"
        if !task.unresolved_bindings.is_empty() {
            assert_ne!(task.capsule_status, "ready");
        }
    }

    #[test]
    fn capsule_status_requires_review_when_execution_evidence_is_incomplete() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"exec error\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");

        let updated = store
            .append_execution(
                &task.id,
                "run",
                "approve",
                json!({
                    "status": "stopped-on-primitive-error",
                    "executed_count": 1,
                    "withheld_count": 0,
                    "stopped_before_side_effect": false,
                    // A reported dispatch without its evidence cannot prove
                    // that replaying this capsule would be safe.
                }),
            )
            .expect("should succeed")
            .expect("task should exist");

        assert_eq!(updated.capsule_status, "execution-needs-review");
    }

    // ── WorkflowTask metadata ─────────────────────────────────────────

    #[test]
    fn workflow_task_schema_version_is_one() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"schema ver\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        assert_eq!(task.schema_version, 1);
    }

    #[test]
    fn workflow_task_id_starts_with_w_colon() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"id prefix\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        assert!(
            task.id.starts_with("w:"),
            "id should start with 'w:' but got {}",
            task.id
        );
    }

    #[test]
    fn workflow_task_created_and_updated_at_are_set() {
        let store = store();
        let task = store
            .create(WorkflowRequest {
                intent: "create a GitHub issue titled \"timestamps\"".to_owned(),
                connector_override: None,
                zone_override: None,
            })
            .expect("task should be created");
        assert!(!task.created_at.is_empty());
        assert!(!task.updated_at.is_empty());
    }
}
