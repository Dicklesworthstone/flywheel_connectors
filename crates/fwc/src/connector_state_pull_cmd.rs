//! Pull an explicitly authorized root into a host-owned connector-state replica.
//!
//! Explicit fallback donors form one bounded host-side recovery plan. A pull
//! sends exactly one request to the selected recipient, never retries an
//! ambiguous response, and validates the complete ordered attempt receipt.
//! `--inspect` instead checks an already-retained exact root without asking the
//! host to contact a donor or to perform another import.
//! `--inspect --follow` discovers and verifies the recipient's retained head
//! under a local follow grant, even if an earlier response lost its root ID.
//! `--follow` discovers and imports one current root under separately configured
//! follow grants. It is one bounded synchronization, never a polling loop.
//! `--follow --watch` repeats only after a verified receipt has been flushed,
//! under one deadline and count limit. Any uncertain attempt stops the watch.
//! As with other synchronous CLI writers, blocked output must make progress
//! before execution can return; it never grants another request a fresh budget.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::Args;
use fcp_core::{ConnectorId, InstanceId, ObjectId, TailscaleNodeId, ZoneId};
use fcp_host::{
    CONNECTOR_STATE_RECOVERY_SCHEMA_VERSION, CONNECTOR_STATE_TRANSFER_SCHEMA_VERSION,
    ConnectorStateDiscoveryRequest, ConnectorStateExportRequest,
    ConnectorStateFollowInspectionRequest, ConnectorStateFollowInspectionResponse,
    ConnectorStateFollowInspectionStatus, ConnectorStateInspectionRequest,
    ConnectorStateInspectionResponse, ConnectorStateInspectionStatus, ConnectorStatePullRequest,
    ConnectorStatePullResponse, ConnectorStateRecoveryOutcome, ConnectorStateRecoveryRequest,
    ConnectorStateRecoveryResponse, ConnectorStateSyncRequest, ConnectorStateTransferLimits,
    ConnectorStateTransferScope, MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES,
    MAX_CONNECTOR_STATE_RECOVERY_CANDIDATES, MAX_CONNECTOR_STATE_RECOVERY_REQUEST_BYTES,
    MAX_CONNECTOR_STATE_RECOVERY_TIMEOUT_MS, MAX_CONNECTOR_STATE_TRANSFER_CANONICAL_BYTES,
    MAX_CONNECTOR_STATE_TRANSFER_OBJECTS, MAX_CONNECTOR_STATE_TRANSFER_WIRE_BYTES,
};
use serde::Serialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    CliExitCode, CommandAvailability, CommandEnvelope, Commands, ConnectorCommand,
    ConnectorStateCommand, DispatchOutcome, ExecutionOutcome, HostAdminClient, KnowledgeState,
    OutputFormat, PreparedCli, inject_truth_source_metadata, pipe::budget::ExecutionBudget,
    resolve_host_config, sha256_prefixed,
};

const ADMIN_TOKEN_ENV: &str = "FCP_HOST_ADMIN_BEARER_TOKEN";
const MAX_ADMIN_TOKEN_BYTES: u64 = 65_536;
const MAX_PULL_RESPONSE_BYTES: u64 = 16 * 1024;
const MAX_PULL_TIMEOUT_MS: u64 = 300_000;
const DEFAULT_WATCH_POLL_INTERVAL_MS: u64 = 1_000;
const DEFAULT_WATCH_MAX_SYNCS: u64 = 100;

#[derive(Args, Debug, Serialize)]
pub(crate) struct ConnectorStatePullArgs {
    /// Inspect retained state without importing; add --follow to discover its head.
    ///
    /// The donor ID selects the local grant; the donor is not contacted. This
    /// read does not establish whether a previous timed-out import has settled
    /// and never authorizes retrying it. Cannot be combined with recovery.
    #[arg(long, conflicts_with_all = ["fallback", "attempt_timeout_ms"])]
    inspect: bool,

    /// Discover and import one current donor root under explicit follow grants.
    ///
    /// This performs one bounded synchronization. Both peers must independently
    /// configure a follow grant; an exact-root grant never grants this authority.
    /// With --inspect, only the local retained head is read; the donor is not contacted.
    #[arg(long, conflicts_with_all = ["root", "fallback", "attempt_timeout_ms"])]
    follow: bool,

    /// Repeat successful follow synchronizations, emitting flushed NDJSON.
    ///
    /// One --timeout-ms budget covers setup, requests, output and polling. Any
    /// uncertain attempt stops immediately; a watch never retries a failure.
    #[arg(long, requires = "follow", conflicts_with_all = ["root", "inspect", "fallback", "attempt_timeout_ms"])]
    watch: bool,

    /// Wait after a confirmed watch receipt; defaults to 1000 milliseconds.
    #[arg(long, requires = "watch", value_parser = clap::value_parser!(u64).range(100..=60_000))]
    poll_interval_ms: Option<u64>,

    /// Maximum confirmed watch synchronizations; defaults to 100.
    #[arg(long, requires = "watch", value_parser = clap::value_parser!(u64).range(1..=10_000))]
    max_syncs: Option<u64>,

    /// Exact canonical connector ID; local installation is not required.
    #[arg(long)]
    connector: String,

    /// Exact state zone authorized by both peers' transfer grants.
    #[arg(long)]
    zone: String,

    /// Configured donor node ID, not a URL.
    #[arg(long)]
    peer: String,

    /// Exact grant ID configured independently at donor and recipient.
    #[arg(long)]
    grant: String,

    /// Additional donor and independent grant, as PEER=GRANT, in attempt order.
    ///
    /// Repeat at most seven times. Every donor must authorize the same root,
    /// scope and limits. Only failed downloads may move to the next donor;
    /// import failures and ambiguous recipient responses are never retried.
    #[arg(long, value_name = "PEER=GRANT")]
    fallback: Vec<String>,

    /// Complete-download deadline per donor when --fallback is present.
    ///
    /// Defaults to the smaller of 10000 and --timeout-ms. Must not exceed the
    /// total deadline. This is not a fresh timeout for each page.
    #[arg(long, requires = "fallback", value_parser = clap::value_parser!(u64).range(1..=MAX_CONNECTOR_STATE_RECOVERY_TIMEOUT_MS))]
    attempt_timeout_ms: Option<u64>,

    /// Trusted root object ID, as 64 hexadecimal digits or objectid:<hex>.
    #[arg(long, required_unless_present = "follow", conflicts_with = "follow")]
    root: Option<String>,

    /// Exact instance authorized by the grants; omit only for unscoped state.
    #[arg(long)]
    instance: Option<String>,

    /// Upper bound on state objects plus their root; may only narrow the grant.
    #[arg(long, default_value_t = MAX_CONNECTOR_STATE_TRANSFER_OBJECTS)]
    max_objects: usize,

    /// Upper bound on canonical headers and bodies; may only narrow the grant.
    #[arg(long, default_value_t = MAX_CONNECTOR_STATE_TRANSFER_CANONICAL_BYTES)]
    max_canonical_bytes: usize,

    /// Upper bound on the donor's complete JSON export response.
    #[arg(long, default_value_t = MAX_CONNECTOR_STATE_TRANSFER_WIRE_BYTES)]
    max_wire_bytes: usize,

    /// Deadline through response consumption, in milliseconds.
    ///
    /// With --fallback, also bounds the entire host recovery plan and must be
    /// at most 60000. A timeout does not prove that replica import did not occur.
    /// With --watch, this is the original overall deadline, including poll waits.
    #[arg(long, default_value_t = 30_000, value_parser = clap::value_parser!(u64).range(1..=MAX_PULL_TIMEOUT_MS))]
    timeout_ms: u64,

    /// Read the selected host's admin bearer secret from this file.
    ///
    /// Defaults to FCP_HOST_ADMIN_BEARER_TOKEN. The secret is sent only to the
    /// selected host's protected owner-zone route, never to the donor peer.
    #[arg(long, value_name = "PATH")]
    admin_token_file: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PullFailure {
    InvalidRequest,
    InvalidRecovery,
    InvalidWatch,
    IncompatibleWatchFormat,
    MissingHost,
    InvalidHost,
    MissingCredential,
    InvalidCredential,
    Transport,
    Timeout,
    Http(u16),
    InvalidResponse,
    ResponseTooLarge,
}

impl PullFailure {
    const fn description(self) -> (&'static str, &'static str, CliExitCode) {
        match self {
            Self::InvalidRequest => (
                "invalid-state-pull-request",
                "State pull requires exact canonical connector, zone and peer IDs, a nonempty bounded grant ID and positive limits. Supply either an exact root or --follow; follow cannot be combined with fallback donors or an attempt timeout. Add --inspect for a read-only observation.",
                CliExitCode::Validation,
            ),
            Self::InvalidRecovery => (
                "invalid-state-recovery-plan",
                "Recovery requires at most seven PEER=GRANT fallbacks, distinct donors and grants, and positive attempt/total deadlines with attempt <= total <= 60000 ms. --attempt-timeout-ms requires --fallback.",
                CliExitCode::Validation,
            ),
            Self::InvalidWatch => (
                "invalid-state-watch-request",
                "State watch requires --follow --watch, a poll interval of 100..=60000 ms and 1..=10000 synchronizations. Watch options cannot be used with an exact root, inspection or fallback recovery; watch must use streaming dispatch.",
                CliExitCode::Validation,
            ),
            Self::IncompatibleWatchFormat => (
                "incompatible-state-watch-format",
                "State watch emits flushed NDJSON records. Use the default format, --format ndjson or --format jsonl without buffered rendering transforms, row limits or token statistics.",
                CliExitCode::Validation,
            ),
            Self::MissingHost => (
                "missing-state-pull-host",
                "State pull requires a selected recipient host. Supply --host or configure a host context.",
                CliExitCode::Transport,
            ),
            Self::InvalidHost => (
                "invalid-state-pull-host",
                "State transfer requires HTTPS, literal loopback HTTP, or a Unix socket with a valid host read deadline. The selected host endpoint or client configuration does not meet those requirements.",
                CliExitCode::Validation,
            ),
            Self::MissingCredential => (
                "missing-admin-credential",
                "State pull requires --admin-token-file or FCP_HOST_ADMIN_BEARER_TOKEN for the selected recipient host.",
                CliExitCode::PolicyDenied,
            ),
            Self::InvalidCredential => (
                "invalid-admin-credential",
                "The host admin secret could not be read or is not a nonempty bounded HTTP bearer token.",
                CliExitCode::Validation,
            ),
            Self::Transport => (
                "state-pull-unavailable",
                "The recipient did not return a readable state-pull response. Its replica may still have changed.",
                CliExitCode::Transport,
            ),
            Self::Timeout => (
                "state-pull-timeout",
                "The state pull exceeded its deadline. The recipient may still finish retaining the replica.",
                CliExitCode::Transport,
            ),
            Self::Http(401 | 403) => (
                "state-pull-denied",
                "The host denied this state pull. Check the admin credential and both peers' grants for the selected exact-root or follow mode.",
                CliExitCode::PolicyDenied,
            ),
            Self::Http(_) => (
                "state-pull-rejected",
                "The recipient did not accept the state pull. Inspect its configured donor, grants and replica state before another attempt.",
                CliExitCode::Transport,
            ),
            Self::InvalidResponse => (
                "invalid-state-pull-response",
                "The host returned invalid metadata or a response for a different peer, grant, scope or root. Replica publication is unconfirmed.",
                CliExitCode::Transport,
            ),
            Self::ResponseTooLarge => (
                "state-pull-response-too-large",
                "The host's state-pull metadata response exceeded its 16 KiB limit. Replica publication is unconfirmed.",
                CliExitCode::Transport,
            ),
        }
    }
}

// The loop owns admission and pacing; transport validation and flushed output
// are separate callbacks. A callback error never authorizes another attempt.
#[derive(Debug, PartialEq, Eq)]
enum WatchStop<E> {
    SyncLimit,
    Deadline,
    Failed(E),
    OutputClosed,
}

#[derive(Debug, PartialEq, Eq)]
struct WatchRun<E> {
    attempted_syncs: u64,
    successful_syncs: u64,
    stopped: WatchStop<E>,
}

fn watch_loop<R, E>(
    budget: ExecutionBudget,
    poll_interval_ms: u64,
    max_syncs: u64,
    mut synchronize: impl FnMut(Duration) -> std::result::Result<R, E>,
    mut emit: impl FnMut(u64, R) -> std::io::Result<()>,
) -> WatchRun<E> {
    let mut run = WatchRun {
        attempted_syncs: 0,
        successful_syncs: 0,
        stopped: WatchStop::Deadline,
    };
    loop {
        if run.successful_syncs >= max_syncs {
            run.stopped = WatchStop::SyncLimit;
            return run;
        }
        let Ok(Some(remaining)) = budget.remaining_ms(Instant::now()) else {
            return run;
        };
        run.attempted_syncs += 1;
        let receipt = match synchronize(Duration::from_millis(remaining)) {
            Ok(receipt) => receipt,
            Err(error) => {
                run.stopped = WatchStop::Failed(error);
                return run;
            }
        };
        let sequence = run.successful_syncs + 1;
        if emit(sequence, receipt).is_err() {
            run.stopped = WatchStop::OutputClosed;
            return run;
        }
        run.successful_syncs = sequence;
        // A slow flush consumes the original budget. Successful output never
        // refreshes it, and blocked output cannot be preempted by this thread.
        let Ok(Some(remaining)) = budget.remaining_ms(Instant::now()) else {
            return run;
        };
        if run.successful_syncs >= max_syncs {
            run.stopped = WatchStop::SyncLimit;
            return run;
        }
        std::thread::sleep(Duration::from_millis(poll_interval_ms.min(remaining)));
    }
}

#[cfg(test)]
mod watch_control_tests {
    use super::{ExecutionBudget, WatchStop, watch_loop};
    use std::cell::RefCell;
    use std::time::{Duration, Instant};

    #[test]
    fn watch_control_flushes_each_receipt_before_the_next_request_and_stops_at_limit() {
        let events = RefCell::new(Vec::new());
        let run = watch_loop(
            ExecutionBudget::start(Some(5_000), Instant::now()),
            0,
            3,
            |_| {
                events.borrow_mut().push("request");
                Ok::<_, &'static str>(17)
            },
            |sequence, receipt| {
                assert!((1..=3).contains(&sequence));
                assert_eq!(receipt, 17);
                events.borrow_mut().push("flush");
                Ok(())
            },
        );
        assert_eq!(run.stopped, WatchStop::SyncLimit);
        assert_eq!(run.attempted_syncs, 3);
        assert_eq!(run.successful_syncs, 3);
        assert_eq!(
            events.into_inner(),
            ["request", "flush", "request", "flush", "request", "flush"]
        );
    }

    #[test]
    fn watch_control_never_retries_an_attempted_error() {
        let mut requests = 0;
        let mut emitted = Vec::new();
        let run = watch_loop(
            ExecutionBudget::start(Some(5_000), Instant::now()),
            0,
            100,
            |_| {
                requests += 1;
                if requests == 1 {
                    Ok(19)
                } else {
                    Err("uncertain")
                }
            },
            |sequence, receipt| {
                emitted.push((sequence, receipt));
                Ok(())
            },
        );
        assert_eq!(run.stopped, WatchStop::Failed("uncertain"));
        assert_eq!(requests, 2);
        assert_eq!(run.attempted_syncs, 2);
        assert_eq!(run.successful_syncs, 1);
        assert_eq!(emitted, [(1, 19)]);
    }

    #[test]
    fn watch_control_stops_on_partial_or_failed_output() {
        let mut requests = 0;
        let run = watch_loop(
            ExecutionBudget::start(Some(5_000), Instant::now()),
            0,
            100,
            |_| {
                requests += 1;
                Ok::<_, &'static str>(23)
            },
            |_, _| Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
        );
        assert_eq!(run.stopped, WatchStop::OutputClosed);
        assert_eq!(requests, 1);
        assert_eq!(run.attempted_syncs, 1);
        assert_eq!(run.successful_syncs, 0);
    }

    #[test]
    fn watch_control_expired_setup_budget_authorizes_no_request() {
        let started = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let run = watch_loop(
            ExecutionBudget::start(Some(100), started),
            100,
            100,
            |_| -> std::result::Result<(), &'static str> {
                panic!("expired setup budget must not authorize a request")
            },
            |_, _| panic!("there is no confirmed receipt"),
        );
        assert_eq!(run.stopped, WatchStop::Deadline);
        assert_eq!(run.attempted_syncs, 0);
        assert_eq!(run.successful_syncs, 0);
    }

    #[test]
    fn watch_control_output_time_never_renews_the_original_deadline() {
        let started = Instant::now();
        let run = watch_loop(
            ExecutionBudget::start(Some(100), started),
            0,
            100,
            |timeout| {
                assert!(timeout <= Duration::from_millis(100));
                Ok::<_, &'static str>(29)
            },
            |sequence, _| {
                assert_eq!(sequence, 1);
                std::thread::sleep(Duration::from_millis(120));
                Ok(())
            },
        );
        assert_eq!(run.stopped, WatchStop::Deadline);
        assert_eq!(run.attempted_syncs, 1);
        assert_eq!(run.successful_syncs, 1);
    }

    #[test]
    fn watch_control_poll_wait_is_bounded_by_the_remaining_budget() {
        let run = watch_loop(
            ExecutionBudget::start(Some(100), Instant::now()),
            100,
            100,
            |_| Ok::<_, &'static str>(31),
            |sequence, _| {
                assert_eq!(sequence, 1);
                Ok(())
            },
        );
        assert_eq!(run.stopped, WatchStop::Deadline);
        assert_eq!(run.attempted_syncs, 1);
        assert_eq!(run.successful_syncs, 1);
    }
}

pub(crate) fn execute_watch_if_requested(
    prepared: &PreparedCli,
) -> Result<Option<ExecutionOutcome>> {
    if watch_args(prepared).is_none() {
        return Ok(None);
    }
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    Ok(Some(ExecutionOutcome {
        text: String::new(),
        exit_code: execute_watch_with_writer(prepared, &mut writer)?,
    }))
}

fn watch_args(prepared: &PreparedCli) -> Option<&ConnectorStatePullArgs> {
    let Commands::Connector(connector) = &prepared.cli.command else {
        return None;
    };
    let ConnectorCommand::State(state) = &connector.command else {
        return None;
    };
    let ConnectorStateCommand::Pull(args) = &state.command else {
        return None;
    };
    args.watch.then_some(args)
}

struct PreparedWatch {
    client: HostAdminClient,
    token: Zeroizing<String>,
    request: ConnectorStateSyncRequest,
    endpoint_hash: String,
    poll_interval_ms: u64,
    max_syncs: u64,
}

fn prepare_watch(
    prepared: &PreparedCli,
    args: &ConnectorStatePullArgs,
    budget: ExecutionBudget,
) -> std::result::Result<PreparedWatch, PullFailure> {
    // Unlike tail's event limit, the global row limit is a buffered rendering
    // transform. Watch has its own explicit maximum synchronization count.
    if !matches!(
        prepared.format,
        OutputFormat::Toon | OutputFormat::Ndjson | OutputFormat::Jsonl
    ) || prepared.render_options.has_transform()
        || prepared.cli.token_stats
        || !prepared.cli.columns.is_empty()
        || prepared.cli.sort_by.is_some()
        || prepared.cli.limit != 0
        || prepared.cli.no_headers
    {
        return Err(PullFailure::IncompatibleWatchFormat);
    }
    let poll_interval_ms = args
        .poll_interval_ms
        .unwrap_or(DEFAULT_WATCH_POLL_INTERVAL_MS);
    let max_syncs = args.max_syncs.unwrap_or(DEFAULT_WATCH_MAX_SYNCS);
    if !args.watch
        || !args.follow
        || !(100..=60_000).contains(&poll_interval_ms)
        || !(1..=10_000).contains(&max_syncs)
    {
        return Err(PullFailure::InvalidWatch);
    }
    let request = prepare_follow(args)?;
    let _ = budget
        .remaining_ms(Instant::now())
        .map_err(|_| PullFailure::Timeout)?;
    let host = resolve_host_config(prepared.cli.host.as_deref())
        .map_err(|_| PullFailure::InvalidHost)?
        .ok_or(PullFailure::MissingHost)?;
    let _ = budget
        .remaining_ms(Instant::now())
        .map_err(|_| PullFailure::Timeout)?;
    // Owner credentials must never inherit an environment proxy or travel to
    // an unprotected remote HTTP endpoint. Redirects and retries are disabled.
    let client = HostAdminClient::for_invocation_inspection(&host.endpoint)
        .map_err(|_| PullFailure::InvalidHost)?;
    let _ = budget
        .remaining_ms(Instant::now())
        .map_err(|_| PullFailure::Timeout)?;
    let token = read_admin_token(args.admin_token_file.as_deref())?;
    let _ = budget
        .remaining_ms(Instant::now())
        .map_err(|_| PullFailure::Timeout)?;
    Ok(PreparedWatch {
        client,
        token,
        request,
        endpoint_hash: sha256_prefixed(host.endpoint.as_bytes()),
        poll_interval_ms,
        max_syncs,
    })
}

fn execute_watch_with_writer(prepared: &PreparedCli, writer: &mut dyn Write) -> Result<ExitCode> {
    let started = Instant::now();
    let Some(args) = watch_args(prepared) else {
        anyhow::bail!("state watch requires the connector state pull --watch command");
    };
    // Setup and credential resolution consume this same deadline. Neither a
    // successful request nor a successful flush creates a new command budget.
    let budget = ExecutionBudget::start(Some(args.timeout_ms), started);
    let watch = match prepare_watch(prepared, args, budget) {
        Ok(watch) => watch,
        Err(error) => {
            let mut record = watch_record("error", 0, 0, None, started);
            let exit_code = watch_error_fields(&mut record, error, None);
            return Ok(if write_watch_record(writer, &record).is_ok() {
                exit_code.into()
            } else {
                CliExitCode::Transport.into()
            });
        }
    };
    let mut start = watch_record("start", 0, 0, None, started);
    start["request"] = json!(&watch.request);
    start["host_endpoint_hash"] = json!(&watch.endpoint_hash);
    start["timeout_ms"] = json!(args.timeout_ms);
    start["poll_interval_ms"] = json!(watch.poll_interval_ms);
    start["max_syncs"] = json!(watch.max_syncs);
    start["transfer_outcome"] = json!("not-started");
    if write_watch_record(writer, &start).is_err() {
        return Ok(CliExitCode::Transport.into());
    }

    let mut last_verified_root = None;
    let run = watch_loop(
        budget,
        watch.poll_interval_ms,
        watch.max_syncs,
        |timeout| follow(&watch.client, &watch.request, &watch.token, timeout),
        |sequence, receipt| {
            let root = receipt.root_object_id;
            let mut record = watch_record("replica", sequence, sequence, Some(root), started);
            record["sequence"] = json!(sequence);
            record["replica"] = json!(receipt);
            record["transfer_outcome"] = json!("verified");
            write_watch_record(writer, &record)?;
            // Evidence advances only after the complete verified receipt was
            // delivered. This root need not be either peer's current head.
            last_verified_root = Some(root);
            Ok(())
        },
    );
    if matches!(run.stopped, WatchStop::OutputClosed) {
        // A partial frame may already be on stdout. Never append a summary or
        // return an anyhow error that the outer renderer could print after it.
        return Ok(CliExitCode::Transport.into());
    }
    let mut terminal = watch_record(
        "complete",
        run.attempted_syncs,
        run.successful_syncs,
        last_verified_root,
        started,
    );
    terminal["transfer_outcome"] = json!(if run.successful_syncs == 0 {
        "not-started"
    } else {
        "verified"
    });
    let exit_code = match run.stopped {
        WatchStop::SyncLimit => {
            terminal["reason"] = json!("sync-limit");
            CliExitCode::Success
        }
        WatchStop::Deadline => {
            if run.successful_syncs == 0 {
                watch_error_fields(&mut terminal, PullFailure::Timeout, None)
            } else {
                terminal["reason"] = json!("deadline");
                CliExitCode::Success
            }
        }
        WatchStop::Failed(error) => {
            // A lost/error receipt never erases earlier confirmed evidence,
            // but it cannot establish the outcome of the current attempt.
            watch_error_fields(&mut terminal, error, Some(run.attempted_syncs))
        }
        WatchStop::OutputClosed => unreachable!("output failure handled above"),
    };
    Ok(if write_watch_record(writer, &terminal).is_ok() {
        exit_code.into()
    } else {
        CliExitCode::Transport.into()
    })
}

fn watch_record(
    record_type: &str,
    attempted_syncs: u64,
    successful_syncs: u64,
    last_verified_root: Option<ObjectId>,
    started: Instant,
) -> Value {
    json!({
        "type": record_type, "command": "connector", "subcommand": "state pull",
        "mode": "watch", "source": if attempted_syncs == 0 { "local-validation" } else { "host-admin-api" },
        "attempted_syncs": attempted_syncs, "successful_syncs": successful_syncs,
        "last_verified_root": last_verified_root, "elapsed_ms": started.elapsed().as_millis(),
        "replica_only": true, "connector_activated": false, "lease_acquired": false,
        "automatic_retry_allowed": false,
        "current_donor_head": "unconfirmed", "current_replica_head": "unconfirmed",
    })
}

fn watch_error_fields(
    record: &mut Value,
    error: PullFailure,
    attempted_sync: Option<u64>,
) -> CliExitCode {
    let (kind, message, exit_code) = error.description();
    let message = if error == PullFailure::Timeout && attempted_sync.is_none() {
        "State watch exhausted its original deadline before starting a synchronization. No state import was requested."
    } else {
        message
    };
    record["type"] = json!("error");
    record["reason"] = json!("failed");
    record["attempted_sync"] = json!(attempted_sync);
    record["transfer_outcome"] = json!(if attempted_sync.is_some() {
        "unknown"
    } else {
        "not-started"
    });
    record["error"] = json!({
        "type": kind, "message": message,
        "http_status": match error { PullFailure::Http(status) => Some(status), _ => None },
    });
    exit_code
}

fn write_watch_record(writer: &mut dyn Write, record: &Value) -> std::io::Result<()> {
    serde_json::to_writer(&mut *writer, record).map_err(std::io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

pub(crate) fn dispatch(
    args: &ConnectorStatePullArgs,
    explicit_host: Option<&str>,
) -> Result<DispatchOutcome> {
    // Streaming watches must never silently become buffered one-shot mutations.
    if args.watch || args.poll_interval_ms.is_some() || args.max_syncs.is_some() {
        return Ok(failure(PullFailure::InvalidWatch, false));
    }
    if args.inspect {
        if args.follow {
            return Ok(dispatch_follow_inspection(args, explicit_host));
        }
        return Ok(dispatch_inspection(args, explicit_host));
    }
    if args.follow {
        return Ok(dispatch_follow(args, explicit_host));
    }
    let request = match prepare_request(args) {
        Ok(request) => request,
        Err(error) => return Ok(failure(error, false)),
    };
    // Validate every candidate before resolving a host or reading a credential.
    let recovery = match prepare_recovery(args, &request) {
        Ok(recovery) => recovery,
        Err(error) => return Ok(failure(error, false)),
    };
    let host = match resolve_host_config(explicit_host) {
        Ok(Some(host)) => host,
        Ok(None) => return Ok(failure(PullFailure::MissingHost, false)),
        Err(_) => return Ok(failure(PullFailure::InvalidHost, false)),
    };
    let client = match HostAdminClient::for_invocation_inspection(&host.endpoint) {
        Ok(client) => client,
        Err(_) => return Ok(failure(PullFailure::InvalidHost, false)),
    };
    let token = match read_admin_token(args.admin_token_file.as_deref()) {
        Ok(token) => token,
        Err(error) => return Ok(failure(error, false)),
    };
    if let Some(plan) = recovery {
        return Ok(
            match recover(
                &client,
                &plan,
                &token,
                Duration::from_millis(args.timeout_ms),
            ) {
                Ok(response) => recovery_success(&host.endpoint, response),
                Err(error) => failure(error, true),
            },
        );
    }
    match pull(
        &client,
        &request,
        &token,
        Duration::from_millis(args.timeout_ms),
    ) {
        Ok(response) => Ok(success(&host.endpoint, response)),
        Err(error) => Ok(failure(error, true)),
    }
}

fn dispatch_follow(args: &ConnectorStatePullArgs, explicit_host: Option<&str>) -> DispatchOutcome {
    let request = match prepare_follow(args) {
        Ok(request) => request,
        Err(error) => return follow_failure(error, false),
    };
    let host = match resolve_host_config(explicit_host) {
        Ok(Some(host)) => host,
        Ok(None) => return follow_failure(PullFailure::MissingHost, false),
        Err(_) => return follow_failure(PullFailure::InvalidHost, false),
    };
    let client = match HostAdminClient::for_invocation_inspection(&host.endpoint) {
        Ok(client) => client,
        Err(_) => return follow_failure(PullFailure::InvalidHost, false),
    };
    let token = match read_admin_token(args.admin_token_file.as_deref()) {
        Ok(token) => token,
        Err(error) => return follow_failure(error, false),
    };
    match follow(
        &client,
        &request,
        &token,
        Duration::from_millis(args.timeout_ms),
    ) {
        Ok(response) => {
            let mut outcome = success(&host.endpoint, response);
            outcome.payload["mode"] = json!("follow");
            outcome.payload["one_shot"] = json!(true);
            outcome.payload["discovery"] = json!({
                "source": "authenticated-donor",
                "root_frozen_for_transfer": true,
                "current_head_after_transfer": "unconfirmed",
            });
            outcome
        }
        Err(error) => follow_failure(error, true),
    }
}

fn follow_failure(error: PullFailure, attempted: bool) -> DispatchOutcome {
    let mut outcome = failure(error, attempted);
    outcome.payload["mode"] = json!("follow");
    outcome.payload["one_shot"] = json!(true);
    outcome
}

fn dispatch_follow_inspection(
    args: &ConnectorStatePullArgs,
    explicit_host: Option<&str>,
) -> DispatchOutcome {
    let request = match prepare_follow_inspection(args) {
        Ok(request) => request,
        Err(error) => return follow_inspection_failure(error, false),
    };
    let host = match resolve_host_config(explicit_host) {
        Ok(Some(host)) => host,
        Ok(None) => return follow_inspection_failure(PullFailure::MissingHost, false),
        Err(_) => return follow_inspection_failure(PullFailure::InvalidHost, false),
    };
    let client = match HostAdminClient::for_invocation_inspection(&host.endpoint) {
        Ok(client) => client,
        Err(_) => return follow_inspection_failure(PullFailure::InvalidHost, false),
    };
    let token = match read_admin_token(args.admin_token_file.as_deref()) {
        Ok(token) => token,
        Err(error) => return follow_inspection_failure(error, false),
    };
    match inspect_follow_replica(
        &client,
        &request,
        &token,
        Duration::from_millis(args.timeout_ms),
    ) {
        Ok(response) => follow_inspection_success(&host.endpoint, response),
        Err(error) => follow_inspection_failure(error, true),
    }
}

fn prepare_follow_inspection(
    args: &ConnectorStatePullArgs,
) -> std::result::Result<ConnectorStateFollowInspectionRequest, PullFailure> {
    if !args.inspect
        || !args.follow
        || args.root.is_some()
        || args.watch
        || args.poll_interval_ms.is_some()
        || args.max_syncs.is_some()
        || !args.fallback.is_empty()
        || args.attempt_timeout_ms.is_some()
    {
        return Err(PullFailure::InvalidRequest);
    }
    let request = ConnectorStateFollowInspectionRequest {
        inspect_follow: prepare_authority(args)?,
    };
    request.to_json().map_err(|_| PullFailure::InvalidRequest)?;
    Ok(request)
}

fn inspect_follow_replica(
    client: &HostAdminClient,
    request: &ConnectorStateFollowInspectionRequest,
    token: &str,
    timeout: Duration,
) -> std::result::Result<ConnectorStateFollowInspectionResponse, PullFailure> {
    request.to_json().map_err(|_| PullFailure::InvalidRequest)?;
    let body = post_pull(
        client,
        &request.inspect_follow.request.scope.connector_id,
        request,
        token,
        timeout,
    )?;
    let response: ConnectorStateFollowInspectionResponse =
        serde_json::from_slice(&body).map_err(|_| PullFailure::InvalidResponse)?;
    response
        .validate_for(&request.inspect_follow)
        .map_err(|_| PullFailure::InvalidResponse)?;
    Ok(response)
}

fn follow_inspection_success(
    endpoint: &str,
    response: ConnectorStateFollowInspectionResponse,
) -> DispatchOutcome {
    let (observed, message) = match response.status {
        ConnectorStateFollowInspectionStatus::Verified => (
            "verified",
            "The host discovered and verified its locally retained head and complete ancestry. No donor was contacted and no state was imported or activated.",
        ),
        ConnectorStateFollowInspectionStatus::NoRetainedRoot => (
            "no-retained-root",
            "No retained root was observed in the authorized scope. A previously admitted import may still publish one; absence is not permission to retry that import.",
        ),
    };
    let mut payload = json!({
        "status": "ok", "command": "connector", "subcommand": "state pull",
        "mode": "inspect-follow", "read_only": true,
        "source": "host-admin-api", "host_endpoint_hash": sha256_prefixed(endpoint.as_bytes()),
        "inspection_completed": true, "inspection_outcome": observed,
        "transfer_outcome": "not-requested", "prior_import_settled": Value::Null,
        "replica_only": true, "connector_activated": false, "lease_acquired": false,
        "automatic_retry_allowed": false, "message": message, "inspection": response,
        "caveats": [
            "This observation identifies a local retained head, not the donor's current head or the live connector's active state.",
            "It does not establish storage durability, mesh-wide replica availability, or whether an earlier import has settled.",
            "A concurrently admitted import may advance retained state after this observation.",
        ],
    });
    CommandEnvelope::new(CommandAvailability::LiveRuntime, "connector").inject_into(&mut payload);
    inject_truth_source_metadata(&mut payload, KnowledgeState::HostBacked);
    DispatchOutcome {
        payload,
        exit_code: CliExitCode::Success,
    }
}

fn follow_inspection_failure(error: PullFailure, attempted: bool) -> DispatchOutcome {
    let mut outcome = inspection_failure(error, attempted);
    outcome.payload["mode"] = json!("inspect-follow");
    outcome
}

// Deliberately separate from mutating dispatch: no inspection failure may
// fall through to a pull/recovery, and no read receipt may confirm an import.
fn dispatch_inspection(
    args: &ConnectorStatePullArgs,
    explicit_host: Option<&str>,
) -> DispatchOutcome {
    let request = match prepare_inspection(args) {
        Ok(request) => request,
        Err(error) => return inspection_failure(error, false),
    };
    let host = match resolve_host_config(explicit_host) {
        Ok(Some(host)) => host,
        Ok(None) => return inspection_failure(PullFailure::MissingHost, false),
        Err(_) => return inspection_failure(PullFailure::InvalidHost, false),
    };
    let client = match HostAdminClient::for_invocation_inspection(&host.endpoint) {
        Ok(client) => client,
        Err(_) => return inspection_failure(PullFailure::InvalidHost, false),
    };
    let token = match read_admin_token(args.admin_token_file.as_deref()) {
        Ok(token) => token,
        Err(error) => return inspection_failure(error, false),
    };
    match inspect_replica(
        &client,
        &request,
        &token,
        Duration::from_millis(args.timeout_ms),
    ) {
        Ok(response) => inspection_success(&host.endpoint, response),
        Err(error) => inspection_failure(error, true),
    }
}

fn prepare_inspection(
    args: &ConnectorStatePullArgs,
) -> std::result::Result<ConnectorStateInspectionRequest, PullFailure> {
    // Also enforce the mode boundary for callers that bypass clap parsing.
    if !args.inspect
        || args.follow
        || !args.fallback.is_empty()
        || args.attempt_timeout_ms.is_some()
    {
        return Err(PullFailure::InvalidRequest);
    }
    let request = ConnectorStateInspectionRequest {
        inspect: prepare_request(args)?,
    };
    request.to_json().map_err(|_| PullFailure::InvalidRequest)?;
    Ok(request)
}

fn inspect_replica(
    client: &HostAdminClient,
    request: &ConnectorStateInspectionRequest,
    token: &str,
    timeout: Duration,
) -> std::result::Result<ConnectorStateInspectionResponse, PullFailure> {
    request.to_json().map_err(|_| PullFailure::InvalidRequest)?;
    let body = post_pull(
        client,
        &request.inspect.request.scope.connector_id,
        request,
        token,
        timeout,
    )?;
    let response: ConnectorStateInspectionResponse =
        serde_json::from_slice(&body).map_err(|_| PullFailure::InvalidResponse)?;
    response
        .validate_for(&request.inspect)
        .map_err(|_| PullFailure::InvalidResponse)?;
    Ok(response)
}

fn inspection_success(
    endpoint: &str,
    response: ConnectorStateInspectionResponse,
) -> DispatchOutcome {
    let (observed, message) = match response.status {
        ConnectorStateInspectionStatus::Verified => (
            "verified",
            "The host verified this exact locally retained root and its complete ancestry. No donor was contacted and no state was imported or activated.",
        ),
        ConnectorStateInspectionStatus::RootNotFound => (
            "root-not-found",
            "The exact requested root was absent at the time of inspection. A previously admitted import may still publish it; absence is not permission to retry that import.",
        ),
    };
    let mut payload = json!({
        "status": "ok", "command": "connector", "subcommand": "state pull",
        "mode": "inspect", "read_only": true,
        "source": "host-admin-api", "host_endpoint_hash": sha256_prefixed(endpoint.as_bytes()),
        "inspection_completed": true, "inspection_outcome": observed,
        "transfer_outcome": "not-requested", "prior_import_settled": Value::Null,
        "replica_only": true, "connector_activated": false, "lease_acquired": false,
        "automatic_retry_allowed": false, "message": message, "inspection": response,
        "caveats": [
            "This read-only observation does not establish whether an earlier import has settled.",
            "It does not establish the current canonical head, storage durability, or mesh-wide replica availability.",
            "Neither verified nor root-not-found authorizes an automatic import retry or connector activation.",
        ],
    });
    CommandEnvelope::new(CommandAvailability::LiveRuntime, "connector").inject_into(&mut payload);
    inject_truth_source_metadata(&mut payload, KnowledgeState::HostBacked);
    DispatchOutcome {
        payload,
        exit_code: CliExitCode::Success,
    }
}

fn inspection_failure(error: PullFailure, attempted: bool) -> DispatchOutcome {
    let (kind, message) = match error {
        PullFailure::InvalidRequest
        | PullFailure::InvalidRecovery
        | PullFailure::InvalidWatch
        | PullFailure::IncompatibleWatchFormat => (
            "invalid-state-inspection-request",
            "Inspection requires exact connector, zone, donor and grant bindings with bounded limits. Supply an exact root or --follow for retained-head discovery; neither mode accepts fallback donors, watch or an attempt timeout.",
        ),
        PullFailure::MissingHost => (
            "missing-state-inspection-host",
            "Inspection requires a selected host. Supply --host or configure a host context.",
        ),
        PullFailure::InvalidHost => (
            "invalid-state-inspection-host",
            "State inspection requires HTTPS, literal loopback HTTP, or a Unix socket with a valid host read deadline. The selected host endpoint or client configuration does not meet those requirements.",
        ),
        PullFailure::MissingCredential => (
            "missing-admin-credential",
            "Inspection requires --admin-token-file or FCP_HOST_ADMIN_BEARER_TOKEN for the selected host.",
        ),
        PullFailure::InvalidCredential => (
            "invalid-admin-credential",
            "The host admin secret could not be read or is not a nonempty bounded HTTP bearer token.",
        ),
        PullFailure::Transport => (
            "state-inspection-unavailable",
            "The host did not return a readable inspection response. No import was requested by this command.",
        ),
        PullFailure::Timeout => (
            "state-inspection-timeout",
            "The read-only inspection exceeded its deadline. The state of any earlier import remains unknown.",
        ),
        PullFailure::Http(401 | 403) => (
            "state-inspection-denied",
            "The host denied inspection. Check its admin credential and the local import grant for the selected exact-root or follow mode.",
        ),
        PullFailure::Http(_) => (
            "state-inspection-rejected",
            "The host rejected inspection or does not support it. No pull or recovery fallback was attempted.",
        ),
        PullFailure::InvalidResponse => (
            "invalid-state-inspection-response",
            "The host returned invalid inspection metadata or a receipt for a different request. Retention is unconfirmed.",
        ),
        PullFailure::ResponseTooLarge => (
            "state-inspection-response-too-large",
            "The host's inspection metadata exceeded its 16 KiB response limit. Retention is unconfirmed.",
        ),
    };
    let mut payload = json!({
        "status": "error", "command": "connector", "subcommand": "state pull",
        "mode": "inspect", "read_only": true, "source": "host-admin-api",
        "inspection_completed": false,
        "inspection_outcome": if attempted { "unknown" } else { "not-started" },
        "transfer_outcome": "not-requested", "prior_import_settled": Value::Null,
        "automatic_retry_allowed": false, "message": message,
        "error": { "type": kind, "http_status": match error { PullFailure::Http(status) => Some(status), _ => None } },
    });
    CommandEnvelope::new(CommandAvailability::LiveRuntime, "connector").inject_into(&mut payload);
    if attempted {
        inject_truth_source_metadata(&mut payload, KnowledgeState::HostBacked);
    }
    DispatchOutcome {
        payload,
        exit_code: error.description().2,
    }
}

fn prepare_request(
    args: &ConnectorStatePullArgs,
) -> std::result::Result<ConnectorStatePullRequest, PullFailure> {
    if args.follow || args.watch || args.poll_interval_ms.is_some() || args.max_syncs.is_some() {
        return Err(PullFailure::InvalidRequest);
    }
    let authority = prepare_authority(args)?;
    let root_object_id: ObjectId = args
        .root
        .as_deref()
        .ok_or(PullFailure::InvalidRequest)?
        .parse()
        .map_err(|_| PullFailure::InvalidRequest)?;
    let request = ConnectorStatePullRequest {
        peer_node: authority.peer_node,
        request: ConnectorStateExportRequest {
            grant_id: authority.request.grant_id,
            scope: authority.request.scope,
            root_object_id,
            limits: authority.request.limits,
        },
    };
    request
        .request
        .to_json()
        .map_err(|_| PullFailure::InvalidRequest)?;
    let encoded = serde_json::to_vec(&request).map_err(|_| PullFailure::InvalidRequest)?;
    if encoded.len() > MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES {
        return Err(PullFailure::InvalidRequest);
    }
    Ok(request)
}

fn prepare_follow(
    args: &ConnectorStatePullArgs,
) -> std::result::Result<ConnectorStateSyncRequest, PullFailure> {
    if !args.follow
        || args.inspect
        || args.root.is_some()
        || !args.fallback.is_empty()
        || args.attempt_timeout_ms.is_some()
    {
        return Err(PullFailure::InvalidRequest);
    }
    if !args.watch && (args.poll_interval_ms.is_some() || args.max_syncs.is_some()) {
        return Err(PullFailure::InvalidWatch);
    }
    let request = prepare_authority(args)?;
    let encoded =
        serde_json::to_vec(&json!({"sync": &request})).map_err(|_| PullFailure::InvalidRequest)?;
    if encoded.len() > MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES {
        return Err(PullFailure::InvalidRequest);
    }
    Ok(request)
}

fn prepare_authority(
    args: &ConnectorStatePullArgs,
) -> std::result::Result<ConnectorStateSyncRequest, PullFailure> {
    let connector_id: ConnectorId = args
        .connector
        .parse()
        .map_err(|_| PullFailure::InvalidRequest)?;
    let zone_id: ZoneId = args.zone.parse().map_err(|_| PullFailure::InvalidRequest)?;
    let peer: TailscaleNodeId = args.peer.parse().map_err(|_| PullFailure::InvalidRequest)?;
    let instance_id: Option<InstanceId> = args
        .instance
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(|_| PullFailure::InvalidRequest)?;
    if args.timeout_ms == 0 || args.timeout_ms > MAX_PULL_TIMEOUT_MS {
        return Err(PullFailure::InvalidRequest);
    }
    let request = ConnectorStateSyncRequest {
        peer_node: peer.as_str().to_owned(),
        request: ConnectorStateDiscoveryRequest {
            grant_id: args.grant.clone(),
            scope: ConnectorStateTransferScope {
                connector_id,
                zone_id,
                instance_id,
            },
            limits: ConnectorStateTransferLimits {
                max_objects: args.max_objects,
                max_canonical_bytes: args.max_canonical_bytes,
                max_wire_bytes: args.max_wire_bytes,
            },
        },
    };
    // Scope and limits share the same validation for exact-root and explicit
    // follow authority. Neither mode silently upgrades the other's grant.
    request
        .request
        .to_json()
        .map_err(|_| PullFailure::InvalidRequest)?;
    Ok(request)
}

fn prepare_recovery(
    args: &ConnectorStatePullArgs,
    primary: &ConnectorStatePullRequest,
) -> std::result::Result<Option<ConnectorStateRecoveryRequest>, PullFailure> {
    if args.fallback.is_empty() {
        return if args.attempt_timeout_ms.is_some() {
            Err(PullFailure::InvalidRecovery)
        } else {
            Ok(None)
        };
    }
    if args.fallback.len() >= MAX_CONNECTOR_STATE_RECOVERY_CANDIDATES {
        return Err(PullFailure::InvalidRecovery);
    }
    let mut candidates = Vec::with_capacity(args.fallback.len() + 1);
    candidates.push(primary.clone());
    for fallback in &args.fallback {
        // Bound before cloning any metadata. A grant may itself contain '=';
        // only the first separator distinguishes the canonical node ID.
        if fallback.len() > 1025 {
            return Err(PullFailure::InvalidRecovery);
        }
        let (peer, grant) = fallback
            .split_once('=')
            .ok_or(PullFailure::InvalidRecovery)?;
        let mut candidate = primary.clone();
        candidate.peer_node = peer.to_owned();
        candidate.request.grant_id = grant.to_owned();
        candidates.push(candidate);
    }
    let plan = ConnectorStateRecoveryRequest {
        candidates,
        attempt_timeout_ms: args
            .attempt_timeout_ms
            .unwrap_or(10_000_u64.min(args.timeout_ms)),
        total_timeout_ms: args.timeout_ms,
    };
    plan.validate().map_err(|_| PullFailure::InvalidRecovery)?;
    let encoded = serde_json::to_vec(&plan).map_err(|_| PullFailure::InvalidRecovery)?;
    if encoded.len() > MAX_CONNECTOR_STATE_RECOVERY_REQUEST_BYTES {
        return Err(PullFailure::InvalidRecovery);
    }
    Ok(Some(plan))
}

fn read_admin_token(path: Option<&Path>) -> std::result::Result<Zeroizing<String>, PullFailure> {
    let value = if let Some(path) = path {
        let file = std::fs::File::open(path).map_err(|_| PullFailure::InvalidCredential)?;
        let mut value = Zeroizing::new(String::new());
        file.take(MAX_ADMIN_TOKEN_BYTES + 1)
            .read_to_string(&mut value)
            .map_err(|_| PullFailure::InvalidCredential)?;
        value
    } else {
        match std::env::var(ADMIN_TOKEN_ENV) {
            Ok(value) => Zeroizing::new(value),
            Err(std::env::VarError::NotPresent) => return Err(PullFailure::MissingCredential),
            Err(std::env::VarError::NotUnicode(_)) => return Err(PullFailure::InvalidCredential),
        }
    };
    let token = value.trim();
    if value.len() as u64 > MAX_ADMIN_TOKEN_BYTES
        || token.is_empty()
        || !token.is_ascii()
        || token
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(PullFailure::InvalidCredential);
    }
    Ok(Zeroizing::new(token.to_owned()))
}

fn pull(
    client: &HostAdminClient,
    request: &ConnectorStatePullRequest,
    token: &str,
    timeout: Duration,
) -> std::result::Result<ConnectorStatePullResponse, PullFailure> {
    let body = post_pull(
        client,
        &request.request.scope.connector_id,
        request,
        token,
        timeout,
    )?;
    let response: ConnectorStatePullResponse =
        serde_json::from_slice(&body).map_err(|_| PullFailure::InvalidResponse)?;
    validate_response(request, &response)?;
    Ok(response)
}

fn follow(
    client: &HostAdminClient,
    request: &ConnectorStateSyncRequest,
    token: &str,
    timeout: Duration,
) -> std::result::Result<ConnectorStatePullResponse, PullFailure> {
    let body = post_pull(
        client,
        &request.request.scope.connector_id,
        &json!({"sync": request}),
        token,
        timeout,
    )?;
    let response: ConnectorStatePullResponse =
        serde_json::from_slice(&body).map_err(|_| PullFailure::InvalidResponse)?;
    // The protected recipient discovers a root and freezes it before transfer.
    // Verify every caller-supplied authority/resource binding; unlike exact-root
    // pulls, the caller did not prescribe the discovered object ID.
    let frozen = ConnectorStatePullRequest {
        peer_node: request.peer_node.clone(),
        request: ConnectorStateExportRequest {
            grant_id: request.request.grant_id.clone(),
            scope: request.request.scope.clone(),
            root_object_id: response.root_object_id,
            limits: request.request.limits,
        },
    };
    validate_response(&frozen, &response)?;
    Ok(response)
}

fn recover(
    client: &HostAdminClient,
    request: &ConnectorStateRecoveryRequest,
    token: &str,
    timeout: Duration,
) -> std::result::Result<ConnectorStateRecoveryResponse, PullFailure> {
    request
        .validate()
        .map_err(|_| PullFailure::InvalidRecovery)?;
    let body = post_pull(
        client,
        &request.candidates[0].request.scope.connector_id,
        request,
        token,
        timeout,
    )?;
    let response: ConnectorStateRecoveryResponse =
        serde_json::from_slice(&body).map_err(|_| PullFailure::InvalidResponse)?;
    validate_recovery_response(request, &response)?;
    Ok(response)
}

fn post_pull(
    client: &HostAdminClient,
    connector_id: &ConnectorId,
    request: &impl Serialize,
    token: &str,
    timeout: Duration,
) -> std::result::Result<Vec<u8>, PullFailure> {
    let path = format!("/rpc/admin/connectors/{}/state/pull", connector_id,);
    // One selected-host request: no discovery, redirects or client-side retry.
    // An explicit recovery plan authorizes only host-side download failover.
    // An interrupted recipient response cannot prove no import occurred.
    let response = client
        .client
        .post(format!("{}{path}", client.base_url))
        .bearer_auth(token)
        .header("x-fcp-zone", "z:owner")
        .timeout(timeout)
        .json(request)
        .send()
        .map_err(|error| {
            if error.is_timeout() {
                PullFailure::Timeout
            } else {
                PullFailure::Transport
            }
        })?;
    let status = response.status();
    if !status.is_success() {
        return Err(PullFailure::Http(status.as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_PULL_RESPONSE_BYTES)
    {
        return Err(PullFailure::ResponseTooLarge);
    }
    let mut body = Vec::new();
    response
        .take(MAX_PULL_RESPONSE_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::TimedOut
                || error
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<reqwest::Error>())
                    .is_some_and(reqwest::Error::is_timeout)
            {
                PullFailure::Timeout
            } else {
                PullFailure::Transport
            }
        })?;
    if body.len() as u64 > MAX_PULL_RESPONSE_BYTES {
        return Err(PullFailure::ResponseTooLarge);
    }
    Ok(body)
}

fn validate_recovery_response(
    request: &ConnectorStateRecoveryRequest,
    response: &ConnectorStateRecoveryResponse,
) -> std::result::Result<(), PullFailure> {
    if response.schema_version != CONNECTOR_STATE_RECOVERY_SCHEMA_VERSION
        || response.attempts.is_empty()
        || response.attempts.len() > request.candidates.len()
    {
        return Err(PullFailure::InvalidResponse);
    }
    let last = response.attempts.len() - 1;
    for (index, attempt) in response.attempts.iter().enumerate() {
        let candidate = &request.candidates[index];
        if attempt.peer_node != candidate.peer_node
            || attempt.grant_id != candidate.request.grant_id
            || (index == last) != (attempt.outcome == ConnectorStateRecoveryOutcome::Retained)
        {
            return Err(PullFailure::InvalidResponse);
        }
    }
    // The final donor must supply the ordinary exact-root, bounded replica
    // receipt. A valid request prefix alone is not evidence of recovery.
    validate_response(&request.candidates[last], &response.replica)
}

fn validate_response(
    request: &ConnectorStatePullRequest,
    response: &ConnectorStatePullResponse,
) -> std::result::Result<(), PullFailure> {
    let limits = request.request.limits;
    if response.schema_version != CONNECTOR_STATE_TRANSFER_SCHEMA_VERSION
        || response.peer_node != request.peer_node
        || response.grant_id != request.request.grant_id
        || response.scope != request.request.scope
        || response.root_object_id != request.request.root_object_id
        || !response.replica_only
        || response.object_count == 0
        || response.object_count > limits.max_objects
        || response.canonical_bytes == 0
        || response.canonical_bytes > limits.max_canonical_bytes
        || response.wire_bytes == 0
        || response.wire_bytes > limits.max_wire_bytes
    {
        return Err(PullFailure::InvalidResponse);
    }
    Ok(())
}

fn success(endpoint: &str, response: ConnectorStatePullResponse) -> DispatchOutcome {
    let message = if response.replica_root_published {
        "The host published the verified requested root in its retained replica store. The pull did not activate a connector or acquire a writer lease."
    } else {
        "The host verified a duplicate or older comparable root. Its retained replica root was not replaced; the requested root is not a claim about the replica's current head."
    };
    let mut payload = json!({
        "status": "ok", "command": "connector", "subcommand": "state pull",
        "source": "host-admin-api", "host_endpoint_hash": sha256_prefixed(endpoint.as_bytes()),
        "transfer_succeeded": true, "transfer_outcome": "verified",
        "replica_only": true, "connector_activated": false, "lease_acquired": false,
        "automatic_retry_allowed": false, "message": message, "replica": response,
        "caveats": [
            "State transfer does not activate a connector, authorize execution, or establish live writer-lease ownership.",
            "This metadata does not assert storage durability or mesh-wide replica availability.",
        ],
    });
    CommandEnvelope::new(CommandAvailability::LiveRuntime, "connector").inject_into(&mut payload);
    inject_truth_source_metadata(&mut payload, KnowledgeState::HostBacked);
    DispatchOutcome {
        payload,
        exit_code: CliExitCode::Success,
    }
}

fn recovery_success(endpoint: &str, response: ConnectorStateRecoveryResponse) -> DispatchOutcome {
    let mut outcome = success(endpoint, response.replica);
    outcome.payload["recovery"] = json!({
        "schema_version": response.schema_version,
        "attempts": response.attempts,
    });
    outcome
}

fn failure(error: PullFailure, attempted: bool) -> DispatchOutcome {
    let (kind, message, exit_code) = error.description();
    let mut payload = json!({
        "status": "error", "command": "connector", "subcommand": "state pull",
        "source": "host-admin-api", "transfer_succeeded": false,
        "transfer_outcome": if attempted { "unknown" } else { "not-started" },
        "automatic_retry_allowed": false, "message": message,
        "error": { "type": kind, "http_status": match error { PullFailure::Http(status) => Some(status), _ => None } },
    });
    CommandEnvelope::new(CommandAvailability::LiveRuntime, "connector").inject_into(&mut payload);
    if attempted {
        inject_truth_source_metadata(&mut payload, KnowledgeState::HostBacked);
    }
    DispatchOutcome { payload, exit_code }
}

pub(crate) fn withhold_argument_echo(payload: &Value) -> bool {
    payload["command"] == "connector" && payload["subcommand"] == "state pull"
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Instant;

    use super::*;

    enum Reply {
        Json(u16, Value),
        DelayedJson(Duration, Value),
        Redirect(String),
        Oversized(bool),
        Stalled,
        Disconnect,
    }

    struct CapturedRequest {
        line: String,
        headers: BTreeMap<String, String>,
        body: Value,
        received_at: Instant,
    }

    struct TestHost {
        endpoint: String,
        captured: mpsc::Receiver<CapturedRequest>,
        release: mpsc::Sender<()>,
        worker: Option<thread::JoinHandle<()>>,
    }

    impl TestHost {
        fn start(reply: Reply) -> Self {
            Self::start_many(vec![reply])
        }

        fn start_many(replies: Vec<Reply>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let (capture, captured) = mpsc::channel();
            let (release, released) = mpsc::channel();
            let worker = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                for reply in replies {
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(error) => panic!("test host accept: {error}"),
                        }
                        match released.recv_timeout(Duration::from_millis(10)) {
                            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                assert!(Instant::now() < deadline, "state pull did not connect");
                            }
                        }
                    };
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let mut headers = BTreeMap::new();
                    loop {
                        let mut header = String::new();
                        assert!(reader.read_line(&mut header).unwrap() > 0);
                        if header == "\r\n" {
                            break;
                        }
                        let (key, value) = header.split_once(':').unwrap();
                        headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
                    }
                    let length: usize = headers["content-length"].parse().unwrap();
                    assert!(length <= MAX_CONNECTOR_STATE_RECOVERY_REQUEST_BYTES);
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    capture
                        .send(CapturedRequest {
                            line: line.trim().to_owned(),
                            headers,
                            body: serde_json::from_slice(&body).unwrap(),
                            received_at: Instant::now(),
                        })
                        .unwrap();
                    match reply {
                        Reply::Json(status, body) => {
                            let body = body.to_string();
                            write!(stream, "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                        }
                        Reply::DelayedJson(delay, body) => {
                            if released.recv_timeout(delay) != Err(mpsc::RecvTimeoutError::Timeout)
                            {
                                return;
                            }
                            let body = body.to_string();
                            let _ = write!(
                                stream,
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                        }
                        Reply::Redirect(location) => {
                            write!(stream, "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                        }
                        Reply::Oversized(known_length) => {
                            let length = usize::try_from(MAX_PULL_RESPONSE_BYTES).unwrap() + 1;
                            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n").unwrap();
                            if known_length {
                                write!(stream, "Content-Length: {length}\r\n").unwrap();
                            }
                            stream.write_all(b"\r\n").unwrap();
                            let _ = stream.write_all(&vec![b' '; length]);
                        }
                        Reply::Stalled => {
                            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 512\r\nConnection: close\r\n\r\n{").unwrap();
                            stream.flush().unwrap();
                            let _ = released.recv_timeout(Duration::from_secs(5));
                            return;
                        }
                        Reply::Disconnect => {}
                    }
                }
            });
            Self {
                endpoint,
                captured,
                release,
                worker: Some(worker),
            }
        }

        fn finish(mut self) -> CapturedRequest {
            let captured = self.captured.recv_timeout(Duration::from_secs(5)).unwrap();
            let _ = self.release.send(());
            self.worker.take().unwrap().join().unwrap();
            captured
        }

        fn finish_many(mut self) -> Vec<CapturedRequest> {
            let _ = self.release.send(());
            self.worker.take().unwrap().join().unwrap();
            self.captured.try_iter().collect()
        }
    }

    impl Drop for TestHost {
        fn drop(&mut self) {
            let _ = self.release.send(());
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    fn args() -> ConnectorStatePullArgs {
        ConnectorStatePullArgs {
            inspect: false,
            follow: false,
            watch: false,
            poll_interval_ms: None,
            max_syncs: None,
            connector: "fcp.test:request-response:v1".to_owned(),
            zone: "z:work".to_owned(),
            peer: "node-donor".to_owned(),
            grant: "grant-state-root".to_owned(),
            fallback: Vec::new(),
            attempt_timeout_ms: None,
            root: Some("11".repeat(32)),
            instance: Some("inst-source".to_owned()),
            max_objects: 128,
            max_canonical_bytes: 65_536,
            max_wire_bytes: 262_144,
            timeout_ms: 2_000,
            admin_token_file: None,
        }
    }

    fn response(
        request: &ConnectorStatePullRequest,
        published: bool,
    ) -> ConnectorStatePullResponse {
        ConnectorStatePullResponse {
            schema_version: CONNECTOR_STATE_TRANSFER_SCHEMA_VERSION.to_owned(),
            peer_node: request.peer_node.clone(),
            grant_id: request.request.grant_id.clone(),
            scope: request.request.scope.clone(),
            root_object_id: request.request.root_object_id,
            object_count: 2,
            canonical_bytes: 800,
            wire_bytes: 2_400,
            replica_root_published: published,
            replica_only: true,
        }
    }

    fn follow_args() -> ConnectorStatePullArgs {
        ConnectorStatePullArgs {
            follow: true,
            root: None,
            ..args()
        }
    }

    fn follow_cli() -> Vec<String> {
        [
            "fwc",
            "--json",
            "connector",
            "state",
            "pull",
            "--follow",
            "--connector",
            "fcp.test:request-response:v1",
            "--zone",
            "z:work",
            "--peer",
            "node-donor",
            "--grant",
            "grant-state-root",
            "--instance",
            "inst-source",
            "--max-objects",
            "128",
            "--max-canonical-bytes",
            "65536",
            "--max-wire-bytes",
            "262144",
            "--timeout-ms",
            "2000",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    fn prepared_watch(endpoint: &str, extra: &[&str]) -> (tempfile::TempDir, PreparedCli) {
        let directory = tempfile::tempdir().unwrap();
        let token = directory.path().join("private-watch-token");
        std::fs::write(&token, "fixture-admin-secret\n").unwrap();
        let mut arguments = [
            "fwc",
            "--host",
            endpoint,
            "connector",
            "state",
            "pull",
            "--follow",
            "--watch",
            "--connector",
            "fcp.test:request-response:v1",
            "--zone",
            "z:work",
            "--peer",
            "node-donor",
            "--grant",
            "grant-state-root",
            "--instance",
            "inst-source",
            "--max-objects",
            "128",
            "--max-canonical-bytes",
            "65536",
            "--max-wire-bytes",
            "262144",
            "--admin-token-file",
        ]
        .map(str::to_owned)
        .to_vec();
        arguments.push(token.to_string_lossy().into_owned());
        arguments.extend(extra.iter().map(|value| (*value).to_owned()));
        (
            directory,
            crate::prepare_cli(&arguments).expect("valid watch arguments"),
        )
    }

    fn watch_args_mut(prepared: &mut PreparedCli) -> &mut ConnectorStatePullArgs {
        let Commands::Connector(connector) = &mut prepared.cli.command else {
            panic!("connector command expected");
        };
        let ConnectorCommand::State(state) = &mut connector.command else {
            panic!("connector state command expected");
        };
        let ConnectorStateCommand::Pull(args) = &mut state.command else {
            panic!("connector state pull command expected");
        };
        args
    }

    fn watch_records(bytes: &[u8]) -> Vec<Value> {
        std::str::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[derive(Default)]
    struct WatchWriter {
        bytes: Vec<u8>,
        flushes: usize,
        fail_flush: Option<usize>,
        partial_after_flush: Option<(usize, usize)>,
        delay_first_flush: Duration,
        failed: bool,
        calls_after_failure: usize,
    }

    impl Write for WatchWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.failed {
                self.calls_after_failure += 1;
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            if let Some((after, remaining)) = &mut self.partial_after_flush {
                if self.flushes >= *after {
                    if *remaining == 0 {
                        self.failed = true;
                        return Err(std::io::ErrorKind::BrokenPipe.into());
                    }
                    let length = bytes.len().min(*remaining);
                    self.bytes.extend_from_slice(&bytes[..length]);
                    *remaining -= length;
                    return Ok(length);
                }
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if self.failed {
                self.calls_after_failure += 1;
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.flushes += 1;
            if self.fail_flush == Some(self.flushes) {
                self.failed = true;
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            if self.flushes == 1 && !self.delay_first_flush.is_zero() {
                thread::sleep(self.delay_first_flush);
            }
            Ok(())
        }
    }

    #[test]
    fn watch_streams_advancing_and_unchanged_roots_with_pacing_and_a_count_limit() {
        let request = prepare_request(&args()).unwrap();
        let first = response(&request, true);
        let mut advanced = first.clone();
        advanced.root_object_id = "33".repeat(32).parse().unwrap();
        let mut unchanged = advanced.clone();
        unchanged.replica_root_published = false;
        let host = TestHost::start_many(vec![
            Reply::Json(200, json!(first)),
            Reply::Json(200, json!(advanced)),
            Reply::Json(200, json!(unchanged)),
            Reply::Json(200, json!(first)),
        ]);
        let (_directory, prepared) = prepared_watch(
            &host.endpoint,
            &[
                "--format",
                "ndjson",
                "--poll-interval-ms",
                "100",
                "--max-syncs",
                "3",
                "--timeout-ms",
                "2000",
            ],
        );
        let expected = prepare_follow(watch_args(&prepared).unwrap()).unwrap();
        let mut writer = WatchWriter::default();
        assert_eq!(
            execute_watch_with_writer(&prepared, &mut writer).unwrap(),
            CliExitCode::Success.into()
        );
        let requests = host.finish_many();
        assert_eq!(requests.len(), 3);
        for request in &requests {
            assert_eq!(request.body, json!({"sync": &expected}));
            assert_eq!(
                request.headers["authorization"],
                "Bearer fixture-admin-secret"
            );
            assert_eq!(request.headers["x-fcp-zone"], "z:owner");
        }
        for pair in requests.windows(2) {
            assert!(
                pair[1].received_at.duration_since(pair[0].received_at)
                    >= Duration::from_millis(100)
            );
        }
        let records = watch_records(&writer.bytes);
        assert_eq!(
            records
                .iter()
                .map(|record| record["type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["start", "replica", "replica", "replica", "complete"]
        );
        assert_eq!(writer.flushes, records.len());
        assert_eq!(records[0]["poll_interval_ms"], 100);
        assert_eq!(records[0]["max_syncs"], 3);
        assert_eq!(records[0]["last_verified_root"], Value::Null);
        for (index, receipt) in [first, advanced, unchanged].into_iter().enumerate() {
            assert_eq!(records[index + 1]["sequence"], index + 1);
            assert_eq!(records[index + 1]["replica"], json!(receipt));
            assert_eq!(
                records[index + 1]["last_verified_root"],
                json!(receipt.root_object_id)
            );
        }
        let terminal = records.last().unwrap();
        assert_eq!(terminal["reason"], "sync-limit");
        assert_eq!(terminal["attempted_syncs"], 3);
        assert_eq!(terminal["successful_syncs"], 3);
        assert_eq!(terminal["last_verified_root"], "33".repeat(32));
        assert_eq!(terminal["current_donor_head"], "unconfirmed");
        assert_eq!(terminal["current_replica_head"], "unconfirmed");
        for record in &records {
            assert_eq!(record["automatic_retry_allowed"], false);
            assert_eq!(record["connector_activated"], false);
            assert_eq!(record["lease_acquired"], false);
        }
        let encoded = String::from_utf8(writer.bytes).unwrap();
        assert!(!encoded.contains("fixture-admin-secret"));
        assert!(!encoded.contains("private-watch-token"));
    }

    #[test]
    fn watch_stops_on_auth_transport_and_receipt_errors_preserving_prior_evidence() {
        let valid = json!(response(&prepare_request(&args()).unwrap(), true));
        let mut mismatched = valid.clone();
        mismatched["grant_id"] = json!("wrong-grant");
        for reply in [
            Reply::Json(401, json!({"message": "reflected-private-state"})),
            Reply::Json(403, json!({"message": "fixture-admin-secret"})),
            Reply::Json(500, json!({})),
            Reply::Json(200, mismatched),
            Reply::Json(200, json!({"sync": valid.clone()})),
            Reply::Oversized(false),
            Reply::Disconnect,
        ] {
            let host = TestHost::start_many(vec![
                Reply::Json(200, valid.clone()),
                reply,
                Reply::Json(200, valid.clone()),
            ]);
            let (_directory, prepared) = prepared_watch(
                &host.endpoint,
                &[
                    "--poll-interval-ms",
                    "100",
                    "--max-syncs",
                    "3",
                    "--timeout-ms",
                    "2000",
                ],
            );
            let mut writer = Vec::new();
            assert_ne!(
                execute_watch_with_writer(&prepared, &mut writer).unwrap(),
                CliExitCode::Success.into()
            );
            assert_eq!(host.finish_many().len(), 2);
            let records = watch_records(&writer);
            assert_eq!(records.len(), 3);
            let terminal = records.last().unwrap();
            assert_eq!(terminal["type"], "error");
            assert_eq!(terminal["attempted_sync"], 2);
            assert_eq!(terminal["attempted_syncs"], 2);
            assert_eq!(terminal["successful_syncs"], 1);
            assert_eq!(terminal["last_verified_root"], "11".repeat(32));
            assert_eq!(terminal["transfer_outcome"], "unknown");
            assert_eq!(terminal["automatic_retry_allowed"], false);
            assert!(terminal.get("replica").is_none());
            let encoded = String::from_utf8(writer).unwrap();
            assert!(!encoded.contains("reflected-private-state"));
            assert!(!encoded.contains("fixture-admin-secret"));
        }
    }

    #[test]
    fn watch_inflight_deadline_is_uncertain_and_never_retried() {
        let valid = json!(response(&prepare_request(&args()).unwrap(), true));
        for prior_success in [false, true] {
            let mut replies = Vec::new();
            if prior_success {
                replies.push(Reply::Json(200, valid.clone()));
            }
            replies.extend([Reply::Stalled, Reply::Json(200, valid.clone())]);
            let host = TestHost::start_many(replies);
            let (_directory, prepared) = prepared_watch(
                &host.endpoint,
                &[
                    "--poll-interval-ms",
                    "100",
                    "--max-syncs",
                    "3",
                    "--timeout-ms",
                    "500",
                ],
            );
            let mut writer = Vec::new();
            assert_eq!(
                execute_watch_with_writer(&prepared, &mut writer).unwrap(),
                CliExitCode::Transport.into()
            );
            let expected_attempts = usize::from(prior_success) + 1;
            assert_eq!(host.finish_many().len(), expected_attempts);
            let records = watch_records(&writer);
            let terminal = records.last().unwrap();
            assert_eq!(terminal["type"], "error");
            assert_eq!(terminal["error"]["type"], "state-pull-timeout");
            assert_eq!(terminal["transfer_outcome"], "unknown");
            assert_eq!(terminal["successful_syncs"], usize::from(prior_success));
            assert_eq!(terminal["attempted_sync"], expected_attempts);
            assert_eq!(
                terminal["last_verified_root"],
                if prior_success {
                    json!("11".repeat(32))
                } else {
                    Value::Null
                }
            );
        }
    }

    #[test]
    fn watch_network_time_and_poll_wait_share_the_original_deadline() {
        let valid = json!(response(&prepare_request(&args()).unwrap(), true));
        let host = TestHost::start_many(vec![
            Reply::DelayedJson(Duration::from_millis(250), valid.clone()),
            Reply::Json(200, valid),
        ]);
        let (_directory, prepared) = prepared_watch(
            &host.endpoint,
            &[
                "--poll-interval-ms",
                "1000",
                "--max-syncs",
                "3",
                "--timeout-ms",
                "600",
            ],
        );
        let mut writer = Vec::new();
        assert_eq!(
            execute_watch_with_writer(&prepared, &mut writer).unwrap(),
            CliExitCode::Success.into()
        );
        assert_eq!(host.finish_many().len(), 1);
        let records = watch_records(&writer);
        assert_eq!(records.len(), 3);
        assert_eq!(records[2]["type"], "complete");
        assert_eq!(records[2]["reason"], "deadline");
        assert_eq!(records[2]["successful_syncs"], 1);
        assert_eq!(records[2]["attempted_syncs"], 1);
        assert_eq!(records[2]["last_verified_root"], "11".repeat(32));
    }

    #[test]
    fn watch_closed_output_prevents_further_requests_and_terminal_frames() {
        let valid = json!(response(&prepare_request(&args()).unwrap(), true));
        for (mut writer, expected_requests) in [
            (
                WatchWriter {
                    fail_flush: Some(1),
                    ..WatchWriter::default()
                },
                0,
            ),
            (
                WatchWriter {
                    partial_after_flush: Some((0, 12)),
                    ..WatchWriter::default()
                },
                0,
            ),
            (
                WatchWriter {
                    fail_flush: Some(2),
                    ..WatchWriter::default()
                },
                1,
            ),
            (
                WatchWriter {
                    partial_after_flush: Some((1, 12)),
                    ..WatchWriter::default()
                },
                1,
            ),
        ] {
            let host = TestHost::start_many(vec![
                Reply::Json(200, valid.clone()),
                Reply::Json(200, valid.clone()),
            ]);
            let (_directory, prepared) = prepared_watch(
                &host.endpoint,
                &[
                    "--poll-interval-ms",
                    "100",
                    "--max-syncs",
                    "3",
                    "--timeout-ms",
                    "2000",
                ],
            );
            assert_eq!(
                execute_watch_with_writer(&prepared, &mut writer).unwrap(),
                CliExitCode::Transport.into()
            );
            assert_eq!(host.finish_many().len(), expected_requests);
            assert!(writer.failed);
            assert_eq!(writer.calls_after_failure, 0);
            let encoded = String::from_utf8(writer.bytes).unwrap();
            assert!(!encoded.contains("\"type\":\"complete\""));
            assert!(!encoded.contains("\"type\":\"error\""));
        }
    }

    #[test]
    fn watch_setup_and_start_flush_expiry_are_not_successful_synchronizations() {
        let valid = json!(response(&prepare_request(&args()).unwrap(), true));
        let host = TestHost::start_many(vec![Reply::Json(200, valid.clone())]);
        let (_directory, mut prepared) = prepared_watch(&host.endpoint, &[]);
        watch_args_mut(&mut prepared).admin_token_file =
            Some(PathBuf::from("/not-opened/private-token"));
        let expired = ExecutionBudget::start(
            Some(100),
            Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
        );
        assert!(matches!(
            prepare_watch(&prepared, watch_args(&prepared).unwrap(), expired),
            Err(PullFailure::Timeout)
        ));
        assert!(host.finish_many().is_empty());

        let host = TestHost::start_many(vec![Reply::Json(200, valid)]);
        let (_directory, prepared) = prepared_watch(
            &host.endpoint,
            &[
                "--poll-interval-ms",
                "100",
                "--max-syncs",
                "3",
                "--timeout-ms",
                "500",
            ],
        );
        let mut writer = WatchWriter {
            delay_first_flush: Duration::from_millis(600),
            ..WatchWriter::default()
        };
        assert_eq!(
            execute_watch_with_writer(&prepared, &mut writer).unwrap(),
            CliExitCode::Transport.into()
        );
        assert!(host.finish_many().is_empty());
        let records = watch_records(&writer.bytes);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["type"], "start");
        assert_eq!(records[1]["type"], "error");
        assert_eq!(records[1]["error"]["type"], "state-pull-timeout");
        assert_eq!(records[1]["successful_syncs"], 0);
        assert_eq!(records[1]["attempted_syncs"], 0);
        assert_eq!(records[1]["attempted_sync"], Value::Null);
        assert_eq!(records[1]["last_verified_root"], Value::Null);
        assert_eq!(records[1]["transfer_outcome"], "not-started");
    }

    #[test]
    fn watch_validates_formats_options_and_buffered_dispatch_before_access() {
        for extra in [
            vec!["--json"],
            vec!["--limit", "1"],
            vec!["--columns", "replica"],
            vec!["--sort-by", "root"],
            vec!["--no-headers"],
            vec!["--token-stats"],
            vec!["--template", "{{mode}}"],
            vec!["--format", "ndjson", "--extract", "."],
        ] {
            let (_directory, mut prepared) = prepared_watch("http://127.0.0.1:1", &extra);
            prepared.cli.host = Some("invalid-host-private-value".to_owned());
            watch_args_mut(&mut prepared).admin_token_file =
                Some(PathBuf::from("/not-opened/private-token"));
            let mut writer = Vec::new();
            assert_eq!(
                execute_watch_with_writer(&prepared, &mut writer).unwrap(),
                CliExitCode::Validation.into()
            );
            let records = watch_records(&writer);
            assert_eq!(records.len(), 1);
            assert_eq!(
                records[0]["error"]["type"],
                "incompatible-state-watch-format"
            );
            assert_eq!(records[0]["transfer_outcome"], "not-started");
            assert_eq!(records[0]["attempted_syncs"], 0);
            assert!(!String::from_utf8(writer).unwrap().contains("private"));
        }
        for case in 0..5 {
            let (_directory, mut prepared) = prepared_watch("http://127.0.0.1:1", &[]);
            let args = watch_args_mut(&mut prepared);
            match case {
                0 => args.follow = false,
                1 => args.poll_interval_ms = Some(99),
                2 => args.poll_interval_ms = Some(60_001),
                3 => args.max_syncs = Some(0),
                _ => args.max_syncs = Some(10_001),
            }
            args.admin_token_file = Some(PathBuf::from("/not-opened/private-token"));
            let mut writer = Vec::new();
            assert_eq!(
                execute_watch_with_writer(&prepared, &mut writer).unwrap(),
                CliExitCode::Validation.into()
            );
            assert_eq!(
                watch_records(&writer)[0]["error"]["type"],
                "invalid-state-watch-request"
            );
        }
        let (_directory, prepared) = prepared_watch("http://127.0.0.1:1", &[]);
        let args = watch_args(&prepared).unwrap();
        let outcome = dispatch(args, Some("invalid-host-private-value")).unwrap();
        assert_eq!(outcome.exit_code, CliExitCode::Validation);
        assert_eq!(
            outcome.payload["error"]["type"],
            "invalid-state-watch-request"
        );
        assert_eq!(outcome.payload["transfer_outcome"], "not-started");
        let watch = prepare_watch(
            &prepared,
            args,
            ExecutionBudget::start(Some(2_000), Instant::now()),
        )
        .unwrap_or_else(|_| panic!("valid watch defaults"));
        assert_eq!(watch.poll_interval_ms, 1_000);
        assert_eq!(watch.max_syncs, 100);
    }

    #[test]
    fn watch_parser_requires_follow_and_exclusive_bounded_watch_options() {
        for extra in [
            vec!["--poll-interval-ms", "100"],
            vec!["--max-syncs", "1"],
            vec!["--watch", "--poll-interval-ms", "99"],
            vec!["--watch", "--poll-interval-ms", "60001"],
            vec!["--watch", "--max-syncs", "0"],
            vec!["--watch", "--max-syncs", "10001"],
            vec!["--watch", "--inspect"],
            vec!["--watch", "--fallback", "node-backup=grant-backup"],
        ] {
            let mut arguments = vec!["state-pull".to_owned()];
            arguments.extend(follow_cli().into_iter().skip(5));
            arguments.extend(extra.into_iter().map(str::to_owned));
            let command = <ConnectorStatePullArgs as clap::Args>::augment_args(clap::Command::new(
                "state-pull",
            ));
            assert!(command.try_get_matches_from(arguments).is_err());
        }
        let mut arguments = vec!["state-pull".to_owned()];
        arguments.extend(follow_cli().into_iter().skip(6));
        arguments.push("--watch".to_owned());
        let command =
            <ConnectorStatePullArgs as clap::Args>::augment_args(clap::Command::new("state-pull"));
        assert!(command.try_get_matches_from(arguments).is_err());

        let mut arguments = vec!["state-pull".to_owned()];
        arguments.extend(follow_cli().into_iter().skip(5));
        arguments.extend(
            [
                "--watch",
                "--poll-interval-ms",
                "60000",
                "--max-syncs",
                "10000",
            ]
            .map(str::to_owned),
        );
        let command =
            <ConnectorStatePullArgs as clap::Args>::augment_args(clap::Command::new("state-pull"));
        assert!(command.try_get_matches_from(arguments).is_ok());
    }

    #[test]
    fn all_state_modes_reject_unprotected_hosts_before_credentials_or_network() {
        for mut arguments in [
            args(),
            follow_args(),
            inspection_args(),
            follow_inspection_args(),
            recovery_args(),
        ] {
            arguments.admin_token_file = Some(PathBuf::from("/not-opened/private-token"));
            for endpoint in [
                "http://100.64.0.2",
                "http://localhost",
                "http://donor.example",
            ] {
                let outcome = dispatch(&arguments, Some(endpoint)).unwrap();
                assert_eq!(outcome.exit_code, CliExitCode::Validation);
                assert_eq!(
                    outcome.payload["error"]["type"],
                    if arguments.inspect {
                        "invalid-state-inspection-host"
                    } else {
                        "invalid-state-pull-host"
                    }
                );
                assert!(!outcome.payload.to_string().contains("private-token"));
            }
        }
        for endpoint in [
            "http://100.64.0.2",
            "http://localhost",
            "http://donor.example",
        ] {
            let (_directory, mut prepared) = prepared_watch(endpoint, &[]);
            watch_args_mut(&mut prepared).admin_token_file =
                Some(PathBuf::from("/not-opened/private-token"));
            let mut writer = Vec::new();
            assert_eq!(
                execute_watch_with_writer(&prepared, &mut writer).unwrap(),
                CliExitCode::Validation.into()
            );
            let records = watch_records(&writer);
            assert_eq!(records[0]["error"]["type"], "invalid-state-pull-host");
            assert_eq!(records[0]["transfer_outcome"], "not-started");
            assert_eq!(records[0]["attempted_syncs"], 0);
        }
    }

    #[test]
    fn cli_follow_discovers_one_root_without_prior_root_or_secret_echo() {
        let request = prepare_follow(&follow_args()).unwrap();
        let mut receipt = response(&prepare_request(&args()).unwrap(), true);
        receipt.root_object_id = "33".repeat(32).parse().unwrap();
        let host = TestHost::start(Reply::Json(200, json!(receipt)));
        let directory = tempfile::tempdir().unwrap();
        let token_path = directory.path().join("private-follow-token");
        std::fs::write(&token_path, "fixture-admin-secret\n").unwrap();
        let mut arguments = follow_cli();
        arguments.extend([
            "--host".to_owned(),
            host.endpoint.clone(),
            "--admin-token-file".to_owned(),
            token_path.to_string_lossy().into_owned(),
        ]);
        let outcome = crate::execute(&arguments).unwrap();
        let captured = host.finish();
        assert_eq!(captured.body, json!({"sync": request}));
        assert_eq!(captured.body.as_object().unwrap().len(), 1);
        assert!(
            captured.body["sync"]["request"]
                .get("root_object_id")
                .is_none()
        );
        assert_eq!(
            captured.line,
            "POST /rpc/admin/connectors/fcp.test:request-response:v1/state/pull HTTP/1.1"
        );
        assert_eq!(
            captured.headers["authorization"],
            "Bearer fixture-admin-secret"
        );
        assert_eq!(captured.headers["x-fcp-zone"], "z:owner");
        assert_eq!(outcome.exit_code, CliExitCode::Success.into());
        let payload: Value = serde_json::from_str(&outcome.text).unwrap();
        assert_eq!(payload["mode"], "follow");
        assert_eq!(payload["one_shot"], true);
        assert_eq!(payload["replica"], json!(receipt));
        assert_eq!(payload["discovery"]["root_frozen_for_transfer"], true);
        assert_eq!(
            payload["discovery"]["current_head_after_transfer"],
            "unconfirmed"
        );
        assert_eq!(payload["automatic_retry_allowed"], false);
        assert_eq!(payload["connector_activated"], false);
        assert_eq!(payload["lease_acquired"], false);
        assert_eq!(payload["_truth_source"], "host");
        assert!(!outcome.text.contains("fixture-admin-secret"));
        assert!(!outcome.text.contains("private-follow-token"));
    }

    #[test]
    fn follow_mode_requires_exclusive_authority_before_host_or_credential_access() {
        for extra in [
            vec![
                "--root",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ],
            vec!["--fallback", "node-backup=grant-backup"],
            vec!["--attempt-timeout-ms", "100"],
        ] {
            let mut arguments = vec!["state-pull".to_owned()];
            arguments.extend(follow_cli().into_iter().skip(5));
            arguments.extend(extra.into_iter().map(str::to_owned));
            let command = <ConnectorStatePullArgs as clap::Args>::augment_args(clap::Command::new(
                "state-pull",
            ));
            assert_eq!(
                command.try_get_matches_from(arguments).unwrap_err().kind(),
                clap::error::ErrorKind::ArgumentConflict,
            );
        }
        let mut missing = follow_cli().into_iter().skip(6).collect::<Vec<_>>();
        missing.insert(0, "state-pull".to_owned());
        let command =
            <ConnectorStatePullArgs as clap::Args>::augment_args(clap::Command::new("state-pull"));
        assert_eq!(
            command.try_get_matches_from(missing).unwrap_err().kind(),
            clap::error::ErrorKind::MissingRequiredArgument,
        );

        for case in 0..10 {
            let mut arguments = follow_args();
            match case {
                0 => arguments.root = args().root,
                1 => arguments.inspect = true,
                2 => arguments
                    .fallback
                    .push("node-backup=grant-backup".to_owned()),
                3 => arguments.attempt_timeout_ms = Some(100),
                4 => arguments.connector = "fcp.test/../../private".to_owned(),
                5 => arguments.peer = "https://private.example".to_owned(),
                6 => arguments.grant.clear(),
                7 => arguments.max_objects = 0,
                8 => arguments.max_wire_bytes = MAX_CONNECTOR_STATE_TRANSFER_WIRE_BYTES + 1,
                _ => arguments.timeout_ms = 0,
            }
            assert_eq!(prepare_follow(&arguments), Err(PullFailure::InvalidRequest));
            arguments.admin_token_file = Some(PathBuf::from("/not-opened/private-token"));
            let outcome = dispatch(&arguments, Some("invalid-host-private-value")).unwrap();
            assert_eq!(outcome.exit_code, CliExitCode::Validation);
            assert_eq!(outcome.payload["automatic_retry_allowed"], false);
            assert!(!outcome.payload.to_string().contains("private"));
        }
        assert_eq!(prepare_follow(&args()), Err(PullFailure::InvalidRequest));
        assert_eq!(
            prepare_request(&follow_args()),
            Err(PullFailure::InvalidRequest)
        );
    }

    #[test]
    fn follow_validates_discovered_root_scope_authority_and_resource_receipt() {
        let request = prepare_follow(&follow_args()).unwrap();
        let valid = json!(response(&prepare_request(&args()).unwrap(), true));
        let mut invalid = Vec::new();
        for (field, value) in [
            ("schema_version", json!("wrong-schema")),
            ("peer_node", json!("node-other")),
            ("grant_id", json!("other-grant")),
            ("root_object_id", json!("latest")),
            ("root_object_id", json!(null)),
            ("object_count", json!(0)),
            ("object_count", json!(129)),
            ("canonical_bytes", json!(0)),
            ("canonical_bytes", json!(65_537)),
            ("wire_bytes", json!(0)),
            ("wire_bytes", json!(262_145)),
            ("replica_only", json!(false)),
            ("raw_state", json!("reflected-private-state")),
        ] {
            let mut body = valid.clone();
            body[field] = value;
            invalid.push(body);
        }
        for (field, value) in [
            ("connector_id", json!("fcp.other:request-response:v1")),
            ("zone_id", json!("z:private")),
            ("instance_id", json!(null)),
        ] {
            let mut body = valid.clone();
            body["scope"][field] = value;
            invalid.push(body);
        }
        for body in invalid {
            let host = TestHost::start(Reply::Json(200, body));
            let client = HostAdminClient::new(&host.endpoint).unwrap();
            assert_eq!(
                follow(
                    &client,
                    &request,
                    "fixture-admin-secret",
                    Duration::from_secs(2)
                ),
                Err(PullFailure::InvalidResponse),
            );
            assert_eq!(host.finish().body, json!({"sync": &request}));
        }
        let outcome = follow_failure(PullFailure::InvalidResponse, true);
        assert_eq!(outcome.payload["mode"], "follow");
        assert_eq!(outcome.payload["transfer_outcome"], "unknown");
        assert_eq!(outcome.payload["automatic_retry_allowed"], false);
        assert!(outcome.payload.get("replica").is_none());
    }

    #[test]
    fn follow_stops_after_uncertain_recipient_response() {
        let request = prepare_follow(&follow_args()).unwrap();
        for reply in [Reply::Disconnect, Reply::Stalled] {
            let host = TestHost::start(reply);
            let client = HostAdminClient::new(&host.endpoint).unwrap();
            let error = follow(
                &client,
                &request,
                "fixture-admin-secret",
                Duration::from_millis(200),
            )
            .unwrap_err();
            assert!(matches!(
                error,
                PullFailure::Transport | PullFailure::Timeout
            ));
            assert_eq!(host.finish().body, json!({"sync": &request}));
            let outcome = follow_failure(error, true);
            assert_eq!(outcome.payload["transfer_outcome"], "unknown");
            assert_eq!(outcome.payload["automatic_retry_allowed"], false);
            assert!(outcome.payload.get("discovery").is_none());
            assert!(outcome.payload.get("replica").is_none());
        }
    }

    #[test]
    fn cli_pull_reaches_protected_route_without_connector_discovery_or_secret_echo() {
        let request = prepare_request(&args()).unwrap();
        let host = TestHost::start(Reply::Json(200, json!(response(&request, true))));
        let directory = tempfile::tempdir().unwrap();
        let token_path = directory.path().join("admin.token");
        std::fs::write(&token_path, "fixture-admin-secret\n").unwrap();
        let arguments = vec![
            "fwc".to_owned(),
            "--json".to_owned(),
            "connector".to_owned(),
            "state".to_owned(),
            "pull".to_owned(),
            "--host".to_owned(),
            host.endpoint.clone(),
            "--connector".to_owned(),
            args().connector,
            "--zone".to_owned(),
            "z:work".to_owned(),
            "--peer".to_owned(),
            "node-donor".to_owned(),
            "--grant".to_owned(),
            "grant-state-root".to_owned(),
            "--root".to_owned(),
            format!("objectid:{}", args().root.unwrap()),
            "--instance".to_owned(),
            "inst-source".to_owned(),
            "--max-objects".to_owned(),
            "128".to_owned(),
            "--max-canonical-bytes".to_owned(),
            "65536".to_owned(),
            "--max-wire-bytes".to_owned(),
            "262144".to_owned(),
            "--timeout-ms".to_owned(),
            "2000".to_owned(),
            "--admin-token-file".to_owned(),
            token_path.to_string_lossy().into_owned(),
        ];
        let outcome = crate::execute(&arguments).unwrap();
        let captured = host.finish();
        let payload: Value = serde_json::from_str(&outcome.text).unwrap();
        assert_eq!(
            captured.line,
            "POST /rpc/admin/connectors/fcp.test:request-response:v1/state/pull HTTP/1.1"
        );
        assert_eq!(
            captured.headers["authorization"],
            "Bearer fixture-admin-secret"
        );
        assert_eq!(captured.headers["x-fcp-zone"], "z:owner");
        assert_eq!(captured.body, json!(request));
        assert_eq!(outcome.exit_code, CliExitCode::Success.into());
        assert_eq!(payload["_truth_source"], "host");
        assert_eq!(payload["replica"]["root_object_id"], args().root.unwrap());
        assert_eq!(payload["replica"]["replica_root_published"], true);
        assert_eq!(payload["connector_activated"], false);
        assert_eq!(payload["lease_acquired"], false);
        assert!(!outcome.text.contains("fixture-admin-secret"));
        assert!(payload.get("state").is_none());
    }

    #[test]
    fn duplicate_or_older_root_is_not_presented_as_the_new_replica_head() {
        let request = prepare_request(&args()).unwrap();
        let outcome = success("http://127.0.0.1:8787", response(&request, false));
        assert_eq!(outcome.exit_code, CliExitCode::Success);
        assert_eq!(outcome.payload["replica"]["replica_root_published"], false);
        assert!(
            outcome.payload["message"]
                .as_str()
                .unwrap()
                .contains("not replaced")
        );
        assert_eq!(outcome.payload["automatic_retry_allowed"], false);
        assert!(outcome.payload.get("current_replica_root").is_none());
        assert!(outcome.payload.get("durable").is_none());
    }

    #[test]
    fn pull_rejects_wrong_scope_authority_resource_counts_and_unexpected_payloads() {
        let request = prepare_request(&args()).unwrap();
        let valid = json!(response(&request, true));
        let mut invalid = Vec::new();
        for (field, value) in [
            ("schema_version", json!("wrong-schema")),
            ("peer_node", json!("node-other")),
            ("grant_id", json!("other-grant")),
            ("root_object_id", json!("22".repeat(32))),
            ("object_count", json!(0)),
            ("object_count", json!(129)),
            ("canonical_bytes", json!(0)),
            ("canonical_bytes", json!(65_537)),
            ("wire_bytes", json!(0)),
            ("wire_bytes", json!(262_145)),
            ("replica_only", json!(false)),
            ("raw_state", json!("reflected-private-state")),
        ] {
            let mut body = valid.clone();
            body[field] = value;
            invalid.push(body);
        }
        for (field, value) in [
            ("connector_id", json!("fcp.other:request-response:v1")),
            ("zone_id", json!("z:private")),
            ("instance_id", json!(null)),
        ] {
            let mut body = valid.clone();
            body["scope"][field] = value;
            invalid.push(body);
        }
        for body in invalid {
            let host = TestHost::start(Reply::Json(200, body));
            let client = HostAdminClient::new(&host.endpoint).unwrap();
            assert_eq!(
                pull(
                    &client,
                    &request,
                    "fixture-admin-secret",
                    Duration::from_secs(2)
                ),
                Err(PullFailure::InvalidResponse)
            );
            host.finish();
        }
        let outcome = failure(PullFailure::InvalidResponse, true);
        assert_eq!(outcome.payload["transfer_outcome"], "unknown");
        assert!(outcome.payload.get("replica").is_none());
    }

    #[test]
    fn pull_never_follows_redirects_or_exposes_host_error_bodies() {
        let request = prepare_request(&args()).unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").unwrap();
        destination.set_nonblocking(true).unwrap();
        let host = TestHost::start(Reply::Redirect(format!(
            "http://{}/capture",
            destination.local_addr().unwrap()
        )));
        let client = HostAdminClient::new(&host.endpoint).unwrap();
        assert_eq!(
            pull(
                &client,
                &request,
                "fixture-admin-secret",
                Duration::from_secs(2)
            ),
            Err(PullFailure::Http(307))
        );
        host.finish();
        assert!(
            matches!(destination.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );

        let host = TestHost::start(Reply::Json(
            403,
            json!({"message": "fixture-admin-secret reflected-private-state"}),
        ));
        let client = HostAdminClient::new(&host.endpoint).unwrap();
        let error = pull(
            &client,
            &request,
            "fixture-admin-secret",
            Duration::from_secs(2),
        )
        .unwrap_err();
        host.finish();
        let outcome = failure(error, true);
        assert_eq!(outcome.exit_code, CliExitCode::PolicyDenied);
        assert_eq!(outcome.payload["error"]["http_status"], 403);
        let encoded = outcome.payload.to_string();
        assert!(!encoded.contains("fixture-admin-secret"));
        assert!(!encoded.contains("reflected-private-state"));
    }

    #[test]
    fn pull_bounds_declared_and_streamed_metadata_and_stalled_body() {
        let request = prepare_request(&args()).unwrap();
        for known_length in [false, true] {
            let host = TestHost::start(Reply::Oversized(known_length));
            let client = HostAdminClient::new(&host.endpoint).unwrap();
            assert_eq!(
                pull(
                    &client,
                    &request,
                    "fixture-admin-secret",
                    Duration::from_secs(2)
                ),
                Err(PullFailure::ResponseTooLarge)
            );
            host.finish();
        }
        let host = TestHost::start(Reply::Stalled);
        let client = HostAdminClient::new(&host.endpoint).unwrap();
        assert_eq!(
            pull(
                &client,
                &request,
                "fixture-admin-secret",
                Duration::from_millis(200)
            ),
            Err(PullFailure::Timeout)
        );
        host.finish();
        let host = TestHost::start(Reply::Disconnect);
        let client = HostAdminClient::new(&host.endpoint).unwrap();
        assert_eq!(
            pull(
                &client,
                &request,
                "fixture-admin-secret",
                Duration::from_secs(2)
            ),
            Err(PullFailure::Transport)
        );
        host.finish();
    }

    #[test]
    fn pull_validation_refuses_path_injection_unbounded_limits_and_malformed_secrets() {
        let mut invalid = args();
        invalid.connector = "fcp.test/../../admin".to_owned();
        assert_eq!(prepare_request(&invalid), Err(PullFailure::InvalidRequest));
        let mut invalid = args();
        invalid.zone = "z:work?secret=value".to_owned();
        assert_eq!(prepare_request(&invalid), Err(PullFailure::InvalidRequest));
        let mut invalid = args();
        invalid.peer = "https://untrusted.example".to_owned();
        assert_eq!(prepare_request(&invalid), Err(PullFailure::InvalidRequest));
        let mut invalid = args();
        invalid.root = Some("latest".to_owned());
        assert_eq!(prepare_request(&invalid), Err(PullFailure::InvalidRequest));
        let mut invalid = args();
        invalid.grant = "x".repeat(513);
        assert_eq!(prepare_request(&invalid), Err(PullFailure::InvalidRequest));
        let mut invalid = args();
        invalid.max_objects = 0;
        assert_eq!(prepare_request(&invalid), Err(PullFailure::InvalidRequest));
        let mut invalid = args();
        invalid.max_canonical_bytes = MAX_CONNECTOR_STATE_TRANSFER_CANONICAL_BYTES + 1;
        assert_eq!(prepare_request(&invalid), Err(PullFailure::InvalidRequest));
        let mut invalid = args();
        invalid.max_wire_bytes = MAX_CONNECTOR_STATE_TRANSFER_WIRE_BYTES + 1;
        assert_eq!(prepare_request(&invalid), Err(PullFailure::InvalidRequest));
        let mut invalid = args();
        invalid.timeout_ms = MAX_PULL_TIMEOUT_MS + 1;
        assert_eq!(prepare_request(&invalid), Err(PullFailure::InvalidRequest));

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.token");
        for value in [
            String::new(),
            "header\ninjection".to_owned(),
            "word with spaces".to_owned(),
            "x".repeat(65_537),
        ] {
            std::fs::write(&path, value).unwrap();
            assert!(matches!(
                read_admin_token(Some(&path)),
                Err(PullFailure::InvalidCredential)
            ));
        }
        let outcome = dispatch(
            &args(),
            Some("http://private-user:private-password@127.0.0.1:1?secret=query-value"),
        )
        .unwrap();
        let encoded = outcome.payload.to_string();
        assert_eq!(outcome.exit_code, CliExitCode::Validation);
        for secret in ["private-user", "private-password", "query-value"] {
            assert!(!encoded.contains(secret));
        }
        assert!(withhold_argument_echo(&outcome.payload));
    }

    fn recovery_args() -> ConnectorStatePullArgs {
        let mut arguments = args();
        arguments.fallback = vec![
            "node-backup=grant-backup".to_owned(),
            "node-spare=grant-spare".to_owned(),
        ];
        arguments.attempt_timeout_ms = Some(500);
        arguments
    }

    fn recovery_plan() -> ConnectorStateRecoveryRequest {
        let arguments = recovery_args();
        prepare_recovery(&arguments, &prepare_request(&arguments).unwrap())
            .unwrap()
            .unwrap()
    }

    fn recovery_response(
        plan: &ConnectorStateRecoveryRequest,
        selected: usize,
        published: bool,
    ) -> ConnectorStateRecoveryResponse {
        ConnectorStateRecoveryResponse {
            schema_version: CONNECTOR_STATE_RECOVERY_SCHEMA_VERSION.to_owned(),
            attempts: plan
                .candidates
                .iter()
                .take(selected + 1)
                .enumerate()
                .map(
                    |(index, candidate)| fcp_host::ConnectorStateRecoveryAttempt {
                        peer_node: candidate.peer_node.clone(),
                        grant_id: candidate.request.grant_id.clone(),
                        outcome: if index == selected {
                            ConnectorStateRecoveryOutcome::Retained
                        } else if index == 0 {
                            ConnectorStateRecoveryOutcome::DownloadDeadline
                        } else {
                            ConnectorStateRecoveryOutcome::DownloadFailed
                        },
                    },
                )
                .collect(),
            replica: response(&plan.candidates[selected], published),
        }
    }

    #[test]
    fn recovery_options_preserve_exact_scope_limits_and_operator_order() {
        let primary = prepare_request(&args()).unwrap();
        assert_eq!(prepare_recovery(&args(), &primary).unwrap(), None);
        let mut arguments = recovery_args();
        let plan = prepare_recovery(&arguments, &primary).unwrap().unwrap();
        assert_eq!(plan.candidates[0], primary);
        assert_eq!(plan.candidates.len(), 3);
        assert_eq!(plan.candidates[1].peer_node, "node-backup");
        assert_eq!(plan.candidates[2].peer_node, "node-spare");
        assert_eq!(plan.attempt_timeout_ms, 500);
        assert_eq!(plan.total_timeout_ms, arguments.timeout_ms);
        for candidate in &plan.candidates {
            assert_eq!(candidate.request.scope, primary.request.scope);
            assert_eq!(
                candidate.request.root_object_id,
                primary.request.root_object_id
            );
            assert_eq!(candidate.request.limits, primary.request.limits);
        }
        arguments.attempt_timeout_ms = None;
        arguments.timeout_ms = 15_000;
        assert_eq!(
            prepare_recovery(&arguments, &primary)
                .unwrap()
                .unwrap()
                .attempt_timeout_ms,
            10_000
        );
        arguments.timeout_ms = 1;
        assert_eq!(
            prepare_recovery(&arguments, &primary)
                .unwrap()
                .unwrap()
                .attempt_timeout_ms,
            1
        );
        arguments.fallback = vec!["node-backup=grant=with=equals".to_owned()];
        assert_eq!(
            prepare_recovery(&arguments, &primary)
                .unwrap()
                .unwrap()
                .candidates[1]
                .request
                .grant_id,
            "grant=with=equals",
        );
    }

    #[test]
    fn recovery_options_reject_malformed_and_duplicate_authority_before_host_access() {
        let primary = prepare_request(&args()).unwrap();
        for fallback in [
            "missing-separator".to_owned(),
            "=grant-backup".to_owned(),
            "node-backup=".to_owned(),
            "https://peer.example=grant-backup".to_owned(),
            " node-backup=grant-backup".to_owned(),
            "node-donor=grant-backup".to_owned(),
            "node-backup=grant-state-root".to_owned(),
            "node-backup=bad\ngrant".to_owned(),
            format!("node-backup={}", "x".repeat(513)),
            "x".repeat(1026),
        ] {
            let mut arguments = recovery_args();
            arguments.fallback = vec![fallback];
            assert_eq!(
                prepare_recovery(&arguments, &primary),
                Err(PullFailure::InvalidRecovery)
            );
        }
        for fallbacks in [
            vec!["node-backup=grant-a", "node-backup=grant-b"],
            vec!["node-backup=grant-a", "node-spare=grant-a"],
        ] {
            let mut arguments = recovery_args();
            arguments.fallback = fallbacks.into_iter().map(str::to_owned).collect();
            assert_eq!(
                prepare_recovery(&arguments, &primary),
                Err(PullFailure::InvalidRecovery)
            );
        }
        let mut arguments = recovery_args();
        arguments.fallback = vec!["bad/secret-peer=secret-marker".to_owned()];
        arguments.admin_token_file = Some(PathBuf::from("/not-opened/private-token"));
        let outcome = dispatch(&arguments, Some("not-a-host-secret")).unwrap();
        assert_eq!(outcome.exit_code, CliExitCode::Validation);
        assert_eq!(
            outcome.payload["error"]["type"],
            "invalid-state-recovery-plan"
        );
        assert_eq!(outcome.payload["transfer_outcome"], "not-started");
        assert!(!outcome.payload.to_string().contains("secret"));
        assert!(withhold_argument_echo(&outcome.payload));
    }

    #[test]
    fn recovery_options_enforce_count_and_deadline_boundaries() {
        let primary = prepare_request(&args()).unwrap();
        let mut arguments = recovery_args();
        arguments.fallback = (1..MAX_CONNECTOR_STATE_RECOVERY_CANDIDATES)
            .map(|index| format!("node-{index}=grant-{index}"))
            .collect();
        let plan = prepare_recovery(&arguments, &primary).unwrap().unwrap();
        assert_eq!(
            plan.candidates.len(),
            MAX_CONNECTOR_STATE_RECOVERY_CANDIDATES
        );
        arguments.fallback.push("node-extra=grant-extra".to_owned());
        assert_eq!(
            prepare_recovery(&arguments, &primary),
            Err(PullFailure::InvalidRecovery)
        );
        for (attempt, total) in [
            (0, 1000),
            (1001, 1000),
            (1, 0),
            (1, 60_001),
            (u64::MAX, 1000),
        ] {
            let mut arguments = recovery_args();
            arguments.attempt_timeout_ms = Some(attempt);
            arguments.timeout_ms = total;
            assert_eq!(
                prepare_recovery(&arguments, &primary),
                Err(PullFailure::InvalidRecovery)
            );
        }
        let mut arguments = recovery_args();
        arguments.timeout_ms = MAX_CONNECTOR_STATE_RECOVERY_TIMEOUT_MS;
        arguments.attempt_timeout_ms = Some(arguments.timeout_ms);
        assert!(prepare_recovery(&arguments, &primary).is_ok());
        arguments.fallback.clear();
        assert_eq!(
            prepare_recovery(&arguments, &primary),
            Err(PullFailure::InvalidRecovery)
        );
    }

    #[test]
    fn recovery_receipts_accept_any_successful_prefix_without_inventing_a_new_head() {
        let plan = recovery_plan();
        for selected in 0..plan.candidates.len() {
            for published in [false, true] {
                let receipt = recovery_response(&plan, selected, published);
                validate_recovery_response(&plan, &receipt).unwrap();
                let outcome = recovery_success("http://127.0.0.1:8787", receipt);
                assert_eq!(outcome.exit_code, CliExitCode::Success);
                assert_eq!(
                    outcome.payload["recovery"]["attempts"]
                        .as_array()
                        .unwrap()
                        .len(),
                    selected + 1
                );
                assert_eq!(
                    outcome.payload["replica"]["peer_node"],
                    plan.candidates[selected].peer_node
                );
                assert_eq!(
                    outcome.payload["replica"]["replica_root_published"],
                    published
                );
                assert_eq!(outcome.payload["automatic_retry_allowed"], false);
                assert_eq!(outcome.payload["connector_activated"], false);
                assert_eq!(outcome.payload["lease_acquired"], false);
                assert!(outcome.payload.get("current_replica_root").is_none());
            }
        }
    }

    #[test]
    fn recovery_receipts_reject_skipped_reordered_or_multiple_successful_donors() {
        let plan = recovery_plan();
        let valid = recovery_response(&plan, 2, true);
        let mut invalid = Vec::new();
        let mut receipt = valid.clone();
        receipt.attempts.clear();
        invalid.push(receipt);
        let mut receipt = valid.clone();
        receipt.attempts.swap(0, 1);
        invalid.push(receipt);
        let mut receipt = valid.clone();
        receipt.attempts.remove(0);
        invalid.push(receipt);
        let mut receipt = valid.clone();
        receipt.attempts.push(receipt.attempts[2].clone());
        invalid.push(receipt);
        let value = json!(valid);
        for (pointer, replacement) in [
            ("/schema_version", json!("wrong")),
            ("/attempts/0/peer_node", json!("node-other")),
            ("/attempts/1/grant_id", json!("other-grant")),
            ("/attempts/0/outcome", json!("retained")),
            ("/attempts/2/outcome", json!("download_failed")),
            ("/replica/peer_node", json!("node-donor")),
            ("/replica/grant_id", json!("grant-state-root")),
            ("/replica/root_object_id", json!("22".repeat(32))),
            ("/replica/scope/zone_id", json!("z:private")),
            ("/replica/scope/instance_id", json!(null)),
            ("/replica/replica_only", json!(false)),
            ("/replica/object_count", json!(129)),
            ("/replica/canonical_bytes", json!(0)),
            ("/replica/wire_bytes", json!(262_145)),
        ] {
            let mut changed = value.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            invalid.push(serde_json::from_value(changed).unwrap());
        }
        for receipt in invalid {
            assert_eq!(
                validate_recovery_response(&plan, &receipt),
                Err(PullFailure::InvalidResponse)
            );
        }
    }

    #[test]
    fn cli_recovery_sends_one_protected_plan_and_reports_the_selected_donor() {
        let plan = recovery_plan();
        let host = TestHost::start(Reply::Json(200, json!(recovery_response(&plan, 1, true))));
        let directory = tempfile::tempdir().unwrap();
        let token_path = directory.path().join("admin.token");
        std::fs::write(&token_path, "fixture-admin-secret\n").unwrap();
        let mut arguments: Vec<String> = [
            "fwc",
            "--json",
            "connector",
            "state",
            "pull",
            "--connector",
            "fcp.test:request-response:v1",
            "--zone",
            "z:work",
            "--peer",
            "node-donor",
            "--grant",
            "grant-state-root",
            "--fallback",
            "node-backup=grant-backup",
            "--fallback",
            "node-spare=grant-spare",
            "--attempt-timeout-ms",
            "500",
            "--timeout-ms",
            "2000",
            "--instance",
            "inst-source",
            "--max-objects",
            "128",
            "--max-canonical-bytes",
            "65536",
            "--max-wire-bytes",
            "262144",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        arguments.extend([
            "--host".to_owned(),
            host.endpoint.clone(),
            "--root".to_owned(),
            args().root.unwrap(),
            "--admin-token-file".to_owned(),
            token_path.to_string_lossy().into_owned(),
        ]);
        let outcome = crate::execute(&arguments).unwrap();
        let captured = host.finish();
        assert_eq!(captured.body, json!(plan));
        assert_eq!(
            captured.line,
            "POST /rpc/admin/connectors/fcp.test:request-response:v1/state/pull HTTP/1.1"
        );
        assert_eq!(
            captured.headers["authorization"],
            "Bearer fixture-admin-secret"
        );
        assert_eq!(captured.headers["x-fcp-zone"], "z:owner");
        assert_eq!(outcome.exit_code, CliExitCode::Success.into());
        let payload: Value = serde_json::from_str(&outcome.text).unwrap();
        assert_eq!(payload["replica"]["peer_node"], "node-backup");
        assert_eq!(
            payload["recovery"]["attempts"][0]["outcome"],
            "download_deadline"
        );
        assert_eq!(payload["recovery"]["attempts"][1]["outcome"], "retained");
        assert_eq!(payload["_truth_source"], "host");
        assert_eq!(payload["automatic_retry_allowed"], false);
        assert!(!outcome.text.contains("fixture-admin-secret"));
        assert!(!outcome.text.contains("node-spare=grant-spare"));
    }

    #[test]
    fn recovery_http_rejects_single_pull_receipts_and_unexpected_payloads() {
        let plan = recovery_plan();
        let valid = json!(recovery_response(&plan, 1, true));
        let mut extra = valid.clone();
        extra["raw_state"] = json!("private-state");
        let mut attempt_extra = valid.clone();
        attempt_extra["attempts"][0]["error_body"] = json!("private-state");
        let mut wrong_winner = valid;
        wrong_winner["replica"]["peer_node"] = json!("node-other");
        for body in [
            json!(response(&plan.candidates[0], true)),
            extra,
            attempt_extra,
            wrong_winner,
        ] {
            let host = TestHost::start(Reply::Json(200, body));
            let client = HostAdminClient::new(&host.endpoint).unwrap();
            assert_eq!(
                recover(
                    &client,
                    &plan,
                    "fixture-admin-secret",
                    Duration::from_secs(2)
                ),
                Err(PullFailure::InvalidResponse),
            );
            host.finish();
        }
        let outcome = failure(PullFailure::InvalidResponse, true);
        assert_eq!(outcome.payload["transfer_outcome"], "unknown");
        assert_eq!(outcome.payload["automatic_retry_allowed"], false);
        assert!(outcome.payload.get("replica").is_none());
        assert!(outcome.payload.get("recovery").is_none());
    }

    #[test]
    fn recovery_transport_preserves_response_bounds_redaction_and_no_redirects() {
        let plan = recovery_plan();
        let destination = TcpListener::bind("127.0.0.1:0").unwrap();
        destination.set_nonblocking(true).unwrap();
        for (reply, expected) in [
            (
                Reply::Redirect(format!(
                    "http://{}/capture",
                    destination.local_addr().unwrap()
                )),
                PullFailure::Http(307),
            ),
            (
                Reply::Json(503, json!({"error": "private-state fixture-admin-secret"})),
                PullFailure::Http(503),
            ),
            (Reply::Oversized(true), PullFailure::ResponseTooLarge),
            (Reply::Oversized(false), PullFailure::ResponseTooLarge),
            (Reply::Disconnect, PullFailure::Transport),
        ] {
            let host = TestHost::start(reply);
            let client = HostAdminClient::new(&host.endpoint).unwrap();
            let error = recover(
                &client,
                &plan,
                "fixture-admin-secret",
                Duration::from_secs(2),
            )
            .unwrap_err();
            assert_eq!(error, expected);
            assert_eq!(host.finish().body, json!(plan));
            let outcome = failure(error, true);
            assert_eq!(outcome.payload["transfer_outcome"], "unknown");
            assert_eq!(outcome.payload["automatic_retry_allowed"], false);
            assert!(!outcome.payload.to_string().contains("private-state"));
            assert!(!outcome.payload.to_string().contains("fixture-admin-secret"));
        }
        assert!(
            matches!(destination.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
        let host = TestHost::start(Reply::Stalled);
        let client = HostAdminClient::new(&host.endpoint).unwrap();
        assert_eq!(
            recover(
                &client,
                &plan,
                "fixture-admin-secret",
                Duration::from_millis(200)
            ),
            Err(PullFailure::Timeout),
        );
        host.finish();
    }

    fn inspection_args() -> ConnectorStatePullArgs {
        let mut arguments = args();
        arguments.inspect = true;
        arguments
    }

    fn inspection_response(
        request: &ConnectorStateInspectionRequest,
        status: ConnectorStateInspectionStatus,
    ) -> ConnectorStateInspectionResponse {
        let found = status == ConnectorStateInspectionStatus::Verified;
        ConnectorStateInspectionResponse {
            schema_version: fcp_host::CONNECTOR_STATE_INSPECTION_SCHEMA_VERSION.to_owned(),
            request: request.inspect.clone(),
            status,
            object_count: if found { 2 } else { 0 },
            canonical_bytes: if found { 800 } else { 0 },
            replica_only: true,
        }
    }

    fn inspection_cli() -> Vec<String> {
        let mut arguments = [
            "fwc",
            "--json",
            "connector",
            "state",
            "pull",
            "--inspect",
            "--connector",
            "fcp.test:request-response:v1",
            "--zone",
            "z:work",
            "--peer",
            "node-donor",
            "--grant",
            "grant-state-root",
            "--instance",
            "inst-source",
            "--max-objects",
            "128",
            "--max-canonical-bytes",
            "65536",
            "--max-wire-bytes",
            "262144",
            "--timeout-ms",
            "2000",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        arguments.extend(["--root".to_owned(), args().root.unwrap()]);
        arguments
    }

    #[test]
    fn cli_inspection_sends_only_the_read_command_and_withholds_sensitive_arguments() {
        let request = prepare_inspection(&inspection_args()).unwrap();
        let receipt = inspection_response(&request, ConnectorStateInspectionStatus::Verified);
        let host = TestHost::start(Reply::Json(200, json!(receipt)));
        let directory = tempfile::tempdir().unwrap();
        let token_path = directory.path().join("private-inspection-token");
        std::fs::write(&token_path, "fixture-admin-secret\n").unwrap();
        let mut arguments = inspection_cli();
        arguments.extend([
            "--host".to_owned(),
            host.endpoint.clone(),
            "--admin-token-file".to_owned(),
            token_path.to_string_lossy().into_owned(),
        ]);
        let outcome = crate::execute(&arguments).unwrap();
        let captured = host.finish();
        assert_eq!(captured.body, json!(request));
        assert_eq!(captured.body.as_object().unwrap().len(), 1);
        assert_eq!(
            captured.line,
            "POST /rpc/admin/connectors/fcp.test:request-response:v1/state/pull HTTP/1.1"
        );
        assert_eq!(
            captured.headers["authorization"],
            "Bearer fixture-admin-secret"
        );
        assert_eq!(captured.headers["x-fcp-zone"], "z:owner");
        assert_eq!(outcome.exit_code, CliExitCode::Success.into());
        let payload: Value = serde_json::from_str(&outcome.text).unwrap();
        assert_eq!(payload["mode"], "inspect");
        assert_eq!(payload["read_only"], true);
        assert_eq!(payload["inspection_completed"], true);
        assert_eq!(payload["inspection_outcome"], "verified");
        assert_eq!(payload["inspection"], json!(receipt));
        assert_eq!(payload["transfer_outcome"], "not-requested");
        assert_eq!(payload["automatic_retry_allowed"], false);
        assert_eq!(payload["prior_import_settled"], Value::Null);
        assert_eq!(payload["_truth_source"], "host");
        assert!(withhold_argument_echo(&payload));
        assert!(!outcome.text.contains("fixture-admin-secret"));
        assert!(!outcome.text.contains("private-inspection-token"));
        for field in [
            "replica",
            "recovery",
            "transfer_succeeded",
            "current_replica_root",
            "durable",
        ] {
            assert!(payload.get(field).is_none(), "unexpected claim: {field}");
        }
    }

    #[test]
    fn cli_missing_root_is_a_read_observation_not_a_failed_or_retryable_import() {
        let request = prepare_inspection(&inspection_args()).unwrap();
        let host = TestHost::start(Reply::Json(
            200,
            json!(inspection_response(
                &request,
                ConnectorStateInspectionStatus::RootNotFound,
            )),
        ));
        let directory = tempfile::tempdir().unwrap();
        let token_path = directory.path().join("admin.token");
        std::fs::write(&token_path, "fixture-admin-secret").unwrap();
        let mut arguments = inspection_cli();
        arguments.extend([
            "--host".to_owned(),
            host.endpoint.clone(),
            "--admin-token-file".to_owned(),
            token_path.to_string_lossy().into_owned(),
        ]);
        let outcome = crate::execute(&arguments).unwrap();
        assert_eq!(host.finish().body, json!(request));
        assert_eq!(outcome.exit_code, CliExitCode::Success.into());
        let payload: Value = serde_json::from_str(&outcome.text).unwrap();
        assert_eq!(payload["inspection_outcome"], "root-not-found");
        assert_eq!(payload["inspection"]["object_count"], 0);
        assert_eq!(payload["inspection"]["canonical_bytes"], 0);
        assert_eq!(payload["transfer_outcome"], "not-requested");
        assert_eq!(payload["automatic_retry_allowed"], false);
        assert_eq!(payload["prior_import_settled"], Value::Null);
        assert_eq!(payload["connector_activated"], false);
        assert_eq!(payload["lease_acquired"], false);
    }

    #[test]
    fn inspection_mode_conflicts_are_rejected_by_both_parser_and_dispatch() {
        for extra in [
            vec!["--fallback", "node-backup=grant-backup"],
            vec!["--attempt-timeout-ms", "100"],
            vec![
                "--fallback",
                "node-backup=grant-backup",
                "--attempt-timeout-ms",
                "100",
            ],
        ] {
            let mut arguments = vec!["state-pull".to_owned()];
            arguments.extend(inspection_cli().into_iter().skip(5));
            arguments.extend(extra.into_iter().map(str::to_owned));
            let command = <ConnectorStatePullArgs as clap::Args>::augment_args(clap::Command::new(
                "state-pull",
            ));
            assert_eq!(
                command.try_get_matches_from(arguments).unwrap_err().kind(),
                clap::error::ErrorKind::ArgumentConflict,
            );
        }
        for with_fallback in [false, true] {
            let mut arguments = inspection_args();
            if with_fallback {
                arguments
                    .fallback
                    .push("node-backup=grant-backup".to_owned());
            } else {
                arguments.attempt_timeout_ms = Some(100);
            }
            arguments.admin_token_file = Some(PathBuf::from("/not-opened/private-token"));
            let outcome = dispatch(&arguments, Some("invalid-host-private-value")).unwrap();
            assert_eq!(outcome.exit_code, CliExitCode::Validation);
            assert_eq!(
                outcome.payload["error"]["type"],
                "invalid-state-inspection-request"
            );
            assert_eq!(outcome.payload["inspection_outcome"], "not-started");
            assert_eq!(outcome.payload["transfer_outcome"], "not-requested");
            assert!(!outcome.payload.to_string().contains("private"));
        }
        assert_eq!(
            prepare_inspection(&args()),
            Err(PullFailure::InvalidRequest)
        );
    }

    #[test]
    fn inspection_validates_authority_and_limits_before_any_host_access() {
        let mut invalid = Vec::new();
        let mut arguments = inspection_args();
        arguments.root = Some("latest".to_owned());
        invalid.push(arguments);
        let mut arguments = inspection_args();
        arguments.peer = "https://untrusted.example/private".to_owned();
        invalid.push(arguments);
        let mut arguments = inspection_args();
        arguments.grant.clear();
        invalid.push(arguments);
        let mut arguments = inspection_args();
        arguments.max_objects = 0;
        invalid.push(arguments);
        let mut arguments = inspection_args();
        arguments.max_canonical_bytes = MAX_CONNECTOR_STATE_TRANSFER_CANONICAL_BYTES + 1;
        invalid.push(arguments);
        let mut arguments = inspection_args();
        arguments.timeout_ms = 0;
        invalid.push(arguments);
        for mut arguments in invalid {
            arguments.admin_token_file = Some(PathBuf::from("/not-opened/private-token"));
            let outcome = dispatch(&arguments, Some("invalid-host-private-value")).unwrap();
            assert_eq!(outcome.exit_code, CliExitCode::Validation);
            assert_eq!(
                outcome.payload["error"]["type"],
                "invalid-state-inspection-request"
            );
            assert_eq!(outcome.payload["inspection_outcome"], "not-started");
            assert!(withhold_argument_echo(&outcome.payload));
            assert!(!outcome.payload.to_string().contains("private"));
        }
    }

    #[test]
    fn inspection_rejects_mismatched_receipts_counts_schemas_and_unknown_fields() {
        let request = prepare_inspection(&inspection_args()).unwrap();
        let valid = json!(inspection_response(
            &request,
            ConnectorStateInspectionStatus::Verified
        ));
        let mut invalid = Vec::new();
        for (pointer, replacement) in [
            ("/schema_version", json!("wrong-schema")),
            ("/status", json!("unknown")),
            ("/request/peer_node", json!("node-other")),
            ("/request/request/grant_id", json!("other-grant")),
            ("/request/request/root_object_id", json!("22".repeat(32))),
            (
                "/request/request/scope/connector_id",
                json!("fcp.other:request-response:v1"),
            ),
            ("/request/request/scope/zone_id", json!("z:private")),
            ("/request/request/scope/instance_id", json!(null)),
            ("/request/request/limits/max_objects", json!(129)),
            ("/request/request/limits/max_canonical_bytes", json!(65_537)),
            ("/request/request/limits/max_wire_bytes", json!(262_145)),
            ("/object_count", json!(0)),
            ("/object_count", json!(129)),
            ("/canonical_bytes", json!(0)),
            ("/canonical_bytes", json!(65_537)),
            ("/replica_only", json!(false)),
        ] {
            let mut changed = valid.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            invalid.push(changed);
        }
        for pointer in ["", "/request", "/request/request", "/request/request/scope"] {
            let mut changed = valid.clone();
            changed.pointer_mut(pointer).unwrap()["raw_state"] = json!("private-state");
            invalid.push(changed);
        }
        let missing = json!(inspection_response(
            &request,
            ConnectorStateInspectionStatus::RootNotFound
        ));
        for field in ["object_count", "canonical_bytes"] {
            let mut changed = missing.clone();
            changed[field] = json!(1);
            invalid.push(changed);
        }
        invalid.push(json!(response(&request.inspect, true)));
        invalid.push(json!(recovery_response(&recovery_plan(), 0, true)));
        for body in invalid {
            let host = TestHost::start(Reply::Json(200, body));
            let client = HostAdminClient::new(&host.endpoint).unwrap();
            assert_eq!(
                inspect_replica(
                    &client,
                    &request,
                    "fixture-admin-secret",
                    Duration::from_secs(2)
                ),
                Err(PullFailure::InvalidResponse),
            );
            assert_eq!(host.finish().body, json!(request));
        }
    }

    #[test]
    fn inspection_never_follows_redirects_or_treats_http_not_found_as_a_missing_root() {
        let request = prepare_inspection(&inspection_args()).unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").unwrap();
        destination.set_nonblocking(true).unwrap();
        for (reply, expected) in [
            (
                Reply::Redirect(format!(
                    "http://{}/capture",
                    destination.local_addr().unwrap()
                )),
                PullFailure::Http(307),
            ),
            (
                Reply::Json(404, json!({"error": "private-state"})),
                PullFailure::Http(404),
            ),
            (
                Reply::Json(403, json!({"error": "fixture-admin-secret"})),
                PullFailure::Http(403),
            ),
            (Reply::Disconnect, PullFailure::Transport),
        ] {
            let host = TestHost::start(reply);
            let client = HostAdminClient::new(&host.endpoint).unwrap();
            let error = inspect_replica(
                &client,
                &request,
                "fixture-admin-secret",
                Duration::from_secs(2),
            )
            .unwrap_err();
            assert_eq!(error, expected);
            assert_eq!(host.finish().body, json!(request));
            let outcome = inspection_failure(error, true);
            assert_eq!(outcome.payload["inspection_outcome"], "unknown");
            assert_eq!(outcome.payload["transfer_outcome"], "not-requested");
            assert_eq!(outcome.payload["automatic_retry_allowed"], false);
            assert!(outcome.payload.get("inspection").is_none());
            assert!(!outcome.payload.to_string().contains("private-state"));
            assert!(!outcome.payload.to_string().contains("fixture-admin-secret"));
        }
        assert!(
            matches!(destination.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn inspection_keeps_response_consumption_bounded_and_timeout_read_only() {
        let request = prepare_inspection(&inspection_args()).unwrap();
        assert_eq!(
            MAX_PULL_RESPONSE_BYTES,
            fcp_host::MAX_CONNECTOR_STATE_INSPECTION_RESPONSE_BYTES as u64
        );
        for known_length in [true, false] {
            let host = TestHost::start(Reply::Oversized(known_length));
            let client = HostAdminClient::new(&host.endpoint).unwrap();
            assert_eq!(
                inspect_replica(
                    &client,
                    &request,
                    "fixture-admin-secret",
                    Duration::from_secs(2)
                ),
                Err(PullFailure::ResponseTooLarge),
            );
            host.finish();
        }
        let host = TestHost::start(Reply::Stalled);
        let client = HostAdminClient::new(&host.endpoint).unwrap();
        let error = inspect_replica(
            &client,
            &request,
            "fixture-admin-secret",
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert_eq!(error, PullFailure::Timeout);
        assert_eq!(host.finish().body, json!(request));
        let outcome = inspection_failure(error, true);
        assert_eq!(outcome.payload["error"]["type"], "state-inspection-timeout");
        assert_eq!(outcome.payload["transfer_outcome"], "not-requested");
        assert_eq!(outcome.payload["prior_import_settled"], Value::Null);
    }

    #[test]
    fn inspection_failures_do_not_publish_mutation_or_retention_success_claims() {
        for error in [
            PullFailure::InvalidRequest,
            PullFailure::InvalidRecovery,
            PullFailure::MissingHost,
            PullFailure::InvalidHost,
            PullFailure::MissingCredential,
            PullFailure::InvalidCredential,
            PullFailure::Transport,
            PullFailure::Timeout,
            PullFailure::Http(401),
            PullFailure::Http(503),
            PullFailure::InvalidResponse,
            PullFailure::ResponseTooLarge,
        ] {
            for attempted in [false, true] {
                let outcome = inspection_failure(error, attempted);
                assert_ne!(outcome.exit_code, CliExitCode::Success);
                assert_eq!(outcome.payload["read_only"], true);
                assert_eq!(outcome.payload["inspection_completed"], false);
                assert_eq!(outcome.payload["transfer_outcome"], "not-requested");
                assert_eq!(outcome.payload["automatic_retry_allowed"], false);
                assert_eq!(outcome.payload["prior_import_settled"], Value::Null);
                assert!(withhold_argument_echo(&outcome.payload));
                for field in ["inspection", "replica", "recovery", "transfer_succeeded"] {
                    assert!(outcome.payload.get(field).is_none());
                }
            }
        }
    }

    fn follow_inspection_args() -> ConnectorStatePullArgs {
        ConnectorStatePullArgs {
            inspect: true,
            ..follow_args()
        }
    }

    fn follow_inspection_response(
        request: &ConnectorStateFollowInspectionRequest,
        retained: bool,
    ) -> ConnectorStateFollowInspectionResponse {
        ConnectorStateFollowInspectionResponse {
            schema_version: fcp_host::CONNECTOR_STATE_FOLLOW_INSPECTION_SCHEMA_VERSION.to_owned(),
            request: request.inspect_follow.clone(),
            status: if retained {
                ConnectorStateFollowInspectionStatus::Verified
            } else {
                ConnectorStateFollowInspectionStatus::NoRetainedRoot
            },
            root_object_id: retained.then(|| ObjectId::from_bytes([0x33; 32])),
            object_count: if retained { 2 } else { 0 },
            canonical_bytes: if retained { 800 } else { 0 },
            replica_only: true,
        }
    }

    #[test]
    fn cli_follow_inspection_discovers_retention_without_requesting_a_sync() {
        let request = prepare_follow_inspection(&follow_inspection_args()).unwrap();
        for retained in [false, true] {
            let receipt = follow_inspection_response(&request, retained);
            let host = TestHost::start_many(vec![
                Reply::Json(200, json!(receipt)),
                Reply::Json(200, json!(receipt)),
            ]);
            let directory = tempfile::tempdir().unwrap();
            let token_path = directory.path().join("private-follow-inspection-token");
            std::fs::write(&token_path, "fixture-admin-secret\n").unwrap();
            let mut arguments = follow_cli();
            arguments.extend([
                "--inspect".to_owned(),
                "--host".to_owned(),
                host.endpoint.clone(),
                "--admin-token-file".to_owned(),
                token_path.to_string_lossy().into_owned(),
            ]);
            let outcome = crate::execute(&arguments).unwrap();
            let captured = host.finish_many();
            assert_eq!(
                captured.len(),
                1,
                "inspection never starts a synchronization"
            );
            assert_eq!(captured[0].body, json!(request));
            assert_eq!(captured[0].body.as_object().unwrap().len(), 1);
            assert!(captured[0].body.get("sync").is_none());
            assert!(
                captured[0].body["inspect_follow"]["request"]
                    .get("root_object_id")
                    .is_none()
            );
            assert_eq!(
                captured[0].headers["authorization"],
                "Bearer fixture-admin-secret"
            );
            assert_eq!(captured[0].headers["x-fcp-zone"], "z:owner");
            assert_eq!(outcome.exit_code, CliExitCode::Success.into());
            let payload: Value = serde_json::from_str(&outcome.text).unwrap();
            assert_eq!(payload["mode"], "inspect-follow");
            assert_eq!(payload["read_only"], true);
            assert_eq!(payload["inspection"], json!(receipt));
            assert_eq!(
                payload["inspection_outcome"],
                if retained {
                    "verified"
                } else {
                    "no-retained-root"
                }
            );
            assert_eq!(payload["transfer_outcome"], "not-requested");
            assert_eq!(payload["prior_import_settled"], Value::Null);
            assert_eq!(payload["automatic_retry_allowed"], false);
            assert_eq!(payload["connector_activated"], false);
            assert_eq!(payload["_truth_source"], "host");
            assert!(!outcome.text.contains("fixture-admin-secret"));
            assert!(!outcome.text.contains("private-follow-inspection-token"));
        }
    }

    #[test]
    fn follow_inspection_rejects_mutating_options_before_host_access() {
        for extra in [
            vec![
                "--root",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ],
            vec!["--watch"],
            vec!["--fallback", "node-backup=grant-backup"],
            vec!["--attempt-timeout-ms", "100"],
        ] {
            let mut arguments = vec!["state-pull".to_owned()];
            arguments.extend(follow_cli().into_iter().skip(5));
            arguments.push("--inspect".to_owned());
            arguments.extend(extra.into_iter().map(str::to_owned));
            let command = <ConnectorStatePullArgs as clap::Args>::augment_args(clap::Command::new(
                "state-pull",
            ));
            assert!(command.try_get_matches_from(arguments).is_err());
        }
        for case in 0..8 {
            let mut arguments = follow_inspection_args();
            match case {
                0 => arguments.root = args().root,
                1 => arguments.watch = true,
                2 => arguments.poll_interval_ms = Some(100),
                3 => arguments.max_syncs = Some(1),
                4 => arguments
                    .fallback
                    .push("node-backup=grant-backup".to_owned()),
                5 => arguments.attempt_timeout_ms = Some(100),
                6 => arguments.grant.clear(),
                _ => arguments.max_objects = 0,
            }
            assert_eq!(
                prepare_follow_inspection(&arguments),
                Err(PullFailure::InvalidRequest)
            );
            let outcome =
                dispatch_follow_inspection(&arguments, Some("invalid-host-private-value"));
            assert_eq!(outcome.exit_code, CliExitCode::Validation);
            assert_eq!(outcome.payload["inspection_outcome"], "not-started");
            assert_eq!(outcome.payload["transfer_outcome"], "not-requested");
            assert!(!outcome.payload.to_string().contains("private"));
        }
        assert!(prepare_follow_inspection(&follow_args()).is_err());
        assert!(prepare_follow_inspection(&inspection_args()).is_err());
        assert!(prepare_follow(&follow_inspection_args()).is_err());
        assert!(prepare_request(&follow_inspection_args()).is_err());
    }

    #[test]
    fn follow_inspection_rejects_foreign_or_inconsistent_receipts_without_fallback() {
        let request = prepare_follow_inspection(&follow_inspection_args()).unwrap();
        let valid = json!(follow_inspection_response(&request, true));
        let mut invalid = Vec::new();
        for (pointer, value) in [
            ("/schema_version", json!("wrong-schema")),
            ("/request/peer_node", json!("node-other")),
            ("/request/request/grant_id", json!("other-grant")),
            ("/request/request/scope/zone_id", json!("z:private")),
            ("/request/request/limits/max_objects", json!(129)),
            ("/root_object_id", Value::Null),
            ("/status", json!("no_retained_root")),
            ("/object_count", json!(0)),
            ("/canonical_bytes", json!(65_537)),
            ("/replica_only", json!(false)),
        ] {
            let mut body = valid.clone();
            *body.pointer_mut(pointer).unwrap() = value;
            invalid.push(body);
        }
        let mut extra = valid.clone();
        extra["state_cbor"] = json!("private-payload");
        invalid.push(extra);
        invalid.push(json!(response(&prepare_request(&args()).unwrap(), true)));
        for body in invalid {
            let host = TestHost::start_many(vec![
                Reply::Json(200, body),
                Reply::Json(200, valid.clone()),
            ]);
            let client = HostAdminClient::for_invocation_inspection(&host.endpoint).unwrap();
            let error = inspect_follow_replica(
                &client,
                &request,
                "fixture-admin-secret",
                Duration::from_secs(2),
            )
            .unwrap_err();
            assert_eq!(error, PullFailure::InvalidResponse);
            let outcome = follow_inspection_failure(error, true);
            assert_eq!(outcome.payload["mode"], "inspect-follow");
            assert_eq!(outcome.payload["inspection_outcome"], "unknown");
            assert_eq!(outcome.payload["transfer_outcome"], "not-requested");
            assert!(outcome.payload.get("inspection").is_none());
            assert_eq!(host.finish_many().len(), 1);
        }
    }

    #[test]
    fn follow_inspection_transport_failures_remain_bounded_read_only_observations() {
        let request = prepare_follow_inspection(&follow_inspection_args()).unwrap();
        for (reply, expected) in [
            (Reply::Json(404, json!({})), PullFailure::Http(404)),
            (Reply::Json(403, json!({})), PullFailure::Http(403)),
            (
                Reply::Redirect("http://127.0.0.1:1".to_owned()),
                PullFailure::Http(307),
            ),
            (Reply::Oversized(true), PullFailure::ResponseTooLarge),
            (Reply::Oversized(false), PullFailure::ResponseTooLarge),
            (Reply::Stalled, PullFailure::Timeout),
        ] {
            let host = TestHost::start(reply);
            let client = HostAdminClient::for_invocation_inspection(&host.endpoint).unwrap();
            let error = inspect_follow_replica(
                &client,
                &request,
                "fixture-admin-secret",
                Duration::from_millis(100),
            )
            .unwrap_err();
            assert_eq!(error, expected);
            let outcome = follow_inspection_failure(error, true);
            assert_eq!(outcome.payload["read_only"], true);
            assert_eq!(outcome.payload["inspection_completed"], false);
            assert_eq!(outcome.payload["prior_import_settled"], Value::Null);
            assert_eq!(outcome.payload["transfer_outcome"], "not-requested");
            assert_eq!(outcome.payload["automatic_retry_allowed"], false);
            assert_eq!(host.finish().body, json!(request));
        }
    }
}
