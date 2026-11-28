//! Selected-host lifecycle administration.
//!
//! Selector resolution uses the protected, passive local inventory. A mutation
//! is sent once and acknowledged only by a matching host transition receipt.

use anyhow::Result;
use fcp_host::{
    DesiredRuntimeState, LifecycleAction, LifecycleTransitionRequest, ObservedRuntimeState,
};
use serde_json::{Value, json};

use super::{
    CliExitCode, CommandAvailability, CommandEnvelope, DispatchOutcome, HostAdminClient,
    HostConnectorAdminStatus, HostConnectorRecord, LifecycleArgs, attach_install_contract,
    connector_resolution_dispatch, missing_host_dispatch, resolve_host_config,
};

const ACTIONS: &[&str] = &[
    "enable",
    "disable",
    "restart",
    "reload",
    "promote",
    "uninstall",
];

pub(super) fn dispatch(
    args: &LifecycleArgs,
    explicit_host: Option<&str>,
) -> Result<DispatchOutcome> {
    let action = match validate_args(args) {
        Ok(action) => action,
        Err((kind, message)) => {
            return Ok(failure(
                args,
                None,
                kind,
                message,
                CliExitCode::Validation,
                false,
            ));
        }
    };

    let Some(host) = resolve_host_config(explicit_host)? else {
        return Ok(missing_host_dispatch(
            "lifecycle",
            serde_json::to_value(args)?,
            vec![
                format!("fwc lifecycle {} --host <endpoint>", args.connector),
                "Set FWC_HOST or FCP_HOST_ENDPOINT, or configure an active FCP context.".to_owned(),
            ],
        ));
    };
    let client =
        match HostAdminClient::for_lifecycle(&host.endpoint, args.admin_token_file.as_deref()) {
            Ok(client) => client,
            Err(error) => {
                return Ok(failure(
                    args,
                    Some(&host.endpoint),
                    "lifecycle-access-unavailable",
                    &error.to_string(),
                    CliExitCode::Validation,
                    false,
                ));
            }
        };

    // Older hosts must fail here. Discovery can contain remote connectors and
    // can invoke connector health handlers, so it is not a lifecycle fallback.
    let catalog = match client.lifecycle_catalog() {
        Ok(catalog) => catalog,
        Err(error) => {
            return Ok(failure(
                args,
                Some(&host.endpoint),
                "lifecycle-inventory-unavailable",
                &format!(
                    "The selected host did not provide its protected local lifecycle inventory: {error}. Use a host that supports GET /rpc/lifecycle."
                ),
                CliExitCode::Transport,
                false,
            ));
        }
    };
    let connector = match catalog.resolve_connector(&args.connector) {
        Ok(connector) => connector,
        Err(error) => {
            return Ok(connector_resolution_dispatch(
                "lifecycle",
                &args.connector,
                &error,
            ));
        }
    };
    let record = match client.lifecycle_record(connector.summary.id.as_str()) {
        Ok(record) => record,
        Err(error) => {
            return Ok(failure(
                args,
                Some(&host.endpoint),
                "lifecycle-state-unavailable",
                &format!(
                    "The selected host did not confirm this connector's durable state: {error}"
                ),
                CliExitCode::Transport,
                false,
            ));
        }
    };

    let Some(action) = action else {
        return Ok(summary(args, &host.endpoint, connector, &record));
    };

    let preview = args.preflight || args.dry_run;
    let request = LifecycleTransitionRequest {
        action,
        reason: args.reason.clone(),
        initiated_by: Some("fwc".to_owned()),
        dry_run: preview,
    };
    // There is deliberately one POST. A failed response can follow a durable
    // denial or process change, and must never trigger an automatic replay.
    let transition = match client.lifecycle_transition(connector.summary.id.as_str(), &request) {
        Ok(transition)
            if transition.journal_sequence >= record.last_journal_sequence
                && (preview || transition.journal_sequence > record.last_journal_sequence) =>
        {
            transition
        }
        Ok(_) => {
            return Ok(failure(
                args,
                Some(&host.endpoint),
                "lifecycle-receipt-invalid",
                "The host returned a lifecycle receipt older than the selected connector state. Inspect the selected host before retrying.",
                CliExitCode::Transport,
                !preview,
            ));
        }
        Err(error) => {
            return Ok(failure(
                args,
                Some(&host.endpoint),
                if preview {
                    "lifecycle-preflight-failed"
                } else {
                    "lifecycle-outcome-unconfirmed"
                },
                &format!(
                    "The selected host did not confirm the requested lifecycle action: {error}. Inspect its lifecycle state before retrying."
                ),
                CliExitCode::Transport,
                !preview,
            ));
        }
    };

    let converged =
        !preview && states_converged(transition.current_desired_state, transition.observed_state);
    let pending = !preview && !converged;
    let mode = mode(args);
    let host_action = action_label(action);
    let requested_action = args.action.as_deref().expect("validated lifecycle action");
    let mut evidence = vec![state_evidence(&host.endpoint, &record)];
    evidence.push(json!({
        "kind": if preview { "lifecycle-preflight" } else { "lifecycle-transition" },
        "connector_id": &transition.connector_id,
        "endpoint": &host.endpoint,
        "action": host_action,
        "dry_run": transition.dry_run,
        "desired_state": transition.current_desired_state,
        "observed_state": transition.observed_state,
        "journal_sequence": transition.journal_sequence,
        "can_proceed": preview,
        "converged": converged,
    }));
    let heading = if args.preflight {
        "Preflight"
    } else if args.dry_run {
        "Dry-run"
    } else {
        "Lifecycle"
    };
    let detail = if preview {
        "Host preview accepted; no lifecycle mutation was requested."
    } else if converged {
        "Host transition accepted and observed at its requested target."
    } else {
        "Host transition accepted; runtime convergence is not confirmed."
    };
    let toon = format!(
        "{heading}: {}\n  Action: {requested_action} (host: {host_action})\n  Desired: {}\n  Observed: {}\n  Journal: {}\n  {detail}",
        connector.slug,
        desired_label(transition.current_desired_state),
        observed_label(transition.observed_state),
        transition.journal_sequence,
    );
    let mut payload = json!({
        "status": if pending { "warning" } else { "ok" },
        "command": "lifecycle",
        "mode": mode,
        "connector": connector_identity(connector),
        "action": requested_action,
        "host_action": host_action,
        "accepted": true,
        "mutated": !preview,
        "converged": converged,
        "pending": pending,
        "outcome_unknown": false,
        "desired_state": transition.current_desired_state,
        "observed_state": transition.observed_state,
        "current_state": observed_label(transition.observed_state),
        "journal_sequence": transition.journal_sequence,
        "transition": &transition,
        "toon": toon,
        "next_actions": [
            format!("fwc lifecycle {} --host {}", connector.summary.id, host.endpoint),
        ],
    });
    if preview {
        payload["preflight"] = json!({
            "can_proceed": true,
            "source": "host-dry-run",
            "requires_confirmation": false,
            "execution_authorized": false,
            "caveat": "The host evaluated this preview against its current state. A later live request rechecks its runtime and custody fences.",
        });
    }
    attach_install_contract(
        &mut payload,
        "lifecycle",
        "host-admin-api",
        "node-local-root-app",
        match mode {
            "preflight" => "lifecycle-preflight",
            "dry-run" => "lifecycle-dry-run",
            _ => "lifecycle-transition",
        },
        Some(&host.endpoint),
        !preview,
        pending,
        false,
        if preview {
            "A matching host dry-run receipt confirms current preflight acceptance. It does not execute or reserve a later lifecycle transition."
        } else {
            "The selected host accepted this transition. Desired state, observed state, and convergence are reported separately; the receipt does not prove mesh-wide convergence."
        },
        evidence,
    );
    CommandEnvelope::new(CommandAvailability::LiveRuntime, "lifecycle").inject_into(&mut payload);
    Ok(DispatchOutcome {
        payload,
        exit_code: CliExitCode::Success,
    })
}

fn validate_args(
    args: &LifecycleArgs,
) -> std::result::Result<Option<LifecycleAction>, (&'static str, &'static str)> {
    if args.force {
        return Err((
            "unsupported-force",
            "--force is not supported by the host lifecycle protocol and cannot bypass checkpoint or proven-exit requirements.",
        ));
    }
    if args.preflight && args.dry_run {
        return Err((
            "conflicting-flags",
            "Choose either --preflight or --dry-run; both request a host preview.",
        ));
    }
    if args.valid_actions
        && (args.action.is_some() || args.preflight || args.dry_run || args.reason.is_some())
    {
        return Err((
            "conflicting-flags",
            "--valid-actions is a read-only advisory query and cannot be combined with an action or preview.",
        ));
    }
    let Some(action) = args.action.as_deref() else {
        if args.preflight || args.dry_run || args.reason.is_some() {
            return Err((
                "missing-action",
                "--preflight, --dry-run, and --reason require --action <action>.",
            ));
        }
        return Ok(None);
    };
    match action {
        "enable" | "start" => Ok(Some(LifecycleAction::Enable)),
        "disable" | "stop" => Ok(Some(LifecycleAction::Disable)),
        "restart" => Ok(Some(LifecycleAction::Restart)),
        "reload" => Ok(Some(LifecycleAction::Reload)),
        "promote" => Ok(Some(LifecycleAction::Promote)),
        "uninstall" => Ok(Some(LifecycleAction::Uninstall)),
        "force-stop" | "force_stop" => Err((
            "unsupported-action",
            "force-stop has no safe host lifecycle implementation. Use disable or uninstall; the host retains checkpoint and proven-exit requirements.",
        )),
        _ => Err((
            "invalid-action",
            "Unknown lifecycle action. Supported: enable, disable, restart, reload, promote, uninstall; start aliases enable and stop aliases disable.",
        )),
    }
}

fn summary(
    args: &LifecycleArgs,
    endpoint: &str,
    connector: &HostConnectorRecord,
    record: &HostConnectorAdminStatus,
) -> DispatchOutcome {
    let converged = states_converged(record.desired_state, record.observed_state);
    let mut payload = json!({
        "status": "ok",
        "command": "lifecycle",
        "mode": if args.valid_actions { "valid-actions" } else { "summary" },
        "connector": connector_identity(connector),
        "desired_state": record.desired_state,
        "observed_state": record.observed_state,
        "current_state": observed_label(record.observed_state),
        "journal_sequence": record.last_journal_sequence,
        "evaluated_at": record.evaluated_at,
        "drift": record.drift,
        "telegram_polling_restart": record.telegram_polling_restart,
        "mutated": false,
        "converged": converged,
        "valid_actions": ACTIONS,
        "valid_actions_authoritative": false,
        "action_aliases": { "start": "enable", "stop": "disable" },
        "action_guidance": "Supported host verbs are advisory. Use --action <action> --preflight for the host's authoritative current-state check.",
        "toon": format!(
            "Lifecycle: {}\n  Desired: {}\n  Observed: {}\n  Journal: {}\n  Supported actions (advisory): {}\n  Use --action <action> --preflight to check current host policy.",
            connector.slug,
            desired_label(record.desired_state),
            observed_label(record.observed_state),
            record.last_journal_sequence,
            ACTIONS.join(", "),
        ),
        "next_actions": ACTIONS.iter().map(|action| {
            format!("fwc lifecycle {} --action {} --preflight --host {}", connector.summary.id, action, endpoint)
        }).collect::<Vec<_>>(),
    });
    attach_install_contract(
        &mut payload,
        "lifecycle",
        "host-admin-api",
        "node-local-root-app",
        if args.valid_actions {
            "lifecycle-valid-actions"
        } else {
            "lifecycle-summary"
        },
        Some(endpoint),
        false,
        false,
        false,
        "Desired and observed state come from the selected host's durable local record. Supported action names are advisory and do not grant execution or prove future preflight acceptance.",
        vec![state_evidence(endpoint, record)],
    );
    CommandEnvelope::new(CommandAvailability::LiveRuntime, "lifecycle").inject_into(&mut payload);
    DispatchOutcome {
        payload,
        exit_code: CliExitCode::Success,
    }
}

fn failure(
    args: &LifecycleArgs,
    endpoint: Option<&str>,
    kind: &str,
    message: &str,
    exit_code: CliExitCode,
    outcome_unknown: bool,
) -> DispatchOutcome {
    let next_actions = endpoint.map_or_else(
        || {
            vec![format!(
                "fwc lifecycle {} --host <endpoint>",
                args.connector
            )]
        },
        |endpoint| {
            vec![format!(
                "fwc lifecycle {} --host {}",
                args.connector, endpoint
            )]
        },
    );
    let mut payload = json!({
        "status": "error",
        "command": "lifecycle",
        "mode": mode(args),
        "action": args.action,
        "endpoint": endpoint,
        "accepted": if outcome_unknown { Value::Null } else { json!(false) },
        "mutated": if outcome_unknown { Value::Null } else { json!(false) },
        "converged": false,
        "outcome_unknown": outcome_unknown,
        "automatic_retry": false,
        "error": {
            "type": kind,
            "message": message,
            "recoverable": true,
        },
        "next_actions": next_actions,
    });
    if args.preflight || args.dry_run {
        payload["preflight"] = json!({
            "can_proceed": false,
            "execution_authorized": false,
        });
    }
    CommandEnvelope::new(CommandAvailability::LiveRuntime, "lifecycle").inject_into(&mut payload);
    DispatchOutcome { payload, exit_code }
}

fn connector_identity(connector: &HostConnectorRecord) -> Value {
    json!({
        "slug": connector.slug,
        "canonical_id": connector.summary.id,
    })
}

fn state_evidence(endpoint: &str, record: &HostConnectorAdminStatus) -> Value {
    json!({
        "kind": "lifecycle-state",
        "connector_id": record.connector_id,
        "endpoint": endpoint,
        "desired_state": record.desired_state,
        "observed_state": record.observed_state,
        "journal_sequence": record.last_journal_sequence,
    })
}

const fn mode(args: &LifecycleArgs) -> &'static str {
    if args.preflight {
        "preflight"
    } else if args.dry_run {
        "dry-run"
    } else if args.valid_actions {
        "valid-actions"
    } else if args.action.is_some() {
        "transition"
    } else {
        "summary"
    }
}

const fn states_converged(desired: DesiredRuntimeState, observed: ObservedRuntimeState) -> bool {
    matches!(
        (desired, observed),
        (DesiredRuntimeState::Enabled, ObservedRuntimeState::Running)
            | (DesiredRuntimeState::Disabled, ObservedRuntimeState::Stopped)
            | (
                DesiredRuntimeState::Uninstalled,
                ObservedRuntimeState::Missing
            )
    )
}

const fn action_label(action: LifecycleAction) -> &'static str {
    match action {
        LifecycleAction::Enable => "enable",
        LifecycleAction::Disable => "disable",
        LifecycleAction::Restart => "restart",
        LifecycleAction::Reload => "reload",
        LifecycleAction::Promote => "promote",
        LifecycleAction::Uninstall => "uninstall",
    }
}

const fn desired_label(state: DesiredRuntimeState) -> &'static str {
    match state {
        DesiredRuntimeState::Unspecified => "unspecified",
        DesiredRuntimeState::Enabled => "enabled",
        DesiredRuntimeState::Disabled => "disabled",
        DesiredRuntimeState::Uninstalled => "uninstalled",
    }
}

const fn observed_label(state: ObservedRuntimeState) -> &'static str {
    match state {
        ObservedRuntimeState::Unknown => "unknown",
        ObservedRuntimeState::Starting => "starting",
        ObservedRuntimeState::Running => "running",
        ObservedRuntimeState::Degraded => "degraded",
        ObservedRuntimeState::Stopped => "stopped",
        ObservedRuntimeState::Missing => "missing",
    }
}

#[cfg(test)]
mod tests;
