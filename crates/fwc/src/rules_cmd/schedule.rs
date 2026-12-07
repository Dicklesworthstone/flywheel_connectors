//! Bounded, durable consumers of a Cron schedule's due occurrences.
//!
//! Cron supplies the calendar and its exact definition under independent read
//! authority. Registered rules supply the actions and their normal host grants.
//! A source cursor and replay-retention release share one synced journal record;
//! losing a response or stopping between actions cannot silently skip a due run.

use chrono::{Datelike, Timelike};

use super::*;

pub(crate) const EVENT_TOPIC: &str = "cron.schedule.due";
const MAX_SCHEDULE_BYTES: usize = 256 * 1024;

#[derive(Args, Clone, Debug)]
pub(crate) struct RulesScheduleOptions {
    /// Exact Cron connector identity admitted by this host; never a fuzzy selector.
    #[arg(long, default_value = "fcp.cron")]
    pub(crate) connector: String,
    #[arg(long)]
    pub(crate) source_zone: String,
    /// Exact immutable schedule ID, not its display name.
    #[arg(long)]
    pub(crate) schedule_id: String,
    /// Stable consumer name in this rules file. Reuse it on every restart.
    #[arg(long)]
    pub(crate) consumer: String,
    /// Read capability for cron.schedules.occurrences, independent of action authority.
    #[arg(long, value_name = "PATH")]
    pub(crate) source_capability_token_file: PathBuf,
    #[arg(long, value_name = "PATH")]
    pub(crate) source_holder_key_file: Option<PathBuf>,
    /// Cron's singleton fence; never inherits an action connector's lease.
    #[arg(long)]
    pub(crate) source_lease_seq: Option<u64>,
    #[arg(long)]
    pub(crate) rule: Option<String>,
    /// Exclusive initial UTC anchor: RFC 3339 or 'now'. Required only for a new consumer.
    #[arg(long, value_name = "TIMESTAMP")]
    pub(crate) after: Option<String>,
    /// Maximum due occurrences in one batch, processed oldest first.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..=64))]
    pub(crate) max_events: u32,
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=60))]
    pub(crate) source_timeout_seconds: u64,
    #[command(flatten)]
    pub(crate) execution: RulesExecutionOptions,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScheduleSourceScope {
    pub(crate) host: String,
    pub(crate) connector: String,
    pub(crate) zone: String,
    pub(crate) schedule_id: String,
}

impl ScheduleSourceScope {
    fn validate(&self) -> Result<()> {
        let connector = self.connector.parse::<fcp_core::ConnectorId>()?;
        let zone = self.zone.parse::<fcp_core::ZoneId>()?;
        ensure!(
            !self.host.trim().is_empty()
                && self.host.len() <= 4096
                && !self.host.chars().any(char::is_control)
                && connector.as_str() == self.connector
                && (self.connector == "fcp.cron" || self.connector.starts_with("fcp.cron:"))
                && zone.as_str() == self.zone
                && valid_request_id(&self.schedule_id),
            "invalid canonical Cron source scope"
        );
        Ok(())
    }
}

/// Exact typed definition returned atomically with the occurrence page. It is
/// transient: only its canonical digest enters the consumer journal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScheduleDefinition {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) expression: String,
    pub(crate) target_operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) payload: Option<Value>,
    pub(crate) enabled: bool,
    // Omit the original version to preserve existing pinned consumer digests.
    #[serde(default, skip_serializing_if = "zero_revision")]
    pub(crate) revision: u64,
    pub(crate) created_at: String,
}

fn zero_revision(revision: &u64) -> bool {
    *revision == 0
}

impl ScheduleDefinition {
    fn digest(&self, source: &ScheduleSourceScope) -> Result<String> {
        ensure!(
            self.id == source.schedule_id
                && !self.name.is_empty()
                && !self.expression.trim().is_empty()
                && self.expression.len() <= 4096
                && !self.target_operation.trim().is_empty()
                && self.target_operation.len() <= 4096
                && self.payload.as_ref().is_none_or(Value::is_object)
                && serde_json::to_vec(self)?.len() <= MAX_SCHEDULE_BYTES,
            "invalid or oversized Cron schedule definition"
        );
        parse_timestamp(&self.created_at)?;
        let mut hasher =
            blake3::Hasher::new_derive_key("flywheel_connectors.reactive_rules.cron_definition.v1");
        hasher.update(&fcp_crypto::canonicalize::to_deterministic_cbor(self)?);
        Ok(hasher.finalize().to_hex().to_string())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SchedulePage {
    pub(crate) schedule: ScheduleDefinition,
    pub(crate) occurrences: Vec<DateTime<Utc>>,
}

/// The bridge supplies separately authorized, bounded reads. `limit` includes
/// one lookahead occurrence; the engine owns the durable consumer position.
pub(crate) trait RuleScheduleSource {
    fn scope(&self) -> &ScheduleSourceScope;
    fn poll(
        &mut self,
        after: DateTime<Utc>,
        through: DateTime<Utc>,
        limit: u32,
    ) -> Result<SchedulePage>;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScheduleCursorState {
    consumer: String,
    source: ScheduleSourceScope,
    definition_digest: String,
    rule_keys: BTreeSet<String>,
    after: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScheduleCompletion {
    rule_key: String,
    scheduled_at: DateTime<Utc>,
}

impl ScheduleCursorState {
    pub(super) fn validate(&self, key: &str) -> Result<()> {
        self.source.validate()?;
        validate_time(self.after)?;
        ensure!(
            valid_request_id(&self.consumer)
                && key == source_identity(&self.consumer)
                && valid_digest(&self.definition_digest)
                && !self.rule_keys.is_empty()
                && self.rule_keys.len() <= MAX_RULES
                && self.rule_keys.iter().all(|key| valid_digest(key)),
            "invalid persisted Cron consumer"
        );
        Ok(())
    }

    fn same_binding(&self, other: &Self) -> bool {
        self.consumer == other.consumer
            && self.source == other.source
            && self.definition_digest == other.definition_digest
            && self.rule_keys == other.rule_keys
    }
}

fn source_identity(consumer: &str) -> String {
    // A name belongs to one consumer in this rules file. Changing the source
    // host, zone or schedule must conflict, not silently create fresh progress.
    let mut hasher =
        blake3::Hasher::new_derive_key("flywheel_connectors.reactive_rules.cron_consumer.v1");
    hasher.update(consumer.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn validate_time(time: DateTime<Utc>) -> Result<()> {
    ensure!(
        (0..=9999).contains(&time.year()),
        "Cron timestamps must use years 0000 through 9999"
    );
    Ok(())
}

fn parse_timestamp(raw: &str) -> Result<DateTime<Utc>> {
    let time = DateTime::parse_from_rfc3339(raw)
        .map_err(|_| anyhow::anyhow!("Cron time must be an RFC 3339 timestamp"))?
        .with_timezone(&Utc);
    validate_time(time)?;
    Ok(time)
}

pub(super) fn validate_cursor_entry(
    state: &RunState,
    key: &str,
    checkpoint: &ScheduleCursorState,
    previous_after: Option<DateTime<Utc>>,
    completed: &[ScheduleCompletion],
) -> Result<()> {
    checkpoint.validate(key)?;
    ensure!(
        completed.len() <= MAX_EVALUATIONS,
        "Cron cursor completion list exceeds its bound"
    );
    if let Some(previous) = state.scheduled_sources.get(key) {
        ensure!(
            previous.same_binding(checkpoint)
                && previous_after == Some(previous.after)
                && checkpoint.after >= previous.after,
            "Cron cursor update changed its binding or moved backwards"
        );
    } else {
        ensure!(
            state.scheduled_sources.len() < MAX_POLL_SOURCES
                && previous_after.is_none()
                && completed.is_empty(),
            "new Cron consumer requires its initial durable position before effects"
        );
    }
    let keys = completion_keys(key, checkpoint, completed)?;
    let unique: BTreeSet<_> = keys.iter().collect();
    ensure!(
        completed.len() <= MAX_EVALUATIONS
            && unique.len() == completed.len()
            && checkpoint
                .rule_keys
                .iter()
                .all(|key| state.rules.contains_key(key))
            && completed.iter().zip(&keys).all(|(completion, key)| {
                completion.scheduled_at.second() == 0
                    && completion.scheduled_at.nanosecond() == 0
                    && previous_after.is_some_and(|after| completion.scheduled_at > after)
                    && completion.scheduled_at <= checkpoint.after
                    && checkpoint.rule_keys.contains(&completion.rule_key)
                    && state.attempts.get(key).is_some_and(|attempt| {
                        attempt.status == AttemptStatus::Completed
                            && attempt.rule_key == completion.rule_key
                    })
            }),
        "Cron cursor may release only its settled action records"
    );
    Ok(())
}

pub(super) fn completion_keys(
    source_key: &str,
    checkpoint: &ScheduleCursorState,
    completed: &[ScheduleCompletion],
) -> Result<Vec<String>> {
    completed
        .iter()
        .map(|completion| {
            let event = IncomingEvent {
                connector: checkpoint.source.connector.clone(),
                event_type: EVENT_TOPIC.into(),
                event_id: Some(occurrence_identity(
                    source_key,
                    &checkpoint.source,
                    &checkpoint.definition_digest,
                    completion.scheduled_at,
                )?),
                data: BTreeMap::new(),
                payload: None,
                received_at: completion.scheduled_at,
            };
            Ok(attempt_identity(&completion.rule_key, &event))
        })
        .collect()
}

fn occurrence_identity(
    source_key: &str,
    source: &ScheduleSourceScope,
    definition_digest: &str,
    time: DateTime<Utc>,
) -> Result<String> {
    let mut hasher =
        blake3::Hasher::new_derive_key("flywheel_connectors.reactive_rules.cron_occurrence.v1");
    // Consumer names are file-local. Include the full source and pinned
    // definition so equal names in independent rule files cannot collapse
    // different schedules into the same host invocation identity.
    hasher.update(&serde_json::to_vec(&(
        source_key,
        source,
        definition_digest,
        time.timestamp(),
    ))?);
    Ok(format!("cron-due:{}", hasher.finalize().to_hex()))
}

pub(crate) fn run<E: RuleExecutor, S: RuleScheduleSource>(
    args: &RulesArgs,
    executor: &mut E,
    source: &mut S,
) -> Result<RulesOutput> {
    run_at(args, executor, source, Utc::now())
}

/// One frozen UTC cutoff makes clock behavior and catch-up deterministic. The
/// host bridge separately bounds all I/O by the original monotonic deadline.
fn run_at<E: RuleExecutor, S: RuleScheduleSource>(
    args: &RulesArgs,
    executor: &mut E,
    source: &mut S,
    through: DateTime<Utc>,
) -> Result<RulesOutput> {
    let options = args.schedule_options().context("expected rules schedule")?;
    ensure!(
        (1..=64).contains(&options.max_events)
            && (1..=60).contains(&options.source_timeout_seconds)
            && valid_request_id(&options.consumer),
        "invalid Cron consumer or scheduling bounds"
    );
    validate_time(through)?;
    let source_scope = source.scope().clone();
    source_scope.validate()?;
    ensure!(
        source_scope.connector == options.connector
            && source_scope.zone == options.source_zone
            && source_scope.schedule_id == options.schedule_id,
        "Cron source scope changed during preparation"
    );
    let store = args
        .rules_file
        .as_ref()
        .map_or_else(RuleSetStore::default_path, RuleSetStore::new);
    let path = canonical_rules_path(store.path(), false)?;
    let _lock = lock_rules(&path)?;
    let mut rules = selected_rules(&path, options.rule.as_deref())?;
    rules.rules.retain(|rule| {
        rule.enabled
            && rule.trigger.connector == options.connector
            && rule.trigger.event_type == EVENT_TOPIC
    });
    ensure!(
        !rules.is_empty(),
        "no enabled rule matches this exact Cron source and topic"
    );
    let state_path = companion_path(&path, ".state.jsonl");
    let (mut state, sequence) = load_run_state(&state_path)?;
    let source_key = source_identity(&options.consumer);
    let retained = state.scheduled_sources.get(&source_key).cloned();
    let after = if let Some(retained) = &retained {
        ensure!(
            options.after.is_none(),
            "--after is only valid for a new Cron consumer"
        );
        ensure!(
            retained.source == source_scope,
            "Cron consumer source changed; use a new consumer name"
        );
        retained.after
    } else {
        ensure!(
            state.scheduled_sources.len() < MAX_POLL_SOURCES,
            "Cron consumer capacity reached"
        );
        let raw = options
            .after
            .as_deref()
            .context("a new Cron consumer requires an explicit --after timestamp or now")?;
        if raw == "now" {
            through
        } else {
            parse_timestamp(raw)?
        }
    };
    ensure!(
        after <= through,
        "Cron cutoff precedes the retained position; keep the consumer and wait for the clock to recover"
    );
    let scopes = executor.prepare(&rules.rules)?;
    ensure!(
        scopes.len() == rules.len(),
        "host preparation returned incomplete scheduled rule scopes"
    );
    let mut identities = BTreeMap::new();
    for rule in &rules.rules {
        let scope = scopes
            .get(&rule.name)
            .context("missing prepared scheduled rule scope")?;
        validate_scope(scope)?;
        ensure!(
            scope.host == source_scope.host && scope.zone == source_scope.zone,
            "scheduled actions must use the source host and zone"
        );
        identities.insert(rule.name.clone(), rule_identity(rule, scope)?);
    }
    let rule_keys = identities.values().cloned().collect::<BTreeSet<_>>();
    if let Some(retained) = &retained {
        ensure!(
            retained.rule_keys == rule_keys,
            "Cron consumer rule selection or execution scope changed; use a new consumer name"
        );
    }
    let page = source.poll(after, through, options.max_events + 1)?;
    ensure!(
        source.scope() == &source_scope,
        "Cron source scope changed during polling"
    );
    let digest = page.schedule.digest(&source_scope)?;
    if let Some(retained) = &retained {
        ensure!(
            retained.definition_digest == digest,
            "Cron schedule definition changed; use a new consumer name"
        );
    }
    let mut previous = after;
    ensure!(
        page.occurrences.len() <= options.max_events as usize + 1
            && (page.schedule.enabled || page.occurrences.is_empty()),
        "invalid Cron occurrence page bounds"
    );
    for time in &page.occurrences {
        ensure!(
            *time > previous && *time <= through && time.second() == 0 && time.nanosecond() == 0,
            "Cron occurrences must be increasing UTC minutes within the requested window"
        );
        previous = *time;
    }
    let has_more = page.occurrences.len() > options.max_events as usize;
    let times = &page.occurrences[..page.occurrences.len().min(options.max_events as usize)];
    let (events, provenance) =
        due_events(&source_scope, &source_key, &digest, &page.schedule, times)?;
    // Render the complete page before creating a cursor or admitting any effect.
    let batch = prepare_batch(&rules, &events)?;
    state.prepare(&rules.rules, &identities, through)?;
    let mut journal = RunJournal::open(&state_path, state, sequence)?;
    execute_page(
        options,
        &rules,
        &identities,
        &source_key,
        ScheduleCursorState {
            consumer: options.consumer.clone(),
            source: source_scope,
            definition_digest: digest,
            rule_keys,
            after,
        },
        through,
        has_more,
        page.schedule.enabled,
        &events,
        &provenance,
        &batch,
        executor,
        &mut journal,
    )
}

fn due_events(
    source: &ScheduleSourceScope,
    source_key: &str,
    definition_digest: &str,
    schedule: &ScheduleDefinition,
    times: &[DateTime<Utc>],
) -> Result<(Vec<IncomingEvent>, Vec<Provenance>)> {
    let zone = source.zone.parse::<fcp_core::ZoneId>()?;
    let mut events = Vec::with_capacity(times.len());
    let mut provenance = Vec::with_capacity(times.len());
    let mut bytes = 0usize;
    for time in times {
        let event_id = occurrence_identity(source_key, source, definition_digest, *time)?;
        let payload =
            json!({"schedule_id": schedule.id, "scheduled_at": time, "schedule": schedule});
        let mut data = BTreeMap::new();
        for (name, value) in payload
            .as_object()
            .context("invalid scheduled event payload")?
        {
            flatten_stream_field(name, value, 0, &mut data)?;
        }
        let event = IncomingEvent {
            connector: source.connector.clone(),
            event_type: EVENT_TOPIC.into(),
            event_id: Some(event_id.clone()),
            data,
            payload: Some(payload),
            // Stable even when a delayed consumer observes the same occurrence again.
            received_at: *time,
        };
        validate_event(&event)?;
        let event_bytes = serde_json::to_vec(&event)?.len();
        ensure!(
            event_bytes <= MAX_EVENT_BYTES,
            "scheduled event exceeds its byte limit"
        );
        bytes = bytes.saturating_add(event_bytes);
        ensure!(
            bytes as u64 <= MAX_EVENTS_BYTES,
            "scheduled event batch exceeds its byte limit"
        );
        provenance.push(Provenance::tainted(zone.clone()).with_step(ProvenanceStep {
            timestamp_ms: u64::try_from(time.timestamp_millis()).unwrap_or(0),
            zone: zone.clone(),
            actor: source.connector.clone(),
            action: EVENT_TOPIC.into(),
            resource: event_id,
        }));
        events.push(event);
    }
    Ok((events, provenance))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn execute_page<E: RuleExecutor, W: JournalWriter>(
    options: &RulesScheduleOptions,
    rules: &RuleSet,
    identities: &BTreeMap<String, String>,
    source_key: &str,
    checkpoint: ScheduleCursorState,
    through: DateTime<Utc>,
    has_more: bool,
    enabled: bool,
    events: &[IncomingEvent],
    provenance: &[Provenance],
    batch: &[PlannedEvaluation],
    executor: &mut E,
    journal: &mut RunJournal<W>,
) -> Result<RulesOutput> {
    let initial = !journal.state.scheduled_sources.contains_key(source_key);
    if initial {
        journal.append(JournalEntry::ScheduleCursor {
            key: source_key.into(),
            checkpoint: checkpoint.clone(),
            previous_after: None,
            completed: Vec::new(),
            committed_at: Utc::now(),
        })?;
    }
    let keys = batch
        .iter()
        .map(|item| {
            attempt_identity(
                &identities[&rules.rules[item.rule].name],
                &events[item.event],
            )
        })
        .collect::<BTreeSet<_>>();
    let pending = keys
        .iter()
        .filter(|key| {
            journal
                .state
                .attempts
                .get(*key)
                .is_some_and(|attempt| attempt.retain_until < DateTime::<Utc>::MAX_UTC)
        })
        .cloned()
        .collect::<Vec<_>>();
    if !pending.is_empty() {
        journal.append(JournalEntry::SourcePending { keys: pending })?;
    }
    let mut result = execute_due_batch(
        rules, events, batch, identities, executor, journal, provenance,
    );
    let settled = settled_event_prefix(&result.payload, rules.len(), events.len());
    let complete = enabled && settled == events.len() && !result.rejected;
    let next = if has_more {
        events
            .last()
            .context("Cron continuation requires a due occurrence")?
            .received_at
    } else {
        through
    };
    let mut cursor_committed = false;
    if complete {
        let completed = batch
            .iter()
            .filter_map(|item| {
                let rule_key = &identities[&rules.rules[item.rule].name];
                let event = &events[item.event];
                let key = attempt_identity(rule_key, event);
                journal
                    .state
                    .attempts
                    .get(&key)
                    .is_some_and(|attempt| attempt.status == AttemptStatus::Completed)
                    .then(|| ScheduleCompletion {
                        rule_key: rule_key.clone(),
                        scheduled_at: event.received_at,
                    })
            })
            .collect::<Vec<_>>();
        cursor_committed = if next == checkpoint.after && completed.is_empty() {
            true
        } else {
            journal
                .append(JournalEntry::ScheduleCursor {
                    key: source_key.into(),
                    checkpoint: ScheduleCursorState {
                        after: next,
                        ..checkpoint.clone()
                    },
                    previous_after: Some(checkpoint.after),
                    completed,
                    committed_at: Utc::now(),
                })
                .is_ok()
        };
    }
    let cursor_commit_unknown = complete && !cursor_committed && journal.poisoned;
    result.payload["subcommand"] = json!("schedule");
    result.payload["data"]["source"] = json!({
        "kind": "cron_schedule", "host": checkpoint.source.host,
        "connector": checkpoint.source.connector, "zone": checkpoint.source.zone,
        "schedule_id": checkpoint.source.schedule_id, "consumer": options.consumer,
        "topic": EVENT_TOPIC, "schedule_definition_digest": checkpoint.definition_digest,
        "enabled": enabled, "through": through, "has_more": has_more,
        "checkpoint_initialized": initial, "cursor_committed": cursor_committed,
        "cursor_advanced": cursor_committed && next != checkpoint.after,
        "cursor_commit_unknown": cursor_commit_unknown,
        "committed_after": if cursor_commit_unknown {None} else if cursor_committed {Some(next)} else {Some(checkpoint.after)},
        "committed_events": if cursor_committed {events.len()} else {0},
        "uncommitted_events": if cursor_committed {0} else {events.len()},
        "settled_prefix_events": settled,
    });
    result.rejected |= !complete || !cursor_committed;
    if result.rejected {
        result.payload["status"] = json!("error");
    }
    Ok(result)
}

/// An unsettled earlier occurrence blocks later occurrences, including on
/// restart when its pending/unknown attempt is encountered as a duplicate.
/// Every action still uses the existing admission, journal and reconciliation.
#[allow(clippy::too_many_arguments)]
fn execute_due_batch<E: RuleExecutor, W: JournalWriter>(
    rules: &RuleSet,
    events: &[IncomingEvent],
    batch: &[PlannedEvaluation],
    identities: &BTreeMap<String, String>,
    executor: &mut E,
    journal: &mut RunJournal<W>,
    provenance: &[Provenance],
) -> RulesOutput {
    let mut results = Vec::with_capacity(batch.len());
    let mut attempted = 0u64;
    let mut executed = 0u64;
    let mut stop_reason = None;
    for evaluation in batch {
        let mut one = execute_batch(
            rules,
            events,
            std::slice::from_ref(evaluation),
            identities,
            executor,
            journal,
            Some(provenance),
            None,
        );
        let data = &mut one.payload["data"];
        attempted += data["attempted"].as_u64().unwrap_or(0);
        executed += data["executed"].as_u64().unwrap_or(0);
        let rows = data["results"].take();
        let settled = !one.rejected
            && rows.as_array().is_some_and(|rows| {
                rows.len() == 1 && settled_evaluation(&rows[0], evaluation.event + 1)
            });
        if let Value::Array(rows) = rows {
            results.extend(rows);
        }
        if !settled {
            stop_reason = Some(
                data["stop_reason"]
                    .as_str()
                    .unwrap_or("scheduled_occurrence_unsettled")
                    .to_owned(),
            );
            break;
        }
    }
    let rejected = stop_reason.is_some();
    let mut result = output(
        "schedule",
        json!({
            "dry_run": false, "events": events.len(), "evaluations": batch.len(),
            "processed": results.len(), "attempted": attempted, "executed": executed,
            "results": results, "stopped": rejected, "stop_reason": stop_reason,
            "completed_minimum_retention_seconds": 86400,
            "uncertain_attempt_retention": "until_explicit_reconciliation",
        }),
    );
    result.rejected = rejected;
    if rejected {
        result.payload["status"] = json!("error");
    }
    result
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use clap::Parser;

    use super::*;
    use crate::reactive_rules::{EventTrigger, RuleAction, RuleThrottle};

    #[derive(Parser)]
    struct ScheduleCli {
        #[command(flatten)]
        rules: RulesArgs,
    }

    fn anchor() -> DateTime<Utc> {
        Utc::now()
            .with_second(0)
            .unwrap()
            .with_nanosecond(0)
            .unwrap()
            - Duration::minutes(5)
    }

    fn action_scope() -> ExecutionScope {
        ExecutionScope {
            host: "http://127.0.0.1:8787".into(),
            zone: "z:work".into(),
            principal: Some("private-principal".into()),
            connector: "fcp.github:utility:1.0.0".into(),
            operation: "github.search_issues".into(),
        }
    }

    fn rule() -> Rule {
        Rule::new(
            "search",
            EventTrigger::new("fcp.cron", EVENT_TOPIC),
            RuleAction::new("github", "github.search_issues")
                .with_input("query", "{{event.payload/schedule/payload/query | value}}")
                .with_input("at", "{{event.data.scheduled_at}}"),
        )
        .with_throttle(RuleThrottle::new(100, "1h"))
    }

    struct Source {
        scope: ScheduleSourceScope,
        definition: ScheduleDefinition,
        times: Vec<DateTime<Utc>>,
        override_times: Option<Vec<DateTime<Utc>>>,
        requests: Vec<(DateTime<Utc>, DateTime<Utc>, u32)>,
        change_scope: bool,
    }

    impl RuleScheduleSource for Source {
        fn scope(&self) -> &ScheduleSourceScope {
            &self.scope
        }

        fn poll(
            &mut self,
            after: DateTime<Utc>,
            through: DateTime<Utc>,
            limit: u32,
        ) -> Result<SchedulePage> {
            self.requests.push((after, through, limit));
            let occurrences = self.override_times.clone().unwrap_or_else(|| {
                if self.definition.enabled {
                    self.times
                        .iter()
                        .copied()
                        .filter(|time| *time > after && *time <= through)
                        .take(limit as usize)
                        .collect()
                } else {
                    Vec::new()
                }
            });
            if self.change_scope {
                self.scope.schedule_id = "changed-during-poll".into();
            }
            Ok(SchedulePage {
                schedule: self.definition.clone(),
                occurrences,
            })
        }
    }

    #[derive(Clone, Copy)]
    enum Reply {
        Success,
        Failed,
        Unknown,
        Crash,
    }

    struct Executor {
        state_path: PathBuf,
        scope: ExecutionScope,
        calls: Vec<(String, BTreeMap<String, Value>)>,
        replies: VecDeque<Reply>,
    }

    impl Executor {
        fn new(state_path: PathBuf) -> Self {
            Self {
                state_path,
                scope: action_scope(),
                calls: Vec::new(),
                replies: VecDeque::new(),
            }
        }
    }

    impl RuleExecutor for Executor {
        fn prepare(&mut self, rules: &[Rule]) -> Result<BTreeMap<String, ExecutionScope>> {
            Ok(rules
                .iter()
                .map(|rule| (rule.name.clone(), self.scope.clone()))
                .collect())
        }

        fn invoke(
            &mut self,
            _rule: &Rule,
            inputs: &BTreeMap<String, Value>,
            key: &str,
            provenance: Option<&Provenance>,
            admit: &mut dyn FnMut(&str, &str) -> Result<()>,
        ) -> Result<InvocationResult> {
            let request_id = format!("req_{}", key.strip_prefix("fwc-rule:").unwrap());
            admit(&request_id, key)?;
            // This is the actual recovery reader at the effect boundary: both
            // the source pin and the pending action must already be on disk.
            let (state, _) = load_run_state(&self.state_path)?;
            assert_eq!(state.scheduled_sources.len(), 1);
            let attempt = &state.attempts[key.strip_prefix("fwc-rule:").unwrap()];
            assert_eq!(attempt.status, AttemptStatus::Pending);
            assert_eq!(attempt.retain_until, DateTime::<Utc>::MAX_UTC);
            assert_eq!(attempt.request_id, request_id);
            assert!(provenance.is_some());
            self.calls.push((request_id.clone(), inputs.clone()));
            let reply = self.replies.pop_front().unwrap_or(Reply::Success);
            if matches!(reply, Reply::Crash) {
                panic!("injected interruption after durable admission");
            }
            let success = matches!(reply, Reply::Success);
            let mut payload = json!({"phase":"execution", "status":if success {"ok"} else {"error"},
                "response":{"id":request_id,"status":if success {"ok"} else {"error"},
                    "result":{"private":"private-provider-output"}}});
            if matches!(reply, Reply::Unknown) {
                payload["outcome"] = json!("outcome_unknown");
            }
            Ok(InvocationResult { payload, success })
        }
    }

    fn fixture(
        after: DateTime<Utc>,
        max_events: u32,
    ) -> (tempfile::TempDir, RulesArgs, Source, Executor) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.toml");
        save_rules(
            &path,
            &RuleSet {
                rules: vec![rule()],
            },
        )
        .unwrap();
        let args = ScheduleCli::try_parse_from([
            "rules",
            "--rules-file",
            path.to_str().unwrap(),
            "schedule",
            "--source-zone",
            "z:work",
            "--schedule-id",
            "sched_test",
            "--consumer",
            "nightly",
            "--after",
            &after.to_rfc3339(),
            "--source-capability-token-file",
            "cron-read.cbor",
            "--source-lease-seq",
            "7",
            "--max-events",
            &max_events.to_string(),
            "--rule",
            "search",
            "--rule-capability-token-file",
            "search=action.cbor",
        ])
        .unwrap()
        .rules;
        let source = Source {
            scope: ScheduleSourceScope {
                host: action_scope().host,
                connector: "fcp.cron".into(),
                zone: "z:work".into(),
                schedule_id: "sched_test".into(),
            },
            definition: ScheduleDefinition {
                id: "sched_test".into(),
                name: "private-schedule-name".into(),
                expression: "* * * * *".into(),
                target_operation: "private.target_hint".into(),
                payload: Some(json!({"query":"private-scheduled-input"})),
                enabled: true,
                revision: 0,
                created_at: (after - Duration::days(1)).to_rfc3339(),
            },
            times: (1..=5).map(|n| after + Duration::minutes(n)).collect(),
            override_times: None,
            requests: Vec::new(),
            change_scope: false,
        };
        let executor = Executor::new(companion_path(&path, ".state.jsonl"));
        (dir, args, source, executor)
    }

    fn options(args: &mut RulesArgs) -> &mut RulesScheduleOptions {
        let RulesCommand::Schedule(options) = &mut args.command else {
            panic!("expected schedule")
        };
        options
    }

    fn position(executor: &Executor) -> DateTime<Utc> {
        load_run_state(&executor.state_path)
            .unwrap()
            .0
            .scheduled_sources
            .values()
            .next()
            .unwrap()
            .after
    }

    #[test]
    fn schedule_bootstrap_requires_an_anchor_and_now_persists_an_empty_frontier() {
        let after = anchor();
        let (_dir, mut args, mut source, mut executor) = fixture(after, 2);
        options(&mut args).after = None;
        assert!(run_at(&args, &mut executor, &mut source, after).is_err());
        assert!(source.requests.is_empty());
        assert!(!executor.state_path.exists());
        options(&mut args).after = Some("now".into());
        let first = run_at(&args, &mut executor, &mut source, after).unwrap();
        assert!(!first.rejected);
        assert_eq!(first.payload["data"]["events"], 0);
        assert_eq!(position(&executor), after);
        let before = fs::read(&executor.state_path).unwrap();
        assert!(
            run_at(&args, &mut executor, &mut source, after).is_err(),
            "bootstrap cannot reset a retained cursor"
        );
        assert_eq!(fs::read(&executor.state_path).unwrap(), before);
        options(&mut args).after = None;
        let resumed = run_at(&args, &mut executor, &mut source, after).unwrap();
        assert!(!resumed.rejected);
        assert!(executor.calls.is_empty());
        assert_eq!(position(&executor), after);
    }

    #[test]
    fn schedule_backlog_is_bounded_and_restart_never_replays_committed_occurrences() {
        let after = anchor();
        let through = after + Duration::minutes(5);
        let (_dir, mut args, mut source, mut executor) = fixture(after, 2);
        for (index, expected, count) in [(0, 2, 2), (1, 4, 2), (2, 5, 1)] {
            if index > 0 {
                options(&mut args).after = None;
            }
            let result = run_at(&args, &mut executor, &mut source, through).unwrap();
            assert!(!result.rejected);
            assert_eq!(result.payload["data"]["attempted"], count);
            assert_eq!(result.payload["data"]["source"]["has_more"], expected < 5);
            assert_eq!(position(&executor), after + Duration::minutes(expected));
        }
        assert_eq!(executor.calls.len(), 5);
        assert_eq!(
            source
                .requests
                .iter()
                .map(|(_, _, limit)| *limit)
                .collect::<Vec<_>>(),
            vec![3, 3, 3]
        );
        for (index, (_, input)) in executor.calls.iter().enumerate() {
            assert_eq!(input["query"], "private-scheduled-input");
            assert_eq!(
                input["at"],
                json!(after + Duration::minutes(index as i64 + 1))
            );
        }
        let wire = fs::read_to_string(&executor.state_path).unwrap();
        let summary = run_at(&args, &mut executor, &mut source, through).unwrap();
        for private in [
            "private-schedule-name",
            "private-scheduled-input",
            "private.target_hint",
            "private-provider-output",
            "private-principal",
        ] {
            assert!(!wire.contains(private));
            assert!(!summary.payload.to_string().contains(private));
        }
        let mut restarted = Executor::new(executor.state_path.clone());
        let later = through + Duration::days(3);
        let empty = run_at(&args, &mut restarted, &mut source, later).unwrap();
        assert!(!empty.rejected);
        assert!(restarted.calls.is_empty());
        assert!(
            load_run_state(&restarted.state_path)
                .unwrap()
                .0
                .attempts
                .is_empty(),
            "completed retention can expire after the source cursor commits"
        );
        assert_eq!(position(&restarted), later);
    }

    #[test]
    fn schedule_unknown_blocks_later_work_and_reconciliation_resumes_without_replay() {
        let after = anchor();
        let through = after + Duration::minutes(3);
        let (_dir, mut args, mut source, mut executor) = fixture(after, 3);
        executor.replies = VecDeque::from([Reply::Success, Reply::Unknown]);
        let result = run_at(&args, &mut executor, &mut source, through).unwrap();
        assert!(result.rejected && has_uncertain_results(&result.payload));
        assert_eq!(executor.calls.len(), 2);
        assert_eq!(position(&executor), after);
        let (state, sequence) = load_run_state(&executor.state_path).unwrap();
        assert!(
            state
                .attempts
                .values()
                .all(|attempt| attempt.retain_until == DateTime::<Utc>::MAX_UTC)
        );
        options(&mut args).after = None;
        let mut restarted = Executor::new(executor.state_path.clone());
        let blocked = run_at(&args, &mut restarted, &mut source, through).unwrap();
        assert!(blocked.rejected && has_uncertain_results(&blocked.payload));
        assert!(
            restarted.calls.is_empty(),
            "an unresolved duplicate cannot admit a later due action"
        );
        // Model the existing reconciler's already-verified completion record.
        // Its host-proof validation is covered by the parent module's tests.
        let (key, attempt) = state
            .attempts
            .iter()
            .find(|(_, attempt)| attempt.status == AttemptStatus::Unknown)
            .unwrap();
        let mut journal = RunJournal::open(&executor.state_path, state.clone(), sequence).unwrap();
        journal
            .append(JournalEntry::Reconciled {
                key: key.clone(),
                request_id: attempt.request_id.clone(),
                evidence: CompletionEvidence {
                    host_attempt_id: 1,
                    scope_digest: "a".repeat(64),
                    effect_digest: "b".repeat(64),
                    finished_at: Utc::now(),
                    reconciled_at: Utc::now(),
                },
            })
            .unwrap();
        drop(journal);
        let resumed = run_at(&args, &mut restarted, &mut source, through).unwrap();
        assert!(!resumed.rejected);
        assert_eq!(restarted.calls.len(), 1);
        assert_eq!(restarted.calls[0].1["at"], json!(through));
        assert_eq!(position(&restarted), through);
    }

    #[test]
    fn schedule_interruption_after_admission_survives_restart_as_unknown() {
        let after = anchor();
        let (_dir, mut args, mut source, mut executor) = fixture(after, 3);
        executor.replies.push_back(Reply::Crash);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_at(
                    &args,
                    &mut executor,
                    &mut source,
                    after + Duration::minutes(3),
                )
            }))
            .is_err()
        );
        assert_eq!(executor.calls.len(), 1);
        assert_eq!(
            load_run_state(&executor.state_path)
                .unwrap()
                .0
                .attempts
                .values()
                .next()
                .unwrap()
                .status,
            AttemptStatus::Pending
        );
        options(&mut args).after = None;
        let mut restarted = Executor::new(executor.state_path.clone());
        let result = run_at(
            &args,
            &mut restarted,
            &mut source,
            after + Duration::minutes(3),
        )
        .unwrap();
        assert!(result.rejected && has_uncertain_results(&result.payload));
        assert!(restarted.calls.is_empty());
        assert_eq!(position(&restarted), after);
    }

    #[test]
    fn schedule_failed_throttled_and_disabled_pages_never_advance_or_run_later_occurrences() {
        for mode in ["failed", "throttled", "disabled"] {
            let after = anchor();
            let (_dir, args, mut source, mut executor) = fixture(after, 3);
            match mode {
                "failed" => executor.replies.push_back(Reply::Failed),
                "throttled" => {
                    let mut limited = rule();
                    limited.throttle.max = 1;
                    save_rules(
                        args.rules_file.as_ref().unwrap(),
                        &RuleSet {
                            rules: vec![limited],
                        },
                    )
                    .unwrap();
                }
                "disabled" => source.definition.enabled = false,
                _ => unreachable!(),
            }
            let result = run_at(
                &args,
                &mut executor,
                &mut source,
                after + Duration::minutes(3),
            )
            .unwrap();
            assert!(result.rejected, "{mode}");
            assert_eq!(executor.calls.len(), usize::from(mode != "disabled"));
            assert_eq!(position(&executor), after);
            assert_eq!(result.payload["data"]["source"]["cursor_advanced"], false);
        }
    }

    #[test]
    fn schedule_pins_every_definition_field_and_consumer_execution_scope() {
        for field in [
            "name",
            "expression",
            "target",
            "payload",
            "created",
            "enabled",
            "revision",
            "host",
            "zone",
            "schedule",
            "action",
            "principal",
        ] {
            let after = anchor();
            let (_dir, mut args, mut source, mut executor) = fixture(after, 1);
            run_at(&args, &mut executor, &mut source, after).unwrap();
            options(&mut args).after = None;
            let before = fs::read(&executor.state_path).unwrap();
            match field {
                "name" => source.definition.name = "changed".into(),
                "expression" => source.definition.expression = "0 * * * *".into(),
                "target" => source.definition.target_operation = "changed.operation".into(),
                "payload" => source.definition.payload = Some(json!({"query":"changed"})),
                "created" => source.definition.created_at = after.to_rfc3339(),
                "enabled" => source.definition.enabled = false,
                "revision" => source.definition.revision += 1,
                "host" => {
                    source.scope.host = "http://127.0.0.1:9999".into();
                    executor.scope.host.clone_from(&source.scope.host);
                }
                "zone" => {
                    source.scope.zone = "z:private".into();
                    options(&mut args)
                        .source_zone
                        .clone_from(&source.scope.zone);
                    executor.scope.zone.clone_from(&source.scope.zone);
                }
                "schedule" => {
                    source.scope.schedule_id = "sched_other".into();
                    options(&mut args)
                        .schedule_id
                        .clone_from(&source.scope.schedule_id);
                    source.definition.id.clone_from(&source.scope.schedule_id);
                }
                "action" => {
                    let mut changed = rule();
                    changed.action.operation = "github.create_issue".into();
                    save_rules(
                        args.rules_file.as_ref().unwrap(),
                        &RuleSet {
                            rules: vec![changed],
                        },
                    )
                    .unwrap();
                }
                "principal" => executor.scope.principal = Some("another-principal".into()),
                _ => unreachable!(),
            }
            assert!(
                run_at(
                    &args,
                    &mut executor,
                    &mut source,
                    after + Duration::minutes(1)
                )
                .is_err(),
                "{field}"
            );
            assert!(executor.calls.is_empty(), "{field}");
            assert_eq!(fs::read(&executor.state_path).unwrap(), before, "{field}");
        }
    }

    #[test]
    fn schedule_rejects_bad_pages_and_oversized_normalized_events_before_writing_a_cursor() {
        for fault in [
            "repeat",
            "reverse",
            "before",
            "future",
            "seconds",
            "overfull",
            "scope",
            "oversized",
        ] {
            let after = anchor();
            let (_dir, args, mut source, mut executor) = fixture(after, 1);
            let first = after + Duration::minutes(1);
            let second = after + Duration::minutes(2);
            match fault {
                "repeat" => source.override_times = Some(vec![first, first]),
                "reverse" => source.override_times = Some(vec![second, first]),
                "before" => source.override_times = Some(vec![after]),
                "future" => source.override_times = Some(vec![second + Duration::minutes(1)]),
                "seconds" => source.override_times = Some(vec![first + Duration::seconds(1)]),
                "overfull" => source.override_times = Some(vec![first, second, second]),
                "scope" => source.change_scope = true,
                "oversized" => {
                    source.definition.payload = Some(json!({"query":"x".repeat(140 * 1024)}))
                }
                _ => unreachable!(),
            }
            assert!(
                run_at(&args, &mut executor, &mut source, second).is_err(),
                "{fault}"
            );
            assert!(executor.calls.is_empty(), "{fault}");
            assert!(!executor.state_path.exists(), "{fault}");
        }
    }

    #[test]
    fn schedule_clock_rollback_and_competing_consumers_do_not_reset_progress() {
        let after = anchor();
        let (_dir, mut args, mut source, mut executor) = fixture(after, 1);
        run_at(&args, &mut executor, &mut source, after).unwrap();
        options(&mut args).after = None;
        let before = fs::read(&executor.state_path).unwrap();
        assert!(
            run_at(
                &args,
                &mut executor,
                &mut source,
                after - Duration::seconds(1)
            )
            .is_err()
        );
        let lock = lock_rules(args.rules_file.as_ref().unwrap()).unwrap();
        assert!(
            run_at(
                &args,
                &mut executor,
                &mut source,
                after + Duration::minutes(1)
            )
            .is_err()
        );
        drop(lock);
        assert_eq!(fs::read(&executor.state_path).unwrap(), before);
        assert!(executor.calls.is_empty());
    }

    #[test]
    fn schedule_event_ids_bind_source_definition_consumer_and_utc_occurrence() {
        let after = anchor();
        let (_dir, _args, source, _executor) = fixture(after, 1);
        let digest = source.definition.digest(&source.scope).unwrap();
        let id = |scope: &ScheduleSourceScope, consumer: &str, digest: &str, time| {
            due_events(
                scope,
                &source_identity(consumer),
                digest,
                &source.definition,
                &[time],
            )
            .unwrap()
            .0[0]
                .event_id
                .clone()
                .unwrap()
        };
        let first = id(&source.scope, "consumer", &digest, after);
        assert_eq!(first, id(&source.scope, "consumer", &digest, after));
        let mut elsewhere = source.scope.clone();
        elsewhere.host = "http://127.0.0.1:9999".into();
        for other in [
            id(&elsewhere, "consumer", &digest, after),
            id(&source.scope, "other", &digest, after),
            id(&source.scope, "consumer", &"a".repeat(64), after),
            id(
                &source.scope,
                "consumer",
                &digest,
                after + Duration::minutes(1),
            ),
        ] {
            assert_ne!(first, other);
        }
    }

    #[test]
    fn schedule_cursor_cannot_release_another_consumers_completed_attempt() {
        let after = anchor();
        let through = after + Duration::minutes(1);
        let (_dir, args, mut source, mut executor) = fixture(after, 1);
        run_at(&args, &mut executor, &mut source, through).unwrap();
        let (mut state, _) = load_run_state(&executor.state_path).unwrap();
        let mut other = state.scheduled_sources.values().next().unwrap().clone();
        other.consumer = "another-consumer".into();
        other.after = after;
        let other_key = source_identity(&other.consumer);
        state
            .apply(JournalEntry::ScheduleCursor {
                key: other_key.clone(),
                checkpoint: other.clone(),
                previous_after: None,
                completed: Vec::new(),
                committed_at: Utc::now(),
            })
            .unwrap();
        let completion = ScheduleCompletion {
            rule_key: other.rule_keys.first().unwrap().clone(),
            scheduled_at: through,
        };
        other.after = through;
        assert!(
            state
                .apply(JournalEntry::ScheduleCursor {
                    key: other_key.clone(),
                    checkpoint: other,
                    previous_after: Some(after),
                    completed: vec![completion],
                    committed_at: Utc::now(),
                })
                .is_err()
        );
        assert_eq!(state.scheduled_sources[&other_key].after, after);
    }

    struct FailSync {
        file: File,
        syncs: usize,
        fail_at: usize,
    }

    impl Write for FailSync {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.file.write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.file.flush()
        }
    }

    impl JournalWriter for FailSync {
        fn sync_record(&mut self) -> std::io::Result<()> {
            self.syncs += 1;
            if self.syncs == self.fail_at {
                return Err(std::io::Error::other("injected sync failure"));
            }
            self.file.sync_all()
        }
    }

    #[test]
    fn schedule_sync_failures_fence_effects_and_torn_cursor_recovery_keeps_replay_custody() {
        // Source initialization, reservation, settlement, and final cursor are
        // four separately synced records. Fail before an effect and after one.
        for fail_at in [2, 4] {
            let after = anchor();
            let through = after + Duration::minutes(1);
            let (_dir, mut args, mut source, mut executor) = fixture(after, 1);
            let rules = selected_rules(args.rules_file.as_ref().unwrap(), None).unwrap();
            let scopes = executor.prepare(&rules.rules).unwrap();
            let identities: BTreeMap<_, _> = rules
                .rules
                .iter()
                .map(|rule| {
                    (
                        rule.name.clone(),
                        rule_identity(rule, &scopes[&rule.name]).unwrap(),
                    )
                })
                .collect();
            let mut state = RunState::default();
            state.prepare(&rules.rules, &identities, through).unwrap();
            let journal = RunJournal::open(&executor.state_path, state, 0).unwrap();
            let mut journal = RunJournal {
                state: journal.state,
                writer: FailSync {
                    file: journal.writer,
                    syncs: 0,
                    fail_at,
                },
                sequence: journal.sequence,
                bytes: journal.bytes,
                poisoned: journal.poisoned,
            };
            let source_key = source_identity("nightly");
            let digest = source.definition.digest(&source.scope).unwrap();
            let (events, provenance) = due_events(
                &source.scope,
                &source_key,
                &digest,
                &source.definition,
                &[through],
            )
            .unwrap();
            let batch = prepare_batch(&rules, &events).unwrap();
            let output = execute_page(
                args.schedule_options().unwrap(),
                &rules,
                &identities,
                &source_key,
                ScheduleCursorState {
                    consumer: "nightly".into(),
                    source: source.scope.clone(),
                    definition_digest: digest,
                    rule_keys: identities.values().cloned().collect(),
                    after,
                },
                through,
                false,
                true,
                &events,
                &provenance,
                &batch,
                &mut executor,
                &mut journal,
            )
            .unwrap();
            assert!(output.rejected && journal.poisoned);
            assert_eq!(executor.calls.len(), usize::from(fail_at == 4));
            if fail_at == 4 {
                assert!(has_uncertain_results(&output.payload));
                assert_eq!(
                    output.payload["data"]["source"]["cursor_commit_unknown"],
                    true
                );
                assert!(
                    journal
                        .state
                        .attempts
                        .values()
                        .all(|attempt| attempt.retain_until == DateTime::<Utc>::MAX_UTC)
                );
            }
            drop(journal);
            let bytes = fs::read(&executor.state_path).unwrap();
            let last = bytes[..bytes.len() - 1]
                .iter()
                .rposition(|byte| *byte == b'\n')
                .unwrap()
                + 1;
            // A crash may lose part of the last failed-to-sync record.
            fs::write(
                &executor.state_path,
                &bytes[..last + (bytes.len() - last) / 2],
            )
            .unwrap();
            assert_eq!(position(&executor), after);
            options(&mut args).after = None;
            let mut restarted = Executor::new(executor.state_path.clone());
            let recovered = run_at(&args, &mut restarted, &mut source, through).unwrap();
            assert!(!recovered.rejected);
            assert_eq!(restarted.calls.len(), usize::from(fail_at == 2));
            assert_eq!(position(&restarted), through);
        }
    }

    #[test]
    fn schedule_watch_clears_bootstrap_and_preserves_exact_authority_options() {
        let after = anchor();
        let (_dir, args, _source, _executor) = fixture(after, 1);
        let RulesCommand::Schedule(options) = args.command else {
            unreachable!()
        };
        let args = RulesArgs {
            rules_file: args.rules_file,
            command: RulesCommand::Watch(RulesWatchOptions {
                max_batches: 2,
                timeout_seconds: 5,
                poll_interval_ms: 100,
                source: RulesWatchSource::Schedule(options),
            }),
        };
        let mut calls = 0;
        let result = watch(&args, Instant::now(), |batch, budget| {
            let options = batch.schedule_options().unwrap();
            assert_eq!(options.after.is_some(), calls == 0);
            assert_eq!(options.source_lease_seq, Some(7));
            assert_eq!(
                options.execution.rule_capability_token_file,
                vec!["search=action.cbor"]
            );
            assert!(budget.remaining_ms(Instant::now())?.is_some());
            calls += 1;
            Ok(output(
                "schedule",
                json!({"events":0,"source":{"cursor_committed":true}}),
            ))
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert!(!result.rejected);
        assert_eq!(result.payload["data"]["source_kind"], "cron_schedule");
    }
}
