//! Two-operation pipe and named pipeline planning primitives.
//!
//! The pipe module provides a mapping engine that transforms JSON output
//! from one operation into valid input for another, with support for
//! path expressions, literal values, and template strings.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::readiness::RateLimitSummary;

#[path = "workflow_budget.rs"]
pub mod budget;
pub mod checkpoint;

// ── Map expression types ────────────────────────────────────────────────

/// A single field mapping rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapRule {
    /// Source expression (JSON path like `"issues[0].title"` or literal `"\"#general\""`).
    pub source: String,
    /// Target field name in the destination input.
    pub target: String,
}

/// A complete mapping specification.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MappingSpec {
    pub rules: Vec<MapRule>,
}

/// Error from mapping evaluation.
#[derive(Debug, Clone, Serialize)]
pub struct MappingError {
    pub source: String,
    pub target: String,
    pub message: String,
}

impl std::fmt::Display for MappingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} -> {}: {}", self.source, self.target, self.message)
    }
}

/// Result of applying a mapping specification.
#[derive(Debug)]
pub struct MappingResult {
    /// The produced output object.
    pub output: Value,
    /// Any mapping errors encountered.
    pub errors: Vec<MappingError>,
}

// ── Parsing ─────────────────────────────────────────────────────────────

/// Parse a `--map` expression string into a `MappingSpec`.
///
/// Format: `"source.path -> target, source2 -> target2"`
///
/// Commas inside double-quoted literal sources (e.g. `"hello, world" -> text`)
/// do not split rules.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn parse_map_expression(expr: &str) -> Result<MappingSpec, String> {
    let mut rules = Vec::new();
    for segment in split_top_level_commas(expr) {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let Some((source, target)) = segment.rsplit_once("->") else {
            return Err(format!("invalid mapping rule (missing ->): '{segment}'"));
        };
        let source = source.trim().to_owned();
        let target = target.trim().to_owned();
        if source.is_empty() {
            return Err(format!("empty source in mapping rule: '{segment}'"));
        }
        if target.is_empty() {
            return Err(format!("empty target in mapping rule: '{segment}'"));
        }
        rules.push(MapRule { source, target });
    }
    validate_mapping_rules(&rules)?;
    Ok(MappingSpec { rules })
}

/// Split a map expression on commas that sit outside double-quoted spans.
///
/// Literal sources are written as double-quoted strings (see
/// `resolve_source`), so a comma inside such a literal must not start a new
/// mapping rule.
fn split_top_level_commas(expr: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in expr.char_indices() {
        if in_quotes && escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                segments.push(&expr[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    segments.push(&expr[start..]);
    segments
}

/// Parse a JSON mapping file into a `MappingSpec`.
///
/// File format: `[{"source": "a.x", "target": "b.x"}, ...]`
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn parse_map_file(content: &str) -> Result<MappingSpec, String> {
    let rules: Vec<MapRule> =
        serde_json::from_str(content).map_err(|e| format!("invalid map file JSON: {e}"))?;
    if rules.is_empty() {
        return Err("map file contains no rules".to_owned());
    }
    validate_mapping_rules(&rules)?;
    Ok(MappingSpec { rules })
}

fn validate_mapping_rules(rules: &[MapRule]) -> Result<(), String> {
    if rules.is_empty() {
        return Err("no mapping rules found".to_owned());
    }
    for (index, rule) in rules.iter().enumerate() {
        if rule.source.trim().is_empty() || rule.target.split('.').any(str::is_empty) {
            return Err("mapping sources and target path segments must not be empty".to_owned());
        }
        if rule.source.starts_with('"') {
            let literal = serde_json::from_str::<String>(&rule.source)
                .map_err(|_| "quoted mapping sources must be valid JSON strings")?;
            visit_mapping_placeholders(&literal, |_, path| visit_mapping_path(path, |_| {}))
                .ok_or("invalid path or unterminated placeholder in mapping literal")?;
        } else if visit_mapping_path(&rule.source, |_| {}).is_none() {
            return Err("invalid mapping source path".to_owned());
        }
        for previous in &rules[..index] {
            if rule.target == previous.target
                || rule
                    .target
                    .strip_prefix(&previous.target)
                    .is_some_and(|tail| tail.starts_with('.'))
                || previous
                    .target
                    .strip_prefix(&rule.target)
                    .is_some_and(|tail| tail.starts_with('.'))
            {
                return Err(format!(
                    "mapping targets '{}' and '{}' overlap",
                    previous.target, rule.target
                ));
            }
        }
    }
    Ok(())
}

// ── Evaluation ──────────────────────────────────────────────────────────

/// Apply a mapping specification to transform source output into target input.
#[must_use]
pub fn apply_mapping(source_output: &Value, spec: &MappingSpec) -> MappingResult {
    let mut output = Map::new();
    let mut errors = Vec::new();

    if let Err(message) = validate_mapping_rules(&spec.rules) {
        return MappingResult {
            output: Value::Object(output),
            errors: vec![MappingError {
                source: String::new(),
                target: String::new(),
                message,
            }],
        };
    }

    for rule in &spec.rules {
        match resolve_source(&rule.source, source_output) {
            Some(value) => {
                set_target(&mut output, &rule.target, value);
            }
            None => {
                errors.push(MappingError {
                    source: rule.source.clone(),
                    target: rule.target.clone(),
                    message: format!(
                        "source path '{}' not found in operation output",
                        rule.source
                    ),
                });
            }
        }
    }

    MappingResult {
        output: Value::Object(output),
        errors,
    }
}

/// Resolve a source expression against the source output.
fn resolve_source(source: &str, output: &Value) -> Option<Value> {
    // Check for literal string (quoted).
    if source.starts_with('"') && source.ends_with('"') && source.len() >= 2 {
        let literal: String = serde_json::from_str(source).ok()?;
        return render_mapping_literal(&literal, output).map(Value::String);
    }

    // Check for literal number.
    if let Ok(n) = source.parse::<i64>() {
        return Some(Value::Number(n.into()));
    }
    if let Ok(Value::Number(number)) = serde_json::from_str(source) {
        return Some(Value::Number(number));
    }

    // Check for literal boolean.
    match source {
        "true" => return Some(Value::Bool(true)),
        "false" => return Some(Value::Bool(false)),
        "null" => return Some(Value::Null),
        _ => {}
    }

    // Path resolution.
    lookup_mapping_path(output, source).cloned()
}

enum MappingPathPart<'a> {
    Key(&'a str),
    Index(usize),
}

/// Parse before discovery, using the same grammar again for lookup. An
/// explicit dot selects the whole value. An index always selects an array.
fn visit_mapping_path<'a>(path: &'a str, mut visit: impl FnMut(MappingPathPart<'a>)) -> Option<()> {
    if path == "." {
        return Some(());
    }
    for segment in path.strip_prefix('.').unwrap_or(path).split('.') {
        if segment.is_empty() {
            return None;
        }
        let start = segment.find('[').unwrap_or(segment.len());
        let (key, mut rest) = segment.split_at(start);
        if !key.is_empty() {
            visit(MappingPathPart::Key(key));
        }
        while !rest.is_empty() {
            let (index, tail) = rest.strip_prefix('[')?.split_once(']')?;
            visit(MappingPathPart::Index(index.parse().ok()?));
            rest = tail;
        }
    }
    Some(())
}

fn lookup_mapping_path<'a>(output: &'a Value, path: &str) -> Option<&'a Value> {
    let mut value = Some(output);
    visit_mapping_path(path, |part| {
        value = value.and_then(|value| match part {
            MappingPathPart::Key(key) => value.get(key),
            MappingPathPart::Index(index) => value.as_array()?.get(index),
        });
    })?;
    value
}

/// Visit each authored placeholder and return the remaining literal suffix.
fn visit_mapping_placeholders<'a>(
    mut text: &'a str,
    mut visit: impl FnMut(&str, &str) -> Option<()>,
) -> Option<&'a str> {
    while let Some((prefix, tail)) = text.split_once("{{") {
        let (path, suffix) = tail.split_once("}}")?;
        if path.contains("{{") {
            return None;
        }
        visit(prefix, path.trim())?;
        text = suffix;
    }
    Some(text)
}

/// Only templates explicitly authored in the mapping are interpolated. Values
/// extracted from provider JSON remain literal, including braces and quotes.
fn render_mapping_literal(template: &str, output: &Value) -> Option<String> {
    let mut rendered = String::new();
    let remaining = visit_mapping_placeholders(template, |prefix, path| {
        rendered.push_str(prefix);
        match lookup_mapping_path(output, path)? {
            Value::String(text) => rendered.push_str(text),
            value => rendered.push_str(&value.to_string()),
        }
        Some(())
    })?;
    rendered.push_str(remaining);
    Some(rendered)
}

/// Resolve a dotted JSON path with array index support.
///
/// Examples: `"title"`, `"user.login"`, `"items[0].name"`, `"labels[0]"`
fn resolve_json_path(value: &Value, path: &str) -> Option<Value> {
    let mut current = value;
    for segment in path.split('.') {
        if segment.is_empty() {
            continue;
        }
        // Handle array index notation.
        if let Some((key, rest)) = segment.split_once('[') {
            // Navigate to the key first.
            if !key.is_empty() {
                current = current.get(key)?;
            }
            // Parse the index.
            let idx_str = rest.strip_suffix(']')?;
            let idx: usize = idx_str.parse().ok()?;
            current = current.as_array()?.get(idx)?;
        } else {
            current = current.get(segment)?;
        }
    }
    Some(current.clone())
}

/// Set a value in the output map, supporting nested targets via dot notation.
fn set_target(output: &mut Map<String, Value>, target: &str, value: Value) {
    let parts: Vec<&str> = target.split('.').collect();
    if parts.len() == 1 {
        output.insert(target.to_owned(), value);
        return;
    }

    // Navigate/create nested objects.
    let mut current = output;
    for part in &parts[..parts.len() - 1] {
        let entry = current
            .entry((*part).to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        current = match entry {
            Value::Object(map) => map,
            _ => return, // Can't nest into non-object.
        };
    }
    if let Some(last) = parts.last() {
        current.insert((*last).to_owned(), value);
    }
}

// ── Pipe plan (for dry-run) ─────────────────────────────────────────────

/// A pipe execution plan for preview/dry-run.
#[derive(Debug, Clone, Serialize)]
pub struct PipePlan {
    /// Source operation ID.
    pub source_operation: String,
    /// Target operation ID.
    pub target_operation: String,
    /// Mapping rules applied.
    pub mapping: MappingSpec,
    /// Whether the target operation is risky and requires approval.
    pub requires_approval: bool,
    /// Estimated output for the target (if dry-run with source output).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview_input: Option<Value>,
}

// ── Named pipeline definitions ────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineMetadata {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    /// Total execution budget after discovery and credential resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineStep {
    pub id: String,
    pub operation: String,
    /// Budget shared by input preparation, preflight and invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Expected singleton-writer fencing sequence for this operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_seq: Option<u64>,
    #[serde(default = "default_pipeline_input")]
    pub input: toml::Value,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub condition: Option<String>,
    /// Run only after the named step returns a definitive invocation failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<PipelineTrigger>,
    /// Stop, continue independent steps, retry, or activate a failure branch.
    #[serde(default)]
    pub on_error: PipelineErrorPolicy,
}

/// Failure handling supported by the live pipeline executor.
///
/// A skipped failure remains visible and makes the run unsuccessful. Dependent
/// steps cannot run without a successful prerequisite. Retry is bounded and
/// requires both a definitive retryable connector response and safe operation
/// semantics. Authoring errors, unavailable preflight, and uncertain invoke
/// outcomes cannot activate failure branches. A fallback is a separately
/// authorized step; its success never replaces or hides the original failure.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub enum PipelineErrorPolicy {
    /// Stop before dispatching any later step.
    #[default]
    Abort,
    /// Retain the failed outcome and continue independent steps.
    Skip,
    /// Retry at most this many times, then stop before later steps.
    Retry(u32),
    /// Continue after a definitive failure and activate the named step.
    Fallback(String),
}

/// Maximum retries per pipeline step, excluding its initial invocation.
pub const MAX_PIPELINE_RETRIES: u32 = 10;
/// Retry count selected by the `on_error = "retry"` shorthand.
pub const DEFAULT_PIPELINE_RETRIES: u32 = 3;

impl PipelineErrorPolicy {
    /// The retry allowance, excluding the initial invocation.
    #[must_use]
    pub const fn max_retries(&self) -> u32 {
        match self {
            Self::Retry(count) => *count,
            Self::Abort | Self::Skip | Self::Fallback(_) => 0,
        }
    }

    /// Whether a final definitive failure blocks all later steps.
    #[must_use]
    pub const fn stops_on_failure(&self) -> bool {
        !matches!(self, Self::Skip | Self::Fallback(_))
    }
}

/// A definite connector failure may activate an explicitly authored handler.
/// Transport uncertainty, timeouts, authority refusals and execution budgets
/// never become permission for an alternative effect or checkpoint continuation.
#[must_use]
pub const fn pipeline_error_can_trigger(error: &fcp_core::FcpError) -> bool {
    if matches!(
        error,
        fcp_core::FcpError::External {
            status_code: Some(408 | 504),
            ..
        }
    ) {
        return false;
    }
    matches!(
        error,
        fcp_core::FcpError::RateLimited {
            violation: None,
            ..
        } | fcp_core::FcpError::ConnectorUnavailable { .. }
            | fcp_core::FcpError::HealthCheckFailed { .. }
            | fcp_core::FcpError::ResourceNotFound { .. }
            | fcp_core::FcpError::Conflict { .. }
            | fcp_core::FcpError::External { .. }
            | fcp_core::FcpError::DependencyUnavailable { .. }
    )
}

impl Serialize for PipelineErrorPolicy {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Abort => serializer.serialize_str("abort"),
            Self::Skip => serializer.serialize_str("skip"),
            Self::Retry(count) => serializer.serialize_str(&format!("retry({count})")),
            Self::Fallback(step_id) => serializer.serialize_str(&format!("fallback({step_id})")),
        }
    }
}

impl<'de> Deserialize<'de> for PipelineErrorPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "abort" => Ok(Self::Abort),
            "skip" => Ok(Self::Skip),
            "retry" => Ok(Self::Retry(DEFAULT_PIPELINE_RETRIES)),
            value => {
                if let Some(step_id) = parse_failure_step_reference(value, "fallback(") {
                    return Ok(Self::Fallback(step_id.to_owned()));
                }
                let count = value
                    .strip_prefix("retry(")
                    .and_then(|suffix| suffix.strip_suffix(')'))
                    .and_then(|digits| {
                        let count = digits.parse::<u32>().ok()?;
                        ((1..=MAX_PIPELINE_RETRIES).contains(&count) && count.to_string() == digits)
                            .then_some(count)
                    });
                count.map(Self::Retry).ok_or_else(|| {
                    serde::de::Error::custom(format!(
                        "on_error must be abort, skip, retry, retry(N) with N between 1 and {MAX_PIPELINE_RETRIES}, or fallback(step_id) using letters, digits, underscores or hyphens"
                    ))
                })
            }
        }
    }
}

/// An explicit failure-only branch. This orders a step after its source without
/// requiring the source to succeed or granting any execution authority.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PipelineTrigger {
    /// Activate only for a definitive invocation error from this step.
    OnError(String),
}

impl PipelineTrigger {
    /// The step whose definitive failure activates this branch.
    #[must_use]
    pub fn source_step(&self) -> &str {
        match self {
            Self::OnError(step_id) => step_id,
        }
    }
}

impl Serialize for PipelineTrigger {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&format!("on_error({})", self.source_step()))
    }
}

impl<'de> Deserialize<'de> for PipelineTrigger {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        parse_failure_step_reference(&value, "on_error(")
            .map(|step_id| Self::OnError(step_id.to_owned()))
            .ok_or_else(|| {
                serde::de::Error::custom(
                    "trigger must be on_error(step_id) using letters, digits, underscores or hyphens",
                )
            })
    }
}

fn valid_failure_step_reference(step_id: &str) -> bool {
    !step_id.is_empty()
        && step_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn parse_failure_step_reference<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .strip_prefix(prefix)?
        .strip_suffix(')')
        .filter(|step_id| valid_failure_step_reference(step_id))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineParamSpec {
    #[serde(rename = "type")]
    pub type_name: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<toml::Value>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineDefinition {
    pub pipeline: PipelineMetadata,
    #[serde(default)]
    pub steps: Vec<PipelineStep>,
    #[serde(default)]
    pub params: BTreeMap<String, PipelineParamSpec>,
}

/// A literal workflow result path. General jq, including optional lookups,
/// dynamic indexes and `//` defaults, retains its own evaluation semantics.
#[derive(Debug)]
pub struct PipelineStepReference {
    source: String,
    field: String,
    tail: Vec<Value>,
}

impl PipelineStepReference {
    /// Recognize the same direct lookups during planning and execution.
    #[must_use]
    pub fn parse(expression: &str) -> Option<Self> {
        let path = expression.trim();
        let mut rest = path
            .strip_prefix('.')
            .unwrap_or(path)
            .strip_prefix("steps")?;
        let mut parts = Vec::new();
        while !rest.is_empty() {
            if let Some(key) = rest.strip_prefix('.') {
                let end = key
                    .find(|ch: char| {
                        !(ch.is_ascii_alphanumeric()
                            || ch == '_'
                            || (parts.is_empty() && ch == '-'))
                    })
                    .unwrap_or(key.len());
                if end == 0 {
                    return None;
                }
                parts.push(Value::String(key[..end].to_owned()));
                rest = &key[end..];
            } else {
                let key = rest.strip_prefix('[')?.trim_start();
                if key.starts_with('"') {
                    let mut keys = serde_json::Deserializer::from_str(key).into_iter::<String>();
                    parts.push(Value::String(keys.next()?.ok()?));
                    rest = key[keys.byte_offset()..].trim_start().strip_prefix(']')?;
                } else {
                    let (index, suffix) = key.split_once(']')?;
                    let index = index.trim_end();
                    if !index.bytes().all(|byte| byte.is_ascii_digit()) {
                        return None;
                    }
                    parts.push(Value::from(index.parse::<usize>().ok()?));
                    rest = suffix;
                }
            }
        }
        let mut parts = parts.into_iter();
        let (Value::String(source), Value::String(field)) = (parts.next()?, parts.next()?) else {
            return None;
        };
        matches!(field.as_str(), "output" | "error").then(|| Self {
            source,
            field,
            tail: parts.collect(),
        })
    }

    /// Failure evidence never creates a successful-output dependency.
    #[must_use]
    pub fn is_output(&self) -> bool {
        self.field == "output"
    }

    /// A present JSON null is a real result. An absent field or array member
    /// must not be turned into a literal "null" in a downstream request.
    #[must_use]
    pub fn lookup<'a>(&self, context: &'a Value) -> Option<&'a Value> {
        let root = context.get("steps")?.get(&self.source)?.get(&self.field)?;
        self.tail.iter().try_fold(root, |value, part| match part {
            Value::String(key) => value.get(key),
            index => value
                .as_array()?
                .get(usize::try_from(index.as_u64()?).ok()?),
        })
    }
}

/// Only unconditional, authored output reads imply success dependencies.
/// Inspect the TOML before interpolation, so parameter values cannot insert
/// edges. Never infer a trigger or reinterpret an arbitrary jq program.
fn pipeline_with_dependencies(definition: &PipelineDefinition) -> Cow<'_, PipelineDefinition> {
    fn visit_input(input: &toml::Value, visit: &mut impl FnMut(&str)) {
        match input {
            toml::Value::String(template) => {
                let _ = visit_mapping_placeholders(template, |_, expression| {
                    visit(expression);
                    Some(())
                });
            }
            toml::Value::Array(items) => {
                for item in items {
                    visit_input(item, visit);
                }
            }
            toml::Value::Table(fields) => {
                for item in fields.values() {
                    visit_input(item, visit);
                }
            }
            _ => {}
        }
    }

    let mut resolved = Cow::Borrowed(definition);
    for (index, step) in definition.steps.iter().enumerate() {
        let mut add_reference = |expression: &str| {
            if let Some(reference) = PipelineStepReference::parse(expression)
                && reference.is_output()
                && !resolved.steps[index].depends_on.contains(&reference.source)
            {
                resolved.to_mut().steps[index]
                    .depends_on
                    .push(reference.source);
            }
        };
        visit_input(&step.input, &mut add_reference);
        if let Some(condition) = step.condition.as_deref().map(str::trim) {
            if let Some(expression) = exact_template_placeholder(condition) {
                add_reference(expression);
            } else if condition.starts_with('.') && !condition.contains('-') {
                add_reference(condition);
            }
        }
    }
    resolved
}

#[derive(Debug, Clone, Serialize)]
pub struct PipelineValidation {
    pub valid: bool,
    pub errors: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub execution_order: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PipelineParamBinding {
    pub declared_type: String,
    pub source: String,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannedPipelineStep {
    pub id: String,
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Explicit lease evidence preserved from the step definition.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_seq: Option<u64>,
    pub depends_on: Vec<String>,
    pub on_error: PipelineErrorPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<PipelineTrigger>,
    /// Authored input evaluated exactly once at execution. Parameter values in
    /// the rendered preview are data and must never become new templates.
    pub input_template: Value,
    /// Parameter-rendered preview for inspection, not an executable template.
    pub input: Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unresolved_templates: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition_template: Option<String>,
    /// Parameter-rendered preview; execution uses `condition_template` so a
    /// string parameter cannot become condition syntax.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unresolved_condition_templates: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PipelinePlan {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub step_count: usize,
    pub execution_order: Vec<String>,
    pub params: BTreeMap<String, PipelineParamBinding>,
    pub steps: Vec<PlannedPipelineStep>,
}

/// Whether success prerequisites permit a pipeline step to proceed.
///
/// An intentionally skipped branch stays skipped transitively; it does not
/// satisfy a prerequisite merely because a downstream input is static. Failed
/// or unavailable prerequisites take precedence over skips so their evidence
/// cannot be converted into an apparently successful conditional branch.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PipelineDependencyOutcome {
    Ready,
    Skipped(Vec<String>),
    Blocked(Vec<String>),
}

/// Evaluate only success dependencies, never the separate failure trigger.
/// Dry-run preflight may satisfy a static preview dependency, but it is not
/// completion evidence for a live run or a durable checkpoint.
#[must_use]
pub fn pipeline_dependency_outcome(
    dependencies: &[String],
    statuses: &BTreeMap<String, &str>,
    dry_run: bool,
) -> PipelineDependencyOutcome {
    let mut skipped = Vec::new();
    let mut blocked = Vec::new();
    for dependency in dependencies {
        match statuses.get(dependency).copied() {
            Some("ok" | "reconciled") => {}
            Some("preflight") if dry_run => {}
            Some("skipped") => skipped.push(dependency.clone()),
            _ => blocked.push(dependency.clone()),
        }
    }
    if !blocked.is_empty() {
        PipelineDependencyOutcome::Blocked(blocked)
    } else if !skipped.is_empty() {
        PipelineDependencyOutcome::Skipped(skipped)
    } else {
        PipelineDependencyOutcome::Ready
    }
}

#[derive(Debug, Clone)]
pub struct PipelineOperationMetadata {
    pub connector: String,
    pub selector: String,
    pub canonical_id: String,
    pub capability: String,
    pub risk_level: String,
    pub safety_tier: String,
    pub requires_approval: bool,
    pub approval_mode: String,
    pub rate_limits: Option<Vec<RateLimitSummary>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EstimatedApiCalls {
    pub min: u32,
    pub max: u32,
    pub summary: String,
    pub conditional: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PipelineStepEstimate {
    pub id: String,
    pub operation: String,
    pub on_error: PipelineErrorPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<PipelineTrigger>,
    pub connector: String,
    pub selector: String,
    pub canonical_id: String,
    pub capability: String,
    pub risk_level: String,
    pub safety_tier: String,
    pub requires_approval: bool,
    pub approval_mode: String,
    pub estimated_api_calls: EstimatedApiCalls,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limits: Option<Vec<RateLimitSummary>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PipelineRiskAssessment {
    pub level: String,
    pub highest_safety_tier: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PipelineApprovalRequirement {
    pub step_id: String,
    pub operation: String,
    pub capability: String,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PipelineRateLimitImpact {
    pub capability: String,
    pub estimated_api_calls: EstimatedApiCalls,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rate_limits: Vec<RateLimitSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PipelineEstimate {
    pub step_count: usize,
    pub estimated_api_calls: EstimatedApiCalls,
    pub risk_assessment: PipelineRiskAssessment,
    pub required_capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required_approvals: Vec<PipelineApprovalRequirement>,
    pub rate_limit_impact: Vec<PipelineRateLimitImpact>,
    pub steps: Vec<PipelineStepEstimate>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredPipeline {
    pub name: String,
    pub path: String,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub step_count: usize,
    pub valid: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
struct BuiltInRecipeSpec {
    slug: &'static str,
    title: &'static str,
    category: &'static str,
    summary: &'static str,
    required_connectors: &'static [&'static str],
    pipeline_toml: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuiltInRecipeSummary {
    pub slug: String,
    pub title: String,
    pub category: String,
    pub summary: String,
    pub required_connectors: Vec<String>,
    pub export_path: String,
    pub step_count: usize,
    pub valid: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuiltInRecipe {
    pub slug: String,
    pub title: String,
    pub category: String,
    pub summary: String,
    pub required_connectors: Vec<String>,
    pub export_path: String,
    pub definition: PipelineDefinition,
    pub validation: PipelineValidation,
    pub toml: String,
}

const RECIPE_GITHUB_OPEN_ISSUES_TO_SLACK_TOML: &str = r#"
[pipeline]
name = "github-open-issues-to-slack"
description = "Starter recipe that searches GitHub issues and posts a Slack summary."
version = "1"

[[steps]]
id = "fetch"
operation = "github.search_issues"
input = { query = "repo:{{params.owner}}/{{params.repo}} is:issue is:open label:{{params.label}}" }

[[steps]]
id = "notify"
operation = "slack.post_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "GitHub issue digest for {{params.owner}}/{{params.repo}} (label {{params.label}}): {{steps.fetch.output.total_count}} match(es)." }

[params.owner]
type = "string"
default = "octocat"

[params.repo]
type = "string"
default = "hello-world"

[params.label]
type = "string"
default = "bug"

[params.channel]
type = "string"
default = "C01234567"
"#;

const RECIPE_GITHUB_PR_REVIEW_NOTIFY_TOML: &str = r#"
[pipeline]
name = "github-pr-review-notify"
description = "Starter recipe that inspects one pull request and posts a review prompt to Slack."
version = "1"

[[steps]]
id = "fetch"
operation = "github.get_pull_request"
input = { owner = "{{params.owner}}", repo = "{{params.repo}}", pull_number = "{{params.pull_number}}" }

[[steps]]
id = "notify"
operation = "slack.post_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "PR review requested for {{params.owner}}/{{params.repo}}#{{params.pull_number}}: {{steps.fetch.output.pull_request.title}}" }

[params.owner]
type = "string"
default = "octocat"

[params.repo]
type = "string"
default = "hello-world"

[params.pull_number]
type = "integer"
default = 1

[params.channel]
type = "string"
default = "C01234567"
"#;

const RECIPE_JIRA_BACKLOG_TO_SLACK_TOML: &str = r#"
[pipeline]
name = "jira-backlog-to-slack"
description = "Starter recipe that queries Jira backlog work and posts a Slack summary."
version = "1"

[[steps]]
id = "fetch"
operation = "jira.search_jql"
input = { jql = "project = {{params.project_key}} AND statusCategory != Done ORDER BY priority DESC", fields = "summary,status,priority", max_results = "{{params.max_results}}" }

[[steps]]
id = "notify"
operation = "slack.post_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "Jira backlog digest for {{params.project_key}}: {{steps.fetch.output.total}} matching issue(s)." }

[params.project_key]
type = "string"
default = "PROJ"

[params.max_results]
type = "integer"
default = 10

[params.channel]
type = "string"
default = "C01234567"
"#;

const RECIPE_SENTRY_ISSUE_TO_JIRA_TOML: &str = r#"
[pipeline]
name = "sentry-issue-to-jira"
description = "Starter recipe that searches Sentry issues and drafts a Jira ticket for triage."
version = "1"

[[steps]]
id = "fetch"
operation = "sentry.list_issues"
input = { organization_slug = "{{params.organization_slug}}", project_slug = "{{params.project_slug}}", query = "{{params.query}}" }

[[steps]]
id = "create"
operation = "jira.create_issue"
depends_on = ["fetch"]
condition = "{{steps.fetch.output.issues | length}} > 0"
input = { project_key = "{{params.jira_project_key}}", issue_type = "{{params.issue_type}}", summary = "Imported from Sentry {{params.project_slug}}: {{steps.fetch.output.issues[0].title}}", description = "This starter recipe mirrored a Sentry issue into Jira. Review the imported context before executing live.", labels = ["sentry", "recipe-sync"] }

[params.organization_slug]
type = "string"
default = "my-org"

[params.project_slug]
type = "string"
default = "backend"

[params.query]
type = "string"
default = "is:unresolved level:error"

[params.jira_project_key]
type = "string"
default = "PROJ"

[params.issue_type]
type = "string"
default = "Bug"
"#;

const RECIPE_LINEAR_TRIAGE_TO_SLACK_TOML: &str = r#"
[pipeline]
name = "linear-triage-to-slack"
description = "Starter recipe that searches Linear issues and posts a Slack triage digest."
version = "1"

[[steps]]
id = "fetch"
operation = "linear.search_issues"
input = { query = "{{params.query}}" }

[[steps]]
id = "notify"
operation = "slack.post_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "Linear triage digest for `{{params.query}}`: {{steps.fetch.output.issues | length}} matching issue(s)." }

[params.query]
type = "string"
default = "login bug"

[params.channel]
type = "string"
default = "C01234567"
"#;

const RECIPE_SLACK_CROSS_POST_GMAIL_DRAFT_TOML: &str = r#"
[pipeline]
name = "slack-cross-post-gmail-draft"
description = "Starter recipe that finds one Slack message set and drafts the relay as email."
version = "1"

[[steps]]
id = "fetch"
operation = "slack.search_messages"
input = { query = "{{params.query}}" }

[[steps]]
id = "relay"
operation = "gmail.create_draft"
depends_on = ["fetch"]
condition = "{{steps.fetch.output.messages.matches | length}} > 0"
input = { to = "{{params.to}}", subject = "{{params.subject}}", body = "Slack relay for `{{params.query}}`: {{steps.fetch.output.messages.matches[0].text}}" }

[params.query]
type = "string"
default = "deployment status"

[params.to]
type = "string"
default = "team@example.com"

[params.subject]
type = "string"
default = "Slack relay"
"#;

const RECIPE_SLACK_INCIDENT_TO_GITHUB_ISSUE_TOML: &str = r#"
[pipeline]
name = "slack-incident-to-github-issue"
description = "Starter recipe that turns a Slack search hit into a GitHub issue draft."
version = "1"

[[steps]]
id = "fetch"
operation = "slack.search_messages"
input = { query = "{{params.query}}" }

[[steps]]
id = "open_issue"
operation = "github.create_issue"
depends_on = ["fetch"]
condition = "{{steps.fetch.output.messages.matches | length}} > 0"
input = { owner = "{{params.owner}}", repo = "{{params.repo}}", title = "{{params.title}}", body = "Slack incident relay for `{{params.query}}`: {{steps.fetch.output.messages.matches[0].text}}" }

[params.query]
type = "string"
default = "incident commander"

[params.owner]
type = "string"
default = "octocat"

[params.repo]
type = "string"
default = "hello-world"

[params.title]
type = "string"
default = "Slack incident relay"
"#;

const RECIPE_SLACK_DIGEST_EMAIL_DRAFT_TOML: &str = r#"
[pipeline]
name = "slack-digest-email-draft"
description = "Starter recipe that converts recent Slack history into a Gmail draft."
version = "1"

[[steps]]
id = "fetch"
operation = "slack.get_channel_history"
input = { channel = "{{params.channel}}", limit = "{{params.limit}}" }

[[steps]]
id = "draft"
operation = "gmail.create_draft"
depends_on = ["fetch"]
input = { to = "{{params.to}}", subject = "{{params.subject}}", body = "Slack digest for {{params.channel}} containing {{steps.fetch.output.messages | length}} message(s)." }

[params.channel]
type = "string"
default = "C01234567"

[params.limit]
type = "integer"
default = 25

[params.to]
type = "string"
default = "team@example.com"

[params.subject]
type = "string"
default = "Slack digest"
"#;

const RECIPE_NOTION_MEETING_NOTES_EMAIL_DRAFT_TOML: &str = r#"
[pipeline]
name = "notion-meeting-notes-email-draft"
description = "Starter recipe that searches Notion meeting notes and drafts an email summary."
version = "1"

[[steps]]
id = "search"
operation = "notion.search"
input = { query = "{{params.query}}" }

[[steps]]
id = "draft"
operation = "gmail.create_draft"
depends_on = ["search"]
input = { to = "{{params.to}}", subject = "{{params.subject}}", body = "Notion search `{{params.query}}` returned {{steps.search.output.result_count}} result(s)." }

[params.query]
type = "string"
default = "meeting notes"

[params.to]
type = "string"
default = "attendees@example.com"

[params.subject]
type = "string"
default = "Meeting notes summary"
"#;

const RECIPE_LOGSEQ_DAILY_NOTES_TO_SLACK_TOML: &str = r#"
[pipeline]
name = "logseq-daily-notes-to-slack"
description = "Starter recipe that loads a Logseq page and posts a Slack digest."
version = "1"

[[steps]]
id = "fetch"
operation = "logseq.blocks.list"
input = { page = "{{params.page}}" }

[[steps]]
id = "notify"
operation = "slack.post_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "Logseq page `{{params.page}}` has {{steps.fetch.output.blocks | length}} block(s)." }

[params.page]
type = "string"
default = "Daily Notes"

[params.channel]
type = "string"
default = "C01234567"
"#;

const RECIPE_HUBSPOT_CONTACTS_TO_SLACK_TOML: &str = r#"
[pipeline]
name = "hubspot-contacts-to-slack"
description = "Starter recipe that lists HubSpot contacts and posts a Slack summary."
version = "1"

[[steps]]
id = "fetch"
operation = "hubspot.contacts.list"
input = { limit = "{{params.limit}}", properties = ["email", "firstname", "lastname", "company"] }

[[steps]]
id = "notify"
operation = "slack.post_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "HubSpot contact digest: {{steps.fetch.output.results | length}} contact(s) in this snapshot." }

[params.limit]
type = "integer"
default = 25

[params.channel]
type = "string"
default = "C01234567"
"#;

const RECIPE_MIXPANEL_SIGNUPS_TO_SLACK_TOML: &str = r#"
[pipeline]
name = "mixpanel-signups-to-slack"
description = "Starter recipe that queries Mixpanel signup events and posts a Slack report."
version = "1"

[[steps]]
id = "fetch"
operation = "mixpanel.events.query"
input = { event = "{{params.event}}", from_date = "{{params.from_date}}", to_date = "{{params.to_date}}" }

[[steps]]
id = "notify"
operation = "slack.post_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "Mixpanel event report for `{{params.event}}`: {{steps.fetch.output.data | length}} row(s) returned." }

[params.event]
type = "string"
default = "signup"

[params.from_date]
type = "string"
default = "2026-03-01"

[params.to_date]
type = "string"
default = "2026-03-07"

[params.channel]
type = "string"
default = "C01234567"
"#;

const RECIPE_S3_BUCKET_AUDIT_TO_SLACK_TOML: &str = r#"
[pipeline]
name = "s3-bucket-audit-to-slack"
description = "Starter recipe that lists S3 objects and posts a Slack audit summary."
version = "1"

[[steps]]
id = "fetch"
operation = "s3.list_objects"
input = { bucket = "{{params.bucket}}", prefix = "{{params.prefix}}", max_keys = "{{params.max_keys}}" }

[[steps]]
id = "notify"
operation = "slack.post_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "S3 audit for s3://{{params.bucket}}/{{params.prefix}} -> {{steps.fetch.output.contents | length}} object(s)." }

[params.bucket]
type = "string"
default = "example-bucket"

[params.prefix]
type = "string"
default = "exports/"

[params.max_keys]
type = "integer"
default = 100

[params.channel]
type = "string"
default = "C01234567"
"#;

const RECIPE_GCAL_AGENDA_TO_SLACK_TOML: &str = r#"
[pipeline]
name = "gcal-agenda-to-slack"
description = "Starter recipe that loads an agenda window from Google Calendar and posts a Slack summary."
version = "1"

[[steps]]
id = "fetch"
operation = "google-calendar.gcal.list_events"
input = { calendar_id = "{{params.calendar_id}}", time_min = "{{params.time_min}}", time_max = "{{params.time_max}}" }

[[steps]]
id = "notify"
operation = "slack.post_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "Agenda for {{params.calendar_id}} between {{params.time_min}} and {{params.time_max}} includes {{steps.fetch.output.events | length}} event(s) on this page." }

[params.calendar_id]
type = "string"
default = "primary"

[params.time_min]
type = "string"
default = "2026-03-09T09:00:00Z"

[params.time_max]
type = "string"
default = "2026-03-09T17:00:00Z"

[params.channel]
type = "string"
default = "C01234567"
"#;

const RECIPE_LLM_BUDGET_TO_SLACK_TOML: &str = r#"
[pipeline]
name = "llm-budget-to-slack"
description = "Starter recipe that reads LLM Router budget state and posts a Slack alert."
version = "1"

[[steps]]
id = "fetch"
operation = "llm-router.get_budget"

[[steps]]
id = "notify"
operation = "slack.post_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "LLM budget report: remaining={{steps.fetch.output.remaining_usd}} USD, spent={{steps.fetch.output.spent_usd}} USD." }

[params.channel]
type = "string"
default = "C01234567"
"#;

static BUILTIN_RECIPES: &[BuiltInRecipeSpec] = &[
    BuiltInRecipeSpec {
        slug: "github-open-issues-to-slack",
        title: "GitHub Open Issues to Slack",
        category: "development",
        summary: "Search matching GitHub issues and post a Slack summary.",
        required_connectors: &["github", "slack"],
        pipeline_toml: RECIPE_GITHUB_OPEN_ISSUES_TO_SLACK_TOML,
    },
    BuiltInRecipeSpec {
        slug: "github-pr-review-notify",
        title: "GitHub PR Review Notify",
        category: "development",
        summary: "Inspect one pull request and post a review prompt to Slack.",
        required_connectors: &["github", "slack"],
        pipeline_toml: RECIPE_GITHUB_PR_REVIEW_NOTIFY_TOML,
    },
    BuiltInRecipeSpec {
        slug: "jira-backlog-to-slack",
        title: "Jira Backlog to Slack",
        category: "development",
        summary: "Search Jira backlog work and publish a Slack digest.",
        required_connectors: &["jira", "slack"],
        pipeline_toml: RECIPE_JIRA_BACKLOG_TO_SLACK_TOML,
    },
    BuiltInRecipeSpec {
        slug: "sentry-issue-to-jira",
        title: "Sentry Issue to Jira",
        category: "development",
        summary: "Search Sentry issues and draft a Jira ticket.",
        required_connectors: &["sentry", "jira"],
        pipeline_toml: RECIPE_SENTRY_ISSUE_TO_JIRA_TOML,
    },
    BuiltInRecipeSpec {
        slug: "linear-triage-to-slack",
        title: "Linear Triage to Slack",
        category: "development",
        summary: "Search Linear issues and post a Slack triage digest.",
        required_connectors: &["linear", "slack"],
        pipeline_toml: RECIPE_LINEAR_TRIAGE_TO_SLACK_TOML,
    },
    BuiltInRecipeSpec {
        slug: "slack-cross-post-gmail-draft",
        title: "Slack Cross-Post Email Draft",
        category: "communication",
        summary: "Relay a Slack search digest into a Gmail draft.",
        required_connectors: &["slack", "gmail"],
        pipeline_toml: RECIPE_SLACK_CROSS_POST_GMAIL_DRAFT_TOML,
    },
    BuiltInRecipeSpec {
        slug: "slack-incident-to-github-issue",
        title: "Slack Incident to GitHub Issue",
        category: "development",
        summary: "Turn a Slack search digest into a GitHub issue draft.",
        required_connectors: &["slack", "github"],
        pipeline_toml: RECIPE_SLACK_INCIDENT_TO_GITHUB_ISSUE_TOML,
    },
    BuiltInRecipeSpec {
        slug: "slack-digest-email-draft",
        title: "Slack Digest Email Draft",
        category: "communication",
        summary: "Turn recent Slack history into a Gmail draft.",
        required_connectors: &["slack", "gmail"],
        pipeline_toml: RECIPE_SLACK_DIGEST_EMAIL_DRAFT_TOML,
    },
    BuiltInRecipeSpec {
        slug: "notion-meeting-notes-email-draft",
        title: "Notion Meeting Notes Email Draft",
        category: "communication",
        summary: "Search Notion notes and draft an email recap.",
        required_connectors: &["notion", "gmail"],
        pipeline_toml: RECIPE_NOTION_MEETING_NOTES_EMAIL_DRAFT_TOML,
    },
    BuiltInRecipeSpec {
        slug: "logseq-daily-notes-to-slack",
        title: "Logseq Daily Notes to Slack",
        category: "communication",
        summary: "Digest a Logseq page and post the result to Slack.",
        required_connectors: &["logseq", "slack"],
        pipeline_toml: RECIPE_LOGSEQ_DAILY_NOTES_TO_SLACK_TOML,
    },
    BuiltInRecipeSpec {
        slug: "hubspot-contacts-to-slack",
        title: "HubSpot Contacts to Slack",
        category: "data",
        summary: "List HubSpot contacts and post a summary to Slack.",
        required_connectors: &["hubspot", "slack"],
        pipeline_toml: RECIPE_HUBSPOT_CONTACTS_TO_SLACK_TOML,
    },
    BuiltInRecipeSpec {
        slug: "mixpanel-signups-to-slack",
        title: "Mixpanel Signups to Slack",
        category: "data",
        summary: "Query Mixpanel events and publish a Slack report.",
        required_connectors: &["mixpanel", "slack"],
        pipeline_toml: RECIPE_MIXPANEL_SIGNUPS_TO_SLACK_TOML,
    },
    BuiltInRecipeSpec {
        slug: "s3-bucket-audit-to-slack",
        title: "S3 Bucket Audit to Slack",
        category: "data",
        summary: "List S3 objects and post an audit digest to Slack.",
        required_connectors: &["s3", "slack"],
        pipeline_toml: RECIPE_S3_BUCKET_AUDIT_TO_SLACK_TOML,
    },
    BuiltInRecipeSpec {
        slug: "gcal-agenda-to-slack",
        title: "Google Calendar Agenda to Slack",
        category: "data",
        summary: "List events from Google Calendar and post an agenda summary.",
        required_connectors: &["google-calendar", "slack"],
        pipeline_toml: RECIPE_GCAL_AGENDA_TO_SLACK_TOML,
    },
    BuiltInRecipeSpec {
        slug: "llm-budget-to-slack",
        title: "LLM Budget to Slack",
        category: "operations",
        summary: "Fetch LLM Router budget state and post an alert to Slack.",
        required_connectors: &["llm-router", "slack"],
        pipeline_toml: RECIPE_LLM_BUDGET_TO_SLACK_TOML,
    },
];

#[derive(Debug, Clone)]
pub struct PipelineRoots {
    pub project: PathBuf,
    pub user: Option<PathBuf>,
}

#[derive(Debug)]
struct RenderedTemplate {
    text: String,
    unresolved: Vec<String>,
}

#[derive(Debug)]
struct RenderedValue {
    value: Value,
    unresolved: Vec<String>,
}

#[derive(Debug, Default)]
struct RateLimitImpactAccumulator {
    min_calls: u32,
    max_calls: u32,
    conditional: bool,
    steps: BTreeSet<String>,
    rate_limits: Vec<RateLimitSummary>,
}

fn default_pipeline_input() -> toml::Value {
    toml::Value::Table(toml::map::Map::new())
}

fn builtin_recipe_export_path(slug: &str) -> String {
    format!(".fwc/pipelines/{slug}.toml")
}

fn parse_builtin_recipe_spec(spec: &BuiltInRecipeSpec) -> Result<BuiltInRecipe, String> {
    let definition = parse_pipeline_definition(spec.pipeline_toml)?;
    let validation = validate_pipeline_definition(&definition);

    Ok(BuiltInRecipe {
        slug: spec.slug.to_owned(),
        title: spec.title.to_owned(),
        category: spec.category.to_owned(),
        summary: spec.summary.to_owned(),
        required_connectors: spec
            .required_connectors
            .iter()
            .map(|connector| (*connector).to_owned())
            .collect(),
        export_path: builtin_recipe_export_path(spec.slug),
        definition,
        validation,
        toml: spec.pipeline_toml.trim_start().to_owned(),
    })
}

#[must_use]
pub fn builtin_recipe_slugs() -> Vec<&'static str> {
    BUILTIN_RECIPES.iter().map(|spec| spec.slug).collect()
}

#[must_use]
pub fn builtin_recipe_summaries() -> Vec<BuiltInRecipeSummary> {
    let mut summaries = BUILTIN_RECIPES
        .iter()
        .map(|spec| match parse_builtin_recipe_spec(spec) {
            Ok(recipe) => BuiltInRecipeSummary {
                slug: recipe.slug,
                title: recipe.title,
                category: recipe.category,
                summary: recipe.summary,
                required_connectors: recipe.required_connectors,
                export_path: recipe.export_path,
                step_count: recipe.definition.steps.len(),
                valid: recipe.validation.valid,
                errors: recipe.validation.errors,
            },
            Err(error) => BuiltInRecipeSummary {
                slug: spec.slug.to_owned(),
                title: spec.title.to_owned(),
                category: spec.category.to_owned(),
                summary: spec.summary.to_owned(),
                required_connectors: spec
                    .required_connectors
                    .iter()
                    .map(|connector| (*connector).to_owned())
                    .collect(),
                export_path: builtin_recipe_export_path(spec.slug),
                step_count: 0,
                valid: false,
                errors: vec![error],
            },
        })
        .collect::<Vec<_>>();

    summaries.sort_by(|left, right| {
        left.category
            .cmp(&right.category)
            .then(left.slug.cmp(&right.slug))
    });
    summaries
}

///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn load_builtin_recipe(reference: &str) -> Result<BuiltInRecipe, String> {
    let spec = BUILTIN_RECIPES
        .iter()
        .find(|spec| spec.slug == reference)
        .ok_or_else(|| format!("no built-in recipe named `{reference}` was found"))?;
    parse_builtin_recipe_spec(spec)
}

///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn parse_pipeline_definition(content: &str) -> Result<PipelineDefinition, String> {
    toml::from_str(content).map_err(|error| format!("invalid pipeline TOML: {error}"))
}

#[must_use]
pub fn validate_pipeline_definition(definition: &PipelineDefinition) -> PipelineValidation {
    validate_pipeline_graph(&pipeline_with_dependencies(definition))
}

fn validate_pipeline_graph(definition: &PipelineDefinition) -> PipelineValidation {
    let mut errors = Vec::new();

    if definition.pipeline.name.trim().is_empty() {
        errors.push("pipeline.name must not be empty".to_owned());
    }

    if definition
        .pipeline
        .timeout_ms
        .is_some_and(|value| !(1..=budget::MAX_WORKFLOW_TIMEOUT_MS).contains(&value))
    {
        errors.push(format!(
            "pipeline.timeout_ms must be between 1 and {} milliseconds",
            budget::MAX_WORKFLOW_TIMEOUT_MS
        ));
    }

    if definition.steps.is_empty() {
        errors.push("pipeline must declare at least one [[steps]] entry".to_owned());
    }

    let mut seen_step_ids = BTreeSet::new();
    for step in &definition.steps {
        if let PipelineErrorPolicy::Retry(count) = &step.on_error
            && !(1..=MAX_PIPELINE_RETRIES).contains(count)
        {
            errors.push(format!(
                "step `{}` on_error retry count must be between 1 and {MAX_PIPELINE_RETRIES}",
                step.id
            ));
        }
        if step
            .timeout_ms
            .is_some_and(|value| !(1..=budget::MAX_STEP_TIMEOUT_MS).contains(&value))
        {
            errors.push(format!(
                "step `{}` timeout_ms must be between 1 and {} milliseconds",
                step.id,
                budget::MAX_STEP_TIMEOUT_MS
            ));
        }
        if step.id.trim().is_empty() {
            errors.push("every pipeline step needs a non-empty id".to_owned());
        }
        if step.operation.trim().is_empty() {
            errors.push(format!(
                "step `{}` must declare a non-empty operation",
                step.id
            ));
        }
        if !seen_step_ids.insert(step.id.clone()) {
            errors.push(format!("duplicate pipeline step id `{}`", step.id));
        }
    }

    let known_steps = definition
        .steps
        .iter()
        .map(|step| step.id.as_str())
        .collect::<BTreeSet<_>>();
    for step in &definition.steps {
        for dependency in &step.depends_on {
            if dependency == &step.id {
                errors.push(format!("step `{}` cannot depend on itself", step.id));
            } else if !known_steps.contains(dependency.as_str()) {
                errors.push(format!(
                    "step `{}` depends on unknown step `{dependency}`",
                    step.id
                ));
            }
        }
    }
    let triggers = match resolve_pipeline_triggers(definition) {
        Ok(triggers) => triggers,
        Err(trigger_errors) => {
            errors.extend(trigger_errors);
            BTreeMap::new()
        }
    };

    for (name, spec) in &definition.params {
        if name.trim().is_empty() {
            errors.push("parameter names must not be empty".to_owned());
        }
        if !is_supported_param_type(&spec.type_name) {
            errors.push(format!(
                "parameter `{name}` uses unsupported type `{}`",
                spec.type_name
            ));
        }
        if let Some(default) = &spec.default {
            match toml_to_json(default) {
                Ok(value) if !value_matches_type(&value, &spec.type_name) => errors.push(format!(
                    "parameter `{name}` has a default value that does not match type `{}`",
                    spec.type_name
                )),
                Err(error) => errors.push(format!(
                    "parameter `{name}` default value could not be serialized: {error}"
                )),
                Ok(_) => {}
            }
        }
    }

    let execution_order = if errors.is_empty() {
        match compute_execution_order(definition, &triggers) {
            Ok(order) => order,
            Err(error) => {
                errors.push(error);
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    PipelineValidation {
        valid: errors.is_empty(),
        errors,
        execution_order,
    }
}

///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn bind_pipeline_params(
    definition: &PipelineDefinition,
    raw_params: &[String],
) -> Result<BTreeMap<String, PipelineParamBinding>, Vec<String>> {
    let mut errors = Vec::new();
    let mut cli_params = BTreeMap::new();

    for raw in raw_params {
        let Some((key, raw_value)) = raw.split_once('=') else {
            errors.push(format!(
                "invalid `--param` value `{raw}`; expected KEY=VALUE"
            ));
            continue;
        };

        if !definition.params.contains_key(key) {
            errors.push(format!("unknown pipeline parameter `{key}`"));
            continue;
        }

        cli_params.insert(key.to_owned(), parse_cli_param_value(raw_value));
    }

    let mut bindings = BTreeMap::new();
    for (name, spec) in &definition.params {
        let (source, value) = if let Some(value) = cli_params.remove(name) {
            ("cli".to_owned(), value)
        } else if let Some(default) = &spec.default {
            match toml_to_json(default) {
                Ok(value) => ("default".to_owned(), value),
                Err(error) => {
                    errors.push(format!(
                        "parameter `{name}` default value could not be serialized: {error}"
                    ));
                    continue;
                }
            }
        } else if spec.required {
            errors.push(format!("missing required pipeline parameter `{name}`"));
            continue;
        } else {
            continue;
        };

        if !value_matches_type(&value, &spec.type_name) {
            errors.push(format!(
                "parameter `{name}` expected type `{}` but received {}",
                spec.type_name,
                json_type_name(&value)
            ));
            continue;
        }

        bindings.insert(
            name.clone(),
            PipelineParamBinding {
                declared_type: spec.type_name.clone(),
                source,
                value,
            },
        );
    }

    if errors.is_empty() {
        Ok(bindings)
    } else {
        Err(errors)
    }
}

///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn build_pipeline_plan(
    definition: &PipelineDefinition,
    params: &BTreeMap<String, PipelineParamBinding>,
) -> Result<PipelinePlan, String> {
    let definition = pipeline_with_dependencies(definition);
    let validation = validate_pipeline_graph(&definition);
    if !validation.valid {
        return Err(validation.errors.join("; "));
    }
    let execution_order = validation.execution_order;
    let triggers = resolve_pipeline_triggers(&definition).map_err(|errors| errors.join("; "))?;
    let steps_by_id = definition
        .steps
        .iter()
        .map(|step| (step.id.as_str(), step))
        .collect::<BTreeMap<_, _>>();
    let param_values = params
        .iter()
        .map(|(name, binding)| (name.clone(), binding.value.clone()))
        .collect::<BTreeMap<_, _>>();

    let mut steps = Vec::with_capacity(execution_order.len());
    for step_id in &execution_order {
        let step = steps_by_id
            .get(step_id.as_str())
            .ok_or_else(|| format!("pipeline step `{step_id}` disappeared during planning"))?;
        let input = toml_to_json(&step.input)?;
        let rendered_input = render_value_with_params(input.clone(), &param_values);
        let (condition, unresolved_condition_templates) =
            step.condition
                .as_deref()
                .map_or((None, Vec::new()), |template| {
                    let rendered = render_template_with_params(template, &param_values);
                    (Some(rendered.text), rendered.unresolved)
                });

        steps.push(PlannedPipelineStep {
            id: step.id.clone(),
            operation: step.operation.clone(),
            timeout_ms: step.timeout_ms,
            lease_seq: step.lease_seq,
            depends_on: step.depends_on.clone(),
            on_error: step.on_error.clone(),
            trigger: triggers
                .get(step.id.as_str())
                .map(|source| PipelineTrigger::OnError((*source).to_owned())),
            input_template: input,
            input: rendered_input.value,
            unresolved_templates: rendered_input.unresolved,
            condition_template: step.condition.clone(),
            condition,
            unresolved_condition_templates,
        });
    }

    Ok(PipelinePlan {
        name: definition.pipeline.name.clone(),
        timeout_ms: definition.pipeline.timeout_ms,
        description: definition.pipeline.description.clone(),
        version: definition.pipeline.version.clone(),
        step_count: definition.steps.len(),
        execution_order,
        params: params.clone(),
        steps,
    })
}

#[allow(clippy::too_many_lines)]
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn estimate_pipeline(
    plan: &PipelinePlan,
    operations: &BTreeMap<String, PipelineOperationMetadata>,
) -> Result<PipelineEstimate, String> {
    let mut step_estimates = Vec::with_capacity(plan.steps.len());
    let mut required_capabilities = BTreeSet::new();
    let mut required_approvals = Vec::new();
    let mut rate_limit_impact = BTreeMap::<String, RateLimitImpactAccumulator>::new();
    let mut conditional_steps = Vec::new();
    let mut retry_steps = Vec::new();
    let mut steps_without_declared_limits = Vec::new();
    let mut steps_with_unknown_rate_limits = Vec::new();
    let mut total_min_calls = 0u32;
    let mut total_max_calls = 0u32;
    let mut highest_risk = "low".to_owned();
    let mut highest_safety_tier = "safe".to_owned();
    let mut highest_risk_steps = Vec::new();

    for step in &plan.steps {
        let metadata = operations.get(&step.operation).ok_or_else(|| {
            format!(
                "pipeline estimate is missing manifest metadata for step `{}` (`{}`)",
                step.id, step.operation
            )
        })?;
        let estimated_api_calls = estimated_api_calls(
            step.condition.is_some() || step.trigger.is_some(),
            &step.on_error,
        );

        total_min_calls += estimated_api_calls.min;
        total_max_calls += estimated_api_calls.max;
        required_capabilities.insert(metadata.capability.clone());

        if estimated_api_calls.conditional {
            conditional_steps.push(step.id.clone());
        }
        if step.on_error.max_retries() > 0 {
            retry_steps.push(step.id.clone());
        }
        match metadata.rate_limits.as_ref() {
            Some(rate_limits) if rate_limits.is_empty() => {
                steps_without_declared_limits.push(step.id.clone());
            }
            None => steps_with_unknown_rate_limits.push(step.id.clone()),
            Some(_) => {}
        }
        if metadata.requires_approval {
            required_approvals.push(PipelineApprovalRequirement {
                step_id: step.id.clone(),
                operation: step.operation.clone(),
                capability: metadata.capability.clone(),
                mode: metadata.approval_mode.clone(),
            });
        }

        let risk_rank = pipeline_risk_rank(&metadata.risk_level);
        let highest_risk_rank = pipeline_risk_rank(&highest_risk);
        if risk_rank > highest_risk_rank {
            highest_risk.clone_from(&metadata.risk_level);
            highest_risk_steps = vec![step.id.clone()];
        } else if risk_rank == highest_risk_rank {
            highest_risk_steps.push(step.id.clone());
        }

        if pipeline_safety_tier_rank(&metadata.safety_tier)
            > pipeline_safety_tier_rank(&highest_safety_tier)
        {
            highest_safety_tier.clone_from(&metadata.safety_tier);
        }

        let impact = rate_limit_impact
            .entry(metadata.capability.clone())
            .or_default();
        impact.min_calls += estimated_api_calls.min;
        impact.max_calls += estimated_api_calls.max;
        impact.conditional |= estimated_api_calls.conditional;
        impact.steps.insert(step.id.clone());
        if let Some(rate_limits) = metadata.rate_limits.as_ref() {
            for rate_limit in rate_limits {
                push_unique_rate_limit(&mut impact.rate_limits, rate_limit);
            }
        }

        step_estimates.push(PipelineStepEstimate {
            id: step.id.clone(),
            operation: step.operation.clone(),
            on_error: step.on_error.clone(),
            trigger: step.trigger.clone(),
            connector: metadata.connector.clone(),
            selector: metadata.selector.clone(),
            canonical_id: metadata.canonical_id.clone(),
            capability: metadata.capability.clone(),
            risk_level: metadata.risk_level.clone(),
            safety_tier: metadata.safety_tier.clone(),
            requires_approval: metadata.requires_approval,
            approval_mode: metadata.approval_mode.clone(),
            estimated_api_calls,
            condition: step.condition.clone(),
            rate_limits: metadata.rate_limits.clone(),
        });
    }

    let mut notes = vec![
        "Rate-limit impact is derived from manifest-declared ceilings, not live remaining quota, because host-backed counters are not wired yet."
            .to_owned(),
    ];
    if !conditional_steps.is_empty() {
        notes.push(format!(
            "Conditional steps have a minimum of zero API calls because dry-run cannot evaluate runtime predicates or failure triggers without real upstream outcomes: {}.",
            conditional_steps.join(", ")
        ));
    }
    if !retry_steps.is_empty() {
        notes.push(format!(
            "Maximum API-call counts include every configured retry. Live retries still require an eligible definitive error, safe operation semantics and remaining execution budget: {}.",
            retry_steps.join(", ")
        ));
    }
    if !steps_without_declared_limits.is_empty() {
        notes.push(format!(
            "These steps do not declare manifest-backed rate limits, so impact is estimated only by API-call count: {}.",
            steps_without_declared_limits.join(", ")
        ));
    }
    if !steps_with_unknown_rate_limits.is_empty() {
        notes.push(format!(
            "These steps did not surface trustworthy rate-limit metadata from the selected source, so `fwc` left their limit state unknown instead of assuming no limits: {}.",
            steps_with_unknown_rate_limits.join(", ")
        ));
    }

    let estimated_api_calls = EstimatedApiCalls {
        min: total_min_calls,
        max: total_max_calls,
        summary: estimated_api_call_summary(total_min_calls, total_max_calls),
        conditional: !conditional_steps.is_empty(),
    };
    let risk_assessment = PipelineRiskAssessment {
        level: highest_risk,
        highest_safety_tier,
        summary: pipeline_risk_summary(&highest_risk_steps, &step_estimates),
        steps: highest_risk_steps,
    };
    let rate_limit_impact = rate_limit_impact
        .into_iter()
        .map(|(capability, impact)| PipelineRateLimitImpact {
            capability,
            estimated_api_calls: EstimatedApiCalls {
                min: impact.min_calls,
                max: impact.max_calls,
                summary: estimated_api_call_summary(impact.min_calls, impact.max_calls),
                conditional: impact.conditional,
            },
            steps: impact.steps.into_iter().collect(),
            rate_limits: impact.rate_limits,
        })
        .collect();

    Ok(PipelineEstimate {
        step_count: plan.step_count,
        estimated_api_calls,
        risk_assessment,
        required_capabilities: required_capabilities.into_iter().collect(),
        required_approvals,
        rate_limit_impact,
        steps: step_estimates,
        notes,
    })
}

pub fn default_pipeline_roots(cwd: &Path) -> PipelineRoots {
    let project = cwd.join(".fwc").join("pipelines");
    let user = std::env::var("HOME")
        .ok()
        .map(PathBuf::from)
        .map(|home| home.join(".fwc").join("pipelines"));
    PipelineRoots { project, user }
}

///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn discover_pipelines(roots: &PipelineRoots) -> Result<Vec<DiscoveredPipeline>, String> {
    let mut directories = vec![("project".to_owned(), roots.project.clone())];
    if let Some(user_root) = &roots.user {
        if user_root != &roots.project {
            directories.push(("user".to_owned(), user_root.clone()));
        }
    }
    discover_pipelines_in_directories(&directories)
}

///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn resolve_pipeline_reference(
    reference: &str,
    roots: &PipelineRoots,
) -> Result<PathBuf, String> {
    let candidate = PathBuf::from(reference);
    if candidate.is_absolute()
        || reference.contains(std::path::MAIN_SEPARATOR)
        || reference.contains('/')
        || Path::new(reference)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
    {
        if candidate.is_file() {
            return Ok(candidate);
        }
        return Err(format!("pipeline file `{reference}` was not found"));
    }

    let matches = discover_pipelines(roots)?
        .into_iter()
        .filter(|pipeline| {
            if pipeline.name == reference {
                return true;
            }
            Path::new(&pipeline.path)
                .file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|stem| stem == reference)
        })
        .collect::<Vec<_>>();

    match matches.as_slice() {
        [] => Err(format!(
            "no pipeline named `{reference}` was found in the project or user pipeline directories"
        )),
        [pipeline] => Ok(PathBuf::from(&pipeline.path)),
        many => Err(format!(
            "pipeline reference `{reference}` is ambiguous; matches: {}",
            many.iter()
                .map(|pipeline| pipeline.path.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn discover_pipelines_in_directories(
    directories: &[(String, PathBuf)],
) -> Result<Vec<DiscoveredPipeline>, String> {
    let mut discovered = Vec::new();

    for (scope, root) in directories {
        if !root.exists() {
            continue;
        }
        let entries = std::fs::read_dir(root).map_err(|error| {
            format!(
                "failed to read pipeline directory `{}`: {error}",
                root.display()
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!(
                    "failed to read a pipeline entry under `{}`: {error}",
                    root.display()
                )
            })?;
            let path = entry.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("toml") {
                continue;
            }

            let content = match std::fs::read_to_string(&path) {
                Ok(content) => content,
                Err(error) => {
                    discovered.push(DiscoveredPipeline {
                        name: path
                            .file_stem()
                            .and_then(std::ffi::OsStr::to_str)
                            .unwrap_or("unknown")
                            .to_owned(),
                        path: path.display().to_string(),
                        scope: scope.clone(),
                        description: None,
                        version: None,
                        step_count: 0,
                        valid: false,
                        errors: vec![format!(
                            "failed to read pipeline file `{}`: {error}",
                            path.display()
                        )],
                    });
                    continue;
                }
            };

            match parse_pipeline_definition(&content) {
                Ok(definition) => {
                    let validation = validate_pipeline_definition(&definition);
                    discovered.push(DiscoveredPipeline {
                        name: definition.pipeline.name.clone(),
                        path: path.display().to_string(),
                        scope: scope.clone(),
                        description: definition.pipeline.description.clone(),
                        version: definition.pipeline.version.clone(),
                        step_count: definition.steps.len(),
                        valid: validation.valid,
                        errors: validation.errors,
                    });
                }
                Err(error) => discovered.push(DiscoveredPipeline {
                    name: path
                        .file_stem()
                        .and_then(std::ffi::OsStr::to_str)
                        .unwrap_or("unknown")
                        .to_owned(),
                    path: path.display().to_string(),
                    scope: scope.clone(),
                    description: None,
                    version: None,
                    step_count: 0,
                    valid: false,
                    errors: vec![error],
                }),
            }
        }
    }

    discovered.sort_by(|left, right| {
        left.scope
            .cmp(&right.scope)
            .then(left.name.cmp(&right.name))
            .then(left.path.cmp(&right.path))
    });

    Ok(discovered)
}

/// Resolve explicit triggers and fallback shorthand into one unambiguous source
/// per branch. These edges order execution but are not success dependencies.
fn resolve_pipeline_triggers(
    definition: &PipelineDefinition,
) -> Result<BTreeMap<&str, &str>, Vec<String>> {
    let steps = definition
        .steps
        .iter()
        .map(|step| (step.id.as_str(), step))
        .collect::<BTreeMap<_, _>>();
    let mut triggers = BTreeMap::new();
    let mut fallback_sources = BTreeMap::new();
    let mut errors = Vec::new();

    for step in &definition.steps {
        if let Some(trigger) = &step.trigger {
            let source = trigger.source_step();
            if !valid_failure_step_reference(source) {
                errors.push(format!(
                    "step `{}` trigger needs a source id using letters, digits, underscores or hyphens",
                    step.id
                ));
            } else if source == step.id {
                errors.push(format!("step `{}` cannot trigger on itself", step.id));
            } else if !steps.contains_key(source) {
                errors.push(format!(
                    "step `{}` trigger references unknown step `{source}`",
                    step.id
                ));
            } else {
                triggers.insert(step.id.as_str(), source);
            }
        }
    }

    for step in &definition.steps {
        if let PipelineErrorPolicy::Fallback(target) = &step.on_error {
            if !valid_failure_step_reference(target) || !valid_failure_step_reference(&step.id) {
                errors.push(format!(
                    "step `{}` fallback needs source and target ids using letters, digits, underscores or hyphens",
                    step.id
                ));
                continue;
            }
            if target == &step.id {
                errors.push(format!("step `{}` cannot fall back to itself", step.id));
                continue;
            }
            if !steps.contains_key(target.as_str()) {
                errors.push(format!(
                    "step `{}` fallback references unknown step `{target}`",
                    step.id
                ));
                continue;
            }
            if let Some(prior_source) = fallback_sources.insert(target.as_str(), step.id.as_str()) {
                errors.push(format!(
                    "fallback step `{target}` has multiple sources: `{prior_source}` and `{}`",
                    step.id
                ));
                continue;
            }
            if let Some(source) = triggers.get(target.as_str()) {
                if *source != step.id {
                    errors.push(format!(
                        "fallback step `{target}` trigger on `{source}` conflicts with source `{}`",
                        step.id
                    ));
                }
            } else {
                triggers.insert(target.as_str(), step.id.as_str());
            }
        }
    }

    for (target, source) in &triggers {
        let mut pending = vec![*target];
        let mut visited = BTreeSet::new();
        let mut depends_on_source = false;
        while let Some(step_id) = pending.pop() {
            if !visited.insert(step_id) {
                continue;
            }
            let Some(step) = steps.get(step_id) else {
                continue;
            };
            for dependency in &step.depends_on {
                if dependency.as_str() == *source {
                    depends_on_source = true;
                    break;
                }
                pending.push(dependency.as_str());
            }
            if depends_on_source {
                break;
            }
        }
        if depends_on_source {
            errors.push(format!(
                "failure-triggered step `{target}` cannot also depend on successful source `{source}`; its trigger already supplies ordering"
            ));
        }
    }

    if errors.is_empty() {
        Ok(triggers)
    } else {
        Err(errors)
    }
}

fn compute_execution_order(
    definition: &PipelineDefinition,
    triggers: &BTreeMap<&str, &str>,
) -> Result<Vec<String>, String> {
    let steps = definition
        .steps
        .iter()
        .map(|step| (step.id.as_str(), step))
        .collect::<BTreeMap<_, _>>();
    let mut states = BTreeMap::new();
    let mut stack = Vec::new();
    let mut order = Vec::new();

    for step in &definition.steps {
        visit_step(
            step.id.as_str(),
            &steps,
            triggers,
            &mut states,
            &mut stack,
            &mut order,
        )?;
    }

    Ok(order)
}

fn visit_step<'a>(
    step_id: &'a str,
    steps: &BTreeMap<&'a str, &'a PipelineStep>,
    triggers: &BTreeMap<&'a str, &'a str>,
    states: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
    order: &mut Vec<String>,
) -> Result<(), String> {
    match states.get(step_id).copied() {
        Some(1) => {
            let cycle_start = stack
                .iter()
                .position(|candidate| *candidate == step_id)
                .unwrap_or(0);
            let mut cycle = stack[cycle_start..]
                .iter()
                .map(|step| (*step).to_owned())
                .collect::<Vec<_>>();
            cycle.push(step_id.to_owned());
            return Err(format!(
                "pipeline step dependency cycle detected: {}",
                cycle.join(" -> ")
            ));
        }
        Some(2) => return Ok(()),
        _ => {}
    }

    let step = steps
        .get(step_id)
        .ok_or_else(|| format!("unknown pipeline step `{step_id}`"))?;
    states.insert(step_id, 1);
    stack.push(step_id);

    for dependency in &step.depends_on {
        visit_step(dependency.as_str(), steps, triggers, states, stack, order)?;
    }
    if let Some(source) = triggers.get(step_id) {
        visit_step(source, steps, triggers, states, stack, order)?;
    }

    stack.pop();
    states.insert(step_id, 2);
    order.push(step_id.to_owned());
    Ok(())
}

fn estimated_api_calls(conditional: bool, policy: &PipelineErrorPolicy) -> EstimatedApiCalls {
    let min = u32::from(!conditional);
    let max = 1u32.saturating_add(policy.max_retries());
    EstimatedApiCalls {
        min,
        max,
        summary: estimated_api_call_summary(min, max),
        conditional,
    }
}

fn estimated_api_call_summary(min: u32, max: u32) -> String {
    if min == max {
        let noun = if min == 1 { "API call" } else { "API calls" };
        format!("~{min} {noun}")
    } else {
        format!("~{min}-{max} API calls")
    }
}

fn pipeline_risk_summary(steps: &[String], step_estimates: &[PipelineStepEstimate]) -> String {
    let Some(first_step) = steps.first() else {
        return "Risk assessment unavailable because no pipeline steps were estimated.".to_owned();
    };
    let level = step_estimates
        .iter()
        .find(|step| step.id == *first_step)
        .map_or_else(
            || "UNKNOWN".to_owned(),
            |step| step.risk_level.to_ascii_uppercase(),
        );

    match steps {
        [step] => format!("{level} risk because step `{step}` is the highest-risk operation."),
        _ => format!(
            "{level} risk because these steps share the highest-risk operations: {}.",
            steps
                .iter()
                .map(|step| format!("`{step}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn pipeline_risk_rank(level: &str) -> u8 {
    match level {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

fn pipeline_safety_tier_rank(tier: &str) -> u8 {
    match tier {
        "safe" => 1,
        "risky" => 2,
        "dangerous" => 3,
        "critical" => 4,
        "forbidden" => 5,
        _ => 0,
    }
}

fn push_unique_rate_limit(target: &mut Vec<RateLimitSummary>, candidate: &RateLimitSummary) {
    let already_present = target.iter().any(|existing| {
        existing.scope == candidate.scope
            && existing.requests == candidate.requests
            && existing.window == candidate.window
    });
    if !already_present {
        target.push(candidate.clone());
    }
}

fn render_value_with_params(value: Value, params: &BTreeMap<String, Value>) -> RenderedValue {
    match value {
        Value::String(template) => {
            if let Some(placeholder) = exact_template_placeholder(&template)
                && placeholder.starts_with("params.")
                && !placeholder.contains('|')
                && !placeholder.contains(' ')
            {
                let unresolved_placeholder = placeholder.to_owned();
                let context = params_render_context(params);
                if let Some(value) = resolve_json_path(&context, placeholder) {
                    return RenderedValue {
                        value,
                        unresolved: Vec::new(),
                    };
                }

                return RenderedValue {
                    value: Value::String(template),
                    unresolved: vec![unresolved_placeholder],
                };
            }
            let rendered = render_template_with_params(&template, params);
            RenderedValue {
                value: Value::String(rendered.text),
                unresolved: rendered.unresolved,
            }
        }
        Value::Array(items) => {
            let mut unresolved = Vec::new();
            let mut rendered_items = Vec::with_capacity(items.len());
            for item in items {
                let rendered = render_value_with_params(item, params);
                unresolved.extend(rendered.unresolved);
                rendered_items.push(rendered.value);
            }
            RenderedValue {
                value: Value::Array(rendered_items),
                unresolved,
            }
        }
        Value::Object(fields) => {
            let mut unresolved = Vec::new();
            let mut rendered_fields = Map::new();
            for (key, field) in fields {
                let rendered = render_value_with_params(field, params);
                unresolved.extend(rendered.unresolved);
                rendered_fields.insert(key, rendered.value);
            }
            RenderedValue {
                value: Value::Object(rendered_fields),
                unresolved,
            }
        }
        primitive => RenderedValue {
            value: primitive,
            unresolved: Vec::new(),
        },
    }
}

fn exact_template_placeholder(template: &str) -> Option<&str> {
    let inner = template.strip_prefix("{{")?.strip_suffix("}}")?;
    (!inner.contains("{{") && !inner.contains("}}")).then_some(inner.trim())
}

fn params_render_context(params: &BTreeMap<String, Value>) -> Value {
    Value::Object(Map::from_iter([(
        "params".to_owned(),
        Value::Object(
            params
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect::<Map<_, _>>(),
        ),
    )]))
}

fn render_template_with_params(
    template: &str,
    params: &BTreeMap<String, Value>,
) -> RenderedTemplate {
    let mut rendered = String::new();
    let mut unresolved = Vec::new();
    let mut cursor = 0;
    let context = params_render_context(params);

    while let Some(relative_start) = template[cursor..].find("{{") {
        let start = cursor + relative_start;
        rendered.push_str(&template[cursor..start]);

        let search_start = start + 2;
        let Some(relative_end) = template[search_start..].find("}}") else {
            rendered.push_str(&template[start..]);
            return RenderedTemplate {
                text: rendered,
                unresolved,
            };
        };
        let end = search_start + relative_end;
        let placeholder = template[search_start..end].trim();

        if placeholder.starts_with("params.")
            && !placeholder.contains('|')
            && !placeholder.contains(' ')
        {
            if let Some(value) = resolve_json_path(&context, placeholder) {
                match value {
                    Value::String(text) => rendered.push_str(&text),
                    other => rendered.push_str(&other.to_string()),
                }
            } else {
                unresolved.push(placeholder.to_owned());
                rendered.push_str(&template[start..end + 2]);
            }
        } else {
            unresolved.push(placeholder.to_owned());
            rendered.push_str(&template[start..end + 2]);
        }

        cursor = end + 2;
    }

    rendered.push_str(&template[cursor..]);
    RenderedTemplate {
        text: rendered,
        unresolved,
    }
}

fn parse_cli_param_value(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_owned()))
}

fn toml_to_json(value: &toml::Value) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| format!("failed to serialize TOML value: {error}"))
}

fn is_supported_param_type(type_name: &str) -> bool {
    matches!(
        type_name,
        "string" | "integer" | "number" | "boolean" | "array" | "object" | "any"
    )
}

fn value_matches_type(value: &Value, type_name: &str) -> bool {
    match type_name {
        "string" => value.is_string(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "any" => true,
        _ => false,
    }
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.as_i64().is_some() || number.as_u64().is_some() => {
            "integer"
        }
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ── parse_map_expression ────────────────────────────────────────

    #[test]
    fn parse_simple_rule() {
        let spec = parse_map_expression("title -> text").unwrap();
        assert_eq!(spec.rules.len(), 1);
        assert_eq!(spec.rules[0].source, "title");
        assert_eq!(spec.rules[0].target, "text");
    }

    #[test]
    fn parse_multiple_rules() {
        let spec = parse_map_expression("title -> text, body -> description").unwrap();
        assert_eq!(spec.rules.len(), 2);
        assert_eq!(spec.rules[0].target, "text");
        assert_eq!(spec.rules[1].target, "description");
    }

    #[test]
    fn parse_with_path_expressions() {
        let spec =
            parse_map_expression("issues[0].title -> text, \"#general\" -> channel").unwrap();
        assert_eq!(spec.rules.len(), 2);
        assert_eq!(spec.rules[0].source, "issues[0].title");
        assert_eq!(spec.rules[1].source, "\"#general\"");
    }

    #[test]
    fn parse_trims_whitespace() {
        let spec = parse_map_expression("  title  ->  text  ").unwrap();
        assert_eq!(spec.rules[0].source, "title");
        assert_eq!(spec.rules[0].target, "text");
    }

    #[test]
    fn parse_skips_empty_segments() {
        let spec = parse_map_expression("title -> text, , body -> desc").unwrap();
        assert_eq!(spec.rules.len(), 2);
    }

    #[test]
    fn parse_error_missing_arrow() {
        let err = parse_map_expression("title text").unwrap_err();
        assert!(err.contains("missing ->"));
    }

    #[test]
    fn parse_error_empty_source() {
        let err = parse_map_expression(" -> text").unwrap_err();
        assert!(err.contains("empty source"));
    }

    #[test]
    fn parse_error_empty_target() {
        let err = parse_map_expression("title -> ").unwrap_err();
        assert!(err.contains("empty target"));
    }

    #[test]
    fn parse_error_empty_expression() {
        let err = parse_map_expression("").unwrap_err();
        assert!(err.contains("no mapping rules"));
    }

    #[test]
    fn parse_quoted_literal_with_comma() {
        let spec = parse_map_expression("\"hello, world\" -> text, body -> desc").unwrap();
        assert_eq!(spec.rules.len(), 2);
        assert_eq!(spec.rules[0].source, "\"hello, world\"");
        assert_eq!(spec.rules[0].target, "text");
        assert_eq!(spec.rules[1].source, "body");
        assert_eq!(spec.rules[1].target, "desc");
    }

    #[test]
    fn parse_quoted_literal_with_multiple_commas() {
        let spec = parse_map_expression("\"a, b, c\" -> tags").unwrap();
        assert_eq!(spec.rules.len(), 1);
        assert_eq!(spec.rules[0].source, "\"a, b, c\"");
    }

    #[test]
    fn split_top_level_commas_basic() {
        assert_eq!(split_top_level_commas("a, b"), vec!["a", " b"]);
        assert_eq!(split_top_level_commas("\"a, b\""), vec!["\"a, b\""]);
        assert_eq!(split_top_level_commas(""), vec![""]);
    }

    // ── parse_map_file ──────────────────────────────────────────────

    #[test]
    fn parse_file_format() {
        let content = r#"[{"source": "title", "target": "text"}]"#;
        let spec = parse_map_file(content).unwrap();
        assert_eq!(spec.rules.len(), 1);
        assert_eq!(spec.rules[0].source, "title");
    }

    #[test]
    fn parse_file_multiple_rules() {
        let content = r#"[
            {"source": "title", "target": "text"},
            {"source": "body", "target": "description"}
        ]"#;
        let spec = parse_map_file(content).unwrap();
        assert_eq!(spec.rules.len(), 2);
    }

    #[test]
    fn parse_file_invalid_json() {
        let err = parse_map_file("not json").unwrap_err();
        assert!(err.contains("invalid map file"));
    }

    #[test]
    fn parse_file_empty_rules() {
        let err = parse_map_file("[]").unwrap_err();
        assert!(err.contains("no rules"));
    }

    #[test]
    fn mapping_rejects_overlapping_targets_from_expressions_and_files() {
        for expression in [
            "title -> text, body -> text",
            "title -> text, body -> text.child",
            "title -> text.child, body -> text",
            "title -> .text",
            "title -> text.",
            "title -> parent..text",
        ] {
            assert!(parse_map_expression(expression).is_err(), "{expression}");
        }
        for rules in [
            json!([
                {"source": "title", "target": "a"},
                {"source": "body", "target": "a.b"},
            ]),
            json!([
                {"source": "title", "target": "a.b"},
                {"source": "body", "target": "a"},
            ]),
            json!([{"source": "", "target": "a"}]),
            json!([{"source": "title", "target": ""}]),
        ] {
            assert!(parse_map_file(&rules.to_string()).is_err(), "{rules}");
        }
        let invalid = MappingSpec {
            rules: vec![
                MapRule {
                    source: "title".to_owned(),
                    target: "a".to_owned(),
                },
                MapRule {
                    source: "body".to_owned(),
                    target: "a.b".to_owned(),
                },
            ],
        };
        let result = apply_mapping(&json!({"title": "one", "body": "two"}), &invalid);
        assert!(!result.errors.is_empty());
        assert_eq!(result.output, json!({}));
    }

    #[test]
    fn mapping_literals_handle_escaped_quotes_arrows_and_typed_numbers() {
        let mapping = parse_map_expression(
            r#""a\", b -> c" -> text, 1.25 -> amount, 18446744073709551615 -> counter"#,
        )
        .unwrap();
        assert_eq!(mapping.rules.len(), 3);
        let result = apply_mapping(&json!({}), &mapping);
        assert!(result.errors.is_empty());
        assert_eq!(
            result.output,
            json!({"text": "a\", b -> c", "amount": 1.25, "counter": u64::MAX})
        );
        assert!(parse_map_expression(r#""unterminated -> text"#).is_err());
    }

    #[test]
    fn mapping_only_interpolates_user_authored_templates() {
        let source = json!({
            "title": "{{other}}",
            "items": [{"count": 3}],
            "other": "must not expand",
        });
        let mapping = parse_map_expression(
            r#"title -> literal, "Issue: {{title}} ({{items[0].count}})" -> rendered"#,
        )
        .unwrap();
        let result = apply_mapping(&source, &mapping);
        assert!(result.errors.is_empty());
        assert_eq!(
            result.output,
            json!({"literal": "{{other}}", "rendered": "Issue: {{other}} (3)"})
        );
        let missing = parse_map_expression(r#""{{missing}}" -> text"#).unwrap();
        assert_eq!(apply_mapping(&source, &missing).errors.len(), 1);
    }

    #[test]
    fn malformed_source_paths_and_templates_fail_before_source_execution() {
        for source in [
            r#""{{title""#,
            r#""{{}}""#,
            r#""{{ rows[0].{{name}} }}""#,
            r#""{{rows[n]}}""#,
            "a..b",
            "a.",
            "rows[]",
            "rows[0",
            "rows[0]name",
            "rows[9999999999999999999999999999999]",
        ] {
            let expression = format!("{source} -> text");
            assert!(parse_map_expression(&expression).is_err(), "{source}");
            let file = json!([{"source": source, "target": "text"}]);
            assert!(parse_map_file(&file.to_string()).is_err(), "{source}");
        }
    }

    #[test]
    fn mapping_resolves_nested_arrays_without_treating_object_keys_as_indices() {
        let source = json!([{"matrix": [[null, "{{literal}}"]], "numeric": {"0": 3}}]);
        let mapping = parse_map_expression(
            r#". -> whole, .[0].matrix[0][0] -> nullable, "value {{[0].matrix[0][1]}}" -> text, [0].numeric.0 -> key"#,
        ).unwrap();
        let result = apply_mapping(&source, &mapping);
        assert!(result.errors.is_empty());
        assert_eq!(
            result.output,
            json!({
                "whole": source, "nullable": null, "text": "value {{literal}}", "key": 3
            })
        );
        let wrong_kind = parse_map_expression("[0].numeric[0] -> key").unwrap();
        assert_eq!(apply_mapping(&source, &wrong_kind).errors.len(), 1);
    }

    // ── resolve_source ──────────────────────────────────────────────

    #[test]
    fn resolve_literal_string() {
        let val = resolve_source("\"#general\"", &json!({}));
        assert_eq!(val, Some(json!("#general")));
    }

    #[test]
    fn resolve_literal_number() {
        let val = resolve_source("42", &json!({}));
        assert_eq!(val, Some(json!(42)));
    }

    #[test]
    fn resolve_literal_true() {
        let val = resolve_source("true", &json!({}));
        assert_eq!(val, Some(json!(true)));
    }

    #[test]
    fn resolve_literal_false() {
        let val = resolve_source("false", &json!({}));
        assert_eq!(val, Some(json!(false)));
    }

    #[test]
    fn resolve_literal_null() {
        let val = resolve_source("null", &json!({}));
        assert_eq!(val, Some(Value::Null));
    }

    #[test]
    fn resolve_simple_path() {
        let output = json!({"title": "Bug report"});
        let val = resolve_source("title", &output);
        assert_eq!(val, Some(json!("Bug report")));
    }

    #[test]
    fn resolve_nested_path() {
        let output = json!({"user": {"login": "octocat"}});
        let val = resolve_source("user.login", &output);
        assert_eq!(val, Some(json!("octocat")));
    }

    #[test]
    fn resolve_array_index() {
        let output = json!({"items": [{"name": "first"}, {"name": "second"}]});
        let val = resolve_source("items[0].name", &output);
        assert_eq!(val, Some(json!("first")));
    }

    #[test]
    fn resolve_array_second_element() {
        let output = json!({"items": [{"name": "first"}, {"name": "second"}]});
        let val = resolve_source("items[1].name", &output);
        assert_eq!(val, Some(json!("second")));
    }

    #[test]
    fn resolve_missing_path() {
        let output = json!({"title": "Bug"});
        let val = resolve_source("nonexistent", &output);
        assert_eq!(val, None);
    }

    #[test]
    fn resolve_deep_nested_path() {
        let output = json!({"a": {"b": {"c": {"d": "deep"}}}});
        let val = resolve_source("a.b.c.d", &output);
        assert_eq!(val, Some(json!("deep")));
    }

    #[test]
    fn resolve_array_out_of_bounds() {
        let output = json!({"items": [{"name": "only"}]});
        let val = resolve_source("items[5].name", &output);
        assert_eq!(val, None);
    }

    #[test]
    fn resolve_bare_array_index() {
        let output = json!(["a", "b", "c"]);
        let val = resolve_source("[1]", &output);
        assert_eq!(val, Some(json!("b")));
    }

    // ── set_target ──────────────────────────────────────────────────

    #[test]
    fn set_simple_target() {
        let mut output = Map::new();
        set_target(&mut output, "text", json!("hello"));
        assert_eq!(output["text"], json!("hello"));
    }

    #[test]
    fn set_nested_target() {
        let mut output = Map::new();
        set_target(&mut output, "metadata.name", json!("test"));
        assert_eq!(output["metadata"]["name"], json!("test"));
    }

    #[test]
    fn set_deep_nested_target() {
        let mut output = Map::new();
        set_target(&mut output, "a.b.c", json!(42));
        assert_eq!(output["a"]["b"]["c"], json!(42));
    }

    #[test]
    fn set_multiple_nested_targets() {
        let mut output = Map::new();
        set_target(&mut output, "user.name", json!("Alice"));
        set_target(&mut output, "user.email", json!("alice@example.com"));
        assert_eq!(output["user"]["name"], json!("Alice"));
        assert_eq!(output["user"]["email"], json!("alice@example.com"));
    }

    // ── apply_mapping ───────────────────────────────────────────────

    #[test]
    fn apply_simple_mapping() {
        let output = json!({"title": "Bug", "body": "Details"});
        let spec = parse_map_expression("title -> text, body -> description").unwrap();
        let result = apply_mapping(&output, &spec);
        assert!(result.errors.is_empty());
        assert_eq!(result.output["text"], "Bug");
        assert_eq!(result.output["description"], "Details");
    }

    #[test]
    fn apply_mapping_with_literal() {
        let output = json!({"title": "Bug"});
        let spec = parse_map_expression("title -> text, \"#general\" -> channel").unwrap();
        let result = apply_mapping(&output, &spec);
        assert!(result.errors.is_empty());
        assert_eq!(result.output["text"], "Bug");
        assert_eq!(result.output["channel"], "#general");
    }

    #[test]
    fn apply_mapping_with_path() {
        let output = json!({"issues": [{"title": "Bug", "number": 42}]});
        let spec =
            parse_map_expression("issues[0].title -> text, issues[0].number -> issue_number")
                .unwrap();
        let result = apply_mapping(&output, &spec);
        assert!(result.errors.is_empty());
        assert_eq!(result.output["text"], "Bug");
        assert_eq!(result.output["issue_number"], 42);
    }

    #[test]
    fn apply_mapping_missing_source() {
        let output = json!({"title": "Bug"});
        let spec = parse_map_expression("missing -> text").unwrap();
        let result = apply_mapping(&output, &spec);
        assert_eq!(result.errors.len(), 1);
        assert!(result.errors[0].message.contains("not found"));
    }

    #[test]
    fn apply_mapping_partial_success() {
        let output = json!({"title": "Bug"});
        let spec = parse_map_expression("title -> text, missing -> desc").unwrap();
        let result = apply_mapping(&output, &spec);
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.output["text"], "Bug");
    }

    #[test]
    fn apply_mapping_nested_target() {
        let output = json!({"name": "test"});
        let spec = parse_map_expression("name -> metadata.name").unwrap();
        let result = apply_mapping(&output, &spec);
        assert!(result.errors.is_empty());
        assert_eq!(result.output["metadata"]["name"], "test");
    }

    #[test]
    fn apply_mapping_empty_output() {
        let output = json!({});
        let spec = parse_map_expression("title -> text").unwrap();
        let result = apply_mapping(&output, &spec);
        assert_eq!(result.errors.len(), 1);
    }

    #[test]
    fn apply_mapping_preserves_types() {
        let output = json!({
            "count": 42,
            "active": true,
            "tags": ["a", "b"],
            "meta": {"key": "val"}
        });
        let spec =
            parse_map_expression("count -> num, active -> flag, tags -> labels, meta -> extra")
                .unwrap();
        let result = apply_mapping(&output, &spec);
        assert!(result.errors.is_empty());
        assert_eq!(result.output["num"], 42);
        assert_eq!(result.output["flag"], true);
        assert_eq!(result.output["labels"], json!(["a", "b"]));
        assert_eq!(result.output["extra"], json!({"key": "val"}));
    }

    // ── MappingSpec serde ───────────────────────────────────────────

    #[test]
    fn mapping_spec_roundtrip() {
        let spec = parse_map_expression("title -> text, body -> desc").unwrap();
        let json = serde_json::to_string(&spec).unwrap();
        let back: MappingSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(back.rules.len(), 2);
        assert_eq!(back.rules[0].source, "title");
    }

    // ── MappingError display ────────────────────────────────────────

    #[test]
    fn mapping_error_display() {
        let err = MappingError {
            source: "a.b".to_owned(),
            target: "c".to_owned(),
            message: "not found".to_owned(),
        };
        assert_eq!(err.to_string(), "a.b -> c: not found");
    }

    // ── PipePlan serialization ──────────────────────────────────────

    #[test]
    fn pipe_plan_serializes() {
        let plan = PipePlan {
            source_operation: "github.list_issues".to_owned(),
            target_operation: "slack.send_message".to_owned(),
            mapping: parse_map_expression("title -> text").unwrap(),
            requires_approval: false,
            preview_input: Some(json!({"text": "Bug report"})),
        };
        let json = serde_json::to_value(&plan).unwrap();
        assert_eq!(json["source_operation"], "github.list_issues");
        assert!(json.get("preview_input").is_some());
    }

    #[test]
    fn pipe_plan_skips_none_preview() {
        let plan = PipePlan {
            source_operation: "a".to_owned(),
            target_operation: "b".to_owned(),
            mapping: MappingSpec::default(),
            requires_approval: true,
            preview_input: None,
        };
        let json = serde_json::to_value(&plan).unwrap();
        assert!(json.get("preview_input").is_none());
        assert_eq!(json["requires_approval"], true);
    }

    // ── resolve_json_path edge cases ────────────────────────────────

    #[test]
    fn resolve_path_top_level_array() {
        let val = json!([1, 2, 3]);
        assert_eq!(resolve_json_path(&val, "[2]"), Some(json!(3)));
    }

    #[test]
    fn resolve_path_nested_array() {
        let val = json!({"data": {"items": [10, 20, 30]}});
        assert_eq!(resolve_json_path(&val, "data.items[1]"), Some(json!(20)));
    }

    #[test]
    fn resolve_path_empty_string() {
        let val = json!({"key": "value"});
        // Empty path returns the value itself.
        assert_eq!(resolve_json_path(&val, ""), Some(json!({"key": "value"})));
    }

    #[test]
    fn resolve_path_number_value() {
        let val = json!({"count": 42});
        assert_eq!(resolve_json_path(&val, "count"), Some(json!(42)));
    }

    #[test]
    fn resolve_path_boolean_value() {
        let val = json!({"active": true});
        assert_eq!(resolve_json_path(&val, "active"), Some(json!(true)));
    }

    #[test]
    fn resolve_path_null_value() {
        let val = json!({"field": null});
        assert_eq!(resolve_json_path(&val, "field"), Some(Value::Null));
    }

    // ── MapRule equality ────────────────────────────────────────────

    #[test]
    fn map_rule_equality() {
        let a = MapRule {
            source: "title".to_owned(),
            target: "text".to_owned(),
        };
        let b = MapRule {
            source: "title".to_owned(),
            target: "text".to_owned(),
        };
        assert_eq!(a, b);
    }

    #[test]
    fn map_rule_inequality() {
        let a = MapRule {
            source: "title".to_owned(),
            target: "text".to_owned(),
        };
        let b = MapRule {
            source: "body".to_owned(),
            target: "text".to_owned(),
        };
        assert_ne!(a, b);
    }

    // ── Default mapping spec ────────────────────────────────────────

    #[test]
    fn default_mapping_spec_empty() {
        let spec = MappingSpec::default();
        assert!(spec.rules.is_empty());
    }

    // ── Pipeline definitions ───────────────────────────────────────

    #[test]
    fn pipeline_output_dependencies_order_nested_references_before_consumers() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "dataflow"
[[steps]]
id = "consume"
operation = "slack.post_message"
condition = "{{steps.gate.output.enabled}}"
input = { nested = [{ text = 'issue {{ .steps["read-1"].output.rows[0]["issue.id"] }} / {{steps.read-1.output.id}}' }], fallback = '{{steps.absent.output // "none"}}', literal = "{{params.text}}" }
[[steps]]
id = "read-1"
operation = "github.search_issues"
[[steps]]
id = "gate"
operation = "github.get_repo"
[params.text]
type = "string"
default = "{{steps.missing.output}}"
"#,
        )
        .unwrap();
        let params = bind_pipeline_params(&definition, &[]).unwrap();
        let plan = build_pipeline_plan(&definition, &params).unwrap();
        assert_eq!(plan.execution_order, ["read-1", "gate", "consume"]);
        assert_eq!(plan.steps[2].depends_on, ["read-1", "gate"]);
        assert!(definition.steps[0].depends_on.is_empty());
        assert_eq!(plan.steps[2].input["literal"], "{{steps.missing.output}}");
        let reference =
            PipelineStepReference::parse(r#".steps["read-1"].output.rows[0]["issue.id"]"#).unwrap();
        let context = json!({"steps":{"read-1":{"output":{"rows":[{"issue.id":null}]}}}});
        assert_eq!(reference.lookup(&context), Some(&Value::Null));
        assert!(reference.lookup(&json!({"steps":{}})).is_none());
    }

    #[test]
    fn pipeline_output_dependencies_reject_unknown_self_cycle_and_conflicting_fallback() {
        for (reference, source_control, expected) in [
            ("missing", "", "unknown step"),
            ("consume", "", "cannot depend on itself"),
            ("source", "depends_on = ['consume']", "cycle"),
            (
                "source",
                "on_error = 'fallback(consume)'",
                "successful source",
            ),
        ] {
            let definition = parse_pipeline_definition(&format!(
                "[pipeline]\nname = 'invalid-dataflow'\n\
                 [[steps]]\nid = 'source'\noperation = 'github.search_issues'\n{source_control}\n\
                 [[steps]]\nid = 'consume'\noperation = 'slack.post_message'\n\
                 input = {{ text = 'value = {{{{steps.{reference}.output.id}}}}' }}"
            ))
            .unwrap();
            let validation = validate_pipeline_definition(&definition);
            assert!(!validation.valid);
            assert!(validation.execution_order.is_empty());
            assert!(validation.errors.join(" ").contains(expected));
            assert!(build_pipeline_plan(&definition, &BTreeMap::new()).is_err());
        }
    }

    #[test]
    fn parse_pipeline_definition_and_validate_execution_order() {
        let definition = parse_pipeline_definition(
            r##"
[pipeline]
name = "notify-on-new-issues"
description = "Check GitHub and notify Slack"
version = "1.0"

[[steps]]
id = "fetch"
operation = "github.list_issues"
input = { owner = "{{params.owner}}", repo = "{{params.repo}}" }

[[steps]]
id = "notify"
operation = "slack.send_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "New issues: {{steps.fetch.output.issues | length}}" }
condition = "{{steps.fetch.output.issues | length}} > 0"

[params.owner]
type = "string"
required = true

[params.repo]
type = "string"
required = true

[params.channel]
type = "string"
default = "#general"
"##,
        )
        .unwrap();

        let validation = validate_pipeline_definition(&definition);
        assert!(validation.valid);
        assert_eq!(validation.execution_order, vec!["fetch", "notify"]);
    }

    #[test]
    fn pipeline_plan_preserves_per_step_lease_evidence() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "fenced-steps"

[[steps]]
id = "first"
operation = "github.create_issue"
lease_seq = 42

[[steps]]
id = "second"
operation = "slack.send_message"
lease_seq = 0
depends_on = ["first"]

[[steps]]
id = "third"
operation = "github.get_issue"
depends_on = ["second"]
"#,
        )
        .expect("pipeline with per-step lease evidence should parse");
        let plan = build_pipeline_plan(&definition, &BTreeMap::new()).unwrap();
        assert_eq!(plan.steps[0].lease_seq, Some(42));
        assert_eq!(plan.steps[1].lease_seq, Some(0));
        assert_eq!(plan.steps[2].lease_seq, None);
        let serialized = serde_json::to_value(&plan).unwrap();
        assert_eq!(serialized["steps"][0]["lease_seq"], 42);
        assert!(serialized["steps"][2].get("lease_seq").is_none());
    }

    #[test]
    fn pipeline_plan_preserves_explicit_failure_policy_and_defaults_to_abort() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "failure-policy"

[[steps]]
id = "default"
operation = "github.search_issues"

[[steps]]
id = "abort"
operation = "github.search_issues"
on_error = "abort"

[[steps]]
id = "skip"
operation = "github.search_issues"
on_error = "skip"

[[steps]]
id = "retry-default"
operation = "github.search_issues"
on_error = "retry"

[[steps]]
id = "retry-explicit"
operation = "github.search_issues"
on_error = "retry(10)"
"#,
        )
        .unwrap();
        assert!(validate_pipeline_definition(&definition).valid);
        let plan = build_pipeline_plan(&definition, &BTreeMap::new()).unwrap();
        let serialized = serde_json::to_value(&plan).unwrap();
        for (index, expected) in [
            PipelineErrorPolicy::Abort,
            PipelineErrorPolicy::Abort,
            PipelineErrorPolicy::Skip,
            PipelineErrorPolicy::Retry(DEFAULT_PIPELINE_RETRIES),
            PipelineErrorPolicy::Retry(MAX_PIPELINE_RETRIES),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(definition.steps[index].on_error, expected);
            assert_eq!(plan.steps[index].on_error, expected);
            assert_eq!(
                serialized["steps"][index]["on_error"],
                serde_json::to_value(expected).unwrap()
            );
        }
    }

    #[test]
    fn pipeline_retry_policy_has_bounded_canonical_string_representation() {
        for retries in 1..=MAX_PIPELINE_RETRIES {
            let policy = PipelineErrorPolicy::Retry(retries);
            let value = serde_json::to_value(&policy).unwrap();
            assert_eq!(value, format!("retry({retries})"));
            assert_eq!(
                serde_json::from_value::<PipelineErrorPolicy>(value).unwrap(),
                policy
            );
            assert_eq!(policy.max_retries(), retries);
            assert!(policy.stops_on_failure());
        }
        assert_eq!(PipelineErrorPolicy::Abort.max_retries(), 0);
        assert!(PipelineErrorPolicy::Abort.stops_on_failure());
        assert_eq!(PipelineErrorPolicy::Skip.max_retries(), 0);
        assert!(!PipelineErrorPolicy::Skip.stops_on_failure());
        assert_eq!(
            serde_json::from_value::<PipelineErrorPolicy>(json!("retry")).unwrap(),
            PipelineErrorPolicy::Retry(DEFAULT_PIPELINE_RETRIES)
        );
    }

    #[test]
    fn pipeline_validation_rejects_programmatically_invalid_retry_counts() {
        let mut definition = parse_pipeline_definition(
            "[pipeline]\nname = \"retry-validation\"\n[[steps]]\nid = \"first\"\noperation = \"github.search_issues\"\n",
        )
        .unwrap();
        for count in [0, MAX_PIPELINE_RETRIES + 1, u32::MAX] {
            definition.steps[0].on_error = PipelineErrorPolicy::Retry(count);
            let validation = validate_pipeline_definition(&definition);
            assert!(!validation.valid);
            assert!(
                validation
                    .errors
                    .iter()
                    .any(|error| error.contains("on_error"))
            );
            assert!(build_pipeline_plan(&definition, &BTreeMap::new()).is_err());
        }
    }

    #[test]
    fn pipeline_failure_branch_syntax_is_canonical_and_roundtrips() {
        for step_id in ["notify", "fallback-notify", "recover_2", "A1"] {
            let fallback = PipelineErrorPolicy::Fallback(step_id.to_owned());
            let serialized = serde_json::to_value(&fallback).unwrap();
            assert_eq!(serialized, format!("fallback({step_id})"));
            assert_eq!(
                serde_json::from_value::<PipelineErrorPolicy>(serialized).unwrap(),
                fallback
            );
            assert_eq!(fallback.max_retries(), 0);
            assert!(!fallback.stops_on_failure());

            let trigger = PipelineTrigger::OnError(step_id.to_owned());
            let serialized = serde_json::to_value(&trigger).unwrap();
            assert_eq!(serialized, format!("on_error({step_id})"));
            assert_eq!(
                serde_json::from_value::<PipelineTrigger>(serialized).unwrap(),
                trigger
            );
            assert_eq!(trigger.source_step(), step_id);
        }

        for invalid_id in [
            "",
            " notify",
            "notify ",
            "notify me",
            "a\nb",
            "a\tb",
            "a(b)",
            "a.b",
            "a|b",
        ] {
            assert!(
                serde_json::from_value::<PipelineErrorPolicy>(json!(format!(
                    "fallback({invalid_id})"
                )))
                .is_err()
            );
            assert!(
                serde_json::from_value::<PipelineTrigger>(json!(format!("on_error({invalid_id})")))
                    .is_err()
            );
        }
        for value in [
            json!("on_error"),
            json!("on_error(source"),
            json!(" on_error(source)"),
            json!("on_error(source) "),
            json!("on_success(source)"),
            json!({"on_error": "source"}),
            json!(false),
        ] {
            assert!(serde_json::from_value::<PipelineTrigger>(value).is_err());
        }
    }

    #[test]
    fn pipeline_dependencies_preserve_skipped_branches_transitively() {
        let mut statuses = BTreeMap::from([
            ("branch".to_owned(), "skipped"),
            ("independent".to_owned(), "ok"),
            // A failure trigger is not a success dependency. Its state cannot
            // block a handler unless the author explicitly depends on it.
            ("trigger-source".to_owned(), "error"),
        ]);
        for (step, prerequisite) in [("child", "branch"), ("grandchild", "child")] {
            let dependencies = vec![prerequisite.to_owned(), "independent".to_owned()];
            for dry_run in [false, true] {
                assert_eq!(
                    pipeline_dependency_outcome(&dependencies, &statuses, dry_run),
                    PipelineDependencyOutcome::Skipped(vec![prerequisite.to_owned()])
                );
            }
            statuses.insert(step.to_owned(), "skipped");
        }
        assert_eq!(
            pipeline_dependency_outcome(&["independent".to_owned()], &statuses, false),
            PipelineDependencyOutcome::Ready
        );
        assert_eq!(
            pipeline_dependency_outcome(&[], &statuses, false),
            PipelineDependencyOutcome::Ready
        );
    }

    #[test]
    fn pipeline_dependencies_never_launder_failed_or_missing_evidence_as_skips() {
        for failed_status in ["error", "denied", "blocked", "outcome_unknown", "pending"] {
            let statuses = BTreeMap::from([
                ("inactive".to_owned(), "skipped"),
                ("failed".to_owned(), failed_status),
            ]);
            for dependencies in [
                vec!["inactive".to_owned(), "failed".to_owned()],
                vec!["failed".to_owned(), "inactive".to_owned()],
            ] {
                assert_eq!(
                    pipeline_dependency_outcome(&dependencies, &statuses, false),
                    PipelineDependencyOutcome::Blocked(vec!["failed".to_owned()]),
                    "{failed_status}"
                );
            }
            assert_eq!(
                pipeline_dependency_outcome(
                    &["inactive".to_owned(), "unobserved".to_owned()],
                    &statuses,
                    false,
                ),
                PipelineDependencyOutcome::Blocked(vec!["unobserved".to_owned()])
            );
        }
    }

    #[test]
    fn pipeline_dependencies_distinguish_preview_from_completion_evidence() {
        let statuses = BTreeMap::from([
            ("received".to_owned(), "ok"),
            ("recovered".to_owned(), "reconciled"),
            ("preview".to_owned(), "preflight"),
        ]);
        let completed = vec!["received".to_owned(), "recovered".to_owned()];
        assert_eq!(
            pipeline_dependency_outcome(&completed, &statuses, false),
            PipelineDependencyOutcome::Ready
        );
        let mut with_preview = completed;
        with_preview.push("preview".to_owned());
        assert_eq!(
            pipeline_dependency_outcome(&with_preview, &statuses, true),
            PipelineDependencyOutcome::Ready
        );
        assert_eq!(
            pipeline_dependency_outcome(&with_preview, &statuses, false),
            PipelineDependencyOutcome::Blocked(vec!["preview".to_owned()])
        );
    }

    #[test]
    fn pipeline_plan_infers_fallback_trigger_without_success_dependency() {
        for explicit_trigger in ["", "trigger = 'on_error(risky-op)'\n"] {
            let definition = parse_pipeline_definition(&format!(
                "[pipeline]\nname = 'recover'\n\
                 [[steps]]\nid = 'fallback-notify'\noperation = 'slack.send_message'\n\
                 depends_on = ['prepare']\n{explicit_trigger}\
                 input = {{ text = '{{{{steps.risky-op.error}}}}' }}\n\
                 [[steps]]\nid = 'risky-op'\noperation = 'github.create_issue'\n\
                 on_error = 'fallback(fallback-notify)'\n\
                 [[steps]]\nid = 'prepare'\noperation = 'slack.get_channel'\n"
            ))
            .unwrap();
            let plan = build_pipeline_plan(&definition, &BTreeMap::new()).unwrap();
            assert_eq!(
                plan.execution_order,
                ["prepare", "risky-op", "fallback-notify"]
            );
            let handler = &plan.steps[2];
            assert_eq!(handler.depends_on, ["prepare"]);
            assert_eq!(
                handler.trigger,
                Some(PipelineTrigger::OnError("risky-op".to_owned()))
            );
            assert_eq!(handler.input["text"], "{{steps.risky-op.error}}");
            assert_eq!(handler.unresolved_templates, ["steps.risky-op.error"]);
            let serialized = serde_json::to_value(&plan).unwrap();
            assert_eq!(serialized["steps"][2]["trigger"], "on_error(risky-op)");
            assert_eq!(
                serialized["steps"][1]["on_error"],
                "fallback(fallback-notify)"
            );
            assert!(serialized["steps"][1].get("trigger").is_none());
        }
    }

    #[test]
    fn pipeline_plan_orders_standalone_error_trigger_after_source() {
        let definition = parse_pipeline_definition(
            "[pipeline]\nname = 'notify-errors'\n\
             [[steps]]\nid = 'handler'\noperation = 'slack.send_message'\n\
             trigger = 'on_error(source)'\n\
             [[steps]]\nid = 'source'\noperation = 'github.create_issue'\non_error = 'skip'\n",
        )
        .unwrap();
        let plan = build_pipeline_plan(&definition, &BTreeMap::new()).unwrap();
        assert_eq!(plan.execution_order, ["source", "handler"]);
        assert!(plan.steps[1].depends_on.is_empty());
        assert_eq!(
            plan.steps[1].trigger.as_ref().unwrap().source_step(),
            "source"
        );
    }

    #[test]
    fn pipeline_failure_branches_reject_ambiguous_or_unreachable_graphs() {
        let cases = [
            ("on_error = 'fallback(missing)'", "", "", "unknown"),
            ("on_error = 'fallback(source)'", "", "", "itself"),
            ("", "trigger = 'on_error(missing)'", "", "unknown"),
            ("", "trigger = 'on_error(handler)'", "", "itself"),
            (
                "on_error = 'fallback(handler)'",
                "trigger = 'on_error(other)'",
                "",
                "conflicts",
            ),
            (
                "on_error = 'fallback(handler)'",
                "",
                "on_error = 'fallback(handler)'",
                "multiple sources",
            ),
            (
                "on_error = 'fallback(handler)'",
                "depends_on = ['source']",
                "",
                "successful source",
            ),
            (
                "on_error = 'fallback(handler)'",
                "depends_on = ['other']",
                "depends_on = ['source']",
                "successful source",
            ),
            (
                "on_error = 'fallback(handler)'",
                "on_error = 'fallback(source)'",
                "",
                "cycle",
            ),
            (
                "depends_on = ['handler']",
                "trigger = 'on_error(source)'",
                "",
                "cycle",
            ),
            (
                "trigger = 'on_error(other)'",
                "trigger = 'on_error(source)'",
                "trigger = 'on_error(handler)'",
                "cycle",
            ),
        ];
        for (source, handler, other, expected) in cases {
            let definition = parse_pipeline_definition(&format!(
                "[pipeline]\nname = 'bad-branch'\n\
                 [[steps]]\nid = 'source'\noperation = 'github.create_issue'\n{source}\n\
                 [[steps]]\nid = 'handler'\noperation = 'slack.send_message'\n{handler}\n\
                 [[steps]]\nid = 'other'\noperation = 'github.get_issue'\n{other}\n"
            ))
            .unwrap();
            let validation = validate_pipeline_definition(&definition);
            assert!(!validation.valid, "{source}/{handler}/{other}");
            assert!(validation.execution_order.is_empty());
            assert!(
                validation
                    .errors
                    .iter()
                    .any(|error| error.contains(expected)),
                "{expected}: {:?}",
                validation.errors
            );
            assert!(build_pipeline_plan(&definition, &BTreeMap::new()).is_err());
        }
    }

    #[test]
    fn pipeline_failure_branch_validation_checks_programmatic_references() {
        let mut definition = parse_pipeline_definition(
            "[pipeline]\nname = 'invalid-branch'\n\
             [[steps]]\nid = 'source'\noperation = 'github.create_issue'\n\
             [[steps]]\nid = 'handler'\noperation = 'slack.send_message'\n",
        )
        .unwrap();
        for invalid_id in ["", "handler ", "handler()"] {
            definition.steps[0].on_error = PipelineErrorPolicy::Fallback(invalid_id.to_owned());
            assert!(!validate_pipeline_definition(&definition).valid);
        }
        definition.steps[0].on_error = PipelineErrorPolicy::Skip;
        for invalid_id in ["", "source ", "source()"] {
            definition.steps[1].trigger = Some(PipelineTrigger::OnError(invalid_id.to_owned()));
            assert!(!validate_pipeline_definition(&definition).valid);
        }
    }

    #[test]
    fn pipeline_plan_preserves_run_and_step_execution_budgets() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "bounded"
timeout_ms = 90000

[[steps]]
id = "first"
operation = "github.search_issues"
timeout_ms = 1500

[[steps]]
id = "second"
operation = "github.search_issues"
depends_on = ["first"]
"#,
        )
        .unwrap();
        let plan = build_pipeline_plan(&definition, &BTreeMap::new()).unwrap();
        assert_eq!(plan.timeout_ms, Some(90_000));
        assert_eq!(plan.steps[0].timeout_ms, Some(1_500));
        assert_eq!(plan.steps[1].timeout_ms, None);
        let json = serde_json::to_value(&plan).unwrap();
        assert_eq!(json["timeout_ms"], 90_000);
        assert_eq!(json["steps"][0]["timeout_ms"], 1_500);
        assert!(json["steps"][1].get("timeout_ms").is_none());
    }

    #[test]
    fn pipeline_execution_budget_limits_are_validated_before_planning() {
        for (run, step, valid) in [
            (1, 1, true),
            (86_400_000, 60_000, true),
            (0, 1, false),
            (1, 0, false),
            (86_400_001, 1, false),
            (1, 60_001, false),
        ] {
            let definition = parse_pipeline_definition(&format!(
                "[pipeline]\nname = \"bounded\"\ntimeout_ms = {run}\n[[steps]]\nid = \"first\"\noperation = \"github.search_issues\"\ntimeout_ms = {step}\n"
            ))
            .unwrap();
            let validation = validate_pipeline_definition(&definition);
            assert_eq!(validation.valid, valid, "{run}/{step}: {validation:?}");
            assert_eq!(
                build_pipeline_plan(&definition, &BTreeMap::new()).is_ok(),
                valid
            );
        }
        for invalid in ["-1", "1.5", "true", "\"100\""] {
            for field in ["pipeline", "step"] {
                let content = if field == "pipeline" {
                    format!(
                        "[pipeline]\nname = \"invalid\"\ntimeout_ms = {invalid}\n[[steps]]\nid = \"one\"\noperation = \"github.search_issues\"\n"
                    )
                } else {
                    format!(
                        "[pipeline]\nname = \"invalid\"\n[[steps]]\nid = \"one\"\noperation = \"github.search_issues\"\ntimeout_ms = {invalid}\n"
                    )
                };
                assert!(
                    parse_pipeline_definition(&content).is_err(),
                    "{field}/{invalid}"
                );
            }
        }
    }

    #[test]
    fn pipeline_definition_rejects_unsupported_error_policies_and_unknown_step_fields() {
        for field in [
            "on_error = \"retry(0)\"",
            "on_error = \"retry(11)\"",
            "on_error = \"retry(4294967296)\"",
            "on_error = \"retry(-1)\"",
            "on_error = \"retry(+1)\"",
            "on_error = \"retry(01)\"",
            "on_error = \"retry(1.0)\"",
            "on_error = \"retry( 1)\"",
            "on_error = \" retry(1)\"",
            "on_error = \"retry()\"",
            "on_error = \"fallback()\"",
            "on_error = \"fallback( notify)\"",
            "on_error = \"continue\"",
            "on_error = { retry = 3 }",
            "on_error = false",
            "on_erorr = \"abort\"",
            "timeout = 1",
        ] {
            let content = format!(
                "[pipeline]\nname = \"invalid-policy\"\n[[steps]]\nid = \"first\"\noperation = \"github.search_issues\"\n{field}\n"
            );
            let error = parse_pipeline_definition(&content).unwrap_err();
            assert!(error.contains("invalid pipeline TOML"), "{field}: {error}");
            if field.starts_with("on_error = \"") {
                assert!(error.contains("abort") && error.contains("skip"), "{error}");
            } else if !field.starts_with("on_error") {
                assert!(error.contains("unknown field"), "{field}: {error}");
            }
        }
    }

    #[test]
    fn pipeline_definition_rejects_invalid_lease_evidence() {
        for invalid in ["-1", "1.5", "\"latest\"", "true"] {
            let content = format!(
                "[pipeline]\nname = \"fenced\"\n[[steps]]\nid = \"first\"\noperation = \"github.create_issue\"\nlease_seq = {invalid}\n"
            );
            assert!(
                parse_pipeline_definition(&content).is_err(),
                "invalid fencing evidence must fail parsing: {invalid}"
            );
        }
    }

    #[test]
    fn pipeline_validation_rejects_cycles() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "cycle"

[[steps]]
id = "a"
operation = "github.list_issues"
depends_on = ["b"]

[[steps]]
id = "b"
operation = "slack.send_message"
depends_on = ["a"]
"#,
        )
        .unwrap();

        let validation = validate_pipeline_definition(&definition);
        assert!(!validation.valid);
        assert!(
            validation
                .errors
                .iter()
                .any(|error| error.contains("dependency cycle"))
        );
    }

    #[test]
    fn bind_pipeline_params_uses_defaults_and_cli_values() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "params"

[[steps]]
id = "fetch"
operation = "github.list_issues"

[params.owner]
type = "string"
required = true

[params.count]
type = "integer"
default = 5
"#,
        )
        .unwrap();

        let bindings = bind_pipeline_params(
            &definition,
            &["owner=octocat".to_owned(), "count=10".to_owned()],
        )
        .unwrap();

        assert_eq!(bindings["owner"].source, "cli");
        assert_eq!(bindings["owner"].value, json!("octocat"));
        assert_eq!(bindings["count"].value, json!(10));
    }

    #[test]
    fn build_pipeline_plan_renders_params_and_preserves_dynamic_templates() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "notify-on-new-issues"

[[steps]]
id = "fetch"
operation = "github.list_issues"
input = { owner = "{{params.owner}}", repo = "{{params.repo}}" }

[[steps]]
id = "notify"
operation = "slack.send_message"
depends_on = ["fetch"]
input = { channel = "{{params.channel}}", text = "New issues: {{steps.fetch.output.issues | length}}" }
"#,
        )
        .unwrap();

        let bindings = BTreeMap::from([
            (
                "owner".to_owned(),
                PipelineParamBinding {
                    declared_type: "string".to_owned(),
                    source: "cli".to_owned(),
                    value: json!("octocat"),
                },
            ),
            (
                "repo".to_owned(),
                PipelineParamBinding {
                    declared_type: "string".to_owned(),
                    source: "cli".to_owned(),
                    value: json!("hello-world"),
                },
            ),
            (
                "channel".to_owned(),
                PipelineParamBinding {
                    declared_type: "string".to_owned(),
                    source: "default".to_owned(),
                    value: json!("#general"),
                },
            ),
        ]);

        let plan = build_pipeline_plan(&definition, &bindings).unwrap();
        assert_eq!(plan.execution_order, vec!["fetch", "notify"]);
        assert_eq!(plan.steps[0].input["owner"], "octocat");
        assert_eq!(plan.steps[0].input["repo"], "hello-world");
        assert_eq!(plan.steps[1].input["channel"], "#general");
        assert_eq!(
            plan.steps[1].input["text"],
            "New issues: {{steps.fetch.output.issues | length}}"
        );
        assert_eq!(
            plan.steps[1].unresolved_templates,
            vec!["steps.fetch.output.issues | length"]
        );
    }

    #[test]
    fn discover_pipelines_reports_validity_by_directory() {
        let temp_root = std::env::temp_dir().join(format!(
            "fwc-pipeline-discovery-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let project_root = temp_root.join("project");
        let user_root = temp_root.join("user");
        std::fs::create_dir_all(&project_root).unwrap();
        std::fs::create_dir_all(&user_root).unwrap();

        std::fs::write(
            project_root.join("notify.toml"),
            r#"
[pipeline]
name = "notify"

[[steps]]
id = "fetch"
operation = "github.list_issues"
"#,
        )
        .unwrap();
        std::fs::write(user_root.join("broken.toml"), "not valid toml = {").unwrap();

        let discovered = discover_pipelines_in_directories(&[
            ("project".to_owned(), project_root),
            ("user".to_owned(), user_root),
        ])
        .unwrap();

        assert_eq!(discovered.len(), 2);
        assert!(
            discovered
                .iter()
                .any(|pipeline| pipeline.name == "notify" && pipeline.valid)
        );
        assert!(
            discovered
                .iter()
                .any(|pipeline| pipeline.name == "broken" && !pipeline.valid)
        );

        let _ = std::fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn estimate_pipeline_summarizes_calls_risk_capabilities_and_approvals() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "notify-on-new-issues"

[[steps]]
id = "fetch"
operation = "github.list_issues"

[[steps]]
id = "notify"
operation = "slack.send_message"
depends_on = ["fetch"]
condition = "{{steps.fetch.output.issues | length}} > 0"
"#,
        )
        .unwrap();

        let plan = build_pipeline_plan(&definition, &BTreeMap::new()).unwrap();
        let operations = BTreeMap::from([
            (
                "github.list_issues".to_owned(),
                PipelineOperationMetadata {
                    connector: "github".to_owned(),
                    selector: "issues.list".to_owned(),
                    canonical_id: "github.list_issues".to_owned(),
                    capability: "github.read".to_owned(),
                    risk_level: "low".to_owned(),
                    safety_tier: "safe".to_owned(),
                    requires_approval: false,
                    approval_mode: "none".to_owned(),
                    rate_limits: Some(vec![RateLimitSummary {
                        scope: "core".to_owned(),
                        requests: 5_000,
                        window: "1h".to_owned(),
                    }]),
                },
            ),
            (
                "slack.send_message".to_owned(),
                PipelineOperationMetadata {
                    connector: "slack".to_owned(),
                    selector: "messages.send".to_owned(),
                    canonical_id: "slack.send_message".to_owned(),
                    capability: "slack.write".to_owned(),
                    risk_level: "medium".to_owned(),
                    safety_tier: "risky".to_owned(),
                    requires_approval: true,
                    approval_mode: "policy".to_owned(),
                    rate_limits: Some(vec![RateLimitSummary {
                        scope: "messages-write".to_owned(),
                        requests: 100,
                        window: "1m".to_owned(),
                    }]),
                },
            ),
        ]);

        let estimate = estimate_pipeline(&plan, &operations).unwrap();
        assert_eq!(estimate.step_count, 2);
        assert_eq!(estimate.estimated_api_calls.min, 1);
        assert_eq!(estimate.estimated_api_calls.max, 2);
        assert_eq!(estimate.estimated_api_calls.summary, "~1-2 API calls");
        assert_eq!(estimate.risk_assessment.level, "medium");
        assert_eq!(estimate.risk_assessment.highest_safety_tier, "risky");
        assert_eq!(
            estimate.required_capabilities,
            vec!["github.read", "slack.write"]
        );
        assert_eq!(estimate.required_approvals.len(), 1);
        assert_eq!(estimate.required_approvals[0].step_id, "notify");
        assert_eq!(estimate.required_approvals[0].mode, "policy");
        assert_eq!(estimate.rate_limit_impact.len(), 2);
        assert_eq!(estimate.rate_limit_impact[0].capability, "github.read");
        assert_eq!(estimate.rate_limit_impact[1].capability, "slack.write");
        assert_eq!(estimate.rate_limit_impact[1].estimated_api_calls.min, 0);
        assert_eq!(estimate.rate_limit_impact[1].estimated_api_calls.max, 1);
        assert!(
            estimate
                .notes
                .iter()
                .any(|note| note.contains("manifest-declared ceilings"))
        );
        assert!(
            estimate
                .notes
                .iter()
                .any(|note| note.contains("Conditional steps"))
        );
    }

    #[test]
    fn estimate_pipeline_includes_retry_allowances_in_calls_and_rate_limits() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "retry-aware-estimate"

[[steps]]
id = "fetch"
operation = "github.list_issues"
on_error = "retry"

[[steps]]
id = "fetch-again"
operation = "github.list_issues"
condition = "true"
on_error = "retry(10)"
"#,
        )
        .unwrap();
        let plan = build_pipeline_plan(&definition, &BTreeMap::new()).unwrap();
        let operations = BTreeMap::from([(
            "github.list_issues".to_owned(),
            PipelineOperationMetadata {
                connector: "github".to_owned(),
                selector: "issues.list".to_owned(),
                canonical_id: "github.list_issues".to_owned(),
                capability: "github.read".to_owned(),
                risk_level: "low".to_owned(),
                safety_tier: "safe".to_owned(),
                requires_approval: false,
                approval_mode: "none".to_owned(),
                rate_limits: Some(vec![RateLimitSummary {
                    scope: "core".to_owned(),
                    requests: 5_000,
                    window: "1h".to_owned(),
                }]),
            },
        )]);

        let estimate = estimate_pipeline(&plan, &operations).unwrap();
        assert_eq!(estimate.estimated_api_calls.min, 1);
        assert_eq!(estimate.estimated_api_calls.max, 15);
        assert_eq!(estimate.estimated_api_calls.summary, "~1-15 API calls");
        let fetch = estimate
            .steps
            .iter()
            .find(|step| step.id == "fetch")
            .unwrap();
        assert_eq!(fetch.on_error, PipelineErrorPolicy::Retry(3));
        assert_eq!(fetch.estimated_api_calls.min, 1);
        assert_eq!(fetch.estimated_api_calls.max, 4);
        let conditional = estimate
            .steps
            .iter()
            .find(|step| step.id == "fetch-again")
            .unwrap();
        assert_eq!(conditional.on_error, PipelineErrorPolicy::Retry(10));
        assert_eq!(conditional.estimated_api_calls.min, 0);
        assert_eq!(conditional.estimated_api_calls.max, 11);
        assert_eq!(estimate.rate_limit_impact.len(), 1);
        assert_eq!(estimate.rate_limit_impact[0].estimated_api_calls.min, 1);
        assert_eq!(estimate.rate_limit_impact[0].estimated_api_calls.max, 15);
        assert_eq!(serde_json::to_value(fetch).unwrap()["on_error"], "retry(3)");
    }

    #[test]
    fn estimate_pipeline_retains_failure_branch_risk_authority_and_call_bounds() {
        let definition = parse_pipeline_definition(
            "[pipeline]\nname = 'fallback-estimate'\n\
             [[steps]]\nid = 'source'\noperation = 'github.list_issues'\n\
             on_error = 'fallback(handler)'\n\
             [[steps]]\nid = 'handler'\noperation = 'slack.send_message'\n",
        )
        .unwrap();
        let plan = build_pipeline_plan(&definition, &BTreeMap::new()).unwrap();
        let operations = BTreeMap::from([
            (
                "github.list_issues".to_owned(),
                PipelineOperationMetadata {
                    connector: "github".to_owned(),
                    selector: "issues.list".to_owned(),
                    canonical_id: "github.list_issues".to_owned(),
                    capability: "github.read".to_owned(),
                    risk_level: "low".to_owned(),
                    safety_tier: "safe".to_owned(),
                    requires_approval: false,
                    approval_mode: "none".to_owned(),
                    rate_limits: Some(Vec::new()),
                },
            ),
            (
                "slack.send_message".to_owned(),
                PipelineOperationMetadata {
                    connector: "slack".to_owned(),
                    selector: "messages.send".to_owned(),
                    canonical_id: "slack.send_message".to_owned(),
                    capability: "slack.write".to_owned(),
                    risk_level: "medium".to_owned(),
                    safety_tier: "risky".to_owned(),
                    requires_approval: true,
                    approval_mode: "policy".to_owned(),
                    rate_limits: Some(vec![RateLimitSummary {
                        scope: "messages-write".to_owned(),
                        requests: 100,
                        window: "1m".to_owned(),
                    }]),
                },
            ),
        ]);
        let estimate = estimate_pipeline(&plan, &operations).unwrap();
        assert_eq!(estimate.estimated_api_calls.min, 1);
        assert_eq!(estimate.estimated_api_calls.max, 2);
        assert!(estimate.estimated_api_calls.conditional);
        assert_eq!(
            estimate.required_capabilities,
            ["github.read", "slack.write"]
        );
        assert_eq!(estimate.required_approvals[0].step_id, "handler");
        assert_eq!(estimate.risk_assessment.level, "medium");
        assert_eq!(estimate.risk_assessment.steps, ["handler"]);
        assert_eq!(estimate.steps[1].estimated_api_calls.min, 0);
        assert_eq!(estimate.steps[1].estimated_api_calls.max, 1);
        assert_eq!(
            serde_json::to_value(&estimate).unwrap()["steps"][1]["trigger"],
            "on_error(source)"
        );
        assert_eq!(estimate.rate_limit_impact[1].estimated_api_calls.min, 0);
        assert_eq!(estimate.rate_limit_impact[1].rate_limits[0].requests, 100);
        assert!(
            estimate
                .notes
                .iter()
                .any(|note| note.contains("failure triggers"))
        );
    }

    #[test]
    fn estimate_pipeline_calls_out_unknown_rate_limit_metadata() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "unknown-rate-limit-metadata"

[[steps]]
id = "fetch"
operation = "github.list_issues"
"#,
        )
        .unwrap();

        let plan = build_pipeline_plan(&definition, &BTreeMap::new()).unwrap();
        let operations = BTreeMap::from([(
            "github.list_issues".to_owned(),
            PipelineOperationMetadata {
                connector: "github".to_owned(),
                selector: "issues.list".to_owned(),
                canonical_id: "github.list_issues".to_owned(),
                capability: "github.read".to_owned(),
                risk_level: "low".to_owned(),
                safety_tier: "safe".to_owned(),
                requires_approval: false,
                approval_mode: "none".to_owned(),
                rate_limits: None,
            },
        )]);

        let estimate = estimate_pipeline(&plan, &operations).unwrap();

        assert!(
            estimate
                .notes
                .iter()
                .any(|note| note.contains("left their limit state unknown"))
        );
        assert!(estimate.steps[0].rate_limits.is_none());
    }

    #[test]
    fn build_pipeline_plan_preserves_exact_param_placeholder_types() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "typed-params"

[[steps]]
id = "fetch"
operation = "github.get_pull_request"
input = { owner = "{{params.owner}}", pull_number = "{{params.pull_number}}" }

[params.owner]
type = "string"
default = "octocat"

[params.pull_number]
type = "integer"
default = 1
"#,
        )
        .unwrap();

        let bindings = bind_pipeline_params(&definition, &[]).unwrap();
        let plan = build_pipeline_plan(&definition, &bindings).unwrap();

        assert_eq!(plan.steps[0].input["owner"], "octocat");
        assert_eq!(plan.steps[0].input["pull_number"], 1);
    }

    #[test]
    fn build_pipeline_plan_binds_authored_templates_even_when_previews_match() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "literal-parameter"

[[steps]]
id = "fetch"
operation = "github.search_issues"
input = { query = "{{params.query}}" }
condition = "{{params.enabled}}"

[params.query]
type = "string"
default = "{{params.other | tostring}}"

[params.other]
type = "string"
default = "private-value"

[params.enabled]
type = "string"
default = "true"
"#,
        )
        .unwrap();
        let params = bind_pipeline_params(&definition, &[]).unwrap();
        let plan = build_pipeline_plan(&definition, &params).unwrap();
        assert_eq!(plan.steps[0].input["query"], params["query"].value);
        assert_eq!(plan.steps[0].input_template["query"], "{{params.query}}");
        assert_eq!(plan.steps[0].condition.as_deref(), Some("true"));
        assert_eq!(
            plan.steps[0].condition_template.as_deref(),
            Some("{{params.enabled}}")
        );

        // Identical previews can describe different effects. A checkpoint must
        // bind the authored expressions, not just the substituted preview.
        let mut changed = definition.clone();
        changed.steps[0].input = toml::Value::try_from(&plan.steps[0].input).unwrap();
        changed.steps[0].condition = plan.steps[0].condition.clone();
        let other = build_pipeline_plan(&changed, &params).unwrap();
        assert_eq!(plan.steps[0].input, other.steps[0].input);
        assert_eq!(plan.steps[0].condition, other.steps[0].condition);
        assert_ne!(
            checkpoint::RunBinding::new(
                "pipeline",
                &plan,
                "http://127.0.0.1:8080",
                "z:work",
                &plan.execution_order,
            )
            .unwrap(),
            checkpoint::RunBinding::new(
                "pipeline",
                &other,
                "http://127.0.0.1:8080",
                "z:work",
                &other.execution_order,
            )
            .unwrap(),
        );
    }

    #[test]
    fn build_pipeline_plan_keeps_surrounding_whitespace_for_param_templates() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "spaced-params"

[[steps]]
id = "fetch"
operation = "github.get_pull_request"
input = { note = " {{params.pull_number}} " }

[params.pull_number]
type = "integer"
default = 1
"#,
        )
        .unwrap();

        let bindings = bind_pipeline_params(&definition, &[]).unwrap();
        let plan = build_pipeline_plan(&definition, &bindings).unwrap();

        assert_eq!(plan.steps[0].input["note"], " 1 ");
    }

    #[test]
    fn estimate_pipeline_requires_operation_metadata_for_every_step() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "missing-metadata"

[[steps]]
id = "fetch"
operation = "github.list_issues"
"#,
        )
        .unwrap();

        let plan = build_pipeline_plan(&definition, &BTreeMap::new()).unwrap();
        let error = estimate_pipeline(&plan, &BTreeMap::new()).unwrap_err();
        assert!(error.contains("missing manifest metadata"));
        assert!(error.contains("fetch"));
    }

    #[test]
    fn builtin_recipe_catalog_is_present_and_validates() {
        let recipes = builtin_recipe_summaries();

        assert!(recipes.len() >= 15);
        assert!(recipes.iter().all(|recipe| recipe.valid));
        assert!(
            recipes
                .iter()
                .any(|recipe| recipe.slug == "github-pr-review-notify")
        );
        assert!(
            recipes
                .iter()
                .any(|recipe| recipe.slug == "slack-incident-to-github-issue")
        );
    }

    #[test]
    fn load_builtin_recipe_returns_exportable_definition() {
        let recipe = load_builtin_recipe("sentry-issue-to-jira").unwrap();

        assert_eq!(recipe.slug, "sentry-issue-to-jira");
        assert_eq!(
            recipe.export_path,
            ".fwc/pipelines/sentry-issue-to-jira.toml"
        );
        assert_eq!(recipe.definition.pipeline.name, "sentry-issue-to-jira");
        assert!(recipe.validation.valid);
        assert!(recipe.toml.starts_with("[pipeline]"));
    }

    // ── Additional tests ──────────────────────────────────────────

    #[test]
    fn parse_map_expression_three_rules() {
        let spec = parse_map_expression("a -> x, b -> y, c -> z").unwrap();
        assert_eq!(spec.rules.len(), 3);
    }

    #[test]
    fn parse_map_expression_with_nested_path() {
        let spec = parse_map_expression("data.items[0].name -> output.name").unwrap();
        assert_eq!(spec.rules[0].source, "data.items[0].name");
        assert_eq!(spec.rules[0].target, "output.name");
    }

    #[test]
    fn parse_map_expression_literal_boolean() {
        let spec = parse_map_expression("true -> flag").unwrap();
        assert_eq!(spec.rules[0].source, "true");
    }

    #[test]
    fn parse_map_expression_literal_number() {
        let spec = parse_map_expression("42 -> count").unwrap();
        assert_eq!(spec.rules[0].source, "42");
    }

    #[test]
    fn parse_map_expression_only_whitespace() {
        let err = parse_map_expression("   ").unwrap_err();
        assert!(err.contains("no mapping rules"));
    }

    #[test]
    fn parse_map_expression_only_commas() {
        let err = parse_map_expression(",,,").unwrap_err();
        assert!(err.contains("no mapping rules"));
    }

    #[test]
    fn parse_map_file_three_rules() {
        let content = r#"[
            {"source": "a", "target": "x"},
            {"source": "b", "target": "y"},
            {"source": "c", "target": "z"}
        ]"#;
        let spec = parse_map_file(content).unwrap();
        assert_eq!(spec.rules.len(), 3);
    }

    #[test]
    fn resolve_literal_string_empty() {
        let val = resolve_source("\"\"", &json!({}));
        assert_eq!(val, Some(json!("")));
    }

    #[test]
    fn resolve_negative_number() {
        let val = resolve_source("-5", &json!({}));
        assert_eq!(val, Some(json!(-5)));
    }

    #[test]
    fn resolve_nested_three_levels() {
        let output = json!({"a": {"b": {"c": 99}}});
        let val = resolve_source("a.b.c", &output);
        assert_eq!(val, Some(json!(99)));
    }

    #[test]
    fn resolve_array_direct_index() {
        let output = json!({"list": ["x", "y", "z"]});
        let val = resolve_source("list[2]", &output);
        assert_eq!(val, Some(json!("z")));
    }

    #[test]
    fn resolve_nested_arrays() {
        let output = json!({"a": [{"b": [1, 2, 3]}]});
        let val = resolve_source("a[0].b[2]", &output);
        assert_eq!(val, Some(json!(3)));
    }

    #[test]
    fn resolve_path_missing_intermediate() {
        let output = json!({"a": {"b": 1}});
        let val = resolve_source("a.c.d", &output);
        assert_eq!(val, None);
    }

    #[test]
    fn resolve_path_array_on_non_array() {
        let output = json!({"a": "string"});
        let val = resolve_source("a[0]", &output);
        assert_eq!(val, None);
    }

    #[test]
    fn set_target_overwrite() {
        let mut output = Map::new();
        set_target(&mut output, "key", json!("first"));
        set_target(&mut output, "key", json!("second"));
        assert_eq!(output["key"], json!("second"));
    }

    #[test]
    fn set_target_multiple_nested_siblings() {
        let mut output = Map::new();
        set_target(&mut output, "obj.a", json!(1));
        set_target(&mut output, "obj.b", json!(2));
        set_target(&mut output, "obj.c", json!(3));
        assert_eq!(output["obj"]["a"], json!(1));
        assert_eq!(output["obj"]["b"], json!(2));
        assert_eq!(output["obj"]["c"], json!(3));
    }

    #[test]
    fn apply_mapping_all_missing_sources() {
        let output = json!({});
        let spec = parse_map_expression("a -> x, b -> y, c -> z").unwrap();
        let result = apply_mapping(&output, &spec);
        assert_eq!(result.errors.len(), 3);
    }

    #[test]
    fn apply_mapping_with_boolean_literal() {
        let output = json!({"title": "Bug"});
        let spec = parse_map_expression("title -> text, true -> active").unwrap();
        let result = apply_mapping(&output, &spec);
        assert!(result.errors.is_empty());
        assert_eq!(result.output["active"], true);
    }

    #[test]
    fn apply_mapping_with_null_literal() {
        let spec = parse_map_expression("null -> field").unwrap();
        let result = apply_mapping(&json!({}), &spec);
        assert!(result.errors.is_empty());
        assert!(result.output["field"].is_null());
    }

    #[test]
    fn apply_mapping_with_number_literal() {
        let spec = parse_map_expression("100 -> count").unwrap();
        let result = apply_mapping(&json!({}), &spec);
        assert!(result.errors.is_empty());
        assert_eq!(result.output["count"], 100);
    }

    #[test]
    fn mapping_error_display_format() {
        let err = MappingError {
            source: "x.y".to_owned(),
            target: "z".to_owned(),
            message: "oops".to_owned(),
        };
        assert_eq!(err.to_string(), "x.y -> z: oops");
    }

    #[test]
    fn mapping_spec_default_is_empty() {
        let spec = MappingSpec::default();
        assert!(spec.rules.is_empty());
    }

    #[test]
    fn map_rule_clone() {
        let rule = MapRule {
            source: "a".to_owned(),
            target: "b".to_owned(),
        };
        let cloned = rule.clone();
        assert_eq!(rule, cloned);
    }

    #[test]
    fn pipe_plan_clone() {
        let plan = PipePlan {
            source_operation: "a.b".to_owned(),
            target_operation: "c.d".to_owned(),
            mapping: MappingSpec::default(),
            requires_approval: false,
            preview_input: None,
        };
        let cloned = plan.clone();
        assert_eq!(plan.source_operation, cloned.source_operation);
        assert_eq!(plan.target_operation, cloned.target_operation);
    }

    #[test]
    fn pipeline_validation_empty_name() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = ""

[[steps]]
id = "fetch"
operation = "github.list_issues"
"#,
        )
        .unwrap();
        let validation = validate_pipeline_definition(&definition);
        assert!(!validation.valid);
        assert!(
            validation
                .errors
                .iter()
                .any(|e| e.contains("pipeline.name must not be empty"))
        );
    }

    #[test]
    fn pipeline_validation_empty_step_id() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "test"

[[steps]]
id = ""
operation = "github.list_issues"
"#,
        )
        .unwrap();
        let validation = validate_pipeline_definition(&definition);
        assert!(!validation.valid);
        assert!(validation.errors.iter().any(|e| e.contains("non-empty id")));
    }

    #[test]
    fn pipeline_validation_empty_operation() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "test"

[[steps]]
id = "fetch"
operation = ""
"#,
        )
        .unwrap();
        let validation = validate_pipeline_definition(&definition);
        assert!(!validation.valid);
        assert!(
            validation
                .errors
                .iter()
                .any(|e| e.contains("non-empty operation"))
        );
    }

    #[test]
    fn pipeline_validation_duplicate_step_ids() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "test"

[[steps]]
id = "fetch"
operation = "a.b"

[[steps]]
id = "fetch"
operation = "c.d"
"#,
        )
        .unwrap();
        let validation = validate_pipeline_definition(&definition);
        assert!(!validation.valid);
        assert!(
            validation
                .errors
                .iter()
                .any(|e| e.contains("duplicate pipeline step id"))
        );
    }

    #[test]
    fn pipeline_validation_self_dependency() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "test"

[[steps]]
id = "fetch"
operation = "a.b"
depends_on = ["fetch"]
"#,
        )
        .unwrap();
        let validation = validate_pipeline_definition(&definition);
        assert!(!validation.valid);
        assert!(
            validation
                .errors
                .iter()
                .any(|e| e.contains("cannot depend on itself"))
        );
    }

    #[test]
    fn pipeline_validation_unknown_dependency() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "test"

[[steps]]
id = "fetch"
operation = "a.b"
depends_on = ["nonexistent"]
"#,
        )
        .unwrap();
        let validation = validate_pipeline_definition(&definition);
        assert!(!validation.valid);
        assert!(validation.errors.iter().any(|e| e.contains("unknown step")));
    }

    #[test]
    fn pipeline_validation_unsupported_param_type() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "test"

[[steps]]
id = "fetch"
operation = "a.b"

[params.x]
type = "custom_type"
"#,
        )
        .unwrap();
        let validation = validate_pipeline_definition(&definition);
        assert!(!validation.valid);
        assert!(
            validation
                .errors
                .iter()
                .any(|e| e.contains("unsupported type"))
        );
    }

    #[test]
    fn pipeline_validation_no_steps() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "empty"
"#,
        )
        .unwrap();
        let validation = validate_pipeline_definition(&definition);
        assert!(!validation.valid);
        assert!(validation.errors.iter().any(|e| e.contains("at least one")));
    }

    #[test]
    fn pipeline_valid_three_steps_linear_chain() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "chain"

[[steps]]
id = "a"
operation = "x.a"

[[steps]]
id = "b"
operation = "x.b"
depends_on = ["a"]

[[steps]]
id = "c"
operation = "x.c"
depends_on = ["b"]
"#,
        )
        .unwrap();
        let validation = validate_pipeline_definition(&definition);
        assert!(validation.valid);
        assert_eq!(validation.execution_order, vec!["a", "b", "c"]);
    }

    #[test]
    fn bind_pipeline_params_missing_required() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "test"

[[steps]]
id = "fetch"
operation = "a.b"

[params.owner]
type = "string"
required = true
"#,
        )
        .unwrap();
        let errors = bind_pipeline_params(&definition, &[]).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("missing required")));
    }

    #[test]
    fn bind_pipeline_params_unknown_param() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "test"

[[steps]]
id = "fetch"
operation = "a.b"

[params.owner]
type = "string"
default = "x"
"#,
        )
        .unwrap();
        let errors = bind_pipeline_params(&definition, &["unknown=val".to_owned()]).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("unknown pipeline parameter"))
        );
    }

    #[test]
    fn bind_pipeline_params_invalid_format() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "test"

[[steps]]
id = "fetch"
operation = "a.b"

[params.owner]
type = "string"
default = "x"
"#,
        )
        .unwrap();
        let errors = bind_pipeline_params(&definition, &["no-equals-sign".to_owned()]).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("expected KEY=VALUE")));
    }

    #[test]
    fn bind_pipeline_params_type_mismatch() {
        let definition = parse_pipeline_definition(
            r#"
[pipeline]
name = "test"

[[steps]]
id = "fetch"
operation = "a.b"

[params.count]
type = "integer"
required = true
"#,
        )
        .unwrap();
        let errors = bind_pipeline_params(&definition, &["count=hello".to_owned()]).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("expected type")));
    }

    #[test]
    fn builtin_recipe_slugs_non_empty() {
        let slugs = builtin_recipe_slugs();
        assert!(slugs.len() >= 15);
    }

    #[test]
    fn builtin_recipe_slugs_unique() {
        let slugs = builtin_recipe_slugs();
        let set: std::collections::HashSet<&str> = slugs.iter().copied().collect();
        assert_eq!(slugs.len(), set.len());
    }

    #[test]
    fn load_builtin_recipe_not_found() {
        let err = load_builtin_recipe("nonexistent-recipe").unwrap_err();
        assert!(err.contains("no built-in recipe"));
    }

    #[test]
    fn load_builtin_recipe_github_open_issues() {
        let recipe = load_builtin_recipe("github-open-issues-to-slack").unwrap();
        assert!(recipe.validation.valid);
        assert_eq!(recipe.definition.steps.len(), 2);
    }

    #[test]
    fn load_builtin_recipe_jira_backlog() {
        let recipe = load_builtin_recipe("jira-backlog-to-slack").unwrap();
        assert!(recipe.validation.valid);
        assert_eq!(recipe.category, "development");
    }

    #[test]
    fn load_builtin_recipe_linear_triage() {
        let recipe = load_builtin_recipe("linear-triage-to-slack").unwrap();
        assert!(recipe.validation.valid);
        assert_eq!(recipe.required_connectors, vec!["linear", "slack"]);
    }

    #[test]
    fn load_builtin_recipe_slack_cross_post() {
        let recipe = load_builtin_recipe("slack-cross-post-gmail-draft").unwrap();
        assert!(recipe.validation.valid);
        assert_eq!(recipe.category, "communication");
    }

    #[test]
    fn load_builtin_recipe_llm_budget() {
        let recipe = load_builtin_recipe("llm-budget-to-slack").unwrap();
        assert!(recipe.validation.valid);
        assert_eq!(recipe.category, "operations");
    }

    #[test]
    fn builtin_recipe_summaries_all_valid() {
        let summaries = builtin_recipe_summaries();
        for summary in &summaries {
            assert!(summary.valid, "recipe {} should be valid", summary.slug);
        }
    }

    #[test]
    fn builtin_recipe_summaries_sorted_by_category() {
        let summaries = builtin_recipe_summaries();
        for window in summaries.windows(2) {
            assert!(
                window[0].category <= window[1].category,
                "{} should come before {}",
                window[0].slug,
                window[1].slug
            );
        }
    }

    #[test]
    fn builtin_recipe_export_path_format() {
        assert_eq!(
            builtin_recipe_export_path("my-recipe"),
            ".fwc/pipelines/my-recipe.toml"
        );
    }

    #[test]
    fn default_pipeline_roots_project() {
        let roots = default_pipeline_roots(std::path::Path::new("/project"));
        assert_eq!(
            roots.project,
            std::path::PathBuf::from("/project/.fwc/pipelines")
        );
    }

    #[test]
    fn is_supported_param_type_all_valid() {
        for t in &[
            "string", "integer", "number", "boolean", "array", "object", "any",
        ] {
            assert!(is_supported_param_type(t), "{t} should be supported");
        }
    }

    #[test]
    fn is_supported_param_type_invalid() {
        assert!(!is_supported_param_type("custom"));
        assert!(!is_supported_param_type(""));
        assert!(!is_supported_param_type("int"));
    }

    #[test]
    fn value_matches_type_string() {
        assert!(value_matches_type(&json!("hello"), "string"));
        assert!(!value_matches_type(&json!(42), "string"));
    }

    #[test]
    fn value_matches_type_integer() {
        assert!(value_matches_type(&json!(42), "integer"));
        assert!(!value_matches_type(&json!("42"), "integer"));
    }

    #[test]
    fn value_matches_type_number() {
        assert!(value_matches_type(&json!(1.5), "number"));
        assert!(value_matches_type(&json!(42), "number"));
        assert!(!value_matches_type(&json!("42"), "number"));
    }

    #[test]
    fn value_matches_type_boolean() {
        assert!(value_matches_type(&json!(true), "boolean"));
        assert!(!value_matches_type(&json!("true"), "boolean"));
    }

    #[test]
    fn value_matches_type_array() {
        assert!(value_matches_type(&json!([1, 2]), "array"));
        assert!(!value_matches_type(&json!({}), "array"));
    }

    #[test]
    fn value_matches_type_object() {
        assert!(value_matches_type(&json!({}), "object"));
        assert!(!value_matches_type(&json!([]), "object"));
    }

    #[test]
    fn value_matches_type_any() {
        assert!(value_matches_type(&json!(null), "any"));
        assert!(value_matches_type(&json!("x"), "any"));
        assert!(value_matches_type(&json!(42), "any"));
    }

    #[test]
    fn value_matches_type_unknown() {
        assert!(!value_matches_type(&json!("x"), "unknown_type"));
    }

    #[test]
    fn json_type_name_variants() {
        assert_eq!(json_type_name(&json!(null)), "null");
        assert_eq!(json_type_name(&json!(true)), "boolean");
        assert_eq!(json_type_name(&json!(42)), "integer");
        assert_eq!(json_type_name(&json!(1.5)), "number");
        assert_eq!(json_type_name(&json!("x")), "string");
        assert_eq!(json_type_name(&json!([])), "array");
        assert_eq!(json_type_name(&json!({})), "object");
    }

    #[test]
    fn parse_cli_param_value_string() {
        assert_eq!(parse_cli_param_value("hello"), json!("hello"));
    }

    #[test]
    fn parse_cli_param_value_integer() {
        assert_eq!(parse_cli_param_value("42"), json!(42));
    }

    #[test]
    fn parse_cli_param_value_boolean() {
        assert_eq!(parse_cli_param_value("true"), json!(true));
    }

    #[test]
    fn parse_cli_param_value_json_object() {
        assert_eq!(
            parse_cli_param_value(r#"{"key":"val"}"#),
            json!({"key": "val"})
        );
    }

    #[test]
    fn toml_to_json_string() {
        let v = toml::Value::String("hello".into());
        assert_eq!(toml_to_json(&v).unwrap(), json!("hello"));
    }

    #[test]
    fn toml_to_json_integer() {
        let v = toml::Value::Integer(42);
        assert_eq!(toml_to_json(&v).unwrap(), json!(42));
    }

    #[test]
    fn pipeline_risk_rank_values() {
        assert_eq!(pipeline_risk_rank("low"), 1);
        assert_eq!(pipeline_risk_rank("medium"), 2);
        assert_eq!(pipeline_risk_rank("high"), 3);
        assert_eq!(pipeline_risk_rank("critical"), 4);
        assert_eq!(pipeline_risk_rank("unknown"), 0);
    }

    #[test]
    fn pipeline_safety_tier_rank_values() {
        assert_eq!(pipeline_safety_tier_rank("safe"), 1);
        assert_eq!(pipeline_safety_tier_rank("risky"), 2);
        assert_eq!(pipeline_safety_tier_rank("dangerous"), 3);
        assert_eq!(pipeline_safety_tier_rank("critical"), 4);
        assert_eq!(pipeline_safety_tier_rank("forbidden"), 5);
        assert_eq!(pipeline_safety_tier_rank("unknown"), 0);
    }

    #[test]
    fn estimated_api_calls_unconditional() {
        let calls = estimated_api_calls(false, &PipelineErrorPolicy::Abort);
        assert_eq!(calls.min, 1);
        assert_eq!(calls.max, 1);
        assert!(!calls.conditional);
        assert_eq!(calls.summary, "~1 API call");
    }

    #[test]
    fn estimated_api_calls_conditional() {
        let calls = estimated_api_calls(true, &PipelineErrorPolicy::Abort);
        assert_eq!(calls.min, 0);
        assert_eq!(calls.max, 1);
        assert!(calls.conditional);
        assert_eq!(calls.summary, "~0-1 API calls");
    }

    #[test]
    fn estimated_api_call_summary_equal() {
        assert_eq!(estimated_api_call_summary(3, 3), "~3 API calls");
    }

    #[test]
    fn estimated_api_call_summary_range() {
        assert_eq!(estimated_api_call_summary(1, 5), "~1-5 API calls");
    }

    #[test]
    fn estimated_api_call_summary_single() {
        assert_eq!(estimated_api_call_summary(1, 1), "~1 API call");
    }

    #[test]
    fn pipeline_definition_parse_invalid_toml() {
        let err = parse_pipeline_definition("not valid toml {{{").unwrap_err();
        assert!(err.contains("invalid pipeline TOML"));
    }

    #[test]
    fn resolve_pipeline_reference_nonexistent_file() {
        let roots = PipelineRoots {
            project: std::path::PathBuf::from("/nonexistent"),
            user: None,
        };
        let err = resolve_pipeline_reference("/nonexistent/pipeline.toml", &roots).unwrap_err();
        assert!(err.contains("not found"));
    }
}
