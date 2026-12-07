//! `Apple Reminders` process client based on `osascript`.
//!
//! Subprocess invocations are bounded by the
//! [`crate::types::AppleRemindersConfig::subprocess_timeout_secs`]
//! field (default 30s) per H.1 production hardening (krxpn). The
//! `bounded_subprocess` module owns the timeout / kill-on-
//! expiry / stderr-truncation contract.

use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::bounded_subprocess::{self, BoundedOutput, InvocationBudget, run_with_budget};
use crate::error::{AppleRemindersError, AppleRemindersResult};
use crate::types::AppleRemindersConfig;

#[cfg(test)]
const TEST_FAKE_SUCCESS_OSASCRIPT: &str = "__fcp_apple_reminders_fake_success_osascript__";
#[cfg(test)]
const TEST_FAKE_SUCCESS_OSASCRIPT_PATH: &str = "/tmp/fcp-apple-reminders-osascript-e2e-success";
#[cfg(test)]
const TEST_FAKE_ERRORS_OSASCRIPT: &str = "__fcp_apple_reminders_fake_errors_osascript__";
#[cfg(test)]
const TEST_FAKE_ERRORS_OSASCRIPT_PATH: &str = "/tmp/fcp-apple-reminders-osascript-e2e-errors";

// Encode Apple event results before osascript prints them. Text delimiters can
// occur in titles, bodies and container names, and list-to-text coercion can
// concatenate adjacent records.
const JSON_PRELUDE: &str = r#"use framework "Foundation"
use scripting additions

on encodeResult(resultItems)
  set resultData to current application's NSJSONSerialization's dataWithJSONObject:resultItems options:0 |error|:(missing value)
  if resultData is missing value then error "Cannot encode application result"
  set resultText to current application's NSString's alloc()'s initWithData:resultData encoding:(current application's NSUTF8StringEncoding)
  return resultText as text
end encodeResult

on sameId(actualId, requestedId)
  set actualText to current application's NSString's stringWithString:actualId
  return (actualText's isEqualToString:requestedId) as boolean
end sameId

on dateAtInstant(instantString)
  set formatter to current application's NSISO8601DateFormatter's new()
  set instant to formatter's dateFromString:instantString
  if instant is missing value then error "Invalid scheduled instant"
  set nativeDate to instant as date
  -- A local AppleScript date can collapse the two occurrences of a clock
  -- time during a DST transition. Reject a lossy conversion before make.
  set expectedText to (formatter's stringFromDate:instant) as text
  if my instantText(nativeDate) is not expectedText then error "The local calendar cannot represent this instant unambiguously"
  return nativeDate
end dateAtInstant

on instantText(nativeDate)
  if nativeDate is missing value then return ""
  set formatter to current application's NSISO8601DateFormatter's new()
  return (formatter's stringFromDate:nativeDate) as text
end instantText
"#;

const LIST_LISTS_SCRIPT: &str = r#"
tell application "Reminders"
  set outputLines to {}
  repeat with theList in lists
    set end of outputLines to {(id of theList as text), (name of theList as text)}
  end repeat
  return my encodeResult(outputLines)
end tell
"#;

const LIST_REMINDERS_SCRIPT: &str = r#"
on run argv
  set requestedList to ""
  if (count of argv) ≥ 1 then set requestedList to item 1 of argv
  set requestedId to ""
  if (count of argv) ≥ 2 then set requestedId to item 2 of argv
  set outputLines to {}
  tell application "Reminders"
    if requestedId is not "" then
      set selectedList to list id requestedId
      set sourceLists to {selectedList}
    else
      set sourceLists to lists
    end if
    repeat with theList in sourceLists
      if requestedId is not "" or requestedList is "" or (name of theList as text) is requestedList then
        repeat with theReminder in reminders of theList
          set dueText to ""
          if due date of theReminder is not missing value then set dueText to (due date of theReminder as text)
          set end of outputLines to {(id of theReminder as text), (name of theReminder as text), (name of theList as text), ((completed of theReminder) as text), dueText, (id of theList as text)}
        end repeat
      end if
    end repeat
  end tell
  return my encodeResult(outputLines)
end run
"#;

const CREATE_REMINDER_SCRIPT: &str = r#"
on run argv
  set reminderTitle to item 1 of argv
  set requestedList to item 2 of argv
  set requestedId to ""
  if (count of argv) ≥ 3 then set requestedId to item 3 of argv
  set requestedBody to ""
  if (count of argv) ≥ 4 then set requestedBody to item 4 of argv
  set scheduledDate to missing value
  if (count of argv) ≥ 5 then set scheduledDate to my dateAtInstant(item 5 of argv)
  tell application "Reminders"
    if requestedId is not "" then
      set targetList to list id requestedId
      if not my sameId((id of targetList as text), requestedId) then error "Reminders returned a different list identifier"
    else if requestedList is "" then
      set targetList to first list
    else
      set matchingLists to every list whose name is requestedList
      if (count of matchingLists) is 0 then error "Reminder list was not found"
      if (count of matchingLists) > 1 then error "Multiple reminder lists match; select a list_id"
      set targetList to item 1 of matchingLists
    end if
    try
      if scheduledDate is missing value then
        set createdReminder to make new reminder at end of reminders of targetList with properties {name:reminderTitle, body:requestedBody}
      else
        set createdReminder to make new reminder at end of reminders of targetList with properties {name:reminderTitle, body:requestedBody, due date:scheduledDate, remind me date:scheduledDate}
      end if
      set actualList to container of createdReminder
      if not my sameId((id of actualList as text), (id of targetList as text)) then error "List mismatch"
      set actualBody to body of createdReminder
      if actualBody is missing value then set actualBody to ""
      return my encodeResult({(id of createdReminder as text), (name of createdReminder as text), (name of actualList as text), (id of actualList as text), (actualBody as text), my instantText(due date of createdReminder), my instantText(remind me date of createdReminder)})
    on error messageText number errorNumber
      if errorNumber is -1743 then error messageText number errorNumber
      error "FCP_REMINDER_CREATE_UNCONFIRMED" number -27001
    end try
  end tell
end run
"#;

const GET_REMINDER_SCRIPT: &str = r#"
on run argv
  set reminderId to item 1 of argv
  tell application "Reminders"
    set theReminder to reminder id reminderId
    set actualId to id of theReminder as text
    if not my sameId(actualId, reminderId) then error "Reminders returned a different identifier"
    set dueText to ""
    set dueValue to due date of theReminder
    if dueValue is not missing value then set dueText to dueValue as text
    set bodyText to body of theReminder
    if bodyText is missing value then set bodyText to ""
    return my encodeResult({actualId, (name of theReminder as text), ((completed of theReminder) as text), dueText, (bodyText as text), my instantText(dueValue), my instantText(remind me date of theReminder)})
  end tell
end run
"#;

const COMPLETE_REMINDER_SCRIPT: &str = r#"
on run argv
  set reminderId to item 1 of argv
  tell application "Reminders"
    set theReminder to reminder id reminderId
    set actualId to id of theReminder as text
    if not my sameId(actualId, reminderId) then error "Reminders returned a different identifier"
    set completed of theReminder to true
    return my encodeResult({(id of theReminder as text), (name of theReminder as text), ((completed of theReminder) as text)})
  end tell
end run
"#;

const RESCHEDULE_REMINDER_SCRIPT: &str = r#"
on run argv
  set reminderId to item 1 of argv
  set scheduledDate to missing value
  if (count of argv) is 2 then set scheduledDate to my dateAtInstant(item 2 of argv)
  tell application "Reminders"
    set targetReminder to reminder id reminderId
    if not my sameId((id of targetReminder as text), reminderId) then error "Reminders returned a different identifier"
    try
      if due date of targetReminder is not scheduledDate then set due date of targetReminder to scheduledDate
      if remind me date of targetReminder is not scheduledDate then set remind me date of targetReminder to scheduledDate
      return my encodeResult({(id of targetReminder as text), my instantText(due date of targetReminder), my instantText(remind me date of targetReminder)})
    on error messageText number errorNumber
      error "FCP_REMINDER_SCHEDULE_UNCONFIRMED" number -27002
    end try
  end tell
end run
"#;

#[derive(Debug, Clone)]
pub struct ScriptInvocation {
    pub script: &'static str,
    pub args: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AppleRemindersClient {
    osascript_path: String,
    default_list: Option<String>,
    subprocess_timeout: Duration,
    request_budget: Option<InvocationBudget>,
}

fn decode_result<T: serde::de::DeserializeOwned>(raw: &str) -> AppleRemindersResult<T> {
    serde_json::from_str(raw)
        .map_err(|_| AppleRemindersError::Parse("Invalid or incomplete Reminders result".into()))
}

pub(crate) fn reminder_resource_uri(id: &str) -> String {
    format!("apple-reminders://reminder/{}", hex::encode(id.as_bytes()))
}

pub(crate) fn list_resource_uri(id: &str) -> String {
    format!("apple-reminders://list/{}", hex::encode(id.as_bytes()))
}

fn reminder_detail(raw: &str, requested: &str) -> AppleRemindersResult<Value> {
    let [id, title, completed, due, body, due_at, remind_at]: [String; 7] = decode_result(raw)?;
    if id != requested {
        return Err(AppleRemindersError::Parse("Reminders returned a different identifier".into()));
    }
    let completed = completed.parse::<bool>().map_err(|_| {
        AppleRemindersError::Parse("Invalid completion state from Reminders".into())
    })?;
    Ok(json!({ "id": id, "title": title, "resource_uri": reminder_resource_uri(&id), "completed": completed, "due": due, "body": body, "due_at": optional_instant(&due_at)?, "remind_at": optional_instant(&remind_at)? }))
}

fn normalized_instant(value: &str) -> Option<String> {
    use chrono::{DateTime, Datelike, SecondsFormat, Utc};

    // The provider stores whole seconds. Chrono discards digits beyond
    // nanoseconds, so check the source precision before parsing.
    if let Some((_, fraction)) = value.split_once('.')
        && fraction
            .bytes()
            .take_while(u8::is_ascii_digit)
            .any(|digit| digit != b'0')
    {
        return None;
    }
    let utc = DateTime::parse_from_rfc3339(value)
        .ok()?
        .with_timezone(&Utc);
    if utc.timestamp_subsec_nanos() != 0 || !(1..=9999).contains(&utc.year()) {
        return None;
    }
    Some(utc.to_rfc3339_opts(SecondsFormat::Secs, true))
}

fn optional_instant(value: &str) -> AppleRemindersResult<Option<String>> {
    if value.is_empty() {
        return Ok(None);
    }
    normalized_instant(value)
        .map(Some)
        .ok_or_else(|| AppleRemindersError::Parse("Invalid timestamp returned by Reminders".into()))
}

fn scheduled_instant(value: &Value) -> AppleRemindersResult<String> {
    value.as_str().and_then(normalized_instant).ok_or_else(|| {
        AppleRemindersError::Config(
            "due_at must be a whole-second RFC 3339 timestamp with a UTC offset".into(),
        )
    })
}

pub(crate) struct ReminderSchedule(Option<String>);

impl ReminderSchedule {
    pub(crate) fn from_input(input: &Value) -> AppleRemindersResult<Self> {
        if input.as_object().is_some_and(|fields| {
            fields
                .keys()
                .any(|field| !matches!(field.as_str(), "reminder_id" | "due_at"))
        }) {
            return Err(AppleRemindersError::Config(
                "reschedule_reminder accepts only reminder_id and due_at".into(),
            ));
        }
        match input.get("due_at") {
            Some(Value::Null) => Ok(Self(None)),
            Some(value) => scheduled_instant(value).map(|instant| Self(Some(instant))),
            None => Err(AppleRemindersError::Config(
                "due_at is required; pass null to clear the due time and alert".into(),
            )),
        }
    }

    fn invocation(&self, reminder_id: &str) -> ScriptInvocation {
        let mut args = vec![reminder_id.to_owned()];
        args.extend(self.0.iter().cloned());
        ScriptInvocation {
            script: RESCHEDULE_REMINDER_SCRIPT,
            args,
        }
    }

    fn receipt(&self, raw: &str, requested_id: &str) -> AppleRemindersResult<Value> {
        let [id, due, alert]: [String; 3] =
            decode_result(raw).map_err(|_| AppleRemindersError::ScheduleUnconfirmed)?;
        let due_at =
            optional_instant(&due).map_err(|_| AppleRemindersError::ScheduleUnconfirmed)?;
        let remind_at =
            optional_instant(&alert).map_err(|_| AppleRemindersError::ScheduleUnconfirmed)?;
        if id != requested_id || due_at != self.0 || remind_at != self.0 {
            return Err(AppleRemindersError::ScheduleUnconfirmed);
        }
        Ok(json!({
            "id": id, "resource_uri": reminder_resource_uri(&id),
            "due_at": due_at, "remind_at": remind_at,
        }))
    }
}

#[derive(Default)]
pub(crate) struct ReminderDetails<'a> {
    body: &'a str,
    due_at: Option<String>,
}

impl<'a> ReminderDetails<'a> {
    pub(crate) fn from_input(input: &'a Value) -> AppleRemindersResult<(&'a str, Self)> {
        let title = input
            .get("title")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
            .ok_or_else(|| {
                AppleRemindersError::Config("title must contain text and cannot contain NUL".into())
            })?;
        let body = match input.get("body") {
            None => "",
            Some(value) => value
                .as_str()
                .filter(|s| !s.contains('\0'))
                .ok_or_else(|| {
                    AppleRemindersError::Config("body must be a string without NUL".into())
                })?,
        };
        let due_at = input
            .get("due_at")
            .map(scheduled_instant)
            .transpose()?;
        Ok((title, Self { body, due_at }))
    }
}

fn created_reminder(
    raw: &str,
    requested_title: &str,
    requested_list: Option<&str>,
    details: &ReminderDetails<'_>,
) -> AppleRemindersResult<Value> {
    let [id, title, list, list_id, body, due, alarm]: [String; 7] =
        decode_result(raw).map_err(|_| AppleRemindersError::CreateUnconfirmed)?;
    let due_at = optional_instant(&due).map_err(|_| AppleRemindersError::CreateUnconfirmed)?;
    let remind_at = optional_instant(&alarm).map_err(|_| AppleRemindersError::CreateUnconfirmed)?;
    if id.trim().is_empty()
        || list_id.trim().is_empty()
        || title != requested_title
        || requested_list.is_some_and(|expected| expected != list_id)
        || body != details.body
        || details.due_at.as_ref().is_some_and(|expected| {
            due_at.as_ref() != Some(expected) || remind_at.as_ref() != Some(expected)
        })
    {
        return Err(AppleRemindersError::CreateUnconfirmed);
    }
    Ok(json!({
        "id": id, "title": title, "resource_uri": reminder_resource_uri(&id),
        "list": list, "list_id": list_id, "list_resource_uri": list_resource_uri(&list_id),
        "body": body, "due_at": due_at, "remind_at": remind_at,
    }))
}

fn parse_list_output(raw: &str) -> AppleRemindersResult<Vec<Value>> {
    let rows: Vec<[String; 2]> = decode_result(raw)?;
    Ok(rows
        .into_iter()
        .map(|[id, name]| json!({ "id": id, "name": name, "resource_uri": list_resource_uri(&id) }))
        .collect())
}

fn parse_reminder_output(raw: &str) -> AppleRemindersResult<Vec<Value>> {
    let rows: Vec<[String; 6]> = decode_result(raw)?;
    rows.into_iter()
        .map(|[id, title, list, completed, due, list_id]| {
            let completed = completed.parse::<bool>().map_err(|_| {
                AppleRemindersError::Parse("Invalid completion state from Reminders".into())
            })?;
            Ok(json!({
                "id": id, "title": title, "resource_uri": reminder_resource_uri(&id),
                "list": list, "list_id": list_id, "list_resource_uri": list_resource_uri(&list_id),
                "completed": completed, "due": due,
            }))
        })
        .collect()
}

impl AppleRemindersClient {
    pub fn from_config(config: &AppleRemindersConfig) -> AppleRemindersResult<Self> {
        config
            .validate()
            .map_err(|error| AppleRemindersError::Config(error.to_string()))?;
        Ok(Self {
            osascript_path: config.osascript_path.clone(),
            default_list: config.default_list.clone(),
            subprocess_timeout: Duration::from_secs(config.subprocess_timeout_secs),
            request_budget: None,
        })
    }

    pub(crate) fn for_invocation(&self, started: Instant, deadline_ms: Option<u64>) -> AppleRemindersResult<Self> {
        let mut client = self.clone();
        client.request_budget = deadline_ms.map(|ms| InvocationBudget::new(started, ms));
        client.check_deadline(false)?;
        Ok(client)
    }

    pub(crate) fn check_deadline(&self, dispatched: bool) -> AppleRemindersResult<()> {
        if self.request_budget.is_some_and(|budget| budget.remaining().is_zero()) {
            return Err(map_subprocess_error(
                bounded_subprocess::SubprocessError::InvocationExpired { dispatched },
            ));
        }
        Ok(())
    }

    fn ensure_supported() -> AppleRemindersResult<()> {
        if std::env::consts::OS != "macos" {
            return Err(AppleRemindersError::UnsupportedPlatform(
                "Apple Reminders connector requires macOS".into(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub const fn list_lists_invocation(&self) -> ScriptInvocation {
        ScriptInvocation {
            script: LIST_LISTS_SCRIPT,
            args: Vec::new(),
        }
    }

    #[must_use]
    pub fn list_reminders_invocation(&self, list_name: Option<&str>) -> ScriptInvocation {
        ScriptInvocation {
            script: LIST_REMINDERS_SCRIPT,
            args: vec![
                list_name
                    .or(self.default_list.as_deref())
                    .unwrap_or("")
                    .to_string(),
            ],
        }
    }

    #[must_use]
    pub fn create_reminder_invocation(
        &self,
        title: &str,
        list_name: Option<&str>,
    ) -> ScriptInvocation {
        ScriptInvocation {
            script: CREATE_REMINDER_SCRIPT,
            args: vec![
                title.to_string(),
                list_name
                    .or(self.default_list.as_deref())
                    .unwrap_or("")
                    .to_string(),
            ],
        }
    }

    #[must_use]
    pub fn complete_reminder_invocation(&self, reminder_id: &str) -> ScriptInvocation {
        ScriptInvocation {
            script: COMPLETE_REMINDER_SCRIPT,
            args: vec![reminder_id.to_string()],
        }
    }

    fn run_invocation(&self, invocation: ScriptInvocation) -> AppleRemindersResult<String> {
        Self::ensure_supported()?;
        self.run_checked_invocation(invocation)
    }

    fn run_checked_invocation(&self, invocation: ScriptInvocation) -> AppleRemindersResult<String> {
        Self::output_text(self.run_script(invocation).map_err(map_subprocess_error)?)
    }

    fn run_script(
        &self,
        invocation: ScriptInvocation,
    ) -> Result<BoundedOutput, bounded_subprocess::SubprocessError> {
        run_with_budget(
            self.build_command(invocation),
            self.subprocess_timeout,
            self.request_budget,
        )
    }

    fn output_text(output: BoundedOutput) -> AppleRemindersResult<String> {
        if !output.status.success() {
            return Err(AppleRemindersError::Process(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        String::from_utf8(output.stdout)
            .map_err(|_| AppleRemindersError::Parse("Invalid UTF-8 from Reminders".into()))
    }

    fn build_command(&self, invocation: ScriptInvocation) -> Command {
        debug_assert!(
            self.osascript_path == crate::types::DEFAULT_OSASCRIPT_PATH || cfg!(test),
            "production Apple Reminders clients only use the canonical osascript path"
        );
        #[cfg(test)]
        let mut command = match self.osascript_path.as_str() {
            TEST_FAKE_SUCCESS_OSASCRIPT => {
                Command::new("/tmp/fcp-apple-reminders-osascript-e2e-success")
            }
            TEST_FAKE_ERRORS_OSASCRIPT => {
                Command::new("/tmp/fcp-apple-reminders-osascript-e2e-errors")
            }
            _ => Command::new(crate::types::DEFAULT_OSASCRIPT_PATH),
        };
        #[cfg(not(test))]
        let mut command = Command::new(crate::types::DEFAULT_OSASCRIPT_PATH);
        command.arg("-e").arg(format!("{JSON_PRELUDE}\n{}", invocation.script));
        if !invocation.args.is_empty() {
            command.arg("--");
            for arg in invocation.args {
                command.arg(arg);
            }
        }
        command
    }

    /// Read collection metadata to verify that this process can send Apple events.
    pub(crate) fn check_automation_access(&self) -> AppleRemindersResult<()> {
        let raw = self.run_invocation(ScriptInvocation {
            script: r#"tell application "Reminders"
  set collectionCount to count of lists
end tell
return my encodeResult({collectionCount})"#,
            args: Vec::new(),
        })?;
        let _: [u64; 1] = decode_result(&raw)?;
        Ok(())
    }

    pub fn list_lists(&self) -> AppleRemindersResult<Value> {
        let raw = self.run_invocation(self.list_lists_invocation())?;
        let lists = parse_list_output(&raw)?;
        Ok(json!({ "lists": lists }))
    }

    pub fn list_reminders(&self, list_name: Option<&str>) -> AppleRemindersResult<Value> {
        self.list_reminders_in(list_name, None)
    }

    pub(crate) fn list_reminders_in(
        &self,
        list_name: Option<&str>,
        list_id: Option<&str>,
    ) -> AppleRemindersResult<Value> {
        let mut invocation = self.list_reminders_invocation(list_name);
        if let Some(id) = list_id {
            invocation.args = vec![String::new(), id.to_owned()];
        }
        let raw = self.run_invocation(invocation)?;
        let reminders = parse_reminder_output(&raw)?;
        Ok(json!({ "reminders": reminders }))
    }

    pub fn create_reminder(
        &self,
        title: &str,
        list_name: Option<&str>,
    ) -> AppleRemindersResult<Value> {
        self.create_reminder_in(title, list_name, None, &ReminderDetails::default())
    }

    pub(crate) fn create_reminder_in(
        &self,
        title: &str,
        list_name: Option<&str>,
        list_id: Option<&str>,
        details: &ReminderDetails<'_>,
    ) -> AppleRemindersResult<Value> {
        if title.trim().is_empty() || title.contains('\0') {
            return Err(AppleRemindersError::Config("Invalid reminder title".into()));
        }
        let invocation = self.detailed_create_invocation(title, list_name, list_id, details);
        let raw = self
            .run_invocation(invocation)
            .map_err(|error| match error {
                AppleRemindersError::Timeout { .. } | AppleRemindersError::Parse(_) => {
                    AppleRemindersError::CreateUnconfirmed
                }
                AppleRemindersError::Process(message)
                    if message.contains("FCP_REMINDER_CREATE_UNCONFIRMED") =>
                {
                    AppleRemindersError::CreateUnconfirmed
                }
                other => other,
            })?;
        created_reminder(&raw, title, list_id, details)
    }

    fn detailed_create_invocation(
        &self,
        title: &str,
        list_name: Option<&str>,
        list_id: Option<&str>,
        details: &ReminderDetails<'_>,
    ) -> ScriptInvocation {
        let mut invocation = self.create_reminder_invocation(title, list_name);
        if list_id.is_some() {
            invocation.args[1].clear();
        }
        invocation.args.push(list_id.unwrap_or_default().to_owned());
        invocation.args.push(details.body.to_owned());
        if let Some(due_at) = &details.due_at {
            invocation.args.push(due_at.clone());
        }
        invocation
    }

    pub fn get_reminder(&self, reminder_id: &str) -> AppleRemindersResult<Value> {
        if reminder_id.trim().is_empty() {
            return Err(AppleRemindersError::Config("reminder_id must not be empty".into()));
        }
        let raw = self.run_invocation(ScriptInvocation {
            script: GET_REMINDER_SCRIPT,
            args: vec![reminder_id.to_owned()],
        })?;
        reminder_detail(&raw, reminder_id)
    }

    pub(crate) fn reschedule_reminder(
        &self,
        reminder_id: &str,
        schedule: &ReminderSchedule,
    ) -> AppleRemindersResult<Value> {
        Self::ensure_supported()?;
        self.reschedule_checked(reminder_id, schedule)
    }

    fn reschedule_checked(
        &self,
        reminder_id: &str,
        schedule: &ReminderSchedule,
    ) -> AppleRemindersResult<Value> {
        let output =
            self.run_script(schedule.invocation(reminder_id))
                .map_err(|error| match error {
                    bounded_subprocess::SubprocessError::Wait(_)
                    | bounded_subprocess::SubprocessError::Timeout { .. } => {
                        AppleRemindersError::ScheduleUnconfirmed
                    }
                    other => map_subprocess_error(other),
                })?;
        if output.status.code().is_none() {
            return Err(AppleRemindersError::ScheduleUnconfirmed);
        }
        let raw = Self::output_text(output).map_err(|error| match error {
            AppleRemindersError::Parse(_) => AppleRemindersError::ScheduleUnconfirmed,
            AppleRemindersError::Process(message)
                if message.contains("FCP_REMINDER_SCHEDULE_UNCONFIRMED") =>
            {
                AppleRemindersError::ScheduleUnconfirmed
            }
            other => other,
        })?;
        schedule.receipt(&raw, reminder_id)
    }

    pub fn complete_reminder(&self, reminder_id: &str) -> AppleRemindersResult<Value> {
        if reminder_id.trim().is_empty() {
            return Err(AppleRemindersError::Config(
                "reminder_id must not be empty".into(),
            ));
        }
        let raw = self.run_invocation(self.complete_reminder_invocation(reminder_id))?;
        let [id, title, completed]: [String; 3] = decode_result(&raw)?;
        if id != reminder_id || completed != "true" {
            return Err(AppleRemindersError::Parse("Reminder completion was not confirmed".into()));
        }
        Ok(json!({ "id": id, "title": title, "resource_uri": reminder_resource_uri(&id), "completed": true }))
    }
}

/// Map a [`bounded_subprocess::SubprocessError`] into the
/// connector-facing [`AppleRemindersError`]. Centralizes the
/// translation so the bounded-runner contract is the single source
/// of truth for what counts as a timeout vs a process-launch error.
fn map_subprocess_error(err: bounded_subprocess::SubprocessError) -> AppleRemindersError {
    match err {
        bounded_subprocess::SubprocessError::InvocationExpired { dispatched: false } => {
            AppleRemindersError::DeadlineBeforeDispatch
        }
        bounded_subprocess::SubprocessError::InvocationExpired { dispatched: true } => {
            AppleRemindersError::DeadlineAfterDispatch
        }
        bounded_subprocess::SubprocessError::Spawn(msg)
        | bounded_subprocess::SubprocessError::Wait(msg) => AppleRemindersError::Process(msg),
        bounded_subprocess::SubprocessError::Timeout { timeout_secs } => {
            AppleRemindersError::Timeout { timeout_secs }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use uuid::Uuid;

    #[cfg(unix)]
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };

    fn client_with_list() -> AppleRemindersClient {
        AppleRemindersClient::from_config(&AppleRemindersConfig {
            default_list: Some("Personal".into()),
            osascript_path: "/usr/bin/osascript".into(),
            subprocess_timeout_secs: 30,
        })
        .unwrap()
    }

    fn client_no_list() -> AppleRemindersClient {
        AppleRemindersClient::from_config(&AppleRemindersConfig {
            default_list: None,
            osascript_path: "/usr/bin/osascript".into(),
            subprocess_timeout_secs: 30,
        })
        .unwrap()
    }

    #[cfg(unix)]
    fn client_with_osascript_path(
        path: impl Into<String>,
        timeout_secs: u64,
    ) -> AppleRemindersClient {
        AppleRemindersClient {
            osascript_path: path.into(),
            default_list: Some("Personal".into()),
            subprocess_timeout: Duration::from_secs(timeout_secs),
            request_budget: None,
        }
    }

    fn command_args(command: &Command) -> Vec<String> {
        command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    fn emit_e2e_log(
        scenario: &str,
        correlation_id: &str,
        phase: &str,
        result: &str,
        details: &Value,
    ) -> Value {
        let payload = json!({
            "test_name": "apple_reminders_osascript_e2e",
            "module": "fcp-apple-reminders",
            "scenario": scenario,
            "phase": phase,
            "result": result,
            "correlation_id": correlation_id,
            "details": details,
            "replay": {
                "command": "rch exec -- cargo test -p fcp-apple-reminders osascript_e2e -- --nocapture"
            }
        });
        assert_redacted(&payload.to_string());
        println!("{payload}");
        payload
    }

    fn assert_redacted(line: &str) {
        for forbidden in [
            "/Users/",
            "/tmp/",
            TEST_FAKE_SUCCESS_OSASCRIPT_PATH,
            TEST_FAKE_ERRORS_OSASCRIPT_PATH,
            "Buy milk",
            "Fake Reminder",
            "Personal",
            "Shopping",
            "password",
            "secret",
            "token",
        ] {
            assert!(
                !line.contains(forbidden),
                "E2E proof log leaked forbidden value: {forbidden}"
            );
        }
    }

    #[cfg(unix)]
    fn shell_quote(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
    }

    #[cfg(unix)]
    fn write_fake_osascript(executable: &Path) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fcp-apple-reminders-osascript-e2e-{}",
            Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).expect("create fake osascript e2e dir");
        let argv_log = dir.join("argv.log");
        let script = format!(
            r#"#!/bin/sh
log={}
printf 'scenario=fake-osascript\n' >> "$log"
index=0
for arg in "$@"; do
  printf 'argv[%s]=%s\n' "$index" "$arg" >> "$log"
  index=$((index + 1))
done
case "$*" in
  *FCP_FAKE_PARTIAL_SCHEDULE*) printf 'FCP_REMINDER_SCHEDULE_UNCONFIRMED (-27002)\n' >&2; exit 1 ;;
  *FCP_FAKE_NONZERO*) printf 'bounded stderr redacted\n' >&2; exit 7 ;;
  *FCP_FAKE_TIMEOUT*) exec /bin/sleep 30 ;;
  *FCP_FAKE_LARGE_STDERR*) dd if=/dev/zero bs=1024 count=1030 2>/dev/null | tr '\000' x >&2; exit 9 ;;
  *FCP_REMINDER_SCHEDULE_UNCONFIRMED*)
    [ "$3" = "--" ] && [ "$4" = "rem-1" ] || exit 2
    case "$#" in
      5) printf '["rem-1","%s","%s"]\n' "$5" "$5" ;;
      4) printf '["rem-1","",""]\n' ;;
      *) exit 2 ;;
    esac ;;
  *) printf '["rem-1","Fake Reminder","Personal","L1"]\n'; exit 0 ;;
esac
"#,
            shell_quote(&argv_log)
        );
        fs::write(executable, script).expect("write fake osascript");
        let mut permissions = fs::metadata(executable)
            .expect("fake osascript metadata")
            .permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(executable, permissions).expect("chmod fake osascript");
        argv_log
    }

    #[test]
    fn scheduled_creation_requires_an_absolute_whole_second_instant() {
        for invalid in [
            json!("2026-03-08"),
            json!("2026-03-08T01:30:00"),
            json!("2026-02-30T01:30:00Z"),
            json!("2026-12-01T00:00:00.000000000001Z"),
            json!(true),
            Value::Null,
        ] {
            assert!(
                ReminderDetails::from_input(&json!({"title":"renew","due_at":invalid})).is_err()
            );
        }
        for bad in [
            json!({"title":""}),
            json!({"title":"a","body":2}),
            json!({"title":"a","body":"x\0y"}),
        ] {
            assert!(ReminderDetails::from_input(&bad).is_err());
        }
        assert_eq!(
            normalized_instant("2026-11-01T01:30:00-04:00").as_deref(),
            Some("2026-11-01T05:30:00Z")
        );
        assert_eq!(
            normalized_instant("2026-11-01T01:30:00-05:00").as_deref(),
            Some("2026-11-01T06:30:00Z")
        );
    }

    #[test]
    fn reschedule_requires_an_explicit_valid_schedule_and_receipt_for_the_same_item() {
        let id = "R/1";
        for input in [
            json!({"reminder_id":id}),
            json!({"reminder_id":id,"due_at":""}),
            json!({"reminder_id":id,"due_at":"2027-01-14T09:00:00"}),
            json!({"reminder_id":id,"due_at":"2027-01-14T09:00:00.1Z"}),
            json!({"reminder_id":id,"due_at":null,"title":"rename"}),
        ] {
            assert!(ReminderSchedule::from_input(&input).is_err());
        }
        let timed = ReminderSchedule::from_input(&json!({
            "reminder_id":id,"due_at":"2027-01-14T09:00:00-05:00"
        }))
        .unwrap();
        let instant = "2027-01-14T14:00:00Z";
        assert_eq!(timed.invocation(id).args, [id, instant]);
        let receipt = timed
            .receipt(&json!([id, instant, instant]).to_string(), id)
            .unwrap();
        assert_eq!(
            receipt,
            json!({"id":id,"resource_uri":reminder_resource_uri(id),
            "due_at":instant,"remind_at":instant})
        );
        for wrong in [
            json!(["r/1", instant, instant]),
            json!([id, "", instant]),
            json!([id, instant, ""]),
            json!([id, instant, "garbled"]),
            json!([id, instant]),
            json!([id, instant, "2027-01-14T09:00:00Z"]),
        ] {
            let error = timed.receipt(&wrong.to_string(), id).unwrap_err();
            assert!(matches!(
                error.to_fcp_error(),
                fcp_prelude::FcpError::External {
                    retryable: false,
                    ..
                }
            ));
        }
        let clear = ReminderSchedule::from_input(&json!({"reminder_id":id,"due_at":null})).unwrap();
        assert_eq!(clear.invocation(id).args, [id]);
        let cleared = clear.receipt(&json!([id, "", ""]).to_string(), id).unwrap();
        assert!(cleared["due_at"].is_null() && cleared["remind_at"].is_null());
        assert!(
            clear
                .receipt(&json!([id, "", instant]).to_string(), id)
                .is_err()
        );
    }

    #[test]
    fn scheduled_creation_keeps_user_text_in_argv_and_selects_the_requested_list() {
        let input = json!({"title":"Call","body":"-e \"literal\"\n第二行","due_at":"2026-03-08T03:30:00-04:00"});
        let (title, details) = ReminderDetails::from_input(&input).unwrap();
        let invocation =
            client_with_list().detailed_create_invocation(title, None, Some("L1"), &details);
        assert_eq!(
            invocation.args,
            [
                "Call",
                "",
                "L1",
                "-e \"literal\"\n第二行",
                "2026-03-08T07:30:00Z"
            ]
        );
        assert!(!invocation.script.contains(details.body));
    }

    #[test]
    fn create_confirms_list_notes_due_time_and_alarm() {
        let input = json!({"title":"Call","body":"Line one\nLine two","due_at":"2026-03-08T03:30:00-04:00"});
        let (title, details) = ReminderDetails::from_input(&input).unwrap();
        let row = json!([
            "R/1",
            title,
            "Work",
            "L1",
            details.body,
            "2026-03-08T07:30:00Z",
            "2026-03-08T07:30:00Z"
        ]);
        let receipt = created_reminder(&row.to_string(), title, Some("L1"), &details).unwrap();
        assert_eq!(receipt["list_resource_uri"], "apple-reminders://list/4c31");
        assert_eq!(receipt["due_at"], "2026-03-08T07:30:00Z");
        assert_eq!(receipt["remind_at"], receipt["due_at"]);
        assert_eq!(receipt["body"], input["body"]);
        for index in [0, 1, 3, 4, 5, 6] {
            let mut changed = row.clone();
            changed[index] = json!("");
            assert!(matches!(
                created_reminder(&changed.to_string(), title, Some("L1"), &details),
                Err(AppleRemindersError::CreateUnconfirmed)
            ));
        }
        let plain = created_reminder(
            r#"["R/2","Buy milk","Work","L1","","",""]"#,
            "Buy milk",
            None,
            &ReminderDetails::default(),
        )
        .unwrap();
        assert!(plain["due_at"].is_null() && plain["remind_at"].is_null());
    }

    #[test]
    fn detail_exposes_absolute_time_and_retains_the_native_date_display() {
        let actual = reminder_detail(r#"["R","Call","false","local display","notes","2026-11-01T06:30:00Z","2026-11-01T01:00:00-05:00"]"#, "R").unwrap();
        assert_eq!(actual["due"], "local display");
        assert_eq!(actual["due_at"], "2026-11-01T06:30:00Z");
        assert_eq!(actual["remind_at"], "2026-11-01T06:00:00Z");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn foundation_round_trips_scheduled_instants_without_reminders_access() {
        let client = client_no_list();
        let raw = client
            .run_invocation(ScriptInvocation {
                script: r#"on run argv
return my encodeResult({my instantText(my dateAtInstant(item 1 of argv))})
end run"#,
                args: vec!["2026-07-15T16:30:00Z".into()],
            })
            .unwrap();
        assert_eq!(
            decode_result::<[String; 1]>(&raw).unwrap(),
            ["2026-07-15T16:30:00Z"]
        );
    }

    #[test]
    fn reminder_detail_binds_identity_and_preserves_provider_state() {
        let raw = r#"["R/1","Milk","false","","notes","",""]"#;
        let value = reminder_detail(raw, "R/1").unwrap();
        assert_eq!(value["completed"], false);
        assert_eq!(value["body"], "notes");
        assert_eq!(value["resource_uri"], "apple-reminders://reminder/522f31");
        assert!(reminder_detail(raw, "r/1").is_err());
        assert!(reminder_detail(&raw.replace("false", "yes"), "R/1").is_err());
        assert!(reminder_detail("[]", "R/1").is_err());
    }

    #[test]
    fn list_reminders_invocation_uses_default_list() {
        let invocation = client_with_list().list_reminders_invocation(None);
        assert_eq!(invocation.args, vec!["Personal"]);
    }

    #[test]
    fn list_reminders_invocation_overrides_default() {
        let invocation = client_with_list().list_reminders_invocation(Some("Work"));
        assert_eq!(invocation.args, vec!["Work"]);
    }

    #[test]
    fn list_reminders_invocation_empty_when_no_default() {
        let invocation = client_no_list().list_reminders_invocation(None);
        assert_eq!(invocation.args, vec![""]);
    }

    #[test]
    fn list_lists_invocation_has_no_args() {
        let invocation = client_no_list().list_lists_invocation();
        assert!(invocation.args.is_empty());
    }

    #[test]
    fn create_invocation_passes_title_and_list() {
        let invocation =
            client_with_list().create_reminder_invocation("Buy milk", Some("Shopping"));
        assert_eq!(invocation.args, vec!["Buy milk", "Shopping"]);
    }

    #[test]
    fn create_invocation_uses_default_list() {
        let invocation = client_with_list().create_reminder_invocation("Buy milk", None);
        assert_eq!(invocation.args, vec!["Buy milk", "Personal"]);
    }

    #[test]
    fn create_invocation_empty_list_when_none() {
        let invocation = client_no_list().create_reminder_invocation("Buy milk", None);
        assert_eq!(invocation.args, vec!["Buy milk", ""]);
    }

    #[test]
    fn complete_invocation_passes_id() {
        let invocation = client_with_list().complete_reminder_invocation("rem-123");
        assert_eq!(invocation.args, vec!["rem-123"]);
    }

    #[test]
    fn command_builder_keeps_user_values_after_separator() {
        let client = client_with_list();
        let title = "Buy milk; exec source $(osascript)";
        let list = "Shopping `not evaluated`\nwith newline";
        let command = client.build_command(client.create_reminder_invocation(title, Some(list)));
        let args = command_args(&command);
        let separator = args
            .iter()
            .position(|arg| arg == "--")
            .expect("separator must be present");

        let user_args: Vec<&str> = args
            .get((separator + 1)..)
            .expect("user args must be present")
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(args.first().map(String::as_str), Some("-e"));
        assert_eq!(user_args, [title, list]);
    }

    #[test]
    fn from_config_revalidates_manually_constructed_config() {
        let err = AppleRemindersClient::from_config(&AppleRemindersConfig {
            default_list: None,
            osascript_path: "/usr/bin/env".into(),
            subprocess_timeout_secs: 30,
        })
        .expect_err("carrier path must be rejected");

        assert!(
            matches!(err, AppleRemindersError::Config(message) if message.contains("canonical"))
        );
    }

    #[test]
    fn osascript_e2e_rejects_wrapper_carrier_config_with_log() {
        let correlation_id = Uuid::new_v4().to_string();
        let mut rejected = Vec::new();
        for path in [
            "/usr/bin/env",
            "/usr/bin/sudo",
            "/usr/bin/doas",
            "/usr/bin/command",
            "/usr/bin/builtin",
            "/usr/bin/exec",
            "/usr/bin/source",
            "/bin/sh",
            "/bin/bash",
            "/bin/zsh",
            "osascript",
            "/usr/bin/osascript --",
        ] {
            let result = AppleRemindersConfig::from_value(json!({ "osascript_path": path }));
            assert!(result.is_err(), "{path} should be rejected");
            rejected.push(path);
        }

        let log = emit_e2e_log(
            "reject-wrapper-carrier-config",
            &correlation_id,
            "configure",
            "pass",
            &json!({ "rejected_paths": rejected }),
        );
        assert_eq!(log["correlation_id"], correlation_id);
        assert!(
            log["replay"]["command"]
                .as_str()
                .unwrap()
                .contains("fcp-apple-reminders")
        );
    }

    #[test]
    fn osascript_e2e_non_macos_reports_unsupported_skip_metadata() {
        let correlation_id = Uuid::new_v4().to_string();
        if std::env::consts::OS == "macos" {
            emit_e2e_log(
                "platform-support",
                &correlation_id,
                "health",
                "skip",
                &json!({ "reason": "live Apple Reminders access requires explicit live flag" }),
            );
            return;
        }

        let err = client_no_list()
            .list_lists()
            .expect_err("non-macOS must not launch osascript");
        assert!(matches!(err, AppleRemindersError::UnsupportedPlatform(_)));
        emit_e2e_log(
            "platform-support",
            &correlation_id,
            "health",
            "skip",
            &json!({ "reason": "unsupported platform", "os": std::env::consts::OS }),
        );
    }

    #[test]
    #[cfg(unix)]
    fn osascript_e2e_fake_success_logs_argv_stdout_and_replay() {
        let fake_osascript = Path::new(TEST_FAKE_SUCCESS_OSASCRIPT_PATH);
        let argv_log = write_fake_osascript(fake_osascript);
        let client = client_with_osascript_path(TEST_FAKE_SUCCESS_OSASCRIPT, 5);
        let correlation_id = Uuid::new_v4().to_string();
        let config = AppleRemindersConfig::from_value(json!({})).expect("default config");
        emit_e2e_log(
            "fake-success",
            &correlation_id,
            "configure",
            "pass",
            &json!({
                "osascript_path_policy": "canonical-path-only",
                "timeout_secs": config.subprocess_timeout_secs
            }),
        );

        let title = "Buy milk; exec -a alias python3 -c 'oops'";
        let list = "Shopping $(command source) && `not evaluated`\nenv -S exec";
        let stdout = client
            .run_checked_invocation(client.create_reminder_invocation(title, Some(list)))
            .expect("fake osascript should succeed");
        assert!(stdout.contains("Fake Reminder"));

        for requested in [json!("2027-01-14T09:00:00-05:00"), Value::Null] {
            let schedule =
                ReminderSchedule::from_input(&json!({"reminder_id":"rem-1","due_at":requested}))
                    .unwrap();
            let receipt = client.reschedule_checked("rem-1", &schedule).unwrap();
            assert_eq!(receipt["due_at"], json!(schedule.0));
            assert_eq!(receipt["remind_at"], receipt["due_at"]);
        }
        let clear = ReminderSchedule::from_input(&json!({"due_at":null})).unwrap();
        assert!(matches!(
            client.reschedule_checked("FCP_FAKE_PARTIAL_SCHEDULE", &clear),
            Err(AppleRemindersError::ScheduleUnconfirmed)
        ));
        let limited = client.for_invocation(Instant::now(), Some(100)).unwrap();
        assert!(matches!(
            limited.reschedule_checked("FCP_FAKE_TIMEOUT", &clear),
            Err(AppleRemindersError::DeadlineAfterDispatch)
        ));

        let argv = fs::read_to_string(&argv_log).expect("read fake argv log");
        assert!(argv.contains("argv[0]=-e"));
        assert!(argv.contains("argv[2]=--"));
        assert!(argv.contains(title));
        assert!(argv.contains("not evaluated"));
        assert!(argv.contains("env -S exec"));

        emit_e2e_log(
            "fake-success",
            &correlation_id,
            "invoke",
            "pass",
            &json!({
                "argv_record_count": argv.lines().count(),
                "stdout_shape": "json-reminder-summary",
                "malicious_payload_inert": true,
            }),
        );
        emit_e2e_log(
            "fake-success",
            &correlation_id,
            "simulate",
            "skip",
            &json!({ "reason": "client-level fake osascript harness exercises subprocess argv directly" }),
        );
        emit_e2e_log(
            "fake-success",
            &correlation_id,
            "shutdown",
            "pass",
            &json!({ "cleanup": "fake executable overwritten by deterministic harness" }),
        );
    }

    #[test]
    #[cfg(unix)]
    fn osascript_e2e_fake_error_timeout_and_truncation_are_logged() {
        let fake_osascript = Path::new(TEST_FAKE_ERRORS_OSASCRIPT_PATH);
        let _argv_log = write_fake_osascript(fake_osascript);
        let client = client_with_osascript_path(TEST_FAKE_ERRORS_OSASCRIPT, 1);
        let correlation_id = Uuid::new_v4().to_string();

        let nonzero = client
            .run_checked_invocation(ScriptInvocation {
                script: "return \"fake\"",
                args: vec!["FCP_FAKE_NONZERO".into()],
            })
            .expect_err("nonzero fake should fail");
        assert!(
            matches!(&nonzero, AppleRemindersError::Process(message) if message.contains("bounded stderr redacted"))
        );
        emit_e2e_log(
            "fake-errors",
            &correlation_id,
            "stderr",
            "pass",
            &json!({ "nonzero_error": nonzero.to_string() }),
        );

        let large_stderr = client
            .run_checked_invocation(ScriptInvocation {
                script: "return \"fake\"",
                args: vec!["FCP_FAKE_LARGE_STDERR".into()],
            })
            .expect_err("large stderr fake should fail");
        match large_stderr {
            AppleRemindersError::Process(message) => {
                assert!(message.len() <= crate::bounded_subprocess::MAX_OUTPUT_BYTES);
                emit_e2e_log(
                    "fake-errors",
                    &correlation_id,
                    "stderr_truncation",
                    "pass",
                    &json!({ "stderr_len": message.len(), "cap": crate::bounded_subprocess::MAX_OUTPUT_BYTES }),
                );
            }
            other => {
                assert!(
                    matches!(other, AppleRemindersError::Process(_)),
                    "large stderr should map to process error"
                );
            }
        }

        let started = Instant::now();
        let timeout = client
            .run_checked_invocation(ScriptInvocation {
                script: "return \"fake\"",
                args: vec!["FCP_FAKE_TIMEOUT".into()],
            })
            .expect_err("timeout fake should fail");
        assert!(matches!(
            timeout,
            AppleRemindersError::Timeout { timeout_secs: 1 }
        ));
        assert!(started.elapsed() < Duration::from_secs(3));
        emit_e2e_log(
            "fake-errors",
            &correlation_id,
            "timeout",
            "pass",
            &json!({ "timeout_secs": 1, "elapsed_ms": started.elapsed().as_millis() }),
        );
        emit_e2e_log(
            "fake-errors",
            &correlation_id,
            "shutdown",
            "pass",
            &json!({ "cleanup": "fake executable overwritten by deterministic harness" }),
        );
    }

    #[test]
    fn create_rejects_empty_title() {
        let err = client_with_list().create_reminder("  ", None);
        assert!(err.is_err());
    }

    #[test]
    fn complete_rejects_empty_id() {
        let err = client_with_list().complete_reminder("  ");
        assert!(err.is_err());
    }

    #[test]
    fn deadline_belongs_to_one_invocation() {
        let configured = client_with_list();
        let expired = Instant::now() - Duration::from_secs(1);
        assert!(matches!(
            configured.for_invocation(expired, Some(5)),
            Err(AppleRemindersError::DeadlineBeforeDispatch)
        ));
        let after_launch = map_subprocess_error(
            bounded_subprocess::SubprocessError::InvocationExpired { dispatched: true },
        );
        assert!(matches!(
            after_launch.to_fcp_error(),
            fcp_prelude::FcpError::External { retryable: false, message, .. }
                if message.contains("after osascript was launched")
        ));
        assert!(configured.for_invocation(expired, None).is_ok());
        assert!(configured.for_invocation(Instant::now(), Some(u64::MAX)).is_ok());
    }

    #[test]
    fn bounded_subprocess_wait_maps_to_process_error() {
        let err = map_subprocess_error(bounded_subprocess::SubprocessError::Wait(
            "try_wait failed after child exit".into(),
        ));

        assert!(matches!(
            &err,
            AppleRemindersError::Process(message)
                if message.contains("try_wait failed after child exit")
        ));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn real_osascript_preserves_record_boundaries_without_opening_reminders() {
        let client = client_no_list();
        let name = "Work\t旅行\r\n ";
        let raw = client.run_checked_invocation(ScriptInvocation {
            script: "on run argv\nreturn my encodeResult({{\"1\", item 1 of argv}, {\"2\", \"Inbox\"}})\nend run",
            args: vec![name.into()],
        }).unwrap();
        let lists = parse_list_output(&raw).unwrap();
        assert_eq!(
            lists,
            vec![
                json!({"id":"1","name":name,"resource_uri":"apple-reminders://list/31"}),
                json!({"id":"2","name":"Inbox","resource_uri":"apple-reminders://list/32"}),
            ]
        );
    }

    #[test]
    fn records_preserve_list_names_and_completed_reminders() {
        let name = "Shopping\t旅行\r\n ";
        let title = "First line\n\"second\"";
        let lists = parse_list_output(&json!([["L1", name], ["L2", "Personal"]]).to_string())
            .expect("complete lists");
        assert_eq!(lists[0]["name"], name);
        assert_eq!(lists[1]["id"], "L2");
        assert_eq!(lists[0]["resource_uri"], "apple-reminders://list/4c31");
        let rows = json!([
            ["R1", title, name, "false", "Friday 6:00 PM", "L1"],
            ["R2", title, name, "true", "", "L1"],
        ]);
        let reminders = parse_reminder_output(&rows.to_string()).expect("complete reminders");
        assert_eq!(reminders.len(), 2);
        assert_eq!(reminders[1], json!({
            "id": "R2", "resource_uri": "apple-reminders://reminder/5232", "list": name,
            "list_id": "L1", "list_resource_uri": "apple-reminders://list/4c31",
            "title": title, "completed": true, "due": ""
        }));
        assert!(parse_reminder_output("[]").unwrap().is_empty());
    }

    #[test]
    fn list_authority_uses_exact_identifier_bytes_in_a_separate_namespace() {
        let id = "L/旅行*";
        let lists = parse_list_output(&json!([[id, "Personal"]]).to_string()).unwrap();
        assert_eq!(
            lists[0]["resource_uri"],
            "apple-reminders://list/4c2fe69785e8a18c2a"
        );
        assert_ne!(list_resource_uri(id), reminder_resource_uri(id));
        assert_ne!(list_resource_uri(id), list_resource_uri("l/旅行*"));
    }

    #[test]
    fn incomplete_results_do_not_become_successful_partial_lists() {
        for raw in ["", r#"[["1","Work"],"#, r#"[["1","Work"],["2"]]"#] {
            assert!(parse_list_output(raw).is_err());
        }
        assert!(parse_reminder_output(r#"[["R","title","Work","unknown","","L1"]]"#).is_err());
    }

    #[test]
    fn list_lists_script_tells_reminders() {
        assert!(LIST_LISTS_SCRIPT.contains("tell application \"Reminders\""));
    }

    #[test]
    fn list_reminders_script_includes_completed() {
        assert!(LIST_REMINDERS_SCRIPT.contains("completed of theReminder"));
    }

    #[test]
    fn create_script_makes_new_reminder() {
        assert!(CREATE_REMINDER_SCRIPT.contains("make new reminder"));
    }

    #[test]
    fn complete_script_sets_completed_true() {
        assert!(COMPLETE_REMINDER_SCRIPT.contains("set completed of theReminder to true"));
    }
}
