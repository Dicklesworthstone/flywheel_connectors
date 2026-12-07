//! `Apple Notes` process client based on `osascript`.
//!
//! Subprocess invocations are bounded by the
//! [`crate::types::AppleNotesConfig::subprocess_timeout_secs`] field
//! (default 30s) per H.1 production hardening (krxpn). The
//! `bounded_subprocess` module owns the timeout / kill-on-expiry /
//! stderr-truncation contract; see its module docs for the wire
//! semantics.

use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::{AppleNotesError, AppleNotesResult};
use crate::types::AppleNotesConfig;

use crate::bounded_subprocess::{self, BoundedOutput, InvocationBudget, run_with_budget};

#[cfg(test)]
const TEST_FAKE_SUCCESS_OSASCRIPT: &str = "__fcp_apple_notes_fake_success_osascript__";
#[cfg(test)]
const TEST_FAKE_SUCCESS_OSASCRIPT_PATH: &str = "/tmp/fcp-apple-notes-osascript-e2e-success";
#[cfg(test)]
const TEST_FAKE_ERRORS_OSASCRIPT: &str = "__fcp_apple_notes_fake_errors_osascript__";
#[cfg(test)]
const TEST_FAKE_ERRORS_OSASCRIPT_PATH: &str = "/tmp/fcp-apple-notes-osascript-e2e-errors";

// Encode Apple event results before osascript prints them. Text delimiters can
// occur in titles, bodies and container names, and list-to-text coercion can
// concatenate adjacent records.
const JSON_PRELUDE: &str = r#"use framework "Foundation"
use scripting additions

on sameIdentifier(actualId, requestedId)
  set actualText to current application's NSString's stringWithString:actualId
  set requestedText to current application's NSString's stringWithString:requestedId
  set actualBytes to actualText's dataUsingEncoding:(current application's NSUTF8StringEncoding)
  set requestedBytes to requestedText's dataUsingEncoding:(current application's NSUTF8StringEncoding)
  return (actualBytes's isEqualToData:requestedBytes) as boolean
end sameIdentifier

on encodeResult(resultItems)
  set resultData to current application's NSJSONSerialization's dataWithJSONObject:resultItems options:0 |error|:(missing value)
  if resultData is missing value then error "Cannot encode application result"
  set resultText to current application's NSString's alloc()'s initWithData:resultData encoding:(current application's NSUTF8StringEncoding)
  return resultText as text
end encodeResult
"#;

const LIST_NOTES_SCRIPT: &str = r#"
on run argv
  set requestedFolder to ""
  if (count of argv) ≥ 1 then set requestedFolder to item 1 of argv
  set requestedId to ""
  if (count of argv) ≥ 2 then set requestedId to item 2 of argv
  set outputLines to {}
  set matchingFolders to {}
  tell application "Notes"
    repeat with theAccount in accounts
      repeat with theFolder in folders of theAccount
        if (requestedId is not "" and my sameIdentifier((id of theFolder as text), requestedId)) or (requestedId is "" and (requestedFolder is "" or (name of theFolder as text) is requestedFolder)) then
          set folderId to id of theFolder as text
          set folderName to name of theFolder as text
          set end of matchingFolders to {folderId, folderName, (id of theAccount as text), (name of theAccount as text)}
          repeat with theNote in notes of theFolder
            set end of outputLines to {(id of theNote as text), (name of theNote as text), folderName, folderId}
          end repeat
        end if
      end repeat
    end repeat
  end tell
  return my encodeResult({matchingFolders, outputLines})
end run
"#;

const SEARCH_NOTES_SCRIPT: &str = r#"
on run argv
  set queryText to item 1 of argv
  set outputLines to {}
  tell application "Notes"
    repeat with theAccount in accounts
      repeat with theFolder in folders of theAccount
        repeat with theNote in notes of theFolder
          set noteName to (name of theNote as text)
          set noteBody to (body of theNote as text)
          if noteName contains queryText or noteBody contains queryText then
            set end of outputLines to {(id of theNote as text), noteName, (name of theFolder as text), (id of theFolder as text)}
          end if
        end repeat
      end repeat
    end repeat
  end tell
  return my encodeResult(outputLines)
end run
"#;

const GET_NOTE_SCRIPT: &str = r#"
on run argv
  set noteId to item 1 of argv
  tell application "Notes"
    set theNote to note id noteId
    if not (exists theNote) then error "Note not found"
    set actualId to id of theNote as text
    if not (my sameIdentifier(actualId, noteId)) then error "Notes returned a different note id"
    set theFolder to container of theNote
    if class of theFolder is not folder then error "Note has no folder"
    return my encodeResult({actualId, (name of theNote as text), (name of theFolder as text), (body of theNote as text), (id of theFolder as text)})
  end tell
end run
"#;

const CREATE_NOTE_SCRIPT: &str = r#"
on run argv
  set noteTitle to item 1 of argv
  set noteBody to item 2 of argv
  set requestedFolder to ""
  if (count of argv) ≥ 3 then set requestedFolder to item 3 of argv
  set requestedId to ""
  if (count of argv) ≥ 4 then set requestedId to item 4 of argv
  tell application "Notes"
    if requestedFolder is "" and requestedId is "" then
      set targetFolder to first folder of first account
    else
      set targetFolder to missing value
      repeat with theAccount in accounts
        repeat with candidate in folders of theAccount
          if (requestedId is not "" and my sameIdentifier((id of candidate as text), requestedId)) or (requestedId is "" and (name of candidate as text) is requestedFolder) then
            if targetFolder is not missing value then error "Multiple Notes folders match; select a folder_id"
            set targetFolder to contents of candidate
          end if
        end repeat
      end repeat
      if targetFolder is missing value then error "Notes folder was not found"
    end if
    if requestedId is not "" then
      if not (my sameIdentifier((id of targetFolder as text), requestedId)) then error "Notes folder id changed"
    end if
    set createdNote to make new note at targetFolder with properties {name:noteTitle, body:noteBody}
    set actualFolder to container of createdNote
    if class of actualFolder is not folder then error "Created note has no folder"
    return my encodeResult({(id of createdNote as text), (name of createdNote as text), (name of actualFolder as text), (id of actualFolder as text)})
  end tell
end run
"#;

#[derive(Debug, Clone)]
pub struct ScriptInvocation {
    pub script: &'static str,
    pub args: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AppleNotesClient {
    osascript_path: String,
    default_folder: Option<String>,
    subprocess_timeout: Duration,
    request_budget: Option<InvocationBudget>,
}

pub(crate) fn note_resource_uri(id: &str) -> String {
    format!("apple-notes://note/{}", hex::encode(id.as_bytes()))
}

pub(crate) fn folder_resource_uri(id: &str) -> String {
    format!("apple-notes://folder/{}", hex::encode(id.as_bytes()))
}

impl AppleNotesClient {
    pub fn from_config(config: &AppleNotesConfig) -> AppleNotesResult<Self> {
        config
            .validate()
            .map_err(|error| AppleNotesError::Config(error.to_string()))?;
        Ok(Self {
            osascript_path: config.osascript_path.clone(),
            default_folder: config.default_folder.clone(),
            subprocess_timeout: Duration::from_secs(config.subprocess_timeout_secs),
            request_budget: None,
        })
    }

    pub(crate) fn for_invocation(&self, started: Instant, deadline_ms: Option<u64>) -> AppleNotesResult<Self> {
        let mut client = self.clone();
        client.request_budget = deadline_ms.map(|ms| InvocationBudget::new(started, ms));
        client.check_deadline(false)?;
        Ok(client)
    }

    pub(crate) fn check_deadline(&self, dispatched: bool) -> AppleNotesResult<()> {
        if self.request_budget.is_some_and(|budget| budget.remaining().is_zero()) {
            return Err(map_subprocess_error(
                bounded_subprocess::SubprocessError::InvocationExpired { dispatched },
            ));
        }
        Ok(())
    }

    fn ensure_supported() -> AppleNotesResult<()> {
        if std::env::consts::OS != "macos" {
            return Err(AppleNotesError::UnsupportedPlatform(
                "Apple Notes connector requires macOS".into(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn list_notes_invocation(&self, folder: Option<&str>) -> ScriptInvocation {
        ScriptInvocation {
            script: LIST_NOTES_SCRIPT,
            args: vec![
                folder
                    .or(self.default_folder.as_deref())
                    .unwrap_or("")
                    .to_string(),
            ],
        }
    }

    #[must_use]
    pub fn search_notes_invocation(&self, query: &str) -> ScriptInvocation {
        ScriptInvocation {
            script: SEARCH_NOTES_SCRIPT,
            args: vec![query.to_string()],
        }
    }

    #[must_use]
    pub fn get_note_invocation(&self, note_id: &str) -> ScriptInvocation {
        ScriptInvocation {
            script: GET_NOTE_SCRIPT,
            args: vec![note_id.to_string()],
        }
    }

    #[must_use]
    pub fn create_note_invocation(
        &self,
        title: &str,
        body: &str,
        folder: Option<&str>,
    ) -> ScriptInvocation {
        ScriptInvocation {
            script: CREATE_NOTE_SCRIPT,
            args: vec![
                title.to_string(),
                body.to_string(),
                folder
                    .or(self.default_folder.as_deref())
                    .unwrap_or("")
                    .to_string(),
            ],
        }
    }

    fn run_invocation(&self, invocation: ScriptInvocation) -> AppleNotesResult<String> {
        Self::ensure_supported()?;
        self.run_checked_invocation(invocation)
    }

    fn run_checked_invocation(&self, invocation: ScriptInvocation) -> AppleNotesResult<String> {
        let command = self.build_command(invocation);
        let output: BoundedOutput =
            run_with_budget(command, self.subprocess_timeout, self.request_budget)
                .map_err(map_subprocess_error)?;
        if !output.status.success() {
            return Err(AppleNotesError::Process(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        String::from_utf8(output.stdout)
            .map_err(|_| AppleNotesError::Parse("Invalid UTF-8 from Notes".into()))
    }

    fn build_command(&self, invocation: ScriptInvocation) -> Command {
        debug_assert!(
            self.osascript_path == crate::types::DEFAULT_OSASCRIPT_PATH || cfg!(test),
            "production Apple Notes clients only use the canonical osascript path"
        );
        #[cfg(test)]
        let mut command = match self.osascript_path.as_str() {
            TEST_FAKE_SUCCESS_OSASCRIPT => {
                Command::new("/tmp/fcp-apple-notes-osascript-e2e-success")
            }
            TEST_FAKE_ERRORS_OSASCRIPT => Command::new("/tmp/fcp-apple-notes-osascript-e2e-errors"),
            _ => Command::new(crate::types::DEFAULT_OSASCRIPT_PATH),
        };
        #[cfg(not(test))]
        let mut command = Command::new(crate::types::DEFAULT_OSASCRIPT_PATH);
        command
            .arg("-e")
            .arg(format!("{JSON_PRELUDE}\n{}", invocation.script))
            .arg("--");
        for arg in invocation.args {
            command.arg(arg);
        }
        command
    }

    fn decode_result<T: serde::de::DeserializeOwned>(raw: &str) -> AppleNotesResult<T> {
        serde_json::from_str(raw)
            .map_err(|_| AppleNotesError::Parse("Invalid or incomplete Notes result".into()))
    }

    fn note_summaries(rows: Vec<[String; 4]>) -> Vec<Value> {
        rows.into_iter()
            .map(|[id, title, folder, folder_id]| json!({
                "id": id, "title": title, "folder": folder, "folder_id": folder_id,
                "resource_uri": note_resource_uri(&id), "folder_resource_uri": folder_resource_uri(&folder_id),
            }))
            .collect()
    }

    fn parse_note_summaries(raw: &str) -> AppleNotesResult<Value> {
        let rows = Self::decode_result(raw)?;
        Ok(json!({ "notes": Self::note_summaries(rows) }))
    }

    fn parse_folder_inventory(raw: &str, requested_folder: Option<&str>) -> AppleNotesResult<Value> {
        let (folders, notes): (Vec<[String; 4]>, Vec<[String; 4]>) = Self::decode_result(raw)?;
        if let Some(expected) = requested_folder
            && (folders.iter().any(|row| row[0] != expected)
                || notes.iter().any(|row| row[3] != expected))
        {
            return Err(AppleNotesError::Parse("Notes returned data from a different folder".into()));
        }
        let folders: Vec<_> = folders.into_iter().map(|[id, name, account_id, account]| {
            json!({ "id": id, "resource_uri": folder_resource_uri(&id), "name": name, "account_id": account_id, "account": account })
        }).collect();
        Ok(json!({ "folders": folders, "notes": Self::note_summaries(notes) }))
    }

    /// Read collection metadata to verify that this process can send Apple events.
    pub(crate) fn check_automation_access(&self) -> AppleNotesResult<()> {
        let raw = self.run_invocation(ScriptInvocation {
            script: r#"tell application "Notes"
  set collectionCount to count of accounts
end tell
return my encodeResult({collectionCount})"#,
            args: Vec::new(),
        })?;
        let _: [u64; 1] = Self::decode_result(&raw)?;
        Ok(())
    }

    pub fn list_notes(&self, folder: Option<&str>) -> AppleNotesResult<Value> {
        self.list_notes_in(folder, None)
    }

    pub(crate) fn list_notes_in(
        &self,
        folder: Option<&str>,
        folder_id: Option<&str>,
    ) -> AppleNotesResult<Value> {
        let mut invocation = self.list_notes_invocation(folder);
        if let Some(id) = folder_id {
            invocation.args = vec![String::new(), id.to_owned()];
        }
        let raw = self.run_invocation(invocation)?;
        Self::parse_folder_inventory(&raw, folder_id)
    }

    pub fn search_notes(&self, query: &str) -> AppleNotesResult<Value> {
        if query.trim().is_empty() {
            return Err(AppleNotesError::Config("query must not be empty".into()));
        }
        let raw = self.run_invocation(self.search_notes_invocation(query))?;
        Self::parse_note_summaries(&raw)
    }

    pub fn get_note(&self, note_id: &str) -> AppleNotesResult<Value> {
        if note_id.trim().is_empty() {
            return Err(AppleNotesError::Config("note_id must not be empty".into()));
        }
        let raw = self.run_invocation(self.get_note_invocation(note_id))?;
        let [id, title, folder, body, folder_id]: [String; 5] = Self::decode_result(&raw)?;
        if id != note_id {
            return Err(AppleNotesError::Parse("Notes returned a different note id".into()));
        }
        Ok(json!({
            "id": id,
            "title": title,
            "folder": folder,
            "body": body,
            "folder_id": folder_id,
            "resource_uri": note_resource_uri(&id),
            "folder_resource_uri": folder_resource_uri(&folder_id),
        }))
    }

    pub fn create_note(
        &self,
        title: &str,
        body: &str,
        folder: Option<&str>,
    ) -> AppleNotesResult<Value> {
        self.create_note_in(title, body, folder, None)
    }

    pub(crate) fn create_note_in(
        &self,
        title: &str,
        body: &str,
        folder: Option<&str>,
        folder_id: Option<&str>,
    ) -> AppleNotesResult<Value> {
        if title.trim().is_empty() {
            return Err(AppleNotesError::Config("title must not be empty".into()));
        }
        let mut invocation = self.create_note_invocation(title, body, folder);
        if let Some(id) = folder_id {
            invocation.args = vec![title.to_owned(), body.to_owned(), String::new(), id.to_owned()];
        }
        let raw = self.run_invocation(invocation)?;
        let [id, title, folder, actual_folder]: [String; 4] = Self::decode_result(&raw)?;
        if folder_id.is_some_and(|requested| requested != actual_folder) {
            return Err(AppleNotesError::Parse("Created note belongs to a different folder".into()));
        }
        if id.is_empty() {
            return Err(AppleNotesError::Parse("Created note has no id".into()));
        }
        Ok(json!({
            "id": id, "title": title, "folder": folder, "folder_id": actual_folder,
            "resource_uri": note_resource_uri(&id), "folder_resource_uri": folder_resource_uri(&actual_folder),
        }))
    }
}

/// Map a [`bounded_subprocess::SubprocessError`] into the
/// connector-facing [`AppleNotesError`]. Centralizes the
/// translation so the bounded-runner contract is the single source
/// of truth for what counts as a timeout vs a process-launch error.
fn map_subprocess_error(err: bounded_subprocess::SubprocessError) -> AppleNotesError {
    match err {
        bounded_subprocess::SubprocessError::InvocationExpired { dispatched: false } => {
            AppleNotesError::DeadlineBeforeDispatch
        }
        bounded_subprocess::SubprocessError::InvocationExpired { dispatched: true } => {
            AppleNotesError::DeadlineAfterDispatch
        }
        bounded_subprocess::SubprocessError::Spawn(msg)
        | bounded_subprocess::SubprocessError::Wait(msg) => AppleNotesError::Process(msg),
        bounded_subprocess::SubprocessError::Timeout { timeout_secs } => {
            AppleNotesError::Timeout { timeout_secs }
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

    fn test_client() -> AppleNotesClient {
        AppleNotesClient::from_config(&AppleNotesConfig {
            default_folder: Some("Inbox".into()),
            osascript_path: "/usr/bin/osascript".into(),
            subprocess_timeout_secs: 30,
        })
        .unwrap()
    }

    fn test_client_no_folder() -> AppleNotesClient {
        AppleNotesClient::from_config(&AppleNotesConfig {
            default_folder: None,
            osascript_path: "/usr/bin/osascript".into(),
            subprocess_timeout_secs: 30,
        })
        .unwrap()
    }

    #[cfg(unix)]
    fn test_client_with_osascript_path(
        path: impl Into<String>,
        timeout_secs: u64,
    ) -> AppleNotesClient {
        AppleNotesClient {
            osascript_path: path.into(),
            default_folder: Some("Inbox".into()),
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
            "test_name": "apple_notes_osascript_e2e",
            "module": "fcp-apple-notes",
            "scenario": scenario,
            "phase": phase,
            "result": result,
            "correlation_id": correlation_id,
            "details": details,
            "replay": {
                "command": "rch exec -- cargo test -p fcp-apple-notes osascript_e2e -- --nocapture"
            }
        });
        let line = payload.to_string();
        for forbidden in [
            "/Users/",
            "/tmp/fcp-apple-notes",
            title_marker(),
            body_marker(),
        ] {
            assert!(
                !line.contains(forbidden),
                "Apple Notes e2e log leaked forbidden marker: {forbidden}"
            );
        }
        println!("{payload}");
        payload
    }

    fn title_marker() -> &'static str {
        "Title; exec -a alias python3 -c 'oops'"
    }

    fn body_marker() -> &'static str {
        "body with \"quotes\"\n$(command source) && `not evaluated`"
    }

    #[cfg(unix)]
    fn shell_quote(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
    }

    #[cfg(unix)]
    fn write_fake_osascript(executable: &Path) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fcp-apple-notes-osascript-e2e-{}", Uuid::new_v4()));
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
  *FCP_FAKE_NONZERO*) printf 'bounded stderr redacted\n' >&2; exit 7 ;;
  *FCP_FAKE_TIMEOUT*) exec /bin/sleep 30 ;;
  *FCP_FAKE_LARGE_STDERR*) dd if=/dev/zero bs=1024 count=1030 2>/dev/null | tr '\000' x >&2; exit 9 ;;
  *) printf '["id-1","Fake Title","Inbox","F1"]\n'; exit 0 ;;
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
    fn list_invocation_uses_default_folder_when_present() {
        let client = test_client();
        let invocation = client.list_notes_invocation(None);
        assert_eq!(invocation.args, vec!["Inbox"]);
    }

    #[test]
    fn list_invocation_overrides_default_folder() {
        let client = test_client();
        let invocation = client.list_notes_invocation(Some("Work"));
        assert_eq!(invocation.args, vec!["Work"]);
    }

    #[test]
    fn list_invocation_empty_when_no_folder() {
        let client = test_client_no_folder();
        let invocation = client.list_notes_invocation(None);
        assert_eq!(invocation.args, vec![""]);
    }

    #[test]
    fn search_invocation_passes_query() {
        let client = test_client();
        let invocation = client.search_notes_invocation("meeting");
        assert_eq!(invocation.args, vec!["meeting"]);
    }

    #[test]
    fn get_note_invocation_passes_id() {
        let client = test_client();
        let invocation = client.get_note_invocation("note-123");
        assert_eq!(invocation.args, vec!["note-123"]);
    }

    #[test]
    fn create_invocation_passes_title_body_folder() {
        let client = test_client();
        let invocation = client.create_note_invocation("Title", "Body", Some("Work"));
        assert_eq!(invocation.args, vec!["Title", "Body", "Work"]);
    }

    #[test]
    fn create_invocation_uses_default_folder() {
        let client = test_client();
        let invocation = client.create_note_invocation("Title", "Body", None);
        assert_eq!(invocation.args, vec!["Title", "Body", "Inbox"]);
    }

    #[test]
    fn create_invocation_empty_folder_when_none() {
        let client = test_client_no_folder();
        let invocation = client.create_note_invocation("Title", "Body", None);
        assert_eq!(invocation.args, vec!["Title", "Body", ""]);
    }

    #[test]
    fn command_builder_keeps_user_values_after_separator() {
        let client = test_client();
        let title = "Title; exec source $(osascript)";
        let body = "body with \"quotes\"\nnew line && shell tokens";
        let folder = "Folder `not evaluated`";
        let command =
            client.build_command(client.create_note_invocation(title, body, Some(folder)));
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
        assert_eq!(user_args, [title, body, folder]);
    }

    #[test]
    fn from_config_revalidates_manually_constructed_config() {
        let err = AppleNotesClient::from_config(&AppleNotesConfig {
            default_folder: None,
            osascript_path: "/usr/bin/env".into(),
            subprocess_timeout_secs: 30,
        })
        .expect_err("carrier path must be rejected");

        assert!(matches!(err, AppleNotesError::Config(message) if message.contains("canonical")));
    }

    #[test]
    fn osascript_e2e_rejects_wrapper_carrier_config_with_log() {
        let correlation_id = Uuid::new_v4().to_string();
        let mut rejected_count = 0;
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
            let result = AppleNotesConfig::from_value(json!({ "osascript_path": path }));
            assert!(result.is_err(), "{path} should be rejected");
            rejected_count += 1;
        }

        let log = emit_e2e_log(
            "reject-wrapper-carrier-config",
            &correlation_id,
            "configure",
            "pass",
            &json!({
                "rejected_path_count": rejected_count,
                "rejected_classes": ["carrier", "relative", "multi-token"]
            }),
        );
        assert_eq!(log["correlation_id"], correlation_id);
        assert!(
            log["replay"]["command"]
                .as_str()
                .unwrap()
                .contains("fcp-apple-notes")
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
                &json!({ "reason": "live Apple Notes access requires explicit live flag" }),
            );
            return;
        }

        let err = test_client()
            .list_notes(None)
            .expect_err("non-macOS must not launch osascript");
        assert!(matches!(err, AppleNotesError::UnsupportedPlatform(_)));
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
        let client = test_client_with_osascript_path(TEST_FAKE_SUCCESS_OSASCRIPT, 5);
        let correlation_id = Uuid::new_v4().to_string();
        let config = AppleNotesConfig::from_value(json!({})).expect("default config");
        emit_e2e_log(
            "fake-success",
            &correlation_id,
            "configure",
            "pass",
            &json!({
                "osascript_path_policy": if config.osascript_path == crate::types::DEFAULT_OSASCRIPT_PATH {
                    "canonical-only"
                } else {
                    "rejected"
                }
            }),
        );

        let title = "Title; exec -a alias python3 -c 'oops'";
        let body = "body with \"quotes\"\n$(command source) && `not evaluated`";
        let folder = "env -S exec bash -lc osascript-wrapper";
        let stdout = client
            .run_checked_invocation(client.create_note_invocation(title, body, Some(folder)))
            .expect("fake osascript should succeed");
        let summary: [String; 4] = AppleNotesClient::decode_result(&stdout).unwrap();
        assert_eq!(summary[1], "Fake Title");

        let argv = fs::read_to_string(&argv_log).expect("read fake argv log");
        assert!(argv.contains("argv[0]=-e"));
        assert!(argv.contains("argv[2]=--"));
        assert!(argv.contains(title));
        assert!(argv.contains("not evaluated"));
        assert!(argv.contains(folder));

        emit_e2e_log(
            "fake-success",
            &correlation_id,
            "invoke",
            "pass",
            &json!({
                "argv_record_count": argv.lines().count(),
                "stdout_shape": "json-note-summary",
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
            &json!({ "fake_osascript": "omitted-local-path" }),
        );
    }

    #[test]
    #[cfg(unix)]
    fn osascript_e2e_fake_error_timeout_and_truncation_are_logged() {
        let fake_osascript = Path::new(TEST_FAKE_ERRORS_OSASCRIPT_PATH);
        let _argv_log = write_fake_osascript(fake_osascript);
        let client = test_client_with_osascript_path(TEST_FAKE_ERRORS_OSASCRIPT, 1);
        let correlation_id = Uuid::new_v4().to_string();

        let nonzero = client
            .run_checked_invocation(ScriptInvocation {
                script: "return \"fake\"",
                args: vec!["FCP_FAKE_NONZERO".into()],
            })
            .expect_err("nonzero fake should fail");

        assert!(
            matches!(&nonzero, AppleNotesError::Process(message) if message.contains("bounded stderr redacted"))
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
            AppleNotesError::Process(message) => {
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
                    matches!(other, AppleNotesError::Process(_)),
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
            AppleNotesError::Timeout { timeout_secs: 1 }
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
            &json!({ "fake_osascript": "omitted-local-path" }),
        );
    }

    #[test]
    fn deadline_belongs_to_one_invocation() {
        let configured = test_client();
        let expired = Instant::now() - Duration::from_secs(1);
        assert!(matches!(
            configured.for_invocation(expired, Some(5)),
            Err(AppleNotesError::DeadlineBeforeDispatch)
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
            AppleNotesError::Process(message)
                if message.contains("try_wait failed after child exit")
        ));
    }

    #[test]
    fn inventory_keeps_empty_folders_and_identifies_the_account_for_duplicate_names() {
        let raw = json!([
            [["F1", "Notes", "A1", "Work"], ["F2", "Notes", "A2", "Personal"]],
            [["N2", "Existing", "Notes", "F2"]],
        ]);
        let inventory = AppleNotesClient::parse_folder_inventory(&raw.to_string(), None).unwrap();
        assert_eq!(inventory["folders"][0]["id"], "F1");
        assert_eq!(inventory["folders"][0]["resource_uri"], "apple-notes://folder/4631");
        assert_eq!(inventory["notes"][0]["resource_uri"], "apple-notes://note/4e32");
        assert!(AppleNotesClient::parse_folder_inventory(&raw.to_string(), Some("F2")).is_err());
        let wrong_note = json!([[["F2", "Notes", "A2", "Personal"]], [["N1", "Other", "Notes", "F1"]]]);
        assert!(AppleNotesClient::parse_folder_inventory(&wrong_note.to_string(), Some("F2")).is_err());
        assert!(AppleNotesClient::parse_folder_inventory("[[],[]]", Some("F2")).is_ok());
        assert_eq!(inventory["folders"][1]["account_id"], "A2");
        assert_eq!(inventory["notes"][0]["folder_id"], "F2");
        assert!(AppleNotesClient::parse_folder_inventory("[[],", None).is_err());
    }

    #[test]
    fn parse_note_summaries_preserves_every_field_and_record() {
        let title = "Title\twith \"quotes\"\r\nnext line";
        let folder = " 旅行 ";
        let raw = json!([["1", title, folder, "F1"], ["2", "", "Inbox", "F2"]]).to_string();
        assert_eq!(AppleNotesClient::parse_note_summaries(&raw).unwrap(), json!({
            "notes": [
                {"id": "1", "title": title, "folder": folder, "folder_id": "F1", "resource_uri": "apple-notes://note/31", "folder_resource_uri": "apple-notes://folder/4631"},
                {"id": "2", "title": "", "folder": "Inbox", "folder_id": "F2", "resource_uri": "apple-notes://note/32", "folder_resource_uri": "apple-notes://folder/4632"}
            ]
        }));
        assert_eq!(AppleNotesClient::parse_note_summaries("[]").unwrap(), json!({"notes": []}));
        for raw in ["", r#"[["1","title","folder"],"#, r#"[["1","title"]]"#] {
            assert!(AppleNotesClient::parse_note_summaries(raw).is_err());
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn real_osascript_compares_provider_ids_literally() {
        let client = test_client_no_folder();
        for (left, right, expected) in [("F2", "F2", true), ("F2", "f2", false), ("é", "e\u{301}", false)] {
            let raw = client.run_checked_invocation(ScriptInvocation {
                script: "on run argv\nreturn my encodeResult({my sameIdentifier(item 1 of argv, item 2 of argv)})\nend run",
                args: vec![left.into(), right.into()],
            }).unwrap();
            assert_eq!(AppleNotesClient::decode_result::<[bool; 1]>(&raw).unwrap(), [expected]);
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn real_osascript_preserves_note_body_without_opening_notes() {
        let client = test_client_no_folder();
        let body = "<div>旅行</div>\t\r\n ";
        let raw = client.run_checked_invocation(ScriptInvocation {
            script: "on run argv\nreturn my encodeResult({\"1\", \"Title\", \"Folder\", item 1 of argv, \"F2\"})\nend run",
            args: vec![body.into()],
        }).unwrap();
        let fields: [String; 5] = AppleNotesClient::decode_result(&raw).unwrap();
        assert_eq!(fields[3], body);
        assert_eq!(fields[4], "F2");
    }

    #[test]
    fn search_rejects_empty_query() {
        // This tests the validation logic without needing macOS
        let client = test_client();
        let err = client.search_notes("  ");
        assert!(err.is_err());
    }

    #[test]
    fn get_note_rejects_empty_id() {
        let client = test_client();
        let err = client.get_note("  ");
        assert!(err.is_err());
    }

    #[test]
    fn create_note_rejects_empty_title() {
        let client = test_client();
        let err = client.create_note("  ", "body", None);
        assert!(err.is_err());
    }

    #[test]
    fn list_notes_script_contains_tell_notes() {
        assert!(LIST_NOTES_SCRIPT.contains("tell application \"Notes\""));
    }

    #[test]
    fn search_notes_script_contains_contains_check() {
        assert!(SEARCH_NOTES_SCRIPT.contains("contains queryText"));
    }

    #[test]
    fn get_note_script_returns_body() {
        assert!(GET_NOTE_SCRIPT.contains("body of theNote"));
    }

    #[test]
    fn create_note_script_makes_new_note() {
        assert!(CREATE_NOTE_SCRIPT.contains("make new note"));
    }

    #[test]
    fn list_invocation_uses_correct_script() {
        let client = test_client();
        let inv = client.list_notes_invocation(None);
        // LIST_NOTES_SCRIPT is the only script that uses "LIST" RPC pattern
        assert!(inv.script.contains("tell application \"Notes\""));
        assert!(inv.script.contains("outputLines"));
    }
}
