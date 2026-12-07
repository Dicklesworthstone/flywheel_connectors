//! Confirm Slack message effects against the destination, timestamp and provider reply.

use serde_json::Value;

use crate::types::{Message, PostMessageData};

fn timestamp(value: &str) -> bool {
    value.split_once('.').is_some_and(|(seconds, fraction)| {
        !seconds.is_empty()
            && !fraction.is_empty()
            && seconds.bytes().chain(fraction.bytes()).all(|b| b.is_ascii_digit())
    })
}

pub(crate) fn is_conversation_id(value: &str) -> bool {
    value.len() > 1
        && value.starts_with(['C', 'G', 'D'])
        && value.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

pub(crate) fn belongs_to_thread(message: &Value, channel: &str, parent_ts: &str) -> bool {
    if message.get("channel").is_some_and(|id| id.as_str() != Some(channel)) {
        return false;
    }
    let Some(ts) = message.get("ts").and_then(Value::as_str).filter(|ts| timestamp(ts)) else {
        return false;
    };
    // A parent with no replies may omit thread_ts. A reply-only continuation
    // page still identifies the parent on each reply.
    match message.get("thread_ts") {
        Some(thread) => thread.as_str() == Some(parent_ts),
        None => ts == parent_ts,
    }
}

fn channel_matches(requested: &str, returned: &str) -> bool {
    // Slack resolves names and user IDs to conversation IDs when posting.
    let id = requested.len() > 1
        && requested.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    if is_conversation_id(requested) {
        requested == returned
    } else if id && requested.starts_with('U') {
        returned.starts_with('D') || requested == returned
    } else {
        !returned.trim().is_empty()
    }
}

pub(crate) fn message(
    data: &Value,
    channel: &str,
    target_ts: Option<&str>,
    thread_ts: Option<&str>,
) -> Option<PostMessageData> {
    let actual_channel = data.get("channel")?.as_str()?;
    let ts = data.get("ts")?.as_str()?;
    if !channel_matches(channel, actual_channel)
        || !timestamp(ts)
        || target_ts.is_some_and(|expected| expected != ts)
    {
        return None;
    }
    let mut fields = match data.get("message") {
        Some(message) => message.as_object()?.clone(),
        // chat.update can return the edited text directly in the envelope.
        None if target_ts.is_some() => serde_json::Map::new(),
        None => return None,
    };
    if fields.get("channel").is_some_and(|channel| channel.as_str() != Some(actual_channel)) {
        return None;
    }
    if target_ts.is_some()
        && let (Some(outer), Some(inner)) = (data.get("text"), fields.get("text"))
        && outer != inner
    {
        return None;
    }
    match fields.get("ts") {
        Some(value) if value.as_str() != Some(ts) => return None,
        None if target_ts.is_none() => return None,
        _ => {}
    }
    fields.insert("ts".into(), ts.into());
    if target_ts.is_some() && !fields.contains_key("text") {
        fields.insert("text".into(), data.get("text")?.clone());
    }
    let message: Message = serde_json::from_value(Value::Object(fields)).ok()?;
    if let (Some(requested), Some(actual)) = (thread_ts, message.thread_ts.as_deref())
        && requested != actual
    {
        return None;
    }
    Some(PostMessageData {
        channel: actual_channel.into(),
        ts: ts.into(),
        message,
    })
}

pub(crate) fn deletion(data: &Value, channel: &str, ts: &str) -> bool {
    timestamp(ts)
        && data.get("ts").and_then(Value::as_str) == Some(ts)
        && data.get("channel").and_then(Value::as_str) == Some(channel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn thread_reads_require_targeted_parents_or_explicit_reply_membership() {
        let parent = "123.000001";
        let channel = "C01";
        for message in [
            json!({"ts":parent}),
            json!({"ts":parent,"thread_ts":parent}),
            json!({"ts":"123.000002","thread_ts":parent,"channel":channel}),
        ] {
            assert!(belongs_to_thread(&message, channel, parent));
        }
        for message in [
            json!({"ts":parent,"channel":"C02"}),
            json!({"ts":"123.000002"}),
            json!({"ts":parent,"thread_ts":"456.000001"}),
            json!({"ts":"bad","thread_ts":parent}),
            json!({"ts":parent,"thread_ts":null}),
        ] {
            assert!(!belongs_to_thread(&message, channel, parent));
        }
    }

    #[test]
    fn posts_bind_conversation_message_and_thread() {
        let mut reply = json!({"channel":"C1","ts":"2.0","message":{"text":"ok","ts":"2.0","thread_ts":"1.0"}});
        assert!(message(&reply, "C1", None, Some("1.0")).is_some());
        assert!(message(&reply, "C2", None, None).is_none());
        assert!(message(&reply, "C1", None, Some("1.1")).is_none());
        reply["message"]["ts"] = json!("2.1");
        assert!(message(&reply, "C1", None, None).is_none());
        reply["message"]["ts"] = json!("2.0");
        reply["channel"] = json!("D1");
        assert_eq!(message(&reply, "U1", None, None).unwrap().channel, "D1");
    }

    #[test]
    fn edits_and_deletions_confirm_the_selected_message() {
        let data = json!({"channel":"C1","ts":"2.0","text":"edited"});
        assert_eq!(message(&data, "C1", Some("2.0"), None).unwrap().message.text, "edited");
        assert!(message(&data, "C1", Some("3.0"), None).is_none());
        let mut inconsistent = json!({"channel":"C1","ts":"2.0","text":"edited",
            "message":{"channel":"C2","ts":"2.0","text":"edited"}});
        assert!(message(&inconsistent, "C1", Some("2.0"), None).is_none());
        inconsistent["message"]["channel"] = json!("C1");
        inconsistent["message"]["text"] = json!("unrelated");
        assert!(message(&inconsistent, "C1", Some("2.0"), None).is_none());
        assert!(message(&data, "C1", None, None).is_none());
        assert!(deletion(&data, "C1", "2.0"));
        assert!(!deletion(&data, "C2", "2.0"));
        assert!(!deletion(&json!({}), "C1", "2.0"));
    }
}
