//! Local preparation of provider inputs. This module never invokes a provider.
use fcp_prelude::{FcpError, FcpResult};
use serde_json::{Value, json};

use crate::routing;
use crate::types::ProviderApiFamily;

/// Validated text-only request shared by the curated provider contracts.
pub(super) struct DispatchRequest<'a> {
    messages: &'a [Value],
    pub max_tokens: u64,
    explicit_max_tokens: bool,
    temperature: Option<f64>,
    tools: Option<&'a [Value]>,
}

fn invalid(message: impl Into<String>) -> FcpError {
    FcpError::InvalidRequest {
        code: 1003,
        message: message.into(),
    }
}

impl<'a> DispatchRequest<'a> {
    pub fn parse(input: &'a Value) -> FcpResult<Self> {
        let object = input.as_object().ok_or_else(|| invalid("route input must be an object"))?;
        // Do not silently lose inference controls or embedded tool results while
        // converting a routing request into a provider invocation.
        const FIELDS: &[&str] = &[
            "messages", "strategy", "preferred_provider", "preferred_model",
            "max_tokens", "temperature", "tools", "budget_limit_usd",
            "required_capabilities", "api_family", "region", "tenant_id",
            "resource", "fallback_policy", "allow_openrouter_fallback",
        ];
        if let Some(field) = object.keys().find(|field| !FIELDS.contains(&field.as_str())) {
            return Err(invalid(format!("unsupported route input field: {field}")));
        }
        let messages = input.get("messages").and_then(Value::as_array)
            .filter(|messages| !messages.is_empty())
            .ok_or_else(|| invalid("messages must be a non-empty array"))?;
        for (index, message) in messages.iter().enumerate() {
            let object = message.as_object().ok_or_else(|| {
                invalid(format!("messages[{index}] must be an object"))
            })?;
            if object.keys().any(|field| !matches!(field.as_str(), "role" | "content")) {
                return Err(invalid(format!(
                    "messages[{index}] supports only role and text content; invoke the provider directly for native message formats"
                )));
            }
            if !matches!(message.get("role").and_then(Value::as_str), Some("system" | "user" | "assistant")) {
                return Err(invalid(format!("messages[{index}].role must be system, user, or assistant")));
            }
            if message.get("content").and_then(Value::as_str).is_none() {
                return Err(invalid(format!("messages[{index}].content must be text")));
            }
        }
        let max_tokens = match input.get("max_tokens") {
            None => 4096,
            Some(value) => value.as_u64().filter(|value| (1..=200_000).contains(value))
                .ok_or_else(|| invalid("max_tokens must be an integer from 1 to 200000"))?,
        };
        let temperature = input.get("temperature").map(|value| {
            value.as_f64().filter(|value| value.is_finite() && (0.0..=2.0).contains(value))
                .ok_or_else(|| invalid("temperature must be a number from 0 to 2"))
        }).transpose()?;
        let tools = input.get("tools").map(|value| {
            value.as_array().map(Vec::as_slice)
                .ok_or_else(|| invalid("tools must be an array of function definitions"))
        }).transpose()?;
        if let Some(tools) = tools {
            let mut names = std::collections::HashSet::new();
            for (index, tool) in tools.iter().enumerate() {
                let object = tool.as_object().ok_or_else(|| invalid(format!("tools[{index}] must be an object")))?;
                if object.keys().any(|key| !matches!(key.as_str(), "type" | "function"))
                    || tool.get("type").and_then(Value::as_str) != Some("function")
                {
                    return Err(invalid(format!("tools[{index}] must be a client-executed function definition")));
                }
                let function = tool.get("function").and_then(Value::as_object)
                    .ok_or_else(|| invalid(format!("tools[{index}].function must be an object")))?;
                if function.keys().any(|key| !matches!(key.as_str(), "name" | "description" | "parameters")) {
                    return Err(invalid(format!("tools[{index}].function contains an unsupported field")));
                }
                let name = function.get("name").and_then(Value::as_str)
                    .filter(|name| !name.is_empty() && name.len() <= 64
                        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
                    .ok_or_else(|| invalid(format!("tools[{index}].function.name must contain 1 to 64 ASCII letters, digits, underscores, or hyphens")))?;
                if !names.insert(name) {
                    return Err(invalid("function tool names must be unique"));
                }
                if function.get("description").is_some_and(|value| !value.is_string()) {
                    return Err(invalid(format!("tools[{index}].function.description must be text")));
                }
                if !function.get("parameters").is_some_and(Value::is_object) {
                    return Err(invalid(format!("tools[{index}].function.parameters must be a JSON Schema object")));
                }
            }
        }
        for field in ["preferred_provider", "preferred_model", "region", "tenant_id", "resource"] {
            if input.get(field).is_some_and(|value| value.as_str().is_none_or(str::is_empty)) {
                return Err(invalid(format!("{field} must be a non-empty string")));
            }
        }
        if input.get("allow_openrouter_fallback").is_some_and(|value| !value.is_boolean()) {
            return Err(invalid("allow_openrouter_fallback must be a boolean"));
        }
        if input.get("fallback_policy").is_some_and(|value| {
            !matches!(value.as_str(), Some("configured" | "none" | "disabled" | "no_fallback"))
        }) {
            return Err(invalid("fallback_policy must be configured, none, disabled, or no_fallback"));
        }
        if input.get("budget_limit_usd").is_some_and(|value| {
            value.as_f64().is_none_or(|value| !value.is_finite() || value < 0.0)
        }) {
            return Err(invalid("budget_limit_usd must be a finite non-negative number"));
        }
        Ok(Self {
            messages,
            max_tokens,
            explicit_max_tokens: input.get("max_tokens").is_some(),
            temperature,
            tools,
        })
    }

    pub fn input_tokens(&self) -> u64 {
        self.messages.iter().map(|message| {
            routing::estimate_tokens(message["content"].as_str().expect("validated text"))
        }).sum()
    }

    pub fn has_tools(&self) -> bool {
        self.tools.is_some_and(|tools| !tools.is_empty())
    }

    pub fn output_tokens(&self, family: ProviderApiFamily) -> u64 {
        if family == ProviderApiFamily::Embeddings { 0 } else { self.max_tokens }
    }

    /// Validate receiver-specific constraints before selecting or accounting a route.
    pub fn validate_for(&self, provider: &str, family: ProviderApiFamily) -> FcpResult<()> {
        if family == ProviderApiFamily::Embeddings {
            if self.explicit_max_tokens || self.temperature.is_some() || self.has_tools() {
                return Err(invalid("embedding routes do not accept generation limits, temperature, or tools"));
            }
            if self.messages.len() > 2048 || self.messages.iter().any(|message| {
                message["role"] != "user" || message["content"].as_str().is_none_or(str::is_empty)
            }) {
                return Err(invalid("embedding routes require 1 to 2048 non-empty user texts, one document per message"));
            }
            if provider == "google-ai" && self.messages.len() != 1 {
                return Err(invalid("google-ai.embed_content accepts one document per invocation"));
            }
            return Ok(());
        }
        if matches!(provider, "anthropic" | "google-ai") {
            let mut seen_conversation = false;
            for message in self.messages {
                if message["role"] == "system" {
                    if seen_conversation {
                        return Err(invalid("this provider requires system instructions before conversation messages"));
                    }
                } else {
                    seen_conversation = true;
                }
            }
            if !seen_conversation {
                return Err(invalid("this provider requires at least one user or assistant message"));
            }
        }
        if provider == "anthropic" && self.temperature.is_some_and(|value| value > 1.0) {
            return Err(invalid("Anthropic requires temperature from 0 to 1"));
        }
        if provider == "openai" && family == ProviderApiFamily::Responses && self.max_tokens < 16 {
            return Err(invalid("openai.responses.create requires max_tokens of at least 16"));
        }
        Ok(())
    }

    pub fn validate_model(provider: &str, model: &str) -> FcpResult<()> {
        if model.is_empty() || model.trim() != model || model.chars().any(char::is_control) {
            return Err(invalid("selected provider model must be a non-empty unpadded identifier without control characters"));
        }
        if provider == "microsoft-foundry" && model.contains('/') {
            return Err(invalid("Microsoft Foundry model must be a deployment name without path separators"));
        }
        Ok(())
    }

    pub fn input_for(&self, provider: &str, model: &str, family: ProviderApiFamily) -> FcpResult<Value> {
        self.validate_for(provider, family)?;
        Self::validate_model(provider, model)?;
        let mut body = json!({ "model": model });
        if family == ProviderApiFamily::Embeddings {
            if provider == "google-ai" {
                body["content"] = json!({ "parts": [{ "text": self.messages[0]["content"] }] });
            } else if self.messages.len() == 1 {
                body["input"] = self.messages[0]["content"].clone();
            } else {
                body["input"] = Value::Array(self.messages.iter().map(|message| message["content"].clone()).collect());
            }
            return Ok(body);
        }
        match (provider, family) {
            (_, ProviderApiFamily::Responses) => {
                body["input"] = json!(self.messages);
                body["max_output_tokens"] = json!(self.max_tokens);
                if let Some(temperature) = self.temperature {
                    body["temperature"] = json!(temperature);
                }
                if let Some(tools) = self.tools {
                    body["tools"] = Value::Array(tools.iter().map(|tool| {
                        let mut function = tool["function"].clone();
                        function["type"] = json!("function");
                        function
                    }).collect());
                }
            }
            ("anthropic", _) => {
                body["messages"] = Value::Array(self.messages.iter()
                    .filter(|message| message["role"] != "system").cloned().collect());
                let system: Vec<_> = self.messages.iter()
                    .filter(|message| message["role"] == "system")
                    .map(|message| json!({ "type": "text", "text": message["content"] })).collect();
                if !system.is_empty() {
                    body["system"] = json!(system);
                }
                body["max_tokens"] = json!(self.max_tokens);
                if let Some(temperature) = self.temperature {
                    body["temperature"] = json!(temperature);
                }
                if let Some(tools) = self.tools {
                    body["tools"] = Value::Array(tools.iter().map(|tool| json!({
                        "name": tool["function"]["name"],
                        "description": tool["function"].get("description").and_then(Value::as_str).unwrap_or(""),
                        "input_schema": tool["function"]["parameters"]
                    })).collect());
                }
            }
            ("google-ai", _) => {
                body["contents"] = Value::Array(self.messages.iter()
                    .filter(|message| message["role"] != "system")
                    .map(|message| json!({
                        "role": if message["role"] == "assistant" { "model" } else { "user" },
                        "parts": [{ "text": message["content"] }]
                    })).collect());
                let system: Vec<_> = self.messages.iter()
                    .filter(|message| message["role"] == "system")
                    .map(|message| json!({ "text": message["content"] })).collect();
                if !system.is_empty() {
                    body["system_instruction"] = json!({ "parts": system });
                }
                body["generation_config"] = json!({ "maxOutputTokens": self.max_tokens });
                if let Some(temperature) = self.temperature {
                    body["generation_config"]["temperature"] = json!(temperature);
                }
                if let Some(tools) = self.tools {
                    // Preserve arbitrary JSON Schema using the provider's JSON
                    // Schema field, rather than rewriting it as its OpenAPI subset.
                    let declarations: Vec<_> = tools.iter().map(|tool| json!({
                        "name": tool["function"]["name"],
                        "description": tool["function"].get("description").and_then(Value::as_str).unwrap_or(""),
                        "parametersJsonSchema": tool["function"]["parameters"]
                    })).collect();
                    body["tools"] = json!([{ "functionDeclarations": declarations }]);
                }
            }
            _ => {
                body["messages"] = json!(self.messages);
                body["max_tokens"] = json!(self.max_tokens);
                if let Some(temperature) = self.temperature {
                    body["temperature"] = json!(temperature);
                }
                if let Some(tools) = self.tools {
                    body["tools"] = json!(tools);
                }
            }
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conversation() -> Value {
        json!({
            "messages": [
                {"role": "system", "content": "  exact system\n"},
                {"role": "system", "content": "second system"},
                {"role": "user", "content": " 你好\n"},
                {"role": "assistant", "content": "answer"},
                {"role": "user", "content": "next"}
            ],
            "max_tokens": 512,
            "temperature": 0.25,
            "tools": [{
                "type": "function",
                "function": {
                    "name": "lookup",
                    "description": "Exact description",
                    "parameters": {
                        "type": "object",
                        "properties": {"query": {"type": "string", "description": "preserve"}},
                        "additionalProperties": false,
                        "required": ["query"]
                    }
                }
            }]
        })
    }

    #[test]
    fn openai_chat_handoff_preserves_text_tools_and_limits() {
        let input = conversation();
        let request = DispatchRequest::parse(&input).unwrap();
        let body = request.input_for("openai", "gpt-4o", ProviderApiFamily::Chat).unwrap();
        assert_eq!(body["model"], "gpt-4o");
        assert_eq!(body["messages"], input["messages"]);
        assert_eq!(body["tools"], input["tools"]);
        assert_eq!(body["max_tokens"], 512);
        assert_eq!(body["temperature"], 0.25);
        assert!(body.get("api_family").is_none());
        assert!(body.get("capability_token").is_none());
    }

    #[test]
    fn anthropic_moves_only_leading_system_messages_without_joining_text() {
        let input = conversation();
        let request = DispatchRequest::parse(&input).unwrap();
        let body = request.input_for("anthropic", "claude-sonnet-4-6", ProviderApiFamily::Chat).unwrap();
        assert_eq!(body["system"], json!([
            {"type": "text", "text": "  exact system\n"},
            {"type": "text", "text": "second system"}
        ]));
        assert_eq!(body["messages"], json!(&input["messages"].as_array().unwrap()[2..]));
        assert_eq!(body["tools"][0]["input_schema"], input["tools"][0]["function"]["parameters"]);
        assert_eq!(body["tools"][0]["description"], "Exact description");
    }

    #[test]
    fn google_handoff_maps_roles_parts_and_json_schema_losslessly() {
        let input = conversation();
        let request = DispatchRequest::parse(&input).unwrap();
        let body = request.input_for("google-ai", "gemini-2.0-flash", ProviderApiFamily::Streaming).unwrap();
        assert_eq!(body["system_instruction"]["parts"], json!([
            {"text": "  exact system\n"}, {"text": "second system"}
        ]));
        assert_eq!(body["contents"][0], json!({"role": "user", "parts": [{"text": " 你好\n"}]}));
        assert_eq!(body["contents"][1], json!({"role": "model", "parts": [{"text": "answer"}]}));
        assert_eq!(body["generation_config"], json!({"maxOutputTokens": 512, "temperature": 0.25}));
        assert_eq!(
            body["tools"][0]["functionDeclarations"][0]["parametersJsonSchema"],
            input["tools"][0]["function"]["parameters"]
        );
        assert!(body.get("messages").is_none());
    }

    #[test]
    fn responses_handoff_flattens_function_declarations_and_renames_limit() {
        let input = conversation();
        let request = DispatchRequest::parse(&input).unwrap();
        for provider in ["openai", "microsoft-foundry"] {
            let body = request.input_for(provider, "fixture-model", ProviderApiFamily::Responses).unwrap();
            assert_eq!(body["input"], input["messages"]);
            assert_eq!(body["max_output_tokens"], 512);
            assert_eq!(body["tools"][0]["type"], "function");
            assert_eq!(body["tools"][0]["name"], "lookup");
            assert_eq!(body["tools"][0]["parameters"], input["tools"][0]["function"]["parameters"]);
            assert!(body.get("messages").is_none());
            assert!(body.get("max_tokens").is_none());
            assert!(body["tools"][0].get("function").is_none());
        }
    }

    #[test]
    fn embeddings_preserve_document_boundaries_and_have_no_generated_tokens() {
        let input = json!({"messages": [{"role": "user", "content": " exact\n"}]});
        let request = DispatchRequest::parse(&input).unwrap();
        assert_eq!(request.output_tokens(ProviderApiFamily::Embeddings), 0);
        let body = request.input_for("openai", "text-embedding-3-small", ProviderApiFamily::Embeddings).unwrap();
        assert_eq!(body, json!({"model": "text-embedding-3-small", "input": " exact\n"}));
        let google = request.input_for("google-ai", "text-embedding-004", ProviderApiFamily::Embeddings).unwrap();
        assert_eq!(google, json!({
            "model": "text-embedding-004", "content": {"parts": [{"text": " exact\n"}]}
        }));

        let batch = json!({"messages": [
            {"role": "user", "content": "first"}, {"role": "user", "content": "second"}
        ]});
        let request = DispatchRequest::parse(&batch).unwrap();
        let body = request.input_for("qwen", "text-embedding-v4", ProviderApiFamily::Embeddings).unwrap();
        assert_eq!(body["input"], json!(["first", "second"]));
        assert!(request.validate_for("google-ai", ProviderApiFamily::Embeddings).is_err());
    }

    #[test]
    fn receiver_constraints_reject_reordered_system_prompts_and_lossy_embeddings() {
        let interleaved = json!({"messages": [
            {"role": "user", "content": "question"}, {"role": "system", "content": "later"}
        ]});
        let request = DispatchRequest::parse(&interleaved).unwrap();
        assert!(request.validate_for("anthropic", ProviderApiFamily::Chat).is_err());
        assert!(request.validate_for("google-ai", ProviderApiFamily::Chat).is_err());
        assert!(request.validate_for("openai", ProviderApiFamily::Chat).is_ok());
        assert!(request.validate_for("openai", ProviderApiFamily::Embeddings).is_err());

        let high_temperature = json!({
            "messages": [{"role": "user", "content": "question"}], "temperature": 1.5
        });
        let request = DispatchRequest::parse(&high_temperature).unwrap();
        assert!(request.validate_for("anthropic", ProviderApiFamily::Chat).is_err());
        assert!(request.validate_for("google-ai", ProviderApiFamily::Chat).is_ok());
        assert!(request.validate_for("openai", ProviderApiFamily::Embeddings).is_err());

        let short_response = json!({
            "messages": [{"role": "user", "content": "question"}], "max_tokens": 1
        });
        let request = DispatchRequest::parse(&short_response).unwrap();
        assert!(request.validate_for("openai", ProviderApiFamily::Responses).is_err());
    }

    #[test]
    fn malformed_or_unrepresentable_inputs_are_rejected_before_handoff() {
        for input in [
            json!({"messages": []}),
            json!({"messages": [{"role": "tool", "content": "result"}]}),
            json!({"messages": [{"role": "user", "content": null}]}),
            json!({"messages": [{"role": "user", "content": [{"text": "media"}]}]}),
            json!({"messages": [{"role": "assistant", "content": "", "tool_calls": []}]}),
            json!({"messages": [{"role": "user", "content": "hello"}], "max_tokens": 0}),
            json!({"messages": [{"role": "user", "content": "hello"}], "temperature": 3}),
            json!({"messages": [{"role": "user", "content": "hello"}], "tools": [{"type": "web_search"}]}),
            json!({"messages": [{"role": "user", "content": "hello"}], "tool_choice": "required"}),
            json!({"messages": [{"role": "user", "content": "hello"}], "allow_openrouter_fallback": "true"}),
        ] {
            assert!(DispatchRequest::parse(&input).is_err(), "unexpectedly accepted {input}");
        }
    }
}
