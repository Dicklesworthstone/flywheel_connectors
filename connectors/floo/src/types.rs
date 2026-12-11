use serde::Deserialize;

// Auth

/// Floo authentication via API key (the `FLOO_KEY` value), sent as a bearer
/// token to the hosted MCP server. An empty key is secretless: no auth header
/// is sent and the host is expected to inject credentials at egress.
#[derive(Clone, Deserialize)]
pub struct FlooAuth {
    #[serde(default, alias = "access_token")]
    pub api_key: String,
}

impl FlooAuth {
    #[must_use]
    pub fn is_secretless(&self) -> bool {
        self.api_key.trim().is_empty()
    }
}

impl std::fmt::Debug for FlooAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlooAuth")
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secretless_detection() {
        assert!(FlooAuth { api_key: String::new() }.is_secretless());
        assert!(FlooAuth { api_key: "  ".into() }.is_secretless());
        assert!(!FlooAuth { api_key: "sample".into() }.is_secretless());
    }

    #[test]
    fn debug_redacts_key() {
        let auth = FlooAuth { api_key: "sample-secret-value".into() };
        let debug = format!("{auth:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("sample-secret-value"));
    }
}
