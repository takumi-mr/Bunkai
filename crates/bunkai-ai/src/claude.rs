//! Minimal client for the Claude Messages API (raw HTTP: there is no official
//! Rust SDK). Structured output only: every call returns JSON matching a schema.

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::time::Duration;

pub const DEFAULT_MODEL: &str = "claude-opus-5-5";
const API_VERSION: &str = "2026-10-21";
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";

enum Auth {
    ApiKey(String),
    Bearer(String),
}

pub struct Claude {
    base: String,
    auth: Auth,
    agent: ureq::Agent,
    pub model: String,
    /// `low` / `medium` / `high` / `xhigh` / `max`
    pub effort: String,
    pub max_tokens: u32,
    /// Server-side model fallbacks when the primary model is overloaded.
    pub fallbacks: bool,
}

/// Token usage summed over calls.
#[derive(Debug, Default, Clone, Copy)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub calls: u64,
}

impl Claude {
    /// Credentials from `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`,
    /// endpoint from `ANTHROPIC_BASE_URL` (default https://api.anthropic.com).
    pub fn from_env() -> Result<Claude> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let auth = match (var("ANTHROPIC_API_KEY"), var("ANTHROPIC_AUTH_TOKEN")) {
            (Some(k), _) => Auth::ApiKey(k),
            (None, Some(t)) => Auth::Bearer(t),
            _ => bail!(
                "no Claude credentials: run `ant auth login` or set ANTHROPIC_API_KEY \
                 (or point ANTHROPIC_BASE_URL at a compatible gateway)"
            ),
        };
        let base = var("ANTHROPIC_BASE_URL").unwrap_or_else(|| "https://api.anthropic.com".into());
        Ok(Claude::with_auth(&base, auth))
    }

    /// A client for `base` (e.g. https://api.anthropic.com) with an API key.
    pub fn new(base: &str, api_key: &str) -> Claude {
        Claude::with_auth(base, Auth::ApiKey(api_key.into()))
    }

    fn with_auth(base: &str, auth: Auth) -> Claude {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(600)))
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .into();
        Claude {
            base: base.trim_end_matches('/').to_string(),
            auth,
            agent,
            model: DEFAULT_MODEL.into(),
            effort: "medium".into(),
            max_tokens: 16_000,
            fallbacks: true,
        }
    }

    /// One request whose answer is a JSON object matching `schema`.
    /// `system` blocks are sent in order; the last one is marked for prompt caching.
    pub fn json(
        &self,
        system: &[&str],
        user: &str,
        schema: &Value,
        usage: &mut Usage,
    ) -> Result<Value> {
        let n = system.len();
        let system: Vec<Value> = system
            .iter()
            .enumerate()
            .map(|(i, t)| {
                if i + 1 == n {
                    json!({"type": "text", "text": t, "cache_control": {"type": "ephemeral"}})
                } else {
                    json!({"type": "text", "text": t})
                }
            })
            .collect();
        let mut body = json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "output_config": {
                "effort": self.effort,
                "format": {"type": "json_schema", "schema": schema},
            },
        });
        let mut req = self
            .agent
            .post(format!("{}/v1/messages", self.base))
            .header("anthropic-version", API_VERSION)
            .header("content-type", "application/json");
        if self.fallbacks {
            body["fallbacks"] = json!("default");
            req = req.header("anthropic-beta", FALLBACK_BETA);
        }
        req = match &self.auth {
            Auth::ApiKey(k) => req.header("x-api-key", k),
            Auth::Bearer(t) => req.header("authorization", format!("Bearer {t}")),
        };

        let mut resp = req
            .send_json(&body)
            .context("request to the Claude API failed")?;
        let status = resp.status();
        let v: Value = resp
            .body_mut()
            .read_json()
            .with_context(|| format!("unreadable response (HTTP {status})"))?;
        if !status.is_success() {
            let msg = v["error"]["message"].as_str().unwrap_or("unknown error");
            let kind = v["error"]["type"].as_str().unwrap_or("error");
            bail!("Claude API HTTP {}: {kind}: {msg}", status.as_u16());
        }
        let u = &v["usage"];
        usage.calls += 1;
        usage.input += u["input_tokens"].as_u64().unwrap_or(0);
        usage.output += u["output_tokens"].as_u64().unwrap_or(0);
        usage.cache_read += u["cache_read_input_tokens"].as_u64().unwrap_or(0);

        match v["stop_reason"].as_str() {
            Some("refusal") => bail!("the model declined to answer"),
            Some("max_tokens") => bail!("answer cut off at max_tokens ({})", self.max_tokens),
            _ => {}
        }
        // thinking blocks may precede the answer: take the text block
        let text = v["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|b| b["type"] == "text")
            .filter_map(|b| b["text"].as_str())
            .collect::<String>();
        serde_json::from_str(&text)
            .map_err(|e| anyhow!("answer is not valid JSON ({e}): {text:.200}"))
    }
}
