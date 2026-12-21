//! More AI brains next to AGY: other CLIs (Claude Code, Codex, Gemini CLI, any command) and HTTP
//! APIs (Claude / Anthropic, OpenAI and anything OpenAI-compatible, Gemini).
//!
//! A model id is `<provider>:<model>` (for example `claude-api:claude-sonnet-5-5` or
//! `claude-cli:sonnet`). An id without a known prefix is an AGY model, as before, so saved
//! settings keep working. All providers do the same job: take the standing instructions plus a
//! message and return the reply text (one JSON object, which the brain extracts). The AI never
//! gets tools here: the app alone runs commands.
//!
//! Settings live in settings.json under `providers`; API keys are encrypted like SSH secrets and
//! never sent back to the UI. Environment variables (ANTHROPIC_API_KEY, OPENAI_API_KEY,
//! GEMINI_API_KEY) work as a fallback, which suits Docker.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::agy::{agy_workspace, run_cli, AiError};
use crate::brain::{load_settings, save_settings};
use crate::crypto;
use crate::paths::{home_dir, which};
use crate::util::{tail_chars, val_str};

/// One kind of provider.
pub struct Kind {
    pub id: &'static str,
    pub label: &'static str,
    /// HTTP API (key + base URL) or a command line tool
    pub api: bool,
    /// default program of a CLI
    pub program: &'static str,
    pub key_env: &'static [&'static str],
    pub default_base: &'static str,
    /// shown when the list of models cannot be fetched
    pub default_models: &'static [&'static str],
    pub help: &'static str,
    pub help_url: &'static str,
}

pub const KINDS: &[Kind] = &[
    Kind {
        id: "claude-api", label: "Claude API", api: true, program: "", key_env: &["ANTHROPIC_API_KEY"],
        default_base: "https://api.anthropic.com",
        default_models: &["claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5"],
        help: "Anthropic API key (pay per use).", help_url: "https://console.anthropic.com/settings/keys",
    },
    Kind {
        id: "openai", label: "OpenAI API / compatible", api: true, program: "", key_env: &["OPENAI_API_KEY"],
        default_base: "https://api.openai.com/v1",
        default_models: &["gpt-5", "gpt-5-mini", "gpt-4.1"],
        help: "OpenAI key, or any OpenAI-compatible server: set the base URL (Ollama http://localhost:11434/v1, OpenRouter, Groq, DeepSeek, LM Studio, vLLM ...).",
        help_url: "https://platform.openai.com/api-keys",
    },
    Kind {
        id: "openrouter", label: "OpenRouter", api: true, program: "", key_env: &["OPENROUTER_API_KEY"],
        default_base: "https://openrouter.ai/api/v1",
        default_models: &["anthropic/claude-sonnet-4.5", "openai/gpt-5", "google/gemini-2.5-pro"],
        help: "One key for hundreds of models (Claude, GPT, Gemini, Llama, DeepSeek ...). Model names look like anthropic/claude-sonnet-4.5; add more under extra model names.",
        help_url: "https://openrouter.ai/keys",
    },
    Kind {
        id: "gemini-api", label: "Gemini API", api: true, program: "", key_env: &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        default_base: "https://generativelanguage.googleapis.com/v1beta",
        default_models: &["gemini-2.5-pro", "gemini-2.5-flash"],
        help: "Google AI Studio API key (has a free tier).", help_url: "https://aistudio.google.com/apikey",
    },
    Kind {
        id: "ollama", label: "Ollama (local)", api: true, program: "", key_env: &[],
        default_base: "http://127.0.0.1:11434", default_models: &[],
        help: "Runs models on your own machine: nothing leaves it. Found automatically while Ollama is running. Pick a model that follows instructions well (7B or larger).",
        help_url: "https://ollama.com/download",
    },
    Kind {
        id: "local-openai", label: "LM Studio / llama.cpp / vLLM (local)", api: true, program: "", key_env: &[],
        default_base: "http://127.0.0.1:1234/v1", default_models: &[],
        help: "Any local OpenAI-compatible server. LM Studio: start its server (port 1234). llama.cpp: set the base URL to http://127.0.0.1:8080/v1. Give the model a context of at least 16k tokens.",
        help_url: "https://lmstudio.ai",
    },
    Kind {
        id: "claude-cli", label: "Claude Code CLI", api: false, program: "claude", key_env: &[], default_base: "",
        default_models: &["default", "sonnet", "opus", "haiku"],
        help: "Uses your signed-in `claude` command (run `claude` once to log in). Tools are switched off: it only plans.",
        help_url: "https://docs.claude.com/en/docs/claude-code/overview",
    },
    Kind {
        id: "codex-cli", label: "Codex CLI", api: false, program: "codex", key_env: &[], default_base: "",
        default_models: &["default"],
        help: "Uses your signed-in `codex` command, run read-only.", help_url: "https://github.com/openai/codex",
    },
    Kind {
        id: "gemini-cli", label: "Gemini CLI", api: false, program: "gemini", key_env: &[], default_base: "",
        default_models: &["default", "gemini-2.5-pro", "gemini-2.5-flash"],
        help: "Uses your signed-in `gemini` command.", help_url: "https://github.com/google-gemini/gemini-cli",
    },
    Kind {
        id: "custom-cli", label: "Custom command", api: false, program: "", key_env: &[], default_base: "",
        default_models: &["default"],
        help: "Any command that reads the prompt on stdin and prints the reply, e.g. `ollama run llama3.1`. Use {model} for the model name.",
        help_url: "",
    },
];

/// Models that run on this machine or LAN: no API key, long waits, found by probing.
pub fn is_local(kind: &Kind) -> bool {
    matches!(kind.id, "ollama" | "local-openai")
}

/// Inside a container the host's servers are at host.docker.internal.
fn in_docker() -> bool {
    std::path::Path::new("/.dockerenv").exists()
}

pub fn kind(id: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.id == id)
}

/// `claude-api:claude-sonnet-5-5` -> (claude-api, "claude-sonnet-5-5"); None for an AGY model.
pub fn split_model(id: &str) -> Option<(&'static Kind, &str)> {
    let (prefix, model) = id.split_once(':')?;
    Some((kind(prefix)?, model))
}

// ---- settings ------------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct Cfg {
    pub api_key: Option<String>,
    pub base_url: String,
    /// CLI: path of the program (custom: the whole command line)
    pub command: String,
    /// extra model names, shown in the list
    pub models: Vec<String>,
}

fn saved(kind: &Kind) -> Map<String, Value> {
    load_settings()
        .get("providers")
        .and_then(|p| p.get(kind.id))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

pub fn cfg(kind: &Kind) -> Cfg {
    let s = saved(kind);
    let text = |k: &str| val_str(s.get(k)).trim().to_string();
    let stored = crypto::unprotect(s.get("api_key").and_then(Value::as_str)).ok().flatten();
    let env = kind.key_env.iter().find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()));
    let mut base_url = text("base_url");
    if base_url.is_empty() && kind.id == "openai" {
        base_url = std::env::var("OPENAI_BASE_URL").unwrap_or_default().trim().to_string();
    }
    Cfg {
        api_key: stored.or(env),
        base_url,
        command: text("command"),
        models: text("models").split([',', '\n']).map(|m| m.trim().to_string()).filter(|m| !m.is_empty()).collect(),
    }
}

/// Where a CLI lives: the saved path, else PATH, else the usual install folders.
pub fn cli_path(kind: &Kind, cfg: &Cfg) -> Option<String> {
    if kind.id == "custom-cli" {
        return (!cfg.command.is_empty()).then(|| cfg.command.clone());
    }
    if !cfg.command.is_empty() {
        return std::path::Path::new(&cfg.command).is_file().then(|| cfg.command.clone()).or_else(|| which(&cfg.command).map(|p| p.to_string_lossy().into_owned()));
    }
    if let Some(p) = which(kind.program) {
        return Some(p.to_string_lossy().into_owned());
    }
    let home = home_dir();
    let mut extra = vec![home.join(".local").join("bin"), home.join(".claude").join("local"), home.join(".npm-global").join("bin")];
    if let Some(app) = std::env::var_os("APPDATA") {
        extra.push(std::path::PathBuf::from(app).join("npm"));
    }
    for dir in extra {
        for name in [kind.program.to_string(), format!("{}.exe", kind.program), format!("{}.cmd", kind.program)] {
            let p = dir.join(&name);
            if p.is_file() {
                return Some(p.to_string_lossy().into_owned());
            }
        }
    }
    None
}

pub fn is_configured(kind: &Kind) -> bool {
    let c = cfg(kind);
    if is_local(kind) {
        reachable(kind) || !c.base_url.is_empty()
    } else if kind.api {
        c.api_key.is_some() || (kind.id == "openai" && !c.base_url.is_empty())
    } else {
        cli_path(kind, &c).is_some()
    }
}

/// True when at least one provider besides AGY is usable.
pub fn any_configured() -> bool {
    KINDS.iter().any(is_configured)
}

/// What the settings dialog shows. Keys are never returned, only whether one is set.
pub fn status() -> Vec<Value> {
    KINDS
        .iter()
        .map(|k| {
            let c = cfg(k);
            let saved_key = saved(k).get("api_key").and_then(Value::as_str).is_some_and(|v| !v.is_empty());
            json!({
                "id": k.id, "label": k.label, "type": if is_local(k) { "local" } else if k.api { "api" } else { "cli" },
                "reachable": reachable(k), "effective_base": if k.api { json!(base(k, &c)) } else { Value::Null },
                "configured": is_configured(k), "help": k.help, "help_url": k.help_url,
                "key_set": c.api_key.is_some(), "key_from_env": c.api_key.is_some() && !saved_key,
                "base_url": c.base_url, "default_base": k.default_base, "command": c.command,
                "detected": if k.api || k.id == "custom-cli" { Value::Null } else { json!(cli_path(k, &c)) },
                "models": c.models.join(", "),
                "install": match k.id {
                    "claude-cli" => "npm install -g @anthropic-ai/claude-code",
                    "codex-cli" => "npm install -g @openai/codex",
                    "gemini-cli" => "npm install -g @google/gemini-cli",
                    "ollama" => "ollama pull qwen2.5:14b",
                    _ => "",
                },
            })
        })
        .collect()
}

/// Save one provider's settings from the UI. Missing fields stay as they are; an empty `api_key`
/// keeps the saved key, `clear_key` removes it.
pub fn save(id: &str, body: &Map<String, Value>) -> Result<(), String> {
    let k = kind(id).ok_or("unknown provider")?;
    let mut s = saved(k);
    for field in ["base_url", "command", "models"] {
        if let Some(v) = body.get(field) {
            let v = val_str(Some(v)).trim().to_string();
            if field == "base_url" && !v.is_empty() && !(v.starts_with("http://") || v.starts_with("https://")) {
                return Err("the base URL must start with http:// or https://".into());
            }
            if v.is_empty() { s.remove(field); } else { s.insert(field.into(), json!(v)); }
        }
    }
    if body.get("clear_key").and_then(Value::as_bool) == Some(true) {
        s.remove("api_key");
    }
    let key = val_str(body.get("api_key")).trim().to_string();
    if !key.is_empty() {
        let sealed = crypto::protect(Some(&key)).map_err(|e| e.to_string())?.unwrap_or_default();
        s.insert("api_key".into(), json!(sealed));
    }
    let mut all = load_settings().get("providers").and_then(Value::as_object).cloned().unwrap_or_default();
    all.insert(id.into(), Value::Object(s));
    save_settings(&[("providers", Value::Object(all))]);
    clear_cache();
    Ok(())
}

// ---- model lists ---------------------------------------------------------------------------

type ListCache = Mutex<Option<(Instant, Vec<Value>)>>;

fn cache() -> &'static ListCache {
    static CACHE: OnceLock<ListCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

pub fn clear_cache() {
    *cache().lock().unwrap() = None;
}

fn http() -> reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(170))
                .connect_timeout(Duration::from_secs(15))
                .user_agent(concat!("ssh-pro-ai/", env!("CARGO_PKG_VERSION")))
                .build()
                .expect("http client")
        })
        .clone()
}

fn headers(kind: &Kind, cfg: &Cfg) -> Vec<(&'static str, String)> {
    let key = cfg.api_key.clone().unwrap_or_default();
    match kind.id {
        "claude-api" => vec![("x-api-key", key), ("anthropic-version", "2023-06-01".into())],
        "gemini-api" => vec![("x-goog-api-key", key)],
        _ if key.is_empty() => vec![], // a local OpenAI-compatible server needs no key
        _ => vec![("authorization", format!("Bearer {key}"))],
    }
}

fn base(kind: &Kind, cfg: &Cfg) -> String {
    let mut b = if !cfg.base_url.is_empty() {
        cfg.base_url.clone()
    } else if kind.id == "ollama" && std::env::var("OLLAMA_HOST").is_ok_and(|h| !h.trim().is_empty()) {
        // OLLAMA_HOST is "host:port" or a URL, and 0.0.0.0 only means "listen everywhere"
        let h = std::env::var("OLLAMA_HOST").unwrap_or_default().trim().replace("0.0.0.0", "127.0.0.1");
        if h.starts_with("http") { h } else { format!("http://{h}") }
    } else {
        kind.default_base.to_string()
    };
    if is_local(kind) && cfg.base_url.is_empty() && in_docker() {
        b = b.replace("127.0.0.1", "host.docker.internal");
    }
    b.trim_end_matches('/').to_string()
}

// ---- finding local servers -----------------------------------------------------------------

fn probes() -> &'static Mutex<std::collections::HashMap<&'static str, (Instant, bool)>> {
    static P: OnceLock<Mutex<std::collections::HashMap<&'static str, (Instant, bool)>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// Is a local model server answering? Checked at most every 15 s; the result feeds is_configured().
pub async fn detect() {
    let local: Vec<&'static Kind> = KINDS.iter().filter(|k| is_local(k)).collect();
    futures::future::join_all(local.into_iter().map(|k| async move {
        if let Some((at, _)) = probes().lock().unwrap().get(k.id) {
            if at.elapsed() < Duration::from_secs(15) {
                return;
            }
        }
        let c = cfg(k);
        let url = if k.id == "ollama" { format!("{}/api/tags", base(k, &c)) } else { format!("{}/models", base(k, &c)) };
        let up = http().get(url).timeout(Duration::from_millis(1200)).send().await.is_ok_and(|r| r.status().is_success());
        probes().lock().unwrap().insert(k.id, (Instant::now(), up));
    }))
    .await;
}

fn reachable(kind: &Kind) -> bool {
    probes().lock().unwrap().get(kind.id).is_some_and(|(_, up)| *up)
}

fn api_error(kind: &Kind, status: reqwest::StatusCode, body: &Value, raw: &str) -> AiError {
    let msg = body["error"]["message"]
        .as_str()
        .or_else(|| body["error"].as_str())
        .or_else(|| body["message"].as_str())
        .map(String::from)
        .unwrap_or_else(|| tail_chars(raw, 300));
    let code = status.as_u16();
    if code == 401 || code == 403 {
        return AiError::Auth(format!("{} rejected the API key ({code}): {msg}", kind.label));
    }
    if code == 429 {
        return AiError::Model(format!("{} is rate limiting or out of quota: {msg}", kind.label));
    }
    AiError::Model(format!("{} returned {code}: {msg}", kind.label))
}

async fn send(kind: &Kind, cfg: &Cfg, req: reqwest::RequestBuilder) -> Result<Value, AiError> {
    let mut req = req;
    for (k, v) in headers(kind, cfg) {
        req = req.header(k, v);
    }
    let res = req.send().await.map_err(|e| {
        if e.is_timeout() {
            AiError::Timeout(format!("{} did not answer in time", kind.label))
        } else {
            AiError::Process(format!("could not reach {}: {}", kind.label, error_chain(&e)))
        }
    })?;
    let status = res.status();
    let raw = res.text().await.map_err(|e| AiError::Process(format!("{} reply could not be read: {}", kind.label, e.without_url())))?;
    let body: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
    if !status.is_success() {
        return Err(api_error(kind, status, &body, &raw));
    }
    Ok(body)
}

/// "error sending request: connection refused (os error 111)": the whole chain, not just the top.
fn error_chain(e: &reqwest::Error) -> String {
    use std::error::Error;
    let mut parts = vec![e.to_string()];
    let mut source = e.source();
    while let Some(s) = source {
        parts.push(s.to_string());
        source = s.source();
    }
    parts.dedup();
    parts.join(": ")
}

fn pretty(id: &str) -> String {
    id.trim_start_matches("models/").to_string()
}

/// Models of one provider: the live list when the API has one, else defaults, plus the user's extras.
async fn list_kind(kind: &'static Kind) -> Vec<Value> {
    let c = cfg(kind);
    let mut names: Vec<(String, String)> = Vec::new(); // (id, label)
    if kind.api {
        let base = base(kind, &c);
        let listed: Result<Vec<(String, String)>, AiError> = async {
            match kind.id {
                "claude-api" => {
                    let body = send(kind, &c, http().get(format!("{base}/v1/models?limit=100"))).await?;
                    Ok(body["data"].as_array().into_iter().flatten().filter_map(|m| {
                        let id = m["id"].as_str()?;
                        Some((id.to_string(), m["display_name"].as_str().unwrap_or(id).to_string()))
                    }).collect())
                }
                "ollama" => {
                    let body = send(kind, &c, http().get(format!("{base}/api/tags")).timeout(Duration::from_secs(10))).await?;
                    Ok(body["models"].as_array().into_iter().flatten().filter_map(|m| {
                        let id = m["name"].as_str()?;
                        let gb = m["size"].as_f64().unwrap_or(0.0) / 1e9;
                        Some((id.to_string(), if gb > 0.0 { format!("{id} ({gb:.1} GB)") } else { id.to_string() }))
                    }).collect())
                }
                "gemini-api" => {
                    let body = send(kind, &c, http().get(format!("{base}/models?pageSize=100"))).await?;
                    Ok(body["models"].as_array().into_iter().flatten().filter(|m| {
                        m["supportedGenerationMethods"].as_array().is_some_and(|a| a.iter().any(|x| x == "generateContent"))
                    }).filter_map(|m| {
                        let id = pretty(m["name"].as_str()?);
                        Some((id.clone(), m["displayName"].as_str().unwrap_or(&id).to_string()))
                    }).collect())
                }
                _ => {
                    let body = send(kind, &c, http().get(format!("{base}/models"))).await?;
                    let official = kind.id == "openai" && c.base_url.is_empty(); // only OpenAI's own list needs filtering
                    let skip = ["embedding", "whisper", "tts", "audio", "image", "moderation", "realtime", "transcribe", "dall-e", "davinci", "babbage", "search", "codex"];
                    Ok(body["data"].as_array().into_iter().flatten().filter_map(|m| m["id"].as_str()).filter(|id| {
                        let id = id.to_lowercase();
                        !official || ((id.starts_with("gpt") || id.starts_with('o') && id.chars().nth(1).is_some_and(|c| c.is_ascii_digit())) && !skip.iter().any(|s| id.contains(s)))
                    }).map(|id| (id.to_string(), id.to_string())).collect())
                }
            }
        }
        .await;
        match listed {
            Ok(mut l) if !l.is_empty() => {
                l.sort();
                names = l;
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("{}: model list failed: {e}", kind.label),
        }
    }
    if names.is_empty() {
        names = kind.default_models.iter().map(|m| (m.to_string(), m.to_string())).collect();
    }
    for extra in &c.models {
        if !names.iter().any(|(id, _)| id == extra) {
            names.push((extra.clone(), extra.clone()));
        }
    }
    names
        .into_iter()
        .map(|(id, label)| {
            let label = if label == "default" { "default model".to_string() } else { label };
            json!({"id": format!("{}:{id}", kind.id), "label": format!("{} · {label}", kind.label), "provider": kind.id})
        })
        .collect()
}

/// Models of every configured provider (not AGY), cached for a few minutes.
pub async fn all_models() -> Vec<Value> {
    if let Some((at, list)) = cache().lock().unwrap().as_ref() {
        if at.elapsed() < Duration::from_secs(300) {
            return list.clone();
        }
    }
    detect().await;
    let configured: Vec<&'static Kind> = KINDS.iter().filter(|k| is_configured(k)).collect();
    let lists = futures::future::join_all(configured.into_iter().map(list_kind)).await;
    let all: Vec<Value> = lists.into_iter().flatten().collect();
    *cache().lock().unwrap() = Some((Instant::now(), all.clone()));
    all
}

// ---- the provider ----------------------------------------------------------------------------

/// A conversation with one model: stateless APIs get the whole history each turn; the Claude CLI
/// resumes its session, other CLIs get the history in the prompt.
pub struct ChatProvider {
    kind: &'static Kind,
    model: String,
    cfg: Cfg,
    instructions: Mutex<String>,
    history: Mutex<Vec<(bool, String)>>, // (is_user, text), only completed turns
    session: Mutex<Option<String>>,
}

const HISTORY_CHARS_CLI: usize = 90_000;
const HISTORY_CHARS_API: usize = 600_000;

impl ChatProvider {
    pub fn new(id: &str) -> Result<Arc<Self>, AiError> {
        let (kind, model) = split_model(id).ok_or_else(|| AiError::NotInstalled(format!("unknown AI provider in model {id}")))?;
        Ok(Arc::new(Self {
            kind,
            model: model.to_string(),
            cfg: cfg(kind),
            instructions: Mutex::new(String::new()),
            history: Mutex::new(Vec::new()),
            session: Mutex::new(None),
        }))
    }

    /// Checks that the provider is usable; nothing is sent yet.
    pub async fn start(&self, instructions: &str) -> Result<(), AiError> {
        *self.instructions.lock().unwrap() = instructions.to_string();
        if is_local(self.kind) {
            if !reachable(self.kind) {
                detect().await;
            }
            if !reachable(self.kind) && self.cfg.base_url.is_empty() {
                return Err(AiError::NotInstalled(format!("{} is not running. Start it (Ollama: `ollama serve`, LM Studio: Start Server) or set its address under AI setup.", self.kind.label)));
            }
        } else if self.kind.api {
            if self.cfg.api_key.is_none() && !(self.kind.id == "openai" && !self.cfg.base_url.is_empty()) {
                return Err(AiError::NotInstalled(format!("{}: no API key set. Add it under AI providers.", self.kind.label)));
            }
        } else if cli_path(self.kind, &self.cfg).is_none() {
            return Err(AiError::NotInstalled(format!("{}: `{}` was not found. Install it or set its path under AI providers.", self.kind.label, self.kind.program)));
        }
        Ok(())
    }

    pub async fn ask(&self, message: &str) -> Result<String, AiError> {
        let history = self.history.lock().unwrap().clone();
        let instructions = self.instructions.lock().unwrap().clone();
        let reply = match self.kind.id {
            "claude-api" => self.claude_api(&instructions, &history, message).await?,
            "ollama" => self.ollama(&instructions, &history, message).await?,
            "openai" | "openrouter" | "local-openai" => self.openai(&instructions, &history, message).await?,
            "gemini-api" => self.gemini_api(&instructions, &history, message).await?,
            "claude-cli" => self.claude_cli(&instructions, &history, message).await?,
            _ => self.replay_cli(&instructions, &history, message).await?,
        };
        let mut h = self.history.lock().unwrap();
        h.push((true, message.to_string()));
        h.push((false, reply.clone()));
        let limit = if self.kind.api { HISTORY_CHARS_API } else { HISTORY_CHARS_CLI };
        while h.len() > 2 && h.iter().map(|(_, t)| t.len()).sum::<usize>() > limit {
            h.drain(..2); // oldest exchange first
        }
        Ok(reply)
    }

    pub async fn reset(&self) {
        self.history.lock().unwrap().clear();
        *self.session.lock().unwrap() = None;
    }

    pub async fn close(&self) {}

    pub async fn after_cancel(&self) {} // history only holds finished turns

    // ---- APIs ----

    async fn claude_api(&self, system: &str, history: &[(bool, String)], message: &str) -> Result<String, AiError> {
        let mut messages: Vec<Value> = history.iter().map(|(u, t)| json!({"role": if *u {"user"} else {"assistant"}, "content": t})).collect();
        messages.push(json!({"role": "user", "content": message}));
        let body = json!({"model": self.model, "max_tokens": 8192, "system": system, "messages": messages});
        let url = format!("{}/v1/messages", base(self.kind, &self.cfg));
        let res = send(self.kind, &self.cfg, http().post(url).json(&body)).await?;
        let text: String = res["content"].as_array().into_iter().flatten().filter_map(|b| b["text"].as_str()).collect();
        non_empty(text, self.kind)
    }

    async fn openai(&self, system: &str, history: &[(bool, String)], message: &str) -> Result<String, AiError> {
        let mut messages = vec![json!({"role": "system", "content": system})];
        messages.extend(history.iter().map(|(u, t)| json!({"role": if *u {"user"} else {"assistant"}, "content": t})));
        messages.push(json!({"role": "user", "content": message}));
        let body = json!({"model": self.model, "messages": messages});
        let url = format!("{}/chat/completions", base(self.kind, &self.cfg));
        let wait = Duration::from_secs(if is_local(self.kind) { 900 } else { 170 }); // a local model loads first
        let res = send(self.kind, &self.cfg, http().post(url).timeout(wait).json(&body)).await?;
        non_empty(res["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string(), self.kind)
    }

    /// Ollama's own API: unlike its OpenAI endpoint it lets us ask for a context window big enough
    /// for the standing instructions (the default of a few thousand tokens would cut them off).
    async fn ollama(&self, system: &str, history: &[(bool, String)], message: &str) -> Result<String, AiError> {
        let mut messages = vec![json!({"role": "system", "content": system})];
        messages.extend(history.iter().map(|(u, t)| json!({"role": if *u {"user"} else {"assistant"}, "content": t})));
        messages.push(json!({"role": "user", "content": message}));
        let body = json!({"model": self.model, "messages": messages, "stream": false, "format": "json", "keep_alive": "30m",
                          "options": {"num_ctx": 16384}});
        let url = format!("{}/api/chat", base(self.kind, &self.cfg));
        let res = send(self.kind, &self.cfg, http().post(url).timeout(Duration::from_secs(900)).json(&body)).await?;
        non_empty(res["message"]["content"].as_str().unwrap_or("").to_string(), self.kind)
    }

    async fn gemini_api(&self, system: &str, history: &[(bool, String)], message: &str) -> Result<String, AiError> {
        let mut contents: Vec<Value> = history.iter().map(|(u, t)| json!({"role": if *u {"user"} else {"model"}, "parts": [{"text": t}]})).collect();
        contents.push(json!({"role": "user", "parts": [{"text": message}]}));
        let body = json!({
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": contents,
            "generationConfig": {"responseMimeType": "application/json"},
        });
        let url = format!("{}/models/{}:generateContent", base(self.kind, &self.cfg), pretty(&self.model));
        let res = send(self.kind, &self.cfg, http().post(url).json(&body)).await?;
        let text: String = res["candidates"][0]["content"]["parts"].as_array().into_iter().flatten().filter_map(|p| p["text"].as_str()).collect();
        if text.is_empty() {
            if let Some(why) = res["promptFeedback"]["blockReason"].as_str() {
                return Err(AiError::Model(format!("Gemini blocked the request: {why}")));
            }
        }
        non_empty(text, self.kind)
    }

    // ---- CLIs ----

    fn model_arg(&self) -> Option<&str> {
        (self.model != "default" && !self.model.is_empty()).then_some(self.model.as_str())
    }

    /// Claude Code: first turn carries the instructions, later turns resume the session. If the
    /// session cannot be resumed, the conversation is replayed in a new one.
    async fn claude_cli(&self, instructions: &str, history: &[(bool, String)], message: &str) -> Result<String, AiError> {
        let program = cli_path(self.kind, &self.cfg).ok_or_else(|| AiError::NotInstalled("`claude` was not found".into()))?;
        let session = self.session.lock().unwrap().clone();
        let mut attempt = session;
        loop {
            let prompt = if attempt.is_some() { message.to_string() } else { replay_prompt(instructions, history, message) };
            let mut args = vec![program.clone(), "-p".into(), "--output-format".into(), "json".into(), "--tools".into(), String::new()];
            if let Some(m) = self.model_arg() {
                args.extend(["--model".into(), m.into()]);
            }
            if let Some(id) = &attempt {
                args.extend(["--resume".into(), id.clone()]);
            }
            let (code, stdout, stderr) = run_cli(&args, Some(prompt.as_bytes()), 170.0, Some(&agy_workspace()), "Claude CLI").await?;
            let parsed = stdout.lines().rev().map(str::trim).filter(|l| l.starts_with('{')).find_map(|l| serde_json::from_str::<Value>(l).ok());
            match parsed {
                Some(v) if v["is_error"] != json!(true) && v["result"].is_string() => {
                    if let Some(id) = v["session_id"].as_str() {
                        *self.session.lock().unwrap() = Some(id.to_string());
                    }
                    return non_empty(val_str(v.get("result")), self.kind);
                }
                other => {
                    let detail = other.as_ref().and_then(|v| v["result"].as_str().map(String::from)).unwrap_or_else(|| tail_chars(&format!("{stderr}\n{stdout}"), 400));
                    if attempt.is_some() {
                        *self.session.lock().unwrap() = None; // could not resume: start over with the history
                        attempt = None;
                        continue;
                    }
                    let lower = detail.to_lowercase();
                    if lower.contains("/login") || lower.contains("not logged in") || lower.contains("invalid api key") || lower.contains("authenticat") {
                        return Err(AiError::Auth("Claude CLI is not signed in. Run `claude` in a terminal and log in.".into()));
                    }
                    return Err(AiError::Process(format!("Claude CLI failed (exit {code}): {}", tail_chars(detail.trim(), 300))));
                }
            }
        }
    }

    /// Codex, Gemini CLI and custom commands: the whole prompt on stdin, the reply on stdout.
    async fn replay_cli(&self, instructions: &str, history: &[(bool, String)], message: &str) -> Result<String, AiError> {
        let prompt = replay_prompt(instructions, history, message);
        let path = cli_path(self.kind, &self.cfg).ok_or_else(|| AiError::NotInstalled(format!("{} not found", self.kind.label)))?;
        let args: Vec<String> = match self.kind.id {
            "codex-cli" => {
                let mut a = vec![path, "exec".into(), "--skip-git-repo-check".into(), "--sandbox".into(), "read-only".into()];
                if let Some(m) = self.model_arg() {
                    a.extend(["-m".into(), m.into()]);
                }
                a.push("-".into());
                a
            }
            "gemini-cli" => {
                let mut a = vec![path];
                if let Some(m) = self.model_arg() {
                    a.extend(["-m".into(), m.into()]);
                }
                a.extend(["-p".into(), "Follow the instructions you were given on stdin and answer with the single JSON object.".into()]);
                a
            }
            _ => {
                let line = path.replace("{model}", self.model_arg().unwrap_or(""));
                crate::shlex::split(&line, false).map_err(|_| AiError::Process("the custom command is not valid (check quotes)".into()))?
            }
        };
        if args.is_empty() {
            return Err(AiError::NotInstalled("the custom command is empty".into()));
        }
        let (code, stdout, stderr) = run_cli(&args, Some(prompt.as_bytes()), 170.0, Some(&agy_workspace()), self.kind.label).await?;
        if stdout.trim().is_empty() {
            let lower = stderr.to_lowercase();
            if lower.contains("login") || lower.contains("api key") || lower.contains("unauthenticated") || lower.contains("not authenticated") {
                return Err(AiError::Auth(format!("{} is not signed in: {}", self.kind.label, tail_chars(stderr.trim(), 200))));
            }
            return Err(AiError::Process(format!("{} gave no answer (exit {code}): {}", self.kind.label, tail_chars(stderr.trim(), 300))));
        }
        Ok(stdout)
    }
}

fn non_empty(text: String, kind: &Kind) -> Result<String, AiError> {
    if text.trim().is_empty() {
        Err(AiError::Model(format!("{} returned an empty answer", kind.label)))
    } else {
        Ok(text)
    }
}

/// Instructions, the conversation so far and the new message as one prompt.
fn replay_prompt(instructions: &str, history: &[(bool, String)], message: &str) -> String {
    let mut out = String::from(instructions);
    if !history.is_empty() {
        out.push_str("\n\n=== Conversation so far ===\n");
        for (user, text) in history {
            out.push_str(if *user { "[Message]\n" } else { "[Your reply]\n" });
            out.push_str(text);
            out.push_str("\n\n");
        }
        out.push_str("=== End of conversation so far ===");
    }
    out.push_str("\n\n[New message]\n");
    out.push_str(message);
    out.push_str("\n\nAnswer with exactly one JSON object in the reply format above and nothing else.");
    out
}

/// Settings dialog "Test": one tiny round trip.
pub async fn test(id: &str) -> Result<String, String> {
    let k = kind(id).ok_or("unknown provider")?;
    let model = match list_kind(k).await.first().and_then(|m| m["id"].as_str().map(String::from)) {
        Some(m) => m,
        None => format!("{}:default", k.id),
    };
    let provider = ChatProvider::new(&model).map_err(|e| e.to_string())?;
    provider.start("You are a connectivity test. Reply with exactly: {\"ok\": true}").await.map_err(|e| e.to_string())?;
    let reply = provider.ask("ping").await.map_err(|e| e.to_string())?;
    Ok(format!("{} answered ({})", k.label, tail_chars(reply.trim(), 80)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_ids_split_by_provider() {
        let (k, m) = split_model("claude-api:claude-sonnet-5-5").unwrap();
        assert_eq!((k.id, m), ("claude-api", "claude-sonnet-5-5"));
        assert_eq!(split_model("custom-cli:default").unwrap().0.id, "custom-cli");
        assert!(split_model("gemini-3.8-flash-medium").is_none()); // AGY ids have no prefix
        assert!(split_model("chatgpt:gpt").is_none());
    }

    #[test]
    fn replay_prompt_has_history_and_message() {
        let p = replay_prompt("RULES", &[(true, "hi".into()), (false, "{\"a\":1}".into())], "next");
        assert!(p.starts_with("RULES") && p.contains("hi") && p.contains("{\"a\":1}") && p.contains("[New message]\nnext"));
        assert!(!replay_prompt("RULES", &[], "x").contains("Conversation so far"));
    }

    #[test]
    fn api_errors_are_classified() {
        let k = kind("claude-api").unwrap();
        let body = json!({"error": {"message": "invalid x-api-key"}});
        assert!(matches!(api_error(k, reqwest::StatusCode::UNAUTHORIZED, &body, ""), AiError::Auth(_)));
        assert!(matches!(api_error(k, reqwest::StatusCode::TOO_MANY_REQUESTS, &body, ""), AiError::Model(m) if m.contains("rate")));
        assert!(matches!(api_error(k, reqwest::StatusCode::BAD_REQUEST, &Value::Null, "oops"), AiError::Model(m) if m.contains("oops")));
    }

    /// A tiny fake OpenAI-compatible server checks the request shape and the reply parsing.
    #[tokio::test]
    async fn openai_compatible_round_trip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"choices":[{"message":{"content":"{\"action\":\"answer\"}"}}]}"#;
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            req
        });
        let p = Arc::new(ChatProvider {
            kind: kind("openai").unwrap(),
            model: "local-model".into(),
            cfg: Cfg { api_key: Some("sk-test".into()), base_url: format!("http://127.0.0.1:{port}/v1"), ..Default::default() },
            instructions: Mutex::new(String::new()),
            history: Mutex::new(Vec::new()),
            session: Mutex::new(None),
        });
        p.start("RULES").await.unwrap();
        let reply = p.ask("hello").await.unwrap();
        assert_eq!(reply, "{\"action\":\"answer\"}");
        let req = server.await.unwrap();
        assert!(req.starts_with("POST /v1/chat/completions"), "{req}");
        assert!(req.to_lowercase().contains("authorization: bearer sk-test"));
        assert!(req.contains("\"model\":\"local-model\"") && req.contains("RULES") && req.contains("hello"));
        assert_eq!(p.history.lock().unwrap().len(), 2);
        p.reset().await;
        assert!(p.history.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn ollama_native_api_asks_for_a_big_context() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).await.unwrap();
            let body = r#"{"message":{"role":"assistant","content":"{\"action\":\"answer\"}"},"done":true}"#;
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let p = ChatProvider {
            kind: kind("ollama").unwrap(),
            model: "qwen2.5:14b".into(),
            cfg: Cfg { base_url: format!("http://127.0.0.1:{port}"), ..Default::default() },
            instructions: Mutex::new("RULES".into()),
            history: Mutex::new(Vec::new()),
            session: Mutex::new(None),
        };
        assert_eq!(p.ask("hi").await.unwrap(), "{\"action\":\"answer\"}");
        let req = server.await.unwrap();
        assert!(req.starts_with("POST /api/chat"), "{req}");
        assert!(req.contains("\"num_ctx\":16384") && req.contains("\"stream\":false") && req.contains("qwen2.5:14b"));
        assert!(!req.to_lowercase().contains("authorization"));
    }

    #[test]
    fn local_kinds_need_no_key() {
        assert!(is_local(kind("ollama").unwrap()) && is_local(kind("local-openai").unwrap()));
        assert!(!is_local(kind("openai").unwrap()));
        let c = Cfg::default();
        assert_eq!(base(kind("ollama").unwrap(), &c).trim_end_matches('/').starts_with("http://"), true);
    }

    #[tokio::test]
    async fn missing_key_or_cli_is_reported() {
        let p = ChatProvider::new("claude-api:claude-sonnet-5-5").unwrap();
        if std::env::var("ANTHROPIC_API_KEY").is_err() && p.cfg.api_key.is_none() {
            assert!(matches!(p.start("x").await, Err(AiError::NotInstalled(_))));
        }
        let c = ChatProvider::new("custom-cli:default").unwrap();
        if c.cfg.command.is_empty() {
            assert!(c.start("x").await.is_err());
        }
    }
}
