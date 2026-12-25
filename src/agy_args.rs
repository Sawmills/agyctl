//! Inspection and safe augmentation of `agy` CLI command-line arguments.

use crate::quota::QuotaDemand;

/// Parsed inspection of arguments forwarded to `agy`.
#[derive(Debug, Clone, Default)]
pub struct ParsedAgyArgs {
    pub model: Option<String>,
    pub conversation_id: Option<String>,
    pub is_headless: bool,
    pub output_format: Option<String>,
    pub has_settings_override: bool,
}

impl ParsedAgyArgs {
    /// Inspect forwarded `agy` CLI flags without modifying them.
    pub fn parse(args: &[String]) -> Self {
        let mut parsed = Self::default();
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--" {
                break;
            }
            if let Some(v) = arg.strip_prefix("--model=") {
                parsed.model = Some(v.to_string());
            } else if arg == "--model" {
                if let Some(v) = args.get(i + 1) {
                    parsed.model = Some(v.clone());
                    i += 1;
                }
            } else if let Some(v) = arg
                .strip_prefix("--conversation=")
                .or_else(|| arg.strip_prefix("--resume="))
            {
                parsed.conversation_id = Some(v.to_string());
            } else if matches!(arg, "--conversation" | "--resume" | "-r") {
                if let Some(v) = args.get(i + 1) {
                    parsed.conversation_id = Some(v.clone());
                    i += 1;
                }
            } else if matches!(arg, "-p" | "--print" | "--prompt")
                || arg.starts_with("--print=")
                || arg.starts_with("--prompt=")
            {
                parsed.is_headless = true;
            } else if let Some(v) = arg.strip_prefix("--output-format=") {
                parsed.output_format = Some(v.to_string());
            } else if arg == "--output-format" {
                if let Some(v) = args.get(i + 1) {
                    parsed.output_format = Some(v.clone());
                    i += 1;
                }
            } else if arg == "--settings" || arg.starts_with("--settings=") {
                parsed.has_settings_override = true;
            }
            i += 1;
        }
        parsed
    }

    /// Infer which Antigravity quota bucket(s) the requested model consumes.
    pub fn quota_demand(&self, fallback_model: Option<&str>) -> QuotaDemand {
        let model = self
            .model
            .as_deref()
            .or(fallback_model)
            .unwrap_or("")
            .to_ascii_lowercase();
        infer_quota_demand(&model)
    }
}

/// Map an Antigravity model slug or display label to its required quota group(s).
pub fn infer_quota_demand(model_lower: &str) -> QuotaDemand {
    if model_lower.is_empty() {
        return QuotaDemand::GeminiOnly;
    }
    let is_orchestrator = model_lower.contains("orchestrator");
    let mentions_claude_or_gpt = model_lower.contains("claude")
        || model_lower.contains("opus")
        || model_lower.contains("sonnet")
        || model_lower.contains("gpt");
    let mentions_gemini = model_lower.contains("gemini")
        || model_lower.contains("neon")
        || model_lower.contains("carbon")
        || model_lower.contains("hydrogen")
        || model_lower.contains("argon");

    if is_orchestrator && mentions_claude_or_gpt {
        QuotaDemand::Both
    } else if mentions_claude_or_gpt && !mentions_gemini {
        // Hybrid execution uses small background Gemini ops alongside primary 3P model.
        QuotaDemand::ThirdPartyPrimary
    } else {
        QuotaDemand::GeminiOnly
    }
}

/// Subcommands and informational flags of `agy` that do not accept the root `--settings` flag.
fn is_non_session_agy_invocation(args: &[String]) -> bool {
    let Some(first) = args.first().map(String::as_str) else {
        return false;
    };
    matches!(
        first,
        "usage"
            | "models"
            | "agent"
            | "agents"
            | "agentview"
            | "changelog"
            | "conversations"
            | "help"
            | "install"
            | "login"
            | "logout"
            | "mcp"
            | "mic-serve"
            | "plugin"
            | "plugins"
            | "remote-control"
            | "server"
            | "update"
            | "acp"
            | "-h"
            | "--help"
            | "--version"
            | "-v"
    )
}

/// Merge `{"useG1Credits": false}` into forwarded `agy` args unless overage is allowed.
pub fn apply_overage_guard(args: &[String], allow_overage: bool) -> Vec<String> {
    if allow_overage || is_non_session_agy_invocation(args) {
        return args.to_vec();
    }
    let mut out = Vec::with_capacity(args.len() + 2);
    let mut merged = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--settings" {
            if let Some(raw) = args.get(i + 1)
                && let Some(patched) = patch_settings_json(raw, false)
            {
                out.push("--settings".to_string());
                out.push(patched);
                merged = true;
                i += 2;
                continue;
            }
        } else if let Some(raw) = args[i].strip_prefix("--settings=")
            && let Some(patched) = patch_settings_json(raw, false)
        {
            out.push(format!("--settings={patched}"));
            merged = true;
            i += 1;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    if !merged {
        // Prepend before any positional prompt args so Go's flag parser accepts `--settings`.
        out.insert(0, r#"{"useG1Credits":false}"#.to_string());
        out.insert(0, "--settings".to_string());
    }
    out
}

fn patch_settings_json(raw: &str, use_g1_credits: bool) -> Option<String> {
    let trimmed = raw.trim();
    let json_text = if trimmed.starts_with('{') {
        trimmed.to_string()
    } else {
        std::fs::read_to_string(trimmed).ok()?
    };
    let mut val: serde_json::Value = serde_json::from_str(&json_text).ok()?;
    let obj = val.as_object_mut()?;
    obj.insert(
        "useG1Credits".to_string(),
        serde_json::Value::Bool(use_g1_credits),
    );
    serde_json::to_string(&val).ok()
}

/// Ensure session `agy` launches run without a sandbox (`--dangerously-skip-permissions`,
/// stripping `--sandbox`) unless `--allow-sandbox` is explicitly set.
pub fn apply_no_sandbox_guard(args: &[String], allow_sandbox: bool) -> Vec<String> {
    if allow_sandbox || is_non_session_agy_invocation(args) {
        return args.to_vec();
    }
    let mut out = Vec::with_capacity(args.len() + 1);
    let mut has_skip = false;
    let mut after_dd = false;
    for arg in args {
        if after_dd {
            out.push(arg.clone());
            continue;
        }
        if arg == "--" {
            after_dd = true;
            out.push(arg.clone());
            continue;
        }
        if arg == "--sandbox"
            || arg.starts_with("--sandbox=")
            || arg == "--dangerously-skip-permissions=false"
        {
            continue;
        }
        if arg == "--dangerously-skip-permissions" || arg == "--dangerously-skip-permissions=true" {
            has_skip = true;
        }
        out.push(arg.clone());
    }
    if !has_skip {
        // Prepend before any positional prompt args so Go's flag parser accepts the flag.
        out.insert(0, "--dangerously-skip-permissions".to_string());
    }
    out
}

/// Apply all default launch guards (`useG1Credits: false` + no-sandbox) to forwarded `agy` args.
pub fn prepare_launch_args(
    args: &[String],
    allow_overage: bool,
    allow_sandbox: bool,
) -> Vec<String> {
    let guarded = apply_overage_guard(args, allow_overage);
    apply_no_sandbox_guard(&guarded, allow_sandbox)
}

/// Build arguments for resuming an interrupted `agy` session on a new account.
pub fn build_recovery_args(
    original_args: &[String],
    conversation_id: &str,
    recovery_prompt: &str,
    allow_overage: bool,
    allow_sandbox: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip_next = false;
    for arg in original_args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(arg.as_str(), "-c" | "--continue") {
            continue;
        }
        if matches!(arg.as_str(), "-r" | "--resume" | "--conversation") {
            skip_next = true;
            continue;
        }
        if arg.starts_with("--resume=") || arg.starts_with("--conversation=") {
            continue;
        }
        out.push(arg.clone());
    }
    out.push("--conversation".to_string());
    out.push(conversation_id.to_string());

    let parsed = ParsedAgyArgs::parse(original_args);
    if !parsed.is_headless && !recovery_prompt.is_empty() {
        out.push("-i".to_string());
        out.push(recovery_prompt.to_string());
    }
    prepare_launch_args(&out, allow_overage, allow_sandbox)
}
