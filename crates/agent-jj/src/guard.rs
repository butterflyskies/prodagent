use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use agent_shell_parser::parse::parse_with_substitutions;
use anyhow::Context;

use crate::policy;

fn is_jj_colocated(cwd: &Path) -> bool {
    Command::new("jj")
        .arg("root")
        .current_dir(cwd)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

enum Verdict {
    Allow,
    Block(String),
}

fn evaluate(cmd: &str, session_cwd: &str, detect_jj: impl Fn(&Path) -> bool) -> Verdict {
    evaluate_with(cmd, session_cwd, detect_jj, &|p| Path::new(p).is_dir())
}

/// Each top-level segment is checked only if the directory it runs in is
/// jj-colocated. Substitutions inside a segment run in that segment's cwd.
/// Structural substitutions (`for x in $(...)`) run before the segments, so
/// they are checked if the session cwd or any segment cwd is jj.
fn evaluate_with(
    cmd: &str,
    session_cwd: &str,
    detect_jj: impl Fn(&Path) -> bool,
    dir_exists: &dyn Fn(&str) -> bool,
) -> Verdict {
    let pipeline = match parse_with_substitutions(cmd) {
        Ok(p) => p,
        Err(_) => {
            return Verdict::Block(
                "BLOCKED: failed to parse command — refusing to allow.\n\n\
                 The command could not be safely analyzed. If you believe this is \
                 a false positive, run the command from outside of the coding agent."
                    .into(),
            );
        }
    };

    let cwds = crate::path::segment_cwds(&pipeline, session_cwd, dir_exists);

    let cache: RefCell<HashMap<String, bool>> = RefCell::new(HashMap::new());
    let is_jj = |cwd: &str| -> bool {
        if let Some(&hit) = cache.borrow().get(cwd) {
            return hit;
        }
        let v = detect_jj(Path::new(cwd));
        cache.borrow_mut().insert(cwd.to_string(), v);
        v
    };

    let seg_jj: Vec<bool> = cwds.iter().map(|c| is_jj(c)).collect();
    let any_jj = is_jj(session_cwd) && !pipeline.structural_substitutions.is_empty()
        || seg_jj.iter().any(|&j| j);
    if !any_jj {
        return Verdict::Allow;
    }

    if pipeline.has_parse_errors_recursive() {
        return Verdict::Block(
            "BLOCKED: command could not be fully parsed — refusing to allow.\n\n\
             The shell syntax triggered error recovery in the parser, which means \
             some commands may not have been analyzed. If you believe this is a \
             false positive, run the command from outside of the coding agent."
                .into(),
        );
    }

    let check = |seg: &agent_shell_parser::parse::ShellSegment| policy::check_segment(&seg.words);

    for sub in &pipeline.structural_substitutions {
        if let Some(b) = sub.pipeline.find_segment(&check) {
            return Verdict::Block(b.to_string());
        }
    }

    for (seg, jj) in pipeline.segments.iter().zip(seg_jj) {
        if !jj {
            continue;
        }
        for sub in &seg.substitutions {
            if let Some(b) = sub.pipeline.find_segment(&check) {
                return Verdict::Block(b.to_string());
            }
        }
        if let Some(b) = check(seg) {
            return Verdict::Block(b.to_string());
        }
    }

    Verdict::Allow
}

pub fn run() -> anyhow::Result<()> {
    let input: agent_shell_parser::hook::PreToolUseInput =
        agent_shell_parser::hook::parse_input().context("failed to parse PreToolUse hook input")?;

    if input.tool_name != "Bash" {
        std::process::exit(0);
    }

    let command = input
        .tool_input
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if command.is_empty() {
        std::process::exit(0);
    }

    let session_cwd = input.cwd.as_deref().unwrap_or(".");

    match evaluate(command, session_cwd, is_jj_colocated) {
        Verdict::Allow => std::process::exit(0),
        Verdict::Block(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod guard_tests;
