use std::path::PathBuf;

use agent_shell_parser::parse::{find_base_command, Operator, ParsedPipeline, Word};

/// Resolve a cd target path against a base (current working) directory.
///
/// Absolute paths are returned as-is. `~` and `~/...` expand via `$HOME`.
/// Relative paths are joined onto `base`.
pub fn resolve_path(target: &str, base: &str) -> String {
    if target.starts_with('/') {
        target.to_string()
    } else if target == "~" || target.starts_with("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            let rest = target.strip_prefix("~/").unwrap_or("");
            if rest.is_empty() {
                home.to_string_lossy().to_string()
            } else {
                PathBuf::from(home).join(rest).to_string_lossy().to_string()
            }
        } else {
            target.to_string()
        }
    } else {
        PathBuf::from(base)
            .join(target)
            .to_string_lossy()
            .to_string()
    }
}

/// Return the first non-flag, non-`cd` argument from a `cd` command's word list.
pub fn extract_cd_target(words: &[Word]) -> Option<&Word> {
    words.iter().find(|w| !w.starts_with('-') && *w != "cd")
}

/// Extract the path from `git -C <path>` if present.
pub fn extract_git_c_path(words: &[Word]) -> Option<&Word> {
    let git_idx = words.iter().position(|w| w == "git")?;
    let mut i = git_idx + 1;
    while i < words.len() {
        if words[i] == "-C" {
            return words.get(i + 1);
        }
        i += 1;
    }
    None
}

/// Determine the working directory each top-level segment of a pipeline runs in.
///
/// Returns one entry per `pipeline.segments` element, in order. For a git
/// segment with `-C <path>`, the entry is that path (resolved against the
/// segment's cwd).
///
/// Shell semantics modelled on the flattened segment list:
///
/// - `cd <dir>` changes the cwd for every later segment, whatever operator
///   follows, unless the `cd` itself is a pipeline stage (`cd x | ...`) or
///   is backgrounded (`cd x &`): those run in a subshell.
/// - A literal `cd` target that is not an existing directory fails, so the
///   cwd stays where it was (`dir_exists` decides; tests inject it).
///   Targets containing an expansion (`$VAR`, `` `cmd` ``) are not
///   statically known and keep the previous behaviour of resolving the
///   literal text.
/// - A pipe does not reset the cwd: `cd x && a | b; git ...` runs all of
///   `a`, `b` and `git` in `x`.
/// - The segment right after `||` runs only when the left side failed, so
///   it runs in the cwd from *before* the left side. Segments after the
///   `||` chain see the left side's result (`cd x || exit; git ...` runs
///   `git` in `x`).
pub fn segment_cwds(
    pipeline: &ParsedPipeline,
    session_cwd: &str,
    dir_exists: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let mut cwd = session_cwd.to_string();
    // cwd before the previous segment ran: the cwd the right side of `||` sees.
    let mut cwd_before_prev = session_cwd.to_string();
    let mut out = Vec::with_capacity(pipeline.segments.len());

    for (i, seg) in pipeline.segments.iter().enumerate() {
        let op_before = i.checked_sub(1).and_then(|j| pipeline.operators.get(j));
        let op_after = pipeline.operators.get(i);
        let is_pipe =
            |op: Option<&Operator>| matches!(op, Some(Operator::Pipe | Operator::PipeErr));

        let run_cwd = if matches!(op_before, Some(Operator::Or)) {
            cwd_before_prev.clone()
        } else {
            cwd.clone()
        };
        let cwd_before_this = cwd.clone();

        let words = &seg.words;
        let base = if words.is_empty() {
            String::new()
        } else {
            find_base_command(words)
        };

        let seg_cwd = if base == "git" {
            match extract_git_c_path(words) {
                Some(path) => resolve_path(path, &run_cwd),
                None => run_cwd.clone(),
            }
        } else {
            run_cwd.clone()
        };
        out.push(seg_cwd);

        let in_subshell = is_pipe(op_before)
            || is_pipe(op_after)
            || matches!(op_after, Some(Operator::Background));
        if base == "cd" && !in_subshell {
            if let Some(target) = extract_cd_target(words) {
                let resolved = resolve_path(target, &run_cwd);
                let dynamic = target.contains('$') || target.contains('`');
                if dynamic || dir_exists(&resolved) {
                    cwd = resolved;
                }
            }
        }

        cwd_before_prev = cwd_before_this;
    }

    out
}

#[cfg(test)]
#[path = "path_tests.rs"]
mod path_tests;
