use super::*;
use agent_shell_parser::parse::parse_with_substitutions;
use rstest::rstest;

fn is_blocked(cmd: &str) -> bool {
    let pipeline = parse_with_substitutions(cmd).unwrap();
    pipeline
        .find_segment(&|seg| policy::check_segment(&seg.words))
        .is_some()
}

// --- Integration tests: pipeline decomposition + recursive traversal ---

#[rstest]
#[case::git_in_compound("echo hello && git commit -m test", true)]
#[case::git_in_substitution("echo $(git commit -m test)", true)]
#[case::git_in_for_loop("for i in $(git rebase main); do echo $i; done", true)]
#[case::git_in_pipe("echo test | git commit -m test", true)]
#[case::git_after_background("sleep 10 & git commit -m test", true)]
#[case::eval_in_substitution(r#"echo $(eval "git commit")"#, true)]
#[case::nested_wrappers("sudo env git commit", true)]
#[case::non_git_pipeline("ls -la | grep foo", false)]
#[case::respects_quotes(r#"echo "git commit -m test""#, false)]
fn pipeline_blocking(#[case] cmd: &str, #[case] expected_blocked: bool) {
    assert_eq!(is_blocked(cmd), expected_blocked, "command: {cmd}");
}

// --- segment_cwds ---

/// Git segments' cwds (consecutive duplicates removed), or the last
/// segment's cwd when there is no git segment. Every directory exists.
fn ecwd(cmd: &str, session: &str) -> Vec<String> {
    ecwd_with(cmd, session, &|_| true)
}

fn ecwd_with(cmd: &str, session: &str, dir_exists: &dyn Fn(&str) -> bool) -> Vec<String> {
    let pipeline = parse_with_substitutions(cmd).unwrap();
    let cwds = crate::path::segment_cwds(&pipeline, session, dir_exists);
    let mut git: Vec<String> = pipeline
        .segments
        .iter()
        .zip(&cwds)
        .filter(|(seg, _)| agent_shell_parser::parse::find_base_command(&seg.words) == "git")
        .map(|(_, c)| c.clone())
        .collect();
    if git.is_empty() {
        return cwds.last().cloned().into_iter().collect();
    }
    git.dedup();
    git
}

#[rstest]
#[case::no_cd_returns_session("git status", "/session", vec!["/session"])]
#[case::cd_absolute_and_git("cd /other/repo && git status", "/session", vec!["/other/repo"])]
#[case::cd_absolute_semi_git("cd /other/repo; git status", "/session", vec!["/other/repo"])]
#[case::cd_relative("cd subdir && git status", "/session", vec!["/session/subdir"])]
#[case::cd_or_does_not_propagate("cd /other || git status", "/session", vec!["/session"])]
#[case::cd_pipe_does_not_propagate("cd /other | git status", "/session", vec!["/session"])]
#[case::git_dash_c_absolute("git -C /other/repo status", "/session", vec!["/other/repo"])]
#[case::git_dash_c_relative("git -C ../sibling status", "/session", vec!["/session/../sibling"])]
#[case::cd_then_git_dash_c("cd /foo && git -C /bar status", "/session", vec!["/bar"])]
#[case::no_git_returns_last_cd("cd /other && ls -la", "/session", vec!["/other"])]
#[case::multiple_cds("cd /a && cd /b && git status", "/session", vec!["/b"])]
#[case::multiple_git_segments_different_cwds(
    "cd /non-jj-repo && git status && cd /jj-repo && git push origin main",
    "/session",
    vec!["/non-jj-repo", "/jj-repo"]
)]
#[case::multiple_git_segments_same_cwd("git status && git log", "/session", vec!["/session"])]
#[case::pipe_does_not_reset(
    "cd /x && git fetch 2>&1 | tail -2; git show HEAD",
    "/session",
    vec!["/x"]
)]
#[case::pipe_then_for_loop(
    "cd /x && git fetch -q --tags origin 2>&1 | tail -2; for t in a b; do git show \"$t:f\" 2>&1 | grep x; done",
    "/session",
    vec!["/x"]
)]
#[case::or_fallback_then_git(
    "cd /x 2>/dev/null || { echo no clone; exit; }; git fetch -q origin",
    "/session",
    vec!["/x"]
)]
#[case::background_cd_does_not_propagate("cd /x & git status", "/session", vec!["/session"])]
#[case::cd_inside_pipe_stage_after("echo hi | cd /x; git status", "/session", vec!["/session"])]
fn effective_cwd_resolution(#[case] cmd: &str, #[case] session: &str, #[case] expected: Vec<&str>) {
    let result = ecwd(cmd, session);
    let result_strs: Vec<&str> = result.iter().map(String::as_str).collect();
    assert_eq!(result_strs, expected, "cmd={cmd}, session={session}");
}

#[test]
fn cd_to_missing_dir_keeps_cwd() {
    let exists = |p: &str| p != "/missing";
    assert_eq!(
        ecwd_with("cd /missing; git status", "/session", &exists),
        vec!["/session"]
    );
    assert_eq!(
        ecwd_with("cd /x; git status", "/session", &exists),
        vec!["/x"]
    );
}

// --- CWD-based gating (jj detection via evaluate()) ---

fn is_allowed(cmd: &str, session_cwd: &str, jj_paths: &[&str]) -> bool {
    let v = evaluate_with(
        cmd,
        session_cwd,
        |p| jj_paths.iter().any(|j| p == Path::new(j)),
        &|_| true,
    );
    matches!(v, Verdict::Allow)
}

fn block_message(cmd: &str, session_cwd: &str, jj_paths: &[&str]) -> Option<String> {
    match evaluate_with(
        cmd,
        session_cwd,
        |p| jj_paths.iter().any(|j| p == Path::new(j)),
        &|_| true,
    ) {
        Verdict::Allow => None,
        Verdict::Block(m) => Some(m),
    }
}

#[rstest]
#[case::git_targeting_non_jj_from_jj("cd /other && git push", "/jj", &["/jj"], true)]
#[case::git_targeting_jj_from_non_jj("cd /jj && git push", "/other", &["/jj"], false)]
#[case::git_c_to_non_jj_from_jj("git -C /other status", "/jj", &["/jj"], true)]
#[case::git_c_to_jj_from_non_jj("git -C /jj status", "/other", &["/jj"], false)]
#[case::git_in_jj_session_no_cd("git status", "/jj", &["/jj"], false)]
// Pipes and `||` fallbacks keep the cd target (non-jj repo from a jj session).
#[case::cd_pipe_then_for_to_non_jj(
    "cd /other && git fetch -q --tags origin 2>&1 | tail -2; for t in a b; do git show \"$t:m.env\" 2>&1 | grep -E 'TAG|fatal'; done",
    "/jj", &["/jj"], true
)]
#[case::cd_or_exit_to_non_jj(
    "cd /other 2>/dev/null || { echo no clone; exit; }; git fetch -q origin",
    "/jj", &["/jj"], true
)]
#[case::cd_jj_then_pipe_then_git("cd /jj && echo x | cat; git log -1", "/other", &["/jj"], false)]
#[case::or_fallback_runs_in_old_cwd("cd /other || git log", "/jj", &["/jj"], false)]
// Only segments whose own cwd is jj are checked.
#[case::non_jj_git_not_checked_when_other_segment_in_jj(
    "cd /other && git fetch; cd /jj && jj log",
    "/session", &["/jj"], true
)]
#[case::jj_git_still_blocked_alongside_non_jj(
    "git -C /other fetch; git -C /jj log",
    "/session", &["/jj"], false
)]
// Command substitution is parsed, not treated as eval.
#[case::subst_assignment_in_jj("N=$(basename \"$PWD\") && jj workspace list", "/jj", &["/jj"], true)]
#[case::subst_in_for_values_in_jj(
    "for t in $(awk '{print $1}' tags.txt); do m=$(jj file show -r \"$t\" manifest.yml); echo \"$m\"; done",
    "/jj", &["/jj"], true
)]
#[case::subst_find_in_jj("d=$(find /x -maxdepth 4 -type d -name y | head -1); echo \"$d\"", "/jj", &["/jj"], true)]
#[case::git_inside_subst_in_jj("echo $(git log -1)", "/jj", &["/jj"], false)]
#[case::git_inside_assignment_subst_in_jj("X=$(git log -1)", "/jj", &["/jj"], false)]
#[case::git_in_for_values_in_jj("for i in $(git rebase main); do echo $i; done", "/jj", &["/jj"], false)]
// Indirect execution outside jj repos is not the guard's business.
#[case::eval_outside_jj("eval ls", "/other", &["/jj"], true)]
#[case::dynamic_command_outside_jj("for p in a b; do $p --version; done", "/other", &["/jj"], true)]
#[case::eval_in_jj("eval \"git status\"", "/jj", &["/jj"], false)]
#[case::dynamic_command_in_jj("for p in a b; do $p --version; done", "/jj", &["/jj"], false)]
fn cwd_based_gating(
    #[case] cmd: &str,
    #[case] session_cwd: &str,
    #[case] jj_paths: &[&str],
    #[case] expected_allowed: bool,
) {
    assert_eq!(
        is_allowed(cmd, session_cwd, jj_paths),
        expected_allowed,
        "cmd={cmd}"
    );
}

#[test]
fn dynamic_command_is_not_reported_as_eval() {
    let msg = block_message("for p in a b; do $p --version; done", "/jj", &["/jj"]).unwrap();
    assert!(msg.contains("`dynamic command`"), "{msg}");
    let msg = block_message("eval ls", "/jj", &["/jj"]).unwrap();
    assert!(msg.contains("`eval`"), "{msg}");
}
