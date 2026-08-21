use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

fn run(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_breaker"))
        .arg("--home")
        .arg(home)
        .args(args)
        .output()
        .expect("run breaker")
}

fn stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("breaker output is UTF-8")
        .trim()
        .to_owned()
}

fn public_key(output: Output) -> String {
    stdout(output)
        .lines()
        .find_map(|line| line.strip_prefix("Public key: "))
        .expect("init prints public key")
        .to_owned()
}

#[test]
fn two_homes_complete_the_cli_request_grant_redeem_flow() {
    let root = tempdir().expect("tempdir");
    let home_a = root.path().join("a");
    let home_b = root.path().join("b");
    let key_a = public_key(run(&home_a, &["init"]));
    let key_b = public_key(run(&home_b, &["init"]));
    assert!(key_a.starts_with("brpk_"));

    stdout(run(&home_a, &["partner", "add", &key_b, "--name", "alice"]));
    stdout(run(&home_a, &["policy", "set", "--base-turns", "1"]));
    stdout(run(&home_a, &["consume"]));

    // The nickname resolves to the configured partner.
    let request = stdout(run(
        &home_a,
        &[
            "request",
            "--to",
            "alice",
            "--reason",
            "finishing the CBOR layer",
        ],
    ));
    assert!(request.starts_with("BRREQ1-"));

    let inspected = stdout(run(&home_b, &["inspect", &request]));
    assert!(
        inspected.contains("Reason: finishing the CBOR layer"),
        "the partner sees the reason: {inspected}"
    );
    assert!(inspected.contains("Expires in: "), "{inspected}");

    let grant = stdout(run(&home_b, &["grant", &request, "--turns", "5"]));
    assert!(grant.starts_with("BRGRANT1-"));
    stdout(run(&home_a, &["redeem", &grant]));

    let status = stdout(run(&home_a, &["status"]));
    assert!(status.contains("Available: 5 turns"), "{status}");

    // The requester names their partner locally; the label never leaves the disk.
    let partners = stdout(run(&home_a, &["partner", "list"]));
    assert!(partners.starts_with("alice (brpk_"), "{partners}");
}

#[test]
fn an_inbox_position_is_useless_until_an_inbox_has_been_listed() {
    let root = tempdir().expect("tempdir");
    stdout(run(root.path(), &["init"]));
    let output = run(root.path(), &["grant", "1", "--turns", "5"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    assert!(
        stderr.contains("run `breaker inbox` first"),
        "the error should say how to fix it: {stderr}"
    );
}

#[test]
fn a_second_partner_waits_out_the_relaxation_delay() {
    let root = tempdir().expect("tempdir");
    let home = root.path().join("a");
    stdout(run(&home, &["init"]));
    let alice = public_key(run(&root.path().join("alice"), &["init"]));
    let bob = public_key(run(&root.path().join("bob"), &["init"]));

    stdout(run(&home, &["partner", "add", &alice, "--name", "alice"]));
    assert!(stdout(run(&home, &["partner", "list"])).starts_with("alice ("));

    let scheduled = stdout(run(&home, &["partner", "add", &bob, "--name", "bob"]));
    assert!(scheduled.contains("Pending policy"), "{scheduled}");
    let listed = stdout(run(&home, &["partner", "list"]));
    assert!(!listed.contains(&bob), "bob is not live yet: {listed}");
}

#[test]
fn installed_hook_commands_ping_then_fail_closed_when_quota_is_exhausted() {
    let root = tempdir().expect("tempdir");
    stdout(run(root.path(), &["init"]));
    std::fs::write(
        root.path().join("preferences.toml"),
        format!(
            "version = 1\ndisplay_name = \"Test\"\nlocale = \"en\"\n\
             preferred_transport = \"manual\"\npolicy_configured = true\n\n\
             [[integrations]]\nagent = \"claude\"\nconfig_path = \"/tmp/settings.json\"\n\
             config_hash = \"{}\"\ninstalled_at = 1\n",
            "0".repeat(64)
        ),
    )
    .expect("preferences");

    stdout(run(root.path(), &["policy", "set", "--base-turns", "1"]));
    stdout(run(root.path(), &["hook", "ping", "--agent", "claude"]));
    stdout(run(root.path(), &["hook", "consume", "--agent", "claude"]));
    let blocked = run(root.path(), &["hook", "consume", "--agent", "claude"]);
    assert_eq!(blocked.status.code(), Some(2));
    let preferences =
        std::fs::read_to_string(root.path().join("preferences.toml")).expect("updated preferences");
    assert!(preferences.contains("last_ping_at = "));

    assert!(!run(root.path(), &["install", "claude"]).status.success());
    assert!(!run(root.path(), &["web"]).status.success());
}

#[test]
fn unsupported_policy_error_points_to_the_explicit_archived_reset() {
    let root = tempdir().expect("tempdir");
    stdout(run(root.path(), &["init"]));
    let current = std::fs::read_to_string(root.path().join("policy.toml")).expect("policy");
    let unsupported = current.replacen("max_schedule =", "grant_step = 5\nmax_schedule =", 1);
    std::fs::write(root.path().join("policy.toml"), unsupported).expect("unsupported policy");

    let output = run(root.path(), &["status"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    assert!(
        stderr.contains("stored settings could not be opened"),
        "{stderr}"
    );
    assert!(stderr.contains("breaker app --reset"), "{stderr}");
    assert!(stderr.contains("will not guess a migration"), "{stderr}");
}
