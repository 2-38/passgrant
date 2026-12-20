use serde_json::Value;
use std::process::{Command, Output};

#[path = "../examples/preview_fixture/data.rs"]
mod data;

struct Fixture(std::path::PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(passgrant_core::random_id("preview", 12));
        data::generate(&dir).unwrap();
        Self(dir)
    }

    fn preview(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_passgrant"));
        cmd.current_dir(&self.0).args([
            "preview",
            "--chain",
            "chain.json",
            "--credentials",
            "credential.json",
            "--rp-id",
            "api.example.com",
            "--url",
            "https://api.example.com/repos?redacted=1",
        ]);
        cmd
    }

    fn read(&self) -> Command {
        let mut cmd = self.preview();
        cmd.args([
            "--scope",
            "repo:read",
            "--method",
            "get",
            "--origin",
            "https://api.example.com",
        ]);
        cmd
    }
}

fn check(output: Output, exit: i32, decision: &str, reason: &str) -> Value {
    assert_eq!(output.status.code(), Some(exit));
    assert!(output.stderr.is_empty());
    let out: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(out["version"], 1);
    assert_eq!(out["localOnly"], true);
    assert_eq!(out["grantsAccess"], false);
    assert_eq!(out["decision"], decision);
    assert_eq!(out["reason"], reason);
    assert_eq!(out["exitCode"], exit);
    assert!(!out.to_string().contains("redacted"));
    out
}

const AT: [&str; 3] = ["--json", "--simulate-at", "1766200200"];

#[test]
fn same_chain_different_operations() {
    let fixture = Fixture::new();
    let direct = check(
        fixture
            .read()
            .args(AT)
            .args(["--origin", "https://other.example"])
            .output()
            .unwrap(),
        0,
        "direct",
        "direct_scope",
    );
    assert_eq!(direct["simulatedAt"], 1766200200);
    assert_eq!(direct["revocations"], "none_checked");
    check(
        fixture
            .read()
            .args(AT)
            .arg("--always-step-up")
            .output()
            .unwrap(),
        2,
        "step_up",
        "always_step_up",
    );
    for (scope, code, decision, reason) in [
        ("repo:write", 2, "step_up", "step_up_scope"),
        ("repo:other", 3, "out_of_scope", "insufficient_scope"),
    ] {
        check(
            fixture
                .preview()
                .args(AT)
                .args([
                    "--origin",
                    "https://api.example.com",
                    "--method",
                    "POST",
                    "--scope",
                    scope,
                ])
                .output()
                .unwrap(),
            code,
            decision,
            reason,
        );
    }
}

#[test]
fn verification_precedes_scope_checks() {
    let fixture = Fixture::new();
    check(
        fixture
            .read()
            .args(["--json", "--simulate-at", "1766201000"])
            .output()
            .unwrap(),
        5,
        "verification_failed",
        "mandate_expired",
    );
    let revoked = check(
        fixture
            .read()
            .args(AT)
            .args(["--revoked", "other", "--revoked", "preview_demo"])
            .output()
            .unwrap(),
        5,
        "verification_failed",
        "mandate_revoked",
    );
    assert_eq!(revoked["revocations"], "supplied_ids_only");
    check(
        fixture
            .preview()
            .args(AT)
            .args([
                "--origin",
                "https://other.example",
                "--method",
                "POST",
                "--scope",
                "repo:other",
            ])
            .output()
            .unwrap(),
        5,
        "verification_failed",
        "unverified_chain",
    );
}

#[test]
fn invalid_input_is_redacted() {
    let fixture = Fixture::new();
    check(
        fixture.preview().arg("--json").output().unwrap(),
        6,
        "invalid_input",
        "invalid_arguments",
    );
    for args in [
        &["--sub-mandates-only"][..],
        &["--amount", "NaN"],
        &["--amount", "redacted"],
    ] {
        check(
            fixture.read().args(AT).args(args).output().unwrap(),
            6,
            "invalid_input",
            "invalid_arguments",
        );
    }
}

#[test]
fn human_output_labels_simulation_without_echoing_input() {
    let fixture = Fixture::new();
    let output = fixture.read().args(&AT[1..]).output().unwrap();
    assert!(output.status.success());
    let message = String::from_utf8(output.stdout).unwrap();
    assert!(message.contains("Simulation") && message.contains("Local estimate"));
    assert!(!message.contains("redacted"));
}
