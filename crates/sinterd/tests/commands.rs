use std::process::Command;

const DAEMON: &str = env!("CARGO_BIN_EXE_sinterd");
const CONTROL: &str = env!("CARGO_BIN_EXE_sinterctl");

#[test]
fn inspect_reports_the_digest_of_a_readable_file() {
    let path = std::env::current_exe().unwrap();
    let result = Command::new(CONTROL)
        .arg("inspect")
        .arg(&path)
        .output()
        .unwrap();
    assert!(result.status.success());
    let digest = sinter_measure::measure(&std::fs::File::open(path).unwrap()).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap(),
        serde_json::json!({"event":"inspect","sha256":hex::encode(digest)})
    );
}

#[test]
fn commands_are_separate_and_errors_go_to_stderr() {
    for (program, valid, invalid) in [
        (DAEMON, "monitor", "inspect"),
        (CONTROL, "check-policy", "service"),
    ] {
        let help = Command::new(program).arg("--help").output().unwrap();
        assert!(help.status.success());
        let text = String::from_utf8(help.stdout).unwrap();
        assert!(text.contains(valid) && !text.contains(invalid));
        let result = Command::new(program).args([invalid, "/"]).output().unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty() && !result.stderr.is_empty());
    }
}

#[test]
fn retired_interactive_command_explains_how_to_preserve_strict_approvals() {
    let help = Command::new(DAEMON).arg("--help").output().unwrap();
    let usage = String::from_utf8(help.stdout).unwrap();
    for option in ["monitor", "standalone", "lockdown", "--developer"] {
        assert!(usage.contains(option));
    }
    assert!(!usage.contains("interactive"));
    let result = Command::new(DAEMON)
        .args(["interactive", "/nonexistent-sinter-test", "1000"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    let error = String::from_utf8(result.stderr).unwrap();
    assert!(error.contains("standalone") && error.contains("require_trusted_publisher = true"));
}
