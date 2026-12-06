use assert_cmd::Command;
use tempfile::TempDir;

#[test]
fn cli_help_doctor_status_list_relay_and_state_cap_in_isolated_home() {
    let tmp = TempDir::new().unwrap();
    let agyctl_home = tmp.path().join(".agyctl");
    let gemini_home = tmp.path().join(".gemini");

    let run = |args: &[&str]| {
        let mut cmd = Command::cargo_bin("agyctl").expect("agyctl bin");
        cmd.env("AGYCTL_HOME", &agyctl_home)
            .env("AGYCTL_GEMINI_HOME", &gemini_home)
            .env("AGYCTL_USE_FILE_KEYRING", "1")
            .args(args);
        cmd.output().expect("exec agyctl")
    };

    let help = run(&["--help"]);
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("status"));
    assert!(help_out.contains("relay"));
    assert!(help_out.contains("app-auth"));

    let list = run(&["list", "--json"]);
    assert!(list.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["schema_version"], 1);

    let status = run(&["status", "--json"]);
    assert!(status.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["schema_version"], 1);

    let ca = run(&["relay", "ca-path"]);
    assert!(ca.status.success());
    let ca_path = String::from_utf8_lossy(&ca.stdout).trim().to_string();
    assert!(std::path::Path::new(&ca_path).exists());

    let state = run(&["state", "cap", "--json"]);
    assert!(state.status.success());
    let state_json: serde_json::Value = serde_json::from_slice(&state.stdout).unwrap();
    assert_eq!(state_json["applied"], false);

    let resets = run(&["resets", "--json"]);
    assert!(resets.status.success());
    let resets_json: serde_json::Value = serde_json::from_slice(&resets.stdout).unwrap();
    assert_eq!(resets_json["schema_version"], 1);

    let usage_help = run(&["usage", "--help"]);
    assert!(usage_help.status.success());
}
