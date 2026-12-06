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

    // Bare `agyctl` (no subcommand) runs the offline quickstart guide.
    let bare = run(&[]);
    assert!(bare.status.success());
    let bare_out = String::from_utf8_lossy(&bare.stdout);
    assert!(bare_out.contains("Quickstart"));
    assert!(bare_out.contains("Recommended Next Steps"));

    // `agyctl quickstart --json` emits structured state, workflows, and agent contract.
    let qs_json = run(&["quickstart", "--json"]);
    assert!(qs_json.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&qs_json.stdout).unwrap();
    assert_eq!(doc["schema_version"], 1);
    assert!(doc["detected_state"]["saved_profiles"].is_array());
    assert!(
        doc["recommended_next"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    assert_eq!(doc["workflows"].as_array().unwrap().len(), 6);
    assert_eq!(
        doc["agent_contract"]["discovery_command"],
        "agyctl quickstart --json"
    );

    // Topic filtering works via canonical name and aliases (`guide`, `import`).
    let qs_migrate = run(&["guide", "import", "--json"]);
    assert!(qs_migrate.status.success());
    let mig_doc: serde_json::Value = serde_json::from_slice(&qs_migrate.stdout).unwrap();
    assert_eq!(mig_doc["topic"], "migrate");
    assert_eq!(mig_doc["workflows"].as_array().unwrap().len(), 1);

    // `agyctl import` is a visible alias for `save`.
    let import_help = run(&["import", "--help"]);
    assert!(import_help.status.success());

    // `agyctl migrate` when disconnected prints actionable local-import + server-migration guidance.
    let mig_err = run(&["migrate"]);
    assert!(!mig_err.status.success());
    let mig_stderr = String::from_utf8_lossy(&mig_err.stderr);
    assert!(mig_stderr.contains("agyctl save"));
    assert!(mig_stderr.contains("agyctl connect --server"));
}
