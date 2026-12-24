// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(windows)]

use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn fixture() -> tempfile::TempDir {
    use mxc_sdk::mxc_common::filesystem_canonical::{canonicalize_path, PathCanonical};
    // TEMP commonly uses an 8.3 alias. The fixture should describe literal targets.
    let PathCanonical::Canonical(path) = canonicalize_path(std::env::temp_dir().to_str().unwrap())
    else {
        panic!("cannot resolve the fixture directory");
    };
    tempfile::tempdir_in(path).unwrap()
}

fn capture(path: &Path, rows: &[Value], truncated: bool) {
    let doc = json!({"denials": rows, "summary": {
        "exitCode": 0, "totalDenials": rows.len(), "deniedResourcesTruncated": truncated
    }});
    fs::write(path, doc.to_string()).unwrap();
}

fn row(resource: &str, kind: &str, access: &str, pid: u32) -> Value {
    json!({"resource":resource, "resourceType":kind, "accessType":access, "pid":pid,"filetime":"1"})
}

fn run(path: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wxc-exec"))
        .env("LOCALAPPDATA", path.parent().unwrap())
        .arg("--generate-config")
        .arg(path)
        .arg("--proposal-only")
        .args(args)
        .output()
        .unwrap()
}

fn read_proposal(out: std::process::Output) -> (Value, Value) {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["status"], "notRun");
    assert_eq!(summary.get("policyPath"), Some(&Value::Null));
    assert!(summary["message"].is_string());
    assert_eq!(summary.as_object().unwrap().len(), 4);
    let path = Path::new(summary["reportPath"].as_str().unwrap());
    assert!(path.is_absolute() && path.ends_with("report.json"));
    assert!(!path.with_file_name("policy.json").exists());
    let report: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert!(report.get("candidate").is_none());
    assert_eq!(report["verification"]["reason"], "proposalOnly");
    let proposed = path.with_file_name("proposal.json");
    assert_eq!(report["candidatePath"], json!(proposed));
    let candidate = serde_json::from_slice(&fs::read(proposed).unwrap()).unwrap();
    (report, candidate)
}

#[test]
fn generate_config_preserves_baseline_and_condenses_order_independently() {
    let tmp = fixture();
    let input = tmp.path().join("prices.txt");
    let output = tmp.path().join("output");
    fs::write(&input, b"40\n5").unwrap();
    fs::create_dir(&output).unwrap();
    let policy = json!({"version":"1.0.0","containment":"processcontainer",
        "process":{"commandLine":"does-not-exist.exe"},"filesystem":{"readwritePaths":[output]}});
    let base = tmp.path().join("baseline.json");
    fs::write(&base, policy.to_string()).unwrap();
    let system = mxc_sdk::mxc_common::system_dir::system_directory().join("IMM32.DLL");
    let mut rows = vec![
        row(input.to_str().unwrap(), "file", "read", 8),
        row(system.to_str().unwrap(), "file", "write", 2),
        row(r"\REGISTRY\USER\test\display", "other", "read", 8),
        row(
            &input.to_str().unwrap().replace("prices.txt", "Prices.txt"),
            "file",
            "read",
            4,
        ),
    ];
    let doc = tmp.path().join("denials.json");
    let args = ["--config", base.to_str().unwrap()];
    capture(&doc, &rows, false);
    let (report, candidate) = read_proposal(run(&doc, &args));
    rows.reverse();
    capture(&doc, &rows, false);
    let (second, second_candidate) = read_proposal(run(&doc, &args));
    assert_ne!(second["candidatePath"], report["candidatePath"]);
    assert_eq!(report["denialsPath"], json!(doc));
    assert_eq!(second["observations"], report["observations"]);
    assert_eq!(second_candidate, candidate);
    let mut expected = policy.clone();
    expected["filesystem"]["readonlyPaths"] = json!([input.with_file_name("Prices.txt")]);
    assert_eq!(candidate, expected);
    assert_eq!(fs::read_to_string(base).unwrap(), policy.to_string());
    let decisions = report["observations"].as_array().unwrap();
    assert_eq!(decisions.len(), 3);
    assert!(decisions
        .iter()
        .any(|d| d["decision"] == "proposedReadOnly" && d["pids"] == json!([4, 8])));
    assert!(decisions
        .iter()
        .any(|d| d["resourceType"] == "other" && d["decision"] == "needsReview"));
    assert!(decisions
        .iter()
        .any(|d| d["resource"] == json!(system) && d["decision"] == "needsReview"));
}

#[test]
fn generate_config_never_falls_back_from_invalid_input_or_runs_a_command() {
    let tmp = fixture();
    let doc = tmp.path().join("denials.json");
    capture(&doc, &[], false);
    let args = ["--", "does-not-exist.exe", "two words"];
    let (_, mut baseline) = read_proposal(run(&doc, &args));
    assert_eq!(baseline["ui"]["disable"], false);
    assert_eq!(baseline["network"]["egress"]["default"], "deny");
    assert!(baseline.get("filesystem").is_none());
    assert_eq!(
        baseline["process"]["commandLine"],
        r#"does-not-exist.exe "two words""#
    );
    assert!(!run(&doc, &[]).status.success());
    assert!(!run(&doc, &["--config", doc.to_str().unwrap()])
        .status
        .success());
    assert!(!run(&doc, &["--audit", "--", "does-not-exist.exe"])
        .status
        .success());
    let base = tmp.path().join("baseline.json");
    fs::write(&base, baseline.to_string()).unwrap();
    for args in [
        vec!["--config", base.to_str().unwrap(), "--", "other.exe"],
        vec!["--probe", "--", "other.exe"],
    ] {
        let rejected = run(&doc, &args);
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
    }
    baseline["processContainer"] = json!({"captureDenials":{"mode":"allow"}});
    fs::write(&base, baseline.to_string()).unwrap();
    let rejected = run(&doc, &["--config", base.to_str().unwrap()]);
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    capture(&doc, &[], true);
    let rejected = run(&doc, &args);
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
}

#[test]
fn generation_does_not_advertise_unsaved_results() {
    let tmp = fixture();
    let doc = tmp.path().join("denials.json");
    capture(&doc, &[], false);
    fs::write(tmp.path().join("Microsoft"), b"not a directory").unwrap();
    let out = run(&doc, &["--", "unused.exe"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot create"));
}

#[test]
fn live_generation_requires_a_test_and_terminal_confirmation_before_capture() {
    let tmp = fixture();
    let base = tmp.path().join("baseline.json");
    let denied = tmp.path().join("denials.json");
    capture(&denied, &[], false);
    fs::write(
        &base,
        json!({"version":"1.0.0","process":{"commandLine":"does-not-exist.exe"},
                   "processContainer":{"captureDenials":{"mode":"block"}}})
        .to_string(),
    )
    .unwrap();
    for (args, reason) in [
        (
            vec!["--generate-config", "--", "does-not-exist.exe"],
            "requires confirmation in an interactive terminal",
        ),
        (
            vec!["--generate-config", "--", r".\Test.ps1"],
            "use -- powershell.exe",
        ),
        (
            vec!["--generate-config"],
            "requires a runnable test command after --",
        ),
        (
            vec!["--generate-config", "--config", base.to_str().unwrap()],
            "requires a runnable test command after --",
        ),
        (
            vec!["--generate-config", "--audit", "--", "does-not-exist.exe"],
            "cannot be used with",
        ),
        (
            vec![
                "--generate-config",
                denied.to_str().unwrap(),
                "--audit",
                "--",
                "does-not-exist.exe",
            ],
            "cannot be used with",
        ),
        (
            vec![
                "--generate-config",
                "--config",
                base.to_str().unwrap(),
                "--",
                "does-not-exist.exe",
            ],
            "live generation manages captureDenials",
        ),
        (
            vec!["--audit", "--", "does-not-exist.exe"],
            "No config provided",
        ),
        (
            vec![
                "--generate-config",
                "--check",
                "missing-check.ps1",
                "--",
                "does-not-exist.exe",
            ],
            "--check require saved denials",
        ),
        (
            vec![
                "--generate-config",
                "--proposal-only",
                "--",
                "does-not-exist.exe",
            ],
            "--proposal-only and --check require saved denials",
        ),
        (vec!["--check", "check.ps1"], "--generate-config"),
        (vec!["--proposal-only"], "--generate-config"),
        (vec!["--max-retries", "0"], "--generate-config"),
        (vec!["--max-minimize-runs", "1"], "--generate-config"),
        (
            vec![
                "--generate-config",
                "--proposal-only",
                "--max-minimize-runs",
                "0",
            ],
            "cannot be used with",
        ),
        (
            vec!["--generate-config", "--max-minimize-runs=-1"],
            "invalid value",
        ),
        (
            vec!["--generate-config", "--proposal-only", "--max-retries", "2"],
            "cannot be used with",
        ),
        (
            vec!["--generate-config", "--max-retries=-1"],
            "invalid value",
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_wxc-exec"))
            .args(args)
            .env("LOCALAPPDATA", tmp.path())
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(reason), "{err}");
        assert!(!tmp.path().join(r"Microsoft\MXC\PLM").exists());
    }
}

#[test]
fn generate_config_keeps_restrictions_and_does_not_infer_parent_write() {
    let tmp = fixture();
    let denied = tmp.path().join("denied");
    fs::create_dir(&denied).unwrap();
    let locked = denied.join("locked.txt");
    let readonly = tmp.path().join("ro.txt");
    let writable = tmp.path().join("rw.txt");
    let dir_lookup = tmp.path().join("looks-like-a-directory");
    for path in [&locked, &readonly, &writable, &dir_lookup] {
        fs::write(path, b"data").unwrap();
    }
    let alias = tmp.path().join("another-name.txt");
    fs::hard_link(&locked, &alias).unwrap();
    let base = tmp.path().join("baseline.json");
    let policy = json!({"version":"1.0.0","process":{"commandLine":"unused"},"ui":{"disable":true},
        "filesystem":{"readonlyPaths":[readonly],"deniedPaths":[denied]}});
    fs::write(&base, policy.to_string()).unwrap();
    let doc = tmp.path().join("denials.json");
    let mut rows = [
        locked,
        readonly,
        writable.clone(),
        tmp.path().join("new.txt"),
        alias,
    ]
    .map(|p| row(p.to_str().unwrap(), "file", "write", 1))
    .to_vec();
    rows.push(row(
        &format!("{}\\", dir_lookup.display()),
        "file",
        "write",
        1,
    ));
    capture(&doc, &rows, false);
    let (_, candidate) = read_proposal(run(&doc, &["--config", base.to_str().unwrap()]));
    let mut expected = policy;
    expected["filesystem"]["readwritePaths"] = json!([writable]);
    assert_eq!(candidate, expected);
}

#[test]
fn directory_proposals_respect_existing_grants_denies_and_lookup_kind() {
    let tmp = fixture();
    let listed = tmp.path().join("listed");
    let readable = tmp.path().join("readable");
    let denied = tmp.path().join("denied");
    let write_only = tmp.path().join("write-only");
    for path in [&listed, &readable, &denied, &write_only] {
        fs::create_dir(path).unwrap();
    }
    let file = tmp.path().join("regular-file");
    fs::write(&file, b"data").unwrap();
    let listed_child = listed.join("listed-only.txt");
    fs::write(&listed_child, b"data").unwrap();
    let base = tmp.path().join("baseline.json");
    let policy = json!({
        "version":"1.0.0","process":{"commandLine":"unused.exe"},
        "filesystem":{"readonlyPaths":[readable],"deniedPaths":[denied]},
        "processContainer":{"filesystem":{"enumeratePaths":[listed]}}
    });
    fs::write(&base, policy.to_string()).unwrap();
    let doc = tmp.path().join("denials.json");
    let mut rows = [&listed, &readable, &denied, tmp.path(), &file]
        .map(|p| row(&format!("{}\\", p.display()), "file", "read", 1))
        .to_vec();
    rows.push(row(write_only.to_str().unwrap(), "file", "write", 1));
    rows.push(row(listed_child.to_str().unwrap(), "file", "read", 1));
    capture(&doc, &rows, false);
    let (report, candidate) = read_proposal(run(&doc, &["--config", base.to_str().unwrap()]));
    assert_eq!(candidate, policy);
    for path in [listed, readable] {
        assert!(report["observations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["resource"] == json!(path) && o["decision"] == "alreadyCovered"));
    }
}
