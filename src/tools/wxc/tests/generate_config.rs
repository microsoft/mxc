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
        .arg("--generate-config")
        .arg(path)
        .arg("--proposal-only")
        .args(args)
        .output()
        .unwrap()
}

fn success(out: std::process::Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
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
    let proposal = success(run(&doc, &args));
    rows.reverse();
    capture(&doc, &rows, false);
    assert_eq!(success(run(&doc, &args)), proposal);
    let mut expected = policy.clone();
    expected["filesystem"]["readonlyPaths"] = json!([input.with_file_name("Prices.txt")]);
    assert_eq!(proposal["candidate"], expected);
    assert_eq!(fs::read_to_string(base).unwrap(), policy.to_string());
    let decisions = proposal["observations"].as_array().unwrap();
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
    let p = success(run(&doc, &args));
    assert_eq!(p["candidate"]["ui"]["disable"], false);
    assert_eq!(p["candidate"]["network"]["egress"]["default"], "deny");
    assert!(p["candidate"].get("filesystem").is_none());
    assert_eq!(
        p["candidate"]["process"]["commandLine"],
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
    let mut baseline = p["candidate"].clone();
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
fn live_generation_requires_explicit_audit_and_valid_inputs_before_capture() {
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
            "either a saved denials JSON path or --audit",
        ),
        (
            vec![
                "--generate-config",
                denied.to_str().unwrap(),
                "--audit",
                "--",
                "does-not-exist.exe",
            ],
            "but not both",
        ),
        (vec!["--generate-config", "--audit"], "provide a baseline"),
        (
            vec![
                "--generate-config",
                "--audit",
                "--config",
                base.to_str().unwrap(),
            ],
            "--audit cannot be combined",
        ),
        (
            vec!["--audit", "--", "does-not-exist.exe"],
            "No config provided",
        ),
        (
            vec![
                "--generate-config",
                "--audit",
                "--check",
                "missing-check.ps1",
                "--",
                "does-not-exist.exe",
            ],
            "cannot resolve --check",
        ),
        (
            vec![
                "--generate-config",
                "--audit",
                "--proposal-only",
                "--check",
                "check.ps1",
            ],
            "cannot be used with",
        ),
        (vec!["--check", "check.ps1"], "--generate-config"),
        (vec!["--proposal-only"], "--generate-config"),
        (vec!["--max-retries", "0"], "--generate-config"),
        (
            vec![
                "--generate-config",
                "--audit",
                "--proposal-only",
                "--max-retries",
                "2",
            ],
            "cannot be used with",
        ),
        (
            vec!["--generate-config", "--audit", "--max-retries=-1"],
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
    let p = success(run(&doc, &["--config", base.to_str().unwrap()]));
    let mut expected = policy;
    expected["filesystem"]["readwritePaths"] = json!([writable]);
    assert_eq!(p["candidate"], expected);
}
