// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;

const AUTH_QUERIES: &[&str] = &[
    "ticket=synthetic-secret",
    "api_key=synthetic-secret",
    "accessToken=synthetic-secret",
    "ACCESS%5FTOKEN=synthetic-secret",
    "clientSecret=synthetic-secret",
    "x-api-key=synthetic-secret",
    "password=synthetic-secret",
    "PASS%57ORD=synthetic-secret",
    "client_password=synthetic-secret",
    "CLIENT%2DPASSWORD=synthetic-secret",
    "secret=synthetic-secret",
    "SE%43RET=synthetic-secret",
    "auth_token=synthetic-secret",
    "AUTH%2DTOKEN=synthetic-secret",
    "session_token=synthetic-secret",
    "SESSION%5FTOKEN=synthetic-secret",
];

pub(super) fn fresh_sdk_process() {
    let _lock = ENV.lock().unwrap();
    let env = Environment::new();
    let fixture = Fixture::new();
    fixture.configure(&env);
    let helper = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples")
        .join(format!(
            "w365_lifecycle_fixture{}",
            std::env::consts::EXE_SUFFIX
        ));
    assert!(helper.is_file(), "build the test-support lifecycle helper");
    let run = |phase: &str, value: Value| {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        write!(file, "{value}").unwrap();
        let mut command = std::process::Command::new(&helper);
        command
            .arg(phase)
            .arg(file.path())
            .stdin(std::process::Stdio::null());
        if phase != "provision" {
            for name in [
                "W365A_GRAPH_TOKEN",
                "W365A_CONTROLPLANE_URL",
                "W365A_DP_SUFFIX",
                "W365A_POOL_ID",
            ] {
                command.env_remove(name);
            }
        }
        command.output().unwrap()
    };
    std::fs::remove_file(env.record(A)).unwrap();
    fixture.reply(
        200,
        &json!({"sessionId":A,"status":"Succeeded",
            "computerUrl":format!("https://localhost/prefix/computers/{A}?route=blue%2Fgreen&api-version=1.1")}).to_string(),
    );
    let output = run("provision", provision());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    fixture.reply(200, r#"{"status":"Ready"}"#);
    assert!(run("start", request("start", A)).status.success());
    assert!(fixture.request(fixture.count() - 1).starts_with(&format!(
        "GET /prefix/computers/{A}/status?route=blue%2Fgreen&api-version=1.1 "
    )));
    execution::fresh_sdk_exec(&env, || run("exec", request("exec", A)));
    fixture.configure(&env);
    fixture.reply(202, "");
    assert!(run("stop", request("stop", A)).status.success());
    assert!(env.record(A).exists());
    fixture.reply(404, "");
    assert!(run("deprovision", request("deprovision", A))
        .status
        .success());
    assert!(!env.record(A).exists());
    let before = fixture.count();
    assert!(!run("start", request("start", A)).status.success());
    assert_eq!(fixture.count(), before);
    for status in [408, 500] {
        fixture.reply(status, &json!({"sessionId":A}).to_string());
        let output = run("provision", provision());
        assert!(!output.status.success());
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            value["error"]["details"]["sandboxId"],
            format!("w365:{POOL}:{A}")
        );
        let record: Value = serde_json::from_slice(&std::fs::read(env.record(A)).unwrap()).unwrap();
        assert!(record["computerUrl"].is_null());
        let before = fixture.count();
        assert!(!run("start", request("start", A)).status.success());
        assert_eq!(fixture.count(), before);
        fixture.reply(204, "");
        assert!(run("deprovision", request("deprovision", A))
            .status
            .success());
        assert!(!env.record(A).exists());
    }
    user_data_directories(&helper, &fixture);
    namespace_initialization(&env, &helper, &fixture);
    namespace_open_race(&env, &helper, &fixture);
    namespace_checkout_race(&env, &helper, &fixture);
    #[cfg(unix)]
    {
        restrictive_umask(&helper, &fixture);
        concurrent_publication(&env, &helper, &fixture);
    }
}

fn namespace_initialization(env: &Environment, helper: &std::path::Path, fixture: &Fixture) {
    let state = tempfile::tempdir().unwrap();
    env.set("MXC_W365_TEST_STATE_ROOT", state.path().to_str().unwrap());
    let mut request_file = tempfile::NamedTempFile::new().unwrap();
    write!(request_file, "{}", provision()).unwrap();
    let gate = state.path().join("namespace-create.gate");
    std::fs::write(&gate, []).unwrap();
    fixture.reply(
        200,
        &json!({"sessionId":A,"status":"Succeeded","computerUrl":computer_url(A)}).to_string(),
    );
    let before = fixture.count();
    let graphs = fixture.graph_requests.lock().unwrap().len();
    let child = std::process::Command::new(helper)
        .arg("provision")
        .arg(request_file.path())
        .env("MXC_W365_TEST_STATE_NAMESPACE_CREATE_GATE", &gate)
        .env("MXC_W365_TEST_UMASK", "0400")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !gate.with_extension("ready").try_exists().unwrap() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let ready = gate.with_extension("ready").is_file();
    let lock = state.path().join("Microsoft/MXC/w365/namespace.lock");
    let competing = if ready {
        #[cfg(target_os = "macos")]
        macos_chmod(&lock, &["+a", "everyone allow read,write,append"]);
        #[cfg(windows)]
        let original_permissions = lock.metadata().unwrap().permissions();
        #[cfg(windows)]
        {
            let mut permissions = original_permissions.clone();
            permissions.set_readonly(true);
            std::fs::set_permissions(&lock, permissions).unwrap();
        }
        let result = invoke(&provision(), true);
        #[cfg(windows)]
        std::fs::set_permissions(&lock, original_permissions).unwrap();
        Some((
            result,
            fixture.count(),
            fixture.graph_requests.lock().unwrap().len(),
        ))
    } else {
        None
    };
    std::fs::remove_file(&gate).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        ready,
        "creator must pause before final namespace permissions"
    );
    let (result, count, graph_count) = competing.unwrap();
    assert!(
        result.is_err(),
        "an incompletely initialized lock must fail preflight"
    );
    assert_eq!(
        count, before,
        "neither caller may allocate before initialization"
    );
    assert_eq!(
        graph_count, graphs,
        "neither caller may discover before initialization"
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(fixture.count(), before + 1);
    assert!(lock.is_file());
    #[cfg(target_os = "macos")]
    assert!(
        !macos_has_acl(&lock),
        "new locks must lose inherited grants"
    );
    fixture.reply(204, "");
    invoke(&request("deprovision", A), true).unwrap();
    assert!(!state.path().join("Microsoft/MXC/w365").join(POOL).exists());
    env.set("MXC_W365_TEST_STATE_ROOT", env.1.path().to_str().unwrap());
}

fn namespace_checkout_race(env: &Environment, helper: &std::path::Path, fixture: &Fixture) {
    let retirement = Fixture::new();
    for recovery in [false, true] {
        env.seed(B);
        let mut request_file = tempfile::NamedTempFile::new().unwrap();
        write!(request_file, "{}", request("deprovision", B)).unwrap();
        let gate = env.1.path().join("retirement.gate");
        std::fs::write(&gate, []).unwrap();
        let body = if recovery {
            json!({"sessionId":A,"status":"Created"})
        } else {
            json!({"sessionId":A,"status":"Succeeded","computerUrl":computer_url(A)})
        };
        // A close-delimited response cannot complete until the fixture releases EOF.
        let held = fixture.hold_reply(&format!(
            "HTTP/1.1 200 Fixture\r\nConnection: close\r\n\r\n{body}"
        ));
        let result = std::thread::scope(|scope| {
            let provision = scope.spawn(|| invoke(&provision(), true));
            let checked_out = held.ready.recv_timeout(Duration::from_secs(10));
            retirement.reply(204, "");
            let child = std::process::Command::new(helper)
                .arg("deprovision")
                .arg(request_file.path())
                .env("MXC_W365_TEST_STATE_RETIRE_GATE", &gate)
                .env("MXC_W365_TEST_PORT", retirement.port.to_string())
                .env("MXC_W365_TEST_CA", retirement.ca.path())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !gate.with_extension("ready").try_exists().unwrap() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let ready = gate.with_extension("ready").is_file();
            drop(held);
            std::thread::sleep(Duration::from_millis(100));
            std::fs::remove_file(&gate).unwrap();
            let result = provision.join().unwrap();
            let output = child.wait_with_output().unwrap();
            checked_out.expect("checkout must follow preflight before retirement begins");
            assert!(
                ready,
                "retirement must hold the namespace before checkout finishes"
            );
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            result
        });
        if recovery {
            assert_eq!(
                result.unwrap_err().details.unwrap()["code"],
                "provision_failed"
            );
        } else {
            result.unwrap();
        }
        let record: Value = serde_json::from_slice(&std::fs::read(env.record(A)).unwrap()).unwrap();
        assert_eq!(record["computerUrl"].is_null(), recovery);
        fixture.reply(204, "");
        invoke(&request("deprovision", A), true).unwrap();
        assert!(!env.record(A).exists());
        std::fs::remove_file(gate.with_extension("ready")).unwrap();
    }
}

fn namespace_open_race(env: &Environment, helper: &std::path::Path, fixture: &Fixture) {
    env.seed(A);
    let source = request("start", A).to_string();
    mxc_sdk::v1::dev::validate_start_json(
        &source,
        mxc_sdk::v1::dev::JsonOptions { experimental: true },
    )
    .unwrap();
    let mut request_file = tempfile::NamedTempFile::new().unwrap();
    write!(request_file, "{source}").unwrap();
    let gate = env.1.path().join("session-open.gate");
    std::fs::write(&gate, []).unwrap();
    let child = std::process::Command::new(helper)
        .arg("start")
        .arg(request_file.path())
        .env("MXC_W365_TEST_STATE_OPEN_GATE", &gate)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !gate.with_extension("ready").try_exists().unwrap() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let ready = gate.with_extension("ready").is_file();
    let retired = if ready {
        fixture.reply(204, "");
        Some(invoke(&request("deprovision", A), true))
    } else {
        None
    };
    // Let the paused opener acquire the original record lock before retrying retirement.
    fixture.reply(200, r#"{"status":"Ready"}"#);
    std::fs::remove_file(&gate).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        ready,
        "child must pause between opening its directory and locking"
    );
    let details = retired.unwrap().unwrap_err().details.unwrap();
    assert_eq!(details["remoteReleaseSucceeded"], true);
    assert_eq!(details["code"], "routing_state_delete");
    assert!(
        env.record(A).exists(),
        "retirement cannot replace a lock while an opener holds the namespace"
    );
    assert!(env.record(A).with_file_name("connection.lock").is_file());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    fixture.reply(404, "");
    invoke(&request("deprovision", A), true).unwrap();
    assert!(!env.record(A).parent().unwrap().exists());
    assert!(
        env.record(B).exists(),
        "other sessions retain independent routing"
    );
}

#[cfg(unix)]
fn concurrent_publication(env: &Environment, helper: &std::path::Path, fixture: &Fixture) {
    use std::os::unix::fs::PermissionsExt;

    let other = Fixture::new();
    let mut request_file = tempfile::NamedTempFile::new().unwrap();
    write!(request_file, "{}", provision()).unwrap();
    for cp_only in [false, true] {
        let state = tempfile::tempdir().unwrap();
        let root = state.path().join("Microsoft/MXC/w365");
        let gate = state.path().join("directory-create.gate");
        let first = fixture.hold_reply(&format!(
            "HTTP/1.1 200 Fixture\r\nConnection: close\r\n\r\n{}",
            json!({"sessionId":A,"status":"Succeeded","computerUrl":computer_url(A)})
        ));
        let second = other.hold_reply(&format!(
            "HTTP/1.1 {} Fixture\r\nConnection: close\r\n\r\n{}",
            if cp_only { 500 } else { 200 },
            if cp_only {
                json!({"sessionId":B})
            } else {
                json!({"sessionId":B,"status":"Succeeded","computerUrl":computer_url(B)})
            }
        ));
        let spawn = |server: &Fixture| {
            let mut command = std::process::Command::new(helper);
            command
                .arg("provision")
                .arg(request_file.path())
                .env("MXC_W365_TEST_STATE_ROOT", state.path())
                .env("MXC_W365_TEST_UMASK", "0400")
                .env("MXC_W365_TEST_PORT", server.port.to_string())
                .env("MXC_W365_TEST_CA", server.ca.path())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped());
            command
        };
        let first_child = spawn(fixture)
            .env("MXC_W365_TEST_STATE_DIRECTORY_CREATE_GATE", &gate)
            .spawn()
            .unwrap();
        first
            .ready
            .recv_timeout(Duration::from_secs(10))
            .expect("first checkout must finish preflight");
        let second_child = spawn(&other).spawn().unwrap();
        second
            .ready
            .recv_timeout(Duration::from_secs(10))
            .expect("second checkout must finish preflight before publication begins");
        std::fs::write(&gate, []).unwrap();
        drop(first);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !gate.with_extension("ready").try_exists().unwrap() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let ready = gate.with_extension("ready").is_file();
        let mode = root
            .join(POOL)
            .metadata()
            .map(|metadata| metadata.permissions().mode() & 0o777);
        drop(second);
        let (completed_early, first_output, second_output) = std::thread::scope(|scope| {
            let (completed, result) = mpsc::channel();
            scope.spawn(move || {
                completed
                    .send(second_child.wait_with_output().unwrap())
                    .unwrap()
            });
            let early = result.recv_timeout(Duration::from_millis(500));
            let completed_early = early.is_ok();
            std::fs::remove_file(&gate).unwrap();
            let first_output = first_child.wait_with_output().unwrap();
            let second_output = early.unwrap_or_else(|_| {
                result
                    .recv_timeout(Duration::from_secs(10))
                    .expect("second publication must resume after initialization")
            });
            (completed_early, first_output, second_output)
        });
        assert!(
            ready,
            "first publisher must pause before restoring owner read access"
        );
        assert_eq!(mode.unwrap(), 0o300);
        assert!(
            !completed_early,
            "a concurrent publisher must wait for initialization: {}",
            String::from_utf8_lossy(&second_output.stdout)
        );
        assert!(
            first_output.status.success(),
            "{}",
            String::from_utf8_lossy(&first_output.stdout)
        );
        assert_eq!(
            second_output.status.success(),
            !cp_only,
            "{}",
            String::from_utf8_lossy(&second_output.stdout)
        );
        for id in [A, B] {
            let record: Value = serde_json::from_slice(
                &std::fs::read(root.join(POOL).join(id).join("connection.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(record["sessionId"], id);
            assert_eq!(record["computerUrl"].is_null(), cp_only && id == B);
        }
        env.set("MXC_W365_TEST_STATE_ROOT", state.path().to_str().unwrap());
        for id in [A, B] {
            fixture.reply(204, "");
            invoke(&request("deprovision", id), true).unwrap();
        }
        assert!(!root.join(POOL).exists());
        env.set("MXC_W365_TEST_STATE_ROOT", env.1.path().to_str().unwrap());
    }
}

#[cfg(unix)]
fn restrictive_umask(helper: &std::path::Path, fixture: &Fixture) {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let state = tempfile::tempdir().unwrap();
    let root = state.path().join("Microsoft/MXC/w365");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)
        .unwrap();
    let run = |phase: &str| {
        let value = if phase == "provision" {
            provision()
        } else {
            request(phase, A)
        };
        let mut file = tempfile::NamedTempFile::new().unwrap();
        write!(file, "{value}").unwrap();
        std::process::Command::new(helper)
            .arg(phase)
            .arg(file.path())
            .env("MXC_W365_TEST_STATE_ROOT", state.path())
            .env("MXC_W365_TEST_UMASK", "0400")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    };
    for cp_only in [false, true] {
        fixture.reply(
            if cp_only { 500 } else { 200 },
            &if cp_only {
                json!({"sessionId":A})
            } else {
                json!({"sessionId":A,"status":"Succeeded","computerUrl":computer_url(A)})
            }
            .to_string(),
        );
        let output = run("provision");
        assert_eq!(
            output.status.success(),
            !cp_only,
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let session = root.join(POOL).join(A);
        for directory in [root.join(POOL), session.clone()] {
            assert_eq!(
                directory.metadata().unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        for file in [
            session.join("connection.json"),
            session.join("connection.lock"),
            root.join("namespace.lock"),
        ] {
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        let record: Value =
            serde_json::from_slice(&std::fs::read(session.join("connection.json")).unwrap())
                .unwrap();
        assert_eq!(record["computerUrl"].is_null(), cp_only);
        if cp_only {
            let value: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                value["error"]["details"]["sandboxId"],
                format!("w365:{POOL}:{A}")
            );
            let before = fixture.count();
            assert!(!run("start").status.success());
            assert_eq!(fixture.count(), before);
        } else {
            fixture.reply(200, r#"{"status":"Ready"}"#);
            assert!(
                run("start").status.success(),
                "future reads must retain owner access"
            );
            fixture.reply(202, "");
            assert!(run("stop").status.success());
            assert!(session.join("connection.json").is_file());
        }
        fixture.reply(204, "");
        let released = run("deprovision");
        assert!(
            released.status.success(),
            "{}",
            String::from_utf8_lossy(&released.stdout)
        );
        assert!(
            !root.join(POOL).exists(),
            "release reclaims session and empty pool"
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    }
}

fn directory_link(target: &std::path::Path, link: &std::path::Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd.exe")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "junction creation failed ({}): stdout={}, stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn user_data_directories(helper: &std::path::Path, fixture: &Fixture) {
    let temporary = tempfile::tempdir().unwrap();
    let home = temporary.path().join("home");
    let home_link = temporary.path().join("home-link");
    std::fs::create_dir(&home).unwrap();
    directory_link(&home, &home_link);
    #[cfg(unix)]
    let restricted = {
        use std::os::unix::fs::PermissionsExt;
        let ancestor = temporary.path().join("search-only");
        std::fs::create_dir_all(ancestor.join("home")).unwrap();
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o300)).unwrap();
        ancestor
    };
    #[cfg(unix)]
    let private_home_parent = {
        use std::os::unix::fs::PermissionsExt;
        let ancestor = temporary.path().join("search-only-private-home");
        let home = ancestor.join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Model the effective access of a user below a root-owned 0711 /home.
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o100)).unwrap();
        ancestor
    };
    #[cfg(target_os = "linux")]
    let scenarios = {
        let data = temporary.path().join("data");
        let data_link = temporary.path().join("data-link");
        std::fs::create_dir(&data).unwrap();
        directory_link(&data, &data_link);
        vec![
            (home.clone(), Some("".into()), home.join(".local/share")),
            (
                home.clone(),
                Some("relative".into()),
                home.join(".local/share"),
            ),
            (home_link, None, home.join(".local/share")),
            (
                home,
                Some(data_link.join("missing/data")),
                data.join("missing/data"),
            ),
            (
                restricted.join("home"),
                None,
                restricted.join("home/.local/share"),
            ),
            (
                private_home_parent.join("home"),
                None,
                private_home_parent.join("home/.local/share"),
            ),
        ]
    };
    #[cfg(target_os = "macos")]
    let scenarios = vec![
        (
            home_link,
            None::<std::path::PathBuf>,
            home.join("Library/Application Support"),
        ),
        (
            restricted.join("home"),
            None,
            restricted.join("home/Library/Application Support"),
        ),
        (
            private_home_parent.join("home"),
            None,
            private_home_parent.join("home/Library/Application Support"),
        ),
    ];
    #[cfg(windows)]
    let restricted = {
        let ancestor = temporary.path().join("traverse-only");
        std::fs::create_dir_all(ancestor.join("home")).unwrap();
        let output = std::process::Command::new("icacls")
            .arg(&ancestor)
            .args(["/deny", "*S-1-1-0:(RD)"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            std::fs::read_dir(&ancestor).is_err(),
            "fixture must deny enumeration"
        );
        ancestor
    };
    #[cfg(windows)]
    let scenarios = vec![
        (home_link.clone(), None::<std::path::PathBuf>, home.clone()),
        (
            home_link.join("missing").join("data"),
            None,
            home.join("missing").join("data"),
        ),
        (
            temporary.path().join("new-local-app-data"),
            None,
            temporary.path().join("new-local-app-data"),
        ),
        (restricted.join("home"), None, restricted.join("home")),
    ];
    for (home, xdg, base) in scenarios {
        let run = |phase: &str| {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            let value = if phase == "provision" {
                provision()
            } else {
                request(phase, A)
            };
            write!(file, "{value}").unwrap();
            let mut command = std::process::Command::new(helper);
            command
                .args([phase])
                .arg(file.path())
                .arg("--user-data-fixture")
                .env_remove("MXC_W365_TEST_STATE_ROOT")
                .env("HOME", &home)
                .stdin(std::process::Stdio::null());
            #[cfg(windows)]
            command.env("LOCALAPPDATA", &home);
            match &xdg {
                Some(path) => command.env("XDG_DATA_HOME", path),
                None => command.env_remove("XDG_DATA_HOME"),
            };
            command.output().unwrap()
        };
        let root = base.join("Microsoft").join("MXC").join("w365");
        let entries = root.exists().then(|| store_entries(&root));
        let before = fixture.count();
        for phase in ["start", "deprovision"] {
            assert!(!run(phase).status.success());
        }
        assert_eq!(fixture.count(), before);
        assert_eq!(
            root.exists().then(|| store_entries(&root)),
            entries,
            "unknown IDs must not create even a missing store"
        );
        fixture.reply(
            200,
            &json!({"sessionId":A,"status":"Succeeded","computerUrl":computer_url(A)}).to_string(),
        );
        let output = run("provision");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let record = root.join(POOL).join(A).join("connection.json");
        assert!(record.is_file(), "production data-directory selection");
        fixture.reply(200, r#"{"status":"Ready"}"#);
        assert!(run("start").status.success());

        let saved = root.with_extension("saved");
        std::fs::rename(&root, &saved).unwrap();
        directory_link(&saved, &root);
        let before = fixture.count();
        assert!(!run("start").status.success());
        assert_eq!(
            fixture.count(),
            before,
            "private-store links must not route"
        );
        #[cfg(unix)]
        std::fs::remove_file(&root).unwrap();
        #[cfg(windows)]
        std::fs::remove_dir(&root).unwrap();
        std::fs::rename(&saved, &root).unwrap();

        fixture.reply(204, "");
        assert!(run("deprovision").status.success());
        assert!(!record.exists());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&restricted, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&private_home_parent, std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }
    #[cfg(windows)]
    {
        let output = std::process::Command::new("icacls")
            .arg(&restricted)
            .args(["/remove:d", "*S-1-1-0"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
}

fn delayed(status: u16, body: Value, milliseconds: u64) -> FixtureReply {
    let body = body.to_string();
    FixtureReply::Delayed(
        format!(
            "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
        Duration::from_millis(milliseconds),
    )
}

#[test]
fn selection_deadline_fixture() {
    let _lock = ENV.lock().unwrap();
    for body in [
        json!([{"sessionId": A}]),
        json!([]),
        json!("rejected"),
        json!(17),
        json!(false),
        json!(null),
    ] {
        let env = Environment::new();
        let fixture = Fixture::new();
        fixture.configure(&env);
        std::fs::remove_file(env.record(A)).unwrap();
        let mut automatic = provision();
        automatic["w365Agents"]["provision"]
            .as_object_mut()
            .unwrap()
            .remove("poolId");
        fixture.graph_reply(200, json!({"value":[{"id":POOL},{"id":B}]}));
        fixture.reply(403, &body.to_string());
        let details = invoke(&automatic, true).unwrap_err().details.unwrap();
        assert_eq!(details["httpStatus"], 403);
        assert_eq!(details["possiblySucceeded"], true, "{body}");
        assert_eq!(details["responseError"], "invalid_response_shape");
        assert!(details.get("sandboxId").is_none());
        assert!(!env.record(A).exists());
        assert_eq!(
            fixture.count(),
            1,
            "non-object responses must stop allocation"
        );
        assert_eq!(fixture.graph_requests.lock().unwrap().len(), 2);
    }
    for status in [403, 429] {
        let env = Environment::new();
        let fixture = Fixture::new();
        fixture.configure(&env);
        std::fs::remove_file(env.record(A)).unwrap();
        let mut automatic = provision();
        automatic["w365Agents"]["provision"]
            .as_object_mut()
            .unwrap()
            .remove("poolId");
        fixture.graph_reply(200, json!({"value":[{"id":POOL},{"id":B}]}));
        let body = json!({"sessionId":A}).to_string();
        fixture.replies.lock().unwrap().push_back(FixtureReply::Complete(format!(
            "HTTP/1.1 {status} Fixture\r\nRetry-After: 17\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        )));
        let details = invoke(&automatic, true).unwrap_err().details.unwrap();
        assert_eq!(details["httpStatus"], status);
        assert_eq!(details["possiblySucceeded"], true);
        assert_eq!(details["sandboxId"], format!("w365:{POOL}:{A}"));
        assert!(details.get("responseError").is_none());
        if status == 429 {
            assert_eq!(details["retryAfter"], "17");
        }
        assert_eq!(
            fixture.count(),
            1,
            "returned identities must stop allocation"
        );
        assert_eq!(fixture.graph_requests.lock().unwrap().len(), 2);
        let record: Value = serde_json::from_slice(&std::fs::read(env.record(A)).unwrap()).unwrap();
        assert!(record["computerUrl"].is_null());
        fixture.reply(204, "");
        invoke(&request("deprovision", A), true).unwrap();
        assert!(!env.record(A).exists());
    }
    for session in [
        json!("invalid"),
        json!(null),
        json!(17),
        json!(format!("{{{A}}}")),
    ] {
        let env = Environment::new();
        let fixture = Fixture::new();
        fixture.configure(&env);
        let mut automatic = provision();
        automatic["w365Agents"]["provision"]
            .as_object_mut()
            .unwrap()
            .remove("poolId");
        fixture.graph_reply(200, json!({"value":[{"id":POOL},{"id":B}]}));
        fixture.reply(403, &json!({"sessionId":session}).to_string());
        let details = invoke(&automatic, true).unwrap_err().details.unwrap();
        assert_eq!(details["httpStatus"], 403);
        assert_eq!(details["possiblySucceeded"], true);
        assert_eq!(details["responseError"], "malformed_session_id");
        assert!(details.get("sandboxId").is_none());
        assert_eq!(
            fixture.count(),
            1,
            "malformed identities must stop allocation"
        );
        assert_eq!(fixture.graph_requests.lock().unwrap().len(), 2);
    }
    for (body, extra_length) in [
        (r#"{"sessionId":"#.to_owned(), 100),
        ("not-json".to_owned(), 0),
        ("   ".to_owned(), 0),
        ("\r\n\t".to_owned(), 0),
        ("x".repeat(1024 * 1024 + 1), 0),
    ] {
        let env = Environment::new();
        let fixture = Fixture::new();
        fixture.configure(&env);
        let mut automatic = provision();
        automatic["w365Agents"]["provision"]
            .as_object_mut()
            .unwrap()
            .remove("poolId");
        fixture.graph_reply(200, json!({"value":[{"id":POOL},{"id":B}]}));
        fixture
            .replies
            .lock()
            .unwrap()
            .push_back(FixtureReply::Delayed(
                format!(
                    "HTTP/1.1 403 Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len() + extra_length,
                ),
                Duration::ZERO,
            ));
        let error = invoke(&automatic, true).unwrap_err();
        let details = error.details.unwrap();
        assert_eq!(details["httpStatus"], 403);
        assert_eq!(details["possiblySucceeded"], true);
        assert!(details["responseError"].is_string());
        assert_eq!(fixture.count(), 1);
        assert_eq!(fixture.graph_requests.lock().unwrap().len(), 2);
    }
    for status in [403, 429] {
        for cleanup_id in [false, true] {
            let env = Environment::new();
            let fixture = Fixture::new();
            fixture.configure(&env);
            env.set("MXC_W365_TEST_TIMEOUT_MS", "10000");
            std::fs::remove_file(env.record(A)).unwrap();
            let mut automatic = provision();
            automatic["w365Agents"]["provision"]
                .as_object_mut()
                .unwrap()
                .remove("poolId");
            fixture.graph_reply(200, json!({"value":[{"id":POOL},{"id":B}]}));
            let body = if cleanup_id {
                json!({"sessionId":A}).to_string()
            } else {
                r#"{"sessionId":"#.to_owned()
            };
            let prefix = format!(
                "HTTP/1.1 {status} Fixture\r\nRetry-After: 17\r\nContent-Length: {}\r\n\r\n{body}",
                body.len() + 100,
            );
            let error = std::thread::scope(|scope| {
                let held = fixture.hold_reply(&prefix);
                let (completed, result) = mpsc::channel();
                let client = scope.spawn(move || {
                    completed.send(invoke(&automatic, true)).unwrap();
                });
                held.ready.recv_timeout(Duration::from_secs(15)).unwrap();
                let started = Instant::now();
                let outcome = result.recv_timeout(Duration::from_secs(5));
                drop(held);
                client.join().unwrap();
                assert!(started.elapsed() < Duration::from_secs(5));
                outcome
                    .expect("body budget must interrupt a stalled rejection")
                    .unwrap_err()
            });
            let details = error.details.unwrap();
            assert_eq!(details["httpStatus"], status);
            assert_eq!(details["possiblySucceeded"], true);
            assert_eq!(details["responseError"], "checkout_response");
            if status == 429 {
                assert_eq!(details["retryAfter"], "17");
                assert!(error.message.contains("retryAfter=17"));
            }
            assert_eq!(
                fixture.count(),
                1,
                "an unread body must never cause failover"
            );
            assert_eq!(fixture.graph_requests.lock().unwrap().len(), 2);
            assert_eq!(env.record(A).exists(), cleanup_id);
            if cleanup_id {
                assert_eq!(details["sandboxId"], format!("w365:{POOL}:{A}"));
                let record: Value =
                    serde_json::from_slice(&std::fs::read(env.record(A)).unwrap()).unwrap();
                assert!(record["computerUrl"].is_null());
                fixture.reply(204, "");
                invoke(&request("deprovision", A), true).unwrap();
            }
        }
    }
    // Each probe owns a store and listener; delayed replies cannot affect the next probe.
    {
        let env = Environment::new();
        let fixture = Fixture::new();
        fixture.configure(&env);
        let (listeners, port) = loopback_listeners().unwrap();
        env.set("MXC_W365_TEST_PORT", &port.to_string());
        env.set("MXC_W365_TEST_SELECTION_BUDGET_MS", "3000");
        env.set("MXC_W365_TEST_CONNECT_DELAY_MS", "2400");
        let (release, held) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if let Some(socket) = accept_loopback(&listeners).unwrap() {
                    let _ = held.recv();
                    drop(socket);
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        });
        let started = Instant::now();
        let result = invoke(&provision(), true);
        let elapsed = started.elapsed();
        drop(release);
        assert!(
            server.join().unwrap(),
            "TCP must connect to the stalled TLS peer"
        );
        assert_eq!(
            result.unwrap_err().details.unwrap()["code"],
            "graph_transport"
        );
        assert!(
            elapsed < Duration::from_millis(4200),
            "TLS must not restart the budget already consumed by TCP: {elapsed:?}"
        );
        assert_eq!(fixture.count(), 0);
    }
    {
        let env = Environment::new();
        let fixture = Fixture::new();
        fixture.configure(&env);
        std::env::remove_var("MXC_W365_TEST_TIMEOUT_MS");
        env.set("MXC_W365_TEST_SELECTION_BUDGET_MS", "1500");
        let mut automatic = provision();
        automatic["w365Agents"]["provision"]
            .as_object_mut()
            .unwrap()
            .remove("poolId");
        fixture.graph_reply(200, json!({"value":[{"id":POOL},{"id":B}]}));
        fixture.graph_reply(200, graph_pool(POOL, 1));
        std::thread::scope(|scope| {
            let held = fixture.hold_reply("");
            let (completed, result) = mpsc::channel();
            let client = scope.spawn(move || completed.send(invoke(&automatic, true)).unwrap());
            held.ready.recv_timeout(Duration::from_secs(10)).unwrap();
            let outcome = result.recv_timeout(Duration::from_secs(3));
            drop(held);
            client.join().unwrap();
            let details = outcome
                .expect("checkout must honor the remaining selection budget without a body timer")
                .unwrap_err()
                .details
                .unwrap();
            assert_eq!(details["code"], "checkout_transport");
            assert_eq!(details["possiblySucceeded"], true);
        });
        assert_eq!(
            fixture.count(),
            1,
            "deadline expiry must not replay checkout"
        );
        assert_eq!(fixture.graph_requests.lock().unwrap().len(), 2);
    }
    for candidate_loop in [false, true] {
        let env = Environment::new();
        let fixture = Fixture::new();
        fixture.configure(&env);
        env.set("MXC_W365_TEST_SELECTION_BUDGET_MS", "8000");
        let mut automatic = provision();
        automatic["w365Agents"]["provision"]
            .as_object_mut()
            .unwrap()
            .remove("poolId");
        if candidate_loop {
            fixture.graph_reply(200, json!({"value":[{"id":POOL},{"id":B}]}));
            fixture
                .graph_replies
                .lock()
                .unwrap()
                .push_back(delayed(200, graph_pool(POOL, 1), 500));
            fixture
                .replies
                .lock()
                .unwrap()
                .push_back(delayed(403, json!({}), 500));
            fixture
                .graph_replies
                .lock()
                .unwrap()
                .push_back(delayed(200, graph_pool(B, 1), 10000));
        } else {
            for page in 1..=3 {
                fixture.graph_replies.lock().unwrap().push_back(delayed(
                    200,
                    json!({"value":[], "@odata.nextLink":format!("https://graph.microsoft.com/beta/me/cloudPcPools?page={page}")}),
                    3500,
                ));
            }
        }
        let started = Instant::now();
        let error = invoke(&automatic, true).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(12),
            "per-request budgets must be capped by the shared deadline"
        );
        assert_eq!(fixture.count(), usize::from(candidate_loop), "{error:?}");
        if candidate_loop {
            assert_eq!(
                error.details.unwrap()["poolAttempts"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
        }
    }

    let env = Environment::new();
    let fixture = Fixture::new();
    fixture.configure(&env);
    env.set("MXC_W365_TEST_SELECTION_BUDGET_MS", "0");
    assert_eq!(
        invoke(&provision(), true).unwrap_err().details.unwrap()["code"],
        "selection_timeout"
    );
    assert!(fixture.graph_requests.lock().unwrap().is_empty());
    assert_eq!(fixture.count(), 0);

    env.set("MXC_W365_TEST_SELECTION_BUDGET_MS", "8000");
    std::fs::remove_file(env.record(A)).unwrap();
    let mut automatic = provision();
    automatic["w365Agents"]["provision"]
        .as_object_mut()
        .unwrap()
        .remove("poolId");
    fixture.graph_reply(200, json!({"value":[{"id":POOL},{"id":B}]}));
    fixture.reply(201, &json!({"sessionId":A,"status":"Created"}).to_string());
    let details = invoke(&automatic, true).unwrap_err().details.unwrap();
    assert_eq!(details["code"], "provision_failed");
    assert_eq!(details["possiblySucceeded"], true);
    assert_eq!(details["sandboxId"], format!("w365:{POOL}:{A}"));
    assert_eq!(
        fixture.count(),
        1,
        "unexpected checkout state must not be polled or try another pool"
    );
    assert_eq!(fixture.graph_requests.lock().unwrap().len(), 2);
    assert!(env.record(A).exists());
    std::env::remove_var("W365A_GRAPH_TOKEN");
    fixture.reply(204, "");
    invoke(&request("deprovision", A), true).unwrap();
    assert!(
        !env.record(A).exists(),
        "unexpected checkout state must preserve explicit cleanup"
    );
}

#[test]
fn routing_retirement_fixture() {
    let _lock = ENV.lock().unwrap();
    let env = Environment::new();
    let fixture = Fixture::new();
    fixture.configure(&env);
    namespace_preflight(&env, &fixture);
    {
        use mxc_sdk::v1::dev::{self, JsonOptions};
        let source = request("start", A).to_string();
        let options = JsonOptions { experimental: true };
        dev::validate_start_json(&source, options).unwrap();
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(env.record(A).with_file_name("connection.lock"))
            .unwrap();
        lock.try_lock_shared().unwrap();
        std::thread::scope(|scope| {
            let readers: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| dev::validate_start_json(&source, options)))
                .collect();
            for reader in readers {
                reader.join().unwrap().unwrap();
            }
        });
        assert_eq!(
            invoke(&request("deprovision", A), true)
                .unwrap_err()
                .details
                .unwrap()["code"],
            "routing_state_lock",
        );
        assert_eq!(fixture.count(), 0, "read locks must still exclude release");
    }
    #[cfg(unix)]
    pool_preflight(&env, &fixture);
    #[cfg(target_os = "macos")]
    macos_acl_preflight(&env, &fixture);
    let root = env
        .record(A)
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let entries = store_entries(&root);
    let before = fixture.count();
    for _ in 0..8 {
        let id = uuid::Uuid::new_v4().to_string();
        for pool in [POOL, id.as_str()] {
            let mut value = request("start", &id);
            value["sandboxId"] = json!(format!("w365:{pool}:{id}"));
            let error = mxc_sdk::v1::dev::validate_start_json(
                &value.to_string(),
                mxc_sdk::v1::dev::JsonOptions { experimental: true },
            )
            .unwrap_err();
            assert_eq!(
                error.into_mxc_error().details.unwrap()["code"],
                "routing_state_missing"
            );
            value["phase"] = json!("deprovision");
            assert_eq!(
                invoke(&value, true).unwrap_err().details.unwrap()["code"],
                "routing_state_missing"
            );
        }
    }
    assert_eq!(fixture.count(), before);
    assert_eq!(
        store_entries(&root),
        entries,
        "unknown IDs must not create entries"
    );
    for status in [200, 202, 204, 404] {
        env.seed(A);
        #[cfg(windows)]
        let sibling_pool = {
            use std::os::windows::fs::OpenOptionsExt;
            // A sibling release retains the same non-delete-sharing pool guard.
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(3)
                .custom_flags(windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(root.join(POOL))
                .unwrap()
        };
        fixture.reply(status, "");
        invoke(&request("stop", A), true).unwrap();
        assert!(env.record(A).exists());
        fixture.reply(status, "");
        invoke(&request("deprovision", A), true).unwrap();
        assert!(!env.record(A).exists());
        assert!(!env.record(A).parent().unwrap().exists());
        assert!(env.record(B).exists());
        let before = fixture.count();
        assert!(invoke(&request("start", A), true).is_err());
        assert!(invoke(&request("deprovision", A), true).is_err());
        assert_eq!(fixture.count(), before);
        #[cfg(windows)]
        drop(sibling_pool);
    }
    fixture.reply(204, "");
    invoke(&request("deprovision", B), true).unwrap();
    assert!(
        !root.join(POOL).exists(),
        "last retired session reclaims its pool"
    );
    assert_eq!(
        store_entries(&root),
        vec![std::path::PathBuf::from("namespace.lock")]
    );
    env.seed(A);
    env.set("MXC_W365_TEST_STATE_DELETE_FAIL", "1");
    fixture.reply(202, "");
    let error = invoke(&request("deprovision", A), true).unwrap_err();
    assert!(env.record(A).exists());
    let details = error.details.unwrap();
    assert_eq!(details["remoteReleaseSucceeded"], true);
    assert_eq!(details["sandboxId"], format!("w365:{POOL}:{A}"));
    std::env::remove_var("MXC_W365_TEST_STATE_DELETE_FAIL");
    for status in [401, 403, 408, 500] {
        fixture.reply(status, "");
        assert!(invoke(&request("deprovision", A), true).is_err());
        assert!(env.record(A).exists());
    }
    fixture.reply(404, "");
    invoke(&request("deprovision", A), true).unwrap();
    assert!(!env.record(A).exists());
    #[cfg(unix)]
    {
        env.seed(A);
        env.set("MXC_W365_TEST_STATE_SYNC_FAIL", "1");
        fixture.reply(204, "");
        let details = invoke(&request("deprovision", A), true)
            .unwrap_err()
            .details
            .unwrap();
        assert_eq!(details["code"], "routing_state_delete");
        assert_eq!(details["remoteReleaseSucceeded"], true);
        assert!(
            !env.record(A).exists(),
            "unlink completed before the sync failure"
        );
        let fresh = tempfile::tempdir().unwrap();
        env.set("MXC_W365_TEST_STATE_ROOT", fresh.path().to_str().unwrap());
        let before = fixture.count();
        let details = invoke(&provision(), true).unwrap_err().details.unwrap();
        assert_eq!(details["code"], "routing_state_io");
        assert!(fresh.path().join("Microsoft").is_dir());
        assert!(
            !fresh.path().join("Microsoft/MXC").exists(),
            "sync the parent before creating the next directory"
        );
        assert_eq!(
            fixture.count(),
            before,
            "failed directory persistence must prevent checkout"
        );
        std::env::remove_var("MXC_W365_TEST_STATE_SYNC_FAIL");
        directory_publication(&env, &fixture);
    }
}

#[cfg(unix)]
fn pool_preflight(env: &Environment, fixture: &Fixture) {
    use std::os::unix::fs::PermissionsExt;

    mxc_sdk::v1::dev::validate_start_json(
        &request("start", A).to_string(),
        mxc_sdk::v1::dev::JsonOptions { experimental: true },
    )
    .unwrap();
    let pool = env.record(A).ancestors().nth(2).unwrap().to_path_buf();
    let root = pool.parent().unwrap();
    let entries = store_entries(root);
    for mode in [0o500, 0o750] {
        for automatic in [false, true] {
            let mut value = provision();
            if automatic {
                value["w365Agents"]["provision"]
                    .as_object_mut()
                    .unwrap()
                    .remove("poolId");
                fixture.graph_reply(200, json!({"value":[graph_pool(POOL, 1)]}));
            }
            std::fs::set_permissions(&pool, std::fs::Permissions::from_mode(mode)).unwrap();
            let before = fixture.count();
            let result = invoke(&value, true);
            std::fs::set_permissions(&pool, std::fs::Permissions::from_mode(0o700)).unwrap();
            let error = result.unwrap_err();
            assert_eq!(
                fixture.count(),
                before,
                "an unwritable or insecure selected pool must prevent checkout"
            );
            assert_eq!(
                error.details.unwrap()["code"],
                if mode == 0o500 {
                    "routing_state_io"
                } else {
                    "routing_state_permissions"
                }
            );
            assert_eq!(
                store_entries(root),
                entries,
                "existing routing must remain intact"
            );
        }
    }
    fixture.reply(
        200,
        &json!({"sessionId":A,"status":"Succeeded","computerUrl":computer_url(A)}).to_string(),
    );
    invoke(&provision(), true).unwrap();
    assert_eq!(
        store_entries(root),
        entries,
        "successful selected-pool probes must not leave session entries"
    );
}

#[cfg(target_os = "macos")]
fn macos_chmod(path: &std::path::Path, args: &[&str]) {
    let output = std::process::Command::new("/bin/chmod")
        .args(args)
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "chmod {args:?} {path:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "macos")]
fn macos_has_acl(path: &std::path::Path) -> bool {
    let output = std::process::Command::new("/bin/ls")
        .arg("-lde")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ls {path:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .skip(1)
        .any(|line| line.trim_start().starts_with("0:"))
}

#[cfg(target_os = "macos")]
fn macos_acl_preflight(env: &Environment, fixture: &Fixture) {
    use std::os::unix::fs::PermissionsExt;

    let state = tempfile::tempdir().unwrap();
    macos_chmod(
        state.path(),
        &[
            "+a",
            "everyone allow read,write,append,execute,file_inherit,directory_inherit",
        ],
    );
    let inherited = state.path().join("inherited");
    std::fs::create_dir(&inherited).unwrap();
    std::fs::set_permissions(&inherited, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        macos_has_acl(&inherited),
        "the fixture must inherit grants that survive chmod 0700"
    );
    env.set("MXC_W365_TEST_STATE_ROOT", state.path().to_str().unwrap());
    fixture.reply(
        200,
        &json!({"sessionId":A,"status":"Succeeded","computerUrl":computer_url(A)}).to_string(),
    );
    invoke(&provision(), true).unwrap();
    let root = state.path().join("Microsoft/MXC/w365");
    let pool = root.join(POOL);
    let session = pool.join(A);
    let paths = [
        root.clone(),
        pool,
        session.clone(),
        root.join("namespace.lock"),
        session.join("connection.lock"),
        session.join("connection.json"),
    ];
    for path in &paths {
        assert!(
            !macos_has_acl(path),
            "new state must not inherit ACLs: {path:?}"
        );
        let permissions = path.metadata().unwrap().permissions();
        macos_chmod(path, &["+a", "everyone allow read,write,append,execute"]);
        std::fs::set_permissions(path, permissions).unwrap();
        assert!(macos_has_acl(path), "chmod must not remove the unsafe ACL");
        let before = fixture.count();
        let result = invoke(&request("start", A), true);
        macos_chmod(path, &["-N"]);
        assert_eq!(
            result.unwrap_err().details.unwrap()["code"],
            "routing_state_permissions"
        );
        assert_eq!(
            fixture.count(),
            before,
            "unsafe ACLs must prevent service calls"
        );
    }
    fixture.reply(204, "");
    invoke(&request("deprovision", A), true).unwrap();
    assert!(!root.join(POOL).exists());
    env.set("MXC_W365_TEST_STATE_ROOT", env.1.path().to_str().unwrap());
}

fn namespace_preflight(env: &Environment, fixture: &Fixture) {
    let root = env.record(A).ancestors().nth(3).unwrap().to_path_buf();
    let lock = root.join("namespace.lock");
    let target = env.1.path().join("linked-namespace");
    std::fs::create_dir(&target).unwrap();
    for kind in ["directory", "link", "read-only"] {
        #[cfg(windows)]
        let mut original_permissions = None;
        match kind {
            "directory" => std::fs::create_dir(&lock).unwrap(),
            "link" => directory_link(&target, &lock),
            _ => {
                std::fs::write(&lock, []).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o400))
                        .unwrap();
                }
                #[cfg(windows)]
                {
                    mxc_sdk::mxc_common::filesystem_security::set_owner_only_dacl(&lock, false)
                        .unwrap();
                    let permissions = lock.metadata().unwrap().permissions();
                    let mut readonly = permissions.clone();
                    readonly.set_readonly(true);
                    original_permissions = Some(permissions);
                    std::fs::set_permissions(&lock, readonly).unwrap();
                }
            }
        }
        let before = fixture.count();
        let graphs = fixture.graph_requests.lock().unwrap().len();
        for automatic in [false, true] {
            let mut value = provision();
            if automatic {
                value["w365Agents"]["provision"]
                    .as_object_mut()
                    .unwrap()
                    .remove("poolId");
            }
            assert!(invoke(&value, true).is_err(), "{kind}");
            assert_eq!(
                fixture.count(),
                before,
                "invalid {kind} lock must prevent checkout"
            );
            assert_eq!(
                fixture.graph_requests.lock().unwrap().len(),
                graphs,
                "invalid {kind} lock must prevent discovery"
            );
        }
        #[cfg(windows)]
        if let Some(permissions) = original_permissions {
            std::fs::set_permissions(&lock, permissions).unwrap();
        }
        if kind == "directory" || (cfg!(windows) && kind == "link") {
            std::fs::remove_dir(&lock).unwrap();
        } else {
            std::fs::remove_file(&lock).unwrap();
        }
    }
}

fn store_entries(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    fn visit(
        root: &std::path::Path,
        path: &std::path::Path,
        entries: &mut Vec<std::path::PathBuf>,
    ) {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            entries.push(path.strip_prefix(root).unwrap().to_path_buf());
            if entry.file_type().unwrap().is_dir() {
                visit(root, &path, entries);
            }
        }
    }
    let mut entries = Vec::new();
    visit(root, root, &mut entries);
    entries.sort();
    entries
}

#[cfg(unix)]
fn directory_publication(env: &Environment, fixture: &Fixture) {
    use std::os::unix::fs::DirBuilderExt;

    {
        let fresh = tempfile::tempdir().unwrap();
        env.set("MXC_W365_TEST_STATE_ROOT", fresh.path().to_str().unwrap());
        env.set(
            "MXC_W365_TEST_STATE_SYNC_FAIL",
            "publication,temporary cleanup",
        );
        fixture.reply(
            200,
            &json!({"sessionId":A,"status":"Succeeded","computerUrl":computer_url(A)}).to_string(),
        );
        let before = fixture.count();
        let error = invoke(&provision(), true).unwrap_err();
        assert_eq!(
            error.details.as_ref().unwrap()["code"],
            "routing_state_write"
        );
        assert!(
            error.message.contains("service-operator cleanup"),
            "failed publication and cleanup syncs must not count as durable recovery: {error:?}"
        );
        assert!(error.details.as_ref().unwrap()["routingError"]
            .as_str()
            .unwrap()
            .contains("publication"));
        assert_eq!(fixture.count(), before + 1);
        std::env::remove_var("MXC_W365_TEST_STATE_SYNC_FAIL");
        fixture.reply(204, "");
        invoke(&request("deprovision", A), true).unwrap();
    }
    for (concurrent, missing_base) in [(false, false), (true, false), (false, true), (true, true)] {
        let fresh = tempfile::tempdir().unwrap();
        let base = if missing_base {
            fresh.path().join("missing/data")
        } else {
            fresh.path().to_path_buf()
        };
        let parent = base.join("Microsoft/MXC");
        if !missing_base {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&parent)
                .unwrap();
        }
        env.set("MXC_W365_TEST_STATE_ROOT", base.to_str().unwrap());
        let sync_failure = if missing_base {
            format!("parent:{}", fresh.path().display())
        } else {
            "parent".to_owned()
        };
        env.set("MXC_W365_TEST_STATE_SYNC_FAIL", &sync_failure);
        let before = fixture.count();
        let graphs = fixture.graph_requests.lock().unwrap().len();
        let results = if concurrent {
            let gate = fresh.path().join("root-sync.gate");
            std::fs::write(&gate, []).unwrap();
            env.set(
                "MXC_W365_TEST_STATE_ROOT_CREATE_GATE",
                gate.to_str().unwrap(),
            );
            std::thread::scope(|scope| {
                let creator = scope.spawn(|| invoke(&provision(), true));
                let deadline = Instant::now() + Duration::from_secs(10);
                while !gate.with_extension("ready").try_exists().unwrap()
                    && Instant::now() < deadline
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                let ready = gate.with_extension("ready").try_exists().unwrap();
                let opener = ready.then(|| invoke(&provision(), true));
                std::fs::remove_file(&gate).unwrap();
                let creator = creator.join().unwrap();
                assert!(
                    ready,
                    "creator must pause before syncing the new root's parent"
                );
                [creator, opener.unwrap()]
            })
        } else {
            let creator = invoke(&provision(), true);
            assert!(if missing_base {
                base.parent().unwrap().is_dir()
            } else {
                parent.join("w365").is_dir()
            });
            [creator, invoke(&provision(), true)]
        };
        for result in results {
            assert_eq!(
                result.unwrap_err().details.unwrap()["code"],
                "routing_state_io"
            );
        }
        assert_eq!(
            fixture.count(),
            before,
            "neither retries nor concurrent openers may bypass parent persistence"
        );
        assert_eq!(fixture.graph_requests.lock().unwrap().len(), graphs);
        std::env::remove_var("MXC_W365_TEST_STATE_SYNC_FAIL");
        std::env::remove_var("MXC_W365_TEST_STATE_ROOT_CREATE_GATE");
        fixture.reply(
            200,
            &json!({"sessionId":A,"status":"Succeeded","computerUrl":computer_url(A)}).to_string(),
        );
        invoke(&provision(), true).unwrap();
        let record = parent
            .join("w365")
            .join(POOL)
            .join(A)
            .join("connection.json");
        assert!(
            record.is_file(),
            "a retry succeeds after parent sync recovers"
        );
        fixture.reply(204, "");
        invoke(&request("deprovision", A), true).unwrap();
        assert!(!record.exists());
    }
}

#[test]
fn service_url_fixture() {
    let _lock = ENV.lock().unwrap();
    let env = Environment::new();
    let fixture = Fixture::new();
    fixture.configure(&env);
    for (path, query) in [
        ("/prefix/checkout", "api-version=3.0"),
        ("/prefix/checkout", "route=blue%2Fgreen&api-version=3.0"),
        ("", "api-version=3.0"),
        ("", "route=blue/green&api-version=3.0"),
    ] {
        std::fs::remove_file(env.record(A)).unwrap();
        let cp = format!("https://localhost{path}?{query}");
        let dp =
            format!("https://localhost/prefix/computers/{A}?route=blue%2Fgreen&api-version=1.1");
        fixture.graph_reply(
            200,
            json!({"id":POOL, "poolUrl":cp,"sessionUsage":{"availableSessionsCount":1}}),
        );
        fixture.reply(
            200,
            &json!({"sessionId":A,"status":"Succeeded","computerUrl":dp}).to_string(),
        );
        invoke(&provision(), true).unwrap();
        assert!(fixture.request(fixture.count() - 1).starts_with(&format!(
            "POST {}?{query} ",
            if path.is_empty() { "/" } else { path }
        )));
        let record: Value = serde_json::from_slice(&std::fs::read(env.record(A)).unwrap()).unwrap();
        assert_eq!(
            record["controlPlaneUrl"],
            format!(
                "https://localhost{}?{query}",
                if path.is_empty() { "/" } else { path }
            )
        );
        assert_eq!(record["computerUrl"], dp);
        fixture.reply(200, r#"{"status":"Ready"}"#);
        invoke(&request("start", A), true).unwrap();
        assert!(fixture.request(fixture.count() - 1).starts_with(&format!(
            "GET /prefix/computers/{A}/status?route=blue%2Fgreen&api-version=1.1 "
        )));
    }
    let prefix = "https://localhost/checkout?route=";
    let recovery = json!({
        "version":2, "poolId":POOL, "sessionId":A, "controlPlaneUrl":prefix,
        "controlPlaneSource":"graph", "computerUrl":null,
    });
    let padding = 16 * 1024 - serde_json::to_vec(&recovery).unwrap().len();
    for excess in [0, 1] {
        std::fs::remove_file(env.record(A)).unwrap();
        let url = format!("{prefix}{}", "x".repeat(padding + excess));
        fixture.graph_reply(
            200,
            json!({"id":POOL,"poolUrl":url,"sessionUsage":{"availableSessionsCount":1}}),
        );
        let before = fixture.count();
        if excess == 0 {
            fixture.reply(200, &json!({"sessionId":A,"status":"Created"}).to_string());
        }
        let details = invoke(&provision(), true).unwrap_err().details.unwrap();
        if excess == 0 {
            assert_eq!(details["code"], "provision_failed");
            assert_eq!(details["sandboxId"], format!("w365:{POOL}:{A}"));
            assert_eq!(std::fs::metadata(env.record(A)).unwrap().len(), 16 * 1024);
            assert_eq!(fixture.count(), before + 1);
        } else {
            assert_eq!(details["code"], "routing_state_write");
            assert!(!env.record(A).exists());
            assert_eq!(
                fixture.count(),
                before,
                "oversized recovery must fail before checkout"
            );
        }
        env.seed(A);
    }
    let before = fixture.count();
    for query in [
        "api-version=2.0",
        "api-version=3.0&api-version=3.0",
        "API-version=3.0&api-version=3.0",
    ]
    .into_iter()
    .chain(AUTH_QUERIES.iter().copied())
    {
        fixture.graph_reply(200, json!({"id":POOL,"poolUrl":format!("https://localhost/checkout?{query}"),"sessionUsage":{"availableSessionsCount":1}}));
        assert!(invoke(&provision(), true).is_err());
        assert_eq!(fixture.count(), before);
        let mut record: Value =
            serde_json::from_slice(&std::fs::read(env.record(A)).unwrap()).unwrap();
        record["controlPlaneUrl"] = json!(format!("https://localhost/checkout?{query}"));
        std::fs::write(env.record(A), record.to_string()).unwrap();
        assert!(invoke(&request("deprovision", A), true).is_err());
        assert_eq!(
            fixture.count(),
            before,
            "invalid saved CP URLs must not route"
        );
        env.seed(A);
    }
    let mixed = "aAbBcCdD-1234-5678-90aB-aBcDeF123456";
    let computer = format!("https://localhost/prefix/computers/{mixed}?route=blue");
    fixture.reply(
        200,
        &json!({"sessionId":mixed,"status":"Succeeded","computerUrl":computer}).to_string(),
    );
    let selected = invoke(&provision(), true).unwrap();
    assert_eq!(
        selected["result"]["sandboxId"],
        format!("w365:{POOL}:{}", mixed.to_ascii_lowercase())
    );
    let record: Value =
        serde_json::from_slice(&std::fs::read(env.record(&mixed.to_ascii_lowercase())).unwrap())
            .unwrap();
    assert_eq!(record["computerUrl"], computer);
    fixture.reply(200, r#"{"status":"Ready"}"#);
    invoke(&request("start", mixed), true).unwrap();
    assert!(fixture
        .request(fixture.count() - 1)
        .starts_with(&format!("GET /prefix/computers/{mixed}/status?route=blue ")));
    for field in ["poolId", "userObjectId"] {
        let mut value = provision();
        value["w365Agents"]["provision"][field] = json!("00000000-0000-0000-0000-000000000000");
        let graphs = fixture.graph_requests.lock().unwrap().len();
        assert!(invoke(&value, true).is_err());
        assert_eq!(fixture.graph_requests.lock().unwrap().len(), graphs);
    }
    // Unfamiliar service DNS names are valid persisted destinations, not allowlist violations.
    let mut record: Value = serde_json::from_slice(&std::fs::read(env.record(A)).unwrap()).unwrap();
    record["computerUrl"] = json!(format!(
        "https://service.example.test/prefix/computers/{A}?route=blue"
    ));
    std::fs::remove_file(env.record(A)).unwrap();
    fixture.reply(
        200,
        &json!({"sessionId":A,"status":"Succeeded","computerUrl":record["computerUrl"]})
            .to_string(),
    );
    invoke(&provision(), true).unwrap();
    let before = fixture.count();
    use mxc_sdk::v1::dev::{self, JsonOptions};
    dev::validate_start_json(
        &request("start", A).to_string(),
        JsonOptions { experimental: true },
    )
    .unwrap();
    assert_eq!(
        fixture.count(),
        before,
        "validating saved service routing must stay local"
    );
    for unsafe_url in [
        format!("http://localhost/computers/{A}"),
        format!("https://127.0.0.1/computers/{A}"),
        format!("https://user:password@localhost/computers/{A}"),
        format!("https://localhost:444/computers/{A}"),
        format!("https://localhost/computers/{A}#fragment"),
    ]
    .into_iter()
    .chain(
        AUTH_QUERIES
            .iter()
            .map(|query| format!("https://localhost/computers/{A}?{query}")),
    ) {
        std::fs::remove_file(env.record(A)).unwrap();
        let before = fixture.count();
        fixture.reply(
            200,
            &json!({"sessionId":A,"status":"Succeeded","computerUrl":unsafe_url}).to_string(),
        );
        let error = invoke(&provision(), true).unwrap_err();
        assert_eq!(error.details.unwrap()["code"], "invalid_computer_url");
        assert_eq!(
            fixture.count(),
            before + 1,
            "only trusted checkout may receive credentials"
        );
        assert!(invoke(&request("start", A), true).is_err());
        assert_eq!(
            fixture.count(),
            before + 1,
            "CP-only recovery cannot send DP credentials"
        );
        // The same unsafe destination must also fail when read from protected storage.
        record["computerUrl"] = json!(unsafe_url);
        std::fs::write(env.record(A), record.to_string()).unwrap();
        assert!(invoke(&request("start", A), true).is_err());
        assert!(invoke(&request("deprovision", A), true).is_err());
        assert_eq!(fixture.count(), before + 1);
    }
}
