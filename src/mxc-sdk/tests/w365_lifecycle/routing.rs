// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;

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
    // Each probe owns a store and listener; delayed replies cannot affect the next probe.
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
    fixture.reply(201, &json!({"sessionId":A,"status":"Created"}).to_string());
    std::thread::scope(|scope| {
        let held = fixture.hold_reply("");
        let client = scope.spawn(|| invoke(&provision(), true));
        held.ready.recv_timeout(Duration::from_secs(15)).unwrap();
        let error = client.join().unwrap().unwrap_err();
        assert_eq!(
            error.details.unwrap()["sandboxId"],
            format!("w365:{POOL}:{A}")
        );
        drop(held);
    });
    assert_eq!(
        fixture.count(),
        2,
        "expiry must not submit replacement checkout"
    );
    assert!(env.record(A).exists());
    std::env::remove_var("W365A_GRAPH_TOKEN");
    fixture.reply(204, "");
    invoke(&request("deprovision", A), true).unwrap();
    assert!(
        !env.record(A).exists(),
        "recovery must survive deadline exhaustion"
    );
}

#[test]
fn routing_retirement_fixture() {
    let _lock = ENV.lock().unwrap();
    let env = Environment::new();
    let fixture = Fixture::new();
    fixture.configure(&env);
    for status in [200, 202, 204, 404] {
        env.seed(A);
        fixture.reply(status, "");
        invoke(&request("stop", A), true).unwrap();
        assert!(env.record(A).exists());
        fixture.reply(status, "");
        invoke(&request("deprovision", A), true).unwrap();
        assert!(!env.record(A).exists());
        let before = fixture.count();
        assert!(invoke(&request("start", A), true).is_err());
        assert!(invoke(&request("deprovision", A), true).is_err());
        assert_eq!(fixture.count(), before);
    }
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
}

#[test]
fn service_url_fixture() {
    let _lock = ENV.lock().unwrap();
    let env = Environment::new();
    let fixture = Fixture::new();
    fixture.configure(&env);
    for query in ["api-version=3.0", "route=blue%2Fgreen&api-version=3.0"] {
        std::fs::remove_file(env.record(A)).unwrap();
        let cp = format!("https://localhost/prefix/checkout?{query}");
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
        assert!(fixture
            .request(fixture.count() - 1)
            .starts_with(&format!("POST /prefix/checkout?{query} ")));
        let record: Value = serde_json::from_slice(&std::fs::read(env.record(A)).unwrap()).unwrap();
        assert_eq!(record["controlPlaneUrl"], cp);
        assert_eq!(record["computerUrl"], dp);
        fixture.reply(200, r#"{"status":"Ready"}"#);
        invoke(&request("start", A), true).unwrap();
        assert!(fixture.request(fixture.count() - 1).starts_with(&format!(
            "GET /prefix/computers/{A}/status?route=blue%2Fgreen&api-version=1.1 "
        )));
    }
    let before = fixture.count();
    for query in [
        "api-version=2.0",
        "api-version=3.0&api-version=3.0",
        "API-version=3.0&api-version=3.0",
    ] {
        fixture.graph_reply(200, json!({"id":POOL,"poolUrl":format!("https://localhost/checkout?{query}"),"sessionUsage":{"availableSessionsCount":1}}));
        assert!(invoke(&provision(), true).is_err());
        assert_eq!(fixture.count(), before);
    }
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
        format!("https://localhost/computers/{A}?ticket=secret"),
    ] {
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
