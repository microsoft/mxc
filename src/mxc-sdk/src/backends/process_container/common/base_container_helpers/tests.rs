// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::{self, BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream};
use std::path::Path;

use crate::learning_mode_core::DenialsDocument;
use crate::mxc_common::config_parser::load_mxc_request_from_json;
use crate::mxc_common::logger::{Logger, Mode};
use crate::mxc_common::models::{
    CaptureDenialsConfig, ExecutionRequest, NetworkAction, ProxyConfig,
};
use crate::mxc_common::sandbox_process::{SandboxBackend, StdioMode};
use crate::mxc_common::state_aware_request::MxcRequest;
use crate::process_security_environment_spec::process_security_environment_layout as psec_layout;
use serde_json::json;

use super::{build_psec_v1_security_environment_spec, LOOPBACK_NETWORK_PEER};
use crate::process_container_common::base_container_runner::BaseContainerRunner;
use crate::process_container_common::network_policy_helpers::PRIVATE_NETWORK_CAPABILITY;
use crate::process_container_common::secenv::{
    create, SecurityEnvironmentVersion, PROCESS_SECURITY_ENVIRONMENT_FLAG_NONE,
};

fn runtime_proxy_request(proxy: &TcpListener) -> ExecutionRequest {
    let config = json!({
        "version": "0.9.0-alpha",
        "containment": "processcontainer",
        "process": {
            "commandLine": "cmd.exe /d /c echo proxy-launched",
            "timeout": 30000,
        },
        "network": {
            "egress": { "default": "deny" },
            "ingress": { "default": "allow", "hostLoopback": "allow" },
        },
        "runtimeConfig": {
            "networkProxy": format!("http://{}", proxy.local_addr().unwrap()),
        },
        "ui": { "disable": false },
    });
    let mut logger = Logger::new(Mode::Buffer);
    let MxcRequest::OneShot(request) =
        load_mxc_request_from_json(&config.to_string(), &mut logger).unwrap()
    else {
        panic!("expected a one-shot request");
    };
    request
}

#[test]
fn drive_mappings_query_flows_from_json_into_psec_capabilities() {
    for (settings, enabled) in [
        (None, false),
        (Some(json!({})), false),
        (Some(json!({"allowQuery": false})), false),
        (Some(json!({"allowQuery": true})), true),
    ] {
        for capabilities in [
            json!(["registryRead"]),
            json!(["DRIVEMAPPINGSQUERY", "registryRead"]),
        ] {
            let mut config = json!({
                "version": "1.1.0-alpha",
                "containment": "processcontainer",
                "process": {"commandLine": "must-not-run"},
                "processContainer": {"capabilities": capabilities},
            });
            if let Some(settings) = &settings {
                config["processContainer"]["driveMappings"] = settings.clone();
            }
            let MxcRequest::OneShot(request) =
                load_mxc_request_from_json(&config.to_string(), &mut Logger::new(Mode::Buffer))
                    .unwrap()
            else {
                panic!("expected create-and-run request");
            };
            let bytes = build_psec_v1_security_environment_spec(
                &request,
                SecurityEnvironmentVersion::V1_0,
                false,
            );
            let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
            let capabilities: Vec<_> = spec.capabilities().unwrap().split(',').collect();
            let explicit = config["processContainer"]["capabilities"][0] == "DRIVEMAPPINGSQUERY";
            assert_eq!(
                capabilities
                    .iter()
                    .filter(|name| name.eq_ignore_ascii_case("driveMappingsQuery"))
                    .count(),
                usize::from(enabled || explicit),
            );
            assert!(capabilities.contains(&"registryRead"));
            assert_eq!(spec.version().minor(), 0);
        }
    }
}

#[test]
fn runtime_proxy_uses_peer_and_capability_without_native_ingress() {
    let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let request = runtime_proxy_request(&proxy);
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());

    for (version, minor) in [
        (SecurityEnvironmentVersion::V1_0, 0),
        (SecurityEnvironmentVersion::V1_1, 1),
    ] {
        let bytes = build_psec_v1_security_environment_spec(&request, version, false);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
        let network = spec.network_policy().expect("network policy");

        assert_eq!(spec.version().minor(), minor);
        assert_eq!(
            spec.capabilities().unwrap().split(',').collect::<Vec<_>>(),
            [PRIVATE_NETWORK_CAPABILITY, "networkLoopback"]
        );
        assert_eq!(
            network.proxy().and_then(|proxy| proxy.url()),
            Some(proxy_url.as_str())
        );
        assert_eq!(
            network.allowed_appcontainer_peer(),
            Some(LOOPBACK_NETWORK_PEER)
        );
        assert!(network.egress().is_none());
        assert!(network.ingress().is_none());
    }
}

#[test]
fn runtime_proxy_creates_native_security_environment() {
    if !BaseContainerRunner::supports_identityless_loopback_proxy()
        .expect("query identity-less loopback proxy support")
    {
        eprintln!("SKIPPED: native proxy regression requires PSEC 1.0 support");
        return;
    }
    let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let request = runtime_proxy_request(&proxy);
    let bytes =
        build_psec_v1_security_environment_spec(&request, SecurityEnvironmentVersion::V1_0, false);
    let environment =
        create(&bytes, PROCESS_SECURITY_ENVIRONMENT_FLAG_NONE).unwrap_or_else(|error| {
            panic!("valid runtime proxy policy failed to create PSEC: {error}")
        });
    environment.close();
}

#[test]
fn identity_scoped_proxy_does_not_grant_host_loopback() {
    let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut request = runtime_proxy_request(&proxy);
    request
        .policy
        .network_ingress
        .as_mut()
        .unwrap()
        .host_loopback = NetworkAction::Deny;
    request.policy.allowed_proxy_peer = Some("Contoso.Proxy_12345".to_string());
    let bytes =
        build_psec_v1_security_environment_spec(&request, SecurityEnvironmentVersion::V1_0, false);
    let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
    let network = spec.network_policy().unwrap();

    assert_eq!(spec.version().minor(), 0);
    assert_eq!(spec.capabilities(), Some(PRIVATE_NETWORK_CAPABILITY));
    assert_eq!(
        network.allowed_appcontainer_peer(),
        Some("Contoso.Proxy_12345")
    );
    assert!(network.proxy().is_some());
    assert!(network.ingress().is_none());
    assert!(network.egress().is_none());
}

fn run_proxy_command(request: ExecutionRequest) -> String {
    run_proxy_command_with_stdout(request, |mut stdout| {
        let mut output = String::new();
        stdout.read_to_string(&mut output).map(|_| output)
    })
}

fn run_proxy_command_with_stdout(
    mut request: ExecutionRequest,
    read_stdout: impl FnOnce(Box<dyn Read + Send>) -> io::Result<String> + Send,
) -> String {
    let working_directory = tempfile::tempdir().unwrap();
    request.working_directory = working_directory.path().to_str().unwrap().to_string();
    request.policy.readwrite_paths = vec![request.working_directory.clone()];
    let system_root = std::env::var("SystemRoot").unwrap();
    request.policy.readonly_paths = vec![Path::new(&system_root)
        .parent()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()];

    let mut logger = Logger::new(Mode::Buffer);
    let mut child = BaseContainerRunner::new()
        .spawn(&request, &mut logger, StdioMode::Pipes)
        .unwrap_or_else(|error| panic!("proxy child failed: {error:?}\n{}", logger.get_buffer()));
    drop(child.take_stdin());
    let stdout = child.take_stdout().unwrap();
    let mut stderr = child.take_stderr().unwrap();
    let (status, stdout, stderr) = std::thread::scope(|scope| {
        let stdout = scope.spawn(move || read_stdout(stdout));
        let stderr = scope.spawn(move || {
            let mut output = String::new();
            stderr.read_to_string(&mut output).map(|_| output)
        });
        (child.wait(), stdout.join().unwrap(), stderr.join().unwrap())
    });
    let stdout = stdout.unwrap();
    let stderr = stderr.unwrap();
    assert_eq!(status.unwrap(), 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    stdout
}

#[test]
fn runtime_proxy_launches_child() {
    if !BaseContainerRunner::supports_identityless_loopback_proxy()
        .expect("query identity-less loopback proxy support")
    {
        eprintln!("SKIPPED: native proxy launch requires PSEC 1.0 support");
        return;
    }
    let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let output = run_proxy_command(runtime_proxy_request(&proxy));
    assert_eq!(output.trim(), "proxy-launched");
}

#[test]
fn runtime_proxy_captures_denials_and_launches_child() {
    let _guard = crate::process_container_common::test_env::lock();
    let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let output_directory = tempfile::tempdir().unwrap();
    let mut request = runtime_proxy_request(&proxy);
    request.policy.capture_denials = Some(CaptureDenialsConfig {
        output_path: Some(
            output_directory
                .path()
                .join("denials.json")
                .to_str()
                .unwrap()
                .to_string(),
        ),
        ..Default::default()
    });
    if !BaseContainerRunner::supports_identityless_loopback_proxy()
        .expect("query identity-less loopback proxy support")
        || !BaseContainerRunner::is_native_capture_available()
    {
        assert_native_capture_rejected(request, output_directory.path());
        eprintln!("VERIFIED: unsupported native capture rejected without a child or report");
        return;
    }
    assert_eq!(run_proxy_command(request).trim(), "proxy-launched");
    let documents: Vec<_> = std::fs::read_dir(output_directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
                && !path
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .ends_with(".verbose.json")
        })
        .collect();
    assert_eq!(
        documents.len(),
        1,
        "expected one denials document: {documents:?}"
    );
    let document: DenialsDocument =
        serde_json::from_slice(&std::fs::read(&documents[0]).unwrap()).unwrap();
    assert_eq!(document.summary.exit_code, 0);
    eprintln!("VERIFIED: native proxy child ran and wrote one capture document with exit code 0");
}

fn assert_native_capture_rejected(mut request: ExecutionRequest, output_directory: &Path) {
    let child_marker = output_directory.join("child-ran.txt");
    request.script_code = format!(
        "cmd.exe /d /c echo proxy-launched > \"{}\"",
        child_marker.display()
    );
    request.working_directory = output_directory.to_str().unwrap().to_string();
    request.policy.readwrite_paths = vec![request.working_directory.clone()];
    let mut logger = Logger::new(Mode::Buffer);
    let error = BaseContainerRunner::new()
        .spawn(&request, &mut logger, StdioMode::Pipes)
        .err()
        .expect("unsupported capture must reject instead of launching a child");

    assert_eq!(
        error.failure_phase,
        crate::mxc_common::models::FailurePhase::BackendUnavailable,
        "{error:?}\n{}",
        logger.get_buffer()
    );
    assert!(
        !child_marker.exists(),
        "rejected capture executed the workload"
    );
    assert!(
        std::fs::read_dir(output_directory)
            .unwrap()
            .next()
            .is_none(),
        "rejected capture wrote output into {}",
        output_directory.display()
    );
}

#[test]
fn unsupported_native_capture_does_not_execute_or_write_a_report() {
    let _guard =
        crate::process_container_common::test_env::CaptureCapabilityGuard::set(true, false);
    let output_directory = tempfile::tempdir().unwrap();
    let mut request = ExecutionRequest::default();
    request.policy.capture_denials = Some(CaptureDenialsConfig {
        output_path: Some(
            output_directory
                .path()
                .join("denials.json")
                .to_str()
                .unwrap()
                .to_string(),
        ),
        ..Default::default()
    });
    assert_native_capture_rejected(request, output_directory.path());
}

#[test]
fn runtime_proxy_allows_only_its_ipv4_loopback_endpoint() {
    if !BaseContainerRunner::supports_identityless_loopback_proxy()
        .expect("query identity-less loopback proxy support")
    {
        eprintln!("SKIPPED: native proxy networking requires PSEC 1.0 support");
        return;
    }
    assert_proxy_endpoint_only("127.0.0.1");
}

#[test]
fn runtime_proxy_blocks_ipv6_loopback_bypass() {
    if !BaseContainerRunner::supports_identityless_loopback_proxy()
        .expect("query identity-less loopback proxy support")
    {
        eprintln!("SKIPPED: native proxy networking requires PSEC 1.0 support");
        return;
    }
    assert_proxy_endpoint_only("::1");
}

fn assert_proxy_endpoint_only(other_host: &str) {
    let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let other = TcpListener::bind((other_host, 0)).unwrap();
    drop(TcpStream::connect(proxy.local_addr().unwrap()).unwrap());
    drop(TcpStream::connect(other.local_addr().unwrap()).unwrap());

    let script = r#"
        $ErrorActionPreference = 'Stop';
        $proxy = [Net.Sockets.TcpClient]::new();
        try {
            $proxy.Connect('127.0.0.1', @PROXY_PORT@);
            'proxy-connected';
        } finally { $proxy.Dispose(); }
        $other = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::@OTHER_FAMILY@);
        try {
            $other.Connect('@OTHER_HOST@', @OTHER_PORT@);
            throw 'direct connection bypassed proxy confinement';
        } catch {
            if ($_.Exception.InnerException.NativeErrorCode -ne 10013) { throw; }
            'other-port-denied';
        } finally { $other.Dispose(); }
    "#
    .replace(
        "@OTHER_FAMILY@",
        if other_host == "::1" {
            "InterNetworkV6"
        } else {
            "InterNetwork"
        },
    )
    .replace("@OTHER_HOST@", other_host)
    .replace(
        "@PROXY_PORT@",
        &proxy.local_addr().unwrap().port().to_string(),
    )
    .replace(
        "@OTHER_PORT@",
        &other.local_addr().unwrap().port().to_string(),
    );
    let powershell = Path::new(&std::env::var("SystemRoot").unwrap())
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut request = runtime_proxy_request(&proxy);
    request.script_code = format!(
        "\"{}\" -NoLogo -NoProfile -NonInteractive -Command \"{}\"",
        powershell.display(),
        script.replace(['\r', '\n'], " ")
    );
    let output = run_proxy_command(request);
    assert_eq!(
        output.lines().map(str::trim).collect::<Vec<_>>(),
        ["proxy-connected", "other-port-denied"]
    );
}

#[test]
fn host_to_container_loopback_connects() {
    if !BaseContainerRunner::supports_ingress_host_loopback_allow() {
        eprintln!("SKIPPED: host-to-container loopback requires native ingress support");
        return;
    }
    let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let powershell = Path::new(&std::env::var("SystemRoot").unwrap())
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut request = runtime_proxy_request(&proxy);
    request.script_code = format!(
        r#""{}" -NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference = 'Stop'; $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); try {{ $listener.Start(); [Console]::Out.WriteLine($listener.LocalEndpoint.Port); $client = $listener.AcceptTcpClient(); $client.Dispose(); 'host-connected'; }} finally {{ $listener.Stop(); }}""#,
        powershell.display()
    );
    let read_stdout = |stdout: Box<dyn Read + Send>| {
        let mut reader = BufReader::new(stdout);
        let mut port = String::new();
        reader.read_line(&mut port)?;
        let port: u16 = port
            .trim()
            .parse()
            .expect("child must report its listening port");
        drop(TcpStream::connect(("127.0.0.1", port))?);
        let mut output = String::new();
        reader.read_to_string(&mut output).map(|_| output)
    };
    let mut direct = request;
    direct.policy.network_proxy = ProxyConfig::default();
    direct.policy.runtime_network_proxy_specified = false;
    direct.policy.network_egress.as_mut().unwrap().default = NetworkAction::Allow;
    eprintln!("Checking native full-ingress host-to-container control");
    assert_eq!(
        run_proxy_command_with_stdout(direct, read_stdout).trim(),
        "host-connected"
    );
}
