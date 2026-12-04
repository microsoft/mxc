import ast
import importlib.util
import struct
import zipfile
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


package = load("python_package", "scripts/ci/package-python-sdk.py")
release = load("python_release", "scripts/ci/check-python-release.py")
publisher = load("python_publisher", "scripts/ci/publish-python-release.py")
versions = load("python_versions", "sdk/python/tools/sync_version.py")
consumer = load("python_consumer", "scripts/ci/test-python-wheel.py")
stage = load("python_stage", "sdk/python/tools/stage_runtime.py")
reference = load("python_reference", "sdk/python/tools/generate_reference.py")


def test_reference_preserves_async_methods_and_context_manager_protocol():
    class AsyncResource:
        async def read(self, size: int = -1) -> bytes:
            raise RuntimeError("The reference must contain no implementation")

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            await self.close()

        async def close(self) -> None:
            pass

        async def _private(self):
            pass

    declaration = ast.parse(
        reference.declaration(AsyncResource, "AsyncResource")
    ).body[0]
    methods = {
        method.name: method
        for method in declaration.body
        if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert set(methods) == {"read", "close", "__aenter__", "__aexit__"}
    assert all(
        isinstance(method, ast.AsyncFunctionDef) for method in methods.values()
    )
    assert ast.unparse(methods["read"].args) == "self, size: int=-1"
    assert ast.unparse(methods["read"].returns) == "bytes"
    assert all(
        len(method.body) == 1
        and isinstance(method.body[0], ast.Expr)
        and isinstance(method.body[0].value, ast.Constant)
        and method.body[0].value.value is Ellipsis
        for method in methods.values()
    )


def test_consumer_sanitizes_environment_before_starting_any_subprocess(
    monkeypatch, tmp_path
):
    import os
    import sys

    wheels, root = tmp_path / "wheels", tmp_path / "consumer"
    wheels.mkdir()
    root.mkdir()
    (wheels / "microsoft_mxc-1.2.0-py3-none-win_amd64.whl").touch()
    timeout = "MXC_WSLC_DAEMON_IDLE_TIMEOUT_SECS"
    poll = "MXC_WSLC_DAEMON_IDLE_POLL_SECS"
    monkeypatch.setenv(timeout, "300")
    monkeypatch.setenv(poll, "15")
    overrides = (
        "MXC_FFI_DIR", "MXC_BIN_DIR",
        "ACI_EDGE_SANDBOXES_AGENT_BUNDLE_DIR",
        "ACI_EDGE_SANDBOXES_AGENT_BUNDLE_URL",
        "ACI_EDGE_SANDBOXES_AGENT_BUNDLE_SHA256",
        "ACI_EDGE_SANDBOXES_AGENT_ARTIFACTS_DIR",
    )
    for key in overrides:
        monkeypatch.setenv(key, "unapproved-example-override")
    monkeypatch.setattr(
        sys, "argv",
        ["test-python-wheel.py", "--wheel-directory", str(wheels), "--backend", "wslc"],
    )
    monkeypatch.setattr(consumer, "consumer_directory", lambda: nullcontext(root))
    monkeypatch.setattr(
        consumer.venv, "EnvBuilder",
        lambda **kwargs: SimpleNamespace(create=lambda path: None),
    )

    class BeforeNativeCode(Exception):
        pass

    def run(command, **options):
        environment = options["env"]
        assert not any(key in environment for key in overrides)
        assert int(environment[timeout]) + int(environment[poll]) < 30
        assert os.environ[timeout] == "300" and os.environ[poll] == "15"
        raise BeforeNativeCode

    monkeypatch.setattr(consumer.subprocess, "run", run)
    with pytest.raises(BeforeNativeCode):
        consumer.main()


@pytest.mark.parametrize(
    "body",
    [
        "",
        '<testcase name="unrelated"/>',
        '<testcase name="test_real_packaged_microvm_execution"><skipped/></testcase>',
        '<testcase name="test_real_packaged_microvm_execution"><failure/></testcase>',
    ],
)
def test_required_microvm_gate_rejects_missing_skipped_or_failed_execution(tmp_path, body):
    report = tmp_path / "microvm.xml"
    report.write_text(f"<testsuites><testsuite>{body}</testsuite></testsuites>")
    with pytest.raises(RuntimeError, match="did not pass"):
        consumer.verify_results(report, "microvm")


def test_required_microvm_gate_accepts_only_real_packaged_execution(tmp_path):
    report = tmp_path / "microvm.xml"
    report.write_text(
        '<testsuites><testsuite>'
        '<testcase name="test_real_packaged_microvm_execution"/>'
        '</testsuite></testsuites>'
    )
    consumer.verify_results(report, "microvm")


def test_microvm_consumer_requires_the_optional_runtime_package(monkeypatch, tmp_path, capsys):
    import sys

    monkeypatch.setattr(
        sys, "argv",
        ["test-python-wheel.py", "--wheel-directory", str(tmp_path), "--backend", "microvm"],
    )
    with pytest.raises(SystemExit) as error:
        consumer.main()
    assert error.value.code == 2
    assert "requires --with-nvx" in capsys.readouterr().err


def test_native_machine_validation_rejects_mislabeled_architecture(tmp_path):
    library = tmp_path / "mxc_ffi.dll"
    header = bytearray(128)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 60, 64)
    header[64:68] = b"PE\0\0"
    struct.pack_into("<H", header, 68, 0x8664)
    library.write_bytes(header)
    package.verify_machine(library, "x86_64-pc-windows-msvc")
    with pytest.raises(ValueError, match="architecture"):
        package.verify_machine(library, "aarch64-pc-windows-msvc")


def test_staging_replaces_only_known_cross_platform_runtime_assets(
    monkeypatch, tmp_path
):
    import sys
    from types import SimpleNamespace

    source, destination = tmp_path / "source", tmp_path / "destination"
    source.mkdir()
    destination.mkdir()
    (source / "libmxc_ffi.so").write_bytes(b"linux-runtime")
    (destination / "mxc_ffi.dll").write_bytes(b"old-windows-runtime")
    (destination / "wslcsdk.dll").write_bytes(b"old-windows-dependency")
    (destination / "unrelated.txt").write_text("keep")
    monkeypatch.setattr(stage, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "stage_runtime.py",
            "--native-dir",
            str(source),
            "--destination",
            str(destination),
        ],
    )
    stage.main()
    assert (destination / "libmxc_ffi.so").read_bytes() == b"linux-runtime"
    assert not (destination / "mxc_ffi.dll").exists()
    assert not (destination / "wslcsdk.dll").exists()
    assert (destination / "unrelated.txt").read_text() == "keep"


@pytest.mark.parametrize(
    "body",
    [
        "",
        '<testcase name="test_concrete_backend_modes[wslc]"><skipped/></testcase>',
        '<testcase name="unrelated"/>',
        '<testcase name="test_concrete_backend_modes[wslc]"/>',
        '<testcase name="test_concrete_backend_modes[wslc]"/>'
        '<testcase name="test_real_container_lifecycle[wslc]"/>',
    ],
)
def test_required_lifecycle_gate_rejects_empty_skipped_or_partial_execution(
    tmp_path, body
):
    report = tmp_path / "results.xml"
    report.write_text(f"<testsuites><testsuite>{body}</testsuite></testsuites>")
    with pytest.raises(RuntimeError, match="did not pass"):
        consumer.verify_results(report, "wslc")


def test_required_lifecycle_gate_accepts_all_required_public_api_scenarios(tmp_path):
    report = tmp_path / "results.xml"
    report.write_text(
        '<testsuites><testsuite><testcase name="test_concrete_backend_modes[wslc]"/>'
        '<testcase name="test_real_container_lifecycle[wslc]"/>'
        '<testcase name="test_real_container_lifecycle_allows_interrupting_execution_during_stop"/>'
        '</testsuite></testsuites>',
    )
    consumer.verify_results(report, "wslc")


def test_process_container_gate_requires_typed_async_and_dev_merged_scenarios(tmp_path):
    report = tmp_path / "results.xml"
    cases = ['<testcase name="test_concrete_backend_modes[processcontainer]"/>']
    report.write_text(
        "<testsuites><testsuite>" + "".join(cases) + "</testsuite></testsuites>"
    )
    with pytest.raises(RuntimeError, match="did not pass"):
        consumer.verify_results(report, "processcontainer")
    for name in (
        "test_merged_pipes_preserve_stdin_write_order_and_eof",
        "test_async_merged_pipes_return_combined_output",
        "test_dev_merged_stdio_returns_one_ordered_output_pipe",
    ):
        cases.append(f'<testcase name="{name}"/>')
    report.write_text(
        "<testsuites><testsuite>" + "".join(cases) + "</testsuite></testsuites>"
    )
    consumer.verify_results(report, "processcontainer")


def wheel(directory, platform, *, version="1.1.0", runtime=False, metadata=None):
    normalized = "microsoft_mxc_nvx_runtime_win_amd64" if runtime else "microsoft_mxc"
    project = normalized.replace("_", "-")
    file = directory / f"{normalized}-{version}-py3-none-{platform}.whl"
    with zipfile.ZipFile(file, "w") as archive:
        archive.writestr(
            f"{normalized}-{version}.dist-info/METADATA",
            metadata if metadata is not None else (
                f"Metadata-Version: 2.4\nName: {project}\nVersion: {version}\n"
                "Description-Content-Type: text/markdown; charset=UTF-8\n"
                "\n# MXC fixture\n\nA package README.\n"
            ),
        )
        archive.writestr(
            f"{normalized}-{version}.dist-info/WHEEL",
            f"Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: py3-none-{platform}\n",
        )
        if runtime:
            archive.writestr(
                "mxc_nvx_runtime/aci-edge-sandboxes/bundle-manifest.json", "{}"
            )
        else:
            archive.writestr(f"mxc/_native/{release.PLATFORMS[platform]}", b"fixture")
    return file


def inventory(directory):
    for platform in release.PLATFORMS:
        wheel(directory, platform)
    wheel(directory, "win_amd64", runtime=True)


@pytest.mark.parametrize(
    ("version", "content_type", "description", "message"),
    [
        ("not-a-version", "text/markdown", "# README", "invalid package metadata"),
        ("1.1.0", "text/markdown", " \n", "README is missing"),
        ("1.1.0", "text/x-rst", "README\n======", "must use text/markdown"),
    ],
)
def test_wheel_validation_rejects_bad_metadata_and_missing_markdown(
    tmp_path, version, content_type, description, message
):
    file = wheel(
        tmp_path, "win_amd64",
        metadata=(
            "Metadata-Version: 2.4\nName: microsoft-mxc\n"
            f"Version: {version}\nDescription-Content-Type: {content_type}\n"
            f"\n{description}"
        ),
    )
    with pytest.raises(ValueError, match=message):
        release.check_wheel(file)


def publisher_config(tmp_path, **values):
    settings = {
        "repository": "https://packages.example.test/legacy/",
        "username": "__token__",
        "password": "example-publishing-password-%",
        **values,
    }
    config = tmp_path / "publisher.ini"
    config.write_text(
        "[approved]\n" + "\n".join(f"{key} = {value}" for key, value in settings.items()),
        encoding="utf-8",
    )
    return config


def test_publisher_uses_approved_credentials_without_exposing_them_in_arguments(
    monkeypatch, tmp_path
):
    import os
    import sys

    inventory(tmp_path)
    config = publisher_config(tmp_path)
    monkeypatch.setenv("UV_PUBLISH_TOKEN", "unapproved-example-token")
    monkeypatch.setenv("UV_PUBLISH_INDEX", "unapproved")
    monkeypatch.setenv("UV_PUBLISH_CHECK_URL", "https://unapproved.example.test")
    calls = []

    def run(command, **options):
        calls.append(command)
        assert command[:4] == [sys.executable, "-m", "uv", "publish"]
        assert "--no-config" in command and "--dry-run" in command
        environment = options["env"]
        assert environment["UV_PUBLISH_URL"] == "https://packages.example.test/legacy/"
        assert environment["UV_PUBLISH_USERNAME"] == "__token__"
        assert environment["UV_PUBLISH_PASSWORD"] == "example-publishing-password-%"
        assert not any(
            key in environment
            for key in ("UV_PUBLISH_TOKEN", "UV_PUBLISH_INDEX", "UV_PUBLISH_CHECK_URL")
        )
        assert "example-publishing-password" not in " ".join(command)
        assert "unapproved-example-token" not in " ".join(command)
        assert options["check"]

    monkeypatch.setattr(publisher.subprocess, "run", run)
    monkeypatch.setattr(
        sys, "argv",
        [
            "publish-python-release.py", "--directory", str(tmp_path),
            "--config-file", str(config), "--repository", "approved", "--dry-run",
        ],
    )
    publisher.main()
    assert len(calls) == 1
    assert len([value for value in calls[0] if value.endswith(".whl")]) == 6
    assert os.environ["UV_PUBLISH_TOKEN"] == "unapproved-example-token"


@pytest.mark.parametrize(
    "values",
    [
        {"repository": ""},
        {"repository": "http://packages.example.test"},
        {"repository": "https://user:example-password@packages.example.test"},
        {"repository": "https://packages.example.test?token=example"},
        {"username": ""},
        {"password": ""},
    ],
)
def test_publisher_rejects_incomplete_or_unsafe_service_configuration(tmp_path, values):
    with pytest.raises(ValueError, match="approved publishing"):
        publisher.publisher_environment(publisher_config(tmp_path, **values), "approved")


def test_release_requires_all_platforms_and_one_matching_version(tmp_path):
    inventory(tmp_path)
    assert release.verify(tmp_path) == "1.1.0"
    next(tmp_path.glob("microsoft_mxc-*-py3-none-win_arm64.whl")).unlink()
    with pytest.raises(ValueError, match="five"):
        release.verify(tmp_path)
    wheel(tmp_path, "win_arm64", version="1.2.0")
    with pytest.raises(ValueError, match="version"):
        release.verify(tmp_path)


def test_release_rejects_optional_assets_in_base_wheel(tmp_path):
    inventory(tmp_path)
    file = next(tmp_path.glob("microsoft_mxc-*-py3-none-win_amd64.whl"))
    with zipfile.ZipFile(file, "a") as archive:
        archive.writestr("mxc/aci-edge-sandboxes/unexpected.dll", b"fixture")
    with pytest.raises(ValueError, match="leaked"):
        release.verify(tmp_path)


@pytest.mark.parametrize(
    ("product", "expected"),
    [
        ("1.2.3", "1.2.3"),
        ("1.2.3-alpha", "1.2.3a0"),
        ("1.2.3-alpha.2", "1.2.3a2"),
        ("1.2.3-beta.1", "1.2.3b1"),
        ("1.2.3-rc.3+Build-4", "1.2.3rc3+build.4"),
    ],
)
def test_product_prereleases_map_to_python_package_versions(product, expected):
    assert versions.package_version(product) == expected


def test_python_ci_jobs_are_reachable_and_do_not_weaken_existing_gates():
    def workflow(name):
        return yaml.safe_load(
            (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
        )

    build = workflow("Build.yml")["jobs"]
    scheduled = workflow("Validation.Tests.Scheduled.yml")["jobs"]
    python = workflow("SDK.Python.Test.Job.yml")["jobs"]
    assert build["sdk-python"]["needs"] == ["windows", "linux", "macos"]
    assert "sdk-python" in scheduled["test-nightly"]["needs"]
    assert "sdk-python" in scheduled["test-weekly"]["needs"]
    assert {
        row["target"] for row in python["wheels"]["strategy"]["matrix"]["include"]
    } == (package.TARGETS.keys())
    matrix = workflow("Validation.Tests.Matrix.Job.yml")["jobs"]
    windows = {step.get("id"): step for step in matrix["windows"]["steps"]}
    assert "matrix.backend == 'microvm'" in windows["python_setup"]["if"]
    assert "$backend -eq 'microvm'" in windows["python_tests"]["run"]
    assert "--with-nvx" in windows["python_tests"]["run"]
    for family in ("windows", "linux", "macos"):
        steps = matrix[family]["steps"]
        native = next(
            index for index, step in enumerate(steps)
            if step.get("name") == "Run backend tests"
        )
        setup = next(
            index for index, step in enumerate(steps)
            if step.get("uses", "").startswith("actions/setup-python@")
        )
        download = next(
            index for index, step in enumerate(steps)
            if step.get("name") == "Download Python wheel and offline test dependencies"
        )
        python = next(
            index for index, step in enumerate(steps)
            if step.get("name") == "Test installed Python SDK"
        )
        assert native < setup < download < python, family
        assert steps[native]["id"] == "native_tests"
        for index in (setup, download, python):
            condition = steps[index]["if"]
            assert "always()" in condition and "!cancelled()" in condition
            assert not steps[index].get("continue-on-error")
        assert "steps.native_tests.outcome == 'success'" in steps[setup]["if"]
        assert "steps.native_tests.outcome == 'failure'" in steps[setup]["if"]
        assert "steps.python_setup.outcome == 'success'" in steps[download]["if"]
        assert "steps.python_wheels.outcome == 'success'" in steps[python]["if"]
    stages = yaml.safe_load(
        (ROOT / ".azure-pipelines/templates/1ES.Build.Stages.yml").read_text(
            encoding="utf-8"
        )
    )["stages"]
    assert any(stage.get("stage") == "Python_SDK" for stage in stages)


def test_release_publisher_uses_constraints_from_its_validated_payload():
    template = yaml.safe_load(
        (ROOT / ".azure-pipelines/templates/SDK.Python.Job.yml").read_text(
            encoding="utf-8"
        )
    )
    assembly = next(
        job for job in template["jobs"]
        if job.get("job") == "assemble_python_release"
    )
    scripts = "\n".join(step.get("pwsh", "") for step in assembly["steps"])
    assert "Copy-Item sdk/python/requirements-ci.txt $destination" in scripts
    assert "Copy-Item scripts/ci/publish-python-release.py $destination" in scripts
    installation = next(
        index for index, step in enumerate(assembly["steps"])
        if step.get("displayName") == "Install release metadata validation tools"
    )
    validation = next(
        index for index, step in enumerate(assembly["steps"])
        if "check-python-release.py --directory" in step.get("pwsh", "")
    )
    assert installation < validation
    publication = yaml.safe_load(
        (ROOT / ".azure-pipelines/1ES.Release.Python.yml").read_text(
            encoding="utf-8"
        )
    )
    steps = publication["extends"]["parameters"]["stages"][0]["jobs"][0]["steps"]
    install = next(
        step["script"] for step in steps
        if step.get("displayName") == "Install Python publishing tool"
    )
    assert "pip install -c" in install
    assert "$(Pipeline.Workspace)/python-release/requirements-ci.txt" in install
