"""Generate versioned Python signatures and type declarations from their source."""

import argparse
import ast
import importlib
import inspect
import textwrap
from pathlib import Path

SDK = Path(__file__).resolve().parents[1]
ROOT = SDK.parents[1]


def declaration(value: object, name: str) -> str:
    source = ast.parse(textwrap.dedent(inspect.getsource(value)))
    node = source.body[0]
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        node.decorator_list = []
        node.body = [ast.Expr(ast.Constant(Ellipsis))]
        return ast.unparse(node)
    if isinstance(node, ast.ClassDef):
        body = []
        for item in node.body:
            if isinstance(item, (ast.AnnAssign, ast.Assign)):
                body.append(item)
            elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                not item.name.startswith("_")
                or item.name in ("__enter__", "__exit__", "__aenter__", "__aexit__")
                or (item.name == "__init__" and name in ("MxcError", "MxcCleanupError"))
            ):
                item.body = [ast.Expr(ast.Constant(Ellipsis))]
                body.append(item)
        node.name = name
        node.decorator_list = [
            entry
            for entry in node.decorator_list
            if (isinstance(entry, ast.Call) and getattr(entry.func, "id", None) == "dataclass")
        ]
        node.body = body or [ast.Expr(ast.Constant(Ellipsis))]
        return ast.unparse(node)
    raise TypeError(f"Unsupported reference declaration: {name}")


def exports(module_name: str) -> list[tuple[str, object]]:
    module = importlib.import_module(module_name)
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    names = []
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            names.extend(alias.asname for alias in node.names if alias.asname == alias.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith(
            "_"
        ):
            names.append(node.name)
    return [(name, getattr(module, name)) for name in sorted(set(names))]


def blocks(values: list[tuple[str, object]], *, functions: bool) -> str:
    result = []
    for name, value in values:
        if inspect.isfunction(value) == functions and (functions or inspect.isclass(value)):
            result.append(f"## `{name}`\n\n```python\n{declaration(value, name)}\n```\n")
    return "\n".join(result)


def aliases() -> str:
    declarations = []
    wanted = {
        "Containment",
        "NetworkAction",
        "NetworkProtocol",
        "ClipboardPolicy",
        "ProvisionRequest",
        "TelemetryConsentState",
        "TelemetryConsentDecision",
        "TelemetryConsentResult",
        "TelemetryPolicyState",
        "TelemetryConsentPresenter",
    }
    for path in (SDK / "src/mxc").glob("_*.py"):
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id in wanted for target in node.targets
            ):
                declarations.append(ast.unparse(node))
    return "```python\n" + "\n".join(sorted(declarations)) + "\n```\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    import sys

    sys.path.insert(0, str(SDK / "src"))
    typed = exports("mxc.v1")
    dev = exports("mxc.v1.dev")
    async_api = exports("mxc.v1.aio")
    async_dev = exports("mxc.v1.dev.aio")
    policy = importlib.import_module("mxc.v1.policy.filesystem")
    policy_exports = [
        (name, value)
        for name, value in vars(policy).items()
        if not name.startswith("_") and getattr(value, "__module__", None) == policy.__name__
    ]
    directory = ROOT / "docs/api-reference/python/v1"
    pages = {
        "api.md": (
            "# Python V1 operation signatures\n\n> **Audience:** MXC consumers\n\n"
            "Public entrypoint: `mxc.v1`. [Overview](README.md) | [Types](types.md)\n\n"
            "Requests precede operation options. Existing-container calls take the ID first.\n"
            "Durations are milliseconds. Workload exits/timeouts are results; native failures\n"
            "raise `MxcError`. Caller-owned handles require deterministic cleanup.\n\n"
            "## Choosing a launch operation\n\n"
            "| Output | Create and run | Existing container |\n| --- | --- | --- |\n"
            "| Captured text | `run` | `run_in_container` |\n"
            "| Binary standard pipes | `spawn` | `spawn_in_container` |\n"
            "| Combined output pipe (ProcessContainer) | "
            "`spawn_with_extended_options` with `stdio='merged_pipes'` | Not exposed |\n"
            "| Interactive PTY | `spawn_with_pty` | `spawn_in_container_with_pty` |\n"
            "| Caller OS standard streams | `spawn_with_extended_options` | Not exposed |\n\n"
            "`merged_pipes` is ProcessContainer-only: stdin stays writable, "
            "`standard_output` carries both outputs, and `standard_error` is `None`.\n"
            "Ordering follows pipe writes; workload buffering is unchanged. "
            "Other backends reject the mode before creating a container.\n\n"
            + blocks(typed + policy_exports, functions=True)
            + "\n# Asynchronous operations\n\n"
            "Public entrypoint: `mxc.v1.aio`. The same V1 input/result types apply.\n"
            "Stream methods are awaitable; process handles support `async with`.\n"
            "See the [SDK guide](../../../../sdk/python/README.md#live-streams-and-asyncio)\n"
            "for cancellation and terminal drain semantics.\n\n" + blocks(async_api, functions=True)
        ),
        "types.md": (
            "# Python V1 types\n\n> **Audience:** MXC consumers\n\n"
            "Public entrypoint: `mxc.v1`. [Operations](api.md) | [Overview](README.md)\n\n"
            "Optional `None` values are omitted; empty collections and false/zero values\n"
            "remain explicit. Policy inputs use keyword-only frozen dataclasses.\n"
            "Container IDs are opaque and persistent-container ownership is explicit.\n\n"
            + aliases()
            + "\n"
            + blocks(typed + policy_exports + async_api, functions=False)
        ),
        "dev.md": (
            "# Python V1 Dev JSON API\n\n> **Audience:** MXC consumers\n\n"
            "Public entrypoint: `mxc.v1.dev`; asynchronous operations: `mxc.v1.dev.aio`.\n"
            "Calls preserve caller-authored MXC request JSON and its contract version.\n"
            "`experimental` is separate authorization, not inferred from the version.\n"
            "Lifecycle/validation calls return the complete response JSON. Captured/live\n"
            "execution returns the existing V1 results/owning process types.\n\n"
            "Create-and-run capture uses native run-to-completion behavior. Cancelling its\n"
            "async call waits for native completion and cleanup; set a request timeout.\n"
            "Existing-container capture retains a cancellable native process handle.\n\n"
            "Extended creation accepts `stdio='merged_pipes'` on ProcessContainer. "
            "Experimental authorization is checked before backend stdio support.\n\n"
            "Policy preparation executes no workload and does not change creation policy\n"
            "silently. Inspect/accept the candidate before a separate creation call.\n"
            "Storage limits and null/absence conventions are in the\n"
            "[SDK guide](../../../../sdk/python/README.md#caller-authored-mxc-request-json).\n\n"
            + blocks(dev, functions=False)
            + "\n"
            + blocks(dev, functions=True)
            + "\n# Asynchronous operations\n\n"
            + blocks(async_dev, functions=True)
        ),
    }
    for name, content in pages.items():
        path = directory / name
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf-8") != content:
                raise RuntimeError(f"Python API reference is stale: {path}")
        else:
            directory.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
