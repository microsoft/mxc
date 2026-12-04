from .._execution import run_json
from .._models import model
from .._requests import prepare
from .._types import ContainerRequest, ExecutionResult, RunOptions


def run(request: ContainerRequest, options: RunOptions | None = None) -> ExecutionResult:
    selected = options if options is not None else RunOptions()
    model(selected, RunOptions)
    return run_json(prepare(request, selected.telemetry))
