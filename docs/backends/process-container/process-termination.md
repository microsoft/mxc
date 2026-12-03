# ProcessContainer process termination

> **Audience:** MXC consumers and developers

This page is the Windows `processcontainer` answer for how long MXC waits, what a timeout means, and what is still running when the call returns. The request field is `process.timeout`.

## Waiting for the command

`process.timeout` is a number of milliseconds. `0` means the wait for the root process to exit has no deadline. A positive value is that deadline. When it expires, the run result is a timeout (`script timed out after <ms>ms`). Teardown then starts. The timeout does not, by itself, mean the process tree has exited.

## Ending the tree

On timeout, on drop of the run handle, and after the root has already exited, MXC calls `TerminateJobObject` on the job that contains the root and the descendants created after the root was assigned to that job. The root is created suspended and resumed only after that assignment.

MXC then polls job accounting for 5 seconds. That window is fixed. It is not a request field and it does not change with schema version.

If the job still reports active processes, stderr gets a warning that starts with `sandbox job did not fully drain within the teardown window (continuing)`. The run result is unchanged: a child exit code stays that exit code, and a timeout stays a timeout.

MXC then waits with no deadline until the root process handle is signaled. `wait` and `Drop` do this before they release the sandbox. The call does not return the timeout, and does not finish drop, until that wait returns. If the root never becomes signaled, the call does not return.

There is no request field, flag, or execution mode that puts a deadline on that last wait, or that confirms every descendant has exited.

Two launch failures are different:

- If the job cannot be created or the suspended root cannot be assigned, MXC terminates that root and waits with no deadline for its handle, then rejects the launch. The sandbox does not run.
- If resuming the root fails, MXC uses a strict 5-second drain. A job that does not report zero active processes in that window is included in the launch error.

## Telling settlement from the warning

A returned exit code or a returned timeout means the root process handle was signaled. It does not mean the 5-second poll saw zero active processes.

Incomplete drain is not its own exit code and does not replace the exit code or the timeout. The stderr warning is the record that the poll stopped while the job still reported active processes. Nothing in the request turns that warning into a failed result.

## No separate custodian

MXC does not give the caller a second process, a job handle, or an API that bounds settlement or counts descendants. The job stays inside the runner.

The job is created with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. When that handle closes, the kernel ends processes still in the job. The runner closes the handle after the unbounded root wait returns, so stopping the MXC process from outside is not a settlement API.

## Builds

This is the current Windows `processcontainer` backend on every host where that backend runs. Schema version does not select a different wait. Which Windows builds can run the backend is in [Windows OS-version support](os-version-support.md).
