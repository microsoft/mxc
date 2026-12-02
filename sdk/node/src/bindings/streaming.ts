// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import type { Readable, Writable } from 'node:stream';
import koffi, { type KoffiFunc } from 'koffi';
import { MxcError } from '../v1/errors.js';
import {
  MxcProcess,
  type NativeLifecycleDriver,
  type NativeLifecycleStatus,
} from '../v1/container-process.js';
import { loadMxcFfi, type MxcNativeLibrary } from '../native-library.js';
import type { OneShotRequest } from '../generated/v1_0_0/wire.js';
import type { ExecutionMetadata } from '../v1/types.js';
import { bindNativeFunction } from './native-function.js';
import {
  createNativeStdioStreams,
  destroyNativeStreams,
  nativeStdioNodeRequirement,
  nativeStdioPlatformName,
  nodeStreamFactory,
  supportsNativeStdio,
  type NativeHandle,
  type NativeStdioHandles,
  type NativeStdioStreams,
  type NativeStreamFactory,
} from './native-stdio.js';
import {
  AbiErrorDetailType,
  createAbiErrorDetail,
  decodeString,
  nativeStatusError,
  parseStringArray,
  parseExecutionMetadata,
  type AbiErrorDetail,
} from './native-error.js';

type Pointer = unknown;
type NativeLibraryHandle = MxcNativeLibrary['handle'];
type NativeFreeCompletion = (error: Error | null) => void;
type NativeSpawnCompletion = (error: Error | null, status: number) => void;
type NativeWaitCompletion = (error: Error | null, status: number) => void;

export const AbiSandbox = koffi.opaque('MxcSandbox');
const AbiNativeStdioType = koffi.struct('MxcNodeNativeStdio', {
  stdin_handle: 'intptr_t',
  stdout_handle: 'intptr_t',
  stderr_handle: 'intptr_t',
});

export interface LifecycleNativeFacade {
  id(handle: Pointer): number;
  takeNativeStdio(handle: Pointer, stdio: NativeStdioHandles): number;
  closeNativePipe(handle: NativeHandle): void;
  tryWait(
    handle: Pointer,
    outExit: number[],
    outRunning: number[],
    outTimedOut: number[],
    error: AbiErrorDetail,
  ): number;
  wait(
    handle: Pointer,
    outExit: number[],
    outTimedOut: number[],
    error: AbiErrorDetail,
    completion: NativeWaitCompletion,
  ): void;
  kill(handle: Pointer): number;
  killForTimeout(handle: Pointer): number;
  warningsJson(handle: Pointer, out: Pointer[]): number;
  outputMetadataJson(handle: Pointer, out: Pointer[]): number;
  free(handle: Pointer, completion: NativeFreeCompletion): void;
  freeError(error: AbiErrorDetail): void;
  freeString(value: Pointer): void;
}

export interface StreamingNativeFacade extends LifecycleNativeFacade {
  spawnSync(
    request: string,
    experimental: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
  ): number;
  spawn(
    request: string,
    experimental: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
    completion: NativeSpawnCompletion,
  ): void;
  spawnWithInheritedStdio(
    request: string,
    experimental: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
    completion: NativeSpawnCompletion,
  ): void;
  stateAwareExec(
    request: string,
    experimental: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
  ): number;
  stateAwareExecAsync(
    request: string,
    experimental: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
    completion: NativeSpawnCompletion,
  ): void;
  stateAwareExecBufferedAsync(
    request: string,
    experimental: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
    completion: NativeSpawnCompletion,
  ): void;
  stateAwareExecForRunAsync(
    request: string,
    experimental: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
    completion: NativeSpawnCompletion,
  ): void;
}

const MXC_SPAWN_STDIO_INHERIT = 1;

function bindStreamingNativeFacade(
  handle: NativeLibraryHandle,
): StreamingNativeFacade {
  const sandboxPointer = koffi.pointer(AbiSandbox);

  // Koffi exposes asynchronous invocation on the bound function object, so
  // spawn, wait and free keep their raw bindings behind callback-shaped facade
  // methods.
  const freeAsyncBinding = bindNativeFunction<
    KoffiFunc<(sandbox: Pointer) => void>
  >(
    handle,
    {
      symbol: 'mxc_sandbox_free',
      result: 'void',
      parameters: [sandboxPointer],
    },
  );

  // LXC preparation downloads an image and waits for a DHCP lease, so a
  // synchronous call here would stall the event loop for tens of seconds.
  const spawnAsyncBinding = bindNativeFunction<KoffiFunc<(
    request: string,
    experimental: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
  ) => number>>(handle, {
    symbol: 'mxc_spawn_json',
    result: 'int32_t',
    parameters: [
      'const char *',
      'int32_t',
      koffi.out(koffi.pointer(AbiSandbox, 2)),
      koffi.out(koffi.pointer(AbiErrorDetailType)),
    ],
  });

  const spawnExtendedBinding = bindNativeFunction<KoffiFunc<(
    request: string,
    experimental: number,
    stdio: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
  ) => number>>(handle, {
    symbol: 'mxc_spawn_extended_json',
    result: 'int32_t',
    parameters: [
      'const char *',
      'int32_t',
      'int32_t',
      koffi.out(koffi.pointer(AbiSandbox, 2)),
      koffi.out(koffi.pointer(AbiErrorDetailType)),
    ],
  });

  const waitAsyncBinding = bindNativeFunction<KoffiFunc<(
    sandbox: Pointer,
    outExit: number[],
    outTimedOut: number[],
    error: AbiErrorDetail,
  ) => number>>(handle, {
    symbol: 'mxc_sandbox_wait_with_error',
    result: 'int32_t',
    parameters: [
      sandboxPointer,
      koffi.out(koffi.pointer('int32_t')),
      koffi.out(koffi.pointer('int32_t')),
      koffi.out(koffi.pointer(AbiErrorDetailType)),
    ],
  });

  const stateAwareExecBinding = bindNativeFunction<KoffiFunc<(
    request: string,
    experimental: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
  ) => number>>(handle, {
    symbol: 'mxc_exec_state_aware_json',
    result: 'int32_t',
    parameters: [
      'const char *',
      'int32_t',
      koffi.out(koffi.pointer(AbiSandbox, 2)),
      koffi.out(koffi.pointer(AbiErrorDetailType)),
    ],
  });

  let stateAwareExecBufferedBinding: typeof stateAwareExecBinding | undefined;

  // For run-to-completion helpers: a WSLC workload reads end-of-file on stdin.
  const stateAwareExecForRunBinding = bindNativeFunction<KoffiFunc<(
    request: string,
    experimental: number,
    outHandle: Pointer[],
    error: AbiErrorDetail,
  ) => number>>(handle, {
    symbol: 'mxc_exec_state_aware_for_run_json',
    result: 'int32_t',
    parameters: [
      'const char *',
      'int32_t',
      koffi.out(koffi.pointer(AbiSandbox, 2)),
      koffi.out(koffi.pointer(AbiErrorDetailType)),
    ],
  });

  const native: StreamingNativeFacade = {
    spawnSync(request, experimental, outHandle, error) {
      return spawnAsyncBinding(request, experimental, outHandle, error);
    },

    spawn(request, experimental, outHandle, error, completion) {
      spawnAsyncBinding.async(request, experimental, outHandle, error, completion);
    },

    spawnWithInheritedStdio(request, experimental, outHandle, error, completion) {
      spawnExtendedBinding.async(
        request,
        experimental,
        MXC_SPAWN_STDIO_INHERIT,
        outHandle,
        error,
        completion,
      );
    },

    stateAwareExec: stateAwareExecBinding,
    stateAwareExecAsync(request, experimental, outHandle, error, completion) {
      stateAwareExecBinding.async(request, experimental, outHandle, error, completion);
    },
    stateAwareExecForRunAsync(request, experimental, outHandle, error, completion) {
      stateAwareExecForRunBinding.async(request, experimental, outHandle, error, completion);
    },
    stateAwareExecBufferedAsync(request, experimental, outHandle, error, completion) {
      stateAwareExecBufferedBinding ??= bindNativeFunction<KoffiFunc<(
        request: string,
        experimental: number,
        outHandle: Pointer[],
        error: AbiErrorDetail,
      ) => number>>(handle, {
        symbol: 'mxc_exec_state_aware_capture_json',
        result: 'int32_t',
        parameters: [
          'const char *',
          'int32_t',
          koffi.out(koffi.pointer(AbiSandbox, 2)),
          koffi.out(koffi.pointer(AbiErrorDetailType)),
        ],
      });
      stateAwareExecBufferedBinding.async(request, experimental, outHandle, error, completion);
    },
    id: bindNativeFunction(handle, {
      symbol: 'mxc_sandbox_id',
      result: 'uint32_t',
      parameters: [sandboxPointer],
    }),

    takeNativeStdio: bindNativeFunction(handle, {
      symbol: 'mxc_sandbox_take_native_stdio',
      result: 'int32_t',
      parameters: [
        sandboxPointer,
        koffi.out(koffi.pointer(AbiNativeStdioType)),
      ],
    }),

    closeNativePipe: bindNativeFunction(handle, {
      symbol: 'mxc_native_pipe_close',
      result: 'void',
      parameters: ['intptr_t'],
    }),

    tryWait: bindNativeFunction(handle, {
      symbol: 'mxc_sandbox_try_wait_with_error',
      result: 'int32_t',
      parameters: [
        sandboxPointer,
        koffi.out(koffi.pointer('int32_t')),
        koffi.out(koffi.pointer('int32_t')),
        koffi.out(koffi.pointer('int32_t')),
        koffi.out(koffi.pointer(AbiErrorDetailType)),
      ],
    }),

    wait(sandbox, outExit, outTimedOut, error, completion) {
      waitAsyncBinding.async(
        sandbox,
        outExit,
        outTimedOut,
        error,
        completion,
      );
    },

    kill: bindNativeFunction(handle, {
      symbol: 'mxc_sandbox_kill',
      result: 'int32_t',
      parameters: [sandboxPointer],
    }),

    killForTimeout: bindNativeFunction(handle, {
      symbol: 'mxc_sandbox_kill_for_timeout',
      result: 'int32_t',
      parameters: [sandboxPointer],
    }),

    // Owned strings stay opaque pointers: Koffi would otherwise convert them to
    // JavaScript strings and mxc_string_free would receive a temporary copy.
    warningsJson: bindNativeFunction(handle, {
      symbol: 'mxc_sandbox_warnings_json',
      result: 'int32_t',
      parameters: [sandboxPointer, koffi.out(koffi.pointer('void *'))],
    }),

    outputMetadataJson: bindNativeFunction(handle, {
      symbol: 'mxc_sandbox_output_metadata_json',
      result: 'int32_t',
      parameters: [sandboxPointer, koffi.out(koffi.pointer('void *'))],
    }),

    free(sandbox, completion) {
      freeAsyncBinding.async(sandbox, completion);
    },

    freeError: bindNativeFunction(handle, {
      symbol: 'mxc_error_detail_free',
      result: 'void',
      parameters: [koffi.pointer(AbiErrorDetailType)],
    }),

    freeString: bindNativeFunction(handle, {
      symbol: 'mxc_string_free',
      result: 'void',
      parameters: ['void *'],
    }),
  };

  return native;
}

let sharedNative: StreamingNativeFacade | undefined;
type StateAwareSandboxProcessFactory = (
  requestJson: string,
  experimental: boolean,
  timeoutMs: number | undefined,
  forRun: boolean,
  output: 'stream' | 'buffered',
) => MxcProcess;
let stateAwareSandboxProcessFactory: StateAwareSandboxProcessFactory | undefined;
let oneShotSyncProcessFactory:
  | ((request: OneShotRequest, experimental: boolean) => MxcProcess)
  | undefined;
let oneShotAsyncProcessFactory:
  | ((
      request: OneShotRequest,
      experimental: boolean,
    ) => Promise<MxcProcess>)
  | undefined;

export function getStreamingNative(): StreamingNativeFacade {
  return sharedNative ??= bindStreamingNativeFacade(loadMxcFfi().handle);
}

function throwIfFailed(status: number, message: string): void {
  if (status !== 0) throw nativeStatusError(status, {}, message);
}

function freeSandboxAsync(
  native: LifecycleNativeFacade,
  handle: Pointer,
): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    native.free(handle, (error) => {
      if (error === null) resolve();
      else reject(error);
    });
  });
}

class KoffiLifecycleDriver implements NativeLifecycleDriver {
  private readonly pollExit = [0];
  private readonly pollRunning = [1];
  private readonly pollTimedOut = [0];

  constructor(
    private readonly native: LifecycleNativeFacade,
    private readonly handle: Pointer,
    readonly id: number,
    readonly standardInput: Writable | null,
    readonly standardOutput: Readable | null,
    readonly standardError: Readable | null,
  ) {}

  poll(): NativeLifecycleStatus {
    this.pollExit[0] = 0;
    this.pollRunning[0] = 1;
    this.pollTimedOut[0] = 0;
    const error = createAbiErrorDetail();
    try {
      const status = this.native.tryWait(
        this.handle,
        this.pollExit,
        this.pollRunning,
        this.pollTimedOut,
        error,
      );
      if (status !== 0) {
        throw nativeStatusError(
          status,
          error,
          'polling sandbox process failed',
        );
      }
    } finally {
      this.native.freeError(error);
    }
    return {
      exitCode: this.pollExit[0],
      running: this.pollRunning[0] !== 0,
      timedOut: this.pollTimedOut[0] !== 0,
    };
  }

  wait(): Promise<{ exitCode: number; timedOut: boolean }> {
    return new Promise((resolve, reject) => {
      const exit = [0];
      const timedOut = [0];
      const detail = createAbiErrorDetail();
      let freed = false;
      const freeDetail = (): void => {
        if (freed) return;
        freed = true;
        this.native.freeError(detail);
      };
      try {
        this.native.wait(this.handle, exit, timedOut, detail, (error, status) => {
          try {
            if (error !== null) {
              reject(error);
              return;
            }
            if (status !== 0) {
              throw nativeStatusError(
                status,
                detail,
                'waiting for sandbox process failed',
              );
            }
            resolve({
              exitCode: exit[0],
              timedOut: timedOut[0] !== 0,
            });
          } catch (failure) {
            reject(failure);
          } finally {
            freeDetail();
          }
        });
      } catch (failure) {
        freeDetail();
        reject(failure);
      }
    });
  }

  warnings(): readonly string[] {
    return parseStringArray(
      this.readOwnedJson('warningsJson'),
    );
  }

  outputMetadata(): ExecutionMetadata | undefined {
    return parseExecutionMetadata(this.readOwnedJson('outputMetadataJson'));
  }

  kill(): void {
    throwIfFailed(
      this.native.kill(this.handle),
      'killing sandbox process failed',
    );
  }

  killForTimeout(): void {
    throwIfFailed(
      this.native.killForTimeout(this.handle),
      'killing timed-out sandbox process failed',
    );
  }

  free(): Promise<void> {
    return freeSandboxAsync(this.native, this.handle);
  }

  private readOwnedJson(
    method: 'warningsJson' | 'outputMetadataJson',
  ): string | undefined {
    const out: Pointer[] = [null];
    const description = method === 'warningsJson'
      ? 'reading sandbox process warnings failed'
      : 'reading sandbox process output metadata failed';
    throwIfFailed(
      this.native[method](this.handle, out),
      description,
    );
    try {
      return decodeString(out[0]);
    } finally {
      if (out[0] !== null) this.native.freeString(out[0]);
    }
  }
}

function beginFailedSpawnCleanup(
  native: LifecycleNativeFacade,
  handle: Pointer,
): void {
  void freeSandboxAsync(native, handle).catch(() => {});
}

function takeSpawnedHandle(
  native: LifecycleNativeFacade,
  outHandle: Pointer[],
  error: AbiErrorDetail,
  status: number,
): Pointer {
  if (status !== 0) {
    try {
      throw nativeStatusError(status, error);
    } finally {
      native.freeError(error);
    }
  }

  const handle = outHandle[0];
  if (handle === null || handle === undefined) {
    throw new MxcError(
      'backend_error',
      'native runtime returned a null lifecycle handle',
    );
  }
  return handle;
}

/** A null `factory` means the process has no native stdio to transfer. */
export function createNativeLifecycleDriver(
  native: LifecycleNativeFacade,
  factory: NativeStreamFactory | null,
  handle: Pointer,
): NativeLifecycleDriver {
  if (factory === null) {
    try {
      return new KoffiLifecycleDriver(native, handle, native.id(handle), null, null, null);
    } catch (error) {
      beginFailedSpawnCleanup(native, handle);
      throw error;
    }
  }
  let streams: NativeStdioStreams | undefined;
  try {
    const stdio = {} as NativeStdioHandles;
    throwIfFailed(
      native.takeNativeStdio(handle, stdio),
      'taking native stdio failed',
    );
    streams = createNativeStdioStreams(
      stdio,
      factory,
      (nativeHandle) => native.closeNativePipe(nativeHandle),
    );

    const id = native.id(handle);
    return new KoffiLifecycleDriver(
      native,
      handle,
      id,
      streams.standardInput,
      streams.standardOutput,
      streams.standardError,
    );
  } catch (error) {
    if (streams !== undefined) destroyNativeStreams(streams);
    beginFailedSpawnCleanup(native, handle);
    throw error;
  }
}

/** Internal constructor with injectable native and stream dependencies. */
export async function createStreamingDriver(
  request: OneShotRequest,
  native: StreamingNativeFacade,
  factory: NativeStreamFactory,
  experimental = false,
): Promise<NativeLifecycleDriver> {
  return createStreamingDriverFromJson(
    JSON.stringify(request),
    native,
    factory,
    experimental,
  );
}

/** Spawn a one-shot process without changing the caller's exact JSON. */
export async function createStreamingDriverFromJson(
  requestJson: string,
  native: StreamingNativeFacade,
  factory: NativeStreamFactory,
  experimental = false,
): Promise<NativeLifecycleDriver> {
  return createStreamingDriverWith(
    requestJson,
    native,
    factory,
    experimental,
    native.spawn.bind(native),
  );
}

export async function createInheritedStdioDriverFromJson(
  requestJson: string,
  native: StreamingNativeFacade,
  experimental = false,
): Promise<NativeLifecycleDriver> {
  return createStreamingDriverWith(
    requestJson,
    native,
    null,
    experimental,
    native.spawnWithInheritedStdio.bind(native),
  );
}

async function createStreamingDriverWith(
  requestJson: string,
  native: StreamingNativeFacade,
  factory: NativeStreamFactory | null,
  experimental: boolean,
  spawn: StreamingNativeFacade['spawn'],
): Promise<NativeLifecycleDriver> {
  const outHandle: Pointer[] = [null];
  const error = createAbiErrorDetail();
  const status = await new Promise<number>((resolve, reject) => {
    spawn(
      requestJson,
      experimental ? 1 : 0,
      outHandle,
      error,
      (failure, nativeStatus) => {
        if (failure !== null) reject(failure);
        else resolve(nativeStatus);
      },
    );
  });
  return createNativeLifecycleDriver(
    native,
    factory,
    takeSpawnedHandle(native, outHandle, error, status),
  );
}

/** Internal constructor for synchronous one-shot spawn. */
export function createStreamingDriverSync(
  request: OneShotRequest,
  native: StreamingNativeFacade,
  factory: NativeStreamFactory,
  experimental = false,
): NativeLifecycleDriver {
  const outHandle: Pointer[] = [null];
  const error = createAbiErrorDetail();
  const status = native.spawnSync(
    JSON.stringify(request),
    experimental ? 1 : 0,
    outHandle,
    error,
  );
  return createNativeLifecycleDriver(
    native,
    factory,
    takeSpawnedHandle(native, outHandle, error, status),
  );
}

function ensureSupportedNodeVersion(): void {
  const platform = nodeStreamFactory.platform;
  const requirement = nativeStdioNodeRequirement(platform);
  if (
    requirement === undefined ||
    supportsNativeStdio(platform, process.versions.node)
  ) return;

  const platformName = nativeStdioPlatformName(platform);
  throw new MxcError({
    code: 'backend_unavailable',
    message: `native stdio on ${platformName} requires Node.js ` +
      `${requirement}; ` +
      `current version is ${process.versions.node}`,
    remediation: `Use Node.js ${requirement} on ${platformName}.`,
  });
}

function spawnDriver(
  request: OneShotRequest,
  experimental: boolean,
): Promise<NativeLifecycleDriver> {
  ensureSupportedNodeVersion();
  return createStreamingDriver(
    request,
    getStreamingNative(),
    nodeStreamFactory,
    experimental,
  );
}

export async function spawnBindingSandboxProcess(
  request: OneShotRequest,
  experimental = false,
): Promise<MxcProcess> {
  if (oneShotAsyncProcessFactory !== undefined) {
    return oneShotAsyncProcessFactory(request, experimental);
  }
  const driver = await spawnDriver(request, experimental);
  return createSandboxProcess(driver, request.process.timeout);
}

let rawOneShotProcessFactory:
  | ((requestJson: string, experimental: boolean, timeoutMs?: number) => Promise<MxcProcess>)
  | undefined;

/** @internal Replaces raw one-shot process creation for unit tests. */
export function _setBindingRawSandboxProcessFactory(
  factory?: typeof rawOneShotProcessFactory,
): void {
  rawOneShotProcessFactory = factory;
}

export async function spawnBindingSandboxProcessJson(
  requestJson: string,
  experimental: boolean,
  timeoutMs?: number,
): Promise<MxcProcess> {
  if (rawOneShotProcessFactory !== undefined) {
    return rawOneShotProcessFactory(requestJson, experimental, timeoutMs);
  }
  ensureSupportedNodeVersion();
  const driver = await createStreamingDriverFromJson(
    requestJson,
    getStreamingNative(),
    nodeStreamFactory,
    experimental,
  );
  return createSandboxProcess(driver, timeoutMs);
}

let inheritedStdioProcessFactory: typeof rawOneShotProcessFactory;

/** @internal Replaces inherited-stdio process creation for unit tests. */
export function _setBindingInheritedStdioProcessFactory(
  factory?: typeof inheritedStdioProcessFactory,
): void {
  inheritedStdioProcessFactory = factory;
}

export async function spawnBindingInheritedStdioProcessJson(
  requestJson: string,
  experimental: boolean,
  timeoutMs?: number,
): Promise<MxcProcess> {
  if (inheritedStdioProcessFactory !== undefined) {
    return inheritedStdioProcessFactory(requestJson, experimental, timeoutMs);
  }
  const driver = await createInheritedStdioDriverFromJson(
    requestJson,
    getStreamingNative(),
    experimental,
  );
  return createSandboxProcess(driver, timeoutMs);
}

export function spawnBindingSandboxProcessSync(
  request: OneShotRequest,
  experimental = false,
): MxcProcess {
  if (oneShotSyncProcessFactory !== undefined) {
    return oneShotSyncProcessFactory(request, experimental);
  }
  ensureSupportedNodeVersion();
  const driver = createStreamingDriverSync(
    request,
    getStreamingNative(),
    nodeStreamFactory,
    experimental,
  );
  return createSandboxProcess(driver, request.process.timeout);
}

/** @internal Replaces one-shot process creation for unit tests. */
export function _setBindingSandboxProcessFactories(
  syncFactory?: (
    request: OneShotRequest,
    experimental: boolean,
  ) => MxcProcess,
  asyncFactory?: (
    request: OneShotRequest,
    experimental: boolean,
  ) => Promise<MxcProcess>,
): void {
  oneShotSyncProcessFactory = syncFactory;
  oneShotAsyncProcessFactory = asyncFactory;
}

/** Internal state-aware constructor with injectable native dependencies. */
export function createStateAwareStreamingDriver(
  requestJson: string,
  experimental: boolean,
  native: StreamingNativeFacade,
  factory: NativeStreamFactory,
): NativeLifecycleDriver {
  const outHandle: Pointer[] = [null];
  const error = createAbiErrorDetail();
  const status = native.stateAwareExec(
    requestJson,
    experimental ? 1 : 0,
    outHandle,
    error,
  );
  return createNativeLifecycleDriver(
    native,
    factory,
    takeSpawnedHandle(native, outHandle, error, status),
  );
}

function createSandboxProcess(
  driver: NativeLifecycleDriver,
  timeoutMs?: number,
): MxcProcess {
  try {
    return new MxcProcess(driver, timeoutMs);
  } catch (error) {
    destroyNativeStreams(driver);
    void driver.free().catch(() => {});
    throw error;
  }
}

export function _setStateAwareBindingSandboxProcessFactory(
  factory?: StateAwareSandboxProcessFactory,
): void {
  stateAwareSandboxProcessFactory = factory;
}

export function spawnStateAwareBindingSandboxProcess(
  requestJson: string,
  experimental: boolean,
  timeoutMs?: number,
): MxcProcess {
  if (stateAwareSandboxProcessFactory !== undefined) {
    return stateAwareSandboxProcessFactory(
      requestJson,
      experimental,
      timeoutMs,
      false,
      'stream',
    );
  }

  ensureSupportedNodeVersion();
  const native = getStreamingNative();
  const driver = createStateAwareStreamingDriver(
    requestJson,
    experimental,
    native,
    nodeStreamFactory,
  );
  return createSandboxProcess(driver, timeoutMs);
}

export async function createStateAwareStreamingDriverAsync(
  requestJson: string,
  experimental: boolean,
  native: StreamingNativeFacade,
  factory: NativeStreamFactory,
  forRun = false,
  output: 'stream' | 'buffered' = 'stream',
): Promise<NativeLifecycleDriver> {
  const outHandle: Pointer[] = [null];
  const error = createAbiErrorDetail();
  const exec = output === 'buffered'
    ? native.stateAwareExecBufferedAsync.bind(native)
    : forRun
      ? native.stateAwareExecForRunAsync.bind(native)
      : native.stateAwareExecAsync.bind(native);
  const status = await new Promise<number>((resolve, reject) => {
    exec(
      requestJson,
      experimental ? 1 : 0,
      outHandle,
      error,
      (failure, result) => failure === null ? resolve(result) : reject(failure),
    );
  });
  return createNativeLifecycleDriver(
    native,
    factory,
    takeSpawnedHandle(native, outHandle, error, status),
  );
}

/** `forRun` starts the workload with the run-to-completion settings. */
export async function spawnStateAwareBindingSandboxProcessAsync(
  requestJson: string,
  experimental: boolean,
  timeoutMs?: number,
  forRun = false,
  output: 'stream' | 'buffered' = 'stream',
): Promise<MxcProcess> {
  if (stateAwareSandboxProcessFactory !== undefined) {
    return stateAwareSandboxProcessFactory(requestJson, experimental, timeoutMs, forRun, output);
  }
  ensureSupportedNodeVersion();
  const driver = await createStateAwareStreamingDriverAsync(
    requestJson,
    experimental,
    getStreamingNative(),
    nodeStreamFactory,
    forRun,
    output,
  );
  return createSandboxProcess(driver, timeoutMs);
}
