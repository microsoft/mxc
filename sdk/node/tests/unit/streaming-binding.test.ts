// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from 'node:assert';
import { PassThrough, type Readable, type Writable } from 'node:stream';
import { describe, it } from 'node:test';
import {
  createStateAwareStreamingDriver,
  createStateAwareStreamingDriverAsync,
  createInheritedStdioDriverFromJson,
  createStreamingDriver,
  createStreamingDriverFromJson,
  type StreamingNativeFacade,
} from '../../src/bindings/streaming.js';
import {
  createNodeStreamFactory,
  supportsNativeStdio,
  type NodeStreamDependencies,
  type NativeStreamFactory,
} from '../../src/bindings/native-stdio.js';
import {
  createAbiErrorDetail,
  type AbiErrorDetail,
} from '../../src/bindings/native-error.js';
import { PolicyFailureVersions } from '../../src/v1/dev/policy-failures.js';
import { MxcError } from '../../src/v1/errors.js';

class FakeNative implements StreamingNativeFacade {
  readonly handle = {};
  readonly closedHandles: Array<number | bigint> = [];
  readonly freedStrings: unknown[] = [];
  closeFailureHandle: number | bigint | undefined;
  spawnStatus = 0;
  spawnRequest: string | undefined;
  spawnExperimental: number | undefined;
  spawnError: Partial<AbiErrorDetail> | undefined;
  spawnCount = 0;
  deferSpawn = false;
  spawnFailure: Error | undefined;
  readonly pendingSpawns: Array<{
    outHandle: unknown[];
    completion: (error: Error | null, status: number) => void;
  }> = [];
  takeStatus = 0;
  killCount = 0;
  timeoutKillCount = 0;
  waitCount = 0;
  freeCount = 0;
  freeErrorCount = 0;
  readonly freedErrors: AbiErrorDetail[] = [];
  tryWaitStatus = 0;
  waitStatus = 0;
  readonly tryWaitDetails: AbiErrorDetail[] = [];
  readonly waitDetails: AbiErrorDetail[] = [];
  private readonly freedErrorIdentities = new Set<AbiErrorDetail>();
  warningsStatus = 0;
  outputMetadataStatus = 0;
  deferWait = false;
  pendingWait:
    | {
      exit: number[];
      timedOut: number[];
      error: AbiErrorDetail;
      completion: (error: Error | null, status: number) => void;
    }
    | undefined;
  stdinHandle: number | bigint = 11;
  stdoutHandle: number | bigint = 12;
  stderrHandle: number | bigint = 13;
  stateAwareRequest: string | undefined;
  stateAwareExperimental: number | undefined;
  stateAwareForRunCount = 0;
  stateAwareBuffered = false;
  spawnWithInheritedStdioCount = 0;

  spawnSync(
    _request: string,
    _experimental: number,
    outHandle: unknown[],
    _error: unknown,
  ): number {
    outHandle[0] = this.handle;
    return this.spawnStatus;
  }

  spawn(
    request: string,
    experimental: number,
    outHandle: unknown[],
    error: AbiErrorDetail,
    completion: (error: Error | null, status: number) => void,
  ): void {
    this.spawnRequest = request;
    this.spawnExperimental = experimental;
    Object.assign(error, this.spawnError);
    this.spawnCount += 1;
    if (this.spawnFailure !== undefined) {
      const failure = this.spawnFailure;
      queueMicrotask(() => completion(failure, 0));
      return;
    }

    if (this.deferSpawn) {
      this.pendingSpawns.push({ outHandle, completion });
      return;
    }
    queueMicrotask(() => {
      outHandle[0] = this.handle;
      completion(null, this.spawnStatus);
    });
  }

  completeSpawn(index = 0, handle: unknown = this.handle): void {
    const pending = this.pendingSpawns[index];
    assert.notStrictEqual(pending, undefined);
    this.pendingSpawns.splice(index, 1);
    pending.outHandle[0] = handle;
    pending.completion(null, this.spawnStatus);
  }

  spawnWithInheritedStdio(
    request: string,
    experimental: number,
    outHandle: unknown[],
    error: AbiErrorDetail,
    completion: (error: Error | null, status: number) => void,
  ): void {
    this.spawnWithInheritedStdioCount += 1;
    this.spawn(request, experimental, outHandle, error, completion);
  }

  stateAwareExecAsync(
    request: string,
    experimental: number,
    outHandle: unknown[],
    error: AbiErrorDetail,
    completion: (error: Error | null, status: number) => void,
  ): void {
    this.stateAwareRequest = request;
    this.stateAwareExperimental = experimental;
    this.spawn(request, experimental, outHandle, error, completion);
  }

  stateAwareExecForRunAsync(
    request: string,
    experimental: number,
    outHandle: unknown[],
    error: AbiErrorDetail,
    completion: (error: Error | null, status: number) => void,
  ): void {
    this.stateAwareForRunCount += 1;
    this.stateAwareExecAsync(request, experimental, outHandle, error, completion);
  }

  stateAwareExecBufferedAsync(
    request: string,
    experimental: number,
    outHandle: unknown[],
    error: AbiErrorDetail,
    completion: (error: Error | null, status: number) => void,
  ): void {
    this.stateAwareBuffered = true;
    this.stateAwareExecAsync(request, experimental, outHandle, error, completion);
  }

  stateAwareExec(
    request: string,
    experimental: number,
    outHandle: unknown[],
    _error: unknown,
  ): number {
    this.stateAwareRequest = request;
    this.stateAwareExperimental = experimental;
    outHandle[0] = this.handle;
    return this.spawnStatus;
  }

  id(): number {
    return 23;
  }

  takeNativeStdio(_handle: unknown, stdio: {
    stdin_handle: number | bigint;
    stdout_handle: number | bigint;
    stderr_handle: number | bigint;
  }): number {
    stdio.stdin_handle = this.stdinHandle;
    stdio.stdout_handle = this.stdoutHandle;
    stdio.stderr_handle = this.stderrHandle;
    return this.takeStatus;
  }

  closeNativePipe(handle: number | bigint): void {
    this.closedHandles.push(handle);
    if (handle === this.closeFailureHandle) {
      throw new Error(`closing ${handle} failed`);
    }
  }

  tryWait(
    _handle: unknown,
    exit: number[],
    running: number[],
    timedOut: number[],
    error: AbiErrorDetail,
  ): number {
    this.tryWaitDetails.push(error);
    exit[0] = 0;
    running[0] = 1;
    timedOut[0] = 0;
    this.fillWaitError(error, this.tryWaitStatus);
    return this.tryWaitStatus;
  }

  wait(
    _handle: unknown,
    exit: number[],
    timedOut: number[],
    error: AbiErrorDetail,
    completion: (error: Error | null, status: number) => void,
  ): void {
    this.waitCount += 1;
    this.waitDetails.push(error);
    this.fillWaitError(error, this.waitStatus);
    if (this.deferWait) {
      this.pendingWait = { exit, timedOut, error, completion };
      return;
    }
    queueMicrotask(() => {
      exit[0] = 0;
      timedOut[0] = 0;
      completion(null, this.waitStatus);
    });
  }

  completeWait(exitCode = 0, timedOut = false): void {
    const pending = this.pendingWait;
    assert.notStrictEqual(pending, undefined);
    this.pendingWait = undefined;
    pending!.exit[0] = exitCode;
    pending!.timedOut[0] = timedOut ? 1 : 0;
    pending!.completion(null, this.waitStatus);
  }

  kill(): number {
    this.killCount += 1;
    return 0;
  }

  killForTimeout(): number {
    this.timeoutKillCount += 1;
    return 0;
  }

  warningsJson(_handle: unknown, out: unknown[]): number {
    out[0] = null;
    return this.warningsStatus;
  }

  outputMetadataJson(_handle: unknown, out: unknown[]): number {
    out[0] = null;
    return this.outputMetadataStatus;
  }

  free(_handle: unknown, completion: (error: Error | null) => void): void {
    this.freeCount += 1;
    queueMicrotask(() => completion(null));
  }

  freeError(error: AbiErrorDetail): void {
    assert.strictEqual(this.freedErrorIdentities.has(error), false, 'error detail freed twice');
    this.freedErrorIdentities.add(error);
    this.freeErrorCount += 1;
    this.freedErrors.push({ ...error });
    Object.assign(error, createAbiErrorDetail());
  }

  freeString(value: unknown): void {
    this.freedStrings.push(value);
  }

  private fillWaitError(error: AbiErrorDetail, status: number): void {
    assert.deepStrictEqual(error, createAbiErrorDetail());
    if (status === 0) return;
    error.message = Buffer.from('test process wait failed\0');
    error.operation = Buffer.from('TestSandbox.Wait\0');
    error.nativeCode = Buffer.from('0x80004005\0');
    error.remediation = Buffer.from('Retry the test process wait.\0');
    error.detailsJson = Buffer.from('{"phase":"wait"}\0');
  }
}

class FakeStreams implements NativeStreamFactory {
  readonly readableHandles: Array<number | bigint> = [];
  readonly writableHandles: Array<number | bigint> = [];
  readonly readableStreams: PassThrough[] = [];
  readonly writableStreams: PassThrough[] = [];
  failHandle: number | bigint | undefined;

  constructor(readonly platform: NodeJS.Platform = 'linux') {}

  readable(handle: number | bigint): Readable {
    if (handle === this.failHandle) {
      throw new Error('readable construction failed');
    }
    this.readableHandles.push(handle);
    const stream = new PassThrough();
    this.readableStreams.push(stream);
    return stream;
  }

  writable(handle: number | bigint): Writable {
    if (handle === this.failHandle) {
      throw new Error('writable construction failed');
    }
    this.writableHandles.push(handle);
    const stream = new PassThrough();
    this.writableStreams.push(stream);
    return stream;
  }
}

describe('native streaming binding ownership', () => {
  it('preserves structured creation errors and frees their JSON only with the out-error', async () => {
    const request = ' { "version":"1.1.0-alpha","process":{"commandLine":"echo"} } ';
    for (const json of [
      `{"policyFailures":{"formatVersion":${PolicyFailureVersions.Format},"results":[]},"backendDetail":"retained"}`,
      '{',
    ]) {
      const native = new FakeNative();
      native.spawnStatus = 11;
      native.spawnError = { detailsJson: Buffer.from(json + '\0') };
      await assert.rejects(
        createStreamingDriverFromJson(request, native, new FakeStreams(), true),
        json === '{'
          ? { code: 'backend_error', message: 'native runtime returned malformed error details' }
          : { code: 'policy_validation', details: { ffiStatus: 11, ...JSON.parse(json) } },
      );
      assert.strictEqual(native.spawnRequest, request);
      assert.strictEqual(native.spawnExperimental, 1);
      assert.strictEqual(native.spawnCount, 1);
      assert.strictEqual(native.spawnWithInheritedStdioCount, 0);
      assert.strictEqual(native.freeErrorCount, 1);
      assert.strictEqual(native.freeCount, 0);
      assert.deepStrictEqual(native.freedStrings, []);
      assert.strictEqual(native.freedErrors[0].detailsJson, native.spawnError.detailsJson);
    }
  });

  it('awaits native state-aware spawn without using synchronous dispatch', async () => {
    const native = new FakeNative();
    native.deferSpawn = true;
    const requestJson = '{"phase":"exec","sandboxId":"iso:abc"}';
    const streams = new FakeStreams();
    const pending = createStateAwareStreamingDriverAsync(
      requestJson,
      true,
      native,
      streams,
    );

    assert.strictEqual(native.pendingSpawns.length, 1);
    assert.strictEqual(native.stateAwareRequest, requestJson);
    assert.strictEqual(native.stateAwareExperimental, 1);
    native.completeSpawn();

    const driver = await pending;
    assert.strictEqual(driver.id, 23);
    assert.deepStrictEqual(streams.writableHandles, [11]);
    await driver.free();
    assert.strictEqual(native.freeCount, 1);
    assert.strictEqual(native.stateAwareForRunCount, 0);
  });

  it('starts a captured state-aware exec through the for-run entry point', async () => {
    const native = new FakeNative();
    const requestJson = '{"phase":"exec","sandboxId":"wslc:abc"}';
    const driver = await createStateAwareStreamingDriverAsync(
      requestJson,
      false,
      native,
      new FakeStreams(),
      true,
    );

    assert.strictEqual(native.stateAwareForRunCount, 1);
    assert.strictEqual(native.stateAwareRequest, requestJson);
    assert.strictEqual(native.stateAwareExperimental, 0);
    await driver.free();
  });

  it('propagates native asynchronous state-aware spawn failures', async () => {
    const native = new FakeNative();
    native.spawnFailure = new Error('async native dispatch failed');
    await assert.rejects(
      createStateAwareStreamingDriverAsync(
        '{"phase":"exec","sandboxId":"iso:abc"}',
        false,
        native,
        new FakeStreams(),
      ),
      /async native dispatch failed/,
    );
    assert.strictEqual(native.freeCount, 0);
  });

  it('passes exact one-shot JSON to asynchronous native spawn', async () => {
    const native = new FakeNative();
    const request = {
      version: '1.0.0' as const,
      containment: 'process' as const,
      sandboxId: 'node-exact-spawn',
      process: { commandLine: 'echo exact-json' },
    };

    const streams = new FakeStreams();
    const driver = await createStreamingDriver(
      request,
      native,
      streams,
    );

    assert.strictEqual(native.spawnRequest, JSON.stringify(request));
    assert.strictEqual(native.spawnExperimental, 0);
    assert.strictEqual(native.spawnCount, 1);
    assert.deepStrictEqual(streams.writableHandles, [11]);
    await driver.free();
  });

  it('dispatches an inherited-stdio spawn through its own native entry point', async () => {
    const native = new FakeNative();
    native.takeStatus = 4;
    const requestJson = '{"version":"1.1.0-alpha","process":{"commandLine":"exit 0"}}';

    const driver = await createInheritedStdioDriverFromJson(
      requestJson,
      native,
      true,
    );

    assert.strictEqual(native.spawnWithInheritedStdioCount, 1);
    assert.strictEqual(native.spawnRequest, requestJson);
    assert.strictEqual(native.spawnExperimental, 1);
    assert.strictEqual(driver.standardInput, null);
    assert.strictEqual(driver.standardOutput, null);
    assert.strictEqual(driver.standardError, null);
    await driver.free();
  });

  it('dispatches state-aware exec through the native entry point', async () => {
    const native = new FakeNative();
    const streams = new FakeStreams();
    const requestJson = '{"phase":"exec","sandboxId":"iso:abc"}';

    const driver = createStateAwareStreamingDriver(
      requestJson,
      true,
      native,
      streams,
    );

    assert.strictEqual(native.stateAwareRequest, requestJson);
    assert.strictEqual(native.stateAwareExperimental, 1);
    assert.strictEqual(driver.id, 23);
    assert.deepStrictEqual(streams.writableHandles, [11]);
    assert.deepStrictEqual(streams.readableHandles, [12, 13]);
    await driver.free();
    assert.strictEqual(native.freeCount, 1);
  });

  it('dispatches buffered lifecycle execution to the capture ABI entry point', async () => {
    const native = new FakeNative();
    const factory = new FakeStreams();
    const driver = await createStateAwareStreamingDriverAsync('request', false, native, factory, false, 'buffered');
    assert.strictEqual(native.stateAwareBuffered, true);
    await driver.free();
  });

  it('passes disabled experimental authorization as zero', async () => {
    const native = new FakeNative();
    const driver = createStateAwareStreamingDriver(
      '{"phase":"exec"}',
      false,
      native,
      new FakeStreams(),
    );

    assert.strictEqual(native.stateAwareExperimental, 0);
    await driver.free();
  });

  it('frees native error detail when state-aware exec dispatch fails', () => {
    const native = new FakeNative();
    native.spawnStatus = 12;

    assert.throws(
      () => createStateAwareStreamingDriver(
        '{"phase":"exec"}',
        true,
        native,
        new FakeStreams(),
      ),
      /native runtime failed/,
    );
    assert.strictEqual(native.stateAwareExperimental, 1);
    assert.strictEqual(native.freeErrorCount, 1);
    assert.strictEqual(native.freeCount, 0);
  });

  it('passes raw Windows handles directly to the stream factory', async () => {
    const native = new FakeNative();
    native.stdinHandle = 0x100000001n;
    native.stdoutHandle = 0x100000002n;
    native.stderrHandle = 0x100000003n;
    const streams = new FakeStreams('win32');

    const driver = await createStreamingDriver(
      {} as never,
      native,
      streams,
    );

    assert.deepStrictEqual(streams.writableHandles, [0x100000001n]);
    assert.deepStrictEqual(
      streams.readableHandles,
      [0x100000002n, 0x100000003n],
    );
    assert.deepStrictEqual(native.closedHandles, []);
    await driver.free();
  });

  it('creates one owning stream per endpoint with the correct direction', async () => {
    const native = new FakeNative();
    const streams = new FakeStreams();

    const driver = await createStreamingDriver(
      {} as never,
      native,
      streams,
    );

    assert.strictEqual(driver.id, 23);
    assert.deepStrictEqual(streams.writableHandles, [11]);
    assert.deepStrictEqual(streams.readableHandles, [12, 13]);
    assert.deepStrictEqual(native.closedHandles, []);
    await driver.free();
    assert.strictEqual(native.freeCount, 1);
  });

  it('waits off-thread and returns the native terminal result', async () => {
    const native = new FakeNative();
    native.deferWait = true;
    const driver = await createStreamingDriver(
      {} as never,
      native,
      new FakeStreams(),
    );

    const wait = driver.wait();
    await Promise.resolve();

    assert.strictEqual(native.waitCount, 1);

    native.completeWait(31, true);

    assert.deepStrictEqual(await wait, { exitCode: 31, timedOut: true });
    assert.strictEqual(native.freeErrorCount, 1);
    await driver.free();
    assert.strictEqual(native.freeCount, 1);
  });

  it('decodes and frees a structured polling failure', async () => {
    const native = new FakeNative();
    native.tryWaitStatus = 4;
    const driver = await createStreamingDriver(
      {} as never,
      native,
      new FakeStreams(),
    );

    assert.throws(
      () => driver.poll(),
      (error: unknown) => {
        assert.ok(error instanceof MxcError);
        assert.strictEqual(error.code, 'backend_unavailable');
        assert.strictEqual(error.message, 'test process wait failed');
        assert.strictEqual(error.operation, 'TestSandbox.Wait');
        assert.strictEqual(error.nativeCode, '0x80004005');
        assert.strictEqual(error.remediation, 'Retry the test process wait.');
        assert.deepStrictEqual(error.details, { phase: 'wait', ffiStatus: 4 });
        return true;
      },
    );
    assert.strictEqual(native.tryWaitDetails.length, 1);
    assert.strictEqual(native.freeErrorCount, 1);
    await driver.free();
  });

  it('decodes and frees a structured blocking-wait failure', async () => {
    const native = new FakeNative();
    native.waitStatus = 4;
    const driver = await createStreamingDriver(
      {} as never,
      native,
      new FakeStreams(),
    );

    await assert.rejects(
      driver.wait(),
      (error: unknown) => {
        assert.ok(error instanceof MxcError);
        assert.strictEqual(error.code, 'backend_unavailable');
        assert.strictEqual(error.message, 'test process wait failed');
        assert.strictEqual(error.operation, 'TestSandbox.Wait');
        assert.strictEqual(error.nativeCode, '0x80004005');
        assert.strictEqual(error.remediation, 'Retry the test process wait.');
        assert.deepStrictEqual(error.details, { phase: 'wait', ffiStatus: 4 });
        return true;
      },
    );
    assert.strictEqual(native.waitDetails.length, 1);
    assert.strictEqual(native.freeErrorCount, 1);
    await driver.free();
  });

  it('uses and frees a fresh error detail for each wait operation', async () => {
    const native = new FakeNative();
    const driver = await createStreamingDriver(
      {} as never,
      native,
      new FakeStreams(),
    );

    driver.poll();
    driver.poll();
    await driver.wait();

    assert.strictEqual(native.tryWaitDetails.length, 2);
    assert.notStrictEqual(native.tryWaitDetails[0], native.tryWaitDetails[1]);
    assert.notStrictEqual(native.tryWaitDetails[1], native.waitDetails[0]);
    assert.strictEqual(native.freeErrorCount, 3);
    await driver.free();
  });

  it('treats platform-specific missing endpoint sentinels as absent', async () => {
    const unixNative = new FakeNative();
    unixNative.stdinHandle = -1;
    unixNative.stderrHandle = -1n;
    const unixStreams = new FakeStreams();
    const unixDriver = await createStreamingDriver(
      {} as never,
      unixNative,
      unixStreams,
    );

    assert.strictEqual(unixDriver.standardInput, null);
    assert.strictEqual(unixDriver.standardError, null);
    assert.deepStrictEqual(unixStreams.readableHandles, [12]);
    await unixDriver.free();

    const windowsNative = new FakeNative();
    windowsNative.stdinHandle = 0n;
    windowsNative.stderrHandle = 0;
    const windowsStreams = new FakeStreams('win32');
    const windowsDriver = await createStreamingDriver(
      {} as never,
      windowsNative,
      windowsStreams,
    );

    assert.strictEqual(windowsDriver.standardInput, null);
    assert.strictEqual(windowsDriver.standardError, null);
    assert.deepStrictEqual(windowsStreams.readableHandles, [12]);
    await windowsDriver.free();
  });

  it('closes the failed and remaining handles when stream construction fails', async () => {
    const native = new FakeNative();
    const streams = new FakeStreams();
    streams.failHandle = 12;

    await assert.rejects(
      createStreamingDriver({} as never, native, streams),
      /readable construction failed/,
    );

    assert.deepStrictEqual(native.closedHandles, [12, 13]);
    assert.strictEqual(streams.writableStreams[0].destroyed, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.strictEqual(native.freeCount, 1);
  });

  it('continues rollback when closing one remaining raw handle fails', async () => {
    const native = new FakeNative();
    native.closeFailureHandle = 12;
    const streams = new FakeStreams();
    streams.failHandle = 12;

    await assert.rejects(
      createStreamingDriver({} as never, native, streams),
      /rollback was incomplete/,
    );

    assert.deepStrictEqual(native.closedHandles, [12, 13]);
    assert.strictEqual(streams.writableStreams[0].destroyed, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.strictEqual(native.freeCount, 1);
  });

  it('frees the sandbox when native stdio transfer fails', async () => {
    const native = new FakeNative();
    native.takeStatus = 12;

    await assert.rejects(
      createStreamingDriver(
        {} as never,
        native,
        new FakeStreams(),
      ),
      /taking native stdio failed/,
    );

    await new Promise((resolve) => setImmediate(resolve));
    assert.strictEqual(native.freeCount, 1);
  });

  it('frees native error detail when spawn fails', async () => {
    const native = new FakeNative();
    native.spawnStatus = 12;

    await assert.rejects(
      createStreamingDriver(
        {} as never,
        native,
        new FakeStreams(),
      ),
      /native runtime failed/,
    );

    assert.strictEqual(native.freeErrorCount, 1);
    assert.strictEqual(native.freeCount, 0);
  });

  it('spawns off-thread so the event loop keeps running', async () => {
    const native = new FakeNative();
    native.deferSpawn = true;

    let settled = false;
    const pending = createStreamingDriver(
      {} as never,
      native,
      new FakeStreams(),
    ).then((driver) => {
      settled = true;
      return driver;
    });

    await new Promise((resolve) => setImmediate(resolve));
    assert.strictEqual(native.spawnCount, 1);
    assert.strictEqual(settled, false);

    native.completeSpawn();
    const driver = await pending;
    assert.strictEqual(driver.id, 23);
    await driver.free();
  });

  it('surfaces a rejected native spawn invocation', async () => {
    const native = new FakeNative();
    native.spawnFailure = new Error('native invocation failed');

    await assert.rejects(
      createStreamingDriver({} as never, native, new FakeStreams()),
      /native invocation failed/,
    );

    assert.strictEqual(native.freeErrorCount, 0);
    assert.strictEqual(native.freeCount, 0);
  });

  it('keeps concurrent spawns on their own handles when they finish out of order', async () => {
    const native = new FakeNative();
    native.deferSpawn = true;

    const first = createStreamingDriver({} as never, native, new FakeStreams());
    const second = createStreamingDriver({} as never, native, new FakeStreams());
    await new Promise((resolve) => setImmediate(resolve));
    assert.strictEqual(native.spawnCount, 2);

    native.completeSpawn(1, {});
    native.completeSpawn(0, native.handle);

    const secondDriver = await second;
    const firstDriver = await first;
    assert.strictEqual(secondDriver.id, 23);
    assert.strictEqual(firstDriver.id, 23);
    await Promise.all([firstDriver.free(), secondDriver.free()]);
    assert.strictEqual(native.freeCount, 2);
  });

  it('surfaces native process-data read failures', async () => {
    const native = new FakeNative();
    native.warningsStatus = 12;
    native.outputMetadataStatus = 12;
    const driver = await createStreamingDriver(
      {} as never,
      native,
      new FakeStreams(),
    );

    assert.throws(
      () => driver.warnings(),
      /reading sandbox process warnings failed/,
    );
    assert.throws(
      () => driver.outputMetadata(),
      /reading sandbox process output metadata failed/,
    );
    await driver.free();
  });
});

describe('native Node stream construction', () => {
  it('constructs owning Windows streams from the full native handle', () => {
    const calls: Array<{
      readonly direction: 'readable' | 'writable';
      readonly path: string;
      readonly options: unknown;
    }> = [];
    const dependencies: NodeStreamDependencies = {
      createReadStream(path, options) {
        calls.push({ direction: 'readable', path, options });
        return new PassThrough();
      },
      createWriteStream(path, options) {
        calls.push({ direction: 'writable', path, options });
        return new PassThrough();
      },
      createSocket() {
        throw new Error('Windows must not construct fd-backed sockets');
      },
    };
    const factory = createNodeStreamFactory('win32', dependencies);

    factory.writable(0x100000001n);
    factory.readable(0x100000002);

    assert.deepStrictEqual(calls, [
      {
        direction: 'writable',
        path: '',
        options: { autoClose: true, windowsHandle: 0x100000001n },
      },
      {
        direction: 'readable',
        path: '',
        options: { autoClose: true, windowsHandle: 0x100000002n },
      },
    ]);
  });

  it('constructs directional owning Unix sockets from validated descriptors', () => {
    const socketOptions: unknown[] = [];
    const dependencies: NodeStreamDependencies = {
      createReadStream() {
        throw new Error('Unix must not construct Windows read streams');
      },
      createWriteStream() {
        throw new Error('Unix must not construct Windows write streams');
      },
      createSocket(options) {
        socketOptions.push(options);
        return new PassThrough();
      },
    };
    const factory = createNodeStreamFactory('linux', dependencies);

    factory.writable(11n);
    factory.readable(12);

    assert.deepStrictEqual(socketOptions, [
      { fd: 11, readable: false, writable: true },
      { fd: 12, readable: true, writable: false },
    ]);
    assert.throws(
      () => factory.readable(Number.MAX_SAFE_INTEGER + 1),
      /invalid file descriptor/,
    );
  });
});

describe('native streaming Node version support', () => {
  it('enforces the platform-specific native stdio runtime ranges', () => {
    assert.strictEqual(supportsNativeStdio('win32', '24.20.9'), false);
    assert.strictEqual(supportsNativeStdio('win32', '24.21.0'), true);
    assert.strictEqual(supportsNativeStdio('win32', '24.21.1'), true);
    assert.strictEqual(supportsNativeStdio('win32', '25.0.0'), false);
    assert.strictEqual(supportsNativeStdio('win32', '25.9.0'), false);
    assert.strictEqual(supportsNativeStdio('win32', '26.7.0'), false);
    assert.strictEqual(supportsNativeStdio('win32', '26.8.0'), true);
    assert.strictEqual(supportsNativeStdio('win32', '27.0.0'), true);
    assert.strictEqual(supportsNativeStdio('win32', '23.99.99'), false);
    assert.strictEqual(supportsNativeStdio('win32', 'v24.21.0'), true);
    assert.strictEqual(supportsNativeStdio('win32', 'v26.8.0'), true);
    assert.strictEqual(supportsNativeStdio('win32', '26.8'), false);
    assert.strictEqual(supportsNativeStdio('win32', 'invalid'), false);
    assert.strictEqual(supportsNativeStdio('win32', '24.21beta'), false);
    assert.strictEqual(supportsNativeStdio('win32', '24.21.0.1'), false);
    assert.strictEqual(supportsNativeStdio('linux', '23.99.99'), false);
    assert.strictEqual(supportsNativeStdio('linux', '24.0.0'), true);
    assert.strictEqual(supportsNativeStdio('linux', '25.0.0'), true);
    assert.strictEqual(supportsNativeStdio('darwin', '23.99.99'), false);
    assert.strictEqual(supportsNativeStdio('darwin', '24.0.0'), true);
  });
});
