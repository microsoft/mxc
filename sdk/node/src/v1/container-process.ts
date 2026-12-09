// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import type { Readable, Writable } from 'node:stream';
import { destroyNativeStream } from '../bindings/native-stdio.js';
import type { ExecutionMetadata } from './types.js';

export interface WaitResult {
  exitCode: number;
  timedOut: boolean;
}

export interface NativeLifecycleStatus extends WaitResult {
  running: boolean;
}

export interface NativeLifecycleDriver {
  /** OS process ID for process-based backends; `0` when none is exposed. */
  readonly id: number;
  readonly standardInput: Writable | null;
  readonly standardOutput: Readable | null;
  readonly standardError: Readable | null;
  poll(): NativeLifecycleStatus;
  wait(): Promise<WaitResult>;
  warnings(): readonly string[];
  outputMetadata(): ExecutionMetadata | undefined;
  kill(): void;
  killForTimeout(): void;
  free(): Promise<void>;
}

const POLL_INTERVAL_MS = 100;
type ProcessPhase = 'active' | 'settling' | 'terminal' | 'disposed';

export interface LifecycleScheduler {
  now(): number;
  schedule(callback: () => void, delayMs: number): unknown;
  cancel(handle: unknown): void;
}

const defaultScheduler: LifecycleScheduler = {
  now: () => performance.now(),
  schedule: (callback, delayMs) => setTimeout(callback, delayMs),
  cancel: (handle) => clearTimeout(handle as NodeJS.Timeout),
};

type BackgroundErrorReporter = (error: Error) => void;

const defaultBackgroundErrorReporter: BackgroundErrorReporter = (error) => {
  process.emitWarning(
    `native sandbox cleanup failed: ${error.message}`,
    {
      code: 'MXC_NATIVE_CLEANUP_FAILED',
      detail: error.stack,
    },
  );
};

function asError(error: unknown): Error {
  return error instanceof Error ? error : new Error(String(error));
}

function isExpectedStdinClosure(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return code === 'EPIPE' ||
    code === 'ECONNRESET' ||
    code === 'ERR_STREAM_DESTROYED' ||
    code === 'EOF';
}

/**
 * A container process whose stdio is backed by native Node streams.
 *
 * Rust retains lifecycle ownership; Node owns the transferred native stdio
 * endpoints and provides their normal buffering and backpressure.
 *
 * Access each output stream before calling {@link wait}. Waiting drains
 * any untaken output internally, and subsequent access to that stream throws.
 * Output metadata is populated only after terminal settling completes.
 */
export class MxcProcess {
  /**
   * OS process ID for process-based backends.
   *
   * Returns `0` for backends that do not expose a meaningful host process ID.
   */
  readonly id: number;

  private readonly inputStream: Writable | null;
  private readonly outputStream: Readable | null;
  private readonly errorOutputStream: Readable | null;
  private inputTaken = false;
  private outputTaken = false;
  private errorTaken = false;
  private outputDrained = false;
  private errorDrained = false;
  private phase: ProcessPhase = 'active';
  private killRequested = false;
  private warningsValue: readonly string[];
  private metadataValue: ExecutionMetadata | undefined;
  private resolveWait!: (result: WaitResult) => void;
  private rejectWait!: (error: Error) => void;
  private readonly waitPromise: Promise<WaitResult>;
  private pollTimer: unknown;
  private readonly deadline: number | undefined;

  constructor(
    private readonly driver: NativeLifecycleDriver,
    timeoutMs?: number,
    private readonly scheduler: LifecycleScheduler = defaultScheduler,
    private readonly reportBackgroundError: BackgroundErrorReporter =
      defaultBackgroundErrorReporter,
  ) {
    this.id = driver.id;
    this.inputStream = driver.standardInput;
    this.outputStream = driver.standardOutput;
    this.errorOutputStream = driver.standardError;
    this.warningsValue = driver.warnings();
    this.deadline = timeoutMs !== undefined && timeoutMs > 0
      ? this.scheduler.now() + timeoutMs
      : undefined;
    this.waitPromise = new Promise<WaitResult>((resolve, reject) => {
      this.resolveWait = resolve;
      this.rejectWait = reject;
    });
    void this.waitPromise.catch(() => {});
    this.inputStream?.on('error', (error) => {
      if (!isExpectedStdinClosure(error)) {
        this.handleStreamError(asError(error));
      }
    });
    this.outputStream?.on(
      'error',
      (error) => this.handleStreamError(asError(error)),
    );
    this.errorOutputStream?.on(
      'error',
      (error) => this.handleStreamError(asError(error)),
    );
    this.poll();
  }

  /**
   * Returns stdin and transfers responsibility for closing it to the caller.
   * Returns `null` when the selected backend does not expose stdin.
   */
  get standardInput(): Writable | null {
    this.throwIfDisposed();
    this.inputTaken = true;
    return this.inputStream;
  }

  /**
   * Returns stdout unless {@link wait} already began draining it
   * internally.
   */
  get standardOutput(): Readable | null {
    this.throwIfDisposed();
    if (this.outputDrained) {
      throw new Error(
        'standard output is unavailable because wait() began draining it; ' +
        'access the stream before awaiting process completion',
      );
    }
    this.outputTaken = true;
    return this.outputStream;
  }

  /**
   * Returns stderr unless {@link wait} already began draining it
   * internally.
   */
  get standardError(): Readable | null {
    this.throwIfDisposed();
    if (this.errorDrained) {
      throw new Error(
        'standard error is unavailable because wait() began draining it; ' +
        'access the stream before awaiting process completion',
      );
    }
    this.errorTaken = true;
    return this.errorOutputStream;
  }

  /** Warnings collected during spawn and refreshed after terminal settling. */
  get warnings(): readonly string[] {
    return this.warningsValue;
  }

  /** Structured output populated only after terminal settling completes. */
  get outputMetadata(): ExecutionMetadata | undefined {
    return this.metadataValue;
  }

  /**
   * Waits for process completion. Untaken stdin is closed and untaken output
   * streams are drained internally to prevent pipe-buffer deadlocks. The
   * native process handle is released before the promise resolves.
   */
  wait(): Promise<WaitResult> {
    this.throwIfDisposed();
    if (
      !this.inputTaken &&
      this.inputStream !== null &&
      !this.inputStream.destroyed
    ) {
      this.inputStream.end();
    }
    if (!this.outputTaken) this.drainOutput();
    if (!this.errorTaken) this.drainError();
    return this.waitPromise;
  }

  /**
   * Kill the child and its process tree where supported. What stops and when
   * depends on the backend. In an existing IsolationSession, only MXC's `cmd.exe`
   * wrapper is targeted; the requested command and its children may keep running
   * until the session is stopped.
   */
  kill(): void {
    this.throwIfDisposed();
    if (this.phase !== 'active' || this.killRequested) return;
    this.driver.kill();
    this.killRequested = true;
  }

  protected runWhileActive(operation: () => void): void {
    this.throwIfDisposed();
    if (this.phase !== 'active') {
      throw new Error('sandbox process is no longer active');
    }
    operation();
  }

  dispose(): void {
    if (this.isDisposed()) return;
    const previousPhase = this.phase;
    this.phase = 'disposed';
    let firstError: Error | undefined;
    if (previousPhase === 'active' && !this.killRequested) {
      try {
        this.driver.kill();
        this.killRequested = true;
      } catch (error) {
        firstError = asError(error);
      }
    }
    this.stopPolling();
    destroyNativeStream(this.inputStream);
    destroyNativeStream(this.outputStream);
    destroyNativeStream(this.errorOutputStream);
    if (previousPhase === 'active') {
      void this.cleanupDisposedProcess();
    }
    if (previousPhase !== 'terminal') {
      this.rejectWait(new Error('sandbox process was disposed before completion'));
    }
    if (firstError !== undefined) throw firstError;
  }

  private poll(): void {
    if (this.phase !== 'active') return;
    let status: NativeLifecycleStatus;
    try {
      status = this.driver.poll();
    } catch (error) {
      this.fail(asError(error));
      return;
    }
    if (!status.running) {
      this.settle(false);
      return;
    }
    if (this.deadline !== undefined && this.scheduler.now() >= this.deadline) {
      this.finishAfterTimeout();
      return;
    }
    const now = this.scheduler.now();
    const remaining = this.deadline === undefined
      ? undefined
      : Math.max(0, this.deadline - now);
    const delay = remaining === undefined
      ? POLL_INTERVAL_MS
      : Math.min(POLL_INTERVAL_MS, remaining);
    this.pollTimer = this.scheduler.schedule(() => this.poll(), delay);
  }

  private finishAfterTimeout(): void {
    let status: NativeLifecycleStatus;
    try {
      status = this.driver.poll();
    } catch (error) {
      this.fail(asError(error));
      return;
    }
    if (!status.running) {
      this.settle(false);
      return;
    }
    if (!this.beginSettling()) return;
    try {
      this.driver.killForTimeout();
    } catch (killError) {
      try {
        if (!this.driver.poll().running) {
          void this.finalize(true);
          return;
        }
      } catch {
        // Preserve the timeout-kill failure; freeing the handle still kills.
      }
      void this.finalize(undefined, asError(killError));
      return;
    }
    void this.finalize(true);
  }

  private beginSettling(): boolean {
    if (this.phase !== 'active') return false;
    this.phase = 'settling';
    this.stopPolling();
    return true;
  }

  private async finalize(
    timedOut?: boolean,
    initialError?: Error,
  ): Promise<void> {
    let result: WaitResult | undefined;
    let error = initialError;
    if (error === undefined) {
      try {
        const nativeResult = await this.driver.wait();
        result = {
          exitCode: nativeResult.exitCode,
          timedOut: timedOut === true || nativeResult.timedOut,
        };
      } catch (cause) {
        error = asError(cause);
      }
    }
    try {
      this.warningsValue = this.driver.warnings();
    } catch (cause) {
      error ??= asError(cause);
    }
    try {
      this.metadataValue = this.driver.outputMetadata();
    } catch (cause) {
      error ??= asError(cause);
    }

    try {
      await this.driver.free();
    } catch (cause) {
      error ??= asError(cause);
    }

    if (this.isDisposed()) return;
    this.phase = 'terminal';
    if (error !== undefined) {
      this.rejectWait(error);
    } else {
      this.resolveWait(result!);
    }
  }

  private stopPolling(): void {
    if (this.pollTimer !== undefined) {
      this.scheduler.cancel(this.pollTimer);
      this.pollTimer = undefined;
    }
  }

  // A native wait here would write a denial report the caller never sees.
  // Freeing the handle still runs the backend's cleanup.
  private async cleanupDisposedProcess(): Promise<void> {
    try {
      await this.driver.free();
    } catch (error) {
      try {
        this.reportBackgroundError(asError(error));
      } catch {
        // Diagnostics must not make synchronous disposal fail later.
      }
    }
  }

  private isDisposed(): boolean {
    return this.phase === 'disposed';
  }

  private handleStreamError(error: Error): void {
    this.fail(error);
  }

  private drainOutput(): void {
    this.outputDrained = true;
    this.outputStream?.resume();
  }

  private drainError(): void {
    this.errorDrained = true;
    this.errorOutputStream?.resume();
  }

  private throwIfDisposed(): void {
    if (this.phase === 'disposed') {
      throw new Error('sandbox process has been disposed');
    }
  }

  private settle(timedOut: boolean): void {
    if (this.beginSettling()) {
      void this.finalize(timedOut);
    }
  }

  private fail(error: Error): void {
    if (this.beginSettling()) {
      void this.finalize(undefined, error);
    }
  }
}
