import * as os from 'os';
import * as fs from 'fs';
import * as path from 'path';
import { execSync, execFileSync, type ExecFileSyncOptionsWithStringEncoding } from 'child_process';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { Worker, type WorkerOptions } from 'node:worker_threads';
import {
  type AvailableBackend,
  type BackendCapability,
  BubblewrapNetworkSupport,
  ContainmentBackend,
  IsolationTier,
  PlatformSupport,
  UiCapabilitySupport,
} from './types.js';
import { diagLog } from '../diagnostic.js';
import { readAvailableBackendsJson } from '../bindings/probe.js';
import { isFullyQualifiedPath, unpackedAsarPath } from '../native-library.js';
import { MxcError } from './errors.js';

const discoveryBackends: readonly ContainmentBackend[] = [
  'processcontainer', 'windows_sandbox', 'wslc', 'lxc', 'microvm',
  'hyperlight', 'seatbelt', 'isolation_session', 'bubblewrap',
];
const discoveryCapabilities: readonly BackendCapability[] = [
  'captureDenials', 'filesystemDeniedPaths', 'filesystemEnumeratePaths',
  'ingressHostLoopbackAllow', 'proxyEnforcement',
  'identitylessLoopbackProxy',
];
const discoveryTiers: readonly IsolationTier[] = [
  'base-container', 'appcontainer-bfs', 'appcontainer-dacl',
];

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item: unknown) => typeof item === 'string');
}

/**
 * Read every host-available backend and its capabilities through in-process
 * mxc_ffi. Availability is advisory; not every reported backend is launchable
 * through the V1 creation API. Native failures and malformed results throw.
 */
export function getAvailableBackends(): AvailableBackend[] {
  return parseAvailableBackends(readAvailableBackendsJson());
}

/** @internal Pure projection of the native discovery payload. */
export function parseAvailableBackends(json: string): AvailableBackend[] {
  let payload: unknown;
  try {
    payload = JSON.parse(json);
  } catch (error) {
    throw new MxcError(
      'backend_error',
      `native backend discovery returned invalid JSON: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const malformed = (): never => {
    throw new MxcError('backend_error', 'native backend discovery returned malformed JSON');
  };
  if (!Array.isArray(payload)) return malformed();
  return payload.map((value: unknown) => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return malformed();
    const item = value as Record<string, unknown>;
    if (typeof item.backend !== 'string') return malformed();
    if (item.tier !== undefined && typeof item.tier !== 'string') return malformed();
    if (
      item.capabilities !== undefined &&
      !isStringArray(item.capabilities)
    ) return malformed();
    if (
      item.warnings !== undefined &&
      !isStringArray(item.warnings)
    ) return malformed();

    const match = <T extends string>(known: readonly T[], name: string): T | 'unknown' =>
      known.find(candidate => candidate === name) ?? 'unknown';
    return {
      backend: match(discoveryBackends, item.backend),
      ...(item.tier === undefined ? {} : { tier: match(discoveryTiers, item.tier) }),
      capabilities: item.capabilities === undefined ? [] :
        item.capabilities.map((name: string) => match(discoveryCapabilities, name)),
      warnings: item.warnings === undefined ? [] : item.warnings,
    };
  });
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.resolve(path.dirname(__filename), '..');
// This module is emitted as ESM, so there is no ambient CommonJS `require`;
// synthesize one bound to this file's URL for `require.resolve`.
const require = createRequire(import.meta.url);

/**
 * Resolves the SDK package root directory.
 * Uses require.resolve to find the package.json (works when the SDK is installed
 * in node_modules, even if the consuming code is bundled by esbuild/webpack).
 * Falls back to __dirname for local development (monorepo layout).
 */
function getSdkPackageRoot(): string {
  try {
    return path.dirname(require.resolve('@microsoft/mxc-sdk/package.json'));
  } catch {
    // Fallback: __dirname is dist/, so parent is package root
    return path.join(__dirname, '..');
  }
}

const bwrapProbeScriptDirectory = fs.existsSync(
  path.join(__dirname, 'bwrap-probe-worker.js'),
)
  ? __dirname
  : path.join(getSdkPackageRoot(), 'dist');
let windowsSandboxAvailableCache: boolean | undefined;
let wxcExecutableCache: { binDir: string | undefined; executable: string } | undefined;
let wxcExecutableVerifier = verifyWxcExecutable;

/**
 * Check if Windows Sandbox feature is enabled via DISM.
 * @returns true if the Containers-DisposableClientVM feature is enabled
 */
function isWindowsSandboxAvailable(): boolean {
  if (windowsSandboxAvailableCache !== undefined) {
    return windowsSandboxAvailableCache;
  }

  try {
    const output = execSync(
      'dism /online /get-featureinfo /featurename:Containers-DisposableClientVM',
      { encoding: 'utf-8', stdio: 'pipe', timeout: 10000 },
    );
    windowsSandboxAvailableCache = /State\s*:\s*Enabled/i.test(output);
  } catch {
    // `dism /online` typically requires elevation, so a non-elevated session
    // throws here and we can't distinguish "disabled" from "no permission".
    // Fall back to checking for the sandbox executable — Windows installs it
    // under System32 only when the Containers-DisposableClientVM feature is
    // enabled, and the path is readable without admin.
    const sandboxExe = path.join(
      process.env.SystemRoot || 'C:\\Windows',
      'System32',
      'WindowsSandbox.exe',
    );
    windowsSandboxAvailableCache = fs.existsSync(sandboxExe);
  }

  return windowsSandboxAvailableCache;
}

/**
 * Get platform support information.
 *
 * On Windows, this also invokes `wxc-exec --probe` to populate
 * `isolationTier`, the `isolationWarnings` array (if any), and portable UI
 * capability facts. On Linux, `unavailableReasons` contains per-backend
 * diagnostics for unavailable LXC or Bubblewrap backends, and — when
 * bubblewrap is available — `lxc-exec --available-backends` is invoked to
 * populate `bubblewrapNetwork`. macOS currently does not expose native probe
 * data. `uiCapabilities` is omitted outside Windows.
 *
 * **Synchronous.** Successful platform probes are cached, but Windows native
 * backend discovery is refreshed on each call. Failed Windows probes are
 * reported in `unavailableReasons` and retried. A failed macOS native probe
 * is reported in `reason` and retried.
 *
 * `bubblewrapNetwork` is the one field whose subject can change under a
 * running process, so a cached `proxyEnforcement: 'supported'` can go stale.
 * The runner re-probes at launch, so acting on a stale value costs a clear
 * error rather than a silently weaker sandbox.
 *
 * @returns Platform support details including available sandboxing methods
 */
export function getPlatformSupport(): PlatformSupport {
  if (cachedSupport !== null) {
    if (os.platform() === 'win32') {
      const { support, transientFailure } = refreshWindowsBackends(cachedSupport);
      if (!transientFailure) cachedSupport = support;
      return support;
    }
    return cachedSupport;
  }
  const { support, transientFailure } = computeSupport();
  if (!transientFailure) cachedSupport = support;
  return support;
}

/** @internal Probe the selected CLI executor without changing global discovery cache. */
export function getPlatformSupportForExecutable(executablePath?: string): PlatformSupport {
  if (!executablePath || os.platform() !== 'win32') return getPlatformSupport();
  return computeSupport(() => probeRunner(executablePath)).support;
}

let cachedSupport: PlatformSupport | null = null;

/** @internal Test-only: clear the cached PlatformSupport. */
export function _resetPlatformSupportCache(): void {
  cachedSupport = null;
}

/**
 * Probe runner injection seam. Spawns `wxc-exec --probe` and returns
 * its stdout. Replaceable in unit tests via {@link _setProbeRunner}.
 */
type ProbeRunner = (executablePath?: string) => string;

let probeRunner: ProbeRunner = defaultProbeRunner;

/** @internal Test-only: override the probe runner. */
export function _setProbeRunner(runner: ProbeRunner | null): void {
  probeRunner = runner ?? defaultProbeRunner;
}

function defaultProbeRunner(executablePath?: string): string {
  const wxcPath = executablePath ?? findWxcExecutable();
  if (!wxcPath) {
    throw new Error('wxc-exec not found');
  }
  return execFileSync(wxcPath, ['--probe'], {
    timeout: 5000,
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function isValidTier(s: unknown): s is IsolationTier {
  return s === 'base-container'
    || s === 'appcontainer-bfs'
    || s === 'appcontainer-dacl';
}

const UI_CAPABILITY_FIELDS: readonly (keyof UiCapabilitySupport)[] = [
  'canBlockClipboardRead',
  'canBlockClipboardWrite',
  'canBlockInputInjection',
  'canBlockInputMethodChanges',
  'canBlockExternalUiObjects',
  'canBlockGlobalUiNamespace',
  'canBlockDesktopSwitching',
  'canBlockLogoffOrShutdown',
  'canBlockSystemParameterChanges',
  'canBlockDisplaySettingsChanges',
];

function isUiCapabilitySupport(value: unknown): value is UiCapabilitySupport {
  if (!value || typeof value !== 'object') {
    return false;
  }
  const capabilities = value as Record<keyof UiCapabilitySupport, unknown>;
  return UI_CAPABILITY_FIELDS.every((field) => typeof capabilities[field] === 'boolean');
}

/**
 * Run the probe binary and merge its results into `support`: the isolation
 * tier, any warnings, portable UI capabilities, and the `isolation_session`
 * and `hyperlight` methods when the probe reports them available. On any
 * failure, return the diagnostic so callers can report it without caching
 * the transient failure as a permanent lack of host support.
 */
function populateIsolationFromProbe(support: PlatformSupport, runner: ProbeRunner): string | undefined {
  try {
    const stdout = runner();
    const value: unknown = JSON.parse(stdout);
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new Error('Windows capability probe returned a non-object payload');
    }
    const probe = value as Record<string, unknown>;
    const factsValue = probe.probes;
    if (factsValue !== undefined &&
        (!factsValue || typeof factsValue !== 'object' || Array.isArray(factsValue))) {
      throw new Error('Windows capability probe returned malformed facts');
    }
    const facts = factsValue as Record<string, unknown> | undefined;
    for (const name of ['baseContainerApiPresent', 'isolationSessionAvailable', 'hyperlightAvailable']) {
      if (facts?.[name] !== undefined && typeof facts[name] !== 'boolean') {
        throw new Error(`Windows capability probe returned invalid ${name}`);
      }
    }
    if (isValidTier(probe.tier)) support.isolationTier = probe.tier;
    if (Array.isArray(probe.warnings)) {
      const warnings = probe.warnings.filter((warning: unknown): warning is string => typeof warning === 'string');
      if (warnings.length > 0) support.isolationWarnings = warnings;
    }
    if (facts?.baseContainerApiPresent === true) support.availableMethods.push('processcontainer');
    if (isUiCapabilitySupport(facts?.uiCapabilities)) support.uiCapabilities = facts.uiCapabilities;
    if (facts?.isolationSessionAvailable === true) support.availableMethods.push('isolation_session');
    if (facts?.hyperlightAvailable === true) support.availableMethods.push('hyperlight');
  } catch (error) {
    const message = `Windows capability probe failed: ${error instanceof Error ? error.message : String(error)}`;
    platformDiagnosticLogger(message);
    support.unavailableReasons = { ...support.unavailableReasons, processcontainer: message };
    return message;
  }
  return undefined;
}

/**
 * Linux probe runner injection seam. Spawns `lxc-exec --available-backends` and
 * returns its stdout. Replaceable in unit tests via {@link _setLinuxProbeRunner}.
 */
type LinuxProbeRunner = () => string;

let linuxProbeRunner: LinuxProbeRunner = defaultLinuxProbeRunner;

/**
 * Worst case for the native `--available-backends` walk on Linux, whose probes
 * run **sequentially**: 5s `bwrap --version` (`BWRAP_VERSION_TIMEOUT`) + 3s
 * proxy dependency walk (`PRE_FLIGHT_BUDGET`) + 3s `lxc-ls --version` (LXC
 * `PROBE_TIMEOUT`).
 *
 * TypeScript cannot import a Rust constant, so this restates their sum and
 * `scripts/versioning/check-linux-probe-timeouts.js` fails the build when it
 * stops matching.
 */
const NATIVE_PROBE_WORST_CASE_MS = 5_000 + 3_000 + 3_000;

/**
 * Backstop for the whole probe process, well above
 * {@link NATIVE_PROBE_WORST_CASE_MS} plus startup and serialization.
 *
 * Killing the probe here is reported the same way as an unsupported host, so a
 * backstop below the native total would misreport a *successful* proxy walk
 * that happened to be followed by a slow `lxc-ls`.
 */
const LINUX_PROBE_TIMEOUT_MS = NATIVE_PROBE_WORST_CASE_MS + 9_000;

/** @internal Test-only: override the Linux probe runner. */
export function _setLinuxProbeRunner(runner: LinuxProbeRunner | null): void {
  linuxProbeRunner = runner ?? defaultLinuxProbeRunner;
}

/** @internal Test-only: the backstop and the native total it must exceed. */
export const _linuxProbeTimeouts = {
  backstopMs: LINUX_PROBE_TIMEOUT_MS,
  nativeWorstCaseMs: NATIVE_PROBE_WORST_CASE_MS,
} as const;

/**
 * The `execFileSync` call the default runner makes.
 *
 * Injectable so a test can assert the spawn options actually reach the child.
 * Asserting the timeout *constant* is not enough — the option can stop being
 * passed while every constant-level assertion stays green.
 */
type LinuxProbeExec = (
  file: string,
  args: string[],
  options: ExecFileSyncOptionsWithStringEncoding,
) => string;

let linuxProbeExec: LinuxProbeExec = execFileSync;

/** @internal Test-only: observe or stub the probe's `execFileSync` call. */
export function _setLinuxProbeExec(exec: LinuxProbeExec | null): void {
  linuxProbeExec = exec ?? (execFileSync as LinuxProbeExec);
}

/**
 * Spawn the probe at an already-resolved path.
 *
 * @internal Test-only export: split from {@link defaultLinuxProbeRunner} so the
 * spawn options are testable without a real `lxc-exec` on disk.
 */
export function _runLinuxProbe(lxcPath: string): string {
  return linuxProbeExec(lxcPath, ['--available-backends'], {
    // A backstop, not the real deadline: the native probe bounds each of its
    // own checks. Killing it here is indistinguishable from an unsupported
    // host, so stay above the native total rather than racing it.
    timeout: LINUX_PROBE_TIMEOUT_MS,
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function defaultLinuxProbeRunner(): string {
  const lxcPath = findLxcExecutable();
  if (!lxcPath) {
    throw new Error('lxc-exec not found');
  }
  return _runLinuxProbe(lxcPath);
}

/**
 * Ask `lxc-exec --available-backends` whether this host can enforce Bubblewrap
 * proxy-only egress.
 *
 * Unlike the Windows isolation probe, this reports **fail closed**: a missing
 * binary, timeout, or malformed payload yields `'unsupported'` with the reason
 * as a warning, never an absent field. Reporting "unknown" as "supported"
 * would let a caller launch a 0.8 proxy policy the host cannot satisfy, and
 * that policy has no fallback.
 */
export function _probeBubblewrapNetwork(): BubblewrapNetworkSupport {
  let stdout: string;
  try {
    stdout = linuxProbeRunner();
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    diagLog(`getPlatformSupport: bubblewrap network probe failed — ${reason}`);
    return { proxyEnforcement: 'unsupported', warnings: [`probe failed: ${reason}`] };
  }

  let backends: unknown;
  try {
    backends = JSON.parse(stdout);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    diagLog(`getPlatformSupport: bubblewrap network probe returned invalid JSON — ${reason}`);
    return { proxyEnforcement: 'unsupported', warnings: [`probe returned invalid JSON: ${reason}`] };
  }

  if (!Array.isArray(backends)) {
    return { proxyEnforcement: 'unsupported', warnings: ['probe returned an unexpected payload'] };
  }
  const entry = backends.find(
    (b: unknown): b is Record<string, unknown> =>
      !!b && typeof b === 'object' && (b as Record<string, unknown>).backend === 'bubblewrap',
  );
  if (!entry) {
    return { proxyEnforcement: 'unsupported', warnings: ['probe did not report bubblewrap'] };
  }

  const capabilities = Array.isArray(entry.capabilities) ? entry.capabilities : [];
  const warnings = Array.isArray(entry.warnings)
    ? entry.warnings.filter((w: unknown): w is string => typeof w === 'string')
    : [];
  if (capabilities.includes('proxyEnforcement')) {
    return { proxyEnforcement: 'supported', warnings: [] };
  }
  return {
    proxyEnforcement: 'unsupported',
    warnings: warnings.length > 0 ? warnings : ['proxy-only egress is not supported on this host'],
  };
}

function computeSupport(windowsProbe: ProbeRunner = probeRunner): { support: PlatformSupport; transientFailure: boolean } {
  const platform = os.platform();
  const support: PlatformSupport = { isSupported: false, reason: '', availableMethods: [] };

  // Tier and UI fields come only from the Windows probe, so they stay omitted
  // elsewhere.
  if (platform === 'darwin') {
    // Project the native probe rather than re-detecting Seatbelt here.
    let backends: AvailableBackend[];
    try {
      backends = darwinBackendsReader();
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      support.reason = `Seatbelt availability could not be read from the native probe: ${message}`;
      return { support, transientFailure: true };
    }
    if (backends.some((entry) => entry.backend === 'seatbelt')) {
      support.isSupported = true;
      support.availableMethods = ['seatbelt'];
    } else {
      support.reason = 'Seatbelt could not be found on this installation of macOS. Your macOS install might be incomplete. (sandbox_init not found)';
    }
    return { support, transientFailure: false };
  }

  if (platform === 'linux') {
    // LXC and Bubblewrap are both supported on Linux. Report whichever
    // are installed; callers pick via the containment field.
    const methods: ContainmentBackend[] = [];
    if (lxcAvailabilityProbe()) {
      methods.push('lxc');
    } else {
      support.unavailableReasons = {
        lxc: 'LXC is not installed or not available on this system.',
      };
    }
    const bubblewrap = _probeBubblewrap();
    if (bubblewrap.available) {
      methods.push('bubblewrap');
      support.bubblewrapNetwork = _probeBubblewrapNetwork();
    } else {
      support.unavailableReasons = {
        ...support.unavailableReasons,
        bubblewrap: bubblewrap.reason,
      };
      // Always surface why bwrap is unavailable. When LXC is present the
      // platform is still supported, so `reason` — documented as why the
      // platform is *not* supported — must stay unset, and the detail would
      // otherwise be dropped without the per-backend reason above.
      platformDiagnosticLogger(`getPlatformSupport: bubblewrap unavailable — ${bubblewrap.reason}`);
      if (methods.length === 0) {
        support.reason = `Neither LXC nor Bubblewrap is available on this system (${bubblewrap.reason})`;
      }
    }
    if (methods.length > 0) {
      support.isSupported = true;
      support.availableMethods = methods;
    }
    return { support, transientFailure: false };
  }

  if (platform !== 'win32') {
    support.reason = 'MXC is not supported on this platform';
    return { support, transientFailure: false };
  }

  if (windowsSandboxAvailabilityProbe()) {
    support.availableMethods.push('windows_sandbox');
  }
  const probeFailure = populateIsolationFromProbe(support, windowsProbe);
  const refreshed = refreshWindowsBackends(support);
  return {
    support: refreshed.support,
    transientFailure: probeFailure !== undefined || refreshed.transientFailure,
  };
}

function refreshWindowsBackends(previous: PlatformSupport): { support: PlatformSupport; transientFailure: boolean } {
  const support: PlatformSupport = {
    ...previous,
    availableMethods: previous.availableMethods.filter(method => method !== 'wslc' && method !== 'microvm'),
  };
  const { wslc: _wslc, microvm: _microvm, ...remainingReasons } = previous.unavailableReasons ?? {};
  if (Object.keys(remainingReasons).length > 0) support.unavailableReasons = remainingReasons;
  else delete support.unavailableReasons;
  let transientFailure = false;
  let backends: AvailableBackend[];
  try {
    backends = windowsBackendsReader();
  } catch (error) {
    transientFailure = true;
    const message = `Native backend discovery failed: ${error instanceof Error ? error.message : String(error)}`;
    platformDiagnosticLogger(message);
    support.unavailableReasons = { ...support.unavailableReasons, microvm: message, wslc: message };
    backends = [];
  }
  for (const method of ['wslc', 'microvm'] as const) {
    if (backends.some(backend => backend.backend === method)) support.availableMethods.push(method);
  }
  support.isSupported = support.availableMethods.length > 0;
  support.reason = '';
  if (!support.isSupported) {
    const failures = [
      support.unavailableReasons?.processcontainer,
      support.unavailableReasons?.microvm,
      support.unavailableReasons?.wslc,
    ].filter((message): message is string => message !== undefined);
    support.reason = failures.length > 0
      ? failures.join('; ')
      : 'No supported Windows containment backend is available; ProcessContainer requires PSEC';
  }
  return {
    support: JSON.stringify(previous) === JSON.stringify(support) ? previous : support,
    transientFailure,
  };
}

let windowsBackendsReader: () => AvailableBackend[] = getAvailableBackends;
let windowsSandboxAvailabilityProbe = isWindowsSandboxAvailable;

/** @internal Test-only: replace independent Windows backend detectors. */
export function _setWindowsBackendDetectors(
  reader?: () => AvailableBackend[],
  sandboxProbe?: () => boolean,
): void {
  windowsBackendsReader = reader ?? getAvailableBackends;
  windowsSandboxAvailabilityProbe = sandboxProbe ?? isWindowsSandboxAvailable;
}

/**
 * Check if LXC is available on the system
 */
function defaultLxcAvailabilityProbe(): boolean {
  try {
    execSync('lxc-ls --version', { encoding: 'utf-8', stdio: 'pipe' });
    return true;
  } catch {
    return false;
  }
}

let lxcAvailabilityProbe = defaultLxcAvailabilityProbe;

/** @internal Test-only: override the LXC availability probe. */
export function _setLxcAvailabilityProbe(fn: (() => boolean) | null): void {
  lxcAvailabilityProbe = fn ?? defaultLxcAvailabilityProbe;
}

let darwinBackendsReader: () => AvailableBackend[] = getAvailableBackends;

/** @internal Test-only: override the native backend reader used on macOS. */
export function _setDarwinBackendsReader(fn: (() => AvailableBackend[]) | null): void {
  darwinBackendsReader = fn ?? getAvailableBackends;
}

let platformDiagnosticLogger: (message: string) => void = diagLog;

/** @internal Test-only: override platform-support diagnostic logging. */
export function _setPlatformDiagnosticLogger(fn: ((message: string) => void) | null): void {
  platformDiagnosticLogger = fn ?? diagLog;
}

/**
 * Minimum `bwrap` version the Bubblewrap backend supports, as
 * `[major, minor, patch]`.
 *
 * This is the oldest release that has **every** flag the Rust argument builder
 * emits. `--ro-bind-try` (deny-by-default baseline mounts) landed in bwrap
 * 0.3.1 and `--clearenv` (minimal sandbox environment) in 0.5.0, so
 * `--clearenv` sets the floor.
 *
 * Mirrors `MIN_BWRAP_VERSION` in
 * `src/backends/bubblewrap/common/src/bwrap_version.rs` — keep both in sync.
 */
const MIN_BWRAP_VERSION: readonly [number, number, number] = [0, 5, 0];
const MIN_BWRAP_VERSION_REASON = 'the sandbox uses `--clearenv`, added in bwrap 0.5.0';

// Searched after PATH, in this order, exactly as the native backend searches.
const BWRAP_FALLBACK_DIRECTORIES: readonly string[] = [
  '/usr/local/sbin',
  '/usr/local/bin',
  '/usr/sbin',
  '/usr/bin',
  '/sbin',
  '/bin',
];
let bwrapFallbackDirectories: readonly string[] = BWRAP_FALLBACK_DIRECTORIES;

/** @internal Test-only: replace the directories searched after PATH. */
export function _setBwrapFallbackDirectories(directories: readonly string[] | null): void {
  bwrapFallbackDirectories = directories ?? BWRAP_FALLBACK_DIRECTORIES;
}

/** Outcome of the Bubblewrap probe: available, or unavailable with a reason. */
type BubblewrapProbe = { available: true } | { available: false; reason: string };

/**
 * Raw result of running `bwrap --version`, normalized across the ways the call
 * can fail. Mirrors the cases the Rust `probe_bwrap` distinguishes.
 */
type BwrapVersionResult =
  | { kind: 'output'; path: string; stdout: string }
  | { kind: 'notFound' }
  | { kind: 'failed'; status: number | null; detail: string };

/**
 * How long to wait for `bwrap --version` before giving up.
 *
 * `getPlatformSupport()` is synchronous, so without a bound a `bwrap` that
 * hangs — a wrapper script on PATH, a binary on a stalled network mount —
 * would block the caller indefinitely. Printing a version string is
 * near-instant, so this is generous. This is the total wall-clock bound the
 * caller observes: the supervision layers run *inside* it.
 */
const BWRAP_VERSION_TIMEOUT_MS = 5000;
const BWRAP_VERSION_MAX_BUFFER_BYTES = 64 * 1024;
const BWRAP_HELPER_RESULT_BYTES = 1024 * 1024;
/**
 * Time reserved out of the caller's budget for the supervision layers to stop
 * the probe, publish a result, and hand it back.
 */
const BWRAP_PROBE_SUPERVISION_MARGIN_MS = 1500;

/**
 * Inline bootstrap for the packaged probe worker.
 *
 * The caller blocks in `Atomics.wait`, so an `error` event on the main-thread
 * Worker object cannot report a missing, corrupt, or throwing worker module in
 * time. This trusted bootstrap runs without a packaged asset, imports the real
 * worker, and publishes import/startup failures through the same shared result
 * buffer the worker uses for normal outcomes.
 */
const BWRAP_PROBE_WORKER_BOOTSTRAP = String.raw`
const { pathToFileURL } = require('node:url');
const { workerData } = require('node:worker_threads');

function publishStartupError(error) {
  const header = new Int32Array(workerData.shared, 0, 3);
  if (Atomics.load(header, 0) !== 0) return;
  const payload = new Uint8Array(workerData.shared, 12);
  const detail = error instanceof Error ? error.message : String(error);
  let encoded = Buffer.from(JSON.stringify({
    kind: 'spawnError',
    detail: 'probe worker failed to start: ' + detail,
  }));
  if (encoded.length > payload.length) {
    encoded = Buffer.from(JSON.stringify({
      kind: 'spawnError',
      detail: 'probe worker startup error exceeded its bound',
    }));
  }
  payload.set(encoded);
  Atomics.store(header, 1, encoded.length);
  if (Atomics.compareExchange(header, 0, 0, 1) === 0) {
    Atomics.notify(header, 0);
  }
}

function publishFatalStartupError(error) {
  publishStartupError(error);
}

process.once('uncaughtException', publishFatalStartupError);
process.once('unhandledRejection', publishFatalStartupError);
import(pathToFileURL(workerData.workerPath).href)
  .then(() => {
    process.removeListener('uncaughtException', publishFatalStartupError);
    process.removeListener('unhandledRejection', publishFatalStartupError);
  })
  .catch(publishStartupError);
`;

/**
 * Split the caller's budget into the probe deadline (how long `bwrap` itself
 * may run) and the worker's publish deadline, so the caller-visible wait never
 * exceeds `timeoutMs`. Budgets smaller than twice the margin split in half
 * rather than starving the probe.
 *
 * @internal Exported for unit tests.
 */
export function _bwrapProbeDeadlines(timeoutMs: number): {
  probeTimeoutMs: number;
  publishTimeoutMs: number;
} {
  const probeTimeoutMs = Math.max(
    1,
    Math.max(Math.ceil(timeoutMs / 2), timeoutMs - BWRAP_PROBE_SUPERVISION_MARGIN_MS),
  );
  const publishTimeoutMs = Math.max(
    probeTimeoutMs + 1,
    timeoutMs - Math.ceil((timeoutMs - probeTimeoutMs) / 2),
  );
  return { probeTimeoutMs, publishTimeoutMs };
}

function resolveBwrapProbeScript(fileName: string): string {
  return path.join(bwrapProbeScriptDirectory, fileName);
}

type BwrapProbeWorkerFactory = (fileName: string, options: WorkerOptions) => Worker;

const defaultBwrapProbeWorkerFactory: BwrapProbeWorkerFactory = (fileName, options) =>
  new Worker(fileName, options);

let bwrapProbeWorkerFactory = defaultBwrapProbeWorkerFactory;

/** @internal Test-only: replace worker construction to exercise setup deadlines. */
export function _setBwrapProbeWorkerFactory(factory: BwrapProbeWorkerFactory | null): void {
  bwrapProbeWorkerFactory = factory ?? defaultBwrapProbeWorkerFactory;
}

type BwrapHelperResult =
  | {
      kind: 'completed';
      path: string;
      status: number | null;
      signal: string | null;
      stdout: string;
      stderr: string;
    }
  | { kind: 'notFound' }
  | { kind: 'timeout' }
  | { kind: 'overflow' }
  | { kind: 'spawnError'; detail: string };

function parseBwrapHelperResult(output: Buffer | string | undefined): BwrapHelperResult | null {
  if (output === undefined || output.length === 0) return null;
  try {
    return JSON.parse(output.toString()) as BwrapHelperResult;
  } catch {
    return null;
  }
}

/** @internal Pure helper-result normalization for unit tests. */
export function _mapBwrapHelperResult(
  result: BwrapHelperResult,
  timeoutMs = BWRAP_VERSION_TIMEOUT_MS,
): BwrapVersionResult {
  switch (result.kind) {
    case 'notFound':
      return { kind: 'notFound' };
    case 'timeout':
      return { kind: 'failed', status: null, detail: `timed out after ${timeoutMs}ms` };
    case 'overflow':
      return {
        kind: 'failed',
        status: null,
        detail: `probe output exceeded the ${BWRAP_VERSION_MAX_BUFFER_BYTES}-byte cap`,
      };
    case 'spawnError':
      return { kind: 'failed', status: null, detail: result.detail };
    case 'completed':
      if (result.status !== 0) {
        return {
          kind: 'failed',
          status: result.status,
          detail: result.stderr.trim() || (result.signal ? `signal ${result.signal}` : ''),
        };
      }
      return { kind: 'output', path: result.path, stdout: result.stdout };
  }
}

/**
 * Run `bwrap --version` beneath a detached Node sentinel that anchors the
 * process group. A child helper performs asynchronous, bounded I/O; the
 * supervising worker holds the helper's bounded result until the anchor closes
 * after tearing down the sentinel-owned group.
 *
 * The probe and the worker run against deadlines derived from `timeoutMs`, so
 * this call returns within `timeoutMs` even when every inner layer stalls.
 *
 * @internal Exported for a real-subprocess regression test.
 */
export function _runBwrapVersionCommand(
  timeoutMs = BWRAP_VERSION_TIMEOUT_MS,
): BwrapVersionResult {
  const started = performance.now();
  const deadline = started + Math.max(0, timeoutMs);
  const shared = new SharedArrayBuffer(12 + BWRAP_HELPER_RESULT_BYTES);
  const header = new Int32Array(shared, 0, 3);
  const setupRemainingMs = Math.floor(deadline - performance.now());
  if (setupRemainingMs < 2) {
    return { kind: 'failed', status: null, detail: `timed out after ${timeoutMs}ms` };
  }
  const { probeTimeoutMs, publishTimeoutMs } = _bwrapProbeDeadlines(setupRemainingMs);
  let worker: Worker;
  try {
    worker = bwrapProbeWorkerFactory(BWRAP_PROBE_WORKER_BOOTSTRAP, {
      eval: true,
      workerData: {
        shared,
        workerPath: resolveBwrapProbeScript('bwrap-probe-worker.js'),
        anchorPath: resolveBwrapProbeScript('bwrap-probe-anchor.js'),
        helperPath: resolveBwrapProbeScript('bwrap-probe-helper.js'),
        probeTimeoutMs,
        publishTimeoutMs,
        outputLimit: BWRAP_VERSION_MAX_BUFFER_BYTES,
        fallbackDirectories: bwrapFallbackDirectories.join(path.delimiter),
      },
    });
  } catch (err) {
    if (performance.now() >= deadline) {
      return { kind: 'failed', status: null, detail: `timed out after ${timeoutMs}ms` };
    }
    return {
      kind: 'failed',
      status: null,
      detail: err instanceof Error ? err.message : String(err),
    };
  }
  worker.on('error', (error) => {
    // The inline bootstrap and the worker's own protocol report recoverable
    // startup/runtime failures synchronously. This catches only catastrophic
    // worker failures that escaped both and avoids an unhandled event.
    platformDiagnosticLogger(`Bubblewrap probe worker failed: ${error.message}`);
  });
  const waitRemainingMs = Math.max(0, deadline - performance.now());
  const waitResult = Atomics.wait(header, 0, 0, waitRemainingMs);
  if (waitResult === 'timed-out') {
    if (Atomics.compareExchange(header, 0, 0, -1) === 0) {
      // The worker owns process cleanup. It may not have published the anchor
      // PID yet, so leave it alive to observe -1 and terminate the group
      // without exposing a stale PID to this process.
      worker.unref();
      return { kind: 'failed', status: null, detail: `timed out after ${timeoutMs}ms` };
    }
    // The worker published just as Atomics.wait timed out. Consume that result
    // instead of overwriting it with a timeout or signalling its former PID.
  }
  const length = Atomics.load(header, 1);
  const result = parseBwrapHelperResult(Buffer.from(shared, 12, length));
  // The worker owns the anchor's ChildProcess handle and must remain alive
  // long enough for libuv to reap it after process-group cleanup.
  worker.unref();
  return result
    ? _mapBwrapHelperResult(result, timeoutMs)
    : { kind: 'failed', status: null, detail: 'probe helper returned no result' };
}

/** Default runner, replaceable in unit tests via {@link _setBwrapVersionRunner}. */
function defaultBwrapVersionRunner(): BwrapVersionResult {
  return _runBwrapVersionCommand();
}

let bwrapVersionRunner: () => BwrapVersionResult = defaultBwrapVersionRunner;

/** @internal Test-only: override the `bwrap --version` runner. */
export function _setBwrapVersionRunner(fn: (() => BwrapVersionResult) | null): void {
  bwrapVersionRunner = fn ?? defaultBwrapVersionRunner;
}

/**
 * Parse the version out of a `bwrap --version` line such as
 * `"bubblewrap 0.11.2"`.
 *
 * Anchored on the `bubblewrap` package name, which is what makes unrecognized
 * output fail closed: without it any numeric token in arbitrary output (say
 * `"some other tool 999"`) would be read as a version and clear the
 * minimum-version gate.
 *
 * Lenient about what *surrounds* each number so distro-patched version strings
 * (`0.4.1-1`, a bare `0.6`) still resolve: the version token is split on `.`
 * and each of the (up to three) components contributes its leading digits.
 * Debian's `+really` marker is honored rather than ignored — see below.
 *
 * Strict about components that are *present but not numeric*: only a component
 * that is genuinely absent defaults to `0`, so `"0.6.invalid"` is rejected
 * rather than silently read as `0.6.0`.
 *
 * @internal Exported for unit tests.
 * @returns `[major, minor, patch]`, or `null` when the version cannot be determined.
 */
export function _parseBwrapVersion(output: string): [number, number, number] | null {
  // bwrap prints its PACKAGE_STRING, "bubblewrap <version>"; that leading name
  // has been stable since 0.1.0.
  const tokens = output.trim().split(/\s+/);
  if (tokens[0]?.toLowerCase() !== 'bubblewrap' || !tokens[1]) return null;
  // Debian's `+really` marker means the package ships the version that FOLLOWS
  // it, so `0.5.0+really0.4.1` is really 0.4.1 — which predates `--clearenv`
  // and must not clear the gate.
  const marker = tokens[1].lastIndexOf('+really');
  const token = marker === -1 ? tokens[1] : tokens[1].slice(marker + '+really'.length);
  const components: number[] = [];
  // Every component must be numeric, including ones past the patch: they are
  // not significant, but `0.5.0.invalid` is an unrecognized banner rather than
  // 0.5.0. Validating (rather than rejecting on count) keeps a distro
  // four-part build such as `0.6.0.1` working.
  for (const part of token.split('.')) {
    const digits = /^\d+/.exec(part);
    // Present but non-numeric: fail closed rather than guessing 0.
    if (!digits) return null;
    const value = parseInt(digits[0], 10);
    // Mirror the Rust parser's `u32`: a larger value is not something bwrap
    // could print, and accepting it would let this gate admit a banner the
    // backend's gate rejects.
    if (value > 0xffffffff) return null;
    components.push(value);
  }
  // Only a genuinely absent component defaults to 0, so "0.6" is 0.6.0.
  return [components[0], components[1] ?? 0, components[2] ?? 0];
}

/** Compare two `[major, minor, patch]` tuples lexicographically. */
function compareVersions(
  a: readonly [number, number, number],
  b: readonly [number, number, number],
): number {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

/**
 * Check whether Bubblewrap (bwrap) is installed *and* new enough.
 *
 * Presence on PATH is not sufficient: a `bwrap` older than
 * {@link MIN_BWRAP_VERSION} would reject flags the backend always emits and
 * fail at spawn time with an opaque "unknown option" error. Unparsable output
 * fails closed — without a version we cannot assert the required flags exist.
 *
 * Mirrors `probe_bwrap` in
 * `src/backends/bubblewrap/common/src/bwrap_version.rs`. A missing command is
 * distinct from observed process failures.
 *
 * @internal Exported for unit tests.
 */
export function _probeBubblewrap(): BubblewrapProbe {
  const minVersion = MIN_BWRAP_VERSION.join('.');
  const result = bwrapVersionRunner();

  if (result.kind === 'notFound') {
    return {
      available: false,
      reason:
        `Bubblewrap (bwrap) is not installed: it was not found on PATH or in ` +
        `${bwrapFallbackDirectories.join(', ')}. ` +
        `Install it via your package manager (e.g., apt install bubblewrap). ` +
        `Version ${minVersion} or newer is required.`,
    };
  }
  if (result.kind === 'failed') {
    // This includes failures before PATH lookup completes, so do not claim
    // that a Bubblewrap executable was observed.
    const where =
      result.status === null ? 'failed without an exit status' : `exited with status ${result.status}`;
    const detail = result.detail ? `: ${result.detail}` : '';
    return {
      available: false,
      reason:
        `The Bubblewrap (bwrap) availability probe \`bwrap --version\` ${where}${detail}. ` +
        `Version ${minVersion} or newer is required; check PATH and the installation before using the Bubblewrap backend.`,
    };
  }

  const version = _parseBwrapVersion(result.stdout);
  if (!version) {
    return {
      available: false,
      reason:
        `Could not determine the Bubblewrap (bwrap) version: \`bwrap --version\` printed ` +
        `${JSON.stringify(result.stdout.trim())}. Version ${minVersion} or newer is required.`,
    };
  }
  if (compareVersions(version, MIN_BWRAP_VERSION) < 0) {
    return {
      available: false,
      reason:
        `Bubblewrap (bwrap) ${version.join('.')} at ${result.path} is too old: ` +
        `version ${minVersion} or newer is required ` +
        `(${MIN_BWRAP_VERSION_REASON}). Upgrade the bubblewrap package.`,
    };
  }
  return { available: true };
}

/**
 * Get the simplified architecture name used for SDK bin directory layout.
 * @returns 'arm64' or 'x64'
 */
function getSdkArch(): string {
  return os.arch() === 'arm64' ? 'arm64' : 'x64';
}

/**
 * Get the Rust target triple for the current machine architecture.
 * @returns The Rust target triple string
 */
function getRustTargetTriple(): string {
  const arch = os.arch();
  const platform = os.platform();
  if (platform === 'linux') {
    return arch === 'arm64' ? 'aarch64-unknown-linux-gnu' : 'x86_64-unknown-linux-gnu';
  }
  // Windows
  return arch === 'arm64' ? 'aarch64-pc-windows-msvc' : 'x86_64-pc-windows-msvc';
}

/**
 * Get the Rust target triple for the current Linux machine architecture.
 */
function getLinuxRustTargetTriple(): string {
  const arch = os.arch();
  switch (arch) {
    case 'arm64':
      return 'aarch64-unknown-linux-gnu';
    case 'x64':
    default:
      return 'x86_64-unknown-linux-gnu';
  }
}

/** MXC_BIN_DIR is honored only as an absolute path, so lookups never depend on the working directory. */
function binDirOverride(): string | undefined {
  const binDir = process.env.MXC_BIN_DIR;
  if (!binDir) {
    return undefined;
  }
  if (!isFullyQualifiedPath(binDir)) {
    diagLog(`MXC_BIN_DIR ignored: '${binDir}' is not an absolute path`);
    return undefined;
  }
  return binDir;
}

/**
 * Find the wxc-exec executable
 * Searches in common locations relative to the SDK package,
 * selecting the build matching the current machine architecture.
 * @returns Path to wxc-exec.exe if found, null otherwise
 */
export function findWxcExecutable(): string | null {
  const binDir = binDirOverride();
  const overridePath = binDir
    ? path.join(binDir, getSdkArch(), 'wxc-exec.exe')
    : undefined;
  const cached = wxcExecutableCache;
  if (
    cached !== undefined
    && cached.binDir === binDir
    && (overridePath === undefined || cached.executable === overridePath)
    && wxcExecutableVerifier(cached.executable)
  ) {
    return cached.executable;
  }
  wxcExecutableCache = undefined;

  // Allow override for bundled deployments (debugging/testing)
  if (overridePath !== undefined) {
    if (wxcExecutableVerifier(overridePath)) {
      wxcExecutableCache = { binDir, executable: overridePath };
      return overridePath;
    }
  }

  const pkgRoot = getSdkPackageRoot();
  const targetTriple = getRustTargetTriple();
  const targetDir = path.join(pkgRoot, '..', '..', 'src', 'target');

  const possiblePaths = [
    // Bundled in the SDK package (e.g. when installed via npm)
    path.join(unpackedAsarPath(pkgRoot), 'bin', getSdkArch(), 'wxc-exec.exe'),
    // Architecture-specific release build output (monorepo dev)
    path.join(targetDir, targetTriple, 'release', 'wxc-exec.exe'),
    // Architecture-specific debug build output (monorepo dev)
    path.join(targetDir, targetTriple, 'debug', 'wxc-exec.exe'),
    // Fallback: default Cargo release build output (no explicit --target)
    path.join(targetDir, 'release', 'wxc-exec.exe'),
    // Fallback: default Cargo debug build output (no explicit --target)
    path.join(targetDir, 'debug', 'wxc-exec.exe'),
  ];

  for (const wxcPath of possiblePaths) {
    if (wxcExecutableVerifier(wxcPath)) {
      wxcExecutableCache = { binDir, executable: wxcPath };
      return wxcPath;
    }
  }

  return null;
}

/** @internal Test-only: clear the resolved executable path. */
export function _resetWxcExecutableCache(): void {
  wxcExecutableCache = undefined;
}

/** @internal Test-only: override executable verification. */
export function _setWxcExecutableVerifier(
  verifier: ((execPath: string) => boolean) | null,
): void {
  wxcExecutableVerifier = verifier ?? verifyWxcExecutable;
}

/**
 * Verify that an executable exists at the given path
 * @param execPath - Path to verify
 * @returns true if the executable exists and is a file, false otherwise
 */
function verifyExecutable(execPath: string): boolean {
  try {
    // Paths inside Electron's app.asar exist to fs but can't be executed.
    // Files under app.asar.unpacked are real and can be.
    if (/\.asar(?:[\\/]|$)/.test(execPath)) {
      return false;
    }
    if (!fs.existsSync(execPath) || !fs.statSync(execPath).isFile()) {
      return false;
    }
    // On non-Windows platforms, also verify execute permission
    if (process.platform !== 'win32') {
      fs.accessSync(execPath, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Verify that a wxc-exec executable exists at the given path
 * @param wxcPath - Path to verify
 * @returns true if the executable exists and is a file, false otherwise
 */
function verifyWxcExecutable(wxcPath: string): boolean {
  return verifyExecutable(wxcPath);
}

/**
 * Find the lxc-exec executable on Linux
 * Searches in common locations relative to the SDK package.
 * @returns Path to lxc-exec if found, null otherwise
 */
export function findLxcExecutable(): string | null {
  // Allow override for bundled deployments (debugging/testing)
  const binDir = binDirOverride();
  if (binDir) {
    const overridePath = path.join(binDir, getSdkArch(), 'lxc-exec');
    if (verifyExecutable(overridePath)) {
      return overridePath;
    }
  }

  const pkgRoot = getSdkPackageRoot();
  const targetTriple = getLinuxRustTargetTriple();
  const targetDir = path.join(pkgRoot, '..', '..', 'src', 'target');

  const possiblePaths = [
    // Bundled in the SDK package
    path.join(unpackedAsarPath(pkgRoot), 'bin', getSdkArch(), 'lxc-exec'),
    // Architecture-specific release build
    path.join(targetDir, targetTriple, 'release', 'lxc-exec'),
    // Architecture-specific debug build
    path.join(targetDir, targetTriple, 'debug', 'lxc-exec'),
    // Default Cargo release build
    path.join(targetDir, 'release', 'lxc-exec'),
    // Default Cargo debug build
    path.join(targetDir, 'debug', 'lxc-exec'),
  ];

  for (const lxcPath of possiblePaths) {
    if (verifyExecutable(lxcPath)) {
      return lxcPath;
    }
  }

  return null;
}
