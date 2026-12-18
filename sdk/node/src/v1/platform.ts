import * as os from 'os';
import * as fs from 'fs';
import * as path from 'path';
import { execSync, execFileSync } from 'child_process';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import {
  type AvailableBackend,
  type BackendCapability,
  ContainmentBackend,
  IsolationTier,
  PlatformSupport,
  UiCapabilitySupport,
} from './types.js';
import { diagLog } from '../diagnostic.js';
import { readAvailableBackendsJson, callPlatformSupportInMXC } from '../bindings/probe.js';
import { isFullyQualifiedPath } from '../native-library.js';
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
 * @returns a Platform Support object.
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

  if (platform === 'linux')
  {
      const { isSupported, reason, availableMethods } = JSON.parse(callPlatformSupportInMXC()) as {
      isSupported: boolean;
      reason: string | null;
      availableMethods: ContainmentBackend[];
    };
    return {
      support: { isSupported, reason: reason ?? '', availableMethods },
      transientFailure: !availableMethods.includes('bubblewrap') || !availableMethods.includes('lxc'),
    };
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
    path.join(pkgRoot, 'bin', getSdkArch(), 'wxc-exec.exe'),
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
    // Paths inside Electron's app.asar exist to fs but can't be executed
    if (execPath.includes('.asar')) {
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
