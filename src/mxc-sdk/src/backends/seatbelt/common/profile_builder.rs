// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Builder that converts an [`ExecutionRequest`] into a TinyScheme sandbox
//! profile string suitable for `sandbox_init()` or `sandbox-exec -p <profile>`.
//!
//! Pure profile generation, unit-tested on every host. Filesystem and environment
//! discovery happen before this module receives its inputs.
//!
//! # Profile shape
//!
//! The generated profile follows a deny-by-default baseline with explicit
//! allow rules layered on top, then explicit deny rules at the end so that
//! `deniedPaths` overrides any broader `readonly`/`readwrite` allow:
//!
//! ```text
//! (version 1)
//! (deny default)
//! ;; baseline allow rules required for any process to start ...
//! ;; policy-derived allow rules (filesystem readonly/readwrite, network) ...
//! ;; policy-derived deny rules (deniedPaths) ...
//! ```
//!
//! Apple's Seatbelt sandbox evaluates rules with last-match-wins semantics (within a given
//! operation), so trailing deny rules take precedence over earlier allow
//! rules — the behavior callers expect from MXC's `denied_paths`.
//!
//! With `seatbelt.captureDenials`, every deny rule carries the run's
//! `(with message "<tag>")` so its log entries can be attributed to this run.
//! Allow mode swaps `(deny default)` for `(allow default (with report) ...)`,
//! reports instead of enforcing the denies of settings the request omitted,
//! and makes the broad guiAccess grants report under `<tag>:grant`.

use crate::mxc_common::filesystem_resolve::{resolve_path_plan, FsIntent, ResolvedMount};
use crate::mxc_common::host_is_canonical_loopback;
use crate::mxc_common::models::{
    CaptureDenialsMode, ClipboardPolicy, ContainerPolicy, ExecutionRequest, ProxyAddress,
    SeatbeltCustomPosixShm, SeatbeltCustomRules, SeatbeltPosixShmAccess,
};
use crate::seatbelt_common::seatbelt_policy::{self, NamePattern};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Prepared filesystem grants for profile generation.
#[derive(Debug, Default)]
pub struct ProfileInputs {
    pub readonly_paths: Vec<String>,
    pub readwrite_paths: Vec<String>,
    pub denied_paths: Vec<String>,
    pub developer_dir: Option<String>,
    pub user_keychains: Option<String>,
    /// Per-run log tag; required when `seatbelt.captureDenials` is set.
    pub capture_tag: Option<String>,
}

/// Suffix on the capture tag for accesses allowed by a broad guiAccess grant.
pub const GRANT_TAG_SUFFIX: &str = ":grant";

/// Capture settings resolved for one profile build.
struct CaptureRules<'a> {
    tag: &'a str,
    allow_mode: bool,
}

impl CaptureRules<'_> {
    fn grant_modifier(&self) -> String {
        format!(
            " (with report) (with message {})",
            quote_scheme(&format!("{}{GRANT_TAG_SUFFIX}", self.tag))
        )
    }
}

fn capture_rules<'a>(
    request: &ExecutionRequest,
    inputs: &'a ProfileInputs,
) -> Result<Option<CaptureRules<'a>>, ProfileError> {
    let Some(config) = request
        .seatbelt
        .as_ref()
        .and_then(|c| c.capture_denials.as_ref())
    else {
        return Ok(None);
    };
    let tag = inputs.capture_tag.as_deref().ok_or_else(|| {
        ProfileError::Host("Seatbelt: captureDenials log tag was not prepared".to_string())
    })?;
    Ok(Some(CaptureRules {
        tag,
        allow_mode: config.mode == CaptureDenialsMode::Allow,
    }))
}

/// Why a profile could not be built: the request, or the executor's host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// The request names something the profile cannot express.
    Policy(String),
    /// The executor's environment lacks something the profile needs.
    Host(String),
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Policy(message) | Self::Host(message) => f.write_str(message),
        }
    }
}

/// Build a complete Seatbelt sandbox profile, scoping cooperative proxy
/// reachability to the resolved address supplied by the runner.
///
/// Paths come from `inputs`; profile generation never inspects the host.
///
/// Public to keep profile generation reachable on hosts without the macOS runner.
pub fn build_profile_with_proxy(
    request: &ExecutionRequest,
    proxy_address: Option<&ProxyAddress>,
    inputs: &ProfileInputs,
) -> Result<String, ProfileError> {
    build_profile_with_terminals(request, proxy_address, inputs, &[])
}

/// Bind terminal paths discovered by the runner, never supplied by the workload.
pub(crate) fn build_profile_with_terminals(
    request: &ExecutionRequest,
    proxy_address: Option<&ProxyAddress>,
    inputs: &ProfileInputs,
    terminal_paths: &[PathBuf],
) -> Result<String, ProfileError> {
    let seatbelt = request.seatbelt.as_ref();
    if let Some(override_profile) = seatbelt.and_then(|c| c.profile_override.as_ref()) {
        if seatbelt.is_some_and(|c| c.capture_denials.is_some()) {
            return Err(ProfileError::Policy(
                "Seatbelt: captureDenials cannot tag a profileOverride profile".to_string(),
            ));
        }
        return Ok(override_profile.clone());
    }
    let capture = capture_rules(request, inputs)?;

    let mut out = String::with_capacity(2048);

    // Capture allow mode replaces the normal deny-default baseline.
    out.push_str("(version 1)\n");
    match &capture {
        Some(rules) if rules.allow_mode => {
            let _ = writeln!(
                out,
                "(allow default (with report) (with message {}))",
                quote_scheme(rules.tag)
            );
        }
        _ => out.push_str("(deny default)\n"),
    }

    // Minimum allow rules so a child process can actually run. These are
    // the same things Apple's own built-in profiles (e.g. no-internet)
    // include: dyld + system libraries, mach-lookup of the basic agents,
    // sysctl reads, and signaling processes in the same sandbox.
    out.push_str(BASELINE_ALLOW);

    // Filesystem — read-only system paths every process needs.
    out.push_str(SYSTEM_READ_ALLOW);
    write_developer_dir_rule(&mut out, inputs.developer_dir.as_deref());

    // Keep the controlling terminal usable without granting other host PTYs.
    out.push_str(TTY_ALLOW);
    for path in terminal_paths {
        let path = path.to_str().ok_or_else(|| {
            ProfileError::Host("Seatbelt: assigned terminal path is not valid UTF-8".into())
        })?;
        let _ = writeln!(
            out,
            "(allow file-read* file-write* file-ioctl (literal {}))",
            quote_scheme(path)
        );
    }

    // Policy-derived allow rules. Setting folder grants follow them, so a
    // read-only parent folder doesn't block them; policy entries at or inside
    // a granted folder are then repeated so they still apply there.
    let resolved = ResolvedPaths::from_inputs(inputs);
    let plan = resolve_path_plan(&resolved.readwrite, &resolved.readonly, &[]);
    write_filesystem_allow(&mut out, FS_ALLOW_SECTION, &plan);
    write_keychain_rules(&mut out, request, inputs.user_keychains.as_deref())?;
    write_gui_filesystem_rules(&mut out, request);
    let granted = setting_write_folders(request, inputs.user_keychains.as_deref());
    let within_grants: Vec<_> = plan
        .into_iter()
        .filter(|mount| {
            granted
                .iter()
                .any(|folder| Path::new(&mount.path).starts_with(folder))
        })
        .collect();
    write_filesystem_allow(&mut out, FS_WITHIN_GRANTS_SECTION, &within_grants);
    write_network_rules(
        &mut out,
        request,
        proxy_address,
        capture.as_ref().is_some_and(|rules| rules.allow_mode),
    );
    write_nested_pty_rules(&mut out, request);
    write_ui_rules(&mut out, request, capture.as_ref());
    write_custom_allows(&mut out, request, capture.as_ref());

    // Setting denies follow every allow so no grant reopens them, except that
    // V1 extraMachLookups entries still reach the Keychain servers.
    write_keychain_denies(&mut out, request, capture.as_ref());
    write_extra_seatbelt_rules(&mut out, request);
    write_ui_policy_denies(&mut out, request, capture.as_ref());
    write_nested_pty_denies(&mut out, request);
    write_custom_denies(&mut out, request);

    // Policy-derived deny rules go LAST so they win on conflict.
    write_filesystem_deny(&mut out, &resolved);

    match capture {
        Some(rules) => Ok(tag_deny_rules(&out, rules.tag)),
        None => Ok(out),
    }
}

/// Adds `(with message "<tag>")` to every rule that starts with `(deny `,
/// right after its operation names. Lines that continue a quoted string, such
/// as a name containing a newline, are left unchanged.
fn tag_deny_rules(profile: &str, tag: &str) -> String {
    let modifier = format!(" (with message {})", quote_scheme(tag));
    let mut out = String::with_capacity(profile.len() + 256);
    let mut in_string = false;
    for line in profile.split_inclusive('\n') {
        let starts_in_string = in_string;
        in_string = ends_in_string(line, in_string);
        let Some(rest) = line.strip_prefix("(deny ").filter(|_| !starts_in_string) else {
            out.push_str(line);
            continue;
        };
        let ops_end = rest.find(['(', ')', '\n']).unwrap_or(rest.len());
        let ops = rest[..ops_end].trim_end();
        out.push_str("(deny ");
        out.push_str(ops);
        out.push_str(&modifier);
        out.push_str(&rest[ops.len()..]);
    }
    out
}

/// Whether a quoted string is still open at the end of `line`.
fn ends_in_string(line: &str, mut in_string: bool) -> bool {
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_string => {
                chars.next();
            }
            '"' => in_string = !in_string,
            ';' if !in_string => break,
            _ => {}
        }
    }
    in_string
}

/// Baseline allow rules required for any sandboxed process to start.
///
/// The unfiltered `(allow file-read-metadata)` is what path resolution needs —
/// the kernel reads metadata on every ancestor directory. `deniedPaths` names
/// `file-read-metadata` explicitly so it outranks this grant.
const BASELINE_ALLOW: &str = "\
;; --- baseline (required for any process to start) ---
(allow process-fork)
(allow process-exec)
(allow signal (target same-sandbox))
(allow sysctl-read)
(allow file-read-metadata)
(allow mach-lookup
    (global-name \"com.apple.system.notification_center\")
    (global-name \"com.apple.system.logger\")
    (global-name \"com.apple.distributed_notifications@Uv3\")
    (global-name \"com.apple.CoreServices.coreservicesd\")
    (global-name \"com.apple.FSEvents\"))
";

/// Read-only access to system paths required by virtually every binary
/// (dynamic linker, system libraries, time-zone data, etc.).
const SYSTEM_READ_ALLOW: &str = "\
;; --- read-only access to system locations ---
;; `/` itself must be readable as data so the shell / loader can resolve
;; path lookups; without this the kernel kills the child during exec.
(allow file-read-data (literal \"/\"))
(allow file-read*
    (subpath \"/bin\")
    (subpath \"/sbin\")
    (subpath \"/usr/bin\")
    (subpath \"/usr/sbin\")
    (subpath \"/usr/lib\")
    (subpath \"/usr/libexec\")
    (subpath \"/usr/share\")
    (subpath \"/System\")
    (subpath \"/Library\")
    (subpath \"/private/var/db/timezone\")
    (subpath \"/private/var/db/dyld\")
    (subpath \"/private/var/select\")
    (subpath \"/private/etc\"))
;; Standard bit-bucket / entropy devices — read+write because shell
;; redirections (`>/dev/null`, `</dev/urandom`) need both directions.
;; Writes to /dev/null and /dev/zero are discarded; /dev/random and
;; /dev/urandom write to the entropy pool, which is harmless.
(allow file-read* file-write*
    (literal \"/dev/null\")
    (literal \"/dev/zero\")
    (literal \"/dev/random\")
    (literal \"/dev/urandom\"))
";

/// Emit the read-only grant for the prepared developer directory.
fn write_developer_dir_rule(out: &mut String, developer_dir: Option<&str>) {
    let Some(path) = developer_dir else {
        return;
    };
    out.push_str(";; --- active developer directory (xcrun shims in /usr/bin) ---\n");
    let _ = writeln!(out, "(allow file-read* (subpath {}))", quote_scheme(path));
}

/// Controlling-terminal access and kernel-scoped access to newly allocated PTYs.
const TTY_ALLOW: &str = "\
;; --- controlling terminal and sandbox-allocated pseudo-terminals ---
(allow file-read* file-write* file-ioctl (literal \"/dev/tty\"))
(allow file-read* file-write* file-ioctl
    (require-all
        (regex #\"^/dev/ttys[0-9]+$\")
        (extension \"com.apple.sandbox.pty\")))
(allow file-read* (subpath \"/dev/fd\"))
";

/// Prepared paths with `deny` > `readonly` > `readwrite` precedence applied.
struct ResolvedPaths {
    readonly: Vec<String>,
    readwrite: Vec<String>,
    denied: Vec<String>,
}

impl ResolvedPaths {
    fn from_inputs(inputs: &ProfileInputs) -> Self {
        let denied = inputs.denied_paths.clone();
        let mut readonly = inputs.readonly_paths.clone();
        let mut readwrite = inputs.readwrite_paths.clone();

        // `denied` is emitted last and would override either allow anyway, but
        // dropping the path keeps the emitted profile an honest description of
        // the effective policy.
        readonly.retain(|p| !denied.contains(p));
        readwrite.retain(|p| !denied.contains(p) && !readonly.contains(p));

        Self {
            readonly,
            readwrite,
            denied,
        }
    }
}

const FS_ALLOW_SECTION: &str = "policy.readonlyPaths / policy.readwritePaths (shallow-to-deep)";
const FS_WITHIN_GRANTS_SECTION: &str =
    "policy paths at or inside keychainAccess/guiAccess folders (shallow-to-deep)";

fn write_filesystem_allow(out: &mut String, section: &str, plan: &[ResolvedMount]) {
    if plan.is_empty() {
        return;
    }

    // Emit shallow-to-deep, one rule per path, using the same ordering the
    // Linux backends apply (`crate::mxc_common::filesystem_resolve`). Seatbelt is
    // last-match-wins between rules that carry a filter, so ordering by depth
    // makes the *deepest* intent win at every path — a `readonlyPaths` entry
    // nested inside a broader `readwritePaths` subtree stays read-only rather
    // than inheriting the parent's write grant. `deniedPaths` is deliberately
    // not part of this plan: it is emitted last so it outranks these filtered
    // allows regardless of depth.
    let _ = writeln!(out, ";; --- {section} ---");
    for mount in plan {
        let subpath = [mount.path.clone()];
        match mount.intent {
            FsIntent::ReadWrite => {
                // `network-bind` / `network-outbound` under a *path* filter
                // match only AF_UNIX sockets — Seatbelt matches IP sockets with
                // `(local ip)` / `(remote ip)` — so this widens nothing on the
                // IP side. Both halves are needed: Node toolchains (tsx, vite,
                // esbuild, jest) bind an IPC pipe and then connect to it.
                write_path_rule(
                    out,
                    "allow file-read* file-write* network-bind network-outbound",
                    &subpath,
                );
            }
            FsIntent::ReadOnly => {
                write_path_rule(out, "allow file-read*", &subpath);
                // The read allow names only `file-read*`, so it says nothing
                // about write or socket ops and cannot displace a shallower
                // read-write grant — the removal has to be explicit.
                //
                // This deny survives the unfiltered `(allow network-outbound)`
                // that `write_network_rules` emits below under
                // `egress.default: "allow"`: last-match-wins applies between
                // rules that carry a filter, and an unfiltered rule does not
                // override a path-filtered one. Pinned by
                // `readonly_socket_strip_survives_a_default_allow_outbound`.
                write_path_rule(
                    out,
                    "deny file-write* network-bind network-outbound",
                    &subpath,
                );
            }
            FsIntent::Denied => unreachable!("denied paths are not part of this plan"),
        }
    }
}

fn write_filesystem_deny(out: &mut String, paths: &ResolvedPaths) {
    if !paths.denied.is_empty() {
        // `network-outbound` is denied here for two reasons. A denied path can
        // sit inside a broader `readwritePaths` subtree, whose allow covers it;
        // and `write_outbound_allow_rules` emits an *unfiltered* `(allow
        // network-outbound)` under `egress.default: "allow"`. Either would otherwise let the sandbox
        // `connect()` to a UNIX socket inside a denied subtree and talk to
        // whatever listens there. A Docker / ssh-agent / gpg-agent socket is a
        // control plane, so that would be an escape.
        //
        // `file-read-metadata` is named explicitly even though `file-read*`
        // nominally spans it: the baseline emits an unfiltered `(allow
        // file-read-metadata)`, and a rule naming the operation outranks one
        // that only reaches it through the wildcard. Without it a denied path
        // still answers `stat()` with its real size and timestamps.
        out.push_str(";; --- policy.deniedPaths (override broader allow rules) ---\n");
        write_path_rule(
            out,
            "deny file-read* file-read-metadata file-write* network-bind network-outbound",
            &paths.denied,
        );

        // Seatbelt checks paths, not files: renaming a folder above a denied path
        // would move the file out from under the rule or plant content at it.
        let ancestors = denied_path_ancestors(&paths.denied);
        if !ancestors.is_empty() {
            out.push_str(";; --- policy.deniedPaths: folders above them cannot be moved ---\n");
            out.push_str("(deny file-write-unlink file-write-create\n");
            for ancestor in &ancestors {
                let _ = writeln!(out, "    (literal {})", quote_scheme(ancestor));
            }
            out.push_str(")\n");
        }
    }
}

/// Every folder above a denied path, sorted, excluding `/` and folders a
/// denied subtree already covers.
fn denied_path_ancestors(denied: &[String]) -> Vec<String> {
    let mut ancestors = std::collections::BTreeSet::new();
    for path in denied {
        for ancestor in Path::new(path).ancestors().skip(1) {
            if ancestor.parent().is_none() {
                continue;
            }
            if denied.iter().any(|d| ancestor.starts_with(d)) {
                continue;
            }
            if let Some(ancestor) = ancestor.to_str() {
                ancestors.insert(ancestor.to_string());
            }
        }
    }
    ancestors.into_iter().collect()
}

/// Emit a single `(<ops> (subpath …)…)` rule over already-resolved paths.
fn write_path_rule(out: &mut String, ops: &str, paths: &[String]) {
    let _ = writeln!(out, "({ops}");
    for p in paths {
        let _ = writeln!(out, "    (subpath {})", quote_scheme(p));
    }
    out.push_str(")\n");
}

fn write_network_rules(
    out: &mut String,
    request: &ExecutionRequest,
    proxy_address: Option<&ProxyAddress>,
    allow_default: bool,
) {
    let policy = &request.policy;
    let allow_outbound = seatbelt_policy::egress_allowed(policy);
    match allow_outbound {
        false => {
            out.push_str(";; --- network: default-deny egress (no general outbound grant) ---\n");
        }
        true => {
            out.push_str(";; --- network: outbound allowed (any host) ---\n");
            write_outbound_allow_rules(out);
        }
    }

    write_host_loopback_rules(out, policy, allow_outbound, allow_default);

    // The proxy port must override the broader host-loopback deny.
    if !allow_outbound {
        if let Some(address) = proxy_address {
            write_proxy_reachability_rules(out, address);
        }
    }

    write_local_network_rules(out, seatbelt_policy::local_network_allowed(policy));
}

/// Apply `network.ingress.hostLoopback` to the container-to-host direction.
///
/// The posture is bidirectional per the 0.8 contract, but Seatbelt can only
/// enforce the outbound half: an inbound filter scoped to loopback is either a
/// no-op (`remote ip`) or kills `bind()` outright (`local ip`). The backend's
/// `validate` therefore refuses `hostLoopback: "allow"` under
/// `ingress.default: "deny"` — an inbound promise the profile cannot keep —
/// while permitting `hostLoopback: "deny"` under `ingress.default: "allow"`,
/// where this rule enforces the container-to-host half and the blanket
/// `network-inbound` grant over-permits the host-to-container half.
///
/// Capture allow mode needs an explicit deny even when authored egress is deny.
fn write_host_loopback_rules(
    out: &mut String,
    policy: &ContainerPolicy,
    allow_outbound: bool,
    allow_default: bool,
) {
    let loopback_allowed = seatbelt_policy::host_loopback_allowed(policy);

    match (loopback_allowed, allow_outbound) {
        (false, _) if allow_outbound || allow_default => {
            // `localhost` matches this machine on any of its addresses, so this
            // also closes the "reach the host via its LAN IP" path.
            out.push_str(";; --- network: ingress.hostLoopback=deny — close host loopback,\n");
            out.push_str(";;     including this host's own non-loopback addresses ---\n");
            out.push_str("(deny network-outbound (remote ip \"localhost:*\"))\n");
        }
        (true, false) => {
            // Same breadth in reverse: this opens every address bound to this
            // host, not just 127.0.0.1. Other machines stay blocked —
            // `localhost` means "this machine", not "this network" — and there
            // is no narrower primitive, since a literal `127.0.0.1` is a
            // profile syntax error ("host must be * or localhost").
            out.push_str(";; --- network: ingress.hostLoopback=allow — open host loopback\n");
            out.push_str(";;     under an otherwise-deny egress default. Covers every\n");
            out.push_str(";;     address bound to this host; other machines stay denied ---\n");
            out.push_str("(allow network-outbound (remote ip \"localhost:*\"))\n");
        }
        _ => {}
    }
}

fn write_outbound_allow_rules(out: &mut String) {
    out.push_str("(allow network-outbound)\n");
    out.push_str("(allow network-bind (local ip))\n");
    out.push_str("(allow system-socket)\n");
}

/// Grant proxy reachability under authored deny-egress, after any loopback deny.
/// `localhost:<port>` covers every host address; non-loopback proxies are rejected.
fn write_proxy_reachability_rules(out: &mut String, proxy_address: &ProxyAddress) {
    if host_is_canonical_loopback(proxy_address.host()) {
        let _ = writeln!(
            out,
            ";; --- network: proxy configured — allow reaching the loopback proxy on port {} ---",
            proxy_address.port()
        );
        let _ = writeln!(
            out,
            "(allow network-outbound (remote ip \"localhost:{}\"))",
            proxy_address.port()
        );
    } else {
        out.push_str(";; --- network: non-loopback proxy cannot be expressed as a Seatbelt\n");
        out.push_str(";;     reachability rule; no outbound allow emitted (fail closed) ---\n");
    }
}

/// Emit the `network-inbound` rule that lets the sandboxed process accept
/// incoming connections on its own listeners. Required for `server.listen()`
/// on macOS — the `network-bind` rule alone is not enough; the kernel rejects
/// `listen()` with EPERM without `network-inbound`. Scoped to `(local ip)` so
/// it only covers IP sockets, never UNIX-domain or Mach sockets.
fn write_local_network_rules(out: &mut String, allow_ingress: bool) {
    if !allow_ingress {
        return;
    }
    out.push_str(";; --- network: ingress.default=allow — accept inbound on local IPs ---\n");
    out.push_str("(allow network-inbound (local ip))\n");
}

fn write_ui_rules(out: &mut String, request: &ExecutionRequest, capture: Option<&CaptureRules>) {
    let ui = &request.policy.ui;
    let gui_access = seatbelt_policy::gui_access_effective(request);

    // The baseline profile uses `(deny default)`, so services are blocked
    // unless explicitly allowed. When UI is enabled, we allow the mach
    // services that gate window creation and launch services. When UI is
    // disabled we omit those allows (and add explicit denies for clarity).
    if !ui.disable {
        out.push_str(";; --- ui enabled: allow WindowServer + LaunchServices ---\n");
        write_global_names(out, "allow", seatbelt_policy::UI_SERVICE_NAMES);

        if gui_access {
            // GUI apps need a broad set of Mach services to draw windows —
            // WindowServer, CoreAnimation, fonts, Dock, accessibility,
            // preferences, and many XPC helpers that vary across macOS
            // versions. Rather than maintaining a fragile allowlist, we
            // permit all mach-lookup when guiAccess is on. Filesystem and
            // network policies still apply.
            // Under captureDenials, these grants also report each use.
            let report = capture
                .map(CaptureRules::grant_modifier)
                .unwrap_or_default();
            // Each custom block that is present replaces the grant for its names.
            let seatbelt = request.seatbelt.as_ref();
            let registers = seatbelt.and_then(|c| c.custom_mach_registers.as_ref());
            let custom_global = registers.is_some_and(|r| r.global.is_some());
            let custom_local = registers.is_some_and(|r| r.local.is_some());
            if seatbelt.is_none_or(|c| c.custom_mach_lookups.is_none()) {
                out.push_str(";; --- guiAccess: allow all Mach lookups for GUI applications ---\n");
                let _ = writeln!(out, "(allow mach-lookup{report})");
            }
            // GUI apps must register their own Mach services (XPC listeners)
            // to receive callbacks from WindowServer and other system agents.
            let register_scope = match (custom_global, custom_local) {
                (false, false) => Some(""),
                (false, true) => Some(" (global-name-prefix \"\")"),
                (true, false) => Some(" (local-name-prefix \"\")"),
                (true, true) => None,
            };
            if let Some(scope) = register_scope {
                out.push_str(
                    ";; --- guiAccess: allow Mach registration for GUI applications ---\n",
                );
                let _ = writeln!(out, "(allow mach-register{report}{scope})");
            }

            // IOKit user-client access for GPU / Metal rendering
            if seatbelt.is_none_or(|c| c.custom_io_kits.is_none()) {
                out.push_str(";; --- guiAccess: allow IOKit for GPU rendering ---\n");
                let _ = writeln!(out, "(allow iokit-open{report})");
            } else if ui.injection {
                // customIoKits replaces the grant above, which covered HID.
                out.push_str(";; --- ui.injection: allow HID input ---\n");
                let _ = writeln!(
                    out,
                    "(allow iokit-open{report} (iokit-user-client-class {}))",
                    quote_scheme(seatbelt_policy::HID_USER_CLIENT_CLASS)
                );
            }

            if seatbelt.is_none_or(|c| c.custom_posix_shm.is_none()) {
                out.push_str(";; --- guiAccess: allow POSIX shared memory ---\n");
                let _ = writeln!(out, "(allow {GUI_POSIX_SHM_OPERATIONS}{report})");
            }
        }
    }

    if !matches!(ui.clipboard, ClipboardPolicy::None) {
        out.push_str(";; --- clipboard enabled: allow pasteboard ---\n");
        let _ = writeln!(
            out,
            "(allow mach-lookup (global-name {}))",
            quote_scheme(seatbelt_policy::PASTEBOARD_SERVICE_NAME)
        );
    }
}

/// Per-user temp and cache directories that GUI apps write to (app temp
/// files, caches, GPU shader caches).
fn write_gui_filesystem_rules(out: &mut String, request: &ExecutionRequest) {
    if !seatbelt_policy::gui_access_effective(request) {
        return;
    }
    out.push_str(";; --- guiAccess: allow writing to per-user temp/cache ---\n");
    out.push_str("(allow file-read* file-write*\n");
    let _ = writeln!(out, "    (subpath {})", quote_scheme(SHARED_TEMP_DIR));
    let _ = writeln!(out, "    (subpath {}))", quote_scheme(PER_USER_TEMP_DIR));
}

const SHARED_TEMP_DIR: &str = "/private/tmp";
const PER_USER_TEMP_DIR: &str = "/private/var/folders";

/// Folders that `keychainAccess` and `guiAccess` grant read+write.
fn setting_write_folders<'a>(
    request: &ExecutionRequest,
    user_keychains: Option<&'a str>,
) -> Vec<&'a str> {
    let mut folders = Vec::new();
    if request.seatbelt.as_ref().is_some_and(|c| c.keychain_access) {
        folders.extend(user_keychains);
        folders.push(PER_USER_TEMP_DIR);
    }
    if seatbelt_policy::gui_access_effective(request) {
        folders.extend([SHARED_TEMP_DIR, PER_USER_TEMP_DIR]);
    }
    folders
}

/// Emit one `(<action> mach-lookup (global-name …)…)` rule.
fn write_global_names(out: &mut String, action: &str, names: &[&str]) {
    let _ = writeln!(out, "({action} mach-lookup");
    for name in names {
        let _ = writeln!(out, "    (global-name {})", quote_scheme(name));
    }
    out.push_str(")\n");
}

/// Opens the deny rule a setting adds for `operation`; the caller writes the
/// filters and closes it. In allow mode, a
/// setting the request omitted allows and reports each use instead, so the
/// report lists it even where a broader grant such as guiAccess covers it.
fn open_setting_rule(
    out: &mut String,
    field: &str,
    comment: &str,
    operation: &str,
    written: bool,
    capture: Option<&CaptureRules>,
) {
    match capture.filter(|rules| rules.allow_mode && !written) {
        Some(rules) => {
            let _ = writeln!(out, ";; --- {field} omitted: allow and report ---");
            let _ = write!(
                out,
                "(allow {operation} (with report) (with message {})",
                quote_scheme(rules.tag)
            );
        }
        None => {
            let _ = writeln!(out, ";; --- {comment} ---");
            let _ = write!(out, "(deny {operation}");
        }
    }
}

/// UI settings that remove access. Emitted after every allow rule.
fn write_ui_policy_denies(
    out: &mut String,
    request: &ExecutionRequest,
    capture: Option<&CaptureRules>,
) {
    let ui = &request.policy.ui;
    let written = request.policy.ui_fields_specified;
    if ui.disable {
        open_setting_rule(
            out,
            "ui.disable",
            "ui.disable: deny WindowServer + related",
            "mach-lookup",
            written.disable,
            capture,
        );
        for name in seatbelt_policy::UI_SERVICE_NAMES {
            let _ = write!(out, "\n    (global-name {})", quote_scheme(name));
        }
        out.push_str("\n)\n");
    }

    if matches!(ui.clipboard, ClipboardPolicy::None) {
        open_setting_rule(
            out,
            "ui.clipboard",
            "ui.clipboard=none: deny pasteboard servers",
            "mach-lookup",
            written.clipboard,
            capture,
        );
        let _ = writeln!(
            out,
            " (global-name-prefix {}))",
            quote_scheme(seatbelt_policy::PASTEBOARD_SERVICE_PREFIX)
        );
    }

    if !ui.injection {
        open_setting_rule(
            out,
            "ui.injection",
            "ui.injection=false: deny HID iokit access",
            "iokit-open",
            written.injection,
            capture,
        );
        let _ = writeln!(
            out,
            " (iokit-user-client-class {}))",
            quote_scheme(seatbelt_policy::HID_USER_CLIENT_CLASS)
        );
    }
}

/// Emit rules so the inner process can call `posix_openpt()` and allocate
/// its own pty.
fn write_nested_pty_rules(out: &mut String, request: &ExecutionRequest) {
    if !nested_pty_enabled(request) {
        return;
    }
    out.push_str(";; --- nestedPty: allow inner process to allocate its own pty ---\n");
    out.push_str("(allow pseudo-tty)\n");
    // TTY_ALLOW restricts secondary-device access to the kernel's PTY extension.
    out.push_str("(allow file-read* file-write* file-ioctl\n");
    out.push_str("    (literal \"/dev/ptmx\"))\n");
}

fn nested_pty_enabled(request: &ExecutionRequest) -> bool {
    request.seatbelt.as_ref().is_none_or(|c| c.nested_pty)
}

/// `nestedPty` defaults to true, so `false` is always written in the config
/// and stays denied even under captureDenials allow mode.
fn write_nested_pty_denies(out: &mut String, request: &ExecutionRequest) {
    if nested_pty_enabled(request) {
        return;
    }
    out.push_str(";; --- nestedPty=false: deny pty allocation ---\n");
    out.push_str("(deny pseudo-tty)\n");
    out.push_str("(deny file-read* file-write* file-ioctl (literal \"/dev/ptmx\"))\n");
}

/// Emit rules so `Security.framework` / `keytar` can reach `securityd`
/// and read/write the user's Keychain. Off by default — opt in via
/// `seatbelt.keychainAccess: true`.
///
/// Real-world Keychain access fans out across several daemons. At
/// minimum we need:
///
/// * `securityd` / `SecurityServer` — the actual Keychain server.
/// * `trustd` / `ocspd` — TLS trust evaluation; without them every
///   handshake logs "failed to copy trust settings".
/// * `cfprefsd.daemon` — `Security.framework` reads preferences for
///   trust settings, ACL prompts, etc.
/// * `xpcd` + `lsd.*` — XPC bootstrapper and LaunchServices, used to
///   resolve helper bundles when the keychain is unlocked.
///
/// On the filesystem side, the user's keychain DB lives under
/// `~/Library/Keychains` (read+write — keytar creates new entries),
/// `/private/var/db/mds` is Spotlight/MDS metadata that
/// `Security.framework` consults (read-only), and per-user XPC caches
/// live under `/private/var/folders` (read+write). The system keychain
/// stores under `/Library/Keychains` and `/System/Library/Keychains`
/// are already covered by the baseline `/Library` and `/System`
/// read-only allows, so we don't re-add them here.
fn write_keychain_rules(
    out: &mut String,
    request: &ExecutionRequest,
    user_keychains: Option<&str>,
) -> Result<(), ProfileError> {
    let enabled = request.seatbelt.as_ref().is_some_and(|c| c.keychain_access);
    if !enabled {
        return Ok(());
    }
    let user_keychains = user_keychains.ok_or_else(|| {
        ProfileError::Host(
            "User keychain directory was not prepared for keychainAccess".to_string(),
        )
    })?;

    out.push_str(";; --- keychainAccess: Mach IPC for Keychain (securityd, prefs, XPC, LS) ---\n");
    out.push_str("(allow mach-lookup");
    for name in seatbelt_policy::KEYCHAIN_GRANTED_NAMES {
        let _ = write!(out, "\n    (global-name {})", quote_scheme(name));
    }
    for prefix in seatbelt_policy::KEYCHAIN_GRANTED_PREFIXES {
        let _ = write!(
            out,
            "\n    (global-name-regex #\"^{}\")",
            prefix.replace('.', "\\.")
        );
    }
    out.push_str(")\n");

    out.push_str(";; --- keychainAccess: MDS keychain metadata + trustd protected store ---\n");
    out.push_str("(allow file-read*\n");
    // trustd's protected store of trust settings + revocation data.
    out.push_str("    (subpath \"/private/var/protected/trustd\")\n");
    out.push_str("    (subpath \"/private/var/db/mds\"))\n");

    out.push_str(";; --- keychainAccess: user keychain DB + XPC/folder caches (read+write) ---\n");
    out.push_str("(allow file-read* file-write*\n");
    let _ = writeln!(out, "    (subpath {})", quote_scheme(user_keychains));
    let _ = writeln!(out, "    (subpath {}))", quote_scheme(PER_USER_TEMP_DIR));
    Ok(())
}

/// Without `keychainAccess`, deny the Keychain servers after guiAccess and
/// custom grants. `extraMachLookups` follows, so its entries keep their V1 effect.
fn write_keychain_denies(
    out: &mut String,
    request: &ExecutionRequest,
    capture: Option<&CaptureRules>,
) {
    let seatbelt = request.seatbelt.as_ref();
    if seatbelt.is_some_and(|c| c.keychain_access) {
        return;
    }
    open_setting_rule(
        out,
        "keychainAccess",
        "keychainAccess=false: deny Keychain servers",
        "mach-lookup",
        seatbelt.is_some_and(|c| c.keychain_access_specified),
        capture,
    );
    for name in seatbelt_policy::KEYCHAIN_SERVER_NAMES {
        let _ = write!(out, "\n    (global-name {})", quote_scheme(name));
    }
    for prefix in seatbelt_policy::KEYCHAIN_SERVER_PREFIXES {
        let _ = write!(out, "\n    (global-name-prefix {})", quote_scheme(prefix));
    }
    out.push_str("\n)\n");
}

/// Emit caller-provided `extraMachLookups` rules: additional Mach service
/// global-names the inner process may resolve. No-op when the list is empty.
fn write_extra_seatbelt_rules(out: &mut String, request: &ExecutionRequest) {
    let Some(sb) = request.seatbelt.as_ref() else {
        return;
    };
    if sb.extra_mach_lookups.is_empty() {
        return;
    }

    out.push_str(";; --- extraMachLookups: caller-provided Mach services ---\n");
    out.push_str("(allow mach-lookup\n");
    for name in &sb.extra_mach_lookups {
        let _ = writeln!(out, "    (global-name {})", quote_scheme(name));
    }
    out.push_str(")\n");
}

/// The Seatbelt operation and name filters for one custom rule list.
struct CustomRuleTarget {
    field: &'static str,
    operation: &'static str,
    /// Filter for every name in scope; empty for the whole operation.
    scope: &'static str,
    exact: &'static str,
    prefix: &'static str,
}

const IOKIT_TARGET: CustomRuleTarget = CustomRuleTarget {
    field: "customIoKits",
    operation: "iokit-open",
    scope: "",
    exact: "iokit-user-client-class",
    prefix: "iokit-user-client-class-regex",
};
const LOOKUP_TARGET: CustomRuleTarget = CustomRuleTarget {
    field: "customMachLookups",
    operation: "mach-lookup",
    scope: "",
    exact: "global-name",
    prefix: "global-name-prefix",
};
const GLOBAL_REGISTER_TARGET: CustomRuleTarget = CustomRuleTarget {
    field: "customMachRegisters.global",
    operation: "mach-register",
    scope: " (global-name-prefix \"\")",
    exact: "global-name",
    prefix: "global-name-prefix",
};
const LOCAL_REGISTER_TARGET: CustomRuleTarget = CustomRuleTarget {
    field: "customMachRegisters.local",
    operation: "mach-register",
    scope: " (local-name-prefix \"\")",
    exact: "local-name",
    prefix: "local-name-prefix",
};

/// guiAccess's shared memory grant.
const GUI_POSIX_SHM_OPERATIONS: &str =
    "ipc-posix-shm-read-data ipc-posix-shm-write-data ipc-posix-shm-write-create";

/// Each shared memory operation and the lowest access level that grants it.
const POSIX_SHM_OPERATIONS: [(&str, SeatbeltPosixShmAccess); 5] = [
    ("ipc-posix-shm-read-data", SeatbeltPosixShmAccess::Read),
    ("ipc-posix-shm-read-metadata", SeatbeltPosixShmAccess::Read),
    (
        "ipc-posix-shm-write-data",
        SeatbeltPosixShmAccess::ReadWrite,
    ),
    ("ipc-posix-shm-write-create", SeatbeltPosixShmAccess::Create),
    ("ipc-posix-shm-write-unlink", SeatbeltPosixShmAccess::Own),
];

/// Shared memory operations whose level satisfies `include`.
fn posix_shm_operations(include: impl Fn(SeatbeltPosixShmAccess) -> bool) -> String {
    POSIX_SHM_OPERATIONS
        .iter()
        .filter(|(_, level)| include(*level))
        .map(|(operation, _)| *operation)
        .collect::<Vec<_>>()
        .join(" ")
}

const fn posix_shm_target(field: &'static str, operation: &'static str) -> CustomRuleTarget {
    CustomRuleTarget {
        field,
        operation,
        scope: "",
        exact: "ipc-posix-name",
        prefix: "ipc-posix-name-prefix",
    }
}

const SHM_LIST_TARGET: CustomRuleTarget = posix_shm_target("customPosixShm", "");
// Seatbelt prefers a rule that names an operation over a wildcard, so the
// deny names each one to win over every other shared memory rule.
const SHM_DENY_TARGET: CustomRuleTarget = posix_shm_target(
    "customPosixShm.deny",
    "ipc-posix-shm* ipc-posix-shm-read-data ipc-posix-shm-read-metadata \
     ipc-posix-shm-write-data ipc-posix-shm-write-create ipc-posix-shm-write-unlink",
);

fn custom_rule_targets(
    request: &ExecutionRequest,
) -> Vec<(&CustomRuleTarget, &SeatbeltCustomRules)> {
    let Some(config) = request.seatbelt.as_ref() else {
        return Vec::new();
    };
    let registers = config.custom_mach_registers.as_ref();
    [
        (&IOKIT_TARGET, config.custom_io_kits.as_ref()),
        (&LOOKUP_TARGET, config.custom_mach_lookups.as_ref()),
        (
            &GLOBAL_REGISTER_TARGET,
            registers.and_then(|r| r.global.as_ref()),
        ),
        (
            &LOCAL_REGISTER_TARGET,
            registers.and_then(|r| r.local.as_ref()),
        ),
    ]
    .into_iter()
    .filter_map(|(target, rules)| rules.map(|rules| (target, rules)))
    .collect()
}

/// Emit one `(<action> <operation> <filters>…)` rule for custom list entries.
fn write_custom_rule(
    out: &mut String,
    action: &str,
    target: &CustomRuleTarget,
    entries: &[String],
) {
    write_name_rule(out, action, target.operation, target, entries);
}

fn write_name_rule(
    out: &mut String,
    action: &str,
    operation: &str,
    target: &CustomRuleTarget,
    entries: &[String],
) {
    let _ = writeln!(out, "({action} {operation}");
    for entry in entries {
        let _ = match NamePattern::parse(entry) {
            NamePattern::Exact(name) => {
                writeln!(out, "    ({} {})", target.exact, quote_scheme(name))
            }
            // Validation limits IOKit class names to letters, digits, and '_'.
            NamePattern::Prefix(prefix) if target.prefix.ends_with("-regex") => {
                writeln!(out, "    ({} #\"^{prefix}\")", target.prefix)
            }
            NamePattern::Prefix(prefix) => {
                writeln!(out, "    ({} {})", target.prefix, quote_scheme(prefix))
            }
        };
    }
    out.push_str(")\n");
}

/// Emit custom `default` grants, `allow` lists, and the shared memory access
/// lists. Under captureDenials, a default grant reports each use like
/// guiAccess's grants.
fn write_custom_allows(
    out: &mut String,
    request: &ExecutionRequest,
    capture: Option<&CaptureRules>,
) {
    let report = capture
        .map(CaptureRules::grant_modifier)
        .unwrap_or_default();
    for (target, rules) in custom_rule_targets(request) {
        if seatbelt_policy::custom_default_allows(rules) {
            let _ = writeln!(out, ";; --- {}: default allow ---", target.field);
            let _ = writeln!(out, "(allow {}{report}{})", target.operation, target.scope);
        }
        if !rules.allow.is_empty() {
            let _ = writeln!(out, ";; --- {}.allow ---", target.field);
            write_custom_rule(out, "allow", target, &rules.allow);
        }
    }
    let Some(shm) = request
        .seatbelt
        .as_ref()
        .and_then(|c| c.custom_posix_shm.as_ref())
    else {
        return;
    };
    let default = seatbelt_policy::posix_shm_default(shm);
    if default != SeatbeltPosixShmAccess::Deny {
        out.push_str(";; --- customPosixShm: default grant ---\n");
        let operations = posix_shm_operations(|level| level <= default);
        let _ = writeln!(out, "(allow {operations}{report})");
    }
    write_posix_shm_access_lists(out, shm);
}

/// Give each listed shared memory name exactly its list's access. When two
/// rules name the same operations, Seatbelt applies the later one, so
/// broader prefixes go first and longer names override them.
fn write_posix_shm_access_lists(out: &mut String, shm: &SeatbeltCustomPosixShm) {
    let mut entries: Vec<_> = seatbelt_policy::posix_shm_access_lists(shm)
        .into_iter()
        .flat_map(|(list, level, entries)| entries.iter().map(move |e| (list, level, e)))
        .collect();
    entries.sort_by_key(|(_, _, entry)| match NamePattern::parse(entry) {
        NamePattern::Prefix(prefix) => (false, prefix.len()),
        NamePattern::Exact(_) => (true, 0),
    });
    for (list, level, entry) in entries {
        let entry = std::slice::from_ref(entry);
        let _ = writeln!(out, ";; --- customPosixShm.{list} ---");
        let granted = posix_shm_operations(|op| op <= level);
        write_name_rule(out, "allow", &granted, &SHM_LIST_TARGET, entry);
        let above = posix_shm_operations(|op| op > level);
        if !above.is_empty() {
            write_name_rule(out, "deny", &above, &SHM_LIST_TARGET, entry);
        }
    }
}

/// Emit custom `deny` lists after every allow, so they also remove MXC's
/// built-in grants.
fn write_custom_denies(out: &mut String, request: &ExecutionRequest) {
    for (target, rules) in custom_rule_targets(request) {
        if !rules.deny.is_empty() {
            let _ = writeln!(out, ";; --- {}.deny ---", target.field);
            write_custom_rule(out, "deny", target, &rules.deny);
        }
    }
    if let Some(shm) = request
        .seatbelt
        .as_ref()
        .and_then(|c| c.custom_posix_shm.as_ref())
        .filter(|shm| !shm.deny.is_empty())
    {
        let _ = writeln!(out, ";; --- {} ---", SHM_DENY_TARGET.field);
        write_custom_rule(out, "deny", &SHM_DENY_TARGET, &shm.deny);
    }
}

/// Quote a string for use as a TinyScheme string literal, escaping
/// embedded backslashes and double-quotes.
fn quote_scheme(s: &str) -> String {
    let mut q = String::with_capacity(s.len() + 2);
    q.push('"');
    q.push_str(&escape_for_quotes(s));
    q.push('"');
    q
}

fn escape_for_quotes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mxc_common::models::{
        NetworkAction, SeatbeltConfig, SeatbeltCustomDefault, SeatbeltCustomMachRegisters,
        SeatbeltCustomPosixShm, UiPolicy,
    };

    /// Whether some shared memory operation is granted for every name.
    fn grants_all_shm(p: &str) -> bool {
        p.lines()
            .any(|l| l.starts_with("(allow ipc-posix-shm") && l.ends_with(')'))
    }

    fn build_profile(request: &ExecutionRequest) -> Result<String, ProfileError> {
        build_profile_with_proxy(request, request.policy.network_proxy.address.as_ref())
    }

    fn build_profile_with_proxy(
        request: &ExecutionRequest,
        proxy_address: Option<&ProxyAddress>,
    ) -> Result<String, ProfileError> {
        let inputs = ProfileInputs {
            readonly_paths: request.policy.readonly_paths.clone(),
            readwrite_paths: request.policy.readwrite_paths.clone(),
            denied_paths: request.policy.denied_paths.clone(),
            user_keychains: request
                .seatbelt
                .as_ref()
                .is_some_and(|config| config.keychain_access)
                .then(|| "/Users/profile-test/Library/Keychains".into()),
            ..Default::default()
        };
        super::build_profile_with_proxy(request, proxy_address, &inputs)
    }

    fn req() -> ExecutionRequest {
        ExecutionRequest {
            script_code: "echo hi".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn baseline_profile_has_deny_default_and_baseline_allows() {
        let p = build_profile(&req()).unwrap();
        assert!(p.contains("(version 1)"));
        assert!(p.contains("(deny default)"));
        assert!(p.contains("(allow process-fork)"));
        assert!(p.contains("(allow process-exec)"));
        assert!(p.contains("(allow signal (target same-sandbox))"));
        assert!(p.contains("/usr/lib"));
        assert!(p.contains("/System"));
        assert!(p.contains("(subpath \"/bin\")"));
        assert!(p.contains("(subpath \"/usr/bin\")"));
        assert!(p.contains("(allow file-read-data (literal \"/\"))"));
    }

    #[test]
    fn readonly_paths_emit_subpath_allows() {
        let mut r = req();
        r.policy.readonly_paths = vec!["/opt/tools".into(), "/private/var/data".into()];
        let p = build_profile(&r).unwrap();
        assert!(p.contains("policy.readonlyPaths"));
        assert!(p.contains("(allow file-read*"));
        assert!(p.contains("(subpath \"/opt/tools\")"));
        assert!(p.contains("(subpath \"/private/var/data\")"));
        assert!(!p.contains("file-write* (subpath \"/opt/tools\")"));
    }

    #[test]
    fn readwrite_paths_emit_read_and_write_allows() {
        let mut r = req();
        r.policy.readwrite_paths = vec!["/private/tmp/output".into()];
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow file-read* file-write*"));
        assert!(p.contains("(subpath \"/private/tmp/output\")"));
    }

    #[test]
    fn denied_paths_appear_after_allows_to_override() {
        let mut r = req();
        r.policy.readwrite_paths = vec!["/private/tmp".into()];
        r.policy.denied_paths = vec!["/private/tmp/secret".into()];
        let p = build_profile(&r).unwrap();
        let allow_idx = p.find("(allow file-read* file-write*").unwrap();
        let deny_idx = p
            .find("(deny file-read* file-read-metadata file-write*")
            .unwrap();
        assert!(
            deny_idx > allow_idx,
            "deny rules must come after allow rules so they win on last-match"
        );
        assert!(p.contains("(subpath \"/private/tmp/secret\")"));
    }

    #[test]
    fn folders_above_denied_paths_cannot_be_moved() {
        let mut r = req();
        r.policy.readwrite_paths = vec!["/private/tmp/work".into()];
        r.policy.denied_paths = vec![
            "/private/tmp/work/a/secret".into(),
            "/private/tmp/work/a/b/key".into(),
            "/private/tmp/work/c".into(),
            "/private/tmp/work/c/d/inner".into(),
        ];
        let p = build_profile(&r).unwrap();
        let rule_start = p
            .find("(deny file-write-unlink file-write-create\n")
            .unwrap();
        let rule = &p[rule_start..rule_start + p[rule_start..].find("\n)\n").unwrap()];
        let locked: Vec<&str> = rule
            .lines()
            .skip(1)
            .map(|line| {
                line.trim()
                    .trim_start_matches("(literal \"")
                    .trim_end_matches("\")")
            })
            .collect();
        // `c` is already a denied subtree, so nothing at or below it is repeated.
        assert_eq!(
            locked,
            [
                "/private",
                "/private/tmp",
                "/private/tmp/work",
                "/private/tmp/work/a",
                "/private/tmp/work/a/b",
            ]
        );
        assert!(rule_start > p.find("(allow file-read* file-write*").unwrap());
    }

    #[test]
    fn denied_root_locks_no_folders() {
        let mut r = req();
        r.policy.denied_paths = vec!["/".into()];
        let p = build_profile(&r).unwrap();
        assert!(!p.contains("file-write-unlink"));
    }

    #[test]
    fn default_deny_network_emits_no_allow_network() {
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Deny));
        let p = build_profile(&r).unwrap();
        assert!(!p.contains("(allow network-outbound"));
        assert!(p.contains("network: default-deny"));
    }

    #[test]
    fn unsupported_directional_egress_rule_never_widens_to_allow_all() {
        // Backend validation rejects rules, and even a direct profile build
        // must not turn a denied default into allow-all.
        let mut r = req();
        r.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            allow: vec![crate::mxc_common::models::NetworkRule {
                to: vec![crate::mxc_common::models::NetworkPeer {
                    cidr: "192.0.2.1/32".parse().unwrap(),
                    except: Vec::new(),
                }],
                ..Default::default()
            }],
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert!(!p.contains("(allow network-outbound)"));
        assert!(p.contains("network: default-deny"));
        assert!(!p.contains("(remote"));
    }

    #[test]
    fn deny_with_loopback_proxy_keeps_port_scoped_reachability() {
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Deny));
        let address = ProxyAddress::new("127.0.0.1".into(), 8080);
        let p = build_profile_with_proxy(&r, Some(&address)).unwrap();
        assert!(!p.contains("(allow network-outbound)"));
        assert!(p.contains("8080"));
    }

    /// Regression test for the bracketed-IPv6 form, which the profile builder
    /// used to miss — it then fell through to the remote-proxy branch and
    /// emitted a bare `(allow network-outbound)` under a deny policy.
    #[test]
    fn every_loopback_proxy_spelling_stays_port_scoped_under_deny() {
        for host in [
            "127.0.0.1",
            "::1",
            "[::1]",
            "0:0:0:0:0:0:0:1",
            "[0:0:0:0:0:0:0:1]",
            "localhost",
            "LOCALHOST",
            "LocalHost",
        ] {
            let mut r = req();
            r.policy.network_egress = Some(egress(NetworkAction::Deny));
            let address = ProxyAddress::new(host.into(), 8080);
            let p = build_profile_with_proxy(&r, Some(&address)).unwrap();

            assert!(
                !p.contains("(allow network-outbound)"),
                "proxy host {host:?} widened egress to allow-all under default-deny; \
                 profile:\n{p}"
            );
            assert!(
                p.contains("(allow network-outbound (remote ip \"localhost:8080\"))"),
                "proxy host {host:?} did not emit port-scoped proxy reachability; \
                 profile:\n{p}"
            );
        }
    }

    /// Unreachable via real config (both upstream layers reject it), but if a
    /// loopback check ever diverges this must fail closed, not open.
    #[test]
    fn remote_proxy_under_deny_fails_closed() {
        for host in ["proxy.corp.example", "10.0.0.5", "[2001:db8::1]"] {
            let mut r = req();
            r.policy.network_egress = Some(egress(NetworkAction::Deny));
            let address = ProxyAddress::new(host.into(), 8080);
            let p = build_profile_with_proxy(&r, Some(&address)).unwrap();
            assert!(
                !p.contains("(allow network-outbound"),
                "remote proxy host {host:?} must not emit any outbound allow under \
                 default-deny; profile:\n{p}"
            );
        }
    }

    #[test]
    fn allow_outbound_no_hosts_emits_open_network_outbound() {
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow network-outbound)"));
    }

    #[test]
    fn directional_allow_outbound_still_closes_host_loopback() {
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        r.policy.network_ingress = Some(ingress(NetworkAction::Deny));
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow network-outbound)"));
        assert!(p.contains("(deny network-outbound (remote ip \"localhost:*\"))"));
        assert!(!p.contains("(allow network-inbound"));
    }

    #[test]
    fn loopback_proxy_under_default_deny_scopes_outbound_to_proxy_port() {
        // A cooperative loopback proxy must be reachable even though outbound
        // is default-deny — but only the proxy's exact port, not all of
        // loopback and not the whole network.
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Deny));
        let addr = ProxyAddress::new("127.0.0.1".into(), 8080);
        let p = build_profile_with_proxy(&r, Some(&addr)).unwrap();
        assert!(p.contains("(allow network-outbound (remote ip \"localhost:8080\"))"));
        // Must NOT open outbound to all loopback ports or the whole network.
        assert!(!p.contains("localhost:*"));
        assert!(!p.contains("(allow network-outbound)\n"));
    }

    #[test]
    fn remote_proxy_under_default_deny_emits_no_outbound_allow() {
        // A remote proxy can't be expressed as a reachability rule, so it fails
        // closed. Rejected upstream, so this only pins the fallback behavior.
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Deny));
        let addr = ProxyAddress::from_url(
            "http://proxy.example.com:8080",
            "proxy.example.com".into(),
            8080,
        );
        let p = build_profile_with_proxy(&r, Some(&addr)).unwrap();
        assert!(p.contains("fail closed"));
        assert!(!p.contains("(allow network-outbound"));
    }

    #[test]
    fn proxy_under_default_allow_does_not_add_scoped_rule() {
        // When outbound is already open (egress.default allow), the proxy
        // reachability rule is redundant and must not be emitted.
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        let addr = ProxyAddress::new("127.0.0.1".into(), 8080);
        let p = build_profile_with_proxy(&r, Some(&addr)).unwrap();
        assert!(p.contains("(allow network-outbound)\n"));
        assert!(!p.contains("(allow network-outbound (remote ip \"localhost:8080\"))"));
        assert!(p.contains("(deny network-outbound (remote ip \"localhost:*\"))"));
    }

    #[test]
    fn build_profile_wrapper_scopes_static_localhost_proxy() {
        // The convenience `build_profile` wrapper must honor a statically
        // configured proxy address (localhost:<port>), scoping the reachability
        // rule to that exact port under default-deny — not silently dropping it.
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Deny));
        r.policy.network_proxy = crate::mxc_common::models::ProxyConfig {
            address: Some(ProxyAddress::new("127.0.0.1".into(), 9091)),
        };
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow network-outbound (remote ip \"localhost:9091\"))"));
        assert!(!p.contains("localhost:*"));
    }

    #[test]
    fn directional_ingress_allow_emits_inbound_rule() {
        // server.listen() on macOS is governed by `network-inbound`, not
        // `network-bind` — with only `network-bind (local ip)` the bind()
        // succeeds and the kernel then rejects listen() with EPERM.
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        r.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: NetworkAction::Allow,
            host_loopback: NetworkAction::Deny,
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow network-inbound (local ip))"));
        assert!(p.contains("ingress.default=allow"));
    }

    #[test]
    fn omitted_ingress_default_omits_inbound_rule() {
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        let p = build_profile(&r).unwrap();
        assert!(!p.contains("network-inbound"));
    }

    #[test]
    fn ingress_allow_works_with_default_deny_outbound() {
        // Ingress is independent of outbound: a process can be
        // a pure server (no client traffic) and still accept local inbound.
        let mut r = req();
        r.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: NetworkAction::Allow,
            host_loopback: NetworkAction::Deny,
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow network-inbound (local ip))"));
        assert!(!p.contains("(allow network-outbound)"));
    }

    #[test]
    fn directional_egress_deny_emits_no_allow_network() {
        let mut r = req();
        r.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: NetworkAction::Deny,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert!(!p.contains("(allow network-outbound"));
        assert!(p.contains("network: default-deny"));
    }

    #[test]
    fn directional_egress_allow_emits_open_network_outbound() {
        let mut r = req();
        r.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: NetworkAction::Allow,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow network-outbound)"));
    }

    #[test]
    fn directional_ingress_default_allow_emits_inbound_rule() {
        // Seatbelt maps ingress.default (not hostLoopback) to the inbound rule.
        let mut r = req();
        r.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: NetworkAction::Allow,
            host_loopback: NetworkAction::Allow,
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow network-inbound (local ip))"));
    }

    #[test]
    fn directional_ingress_default_deny_omits_inbound_rule() {
        let mut r = req();
        r.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: NetworkAction::Deny,
            host_loopback: NetworkAction::Deny,
        });
        let p = build_profile(&r).unwrap();
        assert!(!p.contains("network-inbound"));
    }

    #[test]
    fn ingress_allow_with_host_loopback_deny_grants_inbound_without_loopback_egress() {
        let mut r = req();
        r.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: NetworkAction::Allow,
            host_loopback: NetworkAction::Deny,
        });
        let addr = ProxyAddress::new("127.0.0.1".into(), 9091);
        let p = build_profile_with_proxy(&r, Some(&addr)).unwrap();
        assert!(p.contains("(allow network-inbound (local ip))"));
        assert!(p.contains("(allow network-outbound (remote ip \"localhost:9091\"))"));
        // The bypass this posture exists to avoid: every other host port.
        assert!(!p.contains("(allow network-outbound (remote ip \"localhost:*\"))"));
        assert!(!p.contains("(allow network-outbound)"));
    }

    #[test]
    fn ingress_allow_with_host_loopback_deny_still_closes_loopback_under_egress_allow() {
        let mut r = req();
        r.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: NetworkAction::Allow,
            ..Default::default()
        });
        r.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: NetworkAction::Allow,
            host_loopback: NetworkAction::Deny,
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow network-inbound (local ip))"));
        assert!(p.contains("(allow network-outbound)"));
        assert!(
            p.find("(deny network-outbound (remote ip \"localhost:*\"))")
                > p.find("(allow network-outbound)"),
            "the localhost deny must follow the broad allow; profile:\n{p}"
        );
    }

    // --- network.ingress.hostLoopback -------------------------
    //
    // The posture only changes the profile in the two cells where it disagrees
    // with the egress default; the other two are already covered by the
    // baseline or by the blanket allow.

    fn ingress(action: NetworkAction) -> crate::mxc_common::models::NetworkIngressPolicy {
        crate::mxc_common::models::NetworkIngressPolicy {
            default: action,
            host_loopback: action,
        }
    }

    fn egress(action: NetworkAction) -> crate::mxc_common::models::NetworkEgressPolicy {
        crate::mxc_common::models::NetworkEgressPolicy {
            default: action,
            ..Default::default()
        }
    }

    #[test]
    fn host_loopback_deny_closes_loopback_under_open_egress() {
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        r.policy.network_ingress = Some(ingress(NetworkAction::Deny));
        let p = build_profile(&r).unwrap();

        assert!(p.contains("(allow network-outbound)"));
        assert!(p.contains("(deny network-outbound (remote ip \"localhost:*\"))"));
        // Between two rules that both match, Seatbelt takes the last one.
        assert!(
            p.find("(deny network-outbound (remote ip \"localhost:*\"))")
                > p.find("(allow network-outbound)"),
            "the loopback deny must follow the blanket allow to take effect"
        );
    }

    #[test]
    fn host_loopback_allow_keeps_loopback_open_under_open_egress() {
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        r.policy.network_ingress = Some(ingress(NetworkAction::Allow));
        let p = build_profile(&r).unwrap();

        assert!(p.contains("(allow network-outbound)"));
        assert!(!p.contains("localhost:*"));
    }

    #[test]
    fn host_loopback_allow_opens_loopback_under_deny_egress() {
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Deny));
        r.policy.network_ingress = Some(ingress(NetworkAction::Allow));
        let p = build_profile(&r).unwrap();

        assert!(p.contains("(allow network-outbound (remote ip \"localhost:*\"))"));
        assert!(!p.contains("(allow network-outbound)\n"));
    }

    #[test]
    fn host_loopback_deny_under_deny_egress_needs_no_rule() {
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Deny));
        r.policy.network_ingress = Some(ingress(NetworkAction::Deny));
        let p = build_profile(&r).unwrap();

        // `(deny default)` already covers it.
        assert!(!p.contains("localhost:*"));
        assert!(!p.contains("(allow network-outbound"));
    }

    #[test]
    fn omitted_ingress_under_open_egress_closes_host_loopback() {
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(deny network-outbound (remote ip \"localhost:*\"))"));
    }

    #[test]
    fn no_host_loopback_deny_can_swallow_the_proxy_allow() {
        // A proxy is only reachable under a deny egress default, and that arm
        // emits no `localhost:*` deny. Pin it: a deny reaching the profile
        // alongside the proxy allow would silently fail closed.
        for loopback in [NetworkAction::Allow, NetworkAction::Deny] {
            let mut r = req();
            r.policy.network_egress = Some(egress(NetworkAction::Deny));
            r.policy.network_ingress = Some(ingress(loopback));
            let addr = ProxyAddress::new("127.0.0.1".into(), 44444);
            let p = build_profile_with_proxy(&r, Some(&addr)).unwrap();

            assert!(
                p.contains("(allow network-outbound (remote ip \"localhost:44444\"))"),
                "hostLoopback={loopback:?}: the proxy allow must be emitted"
            );
            assert!(
                !p.contains("(deny network-outbound (remote ip \"localhost:*\"))"),
                "hostLoopback={loopback:?}: a loopback deny would swallow the proxy allow"
            );
        }
    }

    #[test]
    fn proxy_allow_is_emitted_after_the_host_loopback_allow() {
        // The only case where two `localhost` rules coexist. Both permit, so
        // order is harmless today — assert it anyway to keep the proxy
        // exception last if either rule ever becomes a deny.
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Deny));
        r.policy.network_ingress = Some(ingress(NetworkAction::Allow));
        let addr = ProxyAddress::new("127.0.0.1".into(), 44444);
        let p = build_profile_with_proxy(&r, Some(&addr)).unwrap();

        let loopback = p
            .find("(allow network-outbound (remote ip \"localhost:*\"))")
            .expect("hostLoopback=allow must emit the loopback allow");
        let proxy = p
            .find("(allow network-outbound (remote ip \"localhost:44444\"))")
            .expect("a loopback proxy must emit the port-scoped allow");
        assert!(proxy > loopback, "the proxy allow must be emitted last");
    }

    #[test]
    fn directional_deny_with_loopback_proxy_scopes_outbound_to_proxy_port() {
        // Deny + loopback proxy must grant only the selected proxy port.
        let mut r = req();
        r.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: NetworkAction::Deny,
            ..Default::default()
        });
        let addr = ProxyAddress::new("127.0.0.1".into(), 56159);
        let p = build_profile_with_proxy(&r, Some(&addr)).unwrap();
        assert!(p.contains("(allow network-outbound (remote ip \"localhost:56159\"))"));
        assert!(!p.contains("(allow network-outbound)\n"));
    }

    #[test]
    fn ui_disabled_blocks_windowserver() {
        let r = req();
        // Default UiPolicy has disable=true.
        assert!(r.policy.ui.disable);
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(deny mach-lookup"));
        assert!(p.contains("com.apple.windowserver.active"));
    }

    #[test]
    fn ui_enabled_allows_windowserver_and_clipboard() {
        let mut r = req();
        r.policy.ui = UiPolicy {
            disable: false,
            clipboard: ClipboardPolicy::All,
            injection: true,
        };
        let p = build_profile(&r).unwrap();
        // UI enabled → allow WindowServer
        assert!(p.contains("(allow mach-lookup"));
        assert!(p.contains("com.apple.windowserver.active"));
        // Clipboard=all → allow pasteboard
        assert!(p.contains("com.apple.pasteboard.1"));
        assert!(!p.contains("IOHIDLibUserClient"));
    }

    #[test]
    fn clipboard_none_blocks_pasteboard() {
        let r = req();
        // Default clipboard is None.
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(deny mach-lookup (global-name-prefix \"com.apple.pasteboard.\"))"));
        assert!(!p.contains("(global-name \"com.apple.pasteboard.1\")"));
    }

    /// Like the Keychain denies, the pasteboard deny follows every broader
    /// Mach grant, including custom allow lists.
    #[test]
    fn clipboard_deny_follows_custom_mach_grants() {
        let mut r = req();
        r.policy.ui.disable = false;
        r.seatbelt = Some(SeatbeltConfig {
            gui_access: true,
            custom_mach_lookups: Some(SeatbeltCustomRules {
                default: Some(SeatbeltCustomDefault::Allow),
                allow: vec!["com.apple.*".into()],
                deny: Vec::new(),
            }),
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        let deny = p.find("ui.clipboard=none: deny").expect("pasteboard deny");
        assert!(p.find("customMachLookups: default allow").unwrap() < deny);
        assert!(p.find("customMachLookups.allow").unwrap() < deny);
    }

    #[test]
    fn injection_false_blocks_hid_iokit() {
        let r = req();
        let p = build_profile(&r).unwrap();
        assert!(p.contains("IOHIDLibUserClient"));
    }

    #[test]
    fn profile_override_takes_precedence() {
        let mut r = req();
        r.policy.readonly_paths = vec!["/should/be/ignored".into()];
        r.seatbelt = Some(SeatbeltConfig {
            profile_override: Some("(version 1)(allow default)".into()),
            gui_access: false,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert_eq!(p, "(version 1)(allow default)");
    }

    #[test]
    fn paths_with_quotes_and_backslashes_are_escaped() {
        let mut r = req();
        // Hypothetical adversarial input — we never want a path to break out
        // of the quoted string and inject Scheme.
        r.policy.readonly_paths = vec!["/private/tmp/a\"b\\c".into()];
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(subpath \"/private/tmp/a\\\"b\\\\c\")"));
    }

    const FS_SECTION: &str =
        ";; --- policy.readonlyPaths / policy.readwritePaths (shallow-to-deep) ---";
    const RO_STRIP: &str = "(deny file-write* network-bind network-outbound\n";

    /// The policy-derived filesystem section, excluding the always-emitted
    /// baseline rules that also start with `(allow file-read*`.
    fn fs_section(profile: &str) -> &str {
        profile
            .find(FS_SECTION)
            .map(|i| &profile[i..])
            .unwrap_or("")
    }
    const RW_RULE: &str = "(allow file-read* file-write* network-bind network-outbound\n";
    const DENY_RULE: &str =
        "(deny file-read* file-read-metadata file-write* network-bind network-outbound\n";

    #[test]
    fn readwrite_paths_emit_unix_socket_ops() {
        let mut r = req();
        r.policy.readwrite_paths = vec!["/private/tmp/output".into()];
        let p = build_profile(&r).unwrap();
        let idx = p.find(RW_RULE).expect("readwrite rule");
        assert!(p[idx..].contains("(subpath \"/private/tmp/output\")"));
    }

    #[test]
    fn readwrite_unix_socket_ops_are_independent_of_network_policy() {
        // AF_UNIX bind/connect follow the filesystem policy, so a default-deny
        // network policy with denied ingress must still permit them.
        let mut r = req();
        r.policy.readwrite_paths = vec!["/private/tmp/output".into()];
        r.policy.network_egress = Some(egress(NetworkAction::Deny));
        let p = build_profile(&r).unwrap();
        assert!(p.contains(RW_RULE));
        assert!(!p.contains("network-inbound"));
        assert!(!p.contains("(allow network-outbound)"));
    }

    #[test]
    fn denied_paths_deny_outbound_under_default_allow() {
        // `egress.default: allow` emits a bare `(allow network-outbound)`, which
        // on its own grants AF_UNIX `connect()`. A denied subtree must still
        // deny it. Position relative to that unfiltered allow is deliberately
        // not asserted: an unfiltered rule cannot override a path-filtered one
        // in either direction, so pinning the order would encode a constraint
        // that does not exist. The orderings that *do* matter — deny after the
        // filtered read-write allows — are covered by
        // `denied_paths_appear_after_allows_to_override` and
        // `denied_paths_deny_unix_socket_ops_after_allows`.
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        r.policy.denied_paths = vec!["/private/tmp/secret".into()];
        let p = build_profile(&r).unwrap();
        let deny_idx = p.find(DENY_RULE).expect("deny must cover network-outbound");
        assert!(p[deny_idx..].contains("(subpath \"/private/tmp/secret\")"));
    }

    #[test]
    fn readonly_paths_do_not_get_unix_socket_ops() {
        let mut r = req();
        r.policy.readonly_paths = vec!["/private/tmp/input".into()];
        let p = build_profile(&r).unwrap();
        assert!(!p.contains(RW_RULE));
        // The only socket mention for a read-only path is the explicit removal.
        assert!(!p.contains("allow network-bind"));
        assert!(fs_section(&p).contains(RO_STRIP));
    }

    #[test]
    fn denied_paths_deny_unix_socket_ops_after_allows() {
        let mut r = req();
        r.policy.readwrite_paths = vec!["/private/tmp".into()];
        r.policy.denied_paths = vec!["/private/tmp/secret".into()];
        let p = build_profile(&r).unwrap();
        let deny_idx = p.find(DENY_RULE).expect("deny must cover socket ops");
        let allow_idx = p.find(RW_RULE).expect("allow rule");
        assert!(
            deny_idx > allow_idx,
            "deny must follow allow so last-match-wins re-denies the socket path"
        );
        assert!(p[deny_idx..].contains("(subpath \"/private/tmp/secret\")"));
    }

    #[test]
    fn denied_paths_name_metadata_reads_explicitly() {
        // The baseline emits an unfiltered `(allow file-read-metadata)` for
        // path resolution. A rule naming that operation outranks one that only
        // reaches it through `file-read*`, so the deny has to name it too or a
        // denied path still answers `stat()`.
        let mut r = req();
        r.policy.readwrite_paths = vec!["/private/tmp".into()];
        r.policy.denied_paths = vec!["/private/tmp/secret".into()];
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow file-read-metadata)"));
        let deny_idx = p
            .find(DENY_RULE)
            .expect("deny must name file-read-metadata");
        assert!(p[deny_idx..].contains("(subpath \"/private/tmp/secret\")"));
    }

    #[test]
    fn nested_readonly_keeps_write_away_from_broader_readwrite() {
        // The nested read-only rule must remove the broader write grant.
        let mut r = req();
        r.policy.readwrite_paths = vec!["/private/tmp".into()];
        r.policy.readonly_paths = vec!["/private/tmp/secret".into()];
        let p = build_profile(&r).unwrap();

        let rw_idx = p.find(RW_RULE).expect("readwrite rule");
        let strip_idx = p.find(RO_STRIP).expect("read-only must strip write");
        assert!(
            strip_idx > rw_idx,
            "deepest intent must be emitted last, profile:\n{p}"
        );
        assert!(p[strip_idx..].contains("(subpath \"/private/tmp/secret\")"));
    }

    #[test]
    fn nested_readwrite_still_wins_inside_broader_readonly() {
        // The mirror case: the deeper read-write entry must survive, otherwise
        // depth ordering would have simply inverted the bug.
        let mut r = req();
        r.policy.readonly_paths = vec!["/private/tmp".into()];
        r.policy.readwrite_paths = vec!["/private/tmp/build".into()];
        let p = build_profile(&r).unwrap();

        let strip_idx = p.find(RO_STRIP).expect("read-only strip");
        let rw_idx = p.find(RW_RULE).expect("readwrite rule");
        assert!(
            rw_idx > strip_idx,
            "deeper readwrite must win, profile:\n{p}"
        );
        assert!(p[rw_idx..].contains("(subpath \"/private/tmp/build\")"));
    }

    #[test]
    fn readonly_socket_strip_survives_a_default_allow_outbound() {
        // `egress.default: "allow"` emits an unfiltered `(allow
        // network-outbound)`. The read-only strip still governs AF_UNIX
        // `connect()` under that subtree, because an unfiltered rule does not
        // override a path-filtered one. Verified end-to-end against
        // `mxc-exec-mac` with a listener created outside the sandbox: this
        // policy denies `connect()` with EPERM, while the same policy with the
        // path moved to `readwrite_paths` connects.
        //
        // Emission order relative to the unfiltered allow is deliberately not
        // asserted — it has no bearing on the outcome.
        let mut r = req();
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        r.policy.readonly_paths = vec!["/private/tmp/ro".into()];
        let p = build_profile(&r).unwrap();

        let strip_idx = p.find(RO_STRIP).expect("read-only strip");
        assert!(p[strip_idx..].contains("(subpath \"/private/tmp/ro\")"));
    }

    #[test]
    fn readonly_wins_over_readwrite_for_the_same_prepared_path() {
        let mut r = req();
        r.policy.readonly_paths = vec!["/private/tmp/x".into()];
        r.policy.readwrite_paths = vec!["/private/tmp/x".into()];
        let p = build_profile(&r).unwrap();

        assert!(fs_section(&p).contains("(subpath \"/private/tmp/x\")"));
        assert!(
            !p.contains(RW_RULE),
            "aliased readwrite entry must be dropped, profile was:\n{p}"
        );
    }

    #[test]
    fn denied_wins_over_the_same_prepared_readonly_and_readwrite() {
        let mut r = req();
        r.policy.denied_paths = vec!["/private/tmp/x".into()];
        r.policy.readonly_paths = vec!["/private/tmp/x".into()];
        r.policy.readwrite_paths = vec!["/private/tmp/x".into()];
        let p = build_profile(&r).unwrap();

        assert!(!p.contains(FS_SECTION), "profile:\n{p}");
        assert!(!p.contains(RW_RULE), "profile:\n{p}");
        let deny_idx = p.find(DENY_RULE).expect("deny rule");
        assert!(p[deny_idx..].contains("(subpath \"/private/tmp/x\")"));
    }

    #[test]
    fn distinct_paths_survive_resolved_precedence() {
        let mut r = req();
        r.policy.readonly_paths = vec!["/private/tmp/ro".into()];
        r.policy.readwrite_paths = vec!["/private/tmp/rw".into()];
        let p = build_profile(&r).unwrap();

        assert!(fs_section(&p).contains("(subpath \"/private/tmp/ro\")"));
        let rw_idx = p.find(RW_RULE).expect("readwrite rule");
        assert!(p[rw_idx..].contains("(subpath \"/private/tmp/rw\")"));
    }

    #[test]
    fn empty_policy_still_compiles_to_valid_profile() {
        let r = req();
        let p = build_profile(&r).unwrap();
        // Profile must always start with `(version 1)` and contain `(deny default)`.
        assert!(p.starts_with("(version 1)"));
        assert!(p.contains("(deny default)"));
        // No empty `(allow file-read*\n)` block — that would be invalid Scheme.
        assert!(!p.contains("(allow file-read*\n)\n"));
    }

    #[test]
    fn gui_access_adds_mach_services_for_gui_apps() {
        let mut r = req();
        r.policy.ui = UiPolicy {
            disable: false,
            clipboard: ClipboardPolicy::None,
            injection: true,
        };
        r.seatbelt = Some(SeatbeltConfig {
            profile_override: None,
            gui_access: true,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        // Wildcard mach-lookup and mach-register for GUI apps
        assert!(
            p.contains("(allow mach-lookup)"),
            "missing wildcard mach-lookup"
        );
        assert!(p.contains("(allow mach-register)"), "missing mach-register");
        // IOKit for GPU
        assert!(p.contains("(allow iokit-open)"), "missing iokit-open");
        // Temp/cache write access
        assert!(p.contains("/private/tmp"), "missing /private/tmp");
        assert!(
            p.contains("/private/var/folders"),
            "missing /private/var/folders"
        );
    }

    #[test]
    fn gui_access_false_omits_gui_services() {
        let mut r = req();
        r.policy.ui = UiPolicy {
            disable: false,
            clipboard: ClipboardPolicy::None,
            injection: true,
        };
        r.seatbelt = Some(SeatbeltConfig {
            profile_override: None,
            gui_access: false,
            // Pin nested_pty off so this test stays focused on
            // gui_access semantics (otherwise it emits iokit-open).
            nested_pty: false,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        // Basic UI services should be present
        assert!(p.contains("com.apple.windowserver.active"));
        // GUI-specific wildcard should NOT be present
        assert!(!p.contains("(allow mach-lookup)\n"));
        assert!(!p.contains("(allow iokit-open)"));
    }

    #[test]
    fn gui_access_requires_ui_enabled() {
        let mut r = req();
        // ui.disable = true (default) but gui_access = true
        r.seatbelt = Some(SeatbeltConfig {
            profile_override: None,
            gui_access: true,
            // Pin nested_pty off so this test isolates the
            // gui_access + ui.disable interaction.
            nested_pty: false,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        // Should NOT emit GUI services when UI is disabled
        assert!(!p.contains("com.apple.CARenderServer"));
        assert!(!p.contains("(allow iokit-open)"));
        // Should have the deny block instead
        assert!(p.contains("ui.disable: deny WindowServer"));
    }

    #[test]
    fn nested_pty_default_on_emits_pty_rules() {
        // When seatbelt is absent the builder should still
        // emit nested_pty rules — that's the documented default behavior.
        let r = req();
        assert!(r.seatbelt.is_none());
        let p = build_profile(&r).unwrap();
        assert!(p.contains("nestedPty"), "nestedPty comment missing");
        assert!(p.contains("(allow pseudo-tty)"));
        assert!(p.contains("(literal \"/dev/ptmx\")"));
    }

    #[test]
    fn nested_pty_explicit_true_emits_pty_rules() {
        let mut r = req();
        r.seatbelt = Some(SeatbeltConfig {
            nested_pty: true,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow pseudo-tty)"));
        assert!(p.contains("(literal \"/dev/ptmx\")"));
    }

    #[test]
    fn nested_pty_false_denies_pty_allocation_in_every_mode() {
        let mut r = req();
        r.seatbelt = Some(SeatbeltConfig {
            nested_pty: false,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert!(!p.contains("(allow pseudo-tty)"), "{p}");
        assert!(p.contains("(deny pseudo-tty)"), "{p}");

        // Allow mode's (allow default) must not reopen a written nestedPty=false.
        let mut r = capture_request(CaptureDenialsMode::Allow, false);
        r.seatbelt.as_mut().unwrap().nested_pty = false;
        let p = capture_profile(&r);
        assert!(!p.contains("(allow pseudo-tty)"), "{p}");
        assert!(
            p.contains("(deny pseudo-tty (with message \"mxc-capture-test\"))\n"),
            "{p}"
        );
        assert!(
            p.contains(
                "(deny file-read* file-write* file-ioctl (with message \"mxc-capture-test\") \
                 (literal \"/dev/ptmx\"))\n"
            ),
            "{p}"
        );
    }

    #[test]
    fn gui_access_does_not_grant_pty_allocation() {
        let mut r = req();
        r.policy.ui = UiPolicy {
            disable: false,
            clipboard: ClipboardPolicy::None,
            injection: true,
        };
        for nested_pty in [true, false] {
            r.seatbelt = Some(SeatbeltConfig {
                gui_access: true,
                nested_pty,
                ..Default::default()
            });
            let p = build_profile(&r).unwrap();
            assert!(p.contains("(allow iokit-open)"));
            assert_eq!(p.contains("(allow pseudo-tty)"), nested_pty, "{p}");
            assert_eq!(p.contains("(deny pseudo-tty)"), !nested_pty, "{p}");
        }
    }

    #[test]
    fn nested_pty_emits_when_gui_access_set_but_ui_disabled() {
        // gui_access=true with ui.disable=true means write_ui_rules
        // suppresses the GUI block — so nested_pty must NOT skip itself.
        let mut r = req();
        assert!(
            r.policy.ui.disable,
            "default ui.disable expected to be true"
        );
        r.seatbelt = Some(SeatbeltConfig {
            gui_access: true,
            nested_pty: true,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains("nestedPty"));
        assert!(p.contains("(allow pseudo-tty)"));
        assert!(p.contains("/dev/ptmx"));
    }

    #[test]
    fn keychain_access_default_off_denies_keychain_servers() {
        let r = req();
        let p = build_profile(&r).unwrap();
        assert!(!p.contains(";; --- keychainAccess: "));
        assert!(p.contains(
            "(deny mach-lookup\n    (global-name \"com.apple.SecurityServer\")\n    \
             (global-name-prefix \"com.apple.securityd\")\n)"
        ));
        assert!(!p.contains("com.apple.cfprefsd.daemon"));
        assert!(!p.contains("com.apple.lsd"));
        assert!(!p.contains("/Library/Keychains"));
        assert!(!p.contains("/private/var/db/mds"));
    }

    /// guiAccess cannot reach the Keychain servers, but an extraMachLookups
    /// entry still can, as in V1.
    #[test]
    fn keychain_denies_follow_gui_access_but_not_extra_lookups() {
        let mut r = req();
        r.policy.ui.disable = false;
        r.seatbelt = Some(SeatbeltConfig {
            gui_access: true,
            extra_mach_lookups: vec!["com.apple.SecurityServer".into()],
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        let deny = p.find("keychainAccess=false: deny").expect("keychain deny");
        assert!(p.find("(allow mach-lookup)").unwrap() < deny);
        let extra = p.find(";; --- extraMachLookups").unwrap();
        assert!(deny < extra);
        assert!(extra < p.find("ui.clipboard=none: deny").unwrap());

        r.seatbelt.as_mut().unwrap().keychain_access = true;
        let p = build_profile(&r).unwrap();
        assert!(!p.contains("keychainAccess=false"));
    }

    /// Setting folder grants follow the filesystem policy, so a read-only
    /// parent doesn't block them. Policy entries at or inside a granted
    /// folder are repeated after the grants, and deniedPaths stays last.
    #[test]
    fn filesystem_policy_at_or_inside_setting_grants_still_applies() {
        let mut r = req();
        r.policy.ui.disable = false;
        r.policy.readonly_paths = vec![
            "/private".into(),
            "/Users/profile-test".into(),
            "/Users/profile-test/Library/Keychains".into(),
            "/private/tmp/ro".into(),
        ];
        r.policy.readwrite_paths = vec!["/private/tmp/ro/rw".into()];
        r.policy.denied_paths = vec!["/private/var/folders/xy".into()];
        r.seatbelt = Some(SeatbeltConfig {
            gui_access: true,
            keychain_access: true,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        let gui = p.find("guiAccess: allow writing").unwrap();
        let keychain = p.find("keychainAccess: user keychain").unwrap();
        let fs = p.find(FS_SECTION).unwrap();
        let within = p.find(FS_WITHIN_GRANTS_SECTION).unwrap();
        let denied = p.find("policy.deniedPaths").unwrap();
        assert!(fs < keychain && keychain < gui && gui < within && within < denied);

        let repeated = &p[within..denied];
        let strip = |path: &str| format!("{RO_STRIP}    (subpath \"{path}\")");
        assert!(!repeated.contains(&strip("/private")), "{repeated}");
        assert!(
            !repeated.contains(&strip("/Users/profile-test")),
            "{repeated}"
        );
        assert!(repeated.contains(&strip("/Users/profile-test/Library/Keychains")));
        let tmp_ro = repeated.find(&strip("/private/tmp/ro")).unwrap();
        let tmp_rw = repeated
            .find(&format!("{RW_RULE}    (subpath \"/private/tmp/ro/rw\")"))
            .unwrap();
        assert!(tmp_ro < tmp_rw, "{repeated}");
    }

    #[test]
    fn keychain_access_true_allows_securityd_mach_services() {
        let mut r = req();
        r.seatbelt = Some(SeatbeltConfig {
            keychain_access: true,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains("keychainAccess"));
        // Mach surface
        assert!(p.contains("com.apple.SecurityServer"));
        assert!(p.contains("com.apple.securityd"));
        assert!(p.contains("com.apple.cfprefsd.daemon"));
        assert!(p.contains("com.apple.xpcd"));
        assert!(p.contains("(global-name-regex #\"^com\\.apple\\.lsd\\.\")"));
    }

    #[test]
    fn keychain_access_true_allows_filesystem_paths() {
        let mut r = req();
        r.seatbelt = Some(SeatbeltConfig {
            keychain_access: true,
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        // /Library/Keychains and /System/Library/Keychains are read via
        // the baseline /Library and /System read-only allows; we don't
        // re-emit them here.
        assert!(p.contains("(subpath \"/private/var/db/mds\")"));
        // Read+write surfaces
        assert!(
            p.contains("(subpath \"/Users/profile-test/Library/Keychains\")"),
            "missing user keychain subpath"
        );
        assert!(p.contains("(subpath \"/private/var/folders\")"));
    }

    #[test]
    fn extra_mach_lookups_emits_grouped_allow_form() {
        let mut r = req();
        r.seatbelt = Some(SeatbeltConfig {
            extra_mach_lookups: vec![
                "com.apple.example.one".to_string(),
                "com.apple.example.two".to_string(),
            ],
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains(";; --- extraMachLookups"));
        assert!(p.contains("(allow mach-lookup\n    (global-name \"com.apple.example.one\")\n    (global-name \"com.apple.example.two\")\n)"));
    }

    #[test]
    fn extra_mach_lookups_omitted_when_empty() {
        let mut r = req();
        r.seatbelt = Some(SeatbeltConfig::default());
        let p = build_profile(&r).unwrap();
        assert!(!p.contains("extraMachLookups"));
    }

    #[test]
    fn extra_mach_lookups_escape_embedded_quotes() {
        let mut r = req();
        r.seatbelt = Some(SeatbeltConfig {
            extra_mach_lookups: vec!["weird\"name".to_string()],
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(global-name \"weird\\\"name\")"));
    }

    #[test]
    fn developer_dir_rule_grants_read_only_subpath() {
        let mut out = String::new();
        write_developer_dir_rule(&mut out, Some("/Applications/Xcode.app"));
        assert!(out.contains("(allow file-read* (subpath \"/Applications/Xcode.app\"))"));
        // The xcrun shims only need to read it; a write grant would widen the
        // sandbox for no benefit.
        assert!(!out.contains("file-write"));
    }

    #[test]
    fn developer_dir_rule_escapes_embedded_quotes() {
        let mut out = String::new();
        write_developer_dir_rule(&mut out, Some("/tmp/we\"ird/Developer"));
        assert!(out.contains("(subpath \"/tmp/we\\\"ird/Developer\")"));
    }

    #[test]
    fn developer_dir_absent_emits_nothing() {
        let mut out = String::new();
        write_developer_dir_rule(&mut out, None);
        assert!(out.is_empty());
    }

    #[test]
    fn profile_uses_prepared_paths_instead_of_host_discovery() {
        let mut request = req();
        request.policy.readonly_paths = vec!["/unprepared/path".into()];
        request.seatbelt = Some(SeatbeltConfig {
            keychain_access: true,
            ..Default::default()
        });
        let inputs = ProfileInputs {
            readonly_paths: vec!["/prepared/readonly".into()],
            readwrite_paths: vec!["/prepared/readwrite".into()],
            denied_paths: vec!["/prepared/denied".into()],
            developer_dir: Some("/Applications/ProfileTest.app".into()),
            user_keychains: Some("/Users/prepared/Library/Keychains".into()),
            capture_tag: None,
        };
        let profile = super::build_profile_with_proxy(&request, None, &inputs).unwrap();
        for path in [
            "/prepared/readonly",
            "/prepared/readwrite",
            "/prepared/denied",
            "/Applications/ProfileTest.app",
            "/Users/prepared/Library/Keychains",
        ] {
            assert!(
                profile.contains(&format!("(subpath \"{path}\")")),
                "{profile}"
            );
        }
        assert!(!profile.contains("/unprepared/path"), "{profile}");
    }

    #[test]
    fn keychain_access_requires_a_prepared_user_directory() {
        let mut request = req();
        request.seatbelt = Some(SeatbeltConfig {
            keychain_access: true,
            ..Default::default()
        });
        let error =
            super::build_profile_with_proxy(&request, None, &ProfileInputs::default()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not prepared for keychainAccess"),
            "{error}"
        );
    }

    fn capture_request(mode: CaptureDenialsMode, gui_access: bool) -> ExecutionRequest {
        let mut r = req();
        r.policy.ui = UiPolicy {
            disable: !gui_access,
            clipboard: ClipboardPolicy::None,
            injection: false,
        };
        r.policy.network_egress = Some(egress(NetworkAction::Allow));
        r.seatbelt = Some(SeatbeltConfig {
            gui_access,
            capture_denials: Some(crate::mxc_common::models::CaptureDenialsConfig {
                mode,
                ..Default::default()
            }),
            ..Default::default()
        });
        r
    }

    fn capture_profile(request: &ExecutionRequest) -> String {
        let inputs = ProfileInputs {
            denied_paths: vec!["/prepared/denied".into()],
            capture_tag: Some("mxc-capture-test".into()),
            ..Default::default()
        };
        super::build_profile_with_proxy(request, None, &inputs).unwrap()
    }

    fn deny_lines(profile: &str) -> Vec<&str> {
        profile
            .lines()
            .filter(|line| line.starts_with("(deny "))
            .collect()
    }

    #[test]
    fn capture_block_mode_tags_every_deny_rule() {
        let p = capture_profile(&capture_request(CaptureDenialsMode::Block, false));
        assert!(
            p.contains("(deny default (with message \"mxc-capture-test\"))"),
            "{p}"
        );
        // ui.disable, clipboard, injection, hostLoopback, and deniedPaths denies.
        let denies = deny_lines(&p);
        assert!(denies.len() >= 6, "{p}");
        for line in denies {
            assert!(
                line.contains(" (with message \"mxc-capture-test\")"),
                "{line}"
            );
        }
        assert!(p.contains(
            "(deny network-outbound (with message \"mxc-capture-test\") (remote ip \"localhost:*\"))"
        ));
    }

    #[test]
    fn capture_allow_mode_reports_instead_of_denying_by_default() {
        let r = capture_request(CaptureDenialsMode::Allow, false);
        let p = capture_profile(&r);
        assert!(p.starts_with(
            "(version 1)\n(allow default (with report) (with message \"mxc-capture-test\"))\n"
        ));
        assert!(!p.contains("(deny default"), "{p}");
        // Explicit denies stay enforced.
        assert!(p.contains(
            "(deny file-read* file-read-metadata file-write* network-bind network-outbound (with message \"mxc-capture-test\")\n"
        ));
        // Omitted settings allow and report; only written ones are enforced.
        let settings = [
            ("ui.disable", "ui.disable: deny"),
            ("ui.clipboard", "ui.clipboard=none: deny"),
            ("ui.injection", "ui.injection=false: deny"),
            ("keychainAccess", "keychainAccess=false: deny"),
        ];
        let mut written = capture_request(CaptureDenialsMode::Allow, false);
        written.policy.ui_fields_specified.disable = true;
        written.seatbelt.as_mut().unwrap().keychain_access_specified = true;
        for (request, enforced) in [(&r, [false; 4]), (&written, [true, false, false, true])] {
            let p = capture_profile(request);
            for ((field, deny), enforced) in settings.into_iter().zip(enforced) {
                assert_eq!(p.contains(deny), enforced, "{deny}\n{p}");
                let report = format!(";; --- {field} omitted: allow and report ---\n");
                assert_eq!(p.contains(&report), !enforced, "{field}\n{p}");
            }
        }
        assert!(capture_profile(&written).contains(
            ";; --- ui.clipboard omitted: allow and report ---\n\
             (allow mach-lookup (with report) (with message \"mxc-capture-test\") \
             (global-name-prefix \"com.apple.pasteboard.\"))\n"
        ));
    }

    #[test]
    fn capture_allow_mode_preserves_loopback_policy_and_proxy_exception() {
        let inputs = ProfileInputs {
            capture_tag: Some("mxc-capture-test".into()),
            ..Default::default()
        };
        let proxy = ProxyAddress::new("127.0.0.1".into(), 44444);
        for loopback in [NetworkAction::Deny, NetworkAction::Allow] {
            let mut request = capture_request(CaptureDenialsMode::Allow, false);
            request.policy.network_egress = Some(egress(NetworkAction::Deny));
            request.policy.network_ingress =
                Some(crate::mxc_common::models::NetworkIngressPolicy {
                    default: NetworkAction::Allow,
                    host_loopback: loopback,
                });
            let loopback_rule = match loopback {
                NetworkAction::Deny =>
                    "(deny network-outbound (with message \"mxc-capture-test\") (remote ip \"localhost:*\"))",
                NetworkAction::Allow =>
                    "(allow network-outbound (remote ip \"localhost:*\"))",
            };
            let profile = super::build_profile_with_proxy(&request, None, &inputs).unwrap();
            assert!(profile.contains(loopback_rule), "{profile}");

            let profile = super::build_profile_with_proxy(&request, Some(&proxy), &inputs).unwrap();
            let loopback_position = profile.find(loopback_rule).expect("loopback rule");
            let proxy_position = profile
                .find("(allow network-outbound (remote ip \"localhost:44444\"))")
                .expect("proxy-port exception");
            assert!(proxy_position > loopback_position, "{profile}");
        }
    }

    #[test]
    fn capture_reports_broad_gui_grants_under_the_grant_tag() {
        let p = capture_profile(&capture_request(CaptureDenialsMode::Block, true));
        let report = " (with report) (with message \"mxc-capture-test:grant\")";
        for op in [
            "mach-lookup",
            "mach-register",
            "iokit-open",
            GUI_POSIX_SHM_OPERATIONS,
        ] {
            assert!(p.contains(&format!("(allow {op}{report})")), "{op}: {p}");
        }
    }

    #[test]
    fn capture_without_a_prepared_tag_fails_closed() {
        let request = capture_request(CaptureDenialsMode::Block, false);
        let error =
            super::build_profile_with_proxy(&request, None, &ProfileInputs::default()).unwrap_err();
        assert!(
            matches!(&error, ProfileError::Host(m) if m.contains("log tag was not prepared")),
            "{error}"
        );

        let mut request = request;
        request.seatbelt.as_mut().unwrap().profile_override = Some("(version 1)".into());
        let error =
            super::build_profile_with_proxy(&request, None, &ProfileInputs::default()).unwrap_err();
        assert!(
            matches!(&error, ProfileError::Policy(m) if m.contains("profileOverride")),
            "{error}"
        );
    }

    fn custom_rules(
        default: SeatbeltCustomDefault,
        allow: &[&str],
        deny: &[&str],
    ) -> SeatbeltCustomRules {
        SeatbeltCustomRules {
            default: Some(default),
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// guiAccess with every custom block set to `default: deny` and one
    /// exact and one prefix entry in each list.
    fn custom_request() -> ExecutionRequest {
        let mut r = req();
        r.policy.ui.disable = false;
        let rules = |a: &str, d: &str| {
            custom_rules(SeatbeltCustomDefault::Deny, &[a, &format!("{a}.*")], &[d])
        };
        r.seatbelt = Some(SeatbeltConfig {
            gui_access: true,
            custom_io_kits: Some(custom_rules(
                SeatbeltCustomDefault::Deny,
                &["AGXDeviceUserClient", "IOSurface*"],
                &["AppleUSB*"],
            )),
            custom_mach_lookups: Some(rules("com.example.lookup", "com.example.blocked")),
            custom_mach_registers: Some(SeatbeltCustomMachRegisters {
                global: Some(rules("com.example.global", "com.example.global.no")),
                local: Some(rules("com.example.local", "com.example.local.no")),
            }),
            custom_posix_shm: Some(SeatbeltCustomPosixShm {
                read: vec!["apple.shm.notification_center".into()],
                read_write: vec!["/example.rw".into()],
                own: vec!["/example.app.*".into()],
                deny: vec!["/example.app.secret".into()],
                ..Default::default()
            }),
            ..Default::default()
        });
        r
    }

    #[test]
    fn custom_rules_replace_gui_access_grants() {
        let p = build_profile(&custom_request()).unwrap();
        for broad in [
            "(allow mach-lookup)",
            "(allow mach-register)",
            "(allow mach-register (",
            "(allow iokit-open)",
        ] {
            assert!(!p.contains(broad), "{broad}: {p}");
        }
        assert!(!grants_all_shm(&p), "{p}");
        for rule in [
            "(allow iokit-open\n    (iokit-user-client-class \"AGXDeviceUserClient\")\n    \
             (iokit-user-client-class-regex #\"^IOSurface\")\n)",
            "(allow mach-lookup\n    (global-name \"com.example.lookup\")\n    \
             (global-name-prefix \"com.example.lookup.\")\n)",
            "(allow mach-register\n    (global-name \"com.example.global\")\n    \
             (global-name-prefix \"com.example.global.\")\n)",
            "(allow mach-register\n    (local-name \"com.example.local\")\n    \
             (local-name-prefix \"com.example.local.\")\n)",
            "(deny iokit-open\n    (iokit-user-client-class-regex #\"^AppleUSB\")\n)",
            "(deny mach-lookup\n    (global-name \"com.example.blocked\")\n)",
            "(deny mach-register\n    (local-name \"com.example.local.no\")\n)",
            "(allow ipc-posix-shm-read-data ipc-posix-shm-read-metadata\n    \
             (ipc-posix-name \"apple.shm.notification_center\")\n)\n\
             (deny ipc-posix-shm-write-data ipc-posix-shm-write-create ipc-posix-shm-write-unlink\n    \
             (ipc-posix-name \"apple.shm.notification_center\")\n)",
            "(allow ipc-posix-shm-read-data ipc-posix-shm-read-metadata ipc-posix-shm-write-data\n    \
             (ipc-posix-name \"/example.rw\")\n)\n\
             (deny ipc-posix-shm-write-create ipc-posix-shm-write-unlink\n    \
             (ipc-posix-name \"/example.rw\")\n)",
            "(allow ipc-posix-shm-read-data ipc-posix-shm-read-metadata ipc-posix-shm-write-data \
             ipc-posix-shm-write-create ipc-posix-shm-write-unlink\n    \
             (ipc-posix-name-prefix \"/example.app.\")\n)\n;; ---",
            "(deny ipc-posix-shm* ipc-posix-shm-read-data ipc-posix-shm-read-metadata \
             ipc-posix-shm-write-data ipc-posix-shm-write-create ipc-posix-shm-write-unlink\n    \
             (ipc-posix-name \"/example.app.secret\")\n)",
        ] {
            assert!(p.contains(rule), "{rule}: {p}");
        }
        // guiAccess's filesystem grant remains.
        assert!(p.contains("(subpath \"/private/tmp\")"));
    }

    /// Each block replaces only its own grant; register scopes are separate.
    #[test]
    fn omitted_custom_blocks_keep_gui_access_grants() {
        let mut r = custom_request();
        let config = r.seatbelt.as_mut().unwrap();
        config.custom_io_kits = None;
        config.custom_mach_lookups = None;
        config.custom_posix_shm = None;
        config.custom_mach_registers.as_mut().unwrap().global = None;
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow iokit-open)"), "{p}");
        assert!(
            p.contains(&format!("(allow {GUI_POSIX_SHM_OPERATIONS})")),
            "{p}"
        );
        assert!(p.contains("(allow mach-lookup)"), "{p}");
        assert!(
            p.contains("(allow mach-register (global-name-prefix \"\"))"),
            "{p}"
        );

        let config = r.seatbelt.as_mut().unwrap();
        config.custom_mach_registers = Some(SeatbeltCustomMachRegisters {
            global: Some(custom_rules(SeatbeltCustomDefault::Deny, &[], &[])),
            local: None,
        });
        let p = build_profile(&r).unwrap();
        assert!(
            p.contains("(allow mach-register (local-name-prefix \"\"))"),
            "{p}"
        );
    }

    /// Custom lists apply without guiAccess too, and `default` grants the
    /// whole operation in that scope.
    #[test]
    fn custom_default_allow_grants_the_scope() {
        let mut r = req();
        r.seatbelt = Some(SeatbeltConfig {
            custom_io_kits: Some(custom_rules(SeatbeltCustomDefault::Allow, &[], &[])),
            custom_mach_registers: Some(SeatbeltCustomMachRegisters {
                global: None,
                local: Some(custom_rules(SeatbeltCustomDefault::Allow, &[], &[])),
            }),
            custom_posix_shm: Some(SeatbeltCustomPosixShm {
                default: Some(SeatbeltPosixShmAccess::Create),
                ..Default::default()
            }),
            ..Default::default()
        });
        let p = build_profile(&r).unwrap();
        assert!(p.contains("(allow iokit-open)\n"), "{p}");
        assert!(
            p.contains(
                "(allow ipc-posix-shm-read-data ipc-posix-shm-read-metadata \
                 ipc-posix-shm-write-data ipc-posix-shm-write-create)\n"
            ),
            "{p}"
        );
        assert!(
            p.contains("(allow mach-register (local-name-prefix \"\"))"),
            "{p}"
        );
        assert!(!p.contains("(allow mach-lookup)"), "{p}");
    }

    /// Each shared memory entry gets exactly its list's access, and longer
    /// names come later so they override shorter prefixes.
    #[test]
    fn posix_shm_entries_set_exact_levels_broadest_first() {
        let mut r = req();
        r.seatbelt = Some(SeatbeltConfig {
            custom_posix_shm: Some(SeatbeltCustomPosixShm {
                default: Some(SeatbeltPosixShmAccess::Own),
                read: strings(&["/app.*"]),
                read_write: strings(&["/app.cache"]),
                create: strings(&["/app.c*"]),
                own: strings(&["/a*"]),
                ..Default::default()
            }),
            ..Default::default()
        });
        crate::seatbelt_common::seatbelt_policy::validate_seatbelt_custom_rules(&r).unwrap();
        let p = build_profile(&r).unwrap();
        let all = "ipc-posix-shm-read-data ipc-posix-shm-read-metadata ipc-posix-shm-write-data \
                   ipc-posix-shm-write-create ipc-posix-shm-write-unlink";
        let rules = [
            format!("(allow {all})\n"),
            format!("(allow {all}\n    (ipc-posix-name-prefix \"/a\")\n)\n;; ---"),
            "(allow ipc-posix-shm-read-data ipc-posix-shm-read-metadata\n    \
             (ipc-posix-name-prefix \"/app.\")\n)\n\
             (deny ipc-posix-shm-write-data ipc-posix-shm-write-create ipc-posix-shm-write-unlink\n    \
             (ipc-posix-name-prefix \"/app.\")\n)\n"
                .to_string(),
            "(deny ipc-posix-shm-write-unlink\n    (ipc-posix-name-prefix \"/app.c\")\n)\n".to_string(),
            "(deny ipc-posix-shm-write-create ipc-posix-shm-write-unlink\n    \
             (ipc-posix-name \"/app.cache\")\n)\n"
                .to_string(),
        ];
        let mut last = 0;
        for rule in &rules {
            let at = p
                .find(rule.as_str())
                .unwrap_or_else(|| panic!("{rule}\n{p}"));
            assert!(at > last, "{rule}\n{p}");
            last = at;
        }

        #[cfg(target_os = "macos")]
        {
            let output = sandbox_exec(&p, &["/usr/bin/true"]);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    /// customIoKits replaces guiAccess's IOKit grant, but `ui.injection`
    /// still grants HID input.
    #[test]
    fn custom_io_kits_keep_the_injection_hid_grant() {
        let mut r = custom_request();
        let hid = "(allow iokit-open (iokit-user-client-class \"IOHIDLibUserClient\"))";
        r.policy.ui.injection = true;
        assert!(build_profile(&r).unwrap().contains(hid));
        r.policy.ui.injection = false;
        assert!(!build_profile(&r).unwrap().contains(hid));
    }

    /// Custom denies follow the allows from explicit settings, and those
    /// settings' denies follow the custom allows.
    #[test]
    fn custom_rules_order_around_setting_rules() {
        let mut r = custom_request();
        r.policy.ui.injection = false;
        r.policy.denied_paths = vec!["/private/tmp/denied".into()];
        let p = build_profile(&r).unwrap();
        let custom_allow = p.find(";; --- customMachLookups.allow").unwrap();
        let keychain_deny = p.find("keychainAccess=false: deny").unwrap();
        let injection_deny = p.find("ui.injection=false").unwrap();
        let custom_deny = p.find(";; --- customMachLookups.deny").unwrap();
        let fs_deny = p.find(";; --- policy.deniedPaths").unwrap();
        assert!(custom_allow < injection_deny && custom_allow < keychain_deny);
        assert!(keychain_deny < custom_deny && custom_deny < fs_deny);
        assert!(p.find("ui enabled: allow WindowServer").unwrap() < custom_deny);
        let shm_own = p.find(";; --- customPosixShm.own").unwrap();
        let shm_deny = p.find(";; --- customPosixShm.deny").unwrap();
        assert!(custom_allow < shm_own && shm_own < custom_deny);
        assert!(custom_deny < shm_deny && shm_deny < fs_deny);
    }

    #[test]
    fn capture_reports_custom_default_allow_grants() {
        let mut r = capture_request(CaptureDenialsMode::Block, true);
        r.seatbelt.as_mut().unwrap().custom_mach_lookups =
            Some(custom_rules(SeatbeltCustomDefault::Allow, &[], &[]));
        let p = capture_profile(&r);
        assert!(
            p.contains(
                ";; --- customMachLookups: default allow ---\n\
             (allow mach-lookup (with report) (with message \"mxc-capture-test:grant\"))\n"
            ),
            "{p}"
        );
    }

    #[test]
    fn capture_tagging_leaves_multiline_names_and_paths_unchanged() {
        let names = [
            "com.example\n(deny embedded)",
            "com.example.blocked\n(deny \"quoted\") ; end",
        ];
        let path = "/tmp/mxc\n(deny file-read-data";
        let mut r = capture_request(CaptureDenialsMode::Block, false);
        r.seatbelt.as_mut().unwrap().custom_mach_lookups = Some(custom_rules(
            SeatbeltCustomDefault::Allow,
            &names[..1],
            &names[1..],
        ));
        let inputs = ProfileInputs {
            readonly_paths: vec![path.into()],
            capture_tag: Some("mxc-capture-test".into()),
            ..Default::default()
        };
        let p = super::build_profile_with_proxy(&r, None, &inputs).unwrap();
        for text in names.into_iter().chain([path]) {
            assert!(p.contains(&quote_scheme(text)), "{text:?}\n{p}");
        }
        assert!(
            p.contains("(deny default (with message \"mxc-capture-test\"))"),
            "{p}"
        );

        #[cfg(target_os = "macos")]
        {
            let output = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &p, "/usr/bin/true"])
                .output()
                .expect("sandbox-exec runs");
            assert!(
                output.status.success(),
                "{}\n{p}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn custom_rule_profiles_compile_in_the_macos_sandbox() {
        let mut allow_all = custom_request();
        let config = allow_all.seatbelt.as_mut().unwrap();
        config.gui_access = false;
        let allow = Some(SeatbeltCustomDefault::Allow);
        config.custom_io_kits.as_mut().unwrap().default = allow;
        let registers = config.custom_mach_registers.as_mut().unwrap();
        registers.global.as_mut().unwrap().default = allow;
        registers.local.as_mut().unwrap().default = allow;
        config.custom_posix_shm.as_mut().unwrap().default = Some(SeatbeltPosixShmAccess::Own);
        for request in [custom_request(), allow_all] {
            let profile = build_profile(&request).unwrap();
            let output = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "/usr/bin/true"])
                .output()
                .expect("sandbox-exec runs");
            assert!(
                output.status.success(),
                "{}\n{profile}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn capture_profiles_compile_in_the_macos_sandbox() {
        for (mode, gui_access) in [
            (CaptureDenialsMode::Block, false),
            (CaptureDenialsMode::Allow, false),
            (CaptureDenialsMode::Block, true),
            (CaptureDenialsMode::Allow, true),
        ] {
            let profile = capture_profile(&capture_request(mode, gui_access));
            let output = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "/usr/bin/true"])
                .output()
                .expect("sandbox-exec runs");
            assert!(
                output.status.success(),
                "{mode:?}/{gui_access}: {}\n{profile}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[cfg(target_os = "macos")]
    fn sandbox_exec(profile: &str, program: &[&str]) -> std::process::Output {
        std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", profile])
            .args(program)
            .output()
            .expect("sandbox-exec runs")
    }

    /// Every custom block, with each default, mixed with every setting
    /// (written or omitted) and capture mode: the profile compiles, guiAccess
    /// never adds back a grant a block replaced, settings' denies and custom
    /// denies follow all custom allows, and allow mode reports rather than
    /// enforces the denies of omitted settings.
    #[cfg(target_os = "macos")]
    #[test]
    fn custom_rules_hold_across_setting_combinations() {
        let custom_lines = |p: &str, deny: bool| -> Vec<usize> {
            p.match_indices(";; --- custom")
                .filter(|(at, _)| p[*at..].lines().next().unwrap().contains(".deny ") == deny)
                .map(|(at, _)| at)
                .collect()
        };
        let captures = [
            None,
            Some(CaptureDenialsMode::Block),
            Some(CaptureDenialsMode::Allow),
        ];
        let mut combinations = 0;
        for written in [false, true] {
            for gui_access in [false, true] {
                for keychain_access in [false, true] {
                    for clipboard in [ClipboardPolicy::None, ClipboardPolicy::All] {
                        for injection in [false, true] {
                            for capture in captures {
                                for default in [None, Some(SeatbeltCustomDefault::Allow)] {
                                    let mut r = custom_request();
                                    r.policy.ui.clipboard = clipboard.clone();
                                    r.policy.ui.injection = injection;
                                    r.policy.ui_fields_specified =
                                        crate::mxc_common::models::UiFieldsSpecified {
                                            disable: written,
                                            clipboard: written,
                                            injection: written,
                                        };
                                    let config = r.seatbelt.as_mut().unwrap();
                                    config.gui_access = gui_access;
                                    config.keychain_access = keychain_access;
                                    config.keychain_access_specified = written;
                                    config.capture_denials = capture.map(|mode| {
                                        crate::mxc_common::models::CaptureDenialsConfig {
                                            mode,
                                            ..Default::default()
                                        }
                                    });
                                    config.custom_io_kits.as_mut().unwrap().default = default;
                                    config.custom_mach_lookups.as_mut().unwrap().default = default;
                                    let registers = config.custom_mach_registers.as_mut().unwrap();
                                    registers.global.as_mut().unwrap().default = default;
                                    registers.local.as_mut().unwrap().default = default;
                                    config.custom_posix_shm.as_mut().unwrap().default =
                                        default.map(|_| SeatbeltPosixShmAccess::Own);
                                    let label = format!(
                                    "written={written} gui={gui_access} keychain={keychain_access} \
                                     clipboard={clipboard:?} injection={injection} \
                                     capture={capture:?} default={default:?}"
                                );
                                    crate::seatbelt_common::seatbelt_policy::validate_seatbelt_custom_rules(&r)
                                    .unwrap_or_else(|e| panic!("{label}: {e}"));
                                    let inputs = ProfileInputs {
                                        capture_tag: Some("mxc-capture-test".into()),
                                        user_keychains: keychain_access.then(|| {
                                            "/Users/profile-test/Library/Keychains".into()
                                        }),
                                        ..Default::default()
                                    };
                                    let p = super::build_profile_with_proxy(&r, None, &inputs)
                                        .unwrap_or_else(|e| panic!("{label}: {e}"));

                                    if default.is_none() {
                                        for op in ["mach-lookup", "iokit-open"] {
                                            for broad in [
                                                format!("(allow {op})"),
                                                format!(
                                                    "(allow {op} (with report) (with message \
                                                     \"mxc-capture-test{GRANT_TAG_SUFFIX}\"))\n"
                                                ),
                                            ] {
                                                assert!(
                                                    !p.contains(&broad),
                                                    "{label}: {broad}\n{p}"
                                                );
                                            }
                                        }
                                        assert!(
                                            !p.contains("(allow mach-register ("),
                                            "{label}\n{p}"
                                        );
                                        assert!(!grants_all_shm(&p), "{label}\n{p}");
                                    }
                                    let last_allow = *custom_lines(&p, false).last().unwrap();
                                    let denies = custom_lines(&p, true);
                                    assert_eq!(denies.len(), 5, "{label}\n{p}");
                                    assert!(denies[0] > last_allow, "{label}\n{p}");
                                    let enforced =
                                        written || capture != Some(CaptureDenialsMode::Allow);
                                    for (on, deny, field) in [
                                        (
                                            !keychain_access,
                                            "keychainAccess=false: deny",
                                            "keychainAccess",
                                        ),
                                        (
                                            clipboard == ClipboardPolicy::None,
                                            "ui.clipboard=none",
                                            "ui.clipboard",
                                        ),
                                        (!injection, "ui.injection=false", "ui.injection"),
                                    ] {
                                        let report = format!("{field} omitted: allow and report");
                                        for (marker, expected) in [
                                            (deny, on && enforced),
                                            (report.as_str(), on && !enforced),
                                        ] {
                                            let at = p.find(marker);
                                            assert_eq!(
                                                at.is_some(),
                                                expected,
                                                "{label}: {marker}\n{p}"
                                            );
                                            if let Some(at) = at {
                                                assert!(
                                                    last_allow < at && at < denies[0],
                                                    "{label}: {marker}\n{p}"
                                                );
                                            }
                                        }
                                    }

                                    let output = sandbox_exec(&p, &["/usr/bin/true"]);
                                    assert!(
                                        output.status.success(),
                                        "{label}: {}\n{p}",
                                        String::from_utf8_lossy(&output.stderr)
                                    );
                                    combinations += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(combinations, 192);
    }

    /// Quotes, backslashes, parentheses, and newlines in names stay inside
    /// their string literal instead of adding rules to the profile.
    #[cfg(target_os = "macos")]
    #[test]
    fn custom_entries_cannot_add_profile_rules() {
        let hostile = [
            "x\") (allow default) (\"",
            "x\\\") (allow default) ;",
            "x)\n(allow default)\n(",
        ];
        let names: Vec<String> = hostile.iter().map(|s| s.to_string()).collect();
        let rules = || custom_rules(SeatbeltCustomDefault::Deny, &hostile, &hostile);
        let mut r = req();
        r.seatbelt = Some(SeatbeltConfig {
            custom_mach_lookups: Some(rules()),
            custom_mach_registers: Some(SeatbeltCustomMachRegisters {
                global: Some(rules()),
                local: Some(rules()),
            }),
            custom_posix_shm: Some(SeatbeltCustomPosixShm {
                read: names.clone(),
                deny: names,
                ..Default::default()
            }),
            ..Default::default()
        });
        crate::seatbelt_common::seatbelt_policy::validate_seatbelt_custom_rules(&r).unwrap();
        let hostile_profile = build_profile(&r).unwrap();
        let control = build_profile(&req()).unwrap();

        // `id -un` needs a Mach lookup the baseline denies, so it prints the
        // numeric uid unless something allowed every operation.
        let uid = String::from_utf8(
            std::process::Command::new("/usr/bin/id")
                .arg("-u")
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        for profile in [&control, &hostile_profile] {
            let output = sandbox_exec(profile, &["/usr/bin/id", "-un"]);
            assert!(
                output.status.success(),
                "{}\n{profile}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&output.stdout), uid, "{profile}");
        }
    }

    fn strings(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|s| s.to_string()).collect()
    }

    /// Every list of every custom block holds several exact and prefix
    /// entries; each one lands, in order, in its own list's rule.
    #[test]
    fn every_list_emits_each_of_several_entries() {
        let mut r = req();
        r.policy.ui.disable = false;
        let mach = |scope: &str| {
            custom_rules(
                SeatbeltCustomDefault::Deny,
                &[
                    &format!("com.example.{scope}.one"),
                    &format!("com.example.{scope}.two"),
                    &format!("com.example.{scope}.app.*"),
                    &format!("org.other.{scope}.*"),
                ],
                &[
                    &format!("com.example.{scope}.app.no"),
                    &format!("com.example.{scope}.app.secret.*"),
                    &format!("org.other.{scope}.no"),
                ],
            )
        };
        r.seatbelt = Some(SeatbeltConfig {
            gui_access: true,
            custom_io_kits: Some(custom_rules(
                SeatbeltCustomDefault::Deny,
                &[
                    "AGXDeviceUserClient",
                    "IOSurfaceRootUserClient",
                    "IOAccel*",
                    "AppleM2*",
                ],
                &["IOAccelBad", "AppleM2Scaler*", "AppleUSB*"],
            )),
            custom_mach_lookups: Some(mach("lookup")),
            custom_mach_registers: Some(SeatbeltCustomMachRegisters {
                global: Some(mach("global")),
                local: Some(mach("local")),
            }),
            custom_posix_shm: Some(SeatbeltCustomPosixShm {
                deny: strings(&["/o.pre.no", "/w.pre.no", "/d.pre.*"]),
                ..Default::default()
            }),
            ..Default::default()
        });
        crate::seatbelt_common::seatbelt_policy::validate_seatbelt_custom_rules(&r).unwrap();
        let p = build_profile(&r).unwrap();

        let mut expected = vec![
            "(allow iokit-open\n    (iokit-user-client-class \"AGXDeviceUserClient\")\n    \
             (iokit-user-client-class \"IOSurfaceRootUserClient\")\n    \
             (iokit-user-client-class-regex #\"^IOAccel\")\n    \
             (iokit-user-client-class-regex #\"^AppleM2\")\n)\n"
                .to_string(),
            "(deny iokit-open\n    (iokit-user-client-class \"IOAccelBad\")\n    \
             (iokit-user-client-class-regex #\"^AppleM2Scaler\")\n    \
             (iokit-user-client-class-regex #\"^AppleUSB\")\n)\n"
                .to_string(),
        ];
        for (scope, op, exact, prefix) in [
            ("lookup", "mach-lookup", "global-name", "global-name-prefix"),
            (
                "global",
                "mach-register",
                "global-name",
                "global-name-prefix",
            ),
            ("local", "mach-register", "local-name", "local-name-prefix"),
        ] {
            expected.push(format!(
                "(allow {op}\n    ({exact} \"com.example.{scope}.one\")\n    \
                 ({exact} \"com.example.{scope}.two\")\n    \
                 ({prefix} \"com.example.{scope}.app.\")\n    \
                 ({prefix} \"org.other.{scope}.\")\n)\n"
            ));
            expected.push(format!(
                "(deny {op}\n    ({exact} \"com.example.{scope}.app.no\")\n    \
                 ({prefix} \"com.example.{scope}.app.secret.\")\n    \
                 ({exact} \"org.other.{scope}.no\")\n)\n"
            ));
        }
        expected.push(format!(
            "(deny {}\n    (ipc-posix-name \"/o.pre.no\")\n    (ipc-posix-name \"/w.pre.no\")\n    \
             (ipc-posix-name-prefix \"/d.pre.\")\n)\n",
            SHM_DENY_TARGET.operation
        ));
        let mut last_allow = 0;
        let mut first_deny = usize::MAX;
        for rule in &expected {
            assert_eq!(p.matches(rule.as_str()).count(), 1, "{rule}\n{p}");
            let at = p.find(rule.as_str()).unwrap();
            if rule.starts_with("(allow") {
                last_allow = last_allow.max(at);
            } else {
                first_deny = first_deny.min(at);
            }
        }
        assert!(last_allow < first_deny, "{p}");

        #[cfg(target_os = "macos")]
        {
            let output = sandbox_exec(&p, &["/usr/bin/true"]);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    /// Duplicates, nested prefixes, and a name in both allow and deny are
    /// accepted as written. Allows add up, and each deny rule follows every
    /// allow so it wins.
    #[test]
    fn overlapping_and_duplicate_entries_are_kept_and_deny_comes_last() {
        let overlap = || {
            custom_rules(
                SeatbeltCustomDefault::Deny,
                &[
                    "com.example.a",
                    "com.example.a",
                    "com.example.*",
                    "com.example.a.*",
                ],
                &["com.example.a", "com.example.a", "com.example.a.b.*"],
            )
        };
        let mut r = req();
        r.policy.ui.disable = false;
        r.seatbelt = Some(SeatbeltConfig {
            gui_access: true,
            custom_io_kits: Some(custom_rules(
                SeatbeltCustomDefault::Allow,
                &[
                    "IOSurface*",
                    "IOSurfaceRootUserClient",
                    "IOSurfaceRootUserClient",
                ],
                &["IOSurfaceRootUserClient", "IOSurface*"],
            )),
            custom_mach_lookups: Some(overlap()),
            custom_mach_registers: Some(SeatbeltCustomMachRegisters {
                global: Some(overlap()),
                local: Some(overlap()),
            }),
            custom_posix_shm: Some(SeatbeltCustomPosixShm {
                default: Some(SeatbeltPosixShmAccess::Create),
                read: strings(&["/x.a", "/x.a"]),
                own: strings(&["/x.*"]),
                deny: strings(&["/x.a", "/x.a"]),
                ..Default::default()
            }),
            ..Default::default()
        });
        crate::seatbelt_common::seatbelt_policy::validate_seatbelt_custom_rules(&r).unwrap();
        let p = build_profile(&r).unwrap();

        let allows: Vec<usize> = p.match_indices("\n(allow ").map(|(at, _)| at).collect();
        let denies: Vec<usize> = p
            .match_indices(";; --- custom")
            .filter(|(at, _)| p[*at..].lines().next().unwrap().contains(".deny "))
            .map(|(at, _)| at)
            .collect();
        assert_eq!(denies.len(), 5, "{p}");
        assert!(allows.last().unwrap() < &denies[0], "{p}");
        // Duplicates are emitted as written; Seatbelt treats them as one.
        assert_eq!(
            p.matches("(global-name \"com.example.a\")").count(),
            2 * 2 * 2,
            "{p}"
        );
        assert_eq!(
            p.matches("(local-name \"com.example.a\")").count(),
            2 * 2,
            "{p}"
        );
        // Each read entry gets an allow and a deny rule.
        assert_eq!(
            p.matches("(ipc-posix-name \"/x.a\")").count(),
            2 * 2 + 2,
            "{p}"
        );
        assert!(p.contains(
            "(deny iokit-open\n    (iokit-user-client-class \"IOSurfaceRootUserClient\")\n    \
             (iokit-user-client-class-regex #\"^IOSurface\")\n)\n"
        ));

        #[cfg(target_os = "macos")]
        {
            let output = sandbox_exec(&p, &["/usr/bin/true"]);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
