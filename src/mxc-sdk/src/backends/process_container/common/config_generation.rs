// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ProcessContainer proposals from actionable denials and narrowly scoped enforcement trials.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;
use serde_json::{json, Value};

use crate::learning_mode_core::{AccessType, DenialsDocument, ResourceType};
use crate::mxc_common::cmdline::{cmdline_from_argv_for_context, CommandLineContext};
use crate::mxc_common::config_parser::load_mxc_request_from_json;
use crate::mxc_common::filesystem_probe::FilesystemProbe;
use crate::mxc_common::logger::{Logger, Mode};
use crate::mxc_common::models::{
    CaptureDenialsMode, ContainerPolicy, ContainmentBackend, ExecutionRequest,
};
use crate::mxc_common::mxc_error::MxcError;
use crate::mxc_common::state_aware_request::MxcRequest;

mod paths;
mod refinement;
use paths::{file_status, local_literal, policy_path_key, FileStatus};
pub use refinement::{next_refinement, Refinement, Trial};

/// This prototype accepts only complete captures, with the native decoder's unique-record limit.
const MAX_RECORDS: usize = 10_000;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigProposal {
    pub baseline_source: &'static str,
    pub candidate: Value,
    pub observations: Vec<Observation>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub resource_type: ResourceType,
    pub resource: String,
    pub access_types: BTreeSet<AccessType>,
    pub pids: BTreeSet<u32>,
    pub decision: Decision,
    pub reason: &'static str,
    #[serde(skip)]
    spellings: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Decision {
    ProposedReadOnly,
    ProposedReadWrite,
    AlreadyCovered,
    NeedsReview,
}

/// The candidate starts from this baseline, never from the temporary permissive request.
#[derive(Debug)]
pub struct GenerationBaseline {
    source: &'static str,
    candidate: Value,
    request: ExecutionRequest,
}

/// Parse the enforced baseline before any optional capture.
pub fn prepare_baseline(
    baseline: Option<&str>,
    argv: &[String],
) -> Result<GenerationBaseline, MxcError> {
    let default;
    let (source, text) = match baseline {
        Some(text) if argv.is_empty() => ("supplied", text),
        None if argv
            .first()
            .is_some_and(|command| !command.trim().is_empty()) =>
        {
            let command =
                cmdline_from_argv_for_context(argv, CommandLineContext::WindowsCreateProcess)
                    .map_err(|e| MxcError::malformed_request(e.to_string()))?;
            default = json!({
                "version": "1.0.0", "containment": "processcontainer",
                "process": { "commandLine": command }, "ui": { "disable": false },
                "network": { "egress": { "default": "deny" }, "ingress": { "default": "deny", "hostLoopback": "deny" } }
            }).to_string();
            ("generatedUiCompatible", default.as_str())
        }
        _ => return Err(MxcError::malformed_request(
            "provide a baseline with its own command, or provide workload argv without a baseline",
        )),
    };
    let candidate: Value = serde_json::from_str(text)
        .map_err(|e| MxcError::malformed_request(format!("invalid baseline JSON: {e}")))?;
    if candidate["version"] != "1.0.0" {
        return Err(MxcError::malformed_request(
            "generation supports the 1.0.0 request contract",
        ));
    }
    let MxcRequest::OneShot(request) =
        load_mxc_request_from_json(text, &mut Logger::new(Mode::Buffer))
            .map_err(|e| e.to_mxc_error())?
    else {
        return Err(MxcError::unsupported_phase(
            "generation requires a create-and-run baseline",
        ));
    };
    if request.containment != ContainmentBackend::ProcessContainer {
        return Err(MxcError::unsupported_containment(
            "generation requires Windows ProcessContainer",
        ));
    }
    if request.script_code.trim().is_empty() {
        return Err(MxcError::malformed_request(
            "generation requires a workload command",
        ));
    }
    if request
        .policy
        .capture_denials
        .as_ref()
        .is_some_and(|c| c.mode == CaptureDenialsMode::Allow)
    {
        return Err(MxcError::policy_validation(
            "a permissive capture request is not an enforced baseline",
        ));
    }

    Ok(GenerationBaseline {
        source,
        candidate,
        request,
    })
}

/// Generate a review-only proposal from a complete capture without running the workload.
pub fn generate_config(
    baseline: Option<&str>,
    argv: &[String],
    capture: &DenialsDocument,
) -> Result<ConfigProposal, MxcError> {
    prepare_baseline(baseline, argv)?.propose(capture)
}

impl GenerationBaseline {
    /// Validate paths before a live run. Only the returned copy may be made permissive.
    pub fn request_for_capture(&self) -> Result<ExecutionRequest, MxcError> {
        Coverage::new(&self.request.policy, &mut FilesystemProbe::default())?;
        Ok(self.request.clone())
    }

    /// Use current filesystem metadata: a live workload may have changed paths since capture began.
    pub fn propose(self, capture: &DenialsDocument) -> Result<ConfigProposal, MxcError> {
        validate_capture(capture)?;
        let GenerationBaseline {
            source,
            mut candidate,
            request,
        } = self;
        let mut probe = FilesystemProbe::default();
        let coverage = Coverage::new(&request.policy, &mut probe)?;
        let system = crate::mxc_common::system_dir::resolve_system_directory()
            .and_then(|dir| dir.parent()?.to_str().map(str::to_ascii_lowercase))
            .ok_or_else(|| {
                MxcError::backend_unavailable("cannot identify the Windows directory")
            })?;
        let mut groups = BTreeMap::new();
        for row in &capture.denials {
            // A trailing separator identifies a directory lookup, not its namesake file.
            let literal = (row.resource_type == ResourceType::File
                && !row.resource.ends_with('\\'))
            .then(|| local_literal(&row.resource))
            .flatten();
            let spelling = literal.as_deref().unwrap_or(&row.resource);
            let key = if literal.is_some() {
                spelling.to_ascii_lowercase()
            } else {
                spelling.to_owned()
            };
            let group = groups
                .entry((row.resource_type, key))
                .or_insert_with(|| Observation {
                    resource_type: row.resource_type,
                    resource: spelling.to_owned(),
                    access_types: BTreeSet::new(),
                    pids: BTreeSet::new(),
                    decision: Decision::NeedsReview,
                    reason: "no supported file-content grant",
                    spellings: BTreeSet::new(),
                });
            if literal.is_some() {
                group.spellings.insert(spelling.to_owned());
            }
            if spelling < group.resource.as_str() {
                group.resource = spelling.to_owned();
            }
            group.access_types.insert(row.access_type);
            group.pids.insert(row.pid);
        }
        let mut observations = Vec::with_capacity(groups.len());
        for ((kind, key), mut group) in groups {
            if kind == ResourceType::File {
                (group.decision, group.reason) =
                    coverage.decide(&key, &group, &system, &mut probe)?;
            } else if kind == ResourceType::Other
                && key.to_ascii_uppercase().starts_with(r"\REGISTRY\")
            {
                group.reason = "registry reads have no per-key grant";
            }
            let field = match group.decision {
                Decision::ProposedReadOnly => Some("readonlyPaths"),
                Decision::ProposedReadWrite => Some("readwritePaths"),
                _ => None,
            };
            if let Some(field) = field {
                let list = &mut candidate["filesystem"][field];
                if list.is_null() {
                    *list = json!([]);
                }
                list.as_array_mut()
                    .ok_or_else(|| MxcError::malformed_request("expected filesystem path list"))?
                    .push(Value::String(group.resource.clone()));
            }
            observations.push(group);
        }
        Ok(ConfigProposal {
            baseline_source: source,
            candidate,
            observations,
        })
    }
}

/// Partial evidence must not drive either the first proposal or an enforced retry.
pub fn validate_capture(capture: &DenialsDocument) -> Result<(), MxcError> {
    if capture.summary.denied_resources_truncated
        || capture.summary.total_denials != capture.denials.len()
        || capture.denials.len() > MAX_RECORDS
    {
        return Err(MxcError::malformed_request(
            "generation requires a complete actionable capture with a matching denial count",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct Coverage {
    read: BTreeSet<String>,
    write: BTreeSet<String>,
    deny: BTreeSet<String>,
    enumerate: BTreeSet<String>,
}

fn ancestors(key: &str) -> impl Iterator<Item = &str> {
    Path::new(key).ancestors().filter_map(Path::to_str)
}

impl Coverage {
    fn new(policy: &ContainerPolicy, probe: &mut FilesystemProbe) -> Result<Self, MxcError> {
        let mut coverage = Self::default();
        for (paths, set) in [
            (&policy.readonly_paths, &mut coverage.read),
            (&policy.readwrite_paths, &mut coverage.write),
            (&policy.denied_paths, &mut coverage.deny),
            (&policy.enumerate_paths, &mut coverage.enumerate),
        ] {
            for path in paths {
                let key = probe
                    .run(path, policy_path_key)
                    .map_err(MxcError::policy_validation)?
                    .ok_or_else(|| {
                        MxcError::policy_validation(
                            "cannot safely compare an ambiguous or nonlocal baseline path",
                        )
                    })?;
                set.insert(key);
            }
        }
        Ok(coverage)
    }

    fn decide(
        &self,
        key: &str,
        group: &Observation,
        windows: &str,
        probe: &mut FilesystemProbe,
    ) -> Result<(Decision, &'static str), MxcError> {
        use Decision::*;
        if group.spellings.is_empty() || key.len() <= 3 {
            return Ok((NeedsReview, "ambiguous, nonlocal, or volume-root path"));
        }
        let write = group.access_types.contains(&AccessType::Write);
        if write && ancestors(key).any(|p| p.eq_ignore_ascii_case(windows)) {
            return Ok((NeedsReview, "write to a protected Windows system path"));
        }
        let child_prefix = format!("{key}\\");
        if ancestors(key).any(|p| self.deny.contains(p))
            || self
                .deny
                .range(child_prefix.clone()..)
                .next()
                .is_some_and(|p| p.starts_with(&child_prefix))
        {
            return Ok((NeedsReview, "overlaps an explicit baseline deny"));
        }
        if !write && !group.access_types.contains(&AccessType::Read) {
            return Ok((NeedsReview, "no observed read or write right"));
        }
        // A volume-root content grant is not evidence of recursive coverage.
        let parents = || ancestors(key).filter(|p| p.len() > 3);
        if ancestors(key).any(|p| self.enumerate.contains(p)) {
            return Ok((
                NeedsReview,
                "enumeration and file-content access are distinct",
            ));
        }
        if write && ancestors(key).any(|p| self.read.contains(p)) {
            return Ok((NeedsReview, "would override a baseline read-only grant"));
        }
        // Case folding alone must not combine rights on distinct files in a case-sensitive directory.
        let mut identity = None;
        for spelling in &group.spellings {
            let FileStatus::Ordinary { volume, index } = probe
                .run(spelling, file_status)
                .map_err(MxcError::policy_validation)?
            else {
                return Ok((
                    NeedsReview,
                    "missing, directory, aliased, or unverified file; no parent grant inferred",
                ));
            };
            if identity
                .replace((volume, index))
                .is_some_and(|id| id != (volume, index))
            {
                return Ok((
                    NeedsReview,
                    "equivalent-looking paths refer to different files",
                ));
            }
        }
        if parents().any(|p| self.write.contains(p) || (!write && self.read.contains(p))) {
            Ok((
                AlreadyCovered,
                "covered by an explicit baseline content grant",
            ))
        } else if write {
            Ok((
                ProposedReadWrite,
                "observed write to this existing file; review exact-file grant",
            ))
        } else {
            Ok((
                ProposedReadOnly,
                "read may include metadata queries; review proposed exact-file content access",
            ))
        }
    }
}
