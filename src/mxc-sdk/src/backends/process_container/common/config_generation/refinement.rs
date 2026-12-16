// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::collections::BTreeSet;

use crate::learning_mode_core::{AccessType, DenialsDocument, ResourceType};
use crate::mxc_common::diagnostic::current_user_sid;
use crate::mxc_common::mxc_error::MxcError;
use serde::Serialize;
use serde_json::{json, Value};

use super::{prepare_baseline, Decision, Observation};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Grant {
    ReadOnlyFile,
    ReadWriteFile,
    EnumerateDirectory,
    RegistryRead,
}

/// One generated permission, from either the initial proposal or an enforced retry.
#[derive(Debug, Clone, Serialize)]
pub struct Trial {
    pub(super) grant: Grant,
    pub resource: String,
}

impl Trial {
    pub(super) fn proposed(observation: &Observation) -> Option<Self> {
        let grant = match observation.decision {
            Decision::ProposedReadOnly => Grant::ReadOnlyFile,
            Decision::ProposedReadWrite => Grant::ReadWriteFile,
            Decision::ProposedEnumerate => Grant::EnumerateDirectory,
            _ => return None,
        };
        Some(Self {
            grant,
            resource: observation.resource.clone(),
        })
    }

    fn access(&self) -> AccessType {
        match self.grant {
            Grant::ReadOnlyFile | Grant::EnumerateDirectory | Grant::RegistryRead => {
                AccessType::Read
            }
            Grant::ReadWriteFile => AccessType::Write,
        }
    }

    pub fn requires_approval(&self) -> bool {
        matches!(self.grant, Grant::RegistryRead)
    }

    pub fn apply(&self, current: &Value) -> Result<Value, MxcError> {
        let mut candidate = current.clone();
        self.append_to(&mut candidate)?;
        Ok(candidate)
    }

    pub(super) fn append_to(&self, candidate: &mut Value) -> Result<(), MxcError> {
        let path = self.resource.as_str();
        let (list, value) = match self.grant {
            Grant::ReadOnlyFile => (&mut candidate["filesystem"]["readonlyPaths"], path),
            Grant::ReadWriteFile => (&mut candidate["filesystem"]["readwritePaths"], path),
            Grant::EnumerateDirectory => (
                &mut candidate["processContainer"]["filesystem"]["enumeratePaths"],
                path,
            ),
            Grant::RegistryRead => (
                &mut candidate["processContainer"]["capabilities"],
                "registryRead",
            ),
        };
        if list.is_null() {
            *list = json!([]);
        }
        list.as_array_mut()
            .ok_or_else(|| MxcError::malformed_request("expected policy grant list"))?
            .push(json!(value));
        Ok(())
    }
}

fn resource_names(resource: &str, user_sid: Option<&str>) -> Vec<String> {
    let path = resource.to_ascii_lowercase();
    let mut names = Vec::new();
    if let Some(key) = path.strip_prefix(r"\registry\machine\") {
        names.extend([
            format!(r"hklm:\{key}"),
            format!(r"hklm\{key}"),
            format!(r"hkey_local_machine\{key}"),
        ]);
    } else if let Some((sid, key)) = path
        .strip_prefix(r"\registry\user\")
        .and_then(|s| s.split_once('\\'))
    {
        names.push(format!(r"hkey_users\{sid}\{key}"));
        if user_sid.is_some_and(|s| s.eq_ignore_ascii_case(sid)) {
            names.extend([
                format!(r"hkcu:\{key}"),
                format!(r"hkcu\{key}"),
                format!(r"hkey_current_user\{key}"),
            ]);
        }
    }
    names.push(path);
    names
}

fn names_failed_access(
    lines: &[&str],
    names: &[String],
    access: AccessType,
    host_check: bool,
) -> bool {
    let prefix = match access {
        AccessType::Read => "required read: ",
        AccessType::Write => "required write: ",
        _ => return false,
    };
    lines.iter().any(|line| {
        if let Some(resource) = line.strip_prefix(prefix) {
            return names.iter().any(|name| name == resource);
        }
        // A host checker can itself be denied access. Only an explicit expectation
        // from it describes what the workload needed.
        !host_check
            && (line.contains("permission denied")
                || line.contains("is denied")
                || line.contains("access denied"))
            && names.iter().any(|name| {
                line.match_indices(name).any(|(i, _)| {
                    let delimiter =
                        |s: char| s.is_whitespace() || matches!(s, '\'' | '"' | '(' | ')' | ':');
                    line[..i].chars().next_back().is_none_or(delimiter)
                        && line[i + name.len()..].chars().next().is_none_or(delimiter)
                })
            })
    })
}

#[derive(Debug)]
pub enum Refinement {
    NoMatch,
    RepeatedFailure,
    Ambiguous,
    Try(Trial),
}

/// Recheck withheld observations against the policy that actually failed, including earlier trials.
pub fn next_refinement<'a>(
    original: &[Observation],
    candidate: &Value,
    enforced: &DenialsDocument,
    pid: u32,
    diagnostic: &str,
    host_check: bool,
    tried: impl Iterator<Item = &'a Trial>,
) -> Result<Refinement, MxcError> {
    let diagnostic = diagnostic.to_ascii_lowercase();
    let lines: Vec<_> = diagnostic
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("required ") || line.contains("denied"))
        .collect();
    if lines.is_empty() {
        return Ok(Refinement::NoMatch);
    }
    let user = current_user_sid();
    let mut generated_listings: BTreeSet<_> = original
        .iter()
        .filter(|o| o.decision == Decision::ProposedEnumerate)
        .map(|o| o.resource.to_ascii_lowercase())
        .collect();
    for trial in tried {
        if names_failed_access(
            &lines,
            &resource_names(&trial.resource, user.as_deref()),
            trial.access(),
            host_check,
        ) {
            return Ok(Refinement::RepeatedFailure);
        }
        if trial.grant == Grant::EnumerateDirectory {
            generated_listings.insert(trial.resource.to_ascii_lowercase());
        }
    }
    let evidence_key = |kind: ResourceType, name: &str| {
        if kind == ResourceType::Other {
            name.to_ascii_lowercase()
        } else {
            name.to_owned()
        }
    };
    let held: BTreeSet<_> = original
        .iter()
        .filter(|o| {
            o.decision == Decision::NeedsReview
                && (o.resource_type == ResourceType::File
                    || (o.resource_type == ResourceType::Other
                        && o.access_types.len() == 1
                        && o.access_types.contains(&AccessType::Read)))
        })
        .map(|o| (o.resource_type, evidence_key(o.resource_type, &o.resource)))
        .collect();
    // Reuse normal coverage/alias/deny checks rather than guessing that a previously
    // withheld file has become safe to grant. Only try one identified resource.
    let current = prepare_baseline(Some(&candidate.to_string()), &[])?
        .propose_with_prior_listings(enforced, &generated_listings)?;
    let has_registry = candidate["processContainer"]["capabilities"]
        .as_array()
        .is_some_and(|caps| {
            caps.iter()
                .filter_map(Value::as_str)
                .any(|c| c.trim().eq_ignore_ascii_case("registryRead"))
        });
    let mut next = None;
    for row in current.observations {
        if row.pids.len() != 1
            || !row.pids.contains(&pid)
            || row.access_types.len() != 1
            || !held.contains(&(
                row.resource_type,
                evidence_key(row.resource_type, &row.resource),
            ))
        {
            continue;
        }
        let Some(&access) = row.access_types.first() else {
            continue;
        };
        let names = resource_names(&row.resource, user.as_deref());
        let grant = match (row.decision, row.resource_type, access) {
            (Decision::ProposedReadOnly, ResourceType::File, AccessType::Read) => {
                Grant::ReadOnlyFile
            }
            (Decision::ProposedReadWrite, ResourceType::File, AccessType::Write) => {
                Grant::ReadWriteFile
            }
            (Decision::ProposedEnumerate, ResourceType::File, AccessType::Read) => {
                Grant::EnumerateDirectory
            }
            (Decision::NeedsReview, ResourceType::Other, AccessType::Read)
                if !has_registry
                    && row.resource.to_ascii_lowercase().starts_with(r"\registry\") =>
            {
                Grant::RegistryRead
            }
            _ => continue,
        };
        if names_failed_access(&lines, &names, access, host_check) {
            if next.is_some() {
                return Ok(Refinement::Ambiguous);
            }
            next = Some(Trial {
                grant,
                resource: row.resource,
            });
        }
    }
    Ok(next.map_or(Refinement::NoMatch, Refinement::Try))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_container_common::config_generation::generate_config;

    #[test]
    fn registry_trial_requires_repeated_read_and_attributed_failure() {
        let capture = |access: &str, pid: u32| -> DenialsDocument {
            serde_json::from_value(json!({
                "denials":[{"resourceType":"other","resource":r"\REGISTRY\MACHINE\Software\Fixture",
                    "accessType":access,"pid":pid,"filetime":"1"}],
                "summary":{"totalDenials":1,"deniedResourcesTruncated":false,"exitCode":0}
            }))
            .unwrap()
        };
        let base = json!({"version":"1.0.0","containment":"processcontainer",
            "process":{"commandLine":"does-not-run.exe"},
            "processContainer":{"capabilities":["documentsLibrary"]}});
        let original = generate_config(Some(&base.to_string()), &[], &capture("read", 1)).unwrap();
        let now = capture("read", 2);
        let expectation = r"Required read: HKLM:\Software\Fixture";
        let denied = r"Access to the path 'HKLM:\Software\Fixture' is denied.";
        for (diagnostic, from_check) in [(expectation, true), (denied, false)] {
            let Refinement::Try(trial) = next_refinement(
                &original.observations,
                &base,
                &now,
                2,
                diagnostic,
                from_check,
                std::iter::empty(),
            )
            .unwrap() else {
                panic!("expected a registry trial");
            };
            assert!(trial.requires_approval());
            let provisional = trial.apply(&base).unwrap();
            assert_eq!(
                provisional["processContainer"]["capabilities"],
                json!(["documentsLibrary", "registryRead"])
            );
            assert!(matches!(
                next_refinement(
                    &original.observations,
                    &provisional,
                    &now,
                    2,
                    diagnostic,
                    from_check,
                    std::iter::once(&trial)
                )
                .unwrap(),
                Refinement::RepeatedFailure
            ));
        }
        for (now, diagnostic, from_check) in [
            (capture("read", 3), expectation, true),
            (capture("write", 2), expectation, true),
            (capture("read", 2), "report.txt already exists", false),
            (capture("read", 2), denied, true),
            (
                capture("read", 2),
                r"Access to 'HKLM:\Software\Fixture\Other' is denied.",
                false,
            ),
        ] {
            assert!(matches!(
                next_refinement(
                    &original.observations,
                    &base,
                    &now,
                    2,
                    diagnostic,
                    from_check,
                    std::iter::empty()
                )
                .unwrap(),
                Refinement::NoMatch
            ));
        }
        assert_eq!(original.candidate, base);
    }
}
