// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Serialize;
use serde_json::Value;

use super::refinement::Grant;
use super::{ConfigProposal, Trial};
use crate::mxc_common::mxc_error::MxcError;

/// Whether the removal queue drained before the enforced-run limit.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MinimizationStatus {
    Disabled,
    Complete,
    LimitReached,
}

// Files are sorted by Windows path components. Skip the shared directory prefix
// to find the first real branches, without ever granting access to a directory.
fn directory_groups(files: &[usize], paths: &[PathBuf], grants: &[Trial]) -> Vec<Vec<usize>> {
    let (Some(&first), Some(&last)) = (files.first(), files.last()) else {
        return Vec::new();
    };
    let depth = paths[first]
        .components()
        .zip(paths[last].components())
        .take_while(|(a, b)| a == b)
        .count();
    let mut groups = BTreeMap::new();
    for &index in files {
        let branch = paths[index]
            .parent()
            .and_then(|p| p.components().nth(depth));
        groups
            .entry((branch, grants[index].grant))
            .or_insert_with(Vec::new)
            .push(index);
    }
    groups.into_values().collect()
}

fn subdivide(group: &[usize], paths: &[PathBuf], grants: &[Trial]) -> Vec<Vec<usize>> {
    if group.len() == 1 {
        return Vec::new();
    }
    let children = directory_groups(group, paths, grants);
    if children.len() > 1 {
        return children;
    }
    // No deeper directory boundary: halve large sibling sets, and try small
    // sets one file at a time. Never retry the entire rejected group.
    let size = if group.len() <= 3 {
        1
    } else {
        group.len().div_ceil(2)
    };
    group.chunks(size).map(<[usize]>::to_vec).collect()
}

impl ConfigProposal {
    /// Try removing only generated permissions from a passing proposal. The caller
    /// must use the same enforced test and success criterion for every attempt.
    pub fn minimize<'a>(
        &mut self,
        repairs: impl Iterator<Item = &'a Trial>,
        mut runs_left: u32,
        mut passes: impl FnMut(&Value, &[&Trial]) -> Result<bool, MxcError>,
    ) -> Result<MinimizationStatus, MxcError> {
        if runs_left == 0 {
            return Ok(MinimizationStatus::Disabled);
        }
        let grants: Vec<_> = self
            .observations
            .iter()
            .filter_map(Trial::proposed)
            .chain(repairs.cloned())
            .collect();
        let mut keep = vec![true; grants.len()];
        let rebuild = |keep: &[bool]| -> Result<Value, MxcError> {
            let mut candidate = self.baseline.clone();
            for (grant, &include) in grants.iter().zip(keep) {
                if include {
                    grant.append_to(&mut candidate)?;
                }
            }
            Ok(candidate)
        };
        if rebuild(&keep)? != self.candidate {
            return Err(MxcError::backend_error(
                "cannot account for all changes to the verified candidate",
            ));
        }
        let paths: Vec<_> = grants
            .iter()
            .map(|g| PathBuf::from(g.resource.to_ascii_lowercase()))
            .collect();
        let (mut files, capabilities): (Vec<_>, Vec<_>) =
            (0..grants.len()).partition(|&i| grants[i].grant != Grant::RegistryRead);
        files.sort_by_key(|&i| &paths[i]);
        let mut groups = directory_groups(&files, &paths, &grants);
        groups.extend(capabilities.into_iter().map(|i| vec![i]));

        while !groups.is_empty() {
            groups.sort_by_key(|group| (Reverse(group.len()), &paths[group[0]]));
            let mut subdivisions = Vec::new();
            for group in groups {
                if runs_left == 0 {
                    return Ok(MinimizationStatus::LimitReached);
                }
                runs_left -= 1;
                for &index in &group {
                    keep[index] = false;
                }
                let reduced = rebuild(&keep)?;
                let omitted: Vec<_> = group.iter().map(|&i| &grants[i]).collect();
                if passes(&reduced, &omitted)? {
                    self.candidate = reduced;
                    continue;
                }
                for &index in &group {
                    keep[index] = true;
                }
                subdivisions.extend(subdivide(&group, &paths, &grants));
            }
            groups = subdivisions;
        }
        Ok(MinimizationStatus::Complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read(path: &str) -> Trial {
        Trial {
            grant: Grant::ReadOnlyFile,
            resource: path.to_string(),
        }
    }

    fn passing(base: Value, grants: &[Trial]) -> ConfigProposal {
        let mut candidate = base.clone();
        for grant in grants {
            grant.append_to(&mut candidate).unwrap();
        }
        ConfigProposal {
            baseline_source: "supplied",
            baseline: base,
            observations: Vec::new(),
            candidate,
        }
    }

    #[test]
    fn removes_largest_branch_before_splitting_failed_groups() {
        let base = json!({"filesystem":{"readonlyPaths":[r"C:\app\keep"]}});
        let mut grants: Vec<_> = (0..150)
            .map(|i| read(&format!(r"C:\Modules\{i}\info.xml")))
            .collect();
        grants.extend([
            read(r"C:\app\a"),
            read(r"C:\APP\b"),
            read(r"C:\app\c"),
            read(r"C:\app-data\input"),
        ]);
        let mut proposal = passing(base, &grants);
        let mut sizes = Vec::new();
        let status = proposal
            .minimize(grants.iter(), 6, |policy, omitted| {
                sizes.push(omitted.len());
                let paths = policy["filesystem"]["readonlyPaths"].as_array().unwrap();
                assert_eq!(paths[0], r"C:\app\keep");
                assert!(paths.len() <= 5, "removed module grants came back");
                Ok(paths.contains(&json!(r"C:\APP\b"))
                    && paths.contains(&json!(r"C:\app-data\input")))
            })
            .unwrap();
        assert_eq!(status, MinimizationStatus::Complete);
        assert_eq!(sizes, [150, 3, 1, 1, 1, 1]);
        assert_eq!(
            proposal.candidate["filesystem"]["readonlyPaths"],
            json!([r"C:\app\keep", r"C:\APP\b", r"C:\app-data\input"])
        );
    }

    #[test]
    fn budget_and_errors_preserve_the_last_verified_policy() {
        let grants = [
            read(r"C:\z\required"),
            read(r"C:\a\optional"),
            Trial {
                grant: Grant::RegistryRead,
                resource: r"\REGISTRY\USER\fixture".into(),
            },
        ];
        let base = json!({"processContainer":{"capabilities":["documentsLibrary"]}});
        let mut proposal = passing(base.clone(), &grants);
        let status = proposal
            .minimize(grants.iter(), 1, |_, omitted| {
                assert_eq!(omitted[0].resource, r"C:\a\optional");
                Ok(true)
            })
            .unwrap();
        assert_eq!(status, MinimizationStatus::LimitReached);
        let last_pass = proposal.candidate;
        let mut proposal = passing(base.clone(), &grants);
        let mut calls = 0;
        let result = proposal.minimize(grants.iter(), 6, |_, _| {
            calls += 1;
            if calls == 1 {
                Ok(true)
            } else {
                Err(MxcError::backend_error("capture failed"))
            }
        });
        assert!(result.is_err());
        assert_eq!(proposal.candidate, last_pass);
        let mut proposal = passing(base.clone(), &grants);
        proposal
            .minimize(grants.iter(), 3, |_, _| Ok(true))
            .unwrap();
        assert_eq!(proposal.candidate, base);
    }

    #[test]
    fn no_runs_when_disabled_or_only_baseline_grants_exist() {
        let base = json!({"filesystem":{"readonlyPaths":[r"C:\app\keep"]}});
        let grants = [read(r"C:\app\generated")];
        for (repairs, budget, expected) in [
            (&grants[..], 0, MinimizationStatus::Disabled),
            (&grants[..0], 6, MinimizationStatus::Complete),
        ] {
            let mut proposal = passing(base.clone(), repairs);
            let original = proposal.candidate.clone();
            let status = proposal
                .minimize(repairs.iter(), budget, |_, _| panic!("unexpected run"))
                .unwrap();
            assert_eq!(status, expected);
            assert_eq!(proposal.candidate, original);
        }
    }
}
