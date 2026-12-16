// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

mod storage;

use super::service::{Client, Identity};
use crate::mxc_common::mxc_error::MxcError;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use url::Url;

const MAX_RECORD: u64 = 16 * 1024;
const RECORD_NAME: &str = "connection.json";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    version: u32,
    pool_id: String,
    session_id: String,
    control_plane_url: String,
    control_plane_source: String,
    computer_url: Option<String>,
}

impl Record {
    fn new(
        identity: &Identity,
        control_plane_url: &Url,
        source: &str,
        computer_url: Option<Url>,
    ) -> Self {
        Self {
            version: 2,
            pool_id: identity.pool_id.clone(),
            session_id: identity.session_id.clone(),
            control_plane_url: control_plane_url.as_str().to_owned(),
            control_plane_source: source.to_owned(),
            computer_url: computer_url.map(String::from),
        }
    }

    fn serialize(&self) -> Result<Vec<u8>, MxcError> {
        let bytes = serde_json::to_vec(self).map_err(|e| error("routing_state_write", e))?;
        if bytes.len() as u64 > MAX_RECORD {
            return Err(error(
                "routing_state_write",
                "record exceeds the size limit",
            ));
        }
        Ok(bytes)
    }
}

pub(super) fn error(code: &str, message: impl std::fmt::Display) -> MxcError {
    MxcError::backend_error(format!("W365 routing: {message}"))
        .with_details(serde_json::json!({"code": code}))
}

pub(super) fn validate_url(value: &str) -> Result<Url, MxcError> {
    let url = Url::parse(value).map_err(|_| error("invalid_routing_url", "invalid service URL"))?;
    let raw_path = value
        .strip_prefix("https://")
        .map(|authority| {
            let suffix = authority
                .find(['/', '?', '#'])
                .map_or("/", |index| &authority[index..]);
            if suffix.starts_with('/') {
                suffix
            } else {
                "/"
            }
        })
        .and_then(|path| path.split(['?', '#']).next());
    if !value.starts_with("https://")
        || !value.is_ascii()
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
        || value
            .strip_prefix("https://")
            .and_then(|v| v.split(['/', '?', '#']).next())
            .is_some_and(|authority| authority.contains('@'))
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || raw_path != Some(url.path())
        || url.port_or_known_default() != Some(443)
        || !matches!(url.host(), Some(url::Host::Domain(_)))
        || !url.host_str().is_some_and(super::service::valid_host)
    {
        return Err(error(
            "invalid_routing_url",
            "service URLs require HTTPS port 443, an ASCII DNS host, and no credentials or fragment",
        ));
    }
    Ok(url)
}

fn service_url(value: &str) -> Result<Url, MxcError> {
    let url = validate_url(value)?;
    if url.query_pairs().any(|(name, _)| {
        let name: String = name
            .chars()
            .filter(|character| !matches!(character, '_' | '-'))
            .map(|character| character.to_ascii_lowercase())
            .collect();
        matches!(
            name.as_str(),
            "accesstoken"
                | "authtoken"
                | "sessiontoken"
                | "refreshtoken"
                | "idtoken"
                | "token"
                | "ticket"
                | "authorization"
                | "clientsecret"
                | "password"
                | "clientpassword"
                | "secret"
                | "clientassertion"
                | "apikey"
                | "xapikey"
                | "sig"
                | "signature"
        )
    }) {
        return Err(error(
            "invalid_routing_url",
            "service URLs must not contain authentication query parameters",
        ));
    }
    Ok(url)
}

pub(super) fn control_plane_url(value: &str) -> Result<Url, MxcError> {
    let url = service_url(value)?;
    let versions: Vec<_> = url
        .query_pairs()
        .filter(|(name, _)| name.eq_ignore_ascii_case("api-version"))
        .collect();
    if versions.len() > 1
        || versions
            .first()
            .is_some_and(|(_, version)| version != "3.0")
    {
        return Err(error(
            "invalid_pool_url",
            "poolUrl requires at most one api-version parameter with value 3.0",
        ));
    }
    Ok(url)
}

pub(super) fn computer_url(value: &str, identity: &Identity) -> Result<Url, MxcError> {
    let url = service_url(value)?;
    if !url.path().rsplit_once('/').is_some_and(|(prefix, id)| {
        prefix.ends_with("/computers") && id.eq_ignore_ascii_case(&identity.session_id)
    }) {
        return Err(error(
            "invalid_computer_url",
            "computerUrl must identify this session's computer resource",
        ));
    }
    Ok(url)
}

fn validate_record(record: &Record, identity: &Identity) -> Result<(), MxcError> {
    if record.version != 2
        || record.pool_id != identity.pool_id
        || record.session_id != identity.session_id
        || control_plane_url(&record.control_plane_url).is_err()
        || !matches!(
            record.control_plane_source.as_str(),
            "graph" | "environment"
        )
        || record
            .computer_url
            .as_deref()
            .is_some_and(|value| computer_url(value, identity).is_err())
    {
        return Err(error(
            "invalid_routing_record",
            "record version, identity or destination is invalid; no environment fallback is allowed",
        ));
    }
    Ok(())
}

fn read(directory: &storage::Directory, identity: &Identity) -> Result<Option<Record>, MxcError> {
    let Some(file) = directory.read(RECORD_NAME)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(MAX_RECORD + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| error("routing_state_read", e))?;
    if bytes.len() as u64 > MAX_RECORD {
        return Err(error("invalid_routing_record", "record is too large"));
    }
    let record = serde_json::from_slice(&bytes)
        .map_err(|_| error("invalid_routing_record", "record is not valid routing JSON"))?;
    validate_record(&record, identity)?;
    Ok(Some(record))
}

pub(super) fn preflight() -> Result<(), MxcError> {
    let directory = storage::Directory::root(true)?
        .ok_or_else(|| error("routing_state_io", "state root is missing"))?;
    let namespace = directory.lock("namespace.lock", false, true)?;
    namespace
        .sync_all()
        .map_err(|e| error("routing_state_write", e))?;
    let name = format!("preflight.{}.tmp", uuid::Uuid::new_v4());
    let result = write_preflight(&directory, &name, &[]);
    let cleanup = directory.remove(&name);
    finish_preflight(result, cleanup)
}

fn write_preflight(
    directory: &storage::Directory,
    name: &str,
    bytes: &[u8],
) -> Result<(), MxcError> {
    let mut file = directory.create(name)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| error("routing_state_write", e))
}

fn finish_preflight(
    result: Result<(), MxcError>,
    cleanup: Result<(), MxcError>,
) -> Result<(), MxcError> {
    match (result, cleanup) {
        (Err(mut primary), Err(cleanup)) => {
            primary
                .message
                .push_str(&format!("; preflight cleanup failed: {}", cleanup.message));
            Err(primary)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

pub(super) fn save(
    identity: &Identity,
    control_plane_url: &Url,
    source: &str,
    computer_url: Option<Url>,
) -> Result<(), MxcError> {
    let record = Record::new(identity, control_plane_url, source, computer_url);
    validate_record(&record, identity)?;
    let session = storage::Session::open(identity, true, true)?;
    let directory = &session.directory;
    if let Some(previous) = read(directory, identity)? {
        if previous.control_plane_url != record.control_plane_url
            || (previous.computer_url.is_some()
                && record.computer_url.is_some()
                && previous.computer_url != record.computer_url)
        {
            return Err(error(
                "routing_state_conflict",
                "an existing record names different destinations",
            ));
        }
        if previous.computer_url.is_some() || record.computer_url.is_none() {
            return directory.confirm_publication();
        }
    }
    let bytes = record.serialize()?;
    let name = format!("connection.{}.tmp", uuid::Uuid::new_v4());
    let result = (|| {
        let mut file = directory.create(&name)?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| error("routing_state_write", e))?;
        drop(file);
        #[cfg(feature = "test-support")]
        if std::env::var("MXC_W365_TEST_STATE_WRITE_FAIL").as_deref() == Ok("1") {
            return Err(error(
                "routing_state_write",
                "fixture atomic publication failure",
            ));
        }
        directory.publish(&name, RECORD_NAME)
    })();
    result.map_err(|mut primary| {
        if let Err(cleanup) = directory.remove(&name) {
            primary.message.push_str(&format!(
                "; temporary record cleanup failed: {}",
                cleanup.message
            ));
        }
        primary
    })
}

pub(super) fn preflight_record(
    pool_id: &str,
    control_plane_url: &Url,
    source: &str,
) -> Result<(), MxcError> {
    let identity = Identity {
        pool_id: pool_id.to_owned(),
        // The service returns a GUID, so its value cannot change the serialized size.
        session_id: uuid::Uuid::new_v4().to_string(),
    };
    let record = Record::new(&identity, control_plane_url, source, None);
    validate_record(&record, &identity)?;
    let bytes = record.serialize()?;
    storage::Session::preflight(&identity, &bytes)
}

pub(super) fn client(identity: &Identity, data_plane: bool) -> Result<Client, MxcError> {
    let session = storage::Session::open(identity, false, false)?;
    let record = read(&session.directory, identity)?.ok_or_else(|| {
        error(
            "routing_state_missing",
            "no local connection record for this ID; legacy/cross-machine recovery requires service-operator assistance",
        )
    })?;
    record_client(record, data_plane)
}

fn record_client(record: Record, data_plane: bool) -> Result<Client, MxcError> {
    let (url, token) = if data_plane {
        (
            record.computer_url.ok_or_else(|| {
                error(
                    "routing_state_incomplete",
                    "checkout did not supply usable computerUrl; retain the ID for explicit release",
                )
            })?,
            if std::env::var_os("W365A_DP_TOKEN").is_some() {
                "W365A_DP_TOKEN"
            } else {
                "W365A_CP_TOKEN"
            },
        )
    } else {
        (record.control_plane_url, "W365A_CP_TOKEN")
    };
    Client::for_url(validate_url(&url)?, token)
}

pub(super) fn release(identity: &Identity, retire: bool) -> Result<(), MxcError> {
    let session = storage::Session::open(identity, false, true)?;
    let record = read(&session.directory, identity)?.ok_or_else(|| {
        error(
            "routing_state_missing",
            "no local connection record for this ID",
        )
    })?;
    record_client(record, false)?.release(identity)?;
    if retire {
        let remove = || {
            #[cfg(feature = "test-support")]
            if std::env::var("MXC_W365_TEST_STATE_DELETE_FAIL").as_deref() == Ok("1") {
                return Err(error(
                    "routing_state_delete",
                    "fixture record deletion failure",
                ));
            }
            session.retire(identity)
        };
        remove().map_err(|cleanup| {
            error(
                "routing_state_delete",
                format!(
                    "remote release succeeded for {}; local routing cleanup failed: {}",
                    identity.encode(),
                    cleanup.message,
                ),
            )
            .with_details(serde_json::json!({
                "code": "routing_state_delete",
                "sandboxId": identity.encode(),
                "remoteReleaseSucceeded": true,
                "releaseRequested": true,
                "cleanupError": cleanup.message,
            }))
        })?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_control_plane_does_not_require_a_service_host_pattern() {
        let identity = Identity {
            pool_id: "11111111-1111-1111-1111-111111111111".to_owned(),
            session_id: "22222222-2222-2222-2222-222222222222".to_owned(),
        };
        let mut record = Record {
            version: 2,
            pool_id: identity.pool_id.clone(),
            session_id: identity.session_id.clone(),
            control_plane_url: "https://control.example.test/custom/checkout?route=blue".to_owned(),
            control_plane_source: "graph".to_owned(),
            computer_url: None,
        };
        assert!(validate_record(&record, &identity).is_ok());
        record.computer_url = Some(format!(
            "https://control.example.test/computers/{}?api-version=1.0",
            identity.session_id
        ));
        assert!(validate_record(&record, &identity).is_ok());
    }
}
