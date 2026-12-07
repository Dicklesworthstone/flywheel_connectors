//! Construct the native connector's process environment at the exec boundary.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};

use fcp_core::{CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV, CONNECTOR_HANDOFF_RESTORE_ID_ENV};

use super::{
    CONNECTOR_STATE_OBJECT_ID_KEY_ENV, CONNECTOR_STATE_OBJECT_MAC_KEY_ENV,
    CONNECTOR_STATE_SYMBOL_MAC_KEY_ENV, native_checkpoint,
};

fn name_matches(name: &[u8], expected: &[u8]) -> bool {
    if cfg!(windows) {
        name.eq_ignore_ascii_case(expected)
    } else {
        name == expected
    }
}

fn host_setting(key: &[u8]) -> bool {
    let prefix = b"FCP_HOST_";
    key.get(..prefix.len())
        .is_some_and(|start| name_matches(start, prefix))
        && !name_matches(key, b"FCP_HOST_EGRESS_PROXY_URL")
}

fn inherit(key: &OsStr) -> bool {
    let key = key.as_encoded_bytes();
    !host_setting(key)
        && ![
            CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV,
            CONNECTOR_HANDOFF_RESTORE_ID_ENV,
            CONNECTOR_STATE_OBJECT_ID_KEY_ENV,
            CONNECTOR_STATE_OBJECT_MAC_KEY_ENV,
            CONNECTOR_STATE_SYMBOL_MAC_KEY_ENV,
        ]
        .iter()
        .any(|reserved| name_matches(key, reserved.as_bytes()))
}

/// The caller clears implicit inheritance before installing this snapshot.
/// Apply managed settings last so an explicit connector setting wins. A
/// connector can receive its own store keys and host-issued handoff values
/// without receiving those of the parent process or another deployment.
pub(super) fn for_child(
    parent: impl Iterator<Item = (OsString, OsString)>,
    managed: &BTreeMap<String, String>,
) -> impl Iterator<Item = (OsString, OsString)> {
    parent
        .filter(|(key, _)| inherit(key))
        .chain(managed.iter().filter_map(|(key, value)| {
            let bytes = key.as_bytes();
            if host_setting(bytes)
                && !name_matches(bytes, native_checkpoint::PROTOCOL_ENV.as_bytes())
            {
                return None;
            }
            Some((OsString::from(key), OsString::from(value)))
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(entries: &[(&str, &str)]) -> impl Iterator<Item = (OsString, OsString)> {
        entries
            .iter()
            .map(|&(key, value)| (key.into(), value.into()))
    }

    #[test]
    fn isolates_host_settings_and_keeps_the_connector_contract() {
        let managed = BTreeMap::from([
            ("FCP_HOST_ADMIN_BEARER_TOKEN".into(), "private".into()),
            (
                "FCP_HOST_CONNECTOR_STATE_SYMBOL_MAC_KEY".into(),
                "private".into(),
            ),
            (
                CONNECTOR_STATE_OBJECT_MAC_KEY_ENV.into(),
                "writer-key".into(),
            ),
            (
                CONNECTOR_HANDOFF_RESTORE_ID_ENV.into(),
                "restore-for-child".into(),
            ),
            (
                native_checkpoint::PROTOCOL_ENV.into(),
                "fcp.checkpoint.v1".into(),
            ),
            ("PROVIDER_TOKEN".into(), "for-child".into()),
        ]);
        let parent = vars(&[
            ("FCP_HOST_ADMIN_BEARER_TOKEN", "private"),
            ("FCP_HOST_CONNECTORS", "private"),
            ("FCP_HOST_CONNECTORS_FILE", "/inventory"),
            (
                "FCP_HOST_TELEGRAM_WEBHOOK_INGRESS_CAPABILITY_TOKEN_FILE",
                "/token",
            ),
            ("FCP_HOST_CONNECTOR_STATE_OBJECT_ID_KEY", "private"),
            ("FCP_HOST_MESH_SIGNING_KEY_FILE", "/key"),
            ("FCP_HOST_SOME_FUTURE_SETTING", "private"),
            (CONNECTOR_STATE_SYMBOL_MAC_KEY_ENV, "other-writer"),
            (CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV, "other-deployment"),
            (CONNECTOR_HANDOFF_RESTORE_ID_ENV, "other-restore"),
            ("FCP_HOST_EGRESS_PROXY_URL", "unix:///private/egress.sock"),
            ("PATH", "/bin"),
            ("PROVIDER_TOKEN", "ambient"),
        ]);
        let child: BTreeMap<_, _> = for_child(parent, &managed).collect();
        let expected = vars(&[
            ("FCP_HOST_EGRESS_PROXY_URL", "unix:///private/egress.sock"),
            ("PATH", "/bin"),
            ("PROVIDER_TOKEN", "for-child"),
            (CONNECTOR_STATE_OBJECT_MAC_KEY_ENV, "writer-key"),
            (CONNECTOR_HANDOFF_RESTORE_ID_ENV, "restore-for-child"),
            (native_checkpoint::PROTOCOL_ENV, "fcp.checkpoint.v1"),
        ])
        .collect();
        assert_eq!(child, expected);
    }

    #[cfg(unix)]
    #[test]
    fn unix_environment_keeps_raw_non_unicode_connector_names_and_values() {
        use std::os::unix::ffi::OsStringExt;

        let setting = OsString::from_vec(b"PROVIDER_\xff".to_vec());
        let value = OsString::from_vec(b"\xff".to_vec());
        let hidden = OsString::from_vec(b"FCP_HOST_\xff".to_vec());
        let parent = [(setting.clone(), value.clone()), (hidden, value.clone())];
        let child: Vec<_> = for_child(parent.into_iter(), &BTreeMap::new()).collect();
        assert_eq!(child, [(setting, value)]);
    }

    #[cfg(windows)]
    #[test]
    fn windows_cannot_inherit_control_settings_using_mixed_case() {
        assert!(!inherit(OsStr::new("fCp_HoSt_Admin_Bearer_Token")));
        assert!(!inherit(OsStr::new("fcp_checkpoint_restore_id")));
        assert!(inherit(OsStr::new("fcp_host_egress_proxy_url")));
    }
}
