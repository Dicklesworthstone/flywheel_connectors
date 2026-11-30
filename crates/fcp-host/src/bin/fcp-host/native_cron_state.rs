//! Host-owned state directories for the native Cron catalog.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use super::{
    CONNECTOR_STATE_DIR_ENV, ConnectorId, HostError, HostResult, ZoneId, sanitize_state_path_segment,
};

#[derive(Debug)]
pub(super) struct Directory {
    root: PathBuf,
    path: PathBuf,
}

impl Directory {
    /// Inventory overrides retain their original meaning, including the connector's
    /// validation of an empty, relative or nonexistent explicit directory.
    pub(super) fn for_launch(
        id: &ConnectorId,
        env: &BTreeMap<String, String>,
        default_root: impl FnOnce() -> PathBuf,
    ) -> HostResult<Option<Self>> {
        if id.as_str() != "fcp.cron" || env.contains_key(CONNECTOR_STATE_DIR_ENV) {
            return Ok(None);
        }
        let root = std::path::absolute(default_root()).map_err(|error| {
            HostError::RegistryError(format!("cannot resolve the Cron host state root: {error}"))
        })?;
        // The connector enforces this same home zone on every handshake.
        let path = root
            .join(sanitize_state_path_segment(id.as_str()))
            .join("local")
            .join(sanitize_state_path_segment(ZoneId::work().as_ref()));
        Ok(Some(Self { root, path }))
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn prepare_for_configure(&self, config: &serde_json::Value) -> HostResult<()> {
        if config.pointer("/state_store/backend").and_then(serde_json::Value::as_str)
            != Some("sqlite")
        {
            return Ok(());
        }
        self.prepare().map_err(|error| {
            HostError::RegistryError(format!("cannot provision native Cron state directory: {error}"))
        })
    }

    fn prepare(&self) -> io::Result<()> {
        if self.path.components().any(|component| component == Component::ParentDir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "parent traversal in host state root",
            ));
        }
        let mut path = PathBuf::new();
        #[cfg(unix)]
        let mut sticky_parent = false;
        for component in self.path.components() {
            path.push(component);
            #[cfg(windows)]
            if matches!(component, Component::Prefix(_)) {
                continue;
            }
            let metadata = match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let mut builder = fs::DirBuilder::new();
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::DirBuilderExt;
                        builder.mode(0o700);
                    }
                    match builder.create(&path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(error),
                    }
                    fs::symlink_metadata(&path)?
                }
                result => result?,
            };
            #[cfg(unix)]
            let managed = path.starts_with(&self.root);
            #[cfg(unix)]
            let metadata = {
                use std::os::unix::fs::MetadataExt;
                // Permit system-owned aliases above the host root (e.g. /var on
                // macOS). No link inside the managed tree may redirect the catalog.
                if metadata.is_symlink() && !managed && !sticky_parent && metadata.uid() == 0 {
                    fs::metadata(&path)?
                } else {
                    metadata
                }
            };
            if !metadata.is_dir() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "state path component is not a directory"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let uid = rustix::process::geteuid().as_raw();
                let mode = metadata.mode();
                let owned = metadata.uid() == uid || metadata.uid() == 0;
                // Root-owned sticky parents such as /tmp can contain a private
                // host root. Each selected child must itself have a trusted owner.
                sticky_parent = !managed && metadata.uid() == 0 && mode & 0o1000 != 0;
                if !owned || (mode & 0o022 != 0 && !sticky_parent)
                    || (path == self.path && (metadata.uid() != uid || mode & 0o077 != 0))
                {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unsafe ownership or permissions on Cron state directory"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn managed(root: &Path) -> Directory {
        Directory::for_launch(&ConnectorId::from_static("fcp.cron"), &BTreeMap::new(), || root.to_owned())
            .unwrap().unwrap()
    }

    #[test]
    fn only_cron_without_inventory_state_gets_a_managed_directory() {
        let cron = ConnectorId::from_static("fcp.cron");
        let other = ConnectorId::from_static("fcp.telegram");
        assert!(Directory::for_launch(&other, &BTreeMap::new(), || panic!("unrelated connector"))
            .unwrap().is_none());
        for value in ["", "relative", "/inventory/cron"] {
            let env = BTreeMap::from([(CONNECTOR_STATE_DIR_ENV.to_string(), value.to_string())]);
            assert!(Directory::for_launch(&cron, &env, || panic!("inventory override"))
                .unwrap().is_none());
        }
    }

    #[test]
    fn sqlite_configure_creates_stable_private_state_outside_cache() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("state");
        let state = managed(&root);
        assert_eq!(state.path(), root.join("fcp.cron/local/z_work"));
        state.prepare_for_configure(&json!({})).unwrap();
        state.prepare_for_configure(&json!({"state_store":{"backend":"memory"}})).unwrap();
        assert!(!root.exists());

        let sqlite = json!({"state_store":{"backend":"sqlite"}});
        state.prepare_for_configure(&sqlite).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(state.path()).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let payload = state.path().join("catalog-marker");
        fs::write(&payload, b"persist").unwrap();
        managed(&root).prepare_for_configure(&sqlite).unwrap();
        assert_eq!(fs::read(payload).unwrap(), b"persist");
        assert!(!root.join("fcp.cron/cache").exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_redirected_or_publicly_writable_managed_paths() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("state");
        fs::create_dir(&root).unwrap();
        let redirected = temp.path().join("redirected");
        fs::create_dir(&redirected).unwrap();
        symlink(&redirected, root.join("fcp.cron")).unwrap();
        let state = managed(&root);
        assert!(state.prepare().is_err());
        assert!(!redirected.join("local").exists());
        fs::remove_file(root.join("fcp.cron")).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(state.prepare().is_err());
        assert!(!root.join("fcp.cron").exists());
    }
}
