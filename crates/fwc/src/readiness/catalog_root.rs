use std::env;
use std::io;
use std::path::{Path, PathBuf};

const CATALOG_ENV: &str = "FWC_CONNECTORS_DIR";
const CATALOG_HINT: &str =
    "set FWC_CONNECTORS_DIR to the directory containing <connector>/manifest.toml";

pub(super) fn connectors_dir(build_workspace: &Path) -> io::Result<PathBuf> {
    let configured = env::var_os(CATALOG_ENV).map(PathBuf::from);
    resolve(
        configured.as_deref(),
        env::current_dir().ok().as_deref(),
        build_workspace,
    )
}

fn resolve(
    configured: Option<&Path>,
    cwd: Option<&Path>,
    build_workspace: &Path,
) -> io::Result<PathBuf> {
    if let Some(configured) = configured {
        return explicit_catalog(configured, cwd);
    }

    if let Some(checkout) = cwd.and_then(|cwd| {
        cwd.ancestors().find(|root| {
            root.join("Cargo.toml").is_file() && root.join("crates/fwc/Cargo.toml").is_file()
        })
    }) {
        let path = checkout.join("connectors");
        if path.is_dir() {
            return Ok(path);
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Flywheel checkout is missing its connector directory `{}`; {CATALOG_HINT}", path.display()),
        ));
    }

    let path = build_workspace.join("connectors");
    if path.is_dir() {
        return Ok(path);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "offline connector manifests unavailable: run fwc inside a Flywheel checkout or {CATALOG_HINT} (build-time directory `{}` is unavailable)",
            path.display()
        ),
    ))
}

fn explicit_catalog(configured: &Path, cwd: Option<&Path>) -> io::Result<PathBuf> {
    if configured.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{CATALOG_ENV} is empty; {CATALOG_HINT}"),
        ));
    }
    let path = if configured.is_absolute() {
        configured.to_owned()
    } else {
        cwd.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("cannot resolve relative {CATALOG_ENV} without a working directory; {CATALOG_HINT}"),
            )
        })?.join(configured)
    };
    let entries = std::fs::read_dir(&path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot read {CATALOG_ENV} directory `{}`: {error}; {CATALOG_HINT}", path.display()),
        )
    })?;
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.path().join("manifest.toml").is_file() {
            return Ok(path);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{CATALOG_ENV} directory `{}` contains no <connector>/manifest.toml files", path.display()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    const NOTES: &[u8] = include_bytes!("../../../../connectors/apple-notes/manifest.toml");
    const REMINDERS: &[u8] = include_bytes!("../../../../connectors/apple-reminders/manifest.toml");

    fn write_manifest(root: &Path, slug: &str, content: &[u8]) {
        let connector = root.join(slug);
        fs::create_dir_all(&connector).unwrap();
        fs::write(connector.join("manifest.toml"), content).unwrap();
    }

    fn checkout(root: &Path, slug: &str, content: &[u8]) -> PathBuf {
        fs::create_dir_all(root.join("crates/fwc")).unwrap();
        fs::write(root.join("Cargo.toml"), "[workspace]").unwrap();
        fs::write(root.join("crates/fwc/Cargo.toml"), "[package]\nname = \"fwc\"").unwrap();
        let manifests = root.join("connectors");
        write_manifest(&manifests, slug, content);
        manifests
    }

    #[test]
    fn explicit_catalog_works_after_relocation_and_precedes_checkouts() {
        let temp = tempdir().unwrap();
        let local = temp.path().join("local");
        checkout(&local, "apple-notes", NOTES);
        let bundle = local.join("offline-data");
        write_manifest(&bundle, "apple-reminders", REMINDERS);
        let missing_build = temp.path().join("deleted-build");
        let dir = resolve(Some(Path::new("offline-data")), Some(&local), &missing_build).unwrap();
        assert_eq!(fs::read(dir.join("apple-reminders/manifest.toml")).unwrap(), REMINDERS);
        assert_eq!(resolve(Some(&bundle), None, &missing_build).unwrap(), bundle);
    }

    #[test]
    fn nearest_checkout_wins_and_unrelated_connectors_directory_is_ignored() {
        let temp = tempdir().unwrap();
        let outer = temp.path().join("outer");
        checkout(&outer, "apple-notes", NOTES);
        let inner = outer.join("nested");
        let manifests = checkout(&inner, "apple-reminders", REMINDERS);
        let cwd = inner.join("other-project");
        write_manifest(&cwd.join("connectors"), "apple-notes", NOTES);
        fs::write(cwd.join("Cargo.toml"), "[workspace]").unwrap();
        assert_eq!(resolve(None, Some(&cwd), &outer).unwrap(), manifests);
    }

    #[test]
    fn build_checkout_remains_available_outside_a_checkout() {
        let temp = tempdir().unwrap();
        let build = temp.path().join("build");
        let manifests = checkout(&build, "apple-notes", NOTES);
        assert_eq!(resolve(None, Some(temp.path()), &build).unwrap(), manifests);
    }

    #[test]
    fn invalid_override_and_missing_catalog_report_recovery() {
        let temp = tempdir().unwrap();
        let checkout_root = temp.path().join("checkout");
        checkout(&checkout_root, "apple-notes", NOTES);
        let missing = temp.path().join("missing");
        for bad in [missing.as_path(), Path::new(""), checkout_root.as_path()] {
            let error = resolve(Some(bad), Some(&checkout_root), &checkout_root).unwrap_err()
                .to_string();
            assert!(error.contains("FWC_CONNECTORS_DIR"), "{error}");
            assert!(error.contains("<connector>/manifest.toml"), "{error}");
        }
        let error = resolve(None, Some(temp.path()), &missing).unwrap_err()
                .to_string();
        assert!(error.contains("Flywheel checkout"), "{error}");
        assert!(error.contains("FWC_CONNECTORS_DIR"), "{error}");
    }
}
