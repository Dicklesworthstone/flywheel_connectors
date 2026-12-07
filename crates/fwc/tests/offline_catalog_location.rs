//! Exercise portable discovery through the installed CLI entry point.
use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::tempdir;

fn show(cwd: &Path, catalog: &str) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_fwc"))
        .current_dir(cwd)
        .env("FWC_CONNECTORS_DIR", catalog)
        .env("FCP_CONFIG_DIR", cwd.join("config"))
        .env_remove("FWC_HOST")
        .env_remove("FCP_HOST_ENDPOINT")
        .env_remove("FCP_HOST_BIND")
        .args(["--json", "show", "apple-notes", "--offline"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn offline_show_uses_the_selected_manifest_for_detail_and_cache_evidence() {
    let temp = tempdir().unwrap();
    let cwd = temp.path().canonicalize().unwrap();
    let notes = include_str!("../../../connectors/apple-notes/manifest.toml");
    let mut etags = Vec::new();
    for catalog in ["first", "second"] {
        let manifest = cwd.join(catalog).join("apple-notes/manifest.toml");
        fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        fs::write(&manifest, notes).unwrap();

        let payload = show(&cwd, catalog);
        assert_eq!(payload["connector"]["canonical_id"], "fcp.apple-notes");
        let reported = Path::new(payload["connector"]["manifest_path"].as_str().unwrap());
        assert_eq!(reported.canonicalize().unwrap(), manifest.canonicalize().unwrap());
        etags.push(payload["_cache"]["etag"].as_str().unwrap().to_owned());
    }
    assert_ne!(
        etags[0], etags[1],
        "different provenance paths must affect the etag"
    );

    let manifest = cwd.join("second/apple-notes/manifest.toml");
    fs::write(manifest, format!("{notes}\n# Local catalog revision\n")).unwrap();
    let changed = show(&cwd, "second");
    assert_ne!(changed["_cache"]["etag"].as_str().unwrap(), etags[1]);
}
