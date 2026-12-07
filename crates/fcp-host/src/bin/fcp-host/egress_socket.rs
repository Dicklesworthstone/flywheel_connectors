//! Optional Unix listener dedicated to connector egress callbacks.

use std::future::Future;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::{HostError, HostResult, Router, UnixListener, serve_unix};

fn checked_path(raw: &str) -> HostResult<PathBuf> {
    let path = Path::new(raw);
    if !path.is_absolute()
        || path.file_name().is_none()
        || raw.ends_with('/')
        || raw.contains(['?', '#'])
        || raw.chars().any(char::is_control)
        || raw.split('/').any(|part| matches!(part, "." | ".."))
    {
        return Err(HostError::InvalidFilter(
            "FCP_HOST_EGRESS_SOCKET must be an absolute Unix socket path".into(),
        ));
    }

    let parent = path.parent().expect("absolute path with filename");
    let canonical = std::fs::canonicalize(parent).map_err(socket_io)?;
    let euid = rustix::process::geteuid().as_raw();
    // Check both spellings so trusted system symlinks (e.g. macOS /var)
    // work, but bind and chmod use the same canonical directory. A sticky
    // ancestor such as /tmp can contain a private, user-owned runtime dir.
    let trusted = |uid: u32| uid == 0 || uid == euid;
    for directory in parent.ancestors().chain(canonical.ancestors()) {
        let link = std::fs::symlink_metadata(directory).map_err(socket_io)?;
        let meta = std::fs::metadata(directory).map_err(socket_io)?;
        let immediate = directory == parent || directory == canonical.as_path();
        let sticky_ancestor = !immediate && meta.mode() & 0o1000 != 0;
        if !meta.is_dir()
            || !trusted(link.uid())
            || !trusted(meta.uid())
            // bind() publishes the name before chmod(). Only the owner may
            // traverse the containing directory, even with a permissive umask.
            || (immediate && meta.mode() & 0o077 != 0)
            || (meta.mode() & 0o022 != 0 && !sticky_ancestor)
        {
            return Err(HostError::InvalidFilter(format!(
                "untrusted directory for FCP_HOST_EGRESS_SOCKET: {}",
                directory.display()
            )));
        }
    }
    Ok(canonical.join(path.file_name().expect("checked socket filename")))
}

fn socket_io(error: std::io::Error) -> HostError {
    HostError::Internal(format!("egress callback socket: {error}"))
}

pub(super) async fn bind(raw: &str) -> HostResult<UnixListener> {
    let path = checked_path(raw)?;
    // UnixListener refuses occupied paths and its Drop checks the socket's
    // device/inode before unlinking. Never remove an existing endpoint here.
    let listener = UnixListener::bind(&path).await.map_err(socket_io)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(socket_io)?;
    tracing::info!(socket_path = %path.display(), "bound connector egress callback socket");
    Ok(listener)
}

/// Keep accepting callbacks while previously admitted invocations drain.
/// Both futures belong to the host; a primary bind error also ends this loop.
pub(super) async fn serve_during(
    listener: UnixListener,
    routes: Router,
    work: impl Future<Output = HostResult<()>>,
) -> HostResult<()> {
    let (stop, stopping) = fcp_async_core::channel::watch::channel(false);
    let work = async move {
        let result = work.await;
        let _ = stop.send(true);
        result
    };
    let (primary, callback) =
        futures_util::future::join(work, serve_unix(listener, routes, stopping)).await;
    primary.and(callback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, Bytes};
    use axum::http::{Request, StatusCode};
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;

    #[fcp_async_core::runtime::test]
    async fn callback_socket_exposes_only_egress_and_shares_primary_admission() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("callback.sock");
        let listener = bind(path.to_str().unwrap()).await.unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let state = super::super::tests::cancel_route_test_state();
        let intake = super::super::mesh_forward_intake::Intake::for_rpc_test(
            super::super::PUBLIC_RPC_HTTP_BODY_LIMIT_BYTES,
            1,
            Duration::from_secs(10),
        );
        let routes = super::super::host_egress_routes_with_intake(intake);
        let primary = routes.clone().with_state(Arc::clone(&state));
        let callback = routes.with_state(state);
        let client = reqwest::Client::builder()
            .unix_socket(path.clone())
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        serve_during(listener, callback, async {
            for route in ["/rpc/health", "/rpc/invoke", "/rpc/admin/auth/profiles"] {
                let res = client
                    .post(format!("http://localhost{route}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::NOT_FOUND, "{route}");
            }

            let waiting = Request::post("/rpc/egress/http")
                .header("content-type", "application/json")
                .body(Body::from_stream(futures_util::stream::pending::<
                    Result<Bytes, std::convert::Infallible>,
                >()))
                .unwrap();
            let mut stalled = Box::pin(primary.oneshot(waiting));
            assert!(futures_util::poll!(stalled.as_mut()).is_pending());
            let endpoint = "http://localhost/rpc/egress/tcp";
            let send = || client.post(endpoint).json(&serde_json::json!({})).send();
            assert_eq!(send().await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
            drop(stalled);
            assert_eq!(send().await.unwrap().status(), StatusCode::UNPROCESSABLE_ENTITY);
            Ok(())
        })
        .await
        .unwrap();
        assert!(!path.exists());
    }

    #[fcp_async_core::runtime::test]
    async fn bind_refuses_occupied_paths_and_public_directories() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("existing");
        std::fs::write(&path, b"keep").unwrap();
        assert!(bind(path.to_str().unwrap()).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        // A traversable, read-only parent also exposes the bind-to-chmod window.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(bind(dir.path().join("callback.sock").to_str().unwrap()).await.is_err());
        assert!(checked_path("relative.sock").is_err());
    }
}
