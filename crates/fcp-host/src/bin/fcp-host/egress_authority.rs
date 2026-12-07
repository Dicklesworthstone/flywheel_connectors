//! Child egress authority owned by one admitted local connector dispatch.
//!
//! A bearer capability is insufficient to call the credential-bearing proxy.
//! Only the runtime receiving this unpredictable dispatch permit can borrow its
//! root invocation's authority. The map retains hashes, not transferable tokens;
//! the owning registration removes authority before any completion is published.

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::Poll;
use std::time::{Duration, Instant};

use base64::Engine;
use fcp_host::{HostError, HostResult, ProviderHttpBinding};
use fcp_kernel::InvokeRequest;
use fcp_manifest::{HOST_EGRESS_PERMIT_TAG, HostEgressContext, HostEgressHttpRequest};
use futures_util::task::AtomicWaker;

const REFUSAL: &str =
    "host-egress requires a current permit from the same live admitted invocation";
// Public HTTP/TCP intake is globally bounded at four children. Check idle
// transports periodically, while every IO poll and parent close fence directly.
const AUTHORITY_CHECK_INTERVAL: Duration = Duration::from_millis(100);
const MAX_CHILDREN: usize = 32;

fn refused() -> HostError {
    HostError::PreflightFailed(REFUSAL.to_owned())
}

struct Binding {
    connector: String,
    operation: String,
    zone: String,
    request: String,
    correlation: Option<String>,
    capability: [u8; 32],
    provider_http: Option<ProviderHttpBinding>,
}

impl Binding {
    fn from_request(request: &InvokeRequest) -> HostResult<Self> {
        let capability = request
            .capability_token
            .raw()
            .to_cbor()
            .map_err(|_| refused())?;
        Ok(Self {
            connector: request.connector_id.to_string(),
            operation: request.operation.to_string(),
            zone: request.zone_id.to_string(),
            request: request.id.to_string(),
            correlation: request.correlation_id.as_ref().map(ToString::to_string),
            capability: *blake3::hash(&capability).as_bytes(),
            provider_http: ProviderHttpBinding::from_invocation(request)?,
        })
    }

    fn matches(&self, context: &HostEgressContext) -> bool {
        self.connector == context.connector_id
            && self.operation == context.operation_id
            && self.zone == context.zone_id
            && self.request == context.request_id
            && self.correlation == context.correlation_id
            && base64::engine::general_purpose::STANDARD
                .decode(&context.capability_token_cbor_b64)
                .is_ok_and(|bytes| self.capability == *blake3::hash(&bytes).as_bytes())
    }
}

struct Scope {
    binding: Binding,
    deadline: Instant,
    active: AtomicBool,
    provider_callback_started: AtomicBool,
    // Retains the exact runtime registration and original authority fences.
    require_authority: Box<dyn Fn() -> HostResult<()> + Send + Sync>,
    waiters: Mutex<Vec<Weak<AtomicWaker>>>,
}

impl Scope {
    fn require_current(&self) -> HostResult<()> {
        if !self.active.load(Ordering::Acquire) || Instant::now() >= self.deadline {
            return Err(refused());
        }
        (self.require_authority)().map_err(|_| refused())?;
        // Authority refresh can wait for a synchronous verifier. Never use its
        // result after the owning dispatch has completed or exceeded its budget.
        if self.active.load(Ordering::Acquire) && Instant::now() < self.deadline {
            Ok(())
        } else {
            Err(refused())
        }
    }

    fn interval(&self) -> Duration {
        AUTHORITY_CHECK_INTERVAL.min(self.deadline.saturating_duration_since(Instant::now()))
    }

    fn attach(&self, waker: &Arc<AtomicWaker>) -> HostResult<()> {
        let mut waiters = self.waiters.lock().expect("egress child wake lock");
        waiters.retain(|waiter| waiter.strong_count() > 0);
        if waiters.len() >= MAX_CHILDREN {
            return Err(HostError::Unavailable(
                "host-egress child capacity exhausted".to_owned(),
            ));
        }
        waiters.push(Arc::downgrade(waker));
        Ok(())
    }

    fn close(&self) {
        self.active.store(false, Ordering::Release);
        let waiters = std::mem::take(&mut *self.waiters.lock().expect("egress child wake lock"));
        for waiter in waiters {
            if let Some(waiter) = waiter.upgrade() {
                waiter.wake();
            }
        }
    }
}

struct RegistryState {
    scopes: Mutex<HashMap<[u8; 32], Weak<Scope>>>,
    capacity: usize,
}

/// The only owner is the host's invocation supervisor, never an HTTP request.
pub(super) struct Registry(Arc<RegistryState>);

impl Registry {
    pub(super) fn new(capacity: usize) -> Self {
        Self(Arc::new(RegistryState {
            scopes: Mutex::new(HashMap::new()),
            capacity,
        }))
    }

    /// Call only on the connector-facing request clone after durable admission
    /// and the final runtime/authority fences. Caller-supplied tags are replaced.
    pub(super) fn register(
        &self,
        request: &mut InvokeRequest,
        deadline: Instant,
        require_authority: impl Fn() -> HostResult<()> + Send + Sync + 'static,
    ) -> HostResult<Registration> {
        let scope = Arc::new(Scope {
            binding: Binding::from_request(request)?,
            deadline,
            active: AtomicBool::new(true),
            provider_callback_started: AtomicBool::new(false),
            require_authority: Box::new(require_authority),
            waiters: Mutex::new(Vec::new()),
        });
        scope.require_current()?;
        let mut scopes = self.0.scopes.lock().expect("egress authority lock");
        if scopes.len() >= self.0.capacity {
            return Err(HostError::Unavailable(
                "host-egress invocation capacity exhausted".to_owned(),
            ));
        }
        let (secret, key) = loop {
            let secret = hex::encode(fcp_crypto::aead::XChaCha20Nonce::generate().as_bytes());
            let key = *blake3::hash(secret.as_bytes()).as_bytes();
            if !scopes.contains_key(&key) {
                break (secret, key);
            }
        };
        scopes.insert(key, Arc::downgrade(&scope));
        drop(scopes);
        let registration = Registration {
            registry: Arc::clone(&self.0),
            key,
            scope,
        };
        request
            .context
            .get_or_insert_with(Default::default)
            .request_tags
            .insert(HOST_EGRESS_PERMIT_TAG.to_owned(), secret);
        Ok(registration)
    }

    /// Reject before credential acquisition, introspection, DNS or provider IO.
    pub(super) fn admit(&self, context: &HostEgressContext) -> HostResult<Permit> {
        let secret = context.invocation_permit.as_deref().ok_or_else(refused)?;
        if secret.len() != 48 || !secret.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(refused());
        }
        let key = *blake3::hash(secret.as_bytes()).as_bytes();
        let scope = self
            .0
            .scopes
            .lock()
            .expect("egress authority lock")
            .get(&key)
            .and_then(Weak::upgrade)
            .ok_or_else(refused)?;
        if !scope.binding.matches(context) {
            return Err(refused());
        }
        scope.require_current()?;
        Ok(Permit { scope })
    }
}

/// Scoped ownership, dropped on every response, error, timeout and cancellation.
/// Deliberately lacks Debug: neither authority nor transferable secrets are logs.
pub(super) struct Registration {
    registry: Arc<RegistryState>,
    key: [u8; 32],
    scope: Arc<Scope>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.scope.close();
        self.registry
            .scopes
            .lock()
            .expect("egress authority lock")
            .remove(&self.key);
    }
}

pub(super) struct Permit {
    scope: Arc<Scope>,
}

impl Permit {
    /// Mutations consume one callback across all borrowers of this root permit.
    /// Read-only operations retain the connector's bounded retry behavior.
    pub(super) fn begin_provider_http(&self) -> HostResult<()> {
        self.scope.require_current()?;
        let binding = &self.scope.binding;
        let mutation = matches!(
            (
                binding.connector.split(':').next(),
                binding.operation.as_str()
            ),
            (
                Some("fcp.linear"),
                "linear.create_issue" | "linear.update_issue" | "linear.add_comment"
            ) | (
                Some("fcp.notion"),
                "notion.create_page"
                    | "notion.update_page"
                    | "notion.delete_page"
                    | "notion.create_database"
                    | "notion.update_database"
                    | "notion.update_block"
                    | "notion.delete_block"
                    | "notion.append_blocks"
                    | "notion.add_comment"
            )
        );
        if mutation
            && self
                .scope
                .provider_callback_started
                .swap(true, Ordering::AcqRel)
        {
            return Err(refused());
        }
        Ok(())
    }

    /// Derive logical resources only from the host-retained admitted input.
    /// Callers must still verify the original capability for these resources.
    pub(super) fn provider_http_resources(
        &self,
        request: &HostEgressHttpRequest,
        connector_config: Option<&serde_json::Value>,
        notion_version_env: Option<&str>,
    ) -> HostResult<Vec<String>> {
        self.scope.require_current()?;
        let resources = self
            .scope
            .binding
            .provider_http
            .as_ref()
            .ok_or_else(refused)?
            .resource_uris(request, connector_config, notion_version_env)?;
        self.scope.require_current()?;
        Ok(resources)
    }

    /// Own the entire child future, including credential waits and response
    /// collection. Dropping this future releases the ordinary credential lease
    /// guard; there is no spawned cleanup or detached egress continuation.
    pub(super) async fn run<T>(&self, future: impl Future<Output = T>) -> HostResult<T> {
        let waker = Arc::new(AtomicWaker::new());
        self.scope.attach(&waker)?;
        let mut future = std::pin::pin!(future);
        let mut heartbeat = Box::pin(fcp_async_core::time::sleep(self.scope.interval()));
        poll_fn(|context| {
            waker.register(context.waker());
            if let Err(error) = self.scope.require_current() {
                return Poll::Ready(Err(error));
            }
            if heartbeat.as_mut().poll(context).is_ready() {
                heartbeat
                    .as_mut()
                    .set(fcp_async_core::time::sleep(self.scope.interval()));
                // Install the next wake even when provider IO never wakes us.
                let _ = heartbeat.as_mut().poll(context);
            }
            let result = future.as_mut().poll(context);
            if let Err(error) = self.scope.require_current() {
                return Poll::Ready(Err(error));
            }
            result.map(Ok)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn invocation() -> InvokeRequest {
        use fcp_core::CapabilityToken;
        use fcp_crypto::{cose::CapabilityTokenBuilder, ed25519::Ed25519SigningKey};

        let key = Ed25519SigningKey::from_bytes(&[91; 32]).unwrap();
        let now = chrono::Utc::now();
        let token = CapabilityTokenBuilder::new()
            .capability_id("cap.test.egress")
            .zone_id("z:work")
            .principal("user:egress-parent")
            .operations(&["test.egress"])
            .issuer("node:egress-parent")
            .target_instance("egress-parent-instance")
            .token_id(b"egress-parent-capability")
            .validity(
                now - chrono::Duration::minutes(1),
                now + chrono::Duration::hours(1),
            )
            .sign(&key)
            .unwrap();
        serde_json::from_value(serde_json::json!({
            "type": "invoke",
            "id": "egress-parent-request",
            "connector_id": "fcp.test.egress:utility:1.0.0",
            "operation": "test.egress",
            "zone_id": "z:work",
            "input": {},
            "capability_token": CapabilityToken::from_raw(token),
        }))
        .unwrap()
    }

    fn context(request: &InvokeRequest) -> HostEgressContext {
        HostEgressContext {
            connector_id: request.connector_id.to_string(),
            operation_id: request.operation.to_string(),
            zone_id: request.zone_id.to_string(),
            request_id: request.id.to_string(),
            correlation_id: request.correlation_id.as_ref().map(ToString::to_string),
            capability_token_cbor_b64: base64::engine::general_purpose::STANDARD
                .encode(request.capability_token.raw().to_cbor().unwrap()),
            invocation_permit: request
                .context
                .as_ref()
                .and_then(|context| context.request_tags.get(HOST_EGRESS_PERMIT_TAG))
                .cloned(),
        }
    }

    #[test]
    fn permit_binds_exact_invocation_and_capability_without_mutating_original() {
        let registry = Registry::new(1);
        let original = invocation();
        let mut dispatched = original.clone();
        dispatched
            .context
            .get_or_insert_with(Default::default)
            .request_tags
            .insert(
                HOST_EGRESS_PERMIT_TAG.to_owned(),
                "caller-controlled-value".to_owned(),
            );
        let owner = registry
            .register(
                &mut dispatched,
                Instant::now() + Duration::from_secs(5),
                || Ok(()),
            )
            .unwrap();
        assert!(original.context.is_none());
        let admitted = context(&dispatched);
        assert_ne!(
            admitted.invocation_permit.as_deref(),
            Some("caller-controlled-value")
        );
        assert!(registry.admit(&admitted).is_ok());
        for field in 0..7 {
            let mut changed = admitted.clone();
            match field {
                0 => changed.connector_id.push_str(".other"),
                1 => changed.operation_id.push_str(".other"),
                2 => changed.zone_id = "z:other".to_owned(),
                3 => changed.request_id.push_str("-other"),
                4 => changed.correlation_id = Some("different".to_owned()),
                5 => {
                    changed.capability_token_cbor_b64 = base64::engine::general_purpose::STANDARD
                        .encode(b"different signed evidence")
                }
                6 => changed.invocation_permit = Some("0".repeat(48)),
                _ => unreachable!(),
            }
            assert!(registry.admit(&changed).is_err(), "binding field {field}");
        }
        let mut absent = admitted.clone();
        absent.invocation_permit = None;
        assert!(registry.admit(&absent).is_err());
        drop(owner);
        assert!(registry.admit(&admitted).is_err());
        // Reusing every public identifier and the signed token grants no rights
        // to the previous invocation's secret, even after capacity is reclaimed.
        let _replacement = registry
            .register(
                &mut dispatched,
                Instant::now() + Duration::from_secs(5),
                || Ok(()),
            )
            .unwrap();
        assert!(registry.admit(&admitted).is_err());
        assert!(registry.admit(&context(&dispatched)).is_ok());
    }

    #[test]
    fn separate_borrowers_can_retry_provider_reads_but_cannot_repeat_writes() {
        let registry = Registry::new(1);
        for (provider, op, read) in [
            ("linear", "linear.create_issue", false),
            ("notion", "notion.append_blocks", false),
            ("linear", "linear.list_cycles", true),
            ("notion", "notion.query_database", true),
        ] {
            let mut request = invocation();
            request.connector_id = format!("fcp.{provider}:work:1.0.0").parse().unwrap();
            request.operation = op.parse().unwrap();
            let _owner = registry
                .register(
                    &mut request,
                    Instant::now() + Duration::from_secs(30),
                    || Ok(()),
                )
                .unwrap();
            let admitted = context(&request);
            registry
                .admit(&admitted)
                .unwrap()
                .begin_provider_http()
                .unwrap();
            assert_eq!(
                registry
                    .admit(&admitted)
                    .unwrap()
                    .begin_provider_http()
                    .is_ok(),
                read,
                "{op}"
            );
        }
    }

    #[test]
    fn registration_capacity_and_expired_or_revoked_authority_fail_closed() {
        let registry = Registry::new(1);
        let mut request = invocation();
        assert!(
            registry
                .register(&mut request, Instant::now(), || Ok(()))
                .is_err()
        );
        assert!(request.context.is_none());
        let current = Arc::new(AtomicBool::new(true));
        let observed = Arc::clone(&current);
        let owner = registry
            .register(
                &mut request,
                Instant::now() + Duration::from_secs(5),
                move || {
                    if observed.load(Ordering::Acquire) {
                        Ok(())
                    } else {
                        Err(refused())
                    }
                },
            )
            .unwrap();
        assert!(
            registry
                .register(
                    &mut invocation(),
                    Instant::now() + Duration::from_secs(5),
                    || Ok(())
                )
                .is_err()
        );
        let attributed = context(&request);
        assert!(registry.admit(&attributed).is_ok());
        current.store(false, Ordering::Release);
        assert!(registry.admit(&attributed).is_err());
        drop(owner);
        assert!(
            registry
                .register(
                    &mut request,
                    Instant::now() + Duration::from_secs(5),
                    || Ok(())
                )
                .is_ok()
        );
    }

    struct ChildDrop(Arc<AtomicBool>);

    impl Drop for ChildDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    struct WakeCount(AtomicUsize);

    impl std::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[fcp_async_core::runtime::test]
    async fn completing_parent_wakes_and_drops_pending_child_without_polling_it_again() {
        let registry = Registry::new(1);
        let mut request = invocation();
        let owner = registry
            .register(
                &mut request,
                Instant::now() + Duration::from_secs(5),
                || Ok(()),
            )
            .unwrap();
        let permit = registry.admit(&context(&request)).unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let child_drop = ChildDrop(Arc::clone(&dropped));
        let polls = Arc::new(AtomicUsize::new(0));
        let observed_polls = Arc::clone(&polls);
        let child = async move {
            let _cleanup = child_drop;
            poll_fn(|_| {
                observed_polls.fetch_add(1, Ordering::SeqCst);
                Poll::<()>::Pending
            })
            .await;
        };
        let mut guarded = Box::pin(permit.run(child));
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(Arc::clone(&wakes));
        assert!(
            guarded
                .as_mut()
                .poll(&mut std::task::Context::from_waker(&waker))
                .is_pending()
        );
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        let before_close = wakes.0.load(Ordering::SeqCst);
        drop(owner);
        assert!(wakes.0.load(Ordering::SeqCst) > before_close);
        assert!(guarded.await.is_err());
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        assert!(dropped.load(Ordering::Acquire));
    }

    #[fcp_async_core::runtime::test]
    async fn parent_deadline_drops_blocked_child_and_revocation_is_observed_without_io_wakes() {
        for revoke in [false, true] {
            let registry = Registry::new(1);
            let mut request = invocation();
            let current = Arc::new(AtomicBool::new(true));
            let observed = Arc::clone(&current);
            let deadline = Instant::now()
                + if revoke {
                    Duration::from_secs(5)
                } else {
                    Duration::from_millis(30)
                };
            let _owner = registry
                .register(&mut request, deadline, move || {
                    if observed.load(Ordering::Acquire) {
                        Ok(())
                    } else {
                        Err(refused())
                    }
                })
                .unwrap();
            let permit = registry.admit(&context(&request)).unwrap();
            let dropped = Arc::new(AtomicBool::new(false));
            let cleanup = ChildDrop(Arc::clone(&dropped));
            let mut child = Box::pin(permit.run(async move {
                let _cleanup = cleanup;
                std::future::pending::<()>().await;
            }));
            assert!(futures_util::poll!(child.as_mut()).is_pending());
            if revoke {
                current.store(false, Ordering::Release);
            }
            assert!(
                fcp_async_core::time::timeout(Duration::from_secs(1), child)
                    .await
                    .unwrap()
                    .is_err()
            );
            assert!(dropped.load(Ordering::Acquire));
        }
    }

    #[fcp_async_core::runtime::test]
    async fn authority_revoked_by_child_cannot_publish_its_response() {
        let registry = Registry::new(1);
        let mut request = invocation();
        let current = Arc::new(AtomicBool::new(true));
        let observed = Arc::clone(&current);
        let _owner = registry
            .register(
                &mut request,
                Instant::now() + Duration::from_secs(5),
                move || {
                    if observed.load(Ordering::Acquire) {
                        Ok(())
                    } else {
                        Err(refused())
                    }
                },
            )
            .unwrap();
        let permit = registry.admit(&context(&request)).unwrap();
        let result = permit
            .run(async {
                current.store(false, Ordering::Release);
                "private-provider-response"
            })
            .await;
        assert!(result.is_err());
    }
}
