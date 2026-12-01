//! Quotas admitted with the inventory generation. Compile declarations once,
//! then use the same policy for discovery, preflight, and live dispatch.

use super::*;

pub(super) fn inline_pool(
    connector_id: &str,
    operation: &str,
    limit: &fcp_core::RateLimit,
) -> RateLimitPool {
    let scope = match limit.parsed_scope() {
        // A global pool key is still bound to this connector on this executor.
        fcp_core::OperationRateLimitScope::PerConnector => RateLimitScope::Global,
        fcp_core::OperationRateLimitScope::PerZone => RateLimitScope::Instance,
        fcp_core::OperationRateLimitScope::PerPrincipal => RateLimitScope::Credential,
    };
    RateLimitPool {
        id: limit
            .pool_name
            .clone()
            .unwrap_or_else(|| format!("operation:{operation}")),
        description: format!(
            "Inline rate limit for connector `{connector_id}` operation `{operation}`"
        ),
        config: fcp_kernel::RateLimitConfig {
            requests: limit.max,
            window: Duration::from_millis(limit.per_ms),
            burst: limit.burst,
            unit: RateLimitUnit::Requests,
        },
        enforcement: RateLimitEnforcement::Hard,
        scope,
    }
}

#[derive(Default)]
struct PoolCatalog {
    pools: BTreeMap<String, RateLimitPool>,
    mappings: HashMap<String, Vec<String>>,
}

impl PoolCatalog {
    fn add_pool(&mut self, pool: RateLimitPool) -> HostResult<()> {
        use std::collections::btree_map::Entry;

        match self.pools.entry(pool.id.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(pool);
            }
            Entry::Occupied(entry) => {
                let existing = entry.get();
                if existing.config != pool.config
                    || existing.scope != pool.scope
                    || existing.enforcement != pool.enforcement
                {
                    return Err(HostError::InvalidFilter(format!(
                        "conflicting rate limit definitions for pool `{}`; use distinct IDs for independent limits",
                        pool.id
                    )));
                }
            }
        }
        Ok(())
    }

    fn map_pool(&mut self, operation: &str, pool: String) {
        let pools = self.mappings.entry(operation.to_owned()).or_default();
        if !pools.contains(&pool) {
            pools.push(pool);
        }
    }

    fn extend(&mut self, declarations: RateLimitDeclarations) -> HostResult<()> {
        for pool in declarations.limits {
            self.add_pool(pool)?;
        }
        for (operation, pools) in declarations.tool_pool_map {
            for pool in pools {
                self.map_pool(&operation, pool);
            }
        }
        Ok(())
    }

    fn finish(self) -> Option<Arc<RateLimitDeclarations>> {
        (!self.pools.is_empty()).then(|| {
            Arc::new(RateLimitDeclarations {
                limits: self.pools.into_values().collect(),
                tool_pool_map: self.mappings,
            })
        })
    }
}

pub(super) fn from_manifest(
    manifest: &ConnectorManifest,
) -> HostResult<Option<Arc<RateLimitDeclarations>>> {
    let mut catalog = PoolCatalog::default();
    let declared = manifest
        .rate_limits
        .as_ref()
        .map(|section| section.to_declarations())
        .unwrap_or_default();
    let named_scopes: HashMap<_, _> = declared
        .limits
        .iter()
        .map(|pool| (pool.id.clone(), pool.scope))
        .collect();
    catalog.extend(declared)?;
    // An operation can declare both a shared provider pool and its own cap.
    // Several shipped manifests also restate an identical named shared quota
    // inline. Deduplicate that mapping so one call incurs exactly one debit.
    for (operation, authority) in &manifest.provides.operations {
        if let Some(limit) = &authority.rate_limit {
            let limit = limit.as_inner();
            let mut pool = inline_pool(manifest.connector.id.as_str(), operation, limit);
            // An omitted scope on a named alias inherits the declared pool's
            // scope. An explicit incompatible scope must fail the merge.
            if limit.scope.is_none()
                && let Some(scope) = limit
                    .pool_name
                    .as_ref()
                    .and_then(|name| named_scopes.get(name))
            {
                pool.scope = *scope;
            }
            catalog.map_pool(operation, pool.id.clone());
            catalog.add_pool(pool)?;
        }
    }
    Ok(catalog.finish())
}

pub(super) fn apply_config(
    manifest: &mut ManifestOperationConstraintCatalog,
    config: &ConnectorConfig,
) -> HostResult<()> {
    let Some(payload) = config.config.as_ref() else {
        return Ok(());
    };
    let mut values = ["/rate_limits", "/rateLimits", "/budget/rate_limits"]
        .into_iter()
        .filter_map(|path| payload.pointer(path))
        .filter(|value| !value.is_null());
    let Some(value) = values.next() else {
        return Ok(());
    };
    if values.any(|other| other != value) {
        return Err(HostError::InvalidFilter(
            "multiple different managed rate limit declarations".into(),
        ));
    }
    let configured = parse_configured_rate_limits(value)?;
    if configured.is_empty() {
        return Ok(());
    }
    let mut catalog = PoolCatalog::default();
    if let Some(existing) = &manifest.rate_limits {
        catalog.extend(existing.as_ref().clone())?;
    }
    catalog.extend(configured)?;
    manifest.rate_limits = catalog.finish();
    Ok(())
}

impl HostRateLimiterStore {
    /// Stage every bucket before inspecting or spending quota. One connector
    /// can have overlapping global and credential pools across operations.
    /// Admission holds their common lock only for synchronous token accounting.
    pub(super) fn enforce(
        &self,
        request: &InvokeRequest,
        principal: &str,
        pools: &[&RateLimitPool],
        mode: RateLimitMode,
    ) -> HostResult<()> {
        let mut reservations = Vec::with_capacity(pools.len());
        for &pool in pools {
            if pool.enforcement == RateLimitEnforcement::Advisory {
                continue;
            }
            if pool.config.unit != RateLimitUnit::Requests {
                if pool.enforcement == RateLimitEnforcement::Hard {
                    return Err(HostError::PreflightFailed(format!(
                        "host cannot measure {:?} required by hard rate limit pool `{}`",
                        pool.config.unit, pool.id
                    )));
                }
                tracing::warn!(pool_id = %pool.id, unit = ?pool.config.unit, "soft quota has no host meter");
                continue;
            }
            pool.validate().map_err(|error| {
                HostError::PreflightFailed(format!(
                    "invalid rate limit pool `{}`: {error}",
                    pool.id
                ))
            })?;
            let key = HostRateLimitBucketKey::new(request, principal, pool);
            reservations.push((pool, self.bucket_for(key, pool)?));
        }
        if reservations.is_empty() {
            return Ok(());
        }
        let connector = blake3::hash(request.connector_id.as_str().as_bytes());
        let stripe = usize::from(connector.as_bytes()[0]) % self.reservations.len();
        let _guard = self.reservations[stripe].lock().map_err(|_| {
            HostError::Unavailable("host rate limit reservation lock is unavailable".into())
        })?;
        for (pool, bucket) in &reservations {
            let snapshot = bucket.state();
            if snapshot.remaining != 0 {
                continue;
            }
            let retry_after_ms = u64::try_from(snapshot.reset_after.as_millis())
                .unwrap_or(u64::MAX)
                .max(u64::from(!snapshot.reset_after.is_zero()));
            if pool.enforcement == RateLimitEnforcement::Hard {
                return Err(HostError::PreflightFailed(format!(
                    "rate limit pool `{}` exceeded for connector `{}` operation `{}` in zone `{}`; retry after {retry_after_ms} ms",
                    pool.id, request.connector_id, request.operation, request.zone_id
                )));
            }
            tracing::warn!(
                event = "invoke_rate_limit_soft_exceeded",
                connector_id = %request.connector_id,
                operation = %request.operation,
                zone_id = %request.zone_id,
                pool_id = %pool.id,
                retry_after_ms,
                mode = ?mode,
                "soft host invoke rate limit exceeded; allowing request"
            );
        }
        if matches!(mode, RateLimitMode::Consume) {
            for (pool, bucket) in &reservations {
                // Admission deduplicates pool IDs. The lock excludes every other
                // spender for this connector, and refills can only add tokens.
                let consumed = bucket.try_consume(1);
                debug_assert!(consumed || pool.enforcement == RateLimitEnforcement::Soft);
            }
        }
        Ok(())
    }
}
