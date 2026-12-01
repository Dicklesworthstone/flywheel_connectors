//! Quotas admitted with the inventory generation. Compile declarations once,
//! then use the same policy for discovery, preflight, and live dispatch.

use super::*;

pub(super) fn inline_pool(
    connector_id: &str,
    operation: &str,
    limit: &fcp_core::RateLimit,
) -> RateLimitPool {
    let scope = match limit.parsed_scope() {
        fcp_core::OperationRateLimitScope::PerConnector
        | fcp_core::OperationRateLimitScope::PerZone => RateLimitScope::Instance,
        fcp_core::OperationRateLimitScope::PerPrincipal => RateLimitScope::Credential,
    };
    RateLimitPool {
        id: limit
            .pool_name
            .clone()
            .unwrap_or_else(|| format!("operation:{operation}")),
        description: format!("Inline rate limit for connector `{connector_id}` operation `{operation}`"),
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
    if let Some(section) = &manifest.rate_limits {
        catalog.extend(section.to_declarations())?;
    }
    // An operation can declare both a shared provider pool and its own cap.
    // Several shipped manifests also restate an identical named shared quota
    // inline. Deduplicate that mapping so one call incurs exactly one debit.
    for (operation, authority) in &manifest.provides.operations {
        if let Some(limit) = &authority.rate_limit {
            let pool = inline_pool(manifest.connector.id.as_str(), operation, limit.as_inner());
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
