//! Resolve a known connector without running other connectors' discovery RPCs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::{ConnectorId, ConnectorRegistry, ConnectorSummary, DateTime, DiscoveryCache, HostError, HostResult, Instant, Utc};

const MAX_SELECTED_SLOTS: usize = 256;
const MAX_CACHED_ID_BYTES: usize = 512;

#[derive(Clone)]
pub(super) struct SelectedSummary {
    pub(super) summary: ConnectorSummary,
    pub(super) registry_version: u64,
    pub(super) last_modified: DateTime<Utc>,
}

struct Entry {
    summary: Option<ConnectorSummary>,
    checked_at: Instant,
    last_modified: DateTime<Utc>,
}

type Slot = Arc<futures_util::lock::Mutex<Option<Entry>>>;

#[derive(Default)]
pub(super) struct SelectedConnectorCache {
    slots: Mutex<HashMap<(u64, ConnectorId), Slot>>,
}

impl SelectedConnectorCache {
    fn slot(&self, version: u64, id: &ConnectorId) -> Option<Slot> {
        if id.as_str().len() > MAX_CACHED_ID_BYTES {
            return None;
        }
        let mut slots = self.slots.lock().unwrap_or_else(|error| error.into_inner());
        let key = (version, id.clone());
        if let Some(slot) = slots.get(&key) {
            return Some(Arc::clone(slot));
        }
        if slots.len() >= MAX_SELECTED_SLOTS {
            // Unknown IDs are also bounded. Never evict a loader or a caller
            // waiting on it. If every slot is busy, query this ID uncached.
            let idle = slots.iter().find(|(_, slot)| Arc::strong_count(slot) == 1)
                .map(|(key, _)| key.clone())?;
            slots.remove(&idle);
        }
        let slot = Slot::default();
        slots.insert(key, Arc::clone(&slot));
        Some(slot)
    }

    pub(super) fn clear(&self) {
        self.slots.lock().unwrap_or_else(|error| error.into_inner()).clear();
    }
}

pub(super) fn require_generation<R: ConnectorRegistry>(registry: &R, generation: u64) -> HostResult<()> {
    if registry.version() != generation {
        return Err(HostError::Unavailable(
            "connector inventory changed while reading discovery metadata; retry the read".into(),
        ));
    }
    Ok(())
}

impl DiscoveryCache {
    pub(super) async fn selected_summary<R: ConnectorRegistry>(
        &self,
        registry: &R,
        id: &ConnectorId,
    ) -> HostResult<SelectedSummary> {
        let missing = || HostError::ConnectorNotFound(id.to_string());
        let version = registry.version();
        {
            let cache = self.cache.read().await;
            if let Some(full) = cache.as_ref()
                && full.registry_version == version
                && full.cached_at.elapsed() < self.ttl
            {
                require_generation(registry, version)?;
                let index = full.by_id.get(id).ok_or_else(missing)?;
                return Ok(SelectedSummary {
                    summary: full.connectors[*index].clone(),
                    registry_version: version,
                    last_modified: full.last_modified,
                });
            }
        }

        // Different IDs never wait for one another or for a full listing.
        // The key includes the generation so a retired, stalled connector
        // cannot delay reads of its replacement.
        let slot = if self.ttl.is_zero() { None } else { self.selected.slot(version, id) };
        let mut guard = match &slot {
            Some(slot) => Some(slot.lock().await),
            None => None,
        };
        require_generation(registry, version)?;
        if let Some(entry) = guard.as_deref().and_then(Option::as_ref)
            && entry.checked_at.elapsed() < self.ttl
        {
            return Ok(SelectedSummary {
                summary: entry.summary.clone().ok_or_else(missing)?,
                registry_version: version,
                last_modified: entry.last_modified,
            });
        }
        let summary = registry.get(id).await;
        require_generation(registry, version)?;
        if summary.as_ref().is_some_and(|value| &value.id != id) {
            return Err(HostError::RegistryError(
                "registry returned a summary for a different connector".into(),
            ));
        }
        let last_modified = Utc::now();
        if let Some(entry) = &mut guard {
            **entry = Some(Entry {
                summary: summary.clone(),
                checked_at: Instant::now(),
                last_modified,
            });
        }
        Ok(SelectedSummary {
            summary: summary.ok_or_else(missing)?,
            registry_version: version,
            last_modified,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_slot_table_keeps_active_loaders_and_does_not_block_new_ids() {
        let cache = SelectedConnectorCache::default();
        let ids = (0..=MAX_SELECTED_SLOTS)
            .map(|index| ConnectorId::new(format!("selected-{index}"), "test", "v1").unwrap())
            .collect::<Vec<_>>();
        let mut active = ids[..MAX_SELECTED_SLOTS].iter()
            .map(|id| cache.slot(1, id).unwrap())
            .collect::<Vec<_>>();
        let extra = ids.last().unwrap();
        assert!(cache.slot(1, extra).is_none());
        assert!(Arc::ptr_eq(&active[0], &cache.slot(1, &ids[0]).unwrap()));
        active.pop();
        assert!(cache.slot(1, extra).is_some());
        assert_eq!(cache.slots.lock().unwrap().len(), MAX_SELECTED_SLOTS);
    }
}
