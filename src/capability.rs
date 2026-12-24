use std::{collections::BTreeMap, sync::Arc};

use anyhow::{bail, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    config::AppConfig,
    transaction::Transaction,
    types::{ImpactPreview, StepOutput},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityDescriptor {
    pub id: String,
    pub version: u32,
    pub description: String,
    pub permissions: Vec<String>,
    pub platforms: Vec<String>,
}

pub struct CapabilityContext<'a> {
    pub config: &'a AppConfig,
    pub transaction: &'a mut Transaction,
}

#[async_trait]
pub trait Capability: Send + Sync {
    fn descriptor(&self) -> CapabilityDescriptor;
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview>;
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput>;
    async fn verify(&self, _arguments: &Value, _output: &StepOutput) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CapabilityRegistry {
    capabilities: BTreeMap<String, Arc<dyn Capability>>,
}

impl CapabilityRegistry {
    pub fn register<C: Capability + 'static>(&mut self, capability: C) {
        self.try_register(capability)
            .expect("duplicate capability registration");
    }

    pub fn try_register<C: Capability + 'static>(&mut self, capability: C) -> Result<()> {
        let descriptor = capability.descriptor();
        if self.capabilities.contains_key(&descriptor.id) {
            bail!("duplicate capability registration: {}", descriptor.id);
        }
        self.capabilities
            .insert(descriptor.id, Arc::new(capability));
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Arc<dyn Capability>> {
        self.capabilities
            .get(id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("capability not registered: {id}"))
    }

    pub fn descriptors(&self) -> Vec<CapabilityDescriptor> {
        self.capabilities
            .values()
            .map(|capability| capability.descriptor())
            .collect()
    }

    /// Validates the registry contract before it is exposed to planning or CLI
    /// consumers. Built-in and future plugin descriptors must be versioned and
    /// use stable dotted identifiers.
    pub fn validate(&self) -> Result<()> {
        for descriptor in self.descriptors() {
            if descriptor.version == 0 {
                bail!("capability {} has an invalid version", descriptor.id);
            }
            let mut segments = descriptor.id.split('.');
            if descriptor.id.is_empty()
                || segments.any(|segment| {
                    segment.is_empty()
                        || !segment
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                })
            {
                bail!("capability {} has an invalid identifier", descriptor.id);
            }
        }
        Ok(())
    }

    pub fn require(&self, id: &str) -> Result<()> {
        if self.capabilities.contains_key(id) {
            Ok(())
        } else {
            bail!("unknown capability: {id}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CapabilityDescriptor, CapabilityRegistry};

    #[test]
    fn empty_registry_is_valid() {
        assert!(CapabilityRegistry::default().validate().is_ok());
    }

    #[test]
    fn built_in_registry_has_valid_descriptors() {
        assert!(crate::capabilities::builtin_registry().validate().is_ok());
    }

    #[test]
    fn descriptor_contract_rejects_zero_versions_and_bad_ids() {
        let mut registry = CapabilityRegistry::default();
        registry.capabilities.insert(
            "bad".into(),
            std::sync::Arc::new(TestCapability {
                descriptor: CapabilityDescriptor {
                    id: "bad id".into(),
                    version: 0,
                    description: String::new(),
                    permissions: vec![],
                    platforms: vec![],
                },
            }),
        );
        assert!(registry.validate().is_err());
    }

    #[test]
    fn duplicate_registration_fails_without_overwriting() {
        let mut registry = CapabilityRegistry::default();
        registry
            .try_register(TestCapability {
                descriptor: CapabilityDescriptor {
                    id: "example.read".into(),
                    version: 1,
                    description: String::new(),
                    permissions: vec![],
                    platforms: vec![],
                },
            })
            .unwrap();
        assert!(registry
            .try_register(TestCapability {
                descriptor: CapabilityDescriptor {
                    id: "example.read".into(),
                    version: 2,
                    description: String::new(),
                    permissions: vec![],
                    platforms: vec![],
                },
            })
            .is_err());
        assert_eq!(registry.descriptors()[0].version, 1);
    }

    struct TestCapability {
        descriptor: CapabilityDescriptor,
    }
    #[async_trait::async_trait]
    impl super::Capability for TestCapability {
        fn descriptor(&self) -> CapabilityDescriptor {
            self.descriptor.clone()
        }
        async fn preview(
            &self,
            _: &serde_json::Value,
        ) -> anyhow::Result<crate::types::ImpactPreview> {
            anyhow::bail!("test capability")
        }
        async fn execute(
            &self,
            _: &mut super::CapabilityContext<'_>,
            _: &serde_json::Value,
        ) -> anyhow::Result<crate::types::StepOutput> {
            anyhow::bail!("test capability")
        }
    }
}
