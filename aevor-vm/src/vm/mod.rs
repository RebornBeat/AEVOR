//! AevorVM: the Double DAG virtual machine core.
//!
//! `AevorVm`, `ContractRegistry`, `VmCapabilities`, and `ExecutionSession`
//! were removed here (WU-10 `c4`, §17.183): confirmed genuinely orphaned —
//! zero callers anywhere outside this module or its own tests — and
//! superseded by Subject 6 / WU-23's real, working, tested mechanism:
//! contract code as a gated object at a domain-separated id
//! (`aevor_vm::cross_contract::contract_code_object_id`), reusing the
//! interpreter's existing `GatedObjectStore` rather than a separate
//! registry. `VmConfig` and `VmState` remain — confirmed genuinely used
//! elsewhere (`aevor_execution::composed::ComposedExecutor`,
//! `aevor_vm::interpreter::Interpreter`).

use serde::{Deserialize, Serialize};
use aevor_core::primitives::GasAmount;
use aevor_core::consensus::SecurityLevel;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmConfig {
    pub max_call_depth: u32,
    pub max_memory_bytes: usize,
    pub enable_jit: bool,
    pub enable_tee: bool,
    pub default_security_level: SecurityLevel,
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            max_call_depth: 64,
            max_memory_bytes: 64 * 1024 * 1024,
            enable_jit: true,
            enable_tee: true,
            default_security_level: SecurityLevel::Basic,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct VmState {
    pub gas_used: GasAmount,
    pub call_depth: u32,
    pub tee_active: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_config_default_values() {
        let cfg = VmConfig::default();
        assert_eq!(cfg.max_call_depth, 64);
        assert!(cfg.enable_jit);
        assert!(cfg.enable_tee);
        assert!(cfg.max_memory_bytes > 0);
    }
}
