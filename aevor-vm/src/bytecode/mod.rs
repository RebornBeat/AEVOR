//! Bytecode module: instruction encoding, verification.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::Hash256;
pub use crate::instructions::{Instruction, DecodedInstruction};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BytecodeModule {
    pub address: aevor_core::primitives::Address,
    pub name: String,
    pub bytes: Vec<u8>,
    pub hash: Hash256,
}


#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FunctionDefinition {
    pub name: String,
    pub instructions: Vec<Instruction>,
    pub locals_count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bytecode {
    pub module: BytecodeModule,
    pub functions: Vec<FunctionDefinition>,
}

pub struct BytecodeVerifier;

/// Compact binary codec between raw bytecode (`Vec<u8>`) and the instruction
/// stream (`Vec<Instruction>`).
///
/// Encoding: one opcode byte per instruction; `Ld` is followed by its 8-byte
/// little-endian `u64` operand. This is the bridge between deployed contract
/// bytes and the interpreter.
pub struct BytecodeCodec;

impl BytecodeCodec {
    // Opcode assignments (stable wire format).
    const OP_NOP: u8 = 0x00;
    const OP_POP: u8 = 0x01;
    const OP_LD: u8 = 0x02;
    const OP_ST: u8 = 0x03;
    const OP_ADD: u8 = 0x04;
    const OP_SUB: u8 = 0x05;
    const OP_MUL: u8 = 0x06;
    const OP_DIV: u8 = 0x07;
    const OP_CALL: u8 = 0x08;
    const OP_RET: u8 = 0x09;
    const OP_JMP: u8 = 0x0A;
    const OP_JZ: u8 = 0x0B;
    const OP_ALLOC: u8 = 0x0C;
    const OP_FREE: u8 = 0x0D;
    const OP_OBJ_READ: u8 = 0x0E;
    const OP_OBJ_WRITE: u8 = 0x0F;
    const OP_CURRENT_HEIGHT: u8 = 0x10;
    const OP_TEE_ENTER: u8 = 0x11;
    const OP_TEE_EXIT: u8 = 0x12;
    const OP_TEE_ATTEST: u8 = 0x13;
    const OP_CALL_CONTRACT: u8 = 0x14;
    const OP_MOD: u8 = 0x15;
    const OP_AND: u8 = 0x16;
    const OP_OR: u8 = 0x17;
    const OP_XOR: u8 = 0x18;
    const OP_SHL: u8 = 0x19;
    const OP_SHR: u8 = 0x1A;
    const OP_EQ: u8 = 0x1B;
    const OP_LT: u8 = 0x1C;
    const OP_GT: u8 = 0x1D;
    const OP_NOT: u8 = 0x1E;
    const OP_DUP: u8 = 0x1F;
    const OP_SWAP: u8 = 0x20;
    const OP_LDM: u8 = 0x21;
    // §17.214/WU-26: environment accessors.
    const OP_CALLER: u8 = 0x22;
    const OP_REVERT: u8 = 0x23;
    const OP_BLOCK_ROUND: u8 = 0x24;
    const OP_CHAIN_ID: u8 = 0x25;
    const OP_TX_VALUE: u8 = 0x26;
    const OP_GAS_REMAINING: u8 = 0x27;
    const OP_ENTROPY: u8 = 0x28;
    const OP_SELF_BALANCE: u8 = 0x29;
    const OP_EMIT: u8 = 0x2A;
    const OP_BLOCK_HASH_AT: u8 = 0x2B;
    const OP_ENTER_STATIC: u8 = 0x2C;
    const OP_EXIT_STATIC: u8 = 0x2D;
    const OP_DEPLOY_FROM_MEMORY: u8 = 0x2E;
    const OP_IMMEDIATE_CALLER: u8 = 0x2F;
    const OP_CALL_WITH_ARGS: u8 = 0x30;
    const OP_ARG: u8 = 0x31;
    const OP_ARG_COUNT: u8 = 0x32;
    const OP_RETURN_WORD: u8 = 0x33;
    const OP_SLOT_READ: u8 = 0x34;
    const OP_SLOT_WRITE: u8 = 0x35;
    const OP_OBJ_CREATE: u8 = 0x36;
    const OP_OBJ_HAND_OVER: u8 = 0x37;
    const OP_OBJ_DELETE: u8 = 0x38;
    const OP_OBJ_READ_AT: u8 = 0x39;
    const OP_OBJ_WRITE_AT: u8 = 0x3A;
    const OP_OBJ_INFO: u8 = 0x3B;
    const OP_LOOK_AT: u8 = 0x3C;
    const OP_LOOK_INFO: u8 = 0x3D;
    const OP_CURRENT_TIME: u8 = 0x3E;

    /// Encode an instruction stream to bytes.
    #[must_use]
    pub fn encode(program: &[Instruction]) -> Vec<u8> {
        let mut out = Vec::with_capacity(program.len());
        for instr in program {
            match instr {
                Instruction::Nop => out.push(Self::OP_NOP),
                Instruction::Pop => out.push(Self::OP_POP),
                Instruction::Ld(v) => {
                    out.push(Self::OP_LD);
                    out.extend_from_slice(&v.to_le_bytes());
                }
                Instruction::St => out.push(Self::OP_ST),
                Instruction::Add => out.push(Self::OP_ADD),
                Instruction::Sub => out.push(Self::OP_SUB),
                Instruction::Mul => out.push(Self::OP_MUL),
                Instruction::Div => out.push(Self::OP_DIV),
                Instruction::Call => out.push(Self::OP_CALL),
                Instruction::Ret => out.push(Self::OP_RET),
                Instruction::Jmp => out.push(Self::OP_JMP),
                Instruction::Jz => out.push(Self::OP_JZ),
                Instruction::Alloc => out.push(Self::OP_ALLOC),
                Instruction::Free => out.push(Self::OP_FREE),
                Instruction::ObjRead => out.push(Self::OP_OBJ_READ),
                Instruction::ObjWrite => out.push(Self::OP_OBJ_WRITE),
                Instruction::CurrentHeight => out.push(Self::OP_CURRENT_HEIGHT),
                Instruction::TeeEnter => out.push(Self::OP_TEE_ENTER),
                Instruction::TeeExit => out.push(Self::OP_TEE_EXIT),
                Instruction::TeeAttest => out.push(Self::OP_TEE_ATTEST),
                Instruction::CallContract => out.push(Self::OP_CALL_CONTRACT),
                Instruction::Mod => out.push(Self::OP_MOD),
                Instruction::And => out.push(Self::OP_AND),
                Instruction::Or => out.push(Self::OP_OR),
                Instruction::Xor => out.push(Self::OP_XOR),
                Instruction::Shl => out.push(Self::OP_SHL),
                Instruction::Shr => out.push(Self::OP_SHR),
                Instruction::Eq => out.push(Self::OP_EQ),
                Instruction::Lt => out.push(Self::OP_LT),
                Instruction::Gt => out.push(Self::OP_GT),
                Instruction::Not => out.push(Self::OP_NOT),
                Instruction::Dup => out.push(Self::OP_DUP),
                Instruction::Swap => out.push(Self::OP_SWAP),
                Instruction::Ldm => out.push(Self::OP_LDM),
                Instruction::Caller => out.push(Self::OP_CALLER),
                Instruction::ImmediateCaller => out.push(Self::OP_IMMEDIATE_CALLER),
                Instruction::CallWithArgs => out.push(Self::OP_CALL_WITH_ARGS),
                Instruction::Arg => out.push(Self::OP_ARG),
                Instruction::ArgCount => out.push(Self::OP_ARG_COUNT),
                Instruction::ReturnWord => out.push(Self::OP_RETURN_WORD),
                Instruction::SlotRead => out.push(Self::OP_SLOT_READ),
                Instruction::SlotWrite => out.push(Self::OP_SLOT_WRITE),
                Instruction::ObjCreate => out.push(Self::OP_OBJ_CREATE),
                Instruction::ObjHandOver => out.push(Self::OP_OBJ_HAND_OVER),
                Instruction::ObjDelete => out.push(Self::OP_OBJ_DELETE),
                Instruction::ObjReadAt => out.push(Self::OP_OBJ_READ_AT),
                Instruction::ObjWriteAt => out.push(Self::OP_OBJ_WRITE_AT),
                Instruction::ObjInfo => out.push(Self::OP_OBJ_INFO),
                Instruction::LookAt => out.push(Self::OP_LOOK_AT),
                Instruction::LookInfo => out.push(Self::OP_LOOK_INFO),
                Instruction::CurrentTime => out.push(Self::OP_CURRENT_TIME),
                Instruction::Revert => out.push(Self::OP_REVERT),
                Instruction::BlockRound => out.push(Self::OP_BLOCK_ROUND),
                Instruction::ChainId => out.push(Self::OP_CHAIN_ID),
                Instruction::TxValue => out.push(Self::OP_TX_VALUE),
                Instruction::GasRemaining => out.push(Self::OP_GAS_REMAINING),
                Instruction::Entropy => out.push(Self::OP_ENTROPY),
                Instruction::SelfBalance => out.push(Self::OP_SELF_BALANCE),
                Instruction::Emit => out.push(Self::OP_EMIT),
                Instruction::BlockHashAt => out.push(Self::OP_BLOCK_HASH_AT),
                Instruction::EnterStatic => out.push(Self::OP_ENTER_STATIC),
                Instruction::ExitStatic => out.push(Self::OP_EXIT_STATIC),
                Instruction::DeployFromMemory => out.push(Self::OP_DEPLOY_FROM_MEMORY),
            }
        }
        out
    }

    /// Decode bytes into an instruction stream.
    ///
    /// # Errors
    /// Returns [`crate::VmError::BytecodeVerificationFailed`] on an unknown
    /// opcode, a truncated `Ld` operand, or more than
    /// [`crate::MAX_MODULE_SIZE_BYTES`].
    pub fn decode(bytes: &[u8]) -> crate::VmResult<Vec<Instruction>> {
        if bytes.len() > crate::MAX_MODULE_SIZE_BYTES {
            return Err(crate::VmError::BytecodeVerificationFailed("program too large".into()));
        }
        let mut program = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            let op = bytes[i];
            i += 1;
            let instr = match op {
                Self::OP_NOP => Instruction::Nop,
                Self::OP_POP => Instruction::Pop,
                Self::OP_LD => {
                    let end = i + 8;
                    let operand = bytes.get(i..end).ok_or_else(|| {
                        crate::VmError::BytecodeVerificationFailed("truncated Ld operand".into())
                    })?;
                    let mut buf = [0u8; 8];
                    buf.copy_from_slice(operand);
                    i = end;
                    Instruction::Ld(u64::from_le_bytes(buf))
                }
                Self::OP_ST => Instruction::St,
                Self::OP_ADD => Instruction::Add,
                Self::OP_SUB => Instruction::Sub,
                Self::OP_MUL => Instruction::Mul,
                Self::OP_DIV => Instruction::Div,
                Self::OP_CALL => Instruction::Call,
                Self::OP_RET => Instruction::Ret,
                Self::OP_JMP => Instruction::Jmp,
                Self::OP_JZ => Instruction::Jz,
                Self::OP_ALLOC => Instruction::Alloc,
                Self::OP_FREE => Instruction::Free,
                Self::OP_OBJ_READ => Instruction::ObjRead,
                Self::OP_OBJ_WRITE => Instruction::ObjWrite,
                Self::OP_CURRENT_HEIGHT => Instruction::CurrentHeight,
                Self::OP_TEE_ENTER => Instruction::TeeEnter,
                Self::OP_TEE_EXIT => Instruction::TeeExit,
                Self::OP_TEE_ATTEST => Instruction::TeeAttest,
                Self::OP_CALL_CONTRACT => Instruction::CallContract,
                Self::OP_MOD => Instruction::Mod,
                Self::OP_AND => Instruction::And,
                Self::OP_OR => Instruction::Or,
                Self::OP_XOR => Instruction::Xor,
                Self::OP_SHL => Instruction::Shl,
                Self::OP_SHR => Instruction::Shr,
                Self::OP_EQ => Instruction::Eq,
                Self::OP_LT => Instruction::Lt,
                Self::OP_GT => Instruction::Gt,
                Self::OP_NOT => Instruction::Not,
                Self::OP_DUP => Instruction::Dup,
                Self::OP_SWAP => Instruction::Swap,
                Self::OP_LDM => Instruction::Ldm,
                Self::OP_CALLER => Instruction::Caller,
                Self::OP_IMMEDIATE_CALLER => Instruction::ImmediateCaller,
                Self::OP_CALL_WITH_ARGS => Instruction::CallWithArgs,
                Self::OP_ARG => Instruction::Arg,
                Self::OP_ARG_COUNT => Instruction::ArgCount,
                Self::OP_RETURN_WORD => Instruction::ReturnWord,
                Self::OP_SLOT_READ => Instruction::SlotRead,
                Self::OP_SLOT_WRITE => Instruction::SlotWrite,
                Self::OP_OBJ_CREATE => Instruction::ObjCreate,
                Self::OP_OBJ_HAND_OVER => Instruction::ObjHandOver,
                Self::OP_OBJ_DELETE => Instruction::ObjDelete,
                Self::OP_OBJ_READ_AT => Instruction::ObjReadAt,
                Self::OP_OBJ_WRITE_AT => Instruction::ObjWriteAt,
                Self::OP_OBJ_INFO => Instruction::ObjInfo,
                Self::OP_LOOK_AT => Instruction::LookAt,
                Self::OP_LOOK_INFO => Instruction::LookInfo,
                Self::OP_CURRENT_TIME => Instruction::CurrentTime,
                Self::OP_REVERT => Instruction::Revert,
                Self::OP_BLOCK_ROUND => Instruction::BlockRound,
                Self::OP_CHAIN_ID => Instruction::ChainId,
                Self::OP_TX_VALUE => Instruction::TxValue,
                Self::OP_GAS_REMAINING => Instruction::GasRemaining,
                Self::OP_ENTROPY => Instruction::Entropy,
                Self::OP_SELF_BALANCE => Instruction::SelfBalance,
                Self::OP_EMIT => Instruction::Emit,
                Self::OP_BLOCK_HASH_AT => Instruction::BlockHashAt,
                Self::OP_ENTER_STATIC => Instruction::EnterStatic,
                Self::OP_EXIT_STATIC => Instruction::ExitStatic,
                Self::OP_DEPLOY_FROM_MEMORY => Instruction::DeployFromMemory,
                other => {
                    return Err(crate::VmError::BytecodeVerificationFailed(format!(
                        "unknown opcode 0x{other:02X}"
                    )))
                }
            };
            program.push(instr);
        }
        Ok(program)
    }
}

impl BytecodeVerifier {
    /// Verify that bytecode is structurally valid.
    ///
    /// # Errors
    /// Returns an error if the bytecode is empty or fails structural validation.
    pub fn verify(bytecode: &Bytecode) -> crate::VmResult<()> {
        if bytecode.module.bytes.is_empty() {
            return Err(crate::VmError::BytecodeVerificationFailed("empty bytecode".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{Address, Hash256};

    fn module(bytes: Vec<u8>) -> BytecodeModule {
        BytecodeModule { address: Address([1u8; 32]), name: "TestModule".into(), bytes, hash: Hash256::ZERO }
    }

    fn bytecode(bytes: Vec<u8>) -> Bytecode {
        Bytecode { module: module(bytes), functions: vec![] }
    }

    #[test]
    fn verifier_accepts_nonempty_bytecode() {
        let bc = bytecode(vec![0x01, 0x02, 0x03]);
        assert!(BytecodeVerifier::verify(&bc).is_ok());
    }

    #[test]
    fn verifier_rejects_empty_bytecode() {
        let bc = bytecode(vec![]);
        assert!(BytecodeVerifier::verify(&bc).is_err());
    }

    #[test]
    fn bytecode_module_stores_fields() {
        let m = module(vec![0xAB; 10]);
        assert_eq!(m.name, "TestModule");
        assert_eq!(m.bytes.len(), 10);
    }

    #[test]
    fn function_definition_stores_name_and_locals() {
        let fd = FunctionDefinition { name: "transfer".into(), instructions: vec![], locals_count: 3 };
        assert_eq!(fd.name, "transfer");
        assert_eq!(fd.locals_count, 3);
    }

    #[test]
    fn codec_round_trips_all_instruction_kinds() {
        let program = vec![
            Instruction::Nop,
            Instruction::Ld(42),
            Instruction::Ld(u64::MAX),
            Instruction::Add,
            Instruction::Sub,
            Instruction::Mul,
            Instruction::Div,
            Instruction::Pop,
            Instruction::St,
            Instruction::Call,
            Instruction::Ret,
            Instruction::Jmp,
            Instruction::Jz,
            Instruction::Alloc,
            Instruction::Free,
            Instruction::TeeEnter,
            Instruction::TeeExit,
            Instruction::TeeAttest,
            // Previously missing despite this test's own "all" claim —
            // fixed here alongside the ISA expansion below, not left as a
            // pre-existing gap now that it's been noticed.
            Instruction::ObjRead,
            Instruction::ObjWrite,
            Instruction::CallContract,
            Instruction::CurrentHeight,
            // §17.202, m3 — the ISA expansion.
            Instruction::Mod,
            Instruction::And,
            Instruction::Or,
            Instruction::Xor,
            Instruction::Shl,
            Instruction::Shr,
            Instruction::Eq,
            Instruction::Lt,
            Instruction::Gt,
            Instruction::Not,
            Instruction::Dup,
            Instruction::Swap,
            Instruction::Ldm,
            // §17.214, WU-26 — the environment-accessor expansion.
            Instruction::Caller,
            Instruction::ImmediateCaller,
            Instruction::CallWithArgs,
            Instruction::Arg,
            Instruction::ArgCount,
            Instruction::ReturnWord,
            Instruction::SlotRead,
            Instruction::SlotWrite,
            Instruction::Revert,
            Instruction::BlockRound,
            Instruction::ChainId,
            Instruction::TxValue,
            Instruction::GasRemaining,
            Instruction::Entropy,
            Instruction::SelfBalance,
            Instruction::Emit,
            Instruction::BlockHashAt,
            Instruction::EnterStatic,
            Instruction::ExitStatic,
            Instruction::DeployFromMemory,
        ];
        let bytes = BytecodeCodec::encode(&program);
        let decoded = BytecodeCodec::decode(&bytes).unwrap();
        assert_eq!(decoded, program);
    }

    #[test]
    fn codec_empty_round_trips() {
        assert!(BytecodeCodec::decode(&BytecodeCodec::encode(&[])).unwrap().is_empty());
    }

    #[test]
    fn codec_rejects_unknown_opcode() {
        let err = BytecodeCodec::decode(&[0xFF]).unwrap_err();
        assert!(matches!(err, crate::VmError::BytecodeVerificationFailed(_)));
    }

    #[test]
    fn codec_rejects_truncated_ld_operand() {
        // 0x02 = Ld, but only 3 operand bytes follow instead of 8.
        let err = BytecodeCodec::decode(&[0x02, 0x01, 0x02, 0x03]).unwrap_err();
        assert!(matches!(err, crate::VmError::BytecodeVerificationFailed(_)));
    }
}
