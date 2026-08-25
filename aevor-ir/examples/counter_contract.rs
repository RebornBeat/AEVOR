//! A real, minimal reference contract — a counter with a single
//! `increment` function — built directly through `aevor-ir` rather than
//! through any frontend, since none exist yet. This is the first
//! concrete proof that the whole pipeline (write IR → verify → lower →
//! deploy → invoke against a real running node) genuinely works before
//! any frontend compiler is built on top of it.
//!
//! Run with `cargo run -p aevor-ir --example counter_contract -- <output-path>`
//! to write the lowered bytecode to a file, ready for `aevor contract
//! deploy`.

use aevor_core::primitives::Hash256;
use aevor_ir::{IrBinOp, IrFunction, IrModule, IrNode, IrObjectId};

/// The counter's fixed, known object id — four 64-bit words, matching
/// exactly how `ObjRead`/`ObjWrite`/`CallContract` already encode a
/// 256-bit id as four stack words.
fn counter_object_id() -> IrObjectId {
    IrObjectId {
        words: [
            Box::new(IrNode::IntLiteral(0)),
            Box::new(IrNode::IntLiteral(0)),
            Box::new(IrNode::IntLiteral(0)),
            Box::new(IrNode::IntLiteral(42)),
        ],
    }
}

fn build_counter_module() -> IrModule {
    let increment = IrFunction {
        name: "increment".into(),
        local_count: 1,
        param_count: 0,
        required_privacy: aevor_core::privacy::PrivacyLevel::Public,
        body: vec![
            // local[0] = ObjectRead(counter_id) + 1
            IrNode::Discard(Box::new(IrNode::LocalSet(
                0,
                Box::new(IrNode::BinOp(
                    IrBinOp::Add,
                    Box::new(IrNode::ObjectRead(counter_object_id())),
                    Box::new(IrNode::IntLiteral(1)),
                )),
            ))),
            // ObjectWrite(counter_id, local[0])
            IrNode::Discard(Box::new(IrNode::ObjectWrite {
                id: counter_object_id(),
                value: Box::new(IrNode::LocalGet(0)),
            })),
            // return local[0]
            IrNode::Return(Some(Box::new(IrNode::LocalGet(0)))),
        ],
    };
    IrModule { name: "counter".into(), functions: vec![increment] }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let output_path = args.get(1).cloned().unwrap_or_else(|| "counter.bin".to_string());

    let module = build_counter_module();

    if let Err(e) = aevor_ir::verify::verify_module(&module) {
        eprintln!("counter module failed verification: {e}");
        std::process::exit(1);
    }

    let bytecode = aevor_ir::lower::lower_module(&module);
    eprintln!("Lowered {} instructions:", bytecode.len());
    for (i, instr) in bytecode.iter().enumerate() {
        eprintln!("  {i}: {instr:?}");
    }

    let encoded = aevor_vm::bytecode::BytecodeCodec::encode(&bytecode);
    std::fs::write(&output_path, &encoded).unwrap_or_else(|e| {
        eprintln!("failed to write {output_path}: {e}");
        std::process::exit(1);
    });
    eprintln!("Wrote {} bytes to {output_path}", encoded.len());

    // Also print the object id in the hex format the CLI's status/object
    // query commands expect, so it's easy to check the counter's value
    // after invoking.
    let id_bytes: [u8; 32] = {
        let mut b = [0u8; 32];
        b[24..32].copy_from_slice(&42u64.to_be_bytes());
        b
    };
    eprintln!("Counter object id (hex): {}", hex::encode(Hash256(id_bytes).0));
}
