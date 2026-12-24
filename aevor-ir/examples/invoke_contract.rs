//! Build real, minimal invoke bytecode that calls a deployed contract at
//! a given address and discards the result — for exercising `aevor
//! contract invoke` against a real deployed contract from the command
//! line, without hand-computing hex-to-u64-word splits by hand.
//!
//! Run with `cargo run -p aevor-ir --example invoke_contract -- <address-hex> <output-path>`.

use aevor_ir::{IrFunction, IrModule, IrNode, IrObjectId};

fn address_to_object_id(address_hex: &str) -> IrObjectId {
    let bytes = hex::decode(address_hex).expect("address must be valid hex");
    assert_eq!(bytes.len(), 32, "address must be exactly 32 bytes (64 hex chars)");
    let words: [u64; 4] = [
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
    ];
    IrObjectId {
        words: [
            Box::new(IrNode::IntLiteral(words[0])),
            Box::new(IrNode::IntLiteral(words[1])),
            Box::new(IrNode::IntLiteral(words[2])),
            Box::new(IrNode::IntLiteral(words[3])),
        ],
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let address_hex = args.get(1).expect("usage: invoke_contract <address-hex> <output-path>");
    let output_path = args.get(2).cloned().unwrap_or_else(|| "invoke.bin".to_string());

    let caller = IrFunction {
        name: "call_counter".into(),
        local_count: 0,
        param_count: 0,
        return_count: 1,
        signature: None,
        required_privacy: aevor_core::privacy::PrivacyLevel::Public,
        body: vec![IrNode::Return(Some(Box::new(IrNode::CallContract(address_to_object_id(address_hex)))))],
    };
    let module = IrModule { name: "caller".into(), functions: vec![caller] };

    if let Err(e) = aevor_ir::verify::verify_module(&module) {
        eprintln!("caller module failed verification: {e}");
        std::process::exit(1);
    }

    let bytecode = aevor_ir::lower::lower_module(&module).expect("a valid module");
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
}
