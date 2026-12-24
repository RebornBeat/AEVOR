//! A contract whose objects are tickets: it issues them, their owners may give
//! them away, and it marks one as used when its owner redeems it. Nobody else
//! can change a ticket, not even the person holding it.
//!
//! `cargo run -p aevor-ir --example ticket_contract -- ticket.bin`, then `aevor
//! contract deploy ticket.bin`. See guide 3.06.

use aevor_core::privacy::PrivacyLevel;
use aevor_ir::{IrBinOp, IrFunction, IrModule, IrNode, IrObjectId};

fn word(value: u64) -> Box<IrNode> {
    Box::new(IrNode::IntLiteral(value))
}

fn local(slot: u32) -> Box<IrNode> {
    Box::new(IrNode::LocalGet(slot))
}

/// Four words given as arguments, in the first four local slots.
fn argument() -> IrObjectId {
    IrObjectId { words: [local(0), local(1), local(2), local(3)] }
}

fn ticket_contract() -> IrModule {
    let function = |signature: &str, local_count, return_count, body| IrFunction {
        name: signature.split('(').next().unwrap_or_default().into(),
        signature: Some(signature.into()),
        local_count,
        param_count: 4,
        return_count,
        required_privacy: PrivacyLevel::Public,
        body,
    };
    let discard = |node| IrNode::Discard(Box::new(node));
    // issue(owner): a new ticket of kind 1. Its only word says whether it was used.
    let issue = function(
        "issue(address)",
        5,
        4,
        vec![
            discard(IrNode::LocalSet(4, word(0))),
            IrNode::Return(Some(Box::new(IrNode::ObjectCreate {
                owner: argument(),
                kind: word(1),
                flags: word(0),
                start_index: word(4),
                bytes: word(8),
            }))),
        ],
    );
    // redeem(ticket): once, and only for a transaction signed by its owner. The
    // network checks the owner when the contract changes the ticket.
    let used = IrNode::ObjectReadAt { id: argument(), index: word(0) };
    let redeem = function(
        "redeem(address)",
        4,
        1,
        vec![
            discard(IrNode::If {
                cond: Box::new(IrNode::BinOp(IrBinOp::Eq, Box::new(used), word(1))),
                then_branch: vec![IrNode::Revert(word(1))],
                else_branch: vec![],
            }),
            discard(IrNode::ObjectWriteAt { id: argument(), index: word(0), value: word(1) }),
            IrNode::Return(Some(word(1))),
        ],
    );
    IrModule { name: "ticket".into(), functions: vec![issue, redeem] }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).unwrap_or_else(|| "ticket.bin".into());
    let code = aevor_ir::lower::lower_module(&ticket_contract())?;
    std::fs::write(&path, aevor_vm::bytecode::BytecodeCodec::encode(&code))?;
    println!("wrote {path}");
    Ok(())
}
