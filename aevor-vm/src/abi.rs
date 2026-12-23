//! The contract ABI (guide 10.30): selectors, argument encoding, and the
//! structured call payload with its lowering to bytecode.

use crate::instructions::Instruction;
use crate::{VmError, VmResult};
use aevor_core::primitives::Address;

/// First byte of a structured call. It is no opcode, so a payload is either a
/// structured call or bytecode, never both.
pub const CALL_MARKER: u8 = 0xFE;

/// An argument value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    U64(u64),
    U128(u128),
    Bool(bool),
    Address(Address),
    Bytes(Vec<u8>),
}

impl Value {
    /// Parse `text` as the ABI type `kind`. Addresses and bytes are hex.
    ///
    /// # Errors
    /// An unknown type, or text that is not a value of it.
    pub fn parse(kind: &str, text: &str) -> Result<Self, String> {
        let bad = || format!("'{text}' is not a {kind}");
        let bytes = || hex::decode(text.trim_start_matches("0x")).map_err(|_| bad());
        Ok(match kind {
            "u64" => Self::U64(text.parse().map_err(|_| bad())?),
            "u128" => Self::U128(text.parse().map_err(|_| bad())?),
            "bool" => Self::Bool(text.parse().map_err(|_| bad())?),
            "address" => Self::Address(Address(bytes()?.try_into().map_err(|_| bad())?)),
            "bytes" => Self::Bytes(bytes()?),
            _ => return Err(format!("unknown type '{kind}'; use u64, u128, bool, address or bytes")),
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::U64(v) => out.extend(v.to_be_bytes()),
            Self::U128(v) => out.extend(v.to_be_bytes()),
            Self::Bool(v) => out.extend(u64::from(*v).to_be_bytes()),
            Self::Address(a) => out.extend(a.0),
            Self::Bytes(b) => {
                out.extend((b.len() as u64).to_be_bytes());
                out.extend(b);
                out.resize(out.len() + b.len().next_multiple_of(8) - b.len(), 0);
            }
        }
    }
}

/// The selector of a canonical signature such as `transfer(address,u64)`: the
/// first 4 bytes of its BLAKE3 hash.
#[must_use]
pub fn selector(signature: &str) -> [u8; 4] {
    let [a, b, c, d, ..] = *blake3::hash(signature.as_bytes()).as_bytes();
    [a, b, c, d]
}

/// Parse one text argument per parameter of `signature`.
///
/// # Errors
/// A malformed signature, the wrong number of arguments, or a bad argument.
pub fn parse_arguments(signature: &str, args: &[String]) -> Result<Vec<Value>, String> {
    let kinds = signature
        .split_once('(')
        .filter(|(name, _)| !name.is_empty())
        .and_then(|(_, rest)| rest.strip_suffix(')'))
        .filter(|_| !signature.contains(char::is_whitespace))
        .ok_or("a signature looks like transfer(address,u64), without spaces")?;
    let kinds: Vec<&str> = if kinds.is_empty() { Vec::new() } else { kinds.split(',').collect() };
    if kinds.len() != args.len() {
        return Err(format!("{signature} takes {} arguments, {} given", kinds.len(), args.len()));
    }
    kinds.iter().zip(args).map(|(kind, text)| Value::parse(kind, text)).collect()
}

/// The transaction payload that calls `signature` on `target`.
#[must_use]
pub fn encode_call(target: &Address, signature: &str, args: &[Value]) -> Vec<u8> {
    let mut out = vec![CALL_MARKER];
    out.extend(selector(signature));
    out.extend(target.0);
    for arg in args {
        arg.write(&mut out);
    }
    out
}

/// The program a transaction payload stands for: bytecode as it is, or the
/// bytecode of a structured call. Every node lowers a call the same way.
///
/// # Errors
/// A payload that is neither.
pub fn program_of(payload: &[u8]) -> VmResult<Vec<Instruction>> {
    let Some(call) = payload.strip_prefix(&[CALL_MARKER]) else {
        return crate::bytecode::BytecodeCodec::decode(payload);
    };
    let malformed = || VmError::BytecodeVerificationFailed("malformed structured call".into());
    if call.len() < 36 || call.len() % 8 != 4 {
        return Err(malformed());
    }
    let (selector, rest) = call.split_at(4);
    let (target, args) = rest.split_at(32);
    let word = |bytes: &[u8]| bytes.iter().fold(0u64, |w, b| w << 8 | u64::from(*b));
    let mut program = vec![Instruction::Ld(word(selector))];
    program.extend(args.chunks(8).map(|w| Instruction::Ld(word(w))));
    program.push(Instruction::Ld(program.len() as u64));
    program.extend(target.chunks(8).map(|w| Instruction::Ld(word(w))));
    program.push(Instruction::CallWithArgs);
    Ok(program)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Instruction::{CallWithArgs, Ld};

    #[test]
    fn a_structured_call_lowers_to_the_documented_bytecode() {
        let target = Address([7; 32]);
        let args: Vec<String> = ["5", "true", "18446744073709551616", "0x0102030405060708ff"].map(String::from).into();
        let signature = "f(u64,bool,u128,bytes)";
        let values = parse_arguments(signature, &args).unwrap();
        let t = u64::from_be_bytes([7; 8]);
        let expected = vec![
            Ld(u64::from(u32::from_be_bytes(selector(signature)))),
            Ld(5),
            Ld(1),
            Ld(1),
            Ld(0),
            Ld(9),
            Ld(0x0102_0304_0506_0708),
            Ld(0xff00_0000_0000_0000),
            Ld(8),
            Ld(t),
            Ld(t),
            Ld(t),
            Ld(t),
            CallWithArgs,
        ];
        assert_eq!(program_of(&encode_call(&target, signature, &values)).unwrap(), expected);
    }

    #[test]
    fn malformed_calls_and_arguments_are_refused() {
        let good = encode_call(&Address([7; 32]), "f(u64)", &[Value::U64(1)]);
        assert!(program_of(&good).is_ok());
        assert!(program_of(&good[..good.len() - 1]).is_err());
        assert!(program_of(&good[..20]).is_err());
        for (signature, args) in [
            ("f(u64)", vec![]),
            ("f(u32)", vec!["1"]),
            ("f(u64)", vec!["-1"]),
            ("f(address)", vec!["01"]),
            ("f(u64, u64)", vec!["1", "2"]),
            ("f", vec![]),
        ] {
            let args: Vec<String> = args.into_iter().map(String::from).collect();
            assert!(parse_arguments(signature, &args).is_err(), "{signature}");
        }
        assert_eq!(parse_arguments("f()", &[]), Ok(vec![]));
    }

    #[test]
    fn plain_bytecode_is_left_as_it_is() {
        let program = vec![Ld(3), Instruction::Pop];
        assert_eq!(program_of(&crate::bytecode::BytecodeCodec::encode(&program)).unwrap(), program);
    }
}
