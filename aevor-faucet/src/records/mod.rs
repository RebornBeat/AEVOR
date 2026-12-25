//! What the faucet has given out: kept in a file, one line per grant, and shown at
//! `GET /history`. Each line names its transaction, so anyone can check it on the chain.

use std::collections::{HashMap, VecDeque};
use std::io::Write;

use aevor_core::primitives::{Address, Amount, Hash256};
use serde::{Deserialize, Serialize};

use crate::{FaucetError, FaucetResult};

/// Newest grants held in memory for listing; the file holds all.
const LISTED: usize = 10_000;
/// Most grants in one answer.
pub const MAX_PER_QUERY: usize = 100;

/// One grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributionRecord {
    pub tx_hash: Hash256,
    pub recipient: Address,
    pub amount: Amount,
    /// Seconds since 1970, by the faucet's clock.
    pub at_unix: u64,
}

/// A [`DistributionRecord`] as written and shown.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordLine {
    pub tx_hash: String,
    pub recipient: String,
    pub amount_nano: u64,
    pub at_unix: u64,
}

impl From<&DistributionRecord> for RecordLine {
    fn from(record: &DistributionRecord) -> Self {
        Self {
            tx_hash: hex::encode(record.tx_hash.0),
            recipient: hex::encode(record.recipient.0),
            amount_nano: u64::try_from(record.amount.as_nano()).unwrap_or(u64::MAX),
            at_unix: record.at_unix,
        }
    }
}

impl RecordLine {
    fn read(&self) -> Option<DistributionRecord> {
        let bytes = |text: &str| <[u8; 32]>::try_from(hex::decode(text).ok()?).ok();
        Some(DistributionRecord {
            tx_hash: Hash256(bytes(&self.tx_hash)?),
            recipient: Address(bytes(&self.recipient)?),
            amount: Amount::from_nano(u128::from(self.amount_nano)),
            at_unix: self.at_unix,
        })
    }
}

/// All an address has received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressRecord {
    pub address: Address,
    pub total_received: Amount,
    pub request_count: u64,
    pub last_request: u64,
}

/// Which grants to list, newest first.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecordQuery { pub address: Option<Address>, pub limit: usize }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecordVerification { pub record_hash: Hash256, pub valid: bool }

/// Every grant so far.
#[derive(Debug, Default)]
pub struct DistributionHistory {
    file: Option<std::fs::File>,
    newest: VecDeque<DistributionRecord>,
    addresses: HashMap<Address, AddressRecord>,
    pub total_distributed: Amount,
}

impl DistributionHistory {
    /// Continue the history in `path`, or begin one. A last line that a crash cut off is
    /// dropped.
    ///
    /// # Errors
    /// The file cannot be read or written, or is damaged elsewhere.
    pub fn open(path: &std::path::Path) -> FaucetResult<Self> {
        let fail = |e: String| FaucetError::Configuration { reason: format!("history '{}': {e}", path.display()) };
        let io = |e: std::io::Error| fail(e.to_string());
        let text = match std::fs::read(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(io(e)),
        };
        let whole = text.iter().rposition(|byte| *byte == b'\n').map_or(0, |at| at + 1);
        let mut history = Self::default();
        for (n, line) in text[..whole].split(|byte| *byte == b'\n').enumerate().filter(|(_, line)| !line.is_empty()) {
            let record = serde_json::from_slice::<RecordLine>(line).ok().and_then(|line| line.read());
            history.count(record.ok_or_else(|| fail(format!("line {} is damaged", n + 1)))?);
        }
        let file = std::fs::OpenOptions::new().create(true).append(true).open(path).map_err(io)?;
        file.set_len(whole as u64).map_err(io)?;
        history.file = Some(file);
        Ok(history)
    }

    fn count(&mut self, record: DistributionRecord) {
        self.total_distributed = self.total_distributed.saturating_add(record.amount);
        let of = self.addresses.entry(record.recipient).or_insert(AddressRecord {
            address: record.recipient,
            total_received: Amount::ZERO,
            request_count: 0,
            last_request: 0,
        });
        of.total_received = of.total_received.saturating_add(record.amount);
        of.request_count += 1;
        of.last_request = record.at_unix;
        self.newest.push_front(record);
        self.newest.truncate(LISTED);
    }

    /// Add a grant that was sent.
    ///
    /// # Errors
    /// It cannot be written; it still counts until the faucet stops.
    pub fn add(&mut self, record: DistributionRecord) -> FaucetResult<()> {
        let mut line = serde_json::to_vec(&RecordLine::from(&record)).unwrap_or_default();
        line.push(b'\n');
        self.count(record);
        let Some(file) = &mut self.file else { return Ok(()) };
        file.write_all(&line)
            .and_then(|()| file.sync_data())
            .map_err(|e| FaucetError::Configuration { reason: format!("cannot write the history: {e}") })
    }

    /// The newest grants that fit `query`, at most [`MAX_PER_QUERY`].
    pub fn find(&self, query: &RecordQuery) -> Vec<&DistributionRecord> {
        let fits = |record: &&DistributionRecord| query.address.is_none_or(|address| record.recipient == address);
        self.newest.iter().filter(fits).take(query.limit.min(MAX_PER_QUERY)).collect()
    }

    /// What `address` has received in all.
    pub fn of(&self, address: &Address) -> Option<&AddressRecord> {
        self.addresses.get(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(to: u8, nano: u128, at_unix: u64) -> DistributionRecord {
        let at = u8::try_from(at_unix % 256).unwrap();
        DistributionRecord { tx_hash: Hash256([at; 32]), recipient: Address([to; 32]), amount: Amount::from_nano(nano), at_unix }
    }

    #[test]
    fn the_history_outlives_a_restart_and_a_line_cut_off() {
        let path = std::env::temp_dir().join(format!("aevor-faucet-{}.history.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut history = DistributionHistory::open(&path).unwrap();
        for record in [grant(1, 5, 10), grant(2, 7, 20), grant(1, 9, 30)] {
            history.add(record).unwrap();
        }
        drop(history);
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"{\"tx_hash\":\"0").unwrap();

        let mut history = DistributionHistory::open(&path).unwrap();
        history.add(grant(3, 1, 40)).unwrap();
        let history = DistributionHistory::open(&path).unwrap();
        assert_eq!(history.total_distributed.as_nano(), 22);
        let list = |address: Option<u8>, limit| {
            let query = RecordQuery { address: address.map(|n| Address([n; 32])), limit };
            history.find(&query).iter().map(|r| r.at_unix).collect::<Vec<_>>()
        };
        assert_eq!((list(None, 2), list(Some(1), 9), list(Some(9), 9)), (vec![40, 30], vec![30, 10], vec![]));
        let of = history.of(&Address([1; 32])).unwrap();
        assert_eq!((of.total_received.as_nano(), of.request_count, of.last_request), (14, 2, 30));

        std::fs::write(&path, "nonsense\n").unwrap();
        assert!(DistributionHistory::open(&path).is_err(), "damage is not passed over");
    }

    #[test]
    fn an_answer_is_limited() {
        let mut history = DistributionHistory::default();
        (0..250).for_each(|n| history.add(grant(1, 1, n)).unwrap());
        assert_eq!(history.find(&RecordQuery { address: None, limit: usize::MAX }).len(), MAX_PER_QUERY);
    }
}
