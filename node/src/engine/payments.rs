//! Payments of a lane, side by side.
//!
//! In the Micro-DAG (`29` §1.3a) two transactions depend on each other if one changes what the
//! other goes by. A payment goes by its sender's account and nothing else: what it pays is only
//! added to the receiver's once the whole lane is done. So the payments of one
//! sender run one after the other, and those of different senders side by side.
//!
//! Only for senders who do nothing but pay in this lane. Whoever also runs a program or stakes
//! goes the way of all other transactions, with all that they sent.

use aevor_core::primitives::{Address, Amount, Hash256};
use aevor_core::transaction::{SignedTransaction, TransactionType};
use rayon::prelude::*;

use super::NodeEngine;

/// From this many on it is worth the while.
const FROM: usize = 64;

/// What the payments of a lane did, in the order in which they were given.
#[derive(Debug, Default)]
pub(super) struct Paid {
    /// Those that were let in, and whether they were carried out.
    pub run: Vec<(Hash256, Address, bool)>,
    pub credits: Vec<(Address, u128)>,
    /// The last version used by each sender, before and after.
    pub nonces: Vec<super::Used>,
    pub gas: u64,
    pub fees: u128,
    pub insufficient_funds: usize,
}

/// The same for one sender.
struct Sender {
    account: Address,
    left: Amount,
    /// The version used last, before and after.
    before: u64,
    last: u64,
    run: Vec<(usize, Hash256, Option<(Address, u128)>)>,
    refused: Vec<(Hash256, &'static str)>,
    not_yet: Vec<Hash256>,
    gas: u64,
    fees: u128,
    insufficient_funds: usize,
}

impl NodeEngine {
    /// Carry out the payments among `txs` whose senders only pay. The others are returned, in
    /// their order.
    pub(super) fn pay_side_by_side(&mut self, txs: Vec<SignedTransaction>) -> (Vec<SignedTransaction>, Paid) {
        if txs.len() < FROM {
            return (txs, Paid::default());
        }
        let is_payment = |tx: &SignedTransaction| tx.transaction.tx_type == TransactionType::Transfer;
        let others: std::collections::HashSet<Address> = txs.iter().filter(|tx| !is_payment(tx)).map(SignedTransaction::sender).collect();
        let (mut payments, rest): (Vec<_>, Vec<_>) = txs.into_iter().enumerate().partition(|(_, tx)| !others.contains(&tx.sender()));
        let rest = rest.into_iter().map(|(_, tx)| tx).collect();
        // By sender, and each sender's in the order they came.
        payments.par_sort_unstable_by_key(|(at, tx)| (tx.sender().0, *at));
        let by_sender: Vec<&[(usize, SignedTransaction)]> = payments.chunk_by(|(_, a), (_, b)| a.sender() == b.sender()).collect();
        let engine = &*self;
        let senders: Vec<Sender> = by_sender.into_par_iter().with_min_len(16).map(|own| engine.pay_for_one(own)).collect();

        let mut paid = Paid::default();
        let mut run = Vec::with_capacity(payments.len());
        for sender in senders {
            for (hash, reason) in sender.refused {
                self.dropped.note(hash, reason);
            }
            self.not_yet.extend(sender.not_yet);
            paid.insufficient_funds += sender.insufficient_funds;
            if sender.last == sender.before {
                continue;
            }
            paid.nonces.push((sender.account, sender.before, sender.last));
            self.ledger.tx_nonces.insert(sender.account, sender.last);
            if self.balance_of(sender.account) != sender.left {
                self.ledger.balances.insert(sender.account, sender.left);
            }
            paid.gas = paid.gas.saturating_add(sender.gas);
            paid.fees = paid.fees.saturating_add(sender.fees);
            run.extend(sender.run.into_iter().map(|(at, hash, credit)| (at, hash, sender.account, credit)));
        }
        run.par_sort_unstable_by_key(|(at, ..)| *at);
        for (_, hash, account, credit) in run {
            paid.run.push((hash, account, credit.is_some()));
            paid.credits.extend(credit);
        }
        (rest, paid)
    }

    /// All payments of one sender, exactly as [`Self::admit`], [`Self::apply_transfer_transactions`]
    /// and [`Self::settle_and_advance`] would do them: first the most that each can cost is set
    /// aside, then they pay, then what was not needed comes back.
    fn pay_for_one(&self, own: &[(usize, SignedTransaction)]) -> Sender {
        let account = own.first().map_or(Address::ZERO, |(_, tx)| tx.sender());
        let mut left = self.balance_of(account);
        let (before, lies) = (self.ledger.version(&account), self.lane_of(&account));
        let mut sender = Sender {
            account,
            left,
            before,
            last: before,
            run: Vec::with_capacity(own.len()),
            refused: Vec::new(),
            not_yet: Vec::new(),
            gas: 0,
            fees: 0,
            insufficient_funds: 0,
        };
        let (mut let_in, mut set_aside) = (Vec::with_capacity(own.len()), Amount::ZERO);
        for (at, tx) in own {
            match self.out_of_turn(tx, sender.last, lies) {
                None => {}
                Some(super::Turned::NotYet) => {
                    sender.not_yet.push(tx.hash());
                    continue;
                }
                Some(super::Turned::Away(reason)) => {
                    sender.refused.push((tx.hash(), reason));
                    continue;
                }
            }
            if let Some(reason) = self.refusal(tx) {
                sender.refused.push((tx.hash(), reason));
                continue;
            }
            let cost = self.most_it_can_cost(tx);
            let Some(rest) = left.checked_sub(cost) else {
                sender.insufficient_funds += 1;
                sender.refused.push((tx.hash(), "its sender no longer has the money for its gas"));
                continue;
            };
            (left, set_aside) = (rest, set_aside.saturating_add(cost));
            sender.last = tx.transaction.nonce.0;
            let_in.push((*at, tx));
        }
        for (at, tx) in &let_in {
            let amount = tx.transaction.value;
            let receiver = <[u8; 32]>::try_from(tx.transaction.payload.as_slice()).ok().filter(|_| amount > Amount::ZERO);
            let credit = receiver.and_then(|receiver| {
                left = left.checked_sub(amount)?;
                Some((Address::from_bytes(receiver), amount.0))
            });
            sender.run.push((*at, tx.hash(), credit));
        }
        left = left.saturating_add(set_aside);
        for (_, tx) in &let_in {
            let gas = tx.basic_gas();
            let fee = u128::from(gas).saturating_mul(u128::from(self.price_for(tx)));
            left = left.saturating_sub(Amount::from_nano(fee));
            sender.gas = sender.gas.saturating_add(gas);
            sender.fees = sender.fees.saturating_add(fee);
        }
        sender.left = left;
        sender
    }
}
