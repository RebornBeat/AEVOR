//! Transaction submission and querying against a node.
//!
//! The transaction type here is the single canonical
//! [`aevor_core::transaction::SignedTransaction`] — agility-aware (any wallet
//! scheme signs it via [`sign_transaction`]) and shared with the node engine.
//!
//! [`Client`] builds and signs transactions with a wallet and submits them over
//! a [`NodeConnection`]. `NodeConnection` is the seam a real
//! transport (HTTP/gRPC/QUIC) implements; an in-process implementation exercises
//! the full path in tests.

use aevor_core::crypto::MultiPublicKey;
use std::time::{Duration, Instant};

use aevor_core::primitives::{Address, Amount, ChainId, GasPrice, LaneId, Nonce, ObjectId, TransactionHash};
use aevor_core::storage::MerkleProof;
use aevor_core::transaction::{
    created_object_id, InputAccessType, SignedTransaction, Transaction, TransactionInput, TransactionOutcome, TransactionOutput, TransactionType,
};
use aevor_crypto::agility::{sign_transaction, sign_without_program, Signer};
use aevor_storage::objects::ObjectRecord;

use crate::trust::{Reader, Reading, SharedReader, Trust};
use crate::{ClientError, ClientResult};

/// How long a client waits for a checkpoint to prove what others have signed for its account, before it signs itself.
const PATIENCE: Duration = Duration::from_secs(20);

/// Result of submitting a transaction.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SubmitResponse {
    /// Whether the node admitted the transaction (e.g. to its mempool).
    pub admitted: bool,
    /// The transaction hash.
    pub tx_hash: TransactionHash,
}

/// A connection to a node. A real transport (HTTP/gRPC/QUIC) implements this;
/// the node ships an in-process implementation over its engine.
pub trait NodeConnection {
    /// Submit a signed transaction to the node.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn submit_transaction(&mut self, tx: &SignedTransaction) -> ClientResult<SubmitResponse>;

    /// Query an object's committed state, returning a Merkle inclusion proof if
    /// present (the proof carries the value).
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn query_object(&self, id: ObjectId) -> ClientResult<Option<MerkleProof>>;

    /// An account's current real balance (Subject 2, §17.196) — zero if
    /// never funded.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn balance(&self, address: aevor_core::primitives::Address) -> ClientResult<aevor_core::primitives::Amount>;

    /// The height a transaction was genuinely included at, if this node
    /// has seen it (Subject 2, §17.197) — `None` otherwise.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn transaction_status(&self, hash: aevor_core::primitives::Hash256) -> ClientResult<Option<aevor_core::transaction::TransactionOutcome>>;

    /// Why the node dropped a transaction it had accepted; `None` if it did not. This
    /// is the word of that node: no chain records what never ran.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn why_dropped(&self, hash: aevor_core::primitives::Hash256) -> ClientResult<Option<String>> {
        let _ = hash;
        Ok(None)
    }

    /// What it takes to sign something for `account`: which version of it the next signature uses, in which lane it
    /// lies, and the chain's time.
    ///
    /// # Errors
    /// The transport fails, or this kind of connection cannot answer it.
    fn account_now(&self, account: Address) -> ClientResult<crate::transport::AccountNow> {
        let _ = account;
        Err(ClientError::InvalidResponse { reason: "this connection does not say how an account stands".to_string() })
    }

    /// With whom a transaction is shared: the validators, besides the one that entered it, that have its lane and have
    /// calculated it (`29` §1.4, §1.10). Empty: nobody has it, so it is not transmitted yet. `None`: the
    /// node has no lane with it in memory, or this kind of connection cannot say. The word of that node.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn shared_with(&self, hash: aevor_core::primitives::Hash256) -> ClientResult<Option<Vec<[u8; 32]>>> {
        let _ = hash;
        Ok(None)
    }

    /// The ids of `owner`'s objects after `after`, up to `most`. The word of that node; see
    /// [`crate::trust::Reader::objects_of`] for objects that are checked.
    ///
    /// # Errors
    /// The transport fails, or this kind of connection cannot answer it.
    fn objects_of(
        &self,
        owner: aevor_core::primitives::Address,
        after: Option<ObjectId>,
        most: u32,
    ) -> ClientResult<Vec<ObjectId>> {
        let _ = (owner, after, most);
        Err(crate::ClientError::InvalidResponse { reason: "this connection does not list objects".to_string() })
    }

    /// What a block contains, or `None` if the node does not have it.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn block(&self, height: u64) -> ClientResult<Option<crate::transport::BlockSummary>>;

    /// Something in the newest signed state; `None` if the node has none yet.
    /// [`crate::trust::Trust`] checks it.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn proven(&self, _item: &crate::trust::StateItem) -> ClientResult<Option<crate::trust::ProvenAnswer>> {
        Err(no_proofs())
    }

    /// A block covered by the newest signed state; `None` if it is not.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn proven_block(&self, _height: u64) -> ClientResult<Option<crate::trust::ProvenBlock>> {
        Err(no_proofs())
    }

    /// The first change of validators after `height`.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn handover_after(&self, _height: u64) -> ClientResult<Option<crate::trust::Handover>> {
        Err(no_proofs())
    }

    /// The validators the network began with.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn first_validators(&self) -> ClientResult<Vec<crate::trust::Seat>> {
        Err(no_proofs())
    }

    /// A transaction of the newest height with the evidence of its lane; `None` if
    /// it is not there.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn fresh_outcome(&self, _hash: aevor_core::primitives::Hash256) -> ClientResult<Option<crate::trust::FreshOutcome>> {
        Err(no_proofs())
    }

    /// Real `(topic, data)` events a transaction genuinely emitted via
    /// `Instruction::Emit`, if this node has any on record (§17.214/WU-26
    /// `ea3`) — `None` if this transaction emitted nothing, or if this
    /// node has no record of it at all (see
    /// `NodeEngine::events_for_transaction`'s own doc for the same
    /// caveat).
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn events_for_transaction(&self, hash: aevor_core::primitives::Hash256) -> ClientResult<Option<Vec<(u64, u64)>>>;

    /// Register a real, signature-verified TEE service provider capability
    /// (`z12`, §17.200) — `Ok(true)` if the signature verified and the
    /// capability was registered, `Ok(false)` if the signature did not
    /// verify.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    fn register_tee_provider(&mut self, req: &crate::transport::SignedTeeProviderRequest) -> ClientResult<bool>;

    /// Attempt to allocate a TEE service instance from a registered
    /// provider (`z12`, §17.200).
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails, or if no
    /// registered provider matches the request.
    fn allocate_tee_service(&mut self, req: &aevor_tee::service::TeeServiceRequest) -> ClientResult<aevor_tee::service::TeeServiceResponse>;
}

fn no_proofs() -> ClientError {
    ClientError::InvalidResponse { reason: "this connection offers no proofs".to_string() }
}

/// The note its sender put on a transaction. Values that are not text are given
/// in hex.
#[must_use]
pub fn readable_note(outcome: &TransactionOutcome) -> std::collections::BTreeMap<String, String> {
    let text = |bytes: &Vec<u8>| String::from_utf8(bytes.clone()).unwrap_or_else(|_| format!("0x{}", hex::encode(bytes)));
    outcome.metadata.iter().map(|(name, value)| (name.clone(), text(value))).collect()
}

/// The object that `proof` answers for `id`.
///
/// This checks the answer in itself: the object belongs to the root the proof
/// names, and is undamaged. **It does not show that the network has this root**;
/// a [`Reader`] that checks does.
///
/// # Errors
/// [`ClientError::VerificationFailed`] if it does not hold together.
pub fn object_in(proof: &MerkleProof, id: ObjectId) -> ClientResult<ObjectRecord> {
    let failed = |reason: &str| ClientError::VerificationFailed { reason: reason.to_string() };
    if !proof.is_inclusion || !proof.verify() {
        return Err(failed("object Merkle proof did not verify"));
    }
    let record = ObjectRecord::from_state(&proof.value.0).ok_or_else(|| failed("the answer is not an object"))?;
    if record.metadata.id != id {
        return Err(failed("the answer is another object"));
    }
    Ok(record)
}

/// Name the version of everything that `tx` unlocks with the signature of its sender `me`, as `look` has it now (`29` §1.4,
/// §1.4a, U1): what it hands over, deletes or takes into another lane, and whatever else it declares to change that is `me`'s own.
/// Where a version is named already, that one is meant.
///
/// # Errors
/// What `look` says.
pub fn name_versions(tx: &mut Transaction, me: Address, mut look: impl FnMut(ObjectId) -> ClientResult<Option<ObjectRecord>>) -> ClientResult<()> {
    let handed_over = tx.outputs.iter().filter_map(|output| match output {
        TransactionOutput::HandOver { object_id, .. } => Some(*object_id),
        TransactionOutput::Create { .. } => None,
    });
    for object_id in handed_over {
        if tx.inputs.iter().all(|input| input.object_id != object_id) {
            tx.inputs.push(TransactionInput { object_id, expected_version: None, content_hash: None, access_type: InputAccessType::ReadWrite });
        }
    }
    let changed = |input: &&mut TransactionInput| matches!(input.access_type, InputAccessType::ReadWrite | InputAccessType::Consume);
    for input in tx.inputs.iter_mut().filter(changed).filter(|input| input.expected_version.is_none()) {
        input.expected_version = look(input.object_id)?.filter(|there| there.metadata.owner == me).map(|there| there.metadata.version);
    }
    Ok(())
}

/// A client that submits transactions and reads from a node. It checks every
/// answer against the state the validators have signed, unless told to be
/// [`Client::fast`].
pub struct Client<C: NodeConnection, S: Signer> {
    wallet: S,
    connection: C,
    chain: ChainId,
    max_gas_price: GasPrice,
    reader: SharedReader,
    /// The last version of its account that it has signed.
    signed: u64,
}

impl<C: NodeConnection, S: Signer> Client<C, S> {
    /// Create a client with a wallet and a node connection.
    pub fn new(wallet: S, connection: C) -> Self {
        Self { wallet, connection, chain: ChainId::MAINNET, max_gas_price: GasPrice::ZERO, reader: SharedReader::default(), signed: 0 }
    }

    /// Check answers from what is already known about the network: a [`Trust`] kept
    /// from last time, or made with the published fingerprint. Without this, the
    /// client believes the node once about who the first validators were.
    #[must_use]
    pub fn trusting(mut self, trust: Trust) -> Self {
        self.reader = SharedReader::knowing(trust);
        self
    }

    /// Take the node's answers as they are: faster, and about one height newer.
    /// Right for a node of one's own.
    #[must_use]
    pub fn fast(mut self) -> Self {
        self.reader = SharedReader::new(Reading::Fast);
        self
    }

    /// What this client knows about the network, to be kept for next time.
    pub fn trust(&self) -> Option<Trust> {
        self.reader.trust()
    }

    fn read<R>(&self, question: impl FnOnce(&mut Reader, &C) -> ClientResult<R>) -> ClientResult<R> {
        self.reader.ask(&self.connection, question)
    }

    /// The account of this wallet.
    #[must_use]
    pub fn account(&self) -> Address {
        aevor_crypto::agility::derive_address(&self.wallet.public_key_multi())
    }

    /// Build, sign, and submit a transaction that reads `reads`, writes
    /// `writes`, and carries `bytecode`.
    ///
    /// # Errors
    /// Returns a client error if submission fails.
    pub fn submit(
        &mut self,
        reads: &[ObjectId],
        writes: &[ObjectId],
        bytecode: Vec<u8>,
    ) -> ClientResult<SubmitResponse> {
        let tx = Transaction::new_simple(
            self.wallet.public_key_multi(),
            Nonce::INITIAL,
            reads,
            writes,
            bytecode,
        );
        self.send(tx)
    }

    /// An object with everything the network knows about it. `None` if there is
    /// none with this id.
    ///
    /// # Errors
    /// The node cannot be reached, or its answer does not hold.
    pub fn get_object(&self, id: ObjectId) -> ClientResult<Option<ObjectRecord>> {
        self.read(|reader, node| reader.object(node, id))
    }

    /// The money an account can spend.
    ///
    /// # Errors
    /// As [`Self::get_object`].
    pub fn balance(&self, account: Address) -> ClientResult<Amount> {
        self.read(|reader, node| reader.balance(node, account))
    }

    /// Create objects, hand them over or delete them. The ids of new ones follow
    /// from [`Self::created_id`].
    ///
    /// # Errors
    /// As [`Self::submit`].
    pub fn act_on_objects(&mut self, outputs: Vec<TransactionOutput>, inputs: Vec<TransactionInput>) -> ClientResult<SubmitResponse> {
        let mut tx = Transaction::new_simple(self.wallet.public_key_multi(), Nonce::INITIAL, &[], &[], Vec::new());
        (tx.outputs, tx.inputs) = (outputs, inputs);
        self.send(tx)
    }

    /// The id of the `index`-th object the next transaction creates.
    ///
    /// # Errors
    /// The node cannot be reached.
    pub fn created_id(&self, index: u64) -> ClientResult<ObjectId> {
        let me = self.account();
        Ok(created_object_id(&me, &me, Nonce(self.now()?.version), index))
    }

    /// Which version of its account the next signature uses, in which lane it lies, and the chain's time.
    fn now(&self) -> ClientResult<crate::transport::AccountNow> {
        self.read(|reader, node| reader.account_now(node, self.account(), self.signed, PATIENCE))
    }

    /// Send transactions for this network, paying at most `max_gas_price`.
    #[must_use]
    pub fn on_network(mut self, chain: ChainId, max_gas_price: GasPrice) -> Self {
        (self.chain, self.max_gas_price) = (chain, max_gas_price);
        self
    }

    /// Take this account, with its money and its stake, or things of its own, into another lane (`29` §1.4, §1.7b). They
    /// are away at once, and there with the next checkpoint. It is also the way out of the limbo lane, when the lane in which
    /// something lay has been taken off.
    ///
    /// # Errors
    /// As [`Self::submit`].
    pub fn switch_lane(&mut self, to: LaneId, account: bool, things: &[ObjectId]) -> ClientResult<SubmitResponse> {
        let switch = aevor_core::transaction::LaneSwitch { to, account };
        let mut tx = Transaction::new_simple(self.wallet.public_key_multi(), Nonce::INITIAL, &[], things, switch.to_payload());
        tx.tx_type = TransactionType::SwitchLane;
        self.send(tx)
    }

    /// Send `amount` to `recipient`.
    ///
    /// # Errors
    /// As [`Self::submit`].
    pub fn transfer(&mut self, recipient: Address, amount: Amount) -> ClientResult<SubmitResponse> {
        let mut tx = Transaction::new_simple(self.wallet.public_key_multi(), Nonce::INITIAL, &[], &[], recipient.0.to_vec());
        tx.tx_type = TransactionType::Transfer;
        tx.value = amount;
        self.send(tx)
    }

    fn send(&mut self, mut tx: Transaction) -> ClientResult<SubmitResponse> {
        tx.chain_id = self.chain;
        tx.max_gas_price = self.max_gas_price;
        let me = self.account();
        name_versions(&mut tx, me, |id| self.get_object(id))?;
        self.now()?.put_into(&mut tx);
        self.signed = tx.nonce.0;
        let signed = if tx.tx_type == TransactionType::Call && !tx.acts_on_objects() {
            sign_transaction(tx, &self.wallet)
        } else {
            sign_without_program(tx, &self.wallet)
        };
        self.connection.submit_transaction(&signed)
    }

    /// Check the answer of a TEE service: see [`crate::service::ServiceAnswer::check`].
    /// The vendors' keys are read from the network's state, and proven.
    ///
    /// # Errors
    /// It does not hold, the node cannot be reached, or this client is
    /// [`Self::fast`] and checks nothing.
    pub fn check_service(
        &self,
        answer: &crate::service::ServiceAnswer,
        question: &[u8],
        provider: &[u8; 32],
        builds: &aevor_tee::registry::CodeRegistry,
    ) -> ClientResult<()> {
        let network = self.read(|reader, node| match reader {
            crate::trust::Reader::Checked(trust) => trust.accepted(node),
            crate::trust::Reader::Fast => Err(ClientError::VerificationFailed {
                reason: "a client that takes the node's word cannot check a service".to_string(),
            }),
        })?;
        answer.check(question, provider, builds, &network)
    }

    /// Wait until the network has processed a transaction, and unless the client is
    /// [`Self::fast`], until the validators have signed that. `None` if it takes
    /// longer than `timeout`.
    ///
    /// # Errors
    /// A transport error, or the node dropped the transaction.
    pub fn wait_for(&self, hash: TransactionHash, timeout: Duration) -> ClientResult<Option<TransactionOutcome>> {
        let started = Instant::now();
        loop {
            let outcome = self.read(|reader, node| reader.outcome(node, hash))?.map(|found| found.outcome);
            if outcome.is_some() || started.elapsed() >= timeout {
                return Ok(outcome);
            }
            if let Some(reason) = self.connection.why_dropped(hash)? {
                return Err(ClientError::TransactionRejected { reason });
            }
            std::thread::sleep(Duration::from_millis(200).min(timeout));
        }
    }

    /// The connection, for the other queries.
    pub fn connection(&self) -> &C {
        &self.connection
    }

    /// The wallet's public key (scheme-tagged).
    pub fn public_key(&self) -> MultiPublicKey {
        self.wallet.public_key_multi()
    }
}
