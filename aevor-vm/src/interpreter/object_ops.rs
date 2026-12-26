//! What a program does to objects, and who may do it.
//!
//! | | Contents | Hand over, delete |
//! |---|---|---|
//! | Made by a contract | that contract's code, if it owns the object or the owner signed the transaction | the same; the owner as well, unless the maker locked it |
//! | Made without a contract | its owner | its owner |
//!
//! Whoever is running acts for itself: a contract is not its caller. Contract
//! code can be handed over, and with it the right to upgrade, but not changed
//! or deleted here.

use aevor_core::primitives::{Address, GasAmount, ObjectId};
use aevor_core::privacy::PrivacyLevel;
use aevor_storage::objects::ObjectRecord;

use super::Interpreter;
use crate::instructions::Instruction;
use crate::objects::GatedObjectStore;
use crate::{VmError, VmResult};

/// Most bytes of data one object holds. Every validator keeps them for ever;
/// files belong to AEVOR Storage (`29` §4.0).
pub const MAX_OBJECT_BYTES: usize = 16 * 1024;
/// Gas for each 8 bytes a program adds to the state.
use aevor_core::transaction::STORED_WORD_GAS as GAS_PER_STORED_WORD;

/// On whose behalf a program runs.
#[derive(Clone, Copy, Debug)]
pub struct Actor {
    /// The running contract, or `None` for the program of the transaction.
    pub contract: Option<Address>,
    /// Who signed the transaction.
    pub signer: Address,
}

impl Actor {
    /// The address it acts as.
    #[must_use]
    pub fn address(&self) -> Address {
        self.contract.unwrap_or(self.signer)
    }

    fn made_it(&self, object: &ObjectRecord) -> bool {
        let m = &object.metadata;
        self.contract.is_some() && m.maker == self.contract && (Some(m.owner) == self.contract || m.owner == self.signer)
    }

    /// Whether it may change what is in `object`.
    #[must_use]
    pub fn may_change(&self, object: &ObjectRecord) -> bool {
        let owner_may = object.metadata.maker.is_none() && object.metadata.owner == self.address();
        crate::cross_contract::code_in(&object.data).is_none() && (owner_may || self.made_it(object))
    }

    /// Whether it may hand `object` over.
    #[must_use]
    pub fn may_hand_over(&self, object: &ObjectRecord) -> bool {
        (object.metadata.owner == self.address() && !object.metadata.locked) || self.made_it(object)
    }

    /// Whether it may delete `object`.
    #[must_use]
    pub fn may_delete(&self, object: &ObjectRecord) -> bool {
        crate::cross_contract::code_in(&object.data).is_none() && self.may_hand_over(object)
    }
}

/// Let an operation on `object` go ahead.
///
/// # Errors
/// The object is deleted, or `allowed` says no.
pub fn permit(object: &ObjectRecord, allowed: bool) -> VmResult<()> {
    if object.metadata.deleted {
        return Err(VmError::ObjectDeleted { object_id: format!("{:?}", object.metadata.id) });
    }
    if allowed {
        return Ok(());
    }
    Err(VmError::UnauthorizedAccess { object_id: format!("{:?}", object.metadata.id) })
}

fn missing(id: &ObjectId) -> VmError {
    VmError::ObjectNotFound { object_id: format!("{id:?}") }
}

/// The word at `index` of `data`; zeros beyond its end.
fn word_at(data: &[u8], index: usize) -> u64 {
    let mut word = [0u8; 8];
    let rest = index.checked_mul(8).and_then(|at| data.get(at..)).unwrap_or_default();
    let n = rest.len().min(8);
    word[..n].copy_from_slice(&rest[..n]);
    u64::from_be_bytes(word)
}

impl Interpreter {
    /// Run one instruction that concerns objects.
    ///
    /// # Errors
    /// The object was not declared, does not exist, was deleted or is not
    /// `actor`'s to use; or gas or stack run out.
    pub(super) fn run_on_objects(
        &mut self,
        instr: Instruction,
        objects: &mut GatedObjectStore<'_>,
        actor: Actor,
        nonce: aevor_core::primitives::Nonce,
    ) -> VmResult<()> {
        use Instruction as I;
        let changes = matches!(
            instr,
            I::ObjWrite | I::SlotWrite | I::ObjWriteAt | I::ObjCreate | I::ObjHandOver | I::ObjDelete
        );
        if changes && self.read_only {
            return Err(VmError::ReadOnlyViolation);
        }
        match instr {
            I::ObjRead => {
                let id = self.pop_id()?;
                let word = self.see(objects, &id)?.map_or(0, |record| word_at(&record.data, 0));
                self.stack.push(word);
            }
            I::SlotRead => {
                let key = self.pop_id()?;
                let me = actor.address();
                let id = crate::cross_contract::slot_object_id(&me, &key.0 .0);
                let word = self.see(objects, &id)?.filter(|r| r.metadata.owner == me).map_or(0, |r| word_at(&r.data, 0));
                self.stack.push(word);
            }
            I::ObjReadAt => {
                let index = usize::try_from(self.pop()?).unwrap_or(usize::MAX);
                let id = self.pop_id()?;
                objects.pay_first_look(&id, &mut self.meter)?;
                let word = word_at(&self.see(objects, &id)?.ok_or_else(|| missing(&id))?.data, index);
                self.stack.push(word);
            }
            I::ObjInfo => {
                let field = self.pop()?;
                let id = self.pop_id()?;
                objects.pay_first_look(&id, &mut self.meter)?;
                let word = objects.load(&id, &mut self.meter)?.map_or(0, |record| info(record, field));
                self.stack.push(word);
            }
            I::LookAt | I::LookInfo => {
                let which = self.pop()?;
                let id = self.pop_id()?;
                let tee_active = self.state.tee_active;
                let word = match objects.look(&id, &mut self.meter)? {
                    Some(record) if instr == I::LookInfo => info(&record, which),
                    Some(record) if !record.metadata.deleted => {
                        Self::check_privacy_gate(&record, tee_active)?;
                        word_at(&record.data, usize::try_from(which).unwrap_or(usize::MAX))
                    }
                    _ => 0,
                };
                self.stack.push(word);
            }
            I::ObjWrite => {
                let id = self.pop_id()?;
                let value = self.pop()?;
                let record = self.see(objects, &id)?.ok_or_else(|| missing(&id))?;
                permit(record, actor.may_change(record))?;
                objects.change(&id, |record| record.data = value.to_be_bytes().to_vec())?;
                self.stack.push(1);
            }
            I::SlotWrite => {
                let key = self.pop_id()?;
                let value = self.pop()?;
                let id = crate::cross_contract::slot_object_id(&actor.address(), &key.0 .0);
                if let Some(record) = self.see(objects, &id)? {
                    permit(record, actor.may_change(record))?;
                    objects.change(&id, |record| record.data = value.to_be_bytes().to_vec())?;
                } else {
                    let mut record = ObjectRecord::new(id, actor.address(), value.to_be_bytes().to_vec());
                    record.metadata.maker = actor.contract;
                    record.metadata.locked = true;
                    objects.write(&record)?;
                }
                self.stack.push(1);
            }
            I::ObjWriteAt => {
                let index = usize::try_from(self.pop()?).unwrap_or(usize::MAX);
                let id = self.pop_id()?;
                let value = self.pop()?;
                let record = self.see(objects, &id)?.ok_or_else(|| missing(&id))?;
                permit(record, actor.may_change(record))?;
                let start = index.checked_mul(8).filter(|at| *at < MAX_OBJECT_BYTES).ok_or(VmError::ObjectTooLarge)?;
                let grows_by = (start + 8).saturating_sub(record.data.len()).div_ceil(8) as u64;
                self.meter.charge(GasAmount(grows_by * GAS_PER_STORED_WORD))?;
                objects.pay_first_change(&id, &mut self.meter)?;
                objects.change(&id, |record| {
                    if record.data.len() < start + 8 {
                        record.data.resize(start + 8, 0);
                    }
                    record.data[start..start + 8].copy_from_slice(&value.to_be_bytes());
                })?;
            }
            I::ObjCreate => self.create_object(objects, actor, nonce)?,
            I::ObjHandOver => {
                let owner = Address(self.pop_id()?.0 .0);
                let id = self.pop_id()?;
                let record = self.see(objects, &id)?.ok_or_else(|| missing(&id))?;
                permit(record, actor.may_hand_over(record))?;
                objects.change(&id, |record| record.metadata.owner = owner)?;
            }
            I::ObjDelete => {
                let id = self.pop_id()?;
                let record = self.see(objects, &id)?.ok_or_else(|| missing(&id))?;
                permit(record, actor.may_delete(record))?;
                objects.change(&id, |record| record.metadata.deleted = true)?;
            }
            _ => return Err(VmError::TypeViolation(format!("{instr:?} does not concern objects"))),
        }
        Ok(())
    }

    /// An object as a program may see it.
    fn see<'g>(&mut self, objects: &'g mut GatedObjectStore<'_>, id: &ObjectId) -> VmResult<Option<&'g ObjectRecord>> {
        let tee_active = self.state.tee_active;
        let Some(record) = objects.load(id, &mut self.meter)? else { return Ok(None) };
        permit(record, true)?;
        Self::check_privacy_gate(record, tee_active)?;
        Ok(Some(record))
    }

    fn create_object(
        &mut self,
        objects: &mut GatedObjectStore<'_>,
        actor: Actor,
        nonce: aevor_core::primitives::Nonce,
    ) -> VmResult<()> {
        let bytes = usize::try_from(self.pop()?).unwrap_or(usize::MAX);
        let start = usize::try_from(self.pop()?).unwrap_or(usize::MAX);
        let flags = self.pop()?;
        let kind = self.pop()?;
        let owner = Address(self.pop_id()?.0 .0);
        if bytes > MAX_OBJECT_BYTES {
            return Err(VmError::ObjectTooLarge);
        }
        let words = bytes.div_ceil(8);
        self.meter.charge(GasAmount(words as u64 * GAS_PER_STORED_WORD))?;
        let staged = start.checked_add(words).and_then(|end| self.memory.get(start..end)).ok_or(VmError::ContractAbort {
            code: 13,
            message: "ObjCreate reads beyond the program's memory".into(),
        })?;
        let mut data: Vec<u8> = staged.iter().flat_map(|word| word.to_be_bytes()).collect();
        data.truncate(bytes);
        let privacy_level = PrivacyLevel::from_number(flags >> 8).ok_or_else(|| {
            VmError::PrivacyViolation { description: "there is no such privacy level".into() }
        })?;
        if privacy_level != PrivacyLevel::Public {
            return Err(VmError::PrivacyViolation {
                description: format!("{privacy_level:?} objects cannot be protected yet, so none are created"),
            });
        }
        let id = objects.next_created_id(&actor, nonce);
        if objects.load(&id, &mut self.meter)?.is_some() {
            return Err(VmError::UnauthorizedAccess { object_id: format!("{id:?}") });
        }
        let mut record = ObjectRecord::new(id, owner, data);
        record.metadata.maker = actor.contract;
        record.metadata.kind = kind;
        record.metadata.locked = flags & 1 == 1;
        objects.write(&record)?;
        for word in id.0 .0.chunks(8) {
            self.stack.push(u64::from_be_bytes(word.try_into().unwrap_or_default()));
        }
        Ok(())
    }

    fn pop_id(&mut self) -> VmResult<ObjectId> {
        let (w3, w2, w1, w0) = (self.pop()?, self.pop()?, self.pop()?, self.pop()?);
        Ok(Self::words_to_object_id(w0, w1, w2, w3))
    }
}

/// One word about an object: 0 its state (1 exists, 2 deleted), 1 version,
/// 2 length in bytes, 3 kind, 4 whether it is locked, 5 privacy level, 6 to 9
/// owner, 10 to 13 maker (zeros without one), 14 to 17 fingerprint.
fn info(record: &ObjectRecord, field: u64) -> u64 {
    let m = &record.metadata;
    let part = |bytes: &[u8; 32], first: u64| word_at(bytes, usize::try_from(field - first).unwrap_or(usize::MAX));
    match field {
        0 => 1 + u64::from(m.deleted),
        1 => m.version,
        2 => record.data.len() as u64,
        3 => m.kind,
        4 => u64::from(m.locked),
        5 => u64::from(m.privacy_level as u8),
        6..=9 => part(&m.owner.0, 6),
        10..=13 => part(&m.maker.unwrap_or(Address([0; 32])).0, 10),
        14..=17 => part(&m.content_hash.0, 14),
        _ => 0,
    }
}
