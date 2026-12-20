//! PROTOTYPE, local only. A CAP-85 "beacon": one contract that holds the code
//! hash a fleet of pools runs, so one change upgrades all of them at once.
//!
//! Two admins and a delay stand in for real governance. Whoever controls this
//! contract controls every pool in the fleet and the funds in them.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, Address, BytesN,
    ContractExecutable, ContractExecutableRef, Env, String, Val, Vec,
};

#[contracttype]
#[derive(Clone)]
pub struct Config {
    pub admins: (Address, Address),
    pub delay_ledgers: u32,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Upgrade {
    pub wasm_hash: BytesN<32>,
    pub not_before: u32,
}

#[contracttype]
enum Key {
    Config,
    Pending,
}

#[contracterror]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum BeaconError {
    NothingPending = 1,
    TooEarly = 2,
}

#[contract]
pub struct Beacon;

#[contractimpl]
impl Beacon {
    pub fn __constructor(e: Env, config: Config, wasm_hash: BytesN<32>) {
        e.storage().instance().set(&Key::Config, &config);
        e.executable_refs().set(&tag(&e), &wasm_hash);
    }

    /// A pool that runs whatever code this contract points at.
    pub fn deploy_pool(e: Env, salt: BytesN<32>, args: Vec<Val>) -> Address {
        both_admins(&e);
        let executable = ContractExecutable::ExternalRef(ContractExecutableRef {
            owner: e.current_contract_address(),
            tag: tag(&e),
        });
        e.deployer()
            .with_current_contract(salt)
            .deploy_contract(executable, args)
    }

    /// Announces new code; it can be applied after the delay.
    pub fn propose(e: Env, wasm_hash: BytesN<32>) {
        let config = both_admins(&e);
        let not_before = e.ledger().sequence() + config.delay_ledgers;
        let upgrade = Upgrade {
            wasm_hash,
            not_before,
        };
        e.storage().instance().set(&Key::Pending, &upgrade);
    }

    /// Applies the announced code to every pool at once. Anyone may call it.
    pub fn apply(e: Env) {
        let pending = Self::pending(e.clone())
            .unwrap_or_else(|| panic_with_error!(&e, BeaconError::NothingPending));
        if e.ledger().sequence() < pending.not_before {
            panic_with_error!(&e, BeaconError::TooEarly);
        }
        e.executable_refs().set(&tag(&e), &pending.wasm_hash);
        e.storage().instance().remove(&Key::Pending);
    }

    pub fn pending(e: Env) -> Option<Upgrade> {
        e.storage().instance().get(&Key::Pending)
    }

    pub fn current(e: Env) -> Option<BytesN<32>> {
        e.executable_refs().get(&tag(&e))
    }
}

fn tag(e: &Env) -> String {
    String::from_str(e, "pool")
}

fn both_admins(e: &Env) -> Config {
    let config: Config = e.storage().instance().get(&Key::Config).unwrap();
    config.admins.0.require_auth();
    config.admins.1.require_auth();
    config
}
