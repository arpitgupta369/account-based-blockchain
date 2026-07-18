# Account-Based Blockchain

**An Ethereum-style ledger from scratch in pure Python: a mutable world state of `address -> {balance, nonce}`, ECDSA-signed transactions, nonce-based replay protection, and a Merkle state root committed in every block.**

## What this is

This is a minimal, readable implementation of the **account model** of blockchain state, the model used by Ethereum (as opposed to Bitcoin's UTXO model). Instead of tracking discrete unspent outputs, the ledger keeps a single mutable **world state**: a map from each account address to a record holding its `balance` and its `nonce`. Transactions are value transfers signed with real **ECDSA over the secp256k1 curve** (the same curve Ethereum uses), and every block commits to the resulting state with a **Merkle state root** so the whole ledger is fixed by one 32-byte hash. It exists to make the account model's core rules concrete and testable: how balances mutate, why the nonce stops replay, and how a state root fingerprints the world.

## How it works

1. **Keys and addresses.** A private key is a random scalar in `[1, n-1]` drawn from a CSPRNG (`secrets`). The public key is `priv * G` on secp256k1. The address is the last 20 bytes of a hash of the 64-byte public key (Ethereum uses Keccak-256; this reference uses SHA-256 because Python's stdlib ships only the FIPS SHA3 variant, not Keccak).
2. **Transactions.** A transaction is `(nonce, to, value)` signed by the sender. The signed message binds the sender address, recipient, value, and nonce together, so tampering with any field invalidates the signature. Signing is textbook ECDSA: pick a per-signature nonce `k` from the CSPRNG, compute `r = (k*G).x mod n` and `s = k^-1 (z + r*priv) mod n`.
3. **State transition (`apply_tx`).** A transaction is applied only if: (a) its ECDSA signature verifies against the sender's public key; (b) `tx.nonce == state[sender].nonce` exactly; and (c) `state[sender].balance >= tx.value`. On success, value moves from sender to recipient and the sender's nonce increments by one. **Replay protection falls out of the nonce check:** once applied, the account's nonce advances, so re-broadcasting the same signed transaction fails with a stale nonce. Insufficient-funds and negative-value transfers are rejected, so no funds can be minted or overdrawn.
4. **State root.** Account records are sorted by address, each hashed into a leaf `sha256("addr:balance:nonce")`, and folded into a **binary Merkle root**. Because it is a deterministic function of the state alone, two nodes with identical state compute the identical root, and any change to any balance or nonce changes it. (Ethereum uses a Merkle-Patricia trie for the same commitment property plus efficient proofs; this uses a plain balanced Merkle tree.)
5. **Blocks.** Each block stores its index, the previous block's hash, the included transactions, a transaction Merkle root, and the post-state root; the block hash is `sha256` over that header. Blocks are hash-linked into a chain whose integrity can be re-verified end to end.

## Features

- Real ECDSA sign/verify over **secp256k1** using only Python big-int arithmetic (no crypto libraries).
- Ethereum-style **account world state**: `address -> {balance, nonce}`.
- **Nonce-based replay protection** and strict transaction ordering per account.
- **Insufficient-funds** and **negative-value** rejection (conservation of value; no minting).
- **Merkle state root** per block: deterministic, order-independent of insertion, tamper-evident.
- Hash-linked blocks with a whole-chain integrity check.
- A narrated `demo.py` and a 27-check `test_chain.py` covering valid transfers, replay, overspend, forgery, out-of-order nonces, state-root sensitivity, and chain tamper-detection.
- Zero third-party dependencies; Python standard library only.

## Tech stack

- **Python 3.8+** (developed and verified on 3.13).
- Standard library only: `hashlib` (SHA-256), `secrets` (CSPRNG for keys and ECDSA `k`), `time`. No external packages.

## Installation

```bash
git clone https://github.com/arpitgupta369/account-based-blockchain.git
cd account-based-blockchain
python --version   # 3.8 or newer; no pip install needed
```

## Usage

Run the narrated demo:

```bash
python demo.py
```

Expected output (addresses and state roots differ every run because fresh keypairs are generated):

```text
------------------------------------------------------------------
ACCOUNT-BASED BLOCKCHAIN  --  Ethereum-style world state demo
------------------------------------------------------------------

[1] Genesis funded. Initial world state:
  alice  0x77a164bf1d2a186813ca14467c65bad91fc7786d  balance= 100  nonce=0
  bob    0xfc771cff100cdd8ca52ceb85ef76ac34c238e664  balance=  50  nonce=0
  carol  0xb30f431eebfe2857f92cc8d7b15d9112c11cff54  balance=   0  nonce=0
    genesis state_root = bc58d59f833ad137cbc822c238053de821b68853a52d2687c57c2b837e5820e7

[2] Mined block #1 with 3 transfers.
  alice  0x77a164bf1d2a186813ca14467c65bad91fc7786d  balance=  60  nonce=2
  bob    0xfc771cff100cdd8ca52ceb85ef76ac34c238e664  balance=  60  nonce=1
  carol  0xb30f431eebfe2857f92cc8d7b15d9112c11cff54  balance=  30  nonce=0
    new state_root     = 7d8912ccc0e5d646eaa35dd23f53b44f5567301a0a2752b5889264efab1033df
    state_root changed = True

[3] Replay attempt (alice nonce=0 again):
    REJECTED -> bad nonce (replay/out-of-order): expected 2, got 0

[4] Overspend attempt (alice sends 1000, has 60):
    REJECTED -> insufficient funds: balance 60 < value 1000

[5] Forgery attempt (edit value after signing):
    REJECTED -> invalid signature

------------------------------------------------------------------
Chain length      : 5 blocks
Chain integrity   : VALID
Final state_root  : 7d8912ccc0e5d646eaa35dd23f53b44f5567301a0a2752b5889264efab1033df
All demo assertions passed.
------------------------------------------------------------------
```

Run the test suite:

```bash
python test_chain.py
# ... ends with: ALL 27 CHECKS PASSED
```

## Project structure

```text
account-based-blockchain/
|-- ecdsa_secp256k1.py   # secp256k1 curve, keygen, ECDSA sign/verify, address derivation
|-- merkle.py            # binary Merkle root (state root + tx root)
|-- chain.py            # Account, Transaction, WorldState, Block, Blockchain
|-- demo.py             # narrated walkthrough (transfers, replay, overspend, forgery)
|-- test_chain.py       # 27-check correctness suite
|-- README.md
|-- LICENSE
`-- .gitignore
```

## Security / Educational disclaimer

**This is an educational and reference implementation. It is NOT audited, NOT constant-time, and NOT suitable for production or for protecting real funds.** The ECDSA code leaks timing through its scalar-multiplication ladder and modular inverses and performs no low-`s` / malleability normalization; it exists to make the algorithm legible, not to be hardened. Deliberate simplifications versus real Ethereum are called out in the code and above: SHA-256 stands in for Keccak-256 in address derivation and hashing, a plain balanced Merkle tree stands in for the Merkle-Patricia state trie, and there is no gas, EVM, mempool, fee market, or consensus/mining layer (blocks are produced directly). All secret material (private keys and the per-signature nonce `k`) is generated with `secrets` / `os.urandom`-grade CSPRNG randomness, never the `random` module. Do not reuse any of this code to secure real assets.

---

Built by **Arpit Gupta** - [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
