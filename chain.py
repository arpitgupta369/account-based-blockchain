"""
chain.py
========

An Ethereum-style ACCOUNT-BASED ledger.

Unlike Bitcoin's UTXO model (where you spend discrete unspent outputs), the
account model keeps a mutable world state: a map from address to an account
record holding a `balance` and a `nonce`. A transaction names a recipient and
a value, is signed by the sender's key, and mutates the state in place.

Key rules enforced here (all present in real Ethereum):
  * Signature must verify against the sender's public key.
  * tx.nonce must equal the sender's current account nonce. This makes each
    account's transactions strictly ordered and REJECTS REPLAY: once a tx is
    applied the account nonce increments, so re-broadcasting the same signed
    tx fails the nonce check.
  * The sender must have balance >= value (no overdrafts / no minting).

Each block commits to the post-state via a Merkle STATE ROOT, so any change to
any account balance or nonce changes the block's state root.
"""

import hashlib
import time

from ecdsa_secp256k1 import (
    address_of,
    gen_private_key,
    private_to_public,
    pubkey_bytes,
    sign,
    verify,
)
from merkle import merkle_root


# --- accounts (a local keypair helper, i.e. an EOA / wallet) ----------------

class Account:
    """A local keypair. The address is derived from the public key."""

    def __init__(self):
        self.private_key = gen_private_key()
        self.public_key = private_to_public(self.private_key)
        self.address = address_of(self.public_key)

    def __repr__(self):
        return "Account({}...)".format(self.address[:10])


# --- transactions -----------------------------------------------------------

class Transaction:
    """A signed value transfer: (nonce, to, value) authorised by `sender`."""

    def __init__(self, sender_pub, to, value, nonce, signature=None):
        self.sender_pub = sender_pub          # (x, y) public-key point
        self.to = to                          # recipient address (hex string)
        self.value = int(value)               # amount to transfer
        self.nonce = int(nonce)               # expected sender account nonce
        self.signature = signature            # (r, s)

    @property
    def sender(self):
        """Sender address is derived from the signing public key."""
        return address_of(self.sender_pub)

    def signing_bytes(self):
        """Canonical serialization that gets hashed and signed.

        Binding the sender, recipient, value AND nonce into the signed message
        is what makes a transaction non-malleable and non-replayable: change
        any field and the signature no longer verifies.
        """
        parts = [
            str(self.nonce).encode(),
            self.sender.encode(),
            str(self.to).encode(),
            str(self.value).encode(),
        ]
        return b"|".join(parts)

    def sign_with(self, private_key):
        self.signature = sign(private_key, self.signing_bytes())
        return self

    def verify_signature(self) -> bool:
        if self.signature is None:
            return False
        return verify(self.sender_pub, self.signing_bytes(), self.signature)

    def hash(self) -> str:
        r, s = self.signature if self.signature else (0, 0)
        blob = self.signing_bytes() + str(r).encode() + str(s).encode()
        return hashlib.sha256(blob).hexdigest()

    def __repr__(self):
        return "Tx(from={}.. to={}.. value={} nonce={})".format(
            self.sender[:8], str(self.to)[:8], self.value, self.nonce
        )


def build_transaction(sender_account, to, value, nonce):
    """Convenience: build and sign a transaction from a local Account."""
    tx = Transaction(sender_account.public_key, to, value, nonce)
    tx.sign_with(sender_account.private_key)
    return tx


# --- world state ------------------------------------------------------------

class WorldState:
    """Mutable map: address -> {'balance': int, 'nonce': int}."""

    def __init__(self):
        self.accounts = {}

    def _ensure(self, addr):
        if addr not in self.accounts:
            self.accounts[addr] = {"balance": 0, "nonce": 0}
        return self.accounts[addr]

    def get(self, addr):
        """Read-only view; missing accounts read as empty (balance 0, nonce 0)."""
        return dict(self.accounts.get(addr, {"balance": 0, "nonce": 0}))

    def credit(self, addr, amount):
        """Genesis-only helper to allocate initial funds (a coinbase mint)."""
        self._ensure(addr)["balance"] += int(amount)

    def apply_tx(self, tx):
        """Validate and apply a transaction.

        Returns (ok: bool, reason: str). On success the state is mutated;
        on failure the state is left untouched.
        """
        if not tx.verify_signature():
            return False, "invalid signature"
        if tx.value < 0:
            return False, "negative value"

        sender = tx.sender
        acct = self.accounts.get(sender, {"balance": 0, "nonce": 0})

        # Replay / ordering protection: nonce must match exactly.
        if tx.nonce != acct["nonce"]:
            return False, "bad nonce (replay/out-of-order): expected {}, got {}".format(
                acct["nonce"], tx.nonce
            )
        if acct["balance"] < tx.value:
            return False, "insufficient funds: balance {} < value {}".format(
                acct["balance"], tx.value
            )

        # Commit the state transition.
        self._ensure(sender)
        self._ensure(tx.to)
        self.accounts[sender]["balance"] -= tx.value
        self.accounts[sender]["nonce"] += 1
        self.accounts[tx.to]["balance"] += tx.value
        return True, "ok"

    def state_root(self) -> str:
        """Merkle root over the address-sorted account records.

        Sorting by address makes the root a deterministic function of the
        state alone (two nodes with identical state compute an identical root).
        """
        leaves = []
        for addr in sorted(self.accounts):
            acct = self.accounts[addr]
            leaf = "{}:{}:{}".format(addr, acct["balance"], acct["nonce"]).encode()
            leaves.append(leaf)
        return merkle_root(leaves)


# --- blocks & chain ---------------------------------------------------------

class Block:
    def __init__(self, index, prev_hash, transactions, state_root, timestamp=None):
        self.index = index
        self.prev_hash = prev_hash
        self.transactions = transactions
        self.state_root = state_root
        self.timestamp = timestamp if timestamp is not None else int(time.time())
        self.tx_root = merkle_root([tx.hash().encode() for tx in transactions])
        self.hash = self._compute_hash()

    def _compute_hash(self) -> str:
        header = "|".join([
            str(self.index),
            self.prev_hash,
            self.state_root,
            self.tx_root,
            str(self.timestamp),
        ]).encode()
        return hashlib.sha256(header).hexdigest()

    def __repr__(self):
        return "Block(#{} txs={} state_root={}..)".format(
            self.index, len(self.transactions), self.state_root[:12]
        )


class Blockchain:
    """A chain of blocks over a single evolving world state."""

    def __init__(self, initial_alloc=None, genesis_timestamp=0):
        self.state = WorldState()
        if initial_alloc:
            for addr, balance in initial_alloc.items():
                self.state.credit(addr, balance)
        genesis = Block(
            index=0,
            prev_hash="0" * 64,
            transactions=[],
            state_root=self.state.state_root(),
            timestamp=genesis_timestamp,
        )
        self.blocks = [genesis]

    @property
    def head(self):
        return self.blocks[-1]

    def add_block(self, txs, timestamp=None):
        """Apply `txs` in order, include only the valid ones, and append a
        block committing to the resulting state root.

        Returns (block, rejected) where `rejected` is a list of
        (transaction, reason) for txs that failed validation.
        """
        applied, rejected = [], []
        for tx in txs:
            ok, reason = self.state.apply_tx(tx)
            if ok:
                applied.append(tx)
            else:
                rejected.append((tx, reason))
        block = Block(
            index=len(self.blocks),
            prev_hash=self.head.hash,
            transactions=applied,
            state_root=self.state.state_root(),
            timestamp=timestamp,
        )
        self.blocks.append(block)
        return block, rejected

    def is_valid(self) -> bool:
        """Check the hash-linked integrity of the chain."""
        for i in range(1, len(self.blocks)):
            if self.blocks[i].prev_hash != self.blocks[i - 1].hash:
                return False
            if self.blocks[i].hash != self.blocks[i]._compute_hash():
                return False
        return True
