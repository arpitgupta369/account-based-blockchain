"""
test_chain.py
=============

Correctness checks for the account-based ledger. Plain asserts, ASCII output.

Run with:  python test_chain.py
Exit code is 0 only if every check passes.
"""

from ecdsa_secp256k1 import (
    Gx, Gy, N, gen_private_key, private_to_public, scalar_mult, sign, verify,
)
from chain import Account, Blockchain, Transaction, build_transaction
from merkle import merkle_root


PASSED = 0


def check(name, condition):
    global PASSED
    if condition:
        PASSED += 1
        print("  [PASS] {}".format(name))
    else:
        print("  [FAIL] {}".format(name))
        raise AssertionError(name)


# --- elliptic-curve sanity --------------------------------------------------

def test_curve_group_law():
    # N * G must be the point at infinity (identity), a defining property of N.
    check("N*G == point at infinity", scalar_mult(N, (Gx, Gy)) is None)
    # A public key point must satisfy y^2 = x^3 + 7 (mod p).
    from ecdsa_secp256k1 import P as FIELD_P
    priv = gen_private_key()
    x, y = private_to_public(priv)
    check("public key lies on the curve", (y * y - (x * x * x + 7)) % FIELD_P == 0)


# --- signatures -------------------------------------------------------------

def test_signature_valid_and_forgery_rejected():
    priv = gen_private_key()
    pub = private_to_public(priv)
    msg = b"send 30 to bob"

    sig = sign(priv, msg)
    check("valid signature verifies", verify(pub, msg, sig) is True)
    check("signature on a different message is rejected",
          verify(pub, b"send 3000 to eve", sig) is False)

    r, s = sig
    check("tampered signature (s+1) is rejected",
          verify(pub, msg, (r, (s + 1) % N)) is False)

    other_pub = private_to_public(gen_private_key())
    check("signature under wrong public key is rejected",
          verify(other_pub, msg, sig) is False)


# --- transfers & state ------------------------------------------------------

def test_transfer_updates_balances():
    a, b = Account(), Account()
    chain = Blockchain(initial_alloc={a.address: 100})
    tx = build_transaction(a, b.address, 40, nonce=0)
    block, rejected = chain.add_block([tx])
    check("valid transfer is included", len(block.transactions) == 1 and not rejected)
    check("sender debited", chain.state.get(a.address)["balance"] == 60)
    check("recipient credited", chain.state.get(b.address)["balance"] == 40)
    check("sender nonce incremented", chain.state.get(a.address)["nonce"] == 1)


def test_replay_rejected():
    a, b = Account(), Account()
    chain = Blockchain(initial_alloc={a.address: 100})
    tx = build_transaction(a, b.address, 25, nonce=0)
    chain.add_block([tx])
    # Re-broadcast the very same signed transaction (nonce is now stale).
    block, rejected = chain.add_block([tx])
    check("replayed tx is rejected", len(block.transactions) == 0 and len(rejected) == 1)
    check("replay reason mentions nonce", "nonce" in rejected[0][1])
    check("balance unchanged by replay", chain.state.get(b.address)["balance"] == 25)


def test_insufficient_funds_rejected():
    a, b = Account(), Account()
    chain = Blockchain(initial_alloc={a.address: 10})
    tx = build_transaction(a, b.address, 999, nonce=0)
    block, rejected = chain.add_block([tx])
    check("overspend rejected", len(block.transactions) == 0 and len(rejected) == 1)
    check("overspend reason is insufficient funds",
          "insufficient" in rejected[0][1])
    check("no funds were minted", chain.state.get(b.address)["balance"] == 0)


def test_forged_field_rejected():
    a, b = Account(), Account()
    chain = Blockchain(initial_alloc={a.address: 100})
    tx = build_transaction(a, b.address, 5, nonce=0)
    tx.value = 90  # mutate a signed field after signing
    block, rejected = chain.add_block([tx])
    check("forged tx rejected", len(block.transactions) == 0)
    check("forged reason is invalid signature", "signature" in rejected[0][1])


def test_wrong_nonce_ordering_rejected():
    a, b = Account(), Account()
    chain = Blockchain(initial_alloc={a.address: 100})
    # nonce 1 submitted before nonce 0 has been used -> out of order.
    tx = build_transaction(a, b.address, 5, nonce=1)
    block, rejected = chain.add_block([tx])
    check("out-of-order nonce rejected", len(block.transactions) == 0)


# --- merkle / state root ----------------------------------------------------

def test_state_root_deterministic_and_sensitive():
    a, b = Account(), Account()
    c1 = Blockchain(initial_alloc={a.address: 100, b.address: 50})
    c2 = Blockchain(initial_alloc={a.address: 100, b.address: 50})
    check("identical state -> identical root",
          c1.state.state_root() == c2.state.state_root())

    root_before = c1.head.state_root
    c1.add_block([build_transaction(a, b.address, 1, nonce=0)])
    check("state root changes after a transfer", c1.head.state_root != root_before)

    # A single balance edit must change the Merkle root.
    c2.state.accounts[a.address]["balance"] += 1
    check("tampering one leaf changes the root",
          c2.state.state_root() != root_before)


def test_merkle_basic():
    check("empty merkle root is stable",
          merkle_root([]) == merkle_root([]))
    check("different leaf order -> different root",
          merkle_root([b"a", b"b"]) != merkle_root([b"b", b"a"]))


# --- chain integrity --------------------------------------------------------

def test_chain_links_and_tamper_detection():
    a, b = Account(), Account()
    chain = Blockchain(initial_alloc={a.address: 100})
    chain.add_block([build_transaction(a, b.address, 10, nonce=0)])
    chain.add_block([build_transaction(a, b.address, 10, nonce=1)])
    check("well-formed chain is valid", chain.is_valid() is True)
    check("block links to its parent",
          chain.blocks[2].prev_hash == chain.blocks[1].hash)

    # Corrupt a committed state root; integrity check must fail.
    chain.blocks[1].state_root = "deadbeef" * 8
    check("tampered block is detected", chain.is_valid() is False)


def main():
    tests = [
        test_curve_group_law,
        test_signature_valid_and_forgery_rejected,
        test_transfer_updates_balances,
        test_replay_rejected,
        test_insufficient_funds_rejected,
        test_forged_field_rejected,
        test_wrong_nonce_ordering_rejected,
        test_state_root_deterministic_and_sensitive,
        test_merkle_basic,
        test_chain_links_and_tamper_detection,
    ]
    print("Running account-based-blockchain test suite")
    print("=" * 46)
    for t in tests:
        print("\n{}:".format(t.__name__))
        t()
    print("\n" + "=" * 46)
    print("ALL {} CHECKS PASSED".format(PASSED))


if __name__ == "__main__":
    main()
