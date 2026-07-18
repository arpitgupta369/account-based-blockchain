"""
merkle.py
=========

A minimal binary Merkle tree used to commit to the world state (the state
root) and to the list of transactions in a block.

A Merkle root is a single hash that fixes an entire ordered set of leaves:
change any leaf and the root changes, which is exactly the property Ethereum
uses so a block header can commit to the full account state in 32 bytes.

Simplification vs. Ethereum: real Ethereum commits account state with a
Merkle-PATRICIA trie (which also supports efficient key lookups and
inclusion proofs). Here we use a plain balanced binary Merkle tree over the
address-sorted leaves. The commitment property (root == fingerprint of the
whole set) is the same; only the tree shape differs.
"""

import hashlib


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def merkle_root(leaves) -> str:
    """Return the hex Merkle root of a list of leaf byte-strings.

    Odd layers duplicate the final node (Bitcoin-style) before pairing.
    An empty leaf set hashes to SHA-256("").
    """
    if not leaves:
        return _h(b"").hex()
    layer = [_h(leaf) for leaf in leaves]  # hash the leaves once up front
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])  # duplicate the last node on odd layers
        layer = [_h(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0].hex()
