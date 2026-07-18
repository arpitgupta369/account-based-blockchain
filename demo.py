"""
demo.py
=======

A narrated walkthrough of the account-based ledger:

  1. Fund accounts in genesis and print the initial state root.
  2. Mine a block of valid transfers; show balances and the CHANGED state root.
  3. Reject a REPLAYED transaction (stale nonce).
  4. Reject an INSUFFICIENT-FUNDS transaction.
  5. Reject a FORGED (tampered) transaction.

Run with:  python demo.py
"""

from chain import Account, Blockchain, build_transaction


LINE = "-" * 66


def show_balances(chain, accounts):
    for name, acct in accounts.items():
        st = chain.state.get(acct.address)
        print("  {:<6} {}  balance={:>4}  nonce={}".format(
            name, acct.address, st["balance"], st["nonce"]))


def main():
    print(LINE)
    print("ACCOUNT-BASED BLOCKCHAIN  --  Ethereum-style world state demo")
    print(LINE)

    # --- 1. keypairs + genesis allocation ---------------------------------
    alice, bob, carol = Account(), Account(), Account()
    accounts = {"alice": alice, "bob": bob, "carol": carol}

    chain = Blockchain(initial_alloc={
        alice.address: 100,
        bob.address: 50,
    })

    print("\n[1] Genesis funded. Initial world state:")
    show_balances(chain, accounts)
    root0 = chain.head.state_root
    print("    genesis state_root = {}".format(root0))

    # --- 2. a block of valid transfers ------------------------------------
    txs = [
        build_transaction(alice, bob.address, 30, nonce=0),    # alice -> bob 30
        build_transaction(bob, carol.address, 20, nonce=0),    # bob   -> carol 20
        build_transaction(alice, carol.address, 10, nonce=1),  # alice -> carol 10
    ]
    block, rejected = chain.add_block(txs)

    print("\n[2] Mined block #{} with {} transfers.".format(
        block.index, len(block.transactions)))
    show_balances(chain, accounts)
    root1 = chain.head.state_root
    print("    new state_root     = {}".format(root1))
    print("    state_root changed = {}".format(root0 != root1))
    # Expected: alice 100-30-10=60, bob 50+30-20=60, carol 0+20+10=30
    assert chain.state.get(alice.address)["balance"] == 60
    assert chain.state.get(bob.address)["balance"] == 60
    assert chain.state.get(carol.address)["balance"] == 30

    # --- 3. replay attack: resubmit alice's already-applied nonce-0 tx -----
    replay = build_transaction(alice, bob.address, 30, nonce=0)
    block2, rejected2 = chain.add_block([replay])
    print("\n[3] Replay attempt (alice nonce=0 again):")
    for tx, reason in rejected2:
        print("    REJECTED -> {}".format(reason))
    assert len(block2.transactions) == 0

    # --- 4. insufficient funds --------------------------------------------
    broke = build_transaction(alice, carol.address, 1000, nonce=2)
    block3, rejected3 = chain.add_block([broke])
    print("\n[4] Overspend attempt (alice sends 1000, has 60):")
    for tx, reason in rejected3:
        print("    REJECTED -> {}".format(reason))
    assert len(block3.transactions) == 0

    # --- 5. forged transaction: tamper with a signed field ----------------
    forged = build_transaction(alice, carol.address, 5, nonce=2)
    forged.value = 5000  # change the amount AFTER signing -> signature breaks
    block4, rejected4 = chain.add_block([forged])
    print("\n[5] Forgery attempt (edit value after signing):")
    for tx, reason in rejected4:
        print("    REJECTED -> {}".format(reason))
    assert len(block4.transactions) == 0

    # --- wrap up ----------------------------------------------------------
    print("\n" + LINE)
    print("Chain length      : {} blocks".format(len(chain.blocks)))
    print("Chain integrity   : {}".format("VALID" if chain.is_valid() else "BROKEN"))
    print("Final state_root  : {}".format(chain.head.state_root))
    print("All demo assertions passed.")
    print(LINE)


if __name__ == "__main__":
    main()
