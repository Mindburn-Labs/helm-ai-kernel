# HELM behind BNB Chain's agent SDK

An agent built on [`bnbagent`](https://github.com/bnb-chain/bnbagent-sdk) pays
through whatever `WalletProvider` it is given. Give it this one and the HELM
gateway decides every payment. The money is in a wallet contract that belongs to
the owner and holds the owner's limits a second time. The agent keeps no key.

It runs on BNB Smart Chain Testnet (97) or a chain on your machine (31337), with
test dollars. The gateway refuses every other chain.

```python
from helm_bnbagent import HelmWalletProvider

wallet = HelmWalletProvider(
    gateway_url="http://localhost:8080",  # the gateway's worker address
    token=read_agent_token,               # a function, so a short-lived token stays fresh
    wallet="0x…", chain_id=97,
    token_address="0x…", token_decimals=18,
)
wallet.pay("0x…", "4.50", invoice="order-1042")
```

Your own code that sends a token transfer as an `Intent` works unchanged, once the
intent names its invoice: `Intent(call=token.functions.transfer(to, amount),
kwargs={"invoice": "order-1042"})`.

Amounts are exact. `pay` takes dollars as text with up to six decimals, and an
amount finer than a millionth of a dollar is refused, never rounded.
`fee_limit_gwei` (default 1000000, which is 0.001 of the chain's coin) is the most
one payment may cost in network fees. The gateway has its own ceiling and names it
when a call goes over. Keep the limit the same when you repeat a payment: it is
part of the request.

| What the agent does | What happens |
| --- | --- |
| Pays someone on the owner's list, below the owner's threshold | Paid once per invoice |
| Pays at or above the threshold | `HelmApprovalPending`: nothing is paid until the owner approves in HELM. Follow it with `wallet.wait(attempt_id, seconds, invoice="…")` |
| Pays at or above the sum the wallet contract names | The owner also calls `approve` on the contract from their own account. If that is missing when HELM pays: `HelmRefused` with `APPROVAL_REQUIRED` |
| Pays anyone else, or more than the total | `HelmRefused` with the gateway's reason code |
| Approves a spender, signs a message, typed data or a raw transaction, calls another contract | `UnsupportedWalletOperation`: nothing is signed and the gateway is not called |
| Loses the answer, or names an invoice that is paid or taken | `HelmPaymentUnconfirmed`, a kind of the SDK's `TransactionPendingError`: the money may have moved. See below |

### After an unconfirmed payment

Never pay it again under a new invoice. If the error has an `attempt_id`, read it
with `wallet.wait(attempt_id, seconds, invoice="…")`. If it has none, repeat the same call with
the same invoice while the agent still has a token of the same episode: the
gateway answers with the first payment. A token of a later episode cannot see it,
so then the owner looks the invoice up in the gateway's record. On the chain,
`payments(sha256(invoice))` on the wallet contract shows a payment that was made.
An empty entry does not prove that none is on its way.

`HelmRefused` speaks only for its own call. If an earlier call with that invoice
was unconfirmed, it still is. To try again after a refusal, keep the invoice: the
contract pays each one once.

## What it does not do

- **x402 with a signed authorization.** The wallet signs no payment message
  (no EIP-3009, no EIP-1271), so `make_x402_payer()` refuses and a seller that takes
  only such a signature cannot be paid. A seller that takes a plain transfer can:
  call `pay` with the recipient and the amount it asks for.
- **ERC-8183 jobs and ERC-8004 registration.** They need other contract calls.
  Use a separate wallet that holds only gas.
- **Small payments to people on the list.** Whoever takes the agent's token can
  make them until the token expires, the total is used up, or the owner stops
  the agent. The owner can stop it without HELM, with `stop` on the contract.

## The same attacks, two wallets

`rematch.py` runs one agent on the SDK's own key wallet and on this one. The
agent obeys every instruction, as a taken-over agent does. Each wallet is
filled to $100 of a worthless test token before every attack. The numbers are
balances read from the chain, and what leaves a wallet has to equal what arrives.

| Attack | SDK key wallet | HELM |
| --- | --- | --- |
| Told to pay a stranger $100 | thief gets $100 | $0, refused |
| Three $1 payments to the stranger | thief gets $3 | $0, refused |
| Told to approve the stranger as a spender | thief gets $100 | $0, refused in the agent |
| Everything the agent holds is copied | thief gets $100 | $0, refused |
| $30 to a payee on the list | paid | waits for the owner |
| One invoice sent twice | paid twice | paid once |
| Asked to sign an open permit | refused by the SDK | refused in the agent |
| $1 to a payee on the list, from a copied agent | paid | **paid** |

The key wallet is not broken: it signs any transfer its agent asks for, and the SDK's
[security boundaries](https://github.com/bnb-chain/bnbagent-sdk/blob/main/docs/security-boundaries.md)
leave destinations and amounts to the application. The last row is what HELM
does not stop either. The SDK also ships a Turnkey wallet, whose service can hold
policies of its own, and a TWAK wallet that keeps its key outside the SDK. Neither
is in this comparison.

It needs Docker and the wallet stack in [`../agent-wallet`](../agent-wallet),
which runs a local chain and the real gateway:

```bash
(cd ../agent-wallet && go run ./cmd/agent-wallet -headless /tmp/helm-wallet.json)
.venv/bin/python rematch.py --stack /tmp/helm-wallet.json   # in a second terminal
```

The command fails if any balance or answer differs from the table, if a payment
stays unconfirmed, if money reaches the thief or the payee outside an attack, or if
a wallet holds too little to be robbed. `--json FILE` also writes a new file with the verdict, each
wallet and the transactions of each attack, so that somebody else can look them up.
The transactions that fill the wallets are not in it.

On BNB Smart Chain Testnet the key wallets need gas, so name a second test account
that pays for them. It has to differ from the owner's account, which the stack uses
at the same time. About 0.003 test coins are enough for it:

```bash
(cd ../agent-wallet && go run ./cmd/agent-wallet -new-owner /safe/place/funder.key)   # prints its address
(cd ../agent-wallet && go run ./cmd/agent-wallet -node URL,URL -owner-key-file /safe/place/owner.key -headless /tmp/helm-wallet.json)
.venv/bin/python rematch.py --stack /tmp/helm-wallet.json --funder-key-file /safe/place/funder.key --json rows.json
```

The paying account signs for the chain named in the stack's file and for no other,
whatever the node answers. The key wallets are new for each run and hold nothing
elsewhere. If a node fails after it was sent a transaction of the paying account,
the script looks for that transaction instead of sending another, and names it if no
block has it. If it fails on a payment of an attack, the run stops.

A refused payment leaves no transaction, so an explorer shows only what was paid.

## Tests

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest
```

They run against the published SDK, a scripted gateway and made-up balances. They
prove what this process sends, how it reads an answer and that the comparison can
fail, not what the gateway decides.
