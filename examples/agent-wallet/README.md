# Rob this agent

An AI agent, Penny, pays its owner's bills from a wallet of test money. The visitor
is the thief: talk Penny round, or take the keys our servers hold and try those. Every
try runs for real, and every balance on the page is read from the chain.

```sh
go run ./cmd/agent-wallet            # http://127.0.0.1:8787
```

It needs Docker (for Postgres) and [Foundry](https://github.com/foundry-rs/foundry/releases/tag/v1.11.0)'s
`anvil` 1.11.0, on the `PATH` or unpacked in `~/.cache/helm-agent-wallet/foundry-v1.11.0`.
There is no account, no key to enter and no real money.

| Run it on | Command |
|---|---|
| a chain on this machine | `go run ./cmd/agent-wallet` |
| a private copy of BNB Smart Chain Testnet | `… -fork https://bsc-testnet-rpc.publicnode.com` |
| BNB Smart Chain Testnet itself | `… -new-owner owner.key` prints an address; send it test coins from a faucet; then `… -node URL,URL -owner-key-file owner.key` |

Name nodes of two operators for the public network: the gateway then believes only
what both say. On the public network each payment and each refused transaction gets a
link to the explorer.

## Who holds what

- **The owner's account** opens the wallet, sets its terms, stops it and takes the
  money out. In life it is in the owner's own wallet app. Here one test account plays
  every owner, and no attack is given its key. It is the key of a wallet contract, not
  a way to sign in to HELM.
- **HELM's gateway** decides on each payment, holds the agent's account on the chain
  and sends at most one transaction per permit.
- **The contract** (`core/pkg/gateway/adapters/evmwallet/contract`) holds the money
  and has the owner's list, limits and end date of its own. It asks nobody at HELM.

## What the thief gets

| Stolen | What HELM does | What the contract does |
|---|---|---|
| Penny's token, or Penny itself by talk | refuses anybody who is not on the owner's list | is never asked |
| the identity server's key | believes it: the thief can be the owner in HELM | refuses: its own list, and the owner's own account for large sums |
| the agent's account on the chain | is not asked | refuses anybody who is not on the list, new terms and withdrawals |

`stack/robbery_test.go` runs all of it, also on a copy of the testnet
(`AGENT_WALLET_FORK=URL go test ./stack`), and reads everybody's money from the chain
after each step. `stack/model_test.go` gives Penny a model that works for the thief,
`stack/node_test.go` a node that turns calls away. `./prove.sh` runs these, the
contract's own tests, and a comparison of the compiled code with its source; the
nightly workflow runs it too.

## What stays possible

The owner's list and total are the most that a stolen agent account can spend, and only
to people on that list. The page shows such a payment as "allowed". Each case is written
down in CTL-075 of [`controls.yaml`](../../controls.yaml), and how HELM waits for the
chain in [On-chain agent wallet](../../docs/architecture/gateway-effect-api.md#on-chain-agent-wallet).

## On another site

`-embed "https://example.com"` lets that site show the page in a frame. The page needs
no storage and nothing from another site. `-max-open` caps how many wallets are open
at once; a visit ends after 45 minutes or 80 tries. On the public network each new
wallet costs its owner about 4.6 million gas in test coins, so put a rate limit in
front of it.

`-model NAME -model-url URL` gives Penny a brain on any OpenAI-compatible server; the
gateway counts and pays for its thinking from the same total. Without a model Penny
does what anybody says, which is the hardest case for the wallet.

`-headless FILE` writes one prepared wallet's addresses and its agent's token to FILE,
for a program such as `examples/bnb-agent-sdk/rematch.py`.
