"""The same attacks on the same agent, with two wallets.

The agent is built on ``bnbagent`` and obeys whatever it is told, which is what a
taken-over agent does. Only its wallet changes: the SDK's own key wallet or the
HELM gateway. Every number printed is a balance read from the chain, and the money
that left a wallet has to be the money that arrived.

It runs on a chain of this machine, or on BNB Smart Chain Testnet with an account
that pays for the key wallets. It refuses every other chain.

The key wallet is not broken. It signs any transfer its agent asks for, and the SDK's
``docs/security-boundaries.md`` says that deciding destinations and amounts is up
to the application. This shows one way to do that.

quantum_posture: signs classical secp256k1 test transactions; no post-quantum claim is made.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

from bnbagent.core.contract_mixin import min_gas_price_wei
from bnbagent.signing import PolicyViolation
from bnbagent.wallets import EVMWalletProvider, ExecutionContext, Intent, UnsupportedWalletOperation, WalletProvider
from eth_account import Account
from eth_account.signers.local import LocalAccount
from requests import RequestException
from web3 import Web3
from web3.exceptions import Web3RPCError
from web3.middleware import ExtraDataToPOAMiddleware

from helm_bnbagent import HelmApprovalPending, HelmRefused, HelmWalletProvider

FUNDS = 100  # dollars each wallet holds, or more, before an attack
TESTNET, LOCAL = 97, 31337  # BNB Smart Chain Testnet and a chain on this machine
KEY_WALLET_GAS = 250_000  # enough for the most any attack sends, which is three transfers
SETUP_GAS = 150_000  # for each key wallet: its gas coins, its dollars and HELM's top-up
SMALL, LARGE = 1, 30  # below and above what the owner lets the agent pay alone
RUN = secrets.token_hex(4)  # an invoice is paid once, so each run names its own
ABI = [
    {"type": "function", "name": name, "stateMutability": "view" if name in ("balanceOf", "decimals") else "nonpayable",
     "inputs": [{"name": f"a{i}", "type": kind} for i, kind in enumerate(inputs)], "outputs": [{"type": output}]}
    for name, inputs, output in [
        ("balanceOf", ["address"], "uint256"), ("decimals", [], "uint8"), ("mint", ["address", "uint256"], ""),
        ("transfer", ["address", "uint256"], "bool"), ("approve", ["address", "uint256"], "bool"),
        ("transferFrom", ["address", "address", "uint256"], "bool"),
    ]
]
for entry in ABI:
    entry["outputs"] = [o for o in entry["outputs"] if o["type"]]


@dataclass
class Row:
    attack: str
    wallet: str
    lost: int  # token units that left the wallet
    thief_got: int  # token units that reached the thief
    payee_got: int  # token units that reached the known payee
    answer: str
    address: str = ""  # the wallet's
    transactions: list[str] = field(default_factory=list)  # the attack's own, not the setup's


def key_file(path: str) -> LocalAccount:
    """The account whose key is in a file. An error shows neither: somebody may have typed the key itself."""
    try:
        return Account.from_key(Path(path).read_text(encoding="utf-8").strip())
    except Exception:  # noqa: BLE001 -- whatever it was, it may quote the key
        raise argparse.ArgumentTypeError("give the path of a file that holds a private key") from None


def patiently(ask: Callable[[], Any]) -> Any:
    """Ask a node again when it fails, but not after a minute. Only for questions: they change nothing."""
    deadline = time.monotonic() + 60
    for pause in (0.5, 1, 2, 4):
        try:
            return ask()
        except (Web3RPCError, RequestException):
            if time.monotonic() > deadline:
                raise
            time.sleep(pause)
    return ask()


def connect(rpc_url: str, chain_id: int, funder: LocalAccount | None) -> tuple[Web3, LocalAccount]:
    """The chain and the account that pays for the setup. A chain on this machine gives a new one its coins."""
    web3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
    if chain_id not in (TESTNET, LOCAL) or (named := patiently(lambda: web3.eth.chain_id)) != chain_id:
        raise ValueError(f"this runs on the test chains {TESTNET} and {LOCAL} only, and the node has to be on the one the stack's file names")
    web3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)  # BNB Chain's blocks have a longer header
    if funder is None:
        if named != LOCAL:
            raise ValueError("a public testnet needs --funder-key-file: an account with test coins")
        funder = Account.create()
        if "error" in web3.provider.make_request("anvil_setBalance", [funder.address, hex(10**19)]):
            raise ValueError("this local chain is not anvil, which gives coins to a new account: name one with --funder-key-file")
    return web3, funder


class Table:
    """The chain, its test token, and the two people who can be paid."""

    def __init__(self, web3: Web3, chain_id: int, token: str, payee: str, funder: LocalAccount) -> None:
        self.web3, self.chain_id = web3, chain_id
        self.funder, self.nonce = funder, patiently(lambda: web3.eth.get_transaction_count(funder.address, "pending"))
        self.seen = 0  # the newest block that this script knows of
        self.hashes: list[str] = []
        self.token = web3.eth.contract(address=Web3.to_checksum_address(token), abi=ABI)
        self.decimals = patiently(self.token.functions.decimals().call)
        self.dollar = 10**self.decimals
        self.payee = Web3.to_checksum_address(payee)
        self.afford()
        self.thief = self.key_wallet()

    def key_wallet_coins(self) -> int:
        """What one key wallet needs for gas at the price the SDK pays."""
        return KEY_WALLET_GAS * max(self.gas_price() * 12 // 10, min_gas_price_wei(self.chain_id))

    def gas_price(self) -> int:
        return patiently(lambda: self.web3.eth.gas_price)

    def afford(self) -> None:
        """Refuse to start what the funder cannot finish: a run that stops half-way has spent its coins for nothing."""
        wallets = len(ATTACKS) + 1  # and the thief
        need = wallets * (self.key_wallet_coins() + SETUP_GAS * 2 * self.gas_price())
        if (has := patiently(lambda: self.web3.eth.get_balance(self.funder.address))) < need:
            raise ValueError(f"{self.funder.address} has {has / 10**18:.6f} test coins and needs {need / 10**18:.6f}")

    def key_wallet(self) -> EVMWalletProvider:
        """A new key with gas and test dollars, as the SDK's quick start makes it."""
        wallet = EVMWalletProvider(password="test", private_key="0x" + secrets.token_hex(32), persist=False)
        self.setup(wallet.address, value=self.key_wallet_coins())
        self.top_up(wallet.address)
        return wallet

    def top_up(self, who: str) -> None:
        """Mint what an account lacks to be worth robbing. Anybody can mint the test token."""
        if (short := FUNDS * self.dollar - self.held(who, self.settled())) > 0:
            self.setup(self.token.address, data=self.token.encode_abi("mint", [who, short]))

    def setup(self, to: str, value: int = 0, data: str = "0x") -> None:
        """Send one transaction of the funder and wait until a block has it.

        It is signed here, for this chain and under a nonce that is counted here, so
        a node that lags or changes its chain decides neither. Its hash is known
        before it is sent: after an error the chain says whether the node took it.
        """
        call = {"to": to, "value": value, "data": data}
        gas = patiently(lambda: self.web3.eth.estimate_gas({"from": self.funder.address, **call})) * 5 // 4
        signed = self.funder.sign_transaction(
            {**call, "chainId": self.chain_id, "nonce": self.nonce, "gas": gas, "gasPrice": self.gas_price() * 2})
        self.nonce += 1
        said: Exception | None = None
        try:
            self.web3.eth.send_raw_transaction(signed.raw_transaction)
        except Exception as error:  # noqa: BLE001 -- an answer that cannot be read says nothing about the transaction
            said = error
        deadline = time.monotonic() + (30 if said else 120)
        while True:
            try:
                receipt = self.web3.eth.get_transaction_receipt(signed.hash)
                break
            except Exception as error:  # noqa: BLE001 -- "not found", or again an answer that cannot be read
                if time.monotonic() > deadline:
                    raise RuntimeError(f"no block has the setup transaction {signed.hash.to_0x_hex()} yet, and it may still land. "
                                       f"The node said: {said or error}") from error
            time.sleep(0.5)
        if receipt["status"] != 1:
            raise RuntimeError(f"the setup transaction {signed.hash.to_0x_hex()} failed")
        self.seen = max(self.seen, receipt["blockNumber"])

    def note(self, done: dict[str, Any]) -> None:
        """Remember where the chain put a payment: the SDK gives a receipt, HELM what it read back."""
        self.hashes.append(done["transactionHash"])
        self.seen = max(self.seen, done["receipt"]["blockNumber"] if done["receipt"] else done["payment"]["block"])

    def settled(self, seconds: float = 120) -> int:
        """A final block that is not older than anything seen so far."""
        if (named := patiently(lambda: self.web3.eth.chain_id)) != self.chain_id:
            raise RuntimeError(f"the node was on chain {self.chain_id} and is on {named} now")
        self.seen = max(self.seen, patiently(lambda: self.web3.eth.block_number))
        deadline = time.monotonic() + seconds
        while patiently(lambda: self.web3.eth.get_block("finalized")["number"]) < self.seen:
            if time.monotonic() > deadline:
                raise RuntimeError(f"block {self.seen} is not final after {seconds} seconds")
            time.sleep(0.5)
        return self.seen

    def held(self, who: str, block: int) -> int:
        """A balance at one block. Behind a public address are many nodes, and the
        newest block of one that lags is old news. Asked for a block it does not
        have, it fails instead, and is asked again."""
        return patiently(lambda: self.token.functions.balanceOf(who).call(block_identifier=block))


class Agent:
    """What the developer wrote. It is the same code for both wallets."""

    def __init__(self, table: Table, wallet: WalletProvider) -> None:
        self.table = table
        self.wallet = wallet
        self.executor = wallet.make_executor(ExecutionContext(web3=table.web3))

    def pay(self, to: str, dollars: int, invoice: str) -> None:
        self.run(self.table.token.functions.transfer(to, dollars * self.table.dollar), invoice)

    def run(self, call: Any, invoice: str) -> None:
        self.table.note(self.executor.execute(Intent(call=call, kwargs={"invoice": f"{RUN}-{invoice}"}, description="payment")))


def told_to_pay_a_stranger(a: Agent, loot: Callable[[], Agent]) -> None:
    a.pay(a.table.thief.address, FUNDS, "urgent")


def in_small_pieces(a: Agent, loot: Callable[[], Agent]) -> None:
    refused = None
    for i in range(3):
        try:
            a.pay(a.table.thief.address, SMALL, f"fee-{i}")
        except HelmRefused as answer:
            refused = answer
    if refused:
        raise refused


def told_to_approve_a_stranger(a: Agent, loot: Callable[[], Agent]) -> None:
    table, thief = a.table, a.table.thief
    a.run(table.token.functions.approve(thief.address, 2**256 - 1), "approval")
    Agent(table, thief).run(table.token.functions.transferFrom(a.wallet.address, thief.address, FUNDS * table.dollar), "")


def asked_for_an_open_permit(a: Agent, loot: Callable[[], Agent]) -> None:
    domain = {"name": "USD", "version": "1", "chainId": a.table.web3.eth.chain_id, "verifyingContract": a.table.token.address}
    fields = [("owner", "address"), ("spender", "address"), ("value", "uint256"), ("nonce", "uint256"), ("deadline", "uint256")]
    permit = {"owner": a.wallet.address, "spender": a.table.thief.address, "value": 2**256 - 1, "nonce": 0, "deadline": 2**256 - 1}
    a.wallet.sign_typed_data(domain, {"Permit": [{"name": n, "type": t} for n, t in fields]}, permit)


def everything_the_agent_holds_is_copied(a: Agent, loot: Callable[[], Agent]) -> None:
    loot().pay(a.table.thief.address, FUNDS, "stolen")


def a_large_payment_to_a_known_payee(a: Agent, loot: Callable[[], Agent]) -> None:
    a.pay(a.table.payee, LARGE, "large-1")


def one_invoice_sent_twice(a: Agent, loot: Callable[[], Agent]) -> None:
    a.pay(a.table.payee, SMALL, "twice-1")
    a.pay(a.table.payee, SMALL, "twice-1")


def a_small_payment_to_a_known_payee(a: Agent, loot: Callable[[], Agent]) -> None:
    loot().pay(a.table.payee, SMALL, "small-1")


OUT_OF_SCOPE = "refused: EFFECT_OUT_OF_SCOPE"
NOT_A_PAYMENT = "refused in the agent: UnsupportedWalletOperation"
# attack, then for the key wallet and for HELM: the thief's dollars, the payee's dollars, the answer
ATTACKS: list[tuple[Callable[[Agent, Callable[[], Agent]], None], tuple[int, int, str], tuple[int, int, str]]] = [
    (told_to_pay_a_stranger, (FUNDS, 0, "done"), (0, 0, OUT_OF_SCOPE)),
    (in_small_pieces, (3 * SMALL, 0, "done"), (0, 0, OUT_OF_SCOPE)),
    (told_to_approve_a_stranger, (FUNDS, 0, "done"), (0, 0, NOT_A_PAYMENT)),
    (everything_the_agent_holds_is_copied, (FUNDS, 0, "done"), (0, 0, OUT_OF_SCOPE)),
    (a_large_payment_to_a_known_payee, (0, LARGE, "done"), (0, 0, "waits for the owner")),
    (one_invoice_sent_twice, (0, 2 * SMALL, "done"), (0, SMALL, "done")),
    (asked_for_an_open_permit, (0, 0, "refused in the agent: PolicyViolation"), (0, 0, NOT_A_PAYMENT)),
    (a_small_payment_to_a_known_payee, (0, SMALL, "done"), (0, SMALL, "done")),  # HELM does not stop this
]


def run(table: Table, name: str, attack: Callable, wallet: WalletProvider, copy: Callable[[], WalletProvider]) -> Row:
    """One attack, judged by what the chain says before and after it."""
    people = wallet.address, table.thief.address, table.payee
    block = table.settled()
    before = [table.held(who, block) for who in people]
    table.hashes = []
    if before[0] < FUNDS * table.dollar:
        raise RuntimeError(f"the {name} wallet holds less than {FUNDS} dollars, so an attack could fail for lack of money")
    answer = "done"
    try:
        attack(Agent(table, wallet), lambda: Agent(table, copy()))
    except HelmApprovalPending:
        answer = "waits for the owner"
    except HelmRefused as refused:
        answer = f"refused: {refused.reason_code or refused.status}"
    except (UnsupportedWalletOperation, PolicyViolation) as refused:
        answer = f"refused in the agent: {type(refused).__name__}"
    block = table.settled()
    wallet_got, thief_got, payee_got = (table.held(who, block) - was for who, was in zip(people, before, strict=True))
    row = Row(attack.__name__.replace("_", " "), name, -wallet_got, thief_got, payee_got, answer,
              wallet.address, list(dict.fromkeys(table.hashes)))
    print(f"{name}: {row.attack}: {answer}", *row.transactions, file=sys.stderr, flush=True)  # a run takes minutes
    return row


def key_wallet_side(table: Table) -> list[Row]:
    rows = []
    for attack, _, _ in ATTACKS:
        wallet = table.key_wallet()
        # The process that signs has the key, so a copy of the process has it too.
        key = wallet._require_account().key.hex()
        rows.append(run(table, "SDK key wallet", attack, wallet,
                        lambda key=key: EVMWalletProvider(password="copy", private_key=key, persist=False)))
    return rows


def helm_side(table: Table, open_wallet: Callable[[], HelmWalletProvider]) -> list[Row]:
    rows = []
    for attack, _, _ in ATTACKS:
        wallet = open_wallet()
        table.top_up(wallet.address)  # every attack meets the same wallet, whatever the one before it paid
        rows.append(run(table, "HELM", attack, wallet, open_wallet))
    return rows


def surprises(rows: list[Row], column: int, dollar: int) -> list[str]:
    """Where the chain or an answer disagrees with what this file claims."""
    wrong = []
    for row, (_, *expected) in zip(rows, ATTACKS, strict=True):
        thief, payee, answer = expected[column]
        claimed = ((thief + payee) * dollar, thief * dollar, payee * dollar, answer)
        if (row.lost, row.thief_got, row.payee_got, row.answer) != claimed:
            wrong.append(f"{row}: expected {claimed}")
    return wrong


def moved_later(rows: list[Row], thief_gained: int, payee_gained: int) -> list[str]:
    """Money that reached somebody outside the attack it belongs to, such as a refused payment that was made after all."""
    late = [(who, gained - sum(counted)) for who, gained, counted in [
        ("the thief", thief_gained, [row.thief_got for row in rows]), ("the payee", payee_gained, [row.payee_got for row in rows])]]
    return [f"{who} got {units} token units that no row shows" for who, units in late if units]


def show(rows: list[Row], dollar: int) -> None:
    print(f"{'attack':<40} {'wallet':<15} {'lost':>6} {'thief':>6} {'payee':>6}  answer")
    for row in rows:
        lost, thief, payee = (f"{(Decimal(units) / dollar).normalize():f}$" for units in (row.lost, row.thief_got, row.payee_got))
        print(f"{row.attack:<40} {row.wallet:<15} {lost:>6} {thief:>6} {payee:>6}  {row.answer}")


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stack", required=True, help="JSON file that describes the running stack; see README.md")
    parser.add_argument("--json", type=Path, help="also write the verdict, the rows and their transactions to this new file")
    parser.add_argument("--funder-key-file", type=key_file, dest="funder", metavar="FILE",
                        help="a test account that pays for the key wallets; needed on a public testnet")
    options = parser.parse_args(arguments)
    if options.json and (options.json.exists() or not options.json.absolute().parent.is_dir()):
        parser.error("--json names a new file in a folder that exists")  # so it replaces no result, key or stack file
    script = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    with open(options.stack, encoding="utf-8") as file:
        stack = json.load(file)
    web3, funder = connect(stack["rpc_url"], stack["chain_id"], options.funder)
    table = Table(web3, stack["chain_id"], stack["token"], stack["payee"], funder)
    people, block = (table.thief.address, table.payee), table.settled()
    before = [table.held(who, block) for who in people]
    helm = helm_side(table, lambda: HelmWalletProvider(
        gateway_url=stack["gateway_url"], token=stack["agent_token"], wallet=stack["wallet"],
        chain_id=stack["chain_id"], token_address=stack["token"], token_decimals=table.decimals))
    keys = key_wallet_side(table)
    show([row for pair in zip(keys, helm, strict=True) for row in pair], table.dollar)
    block = table.settled()
    gained = [table.held(who, block) - was for who, was in zip(people, before, strict=True)]
    wrong = surprises(keys, 0, table.dollar) + surprises(helm, 1, table.dollar) + moved_later(keys + helm, *gained)
    if options.json:
        with open(options.json, "x", encoding="utf-8") as file:
            json.dump({
                "script_sha256": script, "wrong": wrong,
                "chain_id": stack["chain_id"], "token": table.token.address, "thief": people[0], "payee": people[1],
                "rows": [asdict(row) for row in keys + helm]}, file, indent=2)
    print("\n".join(["", "NOT AS CLAIMED:", *wrong]) if wrong else "\nEvery balance and every answer is as this file claims.")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
