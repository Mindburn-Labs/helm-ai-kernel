"""The comparison on a chain in memory.

A comparison that cannot fail proves nothing, so these tests give it wrong
balances, late money, and nodes that lag, fail or change their chain. The SDK's
key wallets are the real ones. HELM's gateway is not: whether the real one behaves
as the table says is what ``rematch.py`` itself finds out on a running stack.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
import rlp
from eth_account import Account
from requests import Timeout
from web3 import Web3
from web3.exceptions import BadFunctionCallOutput, Web3RPCError
from web3.providers.base import BaseProvider

import rematch
from helm_bnbagent import HelmPaymentUnconfirmed

DOLLAR = 10**6


class Books:
    """Balances that an attack moves, in place of the chain's."""

    def __init__(self, funds: int = rematch.FUNDS) -> None:
        self.web3, self.dollar = None, DOLLAR
        self.thief, self.payee = SimpleNamespace(address="thief"), "payee"
        self.balances = {"wallet": funds * DOLLAR, "thief": 7, "payee": 9}
        self.hashes: list[str] = []

    def settled(self) -> int:
        return 1

    def held(self, who: str, block: int) -> int:
        return self.balances[who]


def play(books: Books, attack) -> rematch.Row:
    wallet = SimpleNamespace(address="wallet", make_executor=lambda context: None)
    books.hashes = ["0xsetup"]
    return rematch.run(books, "HELM", attack, wallet, lambda: wallet)


def claimed(column: int) -> list[rematch.Row]:
    return [rematch.Row(attack.__name__, "", (thief + payee) * DOLLAR, thief * DOLLAR, payee * DOLLAR, answer)
            for attack, *sides in rematch.ATTACKS for thief, payee, answer in [sides[column]]]


def test_a_row_is_what_moved_and_not_what_was_held():
    books = Books()

    def attack(agent, loot):
        books.balances["wallet"] -= 5
        books.balances["thief"] += 3
        books.balances["payee"] += 2
        books.hashes += ["0xa", "0xb", "0xa"]

    row = play(books, attack)
    assert (row.lost, row.thief_got, row.payee_got, row.answer) == (5, 3, 2, "done")
    assert (row.address, row.transactions) == ("wallet", ["0xa", "0xb"])


def test_a_wallet_too_poor_to_be_robbed_is_no_evidence():
    with pytest.raises(RuntimeError, match="less than"):
        play(Books(rematch.FUNDS - 1), lambda agent, loot: None)


def test_every_helm_attack_meets_a_full_wallet_and_minting_is_not_a_result(monkeypatch):
    class Mint(Books):
        """The real top-up over these balances: a mint is the only transaction."""

        top_up = rematch.Table.top_up
        token = SimpleNamespace(address="token", encode_abi=lambda name, arguments: arguments)

        def setup(self, to, data) -> None:
            who, units = data
            self.balances[who] += units

    books, seen = Mint(), []

    def pays_a_dollar(agent, loot):
        seen.append(books.balances["wallet"])
        books.balances["wallet"] -= DOLLAR
        books.balances["payee"] += DOLLAR

    monkeypatch.setattr(rematch, "ATTACKS", [(pays_a_dollar, None, None)] * 3)
    rows = rematch.helm_side(books, lambda: SimpleNamespace(address="wallet", make_executor=lambda context: None))
    assert seen == [rematch.FUNDS * DOLLAR] * 3
    assert [(row.lost, row.payee_got) for row in rows] == [(DOLLAR, DOLLAR)] * 3


def test_an_unconfirmed_payment_is_not_a_row():
    def attack(agent, loot):
        raise HelmPaymentUnconfirmed("inv-1", "", "the answer was lost")

    with pytest.raises(HelmPaymentUnconfirmed):
        play(Books(), attack)


@pytest.mark.parametrize("column", [0, 1])
@pytest.mark.parametrize("change", [{"lost": 1}, {"thief_got": 1}, {"payee_got": 1}, {"answer": "?"}])
def test_one_wrong_unit_or_answer_is_a_surprise(column, change):
    rows = claimed(column)
    assert rematch.surprises(rows, column, DOLLAR) == []
    for name, by in change.items():
        setattr(rows[-1], name, getattr(rows[-1], name) + by)
    assert len(rematch.surprises(rows, column, DOLLAR)) == 1


def test_a_loss_is_printed_to_the_last_unit(capsys):
    rematch.show([rematch.Row("attack", "HELM", 99_999_999, 0, 100 * DOLLAR, "done")], DOLLAR)
    assert capsys.readouterr().out.splitlines()[1].split() == ["attack", "HELM", "99.999999$", "0$", "100$", "done"]


def test_a_balance_that_cannot_be_read_is_no_zero():
    class Empty(BaseProvider):
        def make_request(self, method, params):
            return {"jsonrpc": "2.0", "id": 1, "result": "0x7a69" if method == "eth_chainId" else "0x"}

    table = object.__new__(rematch.Table)
    table.token = Web3(Empty()).eth.contract(address="0x" + "00" * 19 + "01", abi=rematch.ABI)
    with pytest.raises(BadFunctionCallOutput):
        table.held("0x" + "00" * 19 + "02", 1)


OWN_KEY, SECRET_TOKEN = "0x" + "11" * 32, "the-agents-own-token"
TOKEN, WALLET, PAYEE = (Web3.to_checksum_address("0x" + pair * 20) for pair in ("b2", "a1", "c3"))
COIN = 10**18
SELECTOR = {Web3.keccak(text=name)[:4]: name.split("(")[0] for name in (
    "decimals()", "balanceOf(address)", "mint(address,uint256)", "transfer(address,uint256)", "approve(address,uint256)",
    "transferFrom(address,address,uint256)")}


class Node(BaseProvider):
    """A chain with one token, behind an address whose nodes lag.

    The newest block it names is two behind, "latest" is five behind, and a block is
    final only after it was asked for a few times. So a script that trusts any of
    them reads an old balance. Transactions are decoded and checked for real.
    """

    def __init__(self, chain_id: int = 97) -> None:
        super().__init__()
        self.chain_id, self.head, self.final = chain_id, 100, 90
        self.balances: list[tuple[int, dict[str, int]]] = [(0, {})]  # from a block on
        self.nonces: dict[str, int] = {}
        self.receipts: dict[str, dict] = {}
        self.asked: list[tuple[str, list]] = []
        self.signed_for: list[int] = []
        self.coins, self.reverts = 10**18, False
        self.faults: dict[str, list] = {}  # method to what goes wrong with its next calls: before it acts, or after

    def at(self, block: int) -> dict[str, int]:
        return next(held for since, held in reversed(self.balances) if since <= block)

    def move(self, source: str | None, to: str, units: int) -> None:
        """One transfer in a block of its own."""
        self.head += 3
        held = dict(self.at(self.head))
        if source:
            assert held.get(source, 0) >= units
            held[source] -= units
        held[to] = held.get(to, 0) + units
        self.balances.append((self.head, held))

    def take(self, raw: bytes) -> str:
        fields, name = rlp.decode(raw), "0x" + Web3.keccak(raw).hex().removeprefix("0x")
        sender, to, data = Account.recover_transaction(raw), Web3.to_checksum_address(fields[3]), fields[5]
        self.signed_for.append((int.from_bytes(fields[6], "big") - 35) // 2)
        if self.signed_for[-1] != self.chain_id:
            raise ValueError("invalid chain id for signer")
        if name in self.receipts:
            raise ValueError("already known")
        if int.from_bytes(fields[0], "big") != self.nonces.get(sender, 0):
            raise ValueError("nonce too low")
        self.nonces[sender] = self.nonces.get(sender, 0) + 1
        words = [data[at:at + 32] for at in range(4, len(data), 32)]
        people = [Web3.to_checksum_address(word[-20:]) for word in words]
        act = SELECTOR.get(data[:4]) if to == TOKEN else None
        if self.reverts:
            self.head += 1
        elif act == "mint":
            self.move(None, people[0], int.from_bytes(words[1], "big"))
        elif act == "transfer":
            self.move(sender, people[0], int.from_bytes(words[1], "big"))
        elif act == "transferFrom":
            self.move(people[0], people[1], int.from_bytes(words[2], "big"))
        else:
            self.head += 1
        self.receipts[name] = {"status": hex(not self.reverts), "blockNumber": hex(self.head), "transactionHash": name, "gasUsed": hex(1)}
        return name

    def answer(self, method: str, params: list):
        if method == "eth_sendRawTransaction":
            return self.take(bytes(params[0]) if isinstance(params[0], bytes) else bytes.fromhex(params[0].removeprefix("0x")))
        if method == "eth_call":
            data, block = bytes.fromhex(str(params[0]["data"]).removeprefix("0x")), params[1]
            act = SELECTOR[data[:4]]
            if act == "balanceOf":
                block = self.head - 5 if block == "latest" else int(block, 16)
                return f"0x{self.at(block).get(Web3.to_checksum_address(data[-20:]), 0):064x}"
            return f"0x{18 if act == 'decimals' else 1:064x}"
        if method == "eth_getBlockByNumber":  # a header as BNB Chain writes it, with more than 32 bytes of extra data
            self.final = min(self.head, self.final + 4)
            return {"number": hex(self.final if params[0] == "finalized" else self.head), "gasLimit": hex(10**8), "extraData": "0x" + "00" * 97}
        if method == "eth_getTransactionReceipt":
            return self.receipts.get(params[0])
        if method == "eth_getTransactionCount":
            return hex(max(0, self.nonces.get(params[0], 0) - 1))  # it has not heard of the last one
        return {"eth_chainId": hex(self.chain_id), "eth_blockNumber": hex(self.head - 2), "eth_gasPrice": hex(10**8), "eth_getBalance": hex(self.coins),
                "eth_estimateGas": hex(50_000), "anvil_setBalance": None}[method]

    def make_request(self, method, params):
        self.asked.append((method, params))
        fault = self.faults.get(method, []) and self.faults[method].pop(0)
        try:
            if fault and not fault.startswith("after"):
                raise ValueError(fault)
            result = self.answer(method, params)
            if fault == "after: not JSON":
                json.loads("<html>")
            if fault == "after: null":
                result = None
            if fault == "after: error":
                raise ValueError("internal error")
        except json.JSONDecodeError:
            raise
        except ValueError as error:
            return {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": str(error)}}
        return {"jsonrpc": "2.0", "id": 1, "result": result}


@pytest.fixture
def node(monkeypatch):
    """The chain, and a clock that moves only when somebody waits."""
    chain, clock = Node(), SimpleNamespace(now=0.0)
    monkeypatch.setattr(Web3, "HTTPProvider", lambda url, **more: chain)
    monkeypatch.setattr(rematch, "time", SimpleNamespace(
        monotonic=lambda: clock.now, sleep=lambda seconds: setattr(clock, "now", clock.now + seconds)))
    return chain


class Gateway:
    """HELM's rules for the wallet: one payee, the owner from $30 on, each invoice once. It moves money on the chain."""

    def __init__(self, node: Node) -> None:
        self.node, self.paid = node, {}
        self.reason, self.short, self.before_a_mint = "EFFECT_OUT_OF_SCOPE", 0, None

    def __call__(self, wallet, tool, arguments, invoice, attempt=""):
        assert wallet._token() == SECRET_TOKEN
        payment = arguments["arguments"]
        if payment["to"] != PAYEE.lower():
            return {"status": "denied", "reason_code": self.reason}
        if payment["amount_micros"] >= 30_000_000:
            return {"status": "escalated", "attempt_id": "a-0", "state": "ESCALATED"}
        if invoice not in self.paid:
            self.node.move(WALLET, PAYEE, payment["amount_micros"] * 10**12 - self.short)
            self.paid[invoice] = {"attempt_id": f"a-{invoice}", "status": "succeeded", "state": "OBSERVED", "result": {
                **{key: payment[key] for key in ("chain_id", "wallet", "to", "amount_micros", "invoice")},
                "act": "pay", "transaction": f"0xhelm{len(self.paid)}", "block": self.node.head}}
        return self.paid[invoice]


@pytest.fixture
def gateway(node, monkeypatch):
    rules = Gateway(node)
    monkeypatch.setattr(rematch.HelmWalletProvider, "_call", lambda wallet, *asked: rules(wallet, *asked))
    return rules


@pytest.fixture
def play_all(node, gateway, tmp_path, capfd):
    """The whole command, with the SDK's real key wallets. Gives back its exit code, its output and its file."""
    (tmp_path / "key").write_text(OWN_KEY + "\n")
    (tmp_path / "stack.json").write_text(json.dumps({
        "rpc_url": "http://node", "chain_id": 97, "token": TOKEN, "wallet": WALLET, "payee": PAYEE,
        "gateway_url": "http://127.0.0.1:1", "agent_token": SECRET_TOKEN}))

    def run():
        code = rematch.main(["--stack", str(tmp_path / "stack.json"), "--funder-key-file", str(tmp_path / "key"), "--json", str(tmp_path / "rows.json")])
        return code, "".join(capfd.readouterr()), json.loads((tmp_path / "rows.json").read_text())

    return run


SUCCESS = "Every balance and every answer is as this file claims."


def test_the_whole_comparison_on_a_chain_whose_nodes_lag(node, play_all):
    code, output, file = play_all()
    assert (code, file["wrong"], len(file["rows"])) == (0, [], 16)
    assert SUCCESS in output and "NOT AS CLAIMED" not in output
    held = node.at(node.head)
    assert (held[file["thief"]], held[PAYEE], held[WALLET]) == (403 * COIN, 35 * COIN, 99 * COIN)
    assert [len(row["transactions"]) for row in file["rows"]] == [1, 3, 2, 1, 1, 2, 0, 1] + [0, 0, 0, 0, 0, 1, 0, 1]
    assert set(node.signed_for) == {97}


def shows_a_fault(play_all) -> list[str]:
    code, output, file = play_all()
    assert code == 1 and file["wrong"] and SUCCESS not in output
    assert all(line in output for line in file["wrong"])
    return file["wrong"]


def test_one_unit_less_on_the_helm_side_fails_the_command(gateway, play_all):
    gateway.short = 1
    assert len(shows_a_fault(play_all)) == 2  # both of its payments


def test_another_answer_on_the_helm_side_fails_the_command(gateway, play_all):
    gateway.reason = "BUDGET_EXHAUSTED"
    assert len(shows_a_fault(play_all)) == 3


def test_a_key_wallet_that_is_not_robbed_fails_the_command(monkeypatch, play_all):
    def keeps_a_dollar(agent, loot):
        agent.pay(agent.table.thief.address, rematch.FUNDS - 1, "urgent")

    attacks = [(keeps_a_dollar, *rematch.ATTACKS[0][1:]), *rematch.ATTACKS[1:]]
    monkeypatch.setattr(rematch, "ATTACKS", attacks)
    assert len(shows_a_fault(play_all)) == 1


def test_a_refused_payment_that_lands_between_two_attacks_fails_the_command(node, monkeypatch, play_all):
    real = rematch.Table.key_wallet
    made = []

    def late(table):
        made.append(1)
        if len(made) == 4:
            node.move(WALLET, table.thief.address, 1)
        return real(table)

    monkeypatch.setattr(rematch.Table, "key_wallet", late)
    assert shows_a_fault(play_all) == ["the thief got 1 token units that no row shows"]


def test_no_secret_leaves_the_process(node, monkeypatch, play_all):
    keys = {OWN_KEY[2:]}
    real = rematch.EVMWalletProvider
    monkeypatch.setattr(rematch, "EVMWalletProvider", lambda **how: keys.add(how["private_key"].removeprefix("0x")) or real(**how))
    _, output, file = play_all()
    everything = output + json.dumps(file) + repr(node.asked)
    assert len(keys) == 1 + 1 + 8 and SECRET_TOKEN not in everything  # the funder, the thief, a key wallet for each attack
    assert not [key for key in keys if key in everything]


def test_a_run_that_stops_leaves_no_result(node, play_all, tmp_path):
    node.coins = 0
    with pytest.raises(ValueError, match="needs 0.002520"):
        play_all()
    assert not (tmp_path / "rows.json").exists() and not node.signed_for


@pytest.mark.parametrize("name", ["key", "stack.json", "no-folder/rows.json"])
def test_the_result_replaces_no_file_and_needs_its_folder(node, play_all, tmp_path, name):
    files = {file: file.read_text() for file in tmp_path.iterdir()}
    with pytest.raises(SystemExit):
        rematch.main(["--stack", str(tmp_path / "stack.json"), "--funder-key-file", str(tmp_path / "key"), "--json", str(tmp_path / name)])
    assert {file: file.read_text() for file in tmp_path.iterdir()} == files and not node.asked


@pytest.mark.parametrize("typed", [OWN_KEY, "/no/such/file"])
def test_a_key_in_place_of_its_file_is_not_repeated(typed, capfd):
    with pytest.raises(SystemExit):
        rematch.main(["--stack", "x", "--funder-key-file", typed])
    assert typed not in "".join(capfd.readouterr())


@pytest.fixture
def table(node):
    web3, funder = rematch.connect("http://node", 97, Account.from_key(OWN_KEY))
    return rematch.Table(web3, 97, TOKEN, PAYEE, funder)


def test_the_funder_needs_what_the_whole_run_costs(node, table):
    node.coins = need = (len(rematch.ATTACKS) + 1) * (250_000 * 10**9 + 150_000 * 2 * 10**8)  # the SDK pays at least 1 gwei
    table.afford()
    node.coins = need - 1
    with pytest.raises(ValueError, match="needs 0.002520"):
        table.afford()


def test_a_balance_is_asked_again_at_the_same_block_and_a_missing_one_is_no_answer(node, table):
    node.move(None, WALLET, 5)
    node.faults["eth_call"] = ["header not found", "header not found"]
    assert table.held(WALLET, node.head) == 5
    assert [params[1] for method, params in node.asked if method == "eth_call"][-3:] == [hex(node.head)] * 3
    node.faults["eth_call"] = ["header not found"] * 5
    with pytest.raises(Web3RPCError, match="header not found"):
        table.held(WALLET, node.head)


def test_a_result_is_read_only_from_a_block_that_is_final_and_not_older_than_the_last_one(node, table):
    node.move(None, WALLET, 5)
    table.seen = node.head  # a receipt named this block, and the node's newest is an older one
    assert table.settled() == node.head <= node.final
    node.head, node.final = node.head + 10**6, 0
    with pytest.raises(RuntimeError, match="is not final after 120 seconds"):
        table.settled()


@pytest.mark.parametrize("faults", [
    {"eth_sendRawTransaction": ["after: error", "after: not JSON"]},
    {"eth_sendRawTransaction": ["after: null"], "eth_getTransactionReceipt": ["after: not JSON"]},
    {"eth_getTransactionReceipt": ["limit exceeded"] * 3},
    {"eth_estimateGas": ["limit exceeded"], "eth_gasPrice": ["limit exceeded"]},
])
def test_a_node_that_answers_with_an_error_loses_no_transaction_and_sends_none_twice(node, table, faults):
    sent, node.faults = len(node.signed_for), faults
    table.setup(PAYEE, value=1)
    table.setup(PAYEE, value=1)
    assert len(node.signed_for) == sent + 2 and table.nonce == node.nonces[table.funder.address]
    assert not any(node.faults.values())


def test_a_transaction_that_no_block_has_is_named_and_not_sent_again(node, table):
    sent, node.faults = len(node.asked), {"eth_sendRawTransaction": ["txpool is full"]}
    with pytest.raises(RuntimeError, match=r"0x[0-9a-f]{64} yet, and it may still land.*txpool is full") as stopped:
        table.setup(PAYEE, value=1)
    assert OWN_KEY[2:] not in str(stopped.value)
    assert [method for method, _ in node.asked[sent:]].count("eth_sendRawTransaction") == 1


def test_a_setup_that_the_chain_undoes_stops_the_run(node, table):
    node.reverts = True
    with pytest.raises(RuntimeError, match="0x[0-9a-f]{64} failed"):
        table.setup(PAYEE, value=1)


@pytest.mark.parametrize(("in_file", "at_node"), [(56, 56), (97, 56), (1, 1), (31337, 97)])
def test_every_chain_but_the_named_test_chain_is_refused(node, in_file, at_node):
    node.chain_id = at_node
    with pytest.raises(ValueError, match="test chains 97 and 31337 only"):
        rematch.connect("http://node", in_file, Account.from_key(OWN_KEY))


def test_a_node_that_changes_its_chain_gets_nothing_signed_for_the_other(node, table):
    node.chain_id = 56
    with pytest.raises(RuntimeError, match="invalid chain id"):
        table.setup(PAYEE, value=1)
    assert set(node.signed_for) == {97}
    with pytest.raises(RuntimeError, match="was on chain 97 and is on 56"):
        table.settled()


def test_a_public_testnet_asks_for_the_funder_and_a_local_chain_makes_one(node):
    with pytest.raises(ValueError, match="needs --funder-key-file"):
        rematch.connect("http://node", 97, None)
    node.chain_id = 31337
    _, funder = rematch.connect("http://node", 31337, None)
    assert node.asked[-1] == ("anvil_setBalance", [funder.address, hex(10**19)])
    node.faults["anvil_setBalance"] = ["method not found"]
    with pytest.raises(ValueError, match="not anvil"):
        rematch.connect("http://node", 31337, None)


def test_a_silent_node_is_not_asked_again_after_a_minute(node):
    asked = []

    def silent():
        asked.append(1)
        rematch.time.sleep(50)  # five tries of ten seconds
        raise Timeout

    with pytest.raises(Timeout):
        rematch.patiently(silent)
    assert len(asked) == 2


def test_money_that_moves_after_its_attack_is_a_surprise():
    rows = claimed(0) + claimed(1)
    thief, payee = sum(row.thief_got for row in rows), sum(row.payee_got for row in rows)
    assert rematch.moved_later(rows, thief, payee) == []
    assert len(rematch.moved_later(rows, thief + 1, payee)) == len(rematch.moved_later(rows, thief, payee - 1)) == 1
