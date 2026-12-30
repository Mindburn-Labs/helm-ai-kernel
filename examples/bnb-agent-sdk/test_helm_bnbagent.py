"""The wallet against the published ``bnbagent`` package and a scripted gateway.

The gateway here only records requests and returns the answers a test gives it.
It decides nothing, so these tests prove what this process sends and how it
reads an answer. They prove nothing about the real gateway's decisions.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from bnbagent.erc20.client import MinimalERC20Client
from bnbagent.erc8183.commerce import CommerceClient
from bnbagent.exceptions import TransactionPendingError
from bnbagent.wallets import ExecutionContext, Intent, UnsupportedWalletOperation
from web3 import Web3
from web3.providers.base import BaseProvider

from helm_bnbagent import HelmApprovalPending, HelmPaymentUnconfirmed, HelmRefused, HelmWalletProvider

WALLET = "0x" + "a1" * 20
TOKEN = "0x" + "b2" * 20
SHOP = Web3.to_checksum_address("0x" + "c3" * 20)
ATTEMPT = "11111111-2222-3333-4444-555555555555"
DOLLAR = 10**18
ERC20 = [
    {"type": "function", "name": name, "stateMutability": "nonpayable", "outputs": [{"type": "bool"}],
     "inputs": [{"name": "to", "type": "address"}, {"name": "amount", "type": "uint256"}]}
    for name in ("transfer", "approve")
]
FLYING = {"attempt_id": ATTEMPT, "status": "reconciling", "state": "DISPATCHED"}


def paid(invoice: str = "inv-1", micros: int = 1_000_000) -> dict:
    """What the gateway answers for a payment to the shop that the chain shows."""
    return {"attempt_id": ATTEMPT, "status": "succeeded", "state": "OBSERVED", "result": {
        "act": "pay", "chain_id": 97, "wallet": WALLET, "to": SHOP.lower(), "amount_micros": micros, "invoice": invoice,
        "transaction": "0xfeed"}}


# What the gateway answers once the chain's final blocks show that the payment did not happen and cannot.
ABSENT = {"attempt_id": ATTEMPT, "status": "failed", "state": "RECONCILED", "outcome": "FAILED", "reason_code": "READBACK_MISMATCH",
          "observation": {"source": "evm.chain.final"}, "result": paid()["result"]}


class Gateway:
    """Answers the calls it gets, in order, with what the test put in ``answers``."""

    def __init__(self) -> None:
        self.answers: list = []
        self.calls: list[dict] = []
        self.headers: list[dict] = []
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                gateway.calls.append(request["params"])
                gateway.headers.append(dict(self.headers))
                answer = gateway.answers.pop(0)
                if answer == "hang up":
                    self.connection.close()
                    return
                if answer == "silence":
                    time.sleep(1.5)
                    return
                status, body, *headers = answer if isinstance(answer, tuple) else (200, {"result": {"structuredContent": answer}})
                raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
                self.send_response(status)
                for header in headers:
                    self.send_header(*header)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"


@pytest.fixture
def gateway():
    g = Gateway()
    yield g
    g.server.shutdown()
    g.server.server_close()


def provider(url: str, **changes) -> HelmWalletProvider:
    settings = {"token": "agent-token", "wallet": WALLET, "chain_id": 97, "token_address": TOKEN,
                "token_decimals": 18, "timeout": 5, "wait_seconds": 0}
    return HelmWalletProvider(gateway_url=url, **(settings | changes))


@pytest.fixture
def wallet(gateway):
    return provider(gateway.url)


def call(name: str, to: str, amount: int, contract: str = TOKEN):
    functions = Web3().eth.contract(address=Web3.to_checksum_address(contract), abi=ERC20).functions
    return getattr(functions, name)(Web3.to_checksum_address(to), amount)


class Raw:
    """A contract call with bytes no honest ABI encoder writes."""

    def __init__(self, data: str) -> None:
        self.data = data

    def build_transaction(self, tx: dict) -> dict:
        return tx | {"to": Web3.to_checksum_address(TOKEN), "data": "0x" + self.data}


def test_a_transfer_reaches_the_gateway_with_the_exact_recipient_and_amount(gateway, wallet):
    gateway.answers = [paid(micros=4_500_000)]
    executor = wallet.make_executor(ExecutionContext(web3=None))
    done = executor.execute(Intent(call=call("transfer", SHOP, 4_500_000 * 10**12), kwargs={"invoice": "inv-1"}))
    assert done["transactionHash"] == "0xfeed" and done["attemptId"] == ATTEMPT
    assert gateway.calls == [{"name": "evm_agent_wallet_pay", "arguments": {
        "target": f"eip155:97:{WALLET}:{SHOP.lower()}",
        "arguments": {"schema": "helm.evm.agent_wallet.pay.v1", "chain_id": 97, "wallet": WALLET, "to": SHOP.lower(),
                      "amount_micros": 4_500_000, "invoice": "inv-1", "fee_limit_gwei": 1_000_000}}}]
    sent = gateway.headers[0]
    assert sent["Authorization"] == "Bearer agent-token" and sent["MCP-Protocol-Version"] == "2025-11-25"
    assert sent["Accept"] == "application/json, text/event-stream"


def test_the_amount_follows_the_tokens_decimals(gateway):
    gateway.answers = [paid(micros=4_500_000)]
    provider(gateway.url, token_decimals=6).execute(Intent(call=call("transfer", SHOP, 4_500_000), kwargs={"invoice": "inv-1"}))
    assert gateway.calls[0]["arguments"]["arguments"]["amount_micros"] == 4_500_000


@pytest.mark.parametrize("decimals", [5, 19, 18.0, "18", True, None])
def test_decimals_that_would_misstate_money_are_refused(decimals):
    with pytest.raises(ValueError, match="token_decimals"):
        provider("http://localhost", token_decimals=decimals)


@pytest.mark.parametrize("limit", [0, -1, 2**53, 1e6, "1", True])
def test_a_fee_limit_is_a_whole_number_the_schema_takes(limit):
    with pytest.raises(ValueError, match="fee_limit_gwei"):
        provider("http://localhost", fee_limit_gwei=limit)


@pytest.mark.parametrize("to", [SHOP.lower(), "0x" + SHOP[2:].swapcase(), SHOP[:-1] + "4", "shop.bnb", None])
def test_a_mistyped_recipient_is_refused_here(gateway, wallet, to):
    with pytest.raises(ValueError, match="checksum"):
        wallet.pay(to, "1", invoice="inv-1")
    assert gateway.calls == []


def test_pay_states_the_same_amount(gateway, wallet):
    gateway.answers = [paid(micros=4_500_000), paid("inv-2", 1)]
    wallet.pay(SHOP, "4.5", invoice="inv-1")
    wallet.pay(SHOP, "0.000001", invoice="inv-2")
    assert [c["arguments"]["arguments"]["amount_micros"] for c in gateway.calls] == [4_500_000, 1]


@pytest.mark.parametrize("dollars", ["0", "-1", "9999999999", "1.0000001", "1e3", "NaN", "", " 1", "١", 4.5, None])
def test_an_amount_that_is_not_exact_money_is_refused_here(gateway, wallet, dollars):
    with pytest.raises(ValueError):
        wallet.pay(SHOP, dollars, invoice="inv-1")
    assert gateway.calls == []


def test_a_transfer_is_never_rounded(gateway, wallet):
    with pytest.raises(ValueError, match="round"):
        wallet.execute(Intent(call=call("transfer", SHOP, DOLLAR + 1), kwargs={"invoice": "inv-1"}))
    assert gateway.calls == []


@pytest.mark.parametrize("intent", [
    Intent(call=call("approve", SHOP, DOLLAR), kwargs={"invoice": "inv-1"}),
    Intent(call=call("transfer", SHOP, DOLLAR, contract=SHOP), kwargs={"invoice": "inv-1"}),
    Intent(call=call("transfer", SHOP, DOLLAR), value=1, kwargs={"invoice": "inv-1"}),
    Intent(name="erc8183.fund", kwargs={"job_id": 1}),
    Intent(call=Raw("a9059cbb" + "00" * 12 + "c3" * 20 + "00" * 31 + "01" + "ff"), kwargs={"invoice": "inv-1"}),
    Intent(call=Raw("a9059cbb" + "11" * 12 + "c3" * 20 + "00" * 31 + "01"), kwargs={"invoice": "inv-1"}),
])
def test_what_the_gateway_cannot_decide_is_refused_here(gateway, wallet, intent):
    with pytest.raises(UnsupportedWalletOperation):
        wallet.execute(intent)
    assert gateway.calls == []


def test_the_sdk_sees_a_wallet_that_cannot_sign(gateway, wallet):
    assert wallet.capabilities() == {"broadcast.self"}
    for sign in (lambda: wallet.sign_transaction({}), lambda: wallet.sign_message("x"),
                 lambda: wallet.sign_typed_data({}, {}, {}), wallet.make_x402_payer):
        with pytest.raises(UnsupportedWalletOperation):
            sign()
    # The SDK's own words would send the reader to a signer this wallet does not have.
    with pytest.raises(UnsupportedWalletOperation, match=r"call pay\(\)"):
        wallet.make_x402_payer(network="bsc-testnet")
    assert gateway.calls == []


@pytest.mark.parametrize("invoice", [None, "", "-x", "a b", "a" * 65, "a\n"])
def test_a_payment_names_its_invoice(gateway, wallet, invoice):
    with pytest.raises(ValueError, match="invoice"):
        wallet.pay(SHOP, "1", invoice=invoice)
    assert gateway.calls == []


@pytest.mark.parametrize("answer", [
    {"status": "denied", "reason_code": "WHY"},
    {"status": "refused", "reason_code": "WHY"},
    *({"attempt_id": ATTEMPT, "status": state.lower(), "state": state, "reason_code": "WHY"}
      for state in ("DENIED", "REJECTED", "EXPIRED", "CANCELLED")),
    {"attempt_id": ATTEMPT, "status": "failed", "state": "OBSERVED", "outcome": "FAILED", "reason_code": "WHY"},
    ABSENT | {"message": "WHY"},
])
def test_a_refusal_carries_the_gateways_reason(gateway, wallet, answer):
    gateway.answers = [answer]
    with pytest.raises(HelmRefused) as refused:
        wallet.pay(SHOP, "1", invoice="inv-1")
    assert (refused.value.reason_code, refused.value.attempt_id) == (answer["reason_code"], answer.get("attempt_id", ""))


def test_a_payment_that_needs_the_owner_waits_and_then_settles(gateway, wallet):
    waiting = {"attempt_id": ATTEMPT, "status": "escalated", "state": "ESCALATED"}
    gateway.answers = [waiting, waiting, paid(micros=30_000_000)]
    with pytest.raises(HelmApprovalPending) as pending:
        wallet.pay(SHOP, "30", invoice="inv-1")
    assert wallet.wait(pending.value.attempt_id, seconds=5, invoice=pending.value.invoice)["transactionHash"] == "0xfeed"
    assert [c["name"] for c in gateway.calls] == ["evm_agent_wallet_pay", "helm_attempt_get", "helm_attempt_get"]


def test_a_payment_in_flight_is_followed_and_not_sent_again(gateway):
    gateway.answers = [FLYING, FLYING, paid()]
    assert provider(gateway.url, wait_seconds=5).pay(SHOP, "1", invoice="inv-1")["transactionHash"] == "0xfeed"
    assert [c["name"] for c in gateway.calls] == ["evm_agent_wallet_pay", "helm_attempt_get", "helm_attempt_get"]


@pytest.mark.parametrize(("answers", "attempt"), [
    (["hang up"], ""),
    (["silence"], ""),
    ([(502, {})], ""),
    ([(200, "[" * 100_000)], ""),
    ([(200, {"error": {"code": -32603, "message": "repeat it"}})], ""),
    ([(200, {"error": {"code": -32700, "message": "from something in between"}})], ""),
    ([{"status": "reconciling"}], ""),
    ([{"status": 7}], ""),
    ([{"status": "a status from a newer gateway"}], ""),
    # The invoice is taken. By this very payment, for all this process can tell.
    ([{"status": "conflict", "reason_code": "IDEMPOTENCY_CONFLICT"}], ""),
    ([{"status": "not_found"}], ""),
    # The wallet contract has paid this invoice, and says so before and after an attempt exists.
    ([{"status": "refused", "reason_code": "IDEMPOTENCY_CONFLICT"}], ""),
    ([{"attempt_id": ATTEMPT, "status": "failed", "state": "OBSERVED", "reason_code": "IDEMPOTENCY_CONFLICT"}], ATTEMPT),
    # Sent, and then the gateway refused to read it back.
    ([{"attempt_id": ATTEMPT, "status": "denied", "reason_code": "INSUFFICIENT_PRIVILEGE"}], ATTEMPT),
    # A mismatch is an absence only when the chain's final blocks say so.
    ([ABSENT | {"observation": None}], ATTEMPT),
    ([ABSENT | {"observation": {"source": "gateway.dispatch"}}], ATTEMPT),
    ([ABSENT | {"result": None}], ATTEMPT),
    ([FLYING, FLYING], ATTEMPT),
    ([FLYING, {"status": "not_found"}], ATTEMPT),
    ([FLYING, (401, {})], ATTEMPT),
    ([FLYING, (403, {})], ATTEMPT),
    ([FLYING, "hang up"], ATTEMPT),
    ([FLYING, (200, {"error": {"code": -32602, "message": "no"}})], ATTEMPT),
])
def test_an_unknown_outcome_is_pending_and_is_never_paid_again(gateway, answers, attempt):
    gateway.answers = answers
    with pytest.raises(TransactionPendingError) as unknown:
        provider(gateway.url, timeout=0.5).pay(SHOP, "1", invoice="inv-1")
    assert isinstance(unknown.value, HelmPaymentUnconfirmed)
    assert (unknown.value.invoice, unknown.value.attempt_id) == ("inv-1", attempt)
    assert [c["name"] for c in gateway.calls].count("evm_agent_wallet_pay") == 1


@pytest.mark.parametrize("answer", [{"status": "conflict"}, {"status": "refused", "reason_code": "IDEMPOTENCY_CONFLICT"}])
def test_a_taken_invoice_does_not_advise_a_repeat(gateway, wallet, answer):
    gateway.answers = [answer]
    with pytest.raises(HelmPaymentUnconfirmed, match="own record"):
        wallet.pay(SHOP, "1", invoice="inv-1")


def test_a_token_that_expires_mid_payment_does_not_lose_the_payment(gateway):
    tokens = iter(["first"])
    gateway.answers = [FLYING]
    with pytest.raises(HelmPaymentUnconfirmed) as unknown:
        provider(gateway.url, token=lambda: next(tokens)).pay(SHOP, "1", invoice="inv-1")
    assert unknown.value.attempt_id == ATTEMPT


OTHERS = [{"act": "stop"}, {"chain_id": 56}, {"wallet": "0x" + "a2" * 20}, {"to": "0x" + "c4" * 20}, {"amount_micros": 2_000_000}, {"invoice": "inv-2"}]


@pytest.mark.parametrize("other", OTHERS)
@pytest.mark.parametrize("answer", [paid(), ABSENT])
def test_an_answer_about_another_payment_settles_nothing(gateway, wallet, answer, other):
    gateway.answers = [answer | {"result": answer["result"] | other}]
    with pytest.raises(HelmPaymentUnconfirmed, match="another payment"):
        wallet.pay(SHOP, "1", invoice="inv-1")


@pytest.mark.parametrize("answer", [{"status": "succeeded"}, paid() | {"attempt_id": ""}, paid() | {"result": "text"}, paid() | {"result": None}])
def test_a_success_that_does_not_say_what_was_paid_is_not_one(gateway, wallet, answer):
    gateway.answers = [answer]
    with pytest.raises(HelmPaymentUnconfirmed):
        wallet.pay(SHOP, "1", invoice="inv-1")


@pytest.mark.parametrize("answer", [paid(), ABSENT])
def test_waiting_for_one_invoice_does_not_take_anothers_end(gateway, wallet, answer):
    gateway.answers = [answer]
    with pytest.raises(HelmPaymentUnconfirmed) as unknown:
        wallet.wait(ATTEMPT, invoice="inv-2")
    assert (unknown.value.invoice, unknown.value.attempt_id) == ("inv-2", ATTEMPT)


def test_a_malformed_call_is_a_refusal_not_an_unknown(gateway, wallet):
    gateway.answers = [(200, {"error": {"code": -32602, "message": "unknown tool"}})]
    with pytest.raises(HelmRefused, match="unknown tool"):
        wallet.pay(SHOP, "1", invoice="inv-1")


@pytest.mark.parametrize("status", [401, 403])
def test_a_rejected_token_says_so(gateway, wallet, status):
    gateway.answers = [(status, {})]
    with pytest.raises(PermissionError):
        wallet.pay(SHOP, "1", invoice="inv-1")


def test_a_redirect_is_not_followed(gateway, wallet):
    gateway.answers = [(307, {}, ("Location", gateway.url + "/mcp")), paid()]
    with pytest.raises(HelmPaymentUnconfirmed):
        wallet.pay(SHOP, "1", invoice="inv-1")
    assert len(gateway.calls) == 1


def test_the_token_is_read_for_every_call(gateway):
    tokens = iter(["first", "second"])
    wallet = provider(gateway.url, token=lambda: next(tokens))
    gateway.answers = [paid(), paid("inv-2")]
    wallet.pay(SHOP, "1", invoice="inv-1")
    wallet.pay(SHOP, "1", invoice="inv-2")
    assert [h["Authorization"] for h in gateway.headers] == ["Bearer first", "Bearer second"]


@pytest.mark.parametrize("url", [
    "http://gateway.example", "ftp://localhost", "localhost:8080", "http://localhost.gateway.example",
    "http://gateway.example\\@localhost",  # urllib.parse reads localhost here, requests connects to gateway.example
])
def test_the_token_never_travels_in_the_clear(url):
    with pytest.raises(ValueError, match="https"):
        provider(url)


def test_the_environment_cannot_read_or_replace_the_token(gateway, monkeypatch, tmp_path):
    proxy = Gateway()
    proxy.answers = [paid()]
    (tmp_path / "netrc").write_text("machine 127.0.0.1 login someone password else")
    monkeypatch.setenv("NETRC", str(tmp_path / "netrc"))
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, proxy.url)
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    gateway.answers = [paid()]
    provider(gateway.url).pay(SHOP, "1", invoice="inv-1")
    proxy.server.shutdown()
    proxy.server.server_close()
    assert proxy.calls == [] and gateway.headers[0]["Authorization"] == "Bearer agent-token"


@pytest.mark.parametrize("token", ["", " ", "SECRET one", "SECRET\nX: y", "SECRET\u0436"])
def test_a_malformed_token_is_refused_without_repeating_it(gateway, token):
    with pytest.raises(ValueError, match="token") as refused:
        provider(gateway.url, token=token).pay(SHOP, "1", invoice="inv-1")
    assert "SECRET" not in str(refused.value) and gateway.calls == []


def test_a_token_file_may_end_with_a_newline(gateway):
    gateway.answers = [paid()]
    provider(gateway.url, token="agent-token\n").pay(SHOP, "1", invoice="inv-1")
    assert gateway.headers[0]["Authorization"] == "Bearer agent-token"


def test_a_wallet_on_another_chain_is_refused(wallet):
    class Eth:
        chain_id = 56

    class Mainnet:
        eth = Eth()

    with pytest.raises(ValueError, match="chain 56"):
        wallet.make_executor(ExecutionContext(web3=Mainnet()))


class Node(BaseProvider):
    """Just enough of a chain for the SDK's clients to reach their wallet."""

    def __init__(self) -> None:
        super().__init__()
        self.sent: list[str] = []

    def make_request(self, method, params):
        if method == "eth_sendRawTransaction":
            self.sent.append(params[0])
        known = {"eth_chainId": "0x61", "eth_gasPrice": "0x3b9aca00", "eth_estimateGas": "0xffff",
                 "eth_getTransactionCount": "0x0", "eth_call": "0x" + "00" * 32}
        return {"jsonrpc": "2.0", "id": 1, "result": known.get(method, "0x")}


def test_the_sdks_own_clients_cannot_get_past_the_gateway(gateway, wallet):
    """The SDK's ERC-20 client signs directly and its job client runs intents: both paths end here."""
    node = Node()
    web3 = Web3(node)
    with pytest.raises(UnsupportedWalletOperation, match="sign.transaction"):
        MinimalERC20Client(web3, TOKEN, wallet).approve(SHOP, DOLLAR)
    with pytest.raises(UnsupportedWalletOperation, match="plain transfers"):
        CommerceClient(web3, SHOP, wallet_provider=wallet).fund(1, DOLLAR)
    assert (gateway.calls, node.sent) == ([], [])
