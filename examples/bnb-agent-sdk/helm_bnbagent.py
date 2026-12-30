"""A wallet for BNB Chain's agent SDK whose payments the HELM gateway decides.

``bnbagent`` takes any ``WalletProvider``. This one holds no key and signs
nothing. It turns a token transfer into one call to the gateway, which checks
the owner's mandate, asks the owner when the mandate says so, pays from the
owner's wallet contract, and keeps a signed receipt. The contract holds the
owner's limits a second time. Everything the gateway cannot decide is refused here, and nothing
is signed for it.

quantum_posture: nothing here signs or verifies; no post-quantum claim is made.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from typing import Any

import requests
from bnbagent.exceptions import BNBAgentError, TransactionPendingError
from bnbagent.wallets import (
    ExecutionContext,
    Intent,
    IntentExecutor,
    UnsupportedWalletOperation,
    WalletProvider,
)
from bnbagent.wallets.capabilities import BROADCAST_SELF, X402_PAY
from urllib3.util import parse_url
from web3 import Web3

PAY_TOOL = "evm_agent_wallet_pay"
READ_TOOL = "helm_attempt_get"
PAY_SCHEMA = "helm.evm.agent_wallet.pay.v1"
MCP_VERSION = "2025-11-25"

MAX_WHOLE = 2**53 - 1  # the largest number the payment schema takes
TRANSFER = bytes.fromhex("a9059cbb")  # transfer(address,uint256)

_INVOICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_DOLLARS = re.compile(r"([0-9]{1,10})(?:\.([0-9]{1,6}))?")
_TOKEN = re.compile(r"[!-~]+")
_LOOPBACK = {"localhost", "127.0.0.1", "[::1]"}
_NOT_FINAL = {"escalated", "reconciling"}
_REFUSED = {"denied", "invalid", "refused"}  # answered before a payment attempt existed
_CLOSED = {"denied", "rejected", "expired", "cancelled", "failed"}  # how an attempt ends without paying
_TAKEN = {"conflict", "not_found"}  # the invoice belongs to an attempt this call does not get to see
_INVALID_PARAMS = -32602  # the JSON-RPC error for a call the gateway does not take


def _nothing_moved(answer: dict[str, Any]) -> bool:
    """Whether a closed attempt is known to have paid nothing.

    READBACK_MISMATCH says that the read-back did not find what was asked for. That
    is an absence only when it rests on the chain's final blocks, where the wallet
    adapter fails a payment that did not happen and no longer can.
    """
    if answer.get("reason_code") != "READBACK_MISMATCH":
        return True
    seen = answer.get("observation")
    return isinstance(seen, dict) and seen.get("source") == "evm.chain.final"


def _is_about(answer: dict[str, Any], asked: dict[str, Any]) -> bool:
    """Whether the gateway's result names the payment that was asked for."""
    result = answer.get("result")
    return isinstance(result, dict) and all(result.get(key) == value for key, value in asked.items())


class HelmRefused(BNBAgentError):
    """This call paid nothing, and ``reason_code`` says why.

    It says nothing about an earlier call: if one with the same invoice was
    unconfirmed, it still is. To try again, keep the invoice: the wallet pays it once.
    """

    def __init__(self, answer: dict[str, Any]) -> None:
        self.status: str = answer.get("status", "")
        self.reason_code: str = answer.get("reason_code", "")
        self.attempt_id: str = answer.get("attempt_id", "")
        words = answer.get("message") or "the payment was not made"
        super().__init__(f"{self.status}: {words} ({self.reason_code or 'no reason code'})")


class HelmApprovalPending(BNBAgentError):
    """The owner has to approve in HELM. Nothing was paid. Read it with ``wait``.

    From the sum the wallet contract names, the owner also approves on the chain,
    with their own account. Without that the payment ends as ``HelmRefused`` with
    the reason ``APPROVAL_REQUIRED``.
    """

    def __init__(self, invoice: str, attempt_id: str) -> None:
        self.invoice = invoice
        self.attempt_id = attempt_id
        super().__init__(f"payment {attempt_id} waits for the owner's approval")


class HelmPaymentUnconfirmed(TransactionPendingError):
    """The payment may have happened. Never pay it again under a new invoice.

    Repeat the same call only with a token of the same episode: under another one
    the gateway does not show what became of the first.

    The SDK's own handlers for ``TransactionPendingError`` already treat it that
    way. ``tx_hash`` is empty: the gateway has not reported one.
    """

    def __init__(self, invoice: str, attempt_id: str, why: str, todo: str = "") -> None:
        self.invoice = invoice
        self.attempt_id = attempt_id
        todo = todo or (f"read attempt {attempt_id}" if attempt_id else f"repeat the same call with invoice {invoice!r}")
        super().__init__("", 0, f"payment not confirmed: {why}; {todo} before anything else")


class HelmWalletProvider(WalletProvider, IntentExecutor):
    """The agent's side of a wallet that the HELM gateway spends from.

    Args:
        gateway_url: The gateway's worker address. Plain http only on loopback.
        token: The agent's gateway token, or a function that returns a fresh one.
        wallet: The wallet contract the payments come from.
        chain_id: The chain the wallet is on.
        token_address: The one token the wallet pays in.
        token_decimals: That token's decimals, 6 to 18.
        fee_limit_gwei: The most one payment may cost in network fees, in all, in
            billionths of the chain's coin. It is part of the payment: the same
            invoice under another limit is another request, and is not paid again.
        timeout: Seconds of silence after which an answer counts as lost.
        wait_seconds: How long ``execute`` follows an unconfirmed payment.
        ca_file: Certificates to trust for the gateway instead of the public ones.

    Proxy and ``.netrc`` settings of the environment are ignored, because either
    could read or replace the token.
    """

    kind = "helm"
    _extra_capabilities = frozenset({BROADCAST_SELF})

    def __init__(
        self,
        *,
        gateway_url: str,
        token: str | Callable[[], str],
        wallet: str,
        chain_id: int,
        token_address: str,
        token_decimals: int,
        fee_limit_gwei: int = 1_000_000,
        timeout: float = 330,
        wait_seconds: float = 60,
        ca_file: str | None = None,
    ) -> None:
        url = parse_url(gateway_url)  # the parser that requests connects by
        if url.scheme != "https" and not (url.scheme == "http" and url.host in _LOOPBACK):
            raise ValueError("the gateway URL must be https, or http on this machine")
        if type(token_decimals) is not int or not 6 <= token_decimals <= 18:
            raise ValueError("token_decimals must be a whole number, 6 to 18")
        if type(fee_limit_gwei) is not int or not 0 < fee_limit_gwei <= MAX_WHOLE:
            raise ValueError("fee_limit_gwei must be a whole number, 1 or more")
        self._endpoint = gateway_url.rstrip("/") + "/mcp"
        self._token = token if callable(token) else lambda: token
        self._wallet = Web3.to_checksum_address(wallet)
        self._chain_id = chain_id
        self._token_address = Web3.to_checksum_address(token_address)
        self._unit = 10 ** (token_decimals - 6)  # token base units in one micro
        self._fee_limit_gwei = fee_limit_gwei
        self._timeout = timeout
        self._wait_seconds = wait_seconds
        self._verify = ca_file or True

    @property
    def address(self) -> str:
        return self._wallet

    @property
    def key_location(self) -> str:
        return "the HELM gateway; this process has no key"

    def make_executor(self, context: ExecutionContext) -> IntentExecutor:
        if context.web3 is not None and (chain := context.web3.eth.chain_id) != self._chain_id:
            raise ValueError(f"the SDK is on chain {chain}, this wallet on chain {self._chain_id}")
        return self

    def make_x402_payer(self, **payer_kwargs: Any) -> Any:
        """Refuse: an x402 payer hands over a signed authorization, and this wallet signs none."""
        raise UnsupportedWalletOperation(
            X402_PAY,
            reason="a HELM wallet signs no payment message that a seller could redeem later",
            alternative="if the seller takes a plain transfer, call pay() with the amount and recipient it asks for",
        )

    def execute(self, intent: Intent) -> dict[str, Any]:
        """Run a token transfer. ``intent.kwargs["invoice"]`` names what it pays."""
        to, base_units = self._transfer(intent)
        micros, rest = divmod(base_units, self._unit)
        if rest:
            raise ValueError("the amount is finer than a millionth of a dollar, and HELM does not round money")
        return self._pay(to, micros, intent.kwargs.get("invoice"))

    def pay(self, to: str, dollars: str, *, invoice: str) -> dict[str, Any]:
        """Pay ``dollars``, written as text such as ``"4.50"``. One invoice is paid once."""
        written = _DOLLARS.fullmatch(dollars) if isinstance(dollars, str) else None
        if written is None:
            raise ValueError('write the amount as text with up to 6 decimals, for example "4.50"')
        if not Web3.is_checksum_address(to):
            raise ValueError("write the recipient as a checksum address, which catches a mistyped one")
        return self._pay(to, int(written[1] + (written[2] or "").ljust(6, "0")), invoice)

    def wait(self, attempt_id: str, seconds: float = 0, *, invoice: str) -> dict[str, Any]:
        """Follow the payment of ``invoice`` for ``seconds`` and return it, or raise what became of it."""
        return self._follow(attempt_id, seconds, self._asked(invoice))

    def _asked(self, invoice: Any, **more: Any) -> dict[str, Any]:
        """What the gateway's result has to say before it counts as this payment's."""
        if not isinstance(invoice, str) or not _INVOICE.fullmatch(invoice):
            raise ValueError("name the invoice: 1 to 64 letters, digits, dots, dashes or underscores")
        return {"act": "pay", "chain_id": self._chain_id, "wallet": self._wallet.lower(), "invoice": invoice, **more}

    def _follow(self, attempt_id: str, seconds: float, asked: dict[str, Any]) -> dict[str, Any]:
        invoice = asked["invoice"]
        deadline = time.monotonic() + seconds
        while True:
            answer = self._call(READ_TOOL, {"attempt_id": attempt_id}, invoice, attempt_id)
            if answer.get("attempt_id") != attempt_id:
                # The read itself was refused, for example under a newer token. That
                # says nothing about the payment.
                raise HelmPaymentUnconfirmed(invoice, attempt_id, "the gateway does not show this attempt to this token")
            if answer["status"] not in _NOT_FINAL or time.monotonic() >= deadline:
                return self._outcome(answer, asked)
            time.sleep(min(2, max(0.05, deadline - time.monotonic())))

    def _transfer(self, intent: Intent) -> tuple[str, int]:
        """Read the recipient and amount from the exact bytes the SDK would sign."""
        if intent.call is None or intent.value:
            raise self._unsupported(intent)
        tx = intent.call.build_transaction(
            {"from": self._wallet, "chainId": self._chain_id, "nonce": 0, "gas": 0, "gasPrice": 0, "value": 0}
        )
        data = bytes.fromhex(str(tx["data"]).removeprefix("0x"))
        if tx["to"] != self._token_address or data[:4] != TRANSFER or len(data) != 68 or any(data[4:16]):
            raise self._unsupported(intent)
        return Web3.to_checksum_address(data[16:36]), int.from_bytes(data[36:], "big")

    def _unsupported(self, intent: Intent) -> UnsupportedWalletOperation:
        return UnsupportedWalletOperation(
            intent.name or intent.description,
            reason="a HELM wallet only makes plain transfers of its own token",
            alternative="give the owner a separate wallet for this operation",
        )

    def _pay(self, to: str, micros: int, invoice: Any) -> dict[str, Any]:
        asked = self._asked(invoice, to=to.lower(), amount_micros=micros)
        if not 0 < micros <= MAX_WHOLE:
            raise ValueError("the amount must be more than zero and fit the payment schema")
        wallet, to = self._wallet.lower(), to.lower()
        target = f"eip155:{self._chain_id}:{wallet}:{to}"
        payment = {
            "schema": PAY_SCHEMA, "chain_id": self._chain_id, "wallet": wallet, "to": to,
            "amount_micros": micros, "invoice": invoice, "fee_limit_gwei": self._fee_limit_gwei,
        }
        answer = self._call(PAY_TOOL, {"target": target, "arguments": payment}, invoice)
        if answer["status"] == "reconciling" and answer.get("attempt_id"):
            return self._follow(answer["attempt_id"], self._wait_seconds, asked)
        return self._outcome(answer, asked)

    def _outcome(self, answer: dict[str, Any], asked: dict[str, Any]) -> dict[str, Any]:
        status, attempt, invoice = answer["status"], answer.get("attempt_id", ""), asked["invoice"]
        # A result is what the chain showed. One that names another payment says
        # nothing about this one, whether that one was paid or not.
        shown = status == "succeeded" or answer.get("reason_code") == "READBACK_MISMATCH" or "result" in answer
        if shown and not (attempt and _is_about(answer, asked)):
            raise HelmPaymentUnconfirmed(invoice, attempt, "the gateway's answer is about another payment")
        if status == "succeeded":
            paid = answer["result"]
            return {"transactionHash": paid.get("transaction", ""), "receipt": None, "attemptId": attempt, "payment": paid}
        if status == "escalated":
            raise HelmApprovalPending(invoice, attempt)
        # The wallet contract's own "already paid" arrives as a plain refusal. It is
        # about the invoice and not about this call: the money has moved.
        if status in _TAKEN or answer.get("reason_code") == "IDEMPOTENCY_CONFLICT":
            raise HelmPaymentUnconfirmed(
                invoice, attempt, "the invoice is paid or taken by another request", "look the invoice up in the gateway's own record")
        # An attempt without a state is a refusal to read a payment back, not its end.
        if (status in _REFUSED and not attempt) or (status in _CLOSED and "state" in answer and _nothing_moved(answer)):
            raise HelmRefused(answer)
        raise HelmPaymentUnconfirmed(invoice, attempt, f"the gateway reports it as {status}")

    def _call(self, tool: str, arguments: dict[str, Any], invoice: str, attempt: str = "") -> dict[str, Any]:
        """One tool call. An answer that cannot be read is an unknown outcome, never a refusal."""
        try:
            token = self._token().strip()
            if not _TOKEN.fullmatch(token):
                raise ValueError("the agent's token is empty or not one word")
        except Exception as error:
            if not attempt:
                raise  # nothing was sent yet
            raise HelmPaymentUnconfirmed(invoice, attempt, "the agent's token could not be read") from error
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
        headers = {
            "Authorization": "Bearer " + token,
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": MCP_VERSION,
        }
        try:
            with requests.Session() as session:
                session.trust_env = False
                response = session.post(
                    self._endpoint, json=call, headers=headers, timeout=(10, self._timeout),
                    allow_redirects=False, verify=self._verify,
                )
        except requests.RequestException as error:
            raise HelmPaymentUnconfirmed(invoice, attempt, "the gateway's answer was lost") from error
        if response.status_code in (401, 403) and not attempt:
            raise PermissionError(f"the gateway does not accept this agent's token ({response.status_code})")
        try:
            reply = response.json()
            if "error" in reply and reply["error"]["code"] == _INVALID_PARAMS:
                return {"status": "invalid", "message": str(reply["error"].get("message", ""))}
            answer = reply["result"]["structuredContent"]
            if isinstance(answer["status"], str):
                return answer
        except (ValueError, KeyError, TypeError, RecursionError):
            pass
        raise HelmPaymentUnconfirmed(invoice, attempt, f"the gateway answered {response.status_code} without a result")
