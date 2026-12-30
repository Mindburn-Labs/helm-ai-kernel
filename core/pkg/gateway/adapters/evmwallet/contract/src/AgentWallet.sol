// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.30;

// quantum_posture: relies on the chain's classical secp256k1 accounts; it checks
// no signature of its own and makes no post-quantum claim.

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
    function decimals() external view returns (uint8);
}

/// @title A wallet an AI agent spends from and only its owner controls.
///
/// The HELM gateway decides every payment first: mandate, limits, stop, receipt.
/// This contract holds the same limits a second time, on chain, for the day the
/// gateway is stolen, wrong or gone. It trusts two accounts:
///
///   - the owner, an account the owner alone holds (a wallet app or a Safe).
///     Only the owner opens a session, approves a large payment and takes money
///     out. None of it needs HELM: a block explorer or `cast` is enough.
///   - the agent, the gateway's key. It can pay the session's recipients, less
///     than `ownerFromMicros` at a time and `totalMicros` in all, until
///     `validUntil`, each invoice once. That is also all a thief of the key gets.
///
/// Both can stop. The contract has no signature to keep and use later, no
/// upgrade, no new owner and no way to approve somebody else's spending.
///
/// The owner is set once. Put money in only after the owner's account has opened
/// the first session: that shows that the account works and is the right one.
contract AgentWallet {
    struct Terms {
        address agent; // the only account that pays
        uint64 totalMicros; // all payments of the session together
        uint64 ownerFromMicros; // a payment of this much or more needs approve
        uint48 validUntil;
        address[] recipients; // the only accounts that are paid
    }

    struct Session {
        address agent; // zero when no session is open
        uint48 validUntil;
        uint64 totalMicros;
        uint64 ownerFromMicros;
        uint64 spentMicros;
    }

    struct Approval {
        address to;
        uint64 micros;
        uint32 session; // ends with the session it was given in
        uint48 validUntil;
    }

    struct Payment {
        bytes32 permit; // what the agent says allowed it, see pay
        address to;
        uint64 micros; // zero when the invoice is not paid
        uint32 session;
    }

    uint256 public constant MAX_RECIPIENTS = 64;

    address public immutable owner;
    IERC20 public immutable token;
    uint256 public immutable unit; // token base units in one micro

    uint32 public sessionCount;
    Session public session;
    mapping(uint32 session => mapping(address => bool)) public allowed;
    mapping(bytes32 invoice => Approval) public approvals;
    mapping(bytes32 invoice => Payment) public payments;

    event Opened(uint32 indexed session, address indexed agent, uint64 totalMicros, uint64 ownerFromMicros, uint48 validUntil, address[] recipients);
    event Approved(uint32 indexed session, bytes32 indexed invoice, address indexed to, uint64 micros, uint48 validUntil);
    event Paid(bytes32 indexed invoice, bytes32 indexed permit, address indexed to, uint64 micros);
    event Stopped(uint32 indexed session, address indexed by);
    event Withdrawn(address indexed token, address indexed to, uint256 amount);

    error NotOwner();
    error NotAgent();
    error BadTerms();
    error OtherSession(uint32 open);
    error Expired();
    error AlreadyPaid(bytes32 invoice);
    error RecipientNotAllowed(address to);
    error OverTotal(uint64 left, uint64 asked);
    error OwnerRequired(uint64 asked, uint64 from);
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address owner_, IERC20 token_) {
        uint8 decimals = token_.decimals();
        if (owner_ == address(0) || owner_ == address(this) || owner_ == address(token_)) revert BadTerms();
        if (decimals < 6 || decimals > 18) revert BadTerms();
        owner = owner_;
        token = token_;
        unit = 10 ** (decimals - 6);
    }

    /// Opens a session and ends the one before it, with its approvals.
    function open(Terms calldata t) external onlyOwner {
        uint256 count = t.recipients.length;
        if (t.agent == address(0) || t.agent == owner || t.agent == address(this) || count == 0 || count > MAX_RECIPIENTS) revert BadTerms();
        if (t.totalMicros == 0 || t.validUntil <= block.timestamp) revert BadTerms();
        uint32 n = ++sessionCount;
        session = Session(t.agent, t.validUntil, t.totalMicros, t.ownerFromMicros, 0);
        for (uint256 i; i < count; ++i) {
            address to = t.recipients[i];
            // A recipient that is the agent would hand the money to a thief of its key.
            if (to == address(0) || to == address(this) || to == address(token) || to == t.agent) revert BadTerms();
            allowed[n][to] = true;
        }
        emit Opened(n, t.agent, t.totalMicros, t.ownerFromMicros, t.validUntil, t.recipients);
    }

    /// Lets one large payment through: this invoice, recipient and amount, in the
    /// session the owner means, until `validUntil`. The session's list, total and time
    /// still hold. Approving zero takes an approval back, at any time.
    function approve(uint32 session_, bytes32 invoice, address to, uint64 micros, uint48 validUntil) external onlyOwner {
        if (session_ != sessionCount) revert OtherSession(sessionCount);
        if (micros != 0) {
            // An approval that could never be used would only look like one. A closed
            // session has validUntil zero.
            if (block.timestamp > session.validUntil || block.timestamp > validUntil) revert Expired();
            if (payments[invoice].micros != 0) revert AlreadyPaid(invoice);
            if (!allowed[session_][to]) revert RecipientNotAllowed(to);
            uint64 left = session.totalMicros - session.spentMicros;
            if (micros > left) revert OverTotal(left, micros);
            if (micros < session.ownerFromMicros) revert BadTerms(); // the agent pays that alone
        }
        approvals[invoice] = Approval(to, micros, session_, validUntil);
        emit Approved(session_, invoice, to, micros, validUntil);
    }

    /// Pays an invoice once, in the session the agent means: a payment signed under
    /// older terms does nothing under new ones. After `deadline` this payment can no
    /// longer happen, which is how a gateway that lost the answer learns that it did
    /// not; the invoice stays open for another payment.
    ///
    /// `invoice` is the SHA-256 of the invoice's text. `permit` is the gateway's
    /// digest of its permit and the act that permit allows. The contract keeps it and
    /// does not check it: it leads a reader to the gateway's signed receipt, and is
    /// no proof without that receipt.
    function pay(uint32 session_, bytes32 invoice, bytes32 permit, address to, uint64 micros, uint48 deadline) external {
        Session storage s = session;
        if (s.agent == address(0) || msg.sender != s.agent) revert NotAgent();
        if (session_ != sessionCount) revert OtherSession(sessionCount);
        if (block.timestamp > s.validUntil || block.timestamp > deadline) revert Expired();
        if (micros == 0) revert BadTerms();
        if (payments[invoice].micros != 0) revert AlreadyPaid(invoice);
        if (!allowed[session_][to]) revert RecipientNotAllowed(to);
        uint64 left = s.totalMicros - s.spentMicros;
        if (micros > left) revert OverTotal(left, micros);
        if (micros >= s.ownerFromMicros) {
            Approval memory a = approvals[invoice];
            if (a.session != session_ || a.to != to || a.micros != micros || block.timestamp > a.validUntil) {
                revert OwnerRequired(micros, s.ownerFromMicros);
            }
        }
        s.spentMicros += micros;
        payments[invoice] = Payment(permit, to, micros, session_);
        emit Paid(invoice, permit, to, micros);

        // What is counted is what moves. A token that takes a fee, or says yes and
        // moves nothing, undoes the payment.
        uint256 amount = micros * unit;
        uint256 here = token.balanceOf(address(this));
        uint256 there = token.balanceOf(to);
        _transfer(token, to, amount);
        if (token.balanceOf(address(this)) + amount != here || token.balanceOf(to) != there + amount) revert TransferFailed();
    }

    /// Ends the session and its approvals at once. The owner can always do it, from
    /// any wallet app; the agent's key can only take its own power away.
    function stop() external {
        if (msg.sender != owner && (msg.sender != session.agent)) revert NotOwner();
        delete session;
        emit Stopped(sessionCount, msg.sender);
    }

    /// Takes money out, with a session open or closed, and any token at all. What the
    /// token really moved is the token's word: only a payment compares balances.
    function withdraw(IERC20 token_, address to, uint256 amount) external onlyOwner {
        if (to == address(0) || to == address(this)) revert BadTerms();
        emit Withdrawn(address(token_), to, amount);
        _transfer(token_, to, amount);
    }

    // Tokens answer true or nothing. A token without code would answer nothing too.
    function _transfer(IERC20 token_, address to, uint256 amount) private {
        (bool ok, bytes memory out) = address(token_).call(abi.encodeCall(IERC20.transfer, (to, amount)));
        if (!ok || (out.length == 0 ? address(token_).code.length == 0 : !abi.decode(out, (bool)))) revert TransferFailed();
    }
}
