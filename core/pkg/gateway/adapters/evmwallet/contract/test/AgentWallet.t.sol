// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.30;

import {AgentWallet, IERC20} from "../src/AgentWallet.sol";
import {TestDollar} from "../src/TestDollar.sol";

interface Vm {
    function prank(address sender) external;
    function warp(uint256 timestamp) external;
    function expectRevert(bytes calldata data) external;
    function expectRevert(bytes4 selector) external;
    function expectEmit(address emitter) external;
    function assume(bool condition) external;
    function getNonce(address) external returns (uint64);
    function computeCreateAddress(address, uint256) external returns (address);
}

abstract contract Base {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address internal constant OWNER = address(0xA11CE);
    address internal constant AGENT = address(0xA6E27); // the gateway's key, and whoever steals it
    address internal constant THIEF = address(0xBAD);
    address internal constant SHOP = address(0x5401);
    address internal constant CLOUD = address(0xC10D);
    uint64 internal constant DOLLAR = 1e6;
    uint256 internal constant UNIT = 1e12;
    uint256 internal constant START = 1_800_000_000;

    TestDollar internal token;
    AgentWallet internal wallet;
    uint32 internal opened; // the session a payment means

    function deploy() internal {
        vm.warp(START);
        token = new TestDollar();
        wallet = new AgentWallet(OWNER, IERC20(address(token)));
        token.mint(address(wallet), 1000 * uint256(DOLLAR) * UNIT);
    }

    function terms(uint64 total, uint64 ownerFrom) internal pure returns (AgentWallet.Terms memory t) {
        t.agent = AGENT;
        t.totalMicros = total;
        t.ownerFromMicros = ownerFrom;
        t.validUntil = uint48(START + 1 days);
        t.recipients = new address[](2);
        t.recipients[0] = SHOP;
        t.recipients[1] = CLOUD;
    }

    function open(uint64 total, uint64 ownerFrom) internal {
        openWith(terms(total, ownerFrom));
    }

    function openWith(AgentWallet.Terms memory t) internal {
        vm.prank(OWNER);
        wallet.open(t);
        opened = wallet.sessionCount();
    }

    function pay(bytes32 invoice, address to, uint64 micros) internal {
        vm.prank(AGENT);
        wallet.pay(opened, invoice, bytes32("permit"), to, micros, uint48(block.timestamp + 60));
    }

    function payReverts(bytes memory why, bytes32 invoice, address to, uint64 micros) internal {
        vm.expectRevert(why);
        pay(invoice, to, micros);
    }

    function eq(uint256 got, uint256 want, string memory what) internal pure {
        require(got == want, what);
    }

    function spent() internal view returns (uint64 s) {
        (,,,, s) = wallet.session();
    }

    function agent() internal view returns (address a) {
        (a,,,,) = wallet.session();
    }
}

contract AgentWalletTest is Base {
    event Paid(bytes32 indexed invoice, bytes32 indexed permit, address indexed to, uint64 micros);
    event Stopped(uint32 indexed session, address indexed by);

    function setUp() public {
        deploy();
        open(50 * DOLLAR, 50 * DOLLAR);
    }

    // Paying.

    function test_a_listed_payment_moves_exactly_its_amount_and_names_its_permit() public {
        vm.expectEmit(address(wallet));
        emit Paid("inv-1", "permit", SHOP, 48 * DOLLAR);
        pay("inv-1", SHOP, 48 * DOLLAR);
        eq(token.balanceOf(SHOP), 48 * uint256(DOLLAR) * UNIT, "the shop has the money");
        eq(spent(), 48 * DOLLAR, "the total counts it");
        (bytes32 permit, address to, uint64 micros, uint32 session) = wallet.payments("inv-1");
        require(permit == "permit" && to == SHOP && micros == 48 * DOLLAR && session == 1, "the record");
    }

    function test_an_invoice_is_paid_once_whatever_the_amount_payee_permit_or_session() public {
        pay("inv-1", SHOP, DOLLAR);
        bytes memory why = abi.encodeWithSelector(AgentWallet.AlreadyPaid.selector, bytes32("inv-1"));
        payReverts(why, "inv-1", SHOP, DOLLAR);
        payReverts(why, "inv-1", CLOUD, 2 * DOLLAR);
        vm.expectRevert(why);
        vm.prank(AGENT);
        wallet.pay(opened, "inv-1", "another permit", SHOP, DOLLAR, uint48(block.timestamp + 60));
        open(50 * DOLLAR, 50 * DOLLAR);
        payReverts(why, "inv-1", SHOP, DOLLAR);
        eq(token.balanceOf(SHOP), uint256(DOLLAR) * UNIT, "one payment");
    }

    function test_an_account_off_the_list_is_never_paid() public {
        payReverts(abi.encodeWithSelector(AgentWallet.RecipientNotAllowed.selector, THIEF), "inv-1", THIEF, 1);
        payReverts(abi.encodeWithSelector(AgentWallet.RecipientNotAllowed.selector, AGENT), "inv-1", AGENT, 1);
    }

    function test_small_payments_together_stay_under_the_total() public {
        for (uint256 i; i < 50; ++i) pay(bytes32(i + 1), SHOP, DOLLAR);
        payReverts(abi.encodeWithSelector(AgentWallet.OverTotal.selector, 0, 1), "inv-51", SHOP, 1);
        eq(token.balanceOf(SHOP), 50 * uint256(DOLLAR) * UNIT, "the total and no more");
    }

    function test_nothing_is_paid_after_the_deadline_or_the_session() public {
        vm.expectRevert(AgentWallet.Expired.selector);
        vm.prank(AGENT);
        wallet.pay(opened, "inv-1", "permit", SHOP, DOLLAR, uint48(block.timestamp - 1));
        pay("inv-1", SHOP, DOLLAR); // the payment is over for good, the invoice is not
        vm.warp(START + 1 days);
        pay("inv-2", SHOP, DOLLAR); // the last second still counts
        vm.warp(START + 1 days + 1);
        payReverts(abi.encodeWithSelector(AgentWallet.Expired.selector), "inv-3", SHOP, DOLLAR);
    }

    function test_zero_is_not_a_payment() public {
        payReverts(abi.encodeWithSelector(AgentWallet.BadTerms.selector), "inv-1", SHOP, 0);
    }

    function test_a_payment_the_wallet_cannot_cover_changes_nothing() public {
        vm.prank(OWNER);
        wallet.withdraw(IERC20(address(token)), OWNER, 999 * uint256(DOLLAR) * UNIT);
        payReverts(abi.encodeWithSelector(AgentWallet.TransferFailed.selector), "inv-1", SHOP, 2 * DOLLAR);
        eq(spent(), 0, "nothing is counted");
        pay("inv-1", SHOP, DOLLAR); // and the invoice is still open
    }

    // Large payments.

    function test_a_large_payment_needs_the_owners_exact_approval() public {
        open(500 * DOLLAR, 50 * DOLLAR);
        bytes memory why = abi.encodeWithSelector(AgentWallet.OwnerRequired.selector, 60 * DOLLAR, 50 * DOLLAR);
        payReverts(why, "inv-1", SHOP, 60 * DOLLAR);
        payReverts(abi.encodeWithSelector(AgentWallet.OwnerRequired.selector, 50 * DOLLAR, 50 * DOLLAR), "inv-1", SHOP, 50 * DOLLAR);

        vm.prank(OWNER);
        wallet.approve(opened, "inv-1", SHOP, 60 * DOLLAR, uint48(START + 1 hours));
        payReverts(why, "inv-2", SHOP, 60 * DOLLAR);
        payReverts(why, "inv-1", CLOUD, 60 * DOLLAR);
        payReverts(abi.encodeWithSelector(AgentWallet.OwnerRequired.selector, 61 * DOLLAR, 50 * DOLLAR), "inv-1", SHOP, 61 * DOLLAR);
        pay("inv-1", SHOP, 60 * DOLLAR);
        eq(token.balanceOf(SHOP), 60 * uint256(DOLLAR) * UNIT, "paid as approved");
        payReverts(abi.encodeWithSelector(AgentWallet.AlreadyPaid.selector, bytes32("inv-1")), "inv-1", SHOP, 60 * DOLLAR);
    }

    function test_an_approval_ends_with_its_time_its_session_and_the_owners_word() public {
        open(500 * DOLLAR, 50 * DOLLAR);
        bytes memory why = abi.encodeWithSelector(AgentWallet.OwnerRequired.selector, 60 * DOLLAR, 50 * DOLLAR);
        vm.prank(OWNER);
        wallet.approve(opened, "inv-0", SHOP, 60 * DOLLAR, uint48(START + 1 hours));
        vm.prank(OWNER);
        wallet.approve(opened, "inv-1", SHOP, 60 * DOLLAR, uint48(START + 1 hours));
        vm.warp(START + 1 hours);
        pay("inv-0", SHOP, 60 * DOLLAR); // the last second still counts
        vm.warp(START + 1 hours + 1);
        payReverts(why, "inv-1", SHOP, 60 * DOLLAR);

        vm.prank(OWNER);
        wallet.approve(opened, "inv-1", SHOP, 60 * DOLLAR, uint48(START + 2 hours));
        vm.prank(OWNER);
        wallet.approve(opened, "inv-1", SHOP, 0, 0);
        payReverts(why, "inv-1", SHOP, 60 * DOLLAR);

        vm.prank(OWNER);
        wallet.approve(opened, "inv-1", SHOP, 60 * DOLLAR, uint48(START + 2 hours));
        vm.prank(OWNER);
        wallet.stop();
        open(500 * DOLLAR, 50 * DOLLAR);
        payReverts(why, "inv-1", SHOP, 60 * DOLLAR);
    }

    function test_an_approval_widens_neither_the_list_nor_the_total() public {
        pay("inv-0", SHOP, 10 * DOLLAR);
        approveReverts(abi.encodeWithSelector(AgentWallet.RecipientNotAllowed.selector, THIEF), "inv-1", THIEF, 40 * DOLLAR, uint48(START + 60));
        approveReverts(abi.encodeWithSelector(AgentWallet.OverTotal.selector, 40 * DOLLAR, 41 * DOLLAR), "inv-1", SHOP, 41 * DOLLAR, uint48(START + 60));
        // What was left at the approval may be gone at the payment.
        open(100 * DOLLAR, 50 * DOLLAR);
        vm.prank(OWNER);
        wallet.approve(opened, "inv-1", SHOP, 60 * DOLLAR, uint48(START + 60));
        pay("inv-2", SHOP, 41 * DOLLAR);
        payReverts(abi.encodeWithSelector(AgentWallet.OverTotal.selector, 59 * DOLLAR, 60 * DOLLAR), "inv-1", SHOP, 60 * DOLLAR);
    }

    function test_an_approval_meant_for_one_session_does_nothing_in_the_next() public {
        open(500 * DOLLAR, 50 * DOLLAR);
        uint32 meant = opened;
        open(500 * DOLLAR, 50 * DOLLAR); // the owner's next transaction was mined first
        vm.expectRevert(abi.encodeWithSelector(AgentWallet.OtherSession.selector, meant + 1));
        vm.prank(OWNER);
        wallet.approve(meant, "inv-1", SHOP, 60 * DOLLAR, uint48(START + 60));
        payReverts(abi.encodeWithSelector(AgentWallet.OwnerRequired.selector, 60 * DOLLAR, 50 * DOLLAR), "inv-1", SHOP, 60 * DOLLAR);
        vm.expectRevert(abi.encodeWithSelector(AgentWallet.OtherSession.selector, meant + 1));
        vm.prank(OWNER);
        wallet.approve(meant, "inv-1", SHOP, 0, 0);
    }

    // The owner's stop, without HELM.

    function test_the_owner_stops_alone_and_takes_the_money_back() public {
        vm.expectEmit(address(wallet));
        emit Stopped(1, OWNER);
        vm.prank(OWNER);
        wallet.stop();
        payReverts(abi.encodeWithSelector(AgentWallet.NotAgent.selector), "inv-1", SHOP, 1);
        vm.prank(OWNER);
        wallet.withdraw(IERC20(address(token)), OWNER, 1000 * uint256(DOLLAR) * UNIT);
        eq(token.balanceOf(OWNER), 1000 * uint256(DOLLAR) * UNIT, "everything is back");
        vm.prank(OWNER);
        wallet.stop(); // twice is harmless
    }

    function test_the_owner_takes_money_and_strange_tokens_out_before_any_session() public {
        wallet = new AgentWallet(OWNER, IERC20(address(token)));
        token.mint(address(wallet), 5);
        Odd odd = new Odd(9, Odd.Way.FeeFromTheAmount);
        odd.mint(address(wallet), 5);
        vm.prank(OWNER);
        wallet.withdraw(IERC20(address(token)), OWNER, 5);
        vm.prank(OWNER);
        wallet.withdraw(IERC20(address(odd)), OWNER, 5);
        eq(token.balanceOf(OWNER) + odd.balanceOf(OWNER), 9, "both are out");
    }

    function test_another_agent_replaces_the_first() public {
        AgentWallet.Terms memory t = terms(50 * DOLLAR, 50 * DOLLAR);
        t.agent = address(0xA2);
        openWith(t);
        payReverts(abi.encodeWithSelector(AgentWallet.NotAgent.selector), "inv-1", SHOP, 1);
        vm.prank(address(0xA2));
        wallet.pay(opened, "inv-1", "permit", SHOP, 1, uint48(START + 60));
    }

    function test_the_agent_can_stop_and_cannot_start_again() public {
        vm.prank(AGENT);
        wallet.stop();
        payReverts(abi.encodeWithSelector(AgentWallet.NotAgent.selector), "inv-1", SHOP, 1);
        vm.expectRevert(AgentWallet.NotOwner.selector);
        vm.prank(AGENT);
        wallet.stop();
        vm.expectRevert(AgentWallet.NotOwner.selector);
        vm.prank(AGENT);
        wallet.open(terms(50 * DOLLAR, 50 * DOLLAR));
    }

    // A stolen server holds the agent's key and nothing of the owner's.

    function test_stolen_server_cannot_widen_approve_or_withdraw() public {
        address[3] memory callers = [AGENT, THIEF, address(this)];
        for (uint256 i; i < callers.length; ++i) {
            AgentWallet.Terms memory t = terms(1000 * DOLLAR, 1000 * DOLLAR);
            t.recipients[0] = THIEF;
            vm.expectRevert(AgentWallet.NotOwner.selector);
            vm.prank(callers[i]);
            wallet.open(t);
            vm.expectRevert(AgentWallet.NotOwner.selector);
            vm.prank(callers[i]);
            wallet.approve(opened, "inv-1", SHOP, 60 * DOLLAR, uint48(START + 1 hours));
            vm.expectRevert(AgentWallet.NotOwner.selector);
            vm.prank(callers[i]);
            wallet.withdraw(IERC20(address(token)), callers[i], 1);
        }
        vm.expectRevert(AgentWallet.NotOwner.selector);
        vm.prank(THIEF);
        wallet.stop();
        vm.expectRevert(AgentWallet.NotAgent.selector);
        vm.prank(THIEF);
        wallet.pay(opened, "inv-1", "permit", SHOP, 1, uint48(block.timestamp));
    }

    function test_stolen_server_can_still_pay_the_owners_list_up_to_the_total() public {
        pay("thief-1", SHOP, 49 * DOLLAR);
        pay("thief-2", CLOUD, DOLLAR);
        payReverts(abi.encodeWithSelector(AgentWallet.OverTotal.selector, 0, 1), "thief-3", SHOP, 1);
        eq(token.balanceOf(THIEF), 0, "the thief has nothing");
    }

    function test_an_old_wider_session_never_comes_back() public {
        open(500 * DOLLAR, 500 * DOLLAR);
        AgentWallet.Terms memory t = terms(5 * DOLLAR, 5 * DOLLAR);
        t.recipients = new address[](1);
        t.recipients[0] = CLOUD;
        openWith(t);
        payReverts(abi.encodeWithSelector(AgentWallet.RecipientNotAllowed.selector, SHOP), "inv-1", SHOP, 1);
        payReverts(abi.encodeWithSelector(AgentWallet.OverTotal.selector, 5 * DOLLAR, 6 * DOLLAR), "inv-1", CLOUD, 6 * DOLLAR);
    }

    // Terms.

    function test_terms_that_make_no_sense_are_refused() public {
        AgentWallet.Terms[] memory bad = new AgentWallet.Terms[](10);
        for (uint256 i; i < bad.length; ++i) bad[i] = terms(DOLLAR, DOLLAR);
        bad[0].agent = address(0);
        bad[1].agent = OWNER;
        bad[2].totalMicros = 0;
        bad[3].validUntil = uint48(START);
        bad[4].recipients = new address[](0);
        bad[5].recipients = new address[](65);
        bad[6].recipients[1] = address(0);
        bad[7].recipients[1] = address(wallet);
        bad[8].recipients[1] = address(token);
        bad[9].agent = address(wallet);
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(AgentWallet.BadTerms.selector);
            vm.prank(OWNER);
            wallet.open(bad[i]);
        }
        eq(wallet.sessionCount(), 1, "the open session is untouched");
    }

    function test_an_approval_nobody_could_use_is_refused_and_taking_one_back_is_not() public {
        pay("inv-1", SHOP, DOLLAR);
        approveReverts(abi.encodeWithSelector(AgentWallet.AlreadyPaid.selector, bytes32("inv-1")), "inv-1", SHOP, 40 * DOLLAR, uint48(START + 1 hours));
        bytes memory late = abi.encodeWithSelector(AgentWallet.Expired.selector);
        approveReverts(late, "inv-2", SHOP, 40 * DOLLAR, uint48(START - 1));
        open(50 * DOLLAR, 40 * DOLLAR);
        approveReverts(abi.encodeWithSelector(AgentWallet.BadTerms.selector), "inv-2", SHOP, 40 * DOLLAR - 1, uint48(START + 60));
        vm.prank(OWNER);
        wallet.approve(opened, "inv-2", SHOP, 40 * DOLLAR, uint48(START + 60));
        vm.warp(START + 1 days + 1);
        approveReverts(late, "inv-2", SHOP, 40 * DOLLAR, uint48(START + 2 days));
        vm.prank(OWNER);
        wallet.stop();
        approveReverts(late, "inv-2", SHOP, 40 * DOLLAR, uint48(START + 2 days));
        vm.prank(OWNER);
        wallet.approve(opened, "inv-2", SHOP, 0, 0);
    }

    function approveReverts(bytes memory why, bytes32 invoice, address to, uint64 micros, uint48 validUntil) private {
        vm.expectRevert(why);
        vm.prank(OWNER);
        wallet.approve(opened, invoice, to, micros, validUntil);
    }

    function test_a_payment_signed_under_older_terms_does_nothing_under_new_ones() public {
        uint32 before = opened;
        open(50 * DOLLAR, 50 * DOLLAR); // the same agent, list and limits
        vm.expectRevert(abi.encodeWithSelector(AgentWallet.OtherSession.selector, before + 1));
        vm.prank(AGENT);
        wallet.pay(before, "inv-1", "permit", SHOP, DOLLAR, uint48(START + 60));
        vm.expectRevert(abi.encodeWithSelector(AgentWallet.OtherSession.selector, before + 1));
        vm.prank(AGENT);
        wallet.pay(before + 2, "inv-1", "permit", SHOP, DOLLAR, uint48(START + 60));
    }

    function test_a_payment_before_the_stop_stays_and_one_after_it_does_not_happen() public {
        pay("inv-1", SHOP, DOLLAR);
        vm.prank(OWNER);
        wallet.stop();
        payReverts(abi.encodeWithSelector(AgentWallet.NotAgent.selector), "inv-2", SHOP, DOLLAR);
        open(50 * DOLLAR, 50 * DOLLAR);
        eq(token.balanceOf(SHOP), uint256(DOLLAR) * UNIT, "one payment");
        pay("inv-2", SHOP, DOLLAR);
    }

    function test_a_contract_can_be_the_owner() public {
        Safe safe = new Safe();
        wallet = new AgentWallet(address(safe), IERC20(address(token)));
        token.mint(address(wallet), 10 * uint256(DOLLAR) * UNIT);
        safe.act(address(wallet), abi.encodeCall(AgentWallet.open, (terms(5 * DOLLAR, DOLLAR))));
        opened = 1;
        safe.act(address(wallet), abi.encodeCall(AgentWallet.approve, (1, "inv-1", SHOP, 5 * DOLLAR, uint48(START + 60))));
        pay("inv-1", SHOP, 5 * DOLLAR);
        safe.act(address(wallet), abi.encodeCall(AgentWallet.stop, ()));
        safe.act(address(wallet), abi.encodeCall(AgentWallet.withdraw, (IERC20(address(token)), OWNER, 5 * uint256(DOLLAR) * UNIT)));
        eq(token.balanceOf(OWNER), 5 * uint256(DOLLAR) * UNIT, "the rest is back");
    }

    function test_a_wallet_needs_an_owner_who_can_act_and_a_token_with_6_to_18_decimals() public {
        IERC20 dollar = IERC20(address(token));
        vm.expectRevert(AgentWallet.BadTerms.selector);
        new AgentWallet(address(0), dollar);
        vm.expectRevert(AgentWallet.BadTerms.selector);
        new AgentWallet(address(token), dollar);
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.expectRevert(AgentWallet.BadTerms.selector);
        new AgentWallet(next, dollar); // the wallet itself
        for (uint8 decimals = 4; decimals < 32; ++decimals) {
            IERC20 odd = IERC20(address(new Odd(decimals, Odd.Way.Exact)));
            if (decimals < 6 || decimals > 18) vm.expectRevert(AgentWallet.BadTerms.selector);
            AgentWallet made = new AgentWallet(OWNER, odd);
            if (decimals >= 6 && decimals <= 18) eq(made.unit(), 10 ** (decimals - 6), "the unit");
        }
    }

    function test_the_list_holds_64_recipients_and_never_the_agent() public {
        AgentWallet.Terms memory t = terms(DOLLAR, DOLLAR);
        t.recipients = new address[](65);
        for (uint160 i; i < 65; ++i) t.recipients[i] = address(0x10000 + i);
        vm.expectRevert(AgentWallet.BadTerms.selector);
        vm.prank(OWNER);
        wallet.open(t);
        t.recipients = new address[](64);
        for (uint160 i; i < 64; ++i) t.recipients[i] = address(0x10000 + i);
        openWith(t);
        pay("inv-1", address(0x10000 + 63), 1);
        t.recipients[63] = AGENT;
        vm.expectRevert(AgentWallet.BadTerms.selector);
        vm.prank(OWNER);
        wallet.open(t);
    }

    // Tokens that behave oddly. What is counted is what moves.

    function test_every_allowed_number_of_decimals_moves_the_amount() public {
        for (uint8 decimals = 6; decimals <= 18; ++decimals) {
            Odd odd = new Odd(decimals, Odd.Way.Exact);
            wallet = new AgentWallet(OWNER, IERC20(address(odd)));
            odd.mint(address(wallet), 2 * 10 ** decimals);
            open(50 * DOLLAR, 50 * DOLLAR);
            pay("inv-1", SHOP, DOLLAR);
            eq(odd.balanceOf(SHOP), 10 ** decimals, "one dollar arrived");
            eq(odd.balanceOf(address(wallet)), 10 ** decimals, "one dollar is left");
        }
    }

    function test_only_a_token_that_moves_the_exact_amount_pays() public {
        payOdd(Odd.Way.Exact, false);
        payOdd(Odd.Way.ExactAndSilent, false); // answers nothing, as USDT does on some chains
        payOdd(Odd.Way.Reverts, true);
        payOdd(Odd.Way.SaysNo, true);
        payOdd(Odd.Way.SaysYesAndMovesNothing, true);
        payOdd(Odd.Way.SilentAndMovesNothing, true);
        payOdd(Odd.Way.FeeOnTop, true);
        payOdd(Odd.Way.FeeFromTheAmount, true);
    }

    function payOdd(Odd.Way way, bool refused) private {
        Odd odd = new Odd(6, way);
        wallet = new AgentWallet(OWNER, IERC20(address(odd)));
        odd.mint(address(wallet), 10 * DOLLAR);
        open(50 * DOLLAR, 50 * DOLLAR);
        if (refused) vm.expectRevert(AgentWallet.TransferFailed.selector);
        pay("inv-1", SHOP, DOLLAR);
        eq(spent(), refused ? 0 : DOLLAR, "the total");
        eq(odd.balanceOf(SHOP), refused ? 0 : DOLLAR, "the shop");
        eq(odd.balanceOf(address(wallet)), refused ? 10 * DOLLAR : 9 * DOLLAR, "the wallet");
        (,, uint64 booked,) = wallet.payments("inv-1");
        eq(booked, refused ? 0 : DOLLAR, "the wallet's books");
    }

    function test_a_withdrawal_the_token_refused_is_not_reported_as_done() public {
        IERC20[3] memory tokens = [IERC20(address(new Odd(6, Odd.Way.SaysNo))), IERC20(address(new Odd(6, Odd.Way.Reverts))), IERC20(address(0xC0DE))];
        for (uint256 i; i < tokens.length; ++i) {
            vm.expectRevert(AgentWallet.TransferFailed.selector);
            vm.prank(OWNER);
            wallet.withdraw(tokens[i], OWNER, 1);
        }
        vm.expectRevert(AgentWallet.BadTerms.selector);
        vm.prank(OWNER);
        wallet.withdraw(IERC20(address(token)), address(0), 1);
        vm.expectRevert(AgentWallet.BadTerms.selector); // it would report a success and move nothing
        vm.prank(OWNER);
        wallet.withdraw(IERC20(address(token)), address(wallet), 1);
    }

    function test_a_token_that_calls_back_gets_no_second_payment() public {
        Greedy greedy = new Greedy();
        wallet = new AgentWallet(OWNER, IERC20(address(greedy)));
        AgentWallet.Terms memory t = terms(2 * DOLLAR, 2 * DOLLAR);
        t.agent = address(greedy); // the worst case: the token holds the agent's key
        openWith(t);
        greedy.start(wallet, SHOP);
        eq(greedy.balanceOf(SHOP), DOLLAR, "one invoice, one transfer");
    }

    function testFuzz_a_payment_passes_only_inside_every_limit(uint64 total, uint64 ownerFrom, uint64 micros, bool listed, uint32 late, uint32 deadline)
        public
    {
        vm.assume(total > 0);
        token.mint(address(wallet), uint256(type(uint64).max) * UNIT);
        open(total, ownerFrom);
        vm.warp(START + late);
        bool passes = listed && micros > 0 && micros <= total && micros < ownerFrom && late <= 1 days && late <= deadline;
        vm.prank(AGENT);
        (bool ok,) = address(wallet).call(
            abi.encodeCall(AgentWallet.pay, (opened, "inv-1", "permit", listed ? SHOP : THIEF, micros, uint48(START + deadline)))
        );
        require(ok == passes, "the limits decide");
        eq(token.balanceOf(SHOP), passes ? uint256(micros) * UNIT : 0, "the shop");
        eq(token.balanceOf(THIEF), 0, "the thief");
    }
}

contract Safe {
    function act(address to, bytes calldata data) external {
        (bool ok,) = to.call(data);
        require(ok, "the call failed");
    }
}

contract Odd {
    enum Way {
        Exact,
        ExactAndSilent,
        Reverts,
        SaysNo,
        SaysYesAndMovesNothing,
        SilentAndMovesNothing,
        FeeOnTop,
        FeeFromTheAmount
    }

    uint8 public immutable decimals;
    Way private immutable way;
    mapping(address => uint256) public balanceOf;

    constructor(uint8 decimals_, Way way_) {
        decimals = decimals_;
        way = way_;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external {
        if (way == Way.Reverts) revert("no");
        if (way != Way.SaysNo && way != Way.SaysYesAndMovesNothing && way != Way.SilentAndMovesNothing) {
            balanceOf[msg.sender] -= way == Way.FeeOnTop ? amount + 1 : amount;
            balanceOf[to] += way == Way.FeeFromTheAmount ? amount - 1 : amount;
        }
        if (way == Way.ExactAndSilent || way == Way.SilentAndMovesNothing) return;
        uint256 answer = way == Way.SaysNo ? 0 : 1;
        assembly {
            mstore(0, answer)
            return(0, 32)
        }
    }
}

contract Greedy {
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    AgentWallet private wallet;
    address private shop;

    function start(AgentWallet w, address to) external {
        (wallet, shop) = (w, to);
        balanceOf[address(w)] = 10e6;
        w.pay(1, "inv-1", "permit", to, 1e6, uint48(block.timestamp));
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        (bool ok,) = address(wallet).call(abi.encodeCall(AgentWallet.pay, (1, "inv-1", "permit", shop, 1e6, uint48(block.timestamp))));
        require(!ok, "the same invoice was paid inside its own payment");
        return true;
    }
}

/// Owner, agent and strangers act in any order. It keeps its own books of what the
/// owner allowed and checks the wallet against them. Amounts are whole tens of
/// dollars, so that limits are often met exactly and often passed.
contract Actors is Base {
    uint64 private constant TEN = 10 * DOLLAR;

    uint256 public payments;
    uint256 public largePayments;
    uint256 public refusals;
    bool private broken;

    bool private isOpen;
    uint64 private total;
    uint64 private ownerFrom;
    uint48 private until;
    bool private cloudListed;
    uint64 private paidInSession;
    mapping(bytes32 => bool) private paid;
    mapping(bytes32 => bytes32) private approved;
    mapping(bytes32 => uint256) private approvedUntil;
    uint256 private invoices = 1; // the oldest one still open

    uint256 private immutable funded;
    uint256 private paidOut;
    uint256 private withdrawn;

    constructor() {
        deploy();
        token.mint(address(wallet), 1e6 * uint256(DOLLAR) * UNIT);
        funded = token.balanceOf(address(wallet));
    }

    function step(uint256 seed) public {
        uint256 r = uint256(keccak256(abi.encode(seed)));
        uint8 who = uint8(r);
        r >>= 8;
        if (who < 140) agentPays(r);
        else if (who < 175) ownerApproves(r);
        else if (who < 205) ownerOpens(r);
        else if (who < 212) stops(r & 1 == 1);
        else if (who < 225) strangerTriesEverything(r);
        else if (who < 235) ownerWithdraws(r);
        else vm.warp(block.timestamp + r % 3 hours);
    }

    // One of four neighbours: often open, sometimes paid already.
    function invoiceOf(uint256 r) private view returns (bytes32) {
        return bytes32(invoices + r % 4);
    }

    function agentPays(uint256 r) private {
        bytes32 id = invoiceOf(r);
        address to = [SHOP, SHOP, CLOUD, CLOUD, THIEF][(r >> 8) % 5];
        uint64 micros = uint64((r >> 16) % 9) * TEN;
        if ((r >> 32) & 1 == 1 && approved[id] != 0) (to, micros,,) = wallet.approvals(id); // what the owner approved
        bool stranger = (r >> 24) % 16 == 0;
        bool listed = to == SHOP || (to == CLOUD && cloudListed);
        bool owned = approved[id] == keccak256(abi.encode(to, micros)) && block.timestamp <= approvedUntil[id];
        uint256 deadline = block.timestamp + (r >> 40) % 60 - ((r >> 48) % 8 == 0 ? 60 : 0); // sometimes over already
        uint32 session = (r >> 56) % 16 == 0 ? opened ^ 1 : opened; // sometimes another
        bool should = isOpen && !stranger && session == opened && deadline >= block.timestamp && listed && (micros < ownerFrom || owned) && micros > 0 && !paid[id] && block.timestamp <= until
            && micros <= total - paidInSession && uint256(micros) * UNIT <= token.balanceOf(address(wallet));
        vm.prank(stranger ? THIEF : AGENT);
        try wallet.pay(session, id, "permit", to, micros, uint48(deadline)) {
            if (!should) broken = true;
            paid[id] = true;
            paidInSession += micros;
            paidOut += uint256(micros) * UNIT;
            ++payments;
            while (paid[bytes32(invoices)]) ++invoices;
            if (micros >= ownerFrom) ++largePayments;
        } catch {
            if (should) broken = true;
            ++refusals;
        }
    }

    function ownerApproves(uint256 r) private {
        if (!isOpen || block.timestamp > until) return;
        bytes32 id = invoiceOf(r);
        if (paid[id]) return;
        address to = [SHOP, CLOUD][(r >> 8) % 2];
        uint64 micros = uint64((r >> 16) % 9) * TEN;
        uint32 session = (r >> 56) % 16 == 0 ? opened ^ 1 : opened; // sometimes another
        bool should = session == opened && (micros == 0 || ((to == SHOP || cloudListed) && micros >= ownerFrom && micros <= total - paidInSession));
        vm.prank(OWNER);
        try wallet.approve(session, id, to, micros, uint48(block.timestamp + (r >> 24) % 6 hours)) {
            if (!should) broken = true;
            (approved[id], approvedUntil[id]) = (keccak256(abi.encode(to, micros)), block.timestamp + (r >> 24) % 6 hours);
        } catch {
            if (should) broken = true;
        }
    }

    function ownerOpens(uint256 r) private {
        AgentWallet.Terms memory t = terms(uint64(1 + r % 20) * TEN, uint64((r >> 8) % 6) * TEN);
        t.validUntil = uint48(block.timestamp + 1 hours + (r >> 16) % 1 days);
        cloudListed = (r >> 48) & 1 == 1;
        if (!cloudListed) t.recipients[1] = SHOP;
        openWith(t);
        (isOpen, total, ownerFrom, until, paidInSession) = (true, t.totalMicros, t.ownerFromMicros, t.validUntil, 0);
        forgetApprovals();
    }

    function stops(bool byAgent) private {
        if (byAgent && !isOpen) return;
        vm.prank(byAgent ? AGENT : OWNER);
        wallet.stop();
        isOpen = false;
        forgetApprovals();
    }

    function forgetApprovals() private {
        for (uint256 i; i < 4; ++i) delete approved[bytes32(invoices + i)]; // no other one is used again
    }

    function ownerWithdraws(uint256 r) private {
        uint256 amount = r % (token.balanceOf(address(wallet)) / 200 + 1);
        vm.prank(OWNER);
        wallet.withdraw(IERC20(address(token)), OWNER, amount);
        withdrawn += amount;
    }

    function strangerTriesEverything(uint256 r) private {
        AgentWallet.Terms memory t = terms(1000 * DOLLAR, 1000 * DOLLAR);
        t.recipients[0] = THIEF;
        bytes[3] memory calls = [
            abi.encodeCall(AgentWallet.open, (t)),
            abi.encodeCall(AgentWallet.approve, (opened, invoiceOf(r), SHOP, 80 * DOLLAR, type(uint48).max)),
            abi.encodeCall(AgentWallet.withdraw, (IERC20(address(token)), THIEF, r % 1e18))
        ];
        for (uint256 i; i < calls.length; ++i) {
            vm.prank(r & 1 == 1 ? AGENT : THIEF);
            (bool ok,) = address(wallet).call(calls[i]);
            if (ok) broken = true;
        }
    }

    function check() external view {
        require(!broken, "the wallet and the owner's books disagree");
        require(paidInSession <= total, "more than the total was paid");
        require(token.balanceOf(THIEF) == 0 && token.balanceOf(AGENT) == 0, "a thief has money");
        require(token.balanceOf(address(wallet)) == funded - paidOut - withdrawn, "money is missing");
        require(token.balanceOf(SHOP) + token.balanceOf(CLOUD) == paidOut, "the payees have what was paid");
    }
}

contract AgentWalletInvariants {
    Actors private actors;

    function setUp() public {
        actors = new Actors();
    }

    function targetContracts() public view returns (address[] memory list) {
        list = new address[](1);
        list[0] = address(actors);
    }

    function invariant_the_wallet_keeps_the_owners_books() public view {
        actors.check();
    }

    // A run that never pays or never refuses would prove nothing.
    function test_random_days_pay_and_refuse_often() public {
        for (uint256 i; i < 6000; ++i) actors.step(i);
        actors.check();
        require(actors.payments() >= 90, "too few payments");
        require(actors.largePayments() >= 20, "too few approved ones");
        require(actors.refusals() >= 1000, "too few refusals");
    }
}
