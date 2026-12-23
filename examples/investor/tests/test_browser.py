"""Desktop Playwright checks with a real, disposable CTAP2 authenticator."""
from contextlib import contextmanager
import re
import unittest

from playwright.sync_api import expect, sync_playwright

from demo_fixture import demo_site, seed_pending, stored

OBSERVE_CEREMONIES = """
window.ceremonies = {create:0,get:0};
for (const name of ['create','get']) {
 const original = navigator.credentials[name].bind(navigator.credentials);
 Object.defineProperty(navigator.credentials,name,{async value(options){
  window.ceremonies[name]++;
  document.documentElement.dataset[name+"Calls"]=window.ceremonies[name];
  window.ceremonyController = new AbortController();
  options.signal?.addEventListener('abort',()=>window.ceremonyController.abort(),{once:true});
  if(window.holdCeremony===name)await new Promise(resolve=>{window.resumeCeremony=resolve});
  if(window.testPromptTimeout)options.publicKey.timeout=window.testPromptTimeout;
  const result=await original({...options,signal:window.ceremonyController.signal});
  if(window.holdResult===name){
   document.documentElement.dataset.heldResult=name;
   await new Promise(resolve=>{window.releaseResult=resolve});
  }
  return result;
 }});
}
"""


@contextmanager
def desktop(*, challenges=None):
    with demo_site() as site, sync_playwright() as driver:
        browser = driver.chromium.launch(headless=True)
        try:
            options = {"viewport": {"width": 1280, "height": 900}}
            if challenges is None:
                options["http_credentials"] = {"username": "owner", "password": site.password}
            context = browser.new_context(**options)
            context.set_default_timeout(5000)
            context.add_init_script(OBSERVE_CEREMONIES)
            page = context.new_page()
            session = context.new_cdp_session(page)
            if challenges is not None:
                def answer(event):
                    challenge = event["authChallenge"]
                    challenges.append((challenge["origin"], challenge["scheme"].lower(), challenge["realm"]))
                    session.send("Fetch.continueWithAuth", {
                        "requestId": event["requestId"],
                        "authChallengeResponse": {
                            "response": "ProvideCredentials", "username": "owner", "password": site.password,
                        },
                    })

                session.on("Fetch.authRequired", answer)
                session.on("Fetch.requestPaused", lambda event: session.send(
                    "Fetch.continueRequest", {"requestId": event["requestId"]},
                ))
                session.send("Fetch.enable", {"handleAuthRequests": True})

            session.send("WebAuthn.enable")
            device = session.send("WebAuthn.addVirtualAuthenticator", {"options": {
                "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                "hasUserVerification": True, "isUserVerified": True,
                "automaticPresenceSimulation": True,
            }})["authenticatorId"]
            try:
                page.goto(site.origin)
                yield site, page, session, device
            finally:
                session.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": device})
                context.close()
        finally:
            browser.close()


def open_security(page):
    page.get_by_role("button", name="Owner", exact=True).click()
    page.get_by_role("button", name="Security", exact=True).click()
    expect(page.get_by_role("dialog", name="Security")).to_be_visible()


def enroll(page):
    open_security(page)
    page.get_by_role("button", name="Set up passkey").click()
    expect(page.get_by_text("Passkey registered", exact=True)).to_be_visible()
    expect(page.get_by_role("checkbox")).not_to_be_checked()


def close_dialog(page):
    page.get_by_role("dialog").get_by_role("button", name="Close", exact=True).click()
    expect(page.get_by_role("dialog")).to_have_count(0)


def row(page, order):
    return page.get_by_role("row").filter(has=page.get_by_text(order, exact=True))


def decide(page, order, action):
    row(page, order).get_by_role("button", name=action, exact=True).click()


def presence(session, device, enabled):
    session.send("WebAuthn.setAutomaticPresenceSimulation", {
        "authenticatorId": device, "enabled": enabled,
    })


class BrowserTests(unittest.TestCase):
    def test_adapter_native_and_fallback_use_real_credentials(self):
        for native in (True, False):
            with self.subTest(native=native), desktop() as (site, page, session, device):
                seed_pending(site, "adapter-test")
                if not native:
                    page.evaluate("""() => {
                        PublicKeyCredential.parseCreationOptionsFromJSON=undefined;
                        PublicKeyCredential.parseRequestOptionsFromJSON=undefined;
                        PublicKeyCredential.prototype.toJSON=undefined;
                    }""")
                enroll(page)
                credential = session.send("WebAuthn.getCredentials", {"authenticatorId": device})["credentials"]
                self.assertEqual(len(credential), 1)
                self.assertIs(credential[0]["isResidentCredential"], True)
                page.get_by_role("checkbox").click()
                expect(page.get_by_role("checkbox")).to_be_checked()
                close_dialog(page)
                decide(page, "adapter-test", "Approve")
                expect(row(page, "adapter-test").get_by_text("Approved", exact=True)).to_be_visible()
                self.assertEqual(page.evaluate("window.ceremonies"), {"create": 1, "get": 1})

    def test_security_keyboard_race_expiry_reopen_remove_and_register(self):
        with desktop() as (site, page, session, device):
            seed_pending(site, "winning-key")
            owner = page.get_by_role("button", name="Owner", exact=True)
            owner.focus()
            page.keyboard.press("ArrowDown")
            expect(page.get_by_role("button", name="Security", exact=True)).to_be_focused()
            page.keyboard.press("Escape")
            expect(owner).to_be_focused()
            page.keyboard.press("Enter")
            page.keyboard.press("Enter")
            expect(page.get_by_role("dialog", name="Security")).to_be_visible()
            expect(page.get_by_role("checkbox")).to_have_count(0)
            self.assertLess(page.get_by_role("dialog").bounding_box()["width"], 600)
            peer = page.context.new_page()
            peer.goto(site.origin)
            open_security(peer)
            page.evaluate("window.holdCeremony='create'")
            page.get_by_role("button", name="Set up passkey").click()
            expect(page.locator("html")).to_have_attribute("data-create-calls","1")
            peer.get_by_role("button", name="Set up passkey").click()
            expect(peer.get_by_role("status").filter(has_text="Setup is already in progress")).to_be_visible()
            self.assertEqual(peer.evaluate("window.ceremonies.create"), 0)
            page.bring_to_front()
            page.evaluate("window.holdCeremony=null; window.resumeCeremony()")
            expect(page.get_by_text("Passkey registered", exact=True)).to_be_visible()
            expect(page.locator("#registration-date")).not_to_be_empty()
            page.get_by_role("checkbox").click()
            expect(page.get_by_role("checkbox")).to_be_checked()
            close_dialog(page)
            expect(owner).to_be_focused()
            decide(page, "winning-key", "Reject")
            expect(row(page, "winning-key").get_by_text("Rejected", exact=True)).to_be_visible()
            open_security(page)
            expect(page.get_by_role("checkbox")).to_be_checked()
            page.get_by_role("button", name="Remove", exact=True).click()
            page.get_by_role("button", name="Keep passkey").click()
            expect(page.get_by_role("checkbox")).to_be_checked()
            page.get_by_role("button", name="Remove", exact=True).click()
            page.get_by_role("button", name="Remove passkey").click()
            expect(page.get_by_role("checkbox")).to_have_count(0)

            page.evaluate("window.holdCeremony='create'")
            page.get_by_role("button", name="Set up passkey").click()
            expect(page.locator("html")).to_have_attribute("data-create-calls","2")
            stored(site, "UPDATE owner_challenges SET expires_at=0")
            page.evaluate("window.holdCeremony=null; window.resumeCeremony()")
            expect(page.locator("#security-message")).to_contain_text("verification failed")
            expect(page.get_by_role("checkbox")).to_have_count(0)
            page.get_by_role("button", name="Set up passkey").click()
            expect(page.get_by_text("Passkey registered", exact=True)).to_be_visible()
            expect(page.get_by_role("checkbox")).not_to_be_checked()
            self.assertEqual(page.evaluate("window.ceremonies.create"), 3)
            peer.close()

    def test_decision_cancel_polling_stale_tab_unsupported_and_old_confirmations(self):
        with desktop() as (site, page, session, device):
            seed_pending(site, "protected", "stale", "legacy-yes", "legacy-no")
            enroll(page)
            page.get_by_role("checkbox").click()
            expect(page.get_by_role("checkbox")).to_be_checked()
            close_dialog(page)
            finishes = []
            page.on("request", lambda request: finishes.append(request.url) if
                    request.method == "POST" and request.url.endswith("/review") else None)
            presence(session, device, False)
            decide(page, "protected", "Approve")
            expect(page.locator("html")).to_have_attribute("data-get-calls","1")
            expect(page.get_by_role("dialog")).to_have_count(0)
            seed_pending(site, "new-first")
            page.evaluate("refresh()")
            expect(row(page, "new-first")).to_be_visible()
            expect(row(page, "protected").get_by_role("button", name="Approve")).to_be_disabled()
            page.evaluate("window.ceremonyController.abort()")
            expect(page.locator("#notice")).to_contain_text("Try again")
            self.assertEqual(finishes, [])
            expect(row(page, "protected").get_by_text("Needs review", exact=True)).to_be_visible()

            session.send("WebAuthn.setUserVerified", {"authenticatorId": device, "isUserVerified": False})
            page.evaluate("window.testPromptTimeout=1000")
            presence(session, device, True)
            decide(page, "protected", "Approve")
            expect(page.locator("html")).to_have_attribute("data-get-calls","2")
            expect(row(page, "protected").get_by_role("button", name="Approve")).to_be_enabled(timeout=8000)
            expect(row(page, "protected").get_by_text("Needs review", exact=True)).to_be_visible()
            session.send("WebAuthn.setUserVerified", {"authenticatorId": device, "isUserVerified": True})
            page.evaluate("window.testPromptTimeout=0")
            decide(page, "protected", "Approve")
            expect(row(page, "protected").get_by_text("Approved", exact=True)).to_be_visible()
            expect(row(page, "new-first").get_by_text("Needs review", exact=True)).to_be_visible()

            page.evaluate("window.holdCeremony='get'")
            decide(page, "stale", "Reject")
            expect(page.locator("html")).to_have_attribute("data-get-calls","4")
            status = site.owner.get("/security").raise_for_status().json()
            site.owner.post("/security/setting", json={"revision": status["revision"], "enabled": False}).raise_for_status()
            page.evaluate("window.holdCeremony=null; window.resumeCeremony()")
            expect(page.locator("#notice")).to_contain_text("security settings changed")
            expect(row(page, "stale").get_by_text("Needs review", exact=True)).to_be_visible()

            for order, action, result in (("legacy-yes", "Approve", "Approved"), ("legacy-no", "Reject", "Rejected")):
                decide(page, order, action)
                dialog = page.get_by_role("dialog", name=action + " refund?")
                expect(dialog).to_be_visible()
                dialog.get_by_role("button", name=action + " refund").click()
                expect(row(page, order).get_by_text(result, exact=True)).to_be_visible()
            self.assertEqual(page.evaluate("window.ceremonies.get"), 4)

            status = site.owner.get("/security").raise_for_status().json()
            site.owner.post("/security/setting", json={"revision": status["revision"], "enabled": True}).raise_for_status()
            page.evaluate("Object.defineProperty(window,'PublicKeyCredential',{value:undefined})")
            decide(page, "stale", "Reject")
            expect(page.locator("#notice")).to_contain_text("browser does not support passkeys")
            expect(page.get_by_role("dialog")).to_have_count(0)
            expect(row(page, "stale").get_by_text("Needs review", exact=True)).to_be_visible()
            open_security(page)
            expect(page.get_by_role("checkbox")).to_be_checked()
            expect(page.locator("#security-message")).to_contain_text("browser does not support passkeys")
            page.get_by_role("checkbox").click()
            expect(page.get_by_role("checkbox")).not_to_be_checked()

    def test_security_late_browser_creation_after_close_and_deadline(self):
        for end in ("close", "deadline"):
            with self.subTest(end=end), desktop() as (site, page, _, _):
                finishes = []
                page.on("request", lambda request: finishes.append(request.url)
                        if request.url.endswith("/security/register/finish") else None)
                page.clock.install()
                open_security(page)
                page.evaluate("window.holdResult='create'")
                page.get_by_role("button", name="Set up passkey").click()
                expect(page.locator("html")).to_have_attribute("data-held-result", "create")
                if end == "close":
                    close_dialog(page)
                else:
                    page.clock.fast_forward(91000)
                self.assertTrue(page.evaluate("window.ceremonyController.signal.aborted"))
                self.assertFalse(site.owner.get("/security").json()["registered"])
                expired = stored(site, "SELECT id FROM owner_challenges")[0][0]
                stored(site, "UPDATE owner_challenges SET expires_at=0 WHERE id=?", (expired,))
                page.evaluate("window.holdResult=null; window.releaseResult()")
                if end == "deadline":
                    expect(page.get_by_role("button", name="Set up passkey")).to_be_enabled()
                    close_dialog(page)
                open_security(page)
                page.get_by_role("button", name="Set up passkey").click()
                expect(page.get_by_text("Passkey registered", exact=True)).to_be_visible()
                expect(page.get_by_role("checkbox")).not_to_be_checked()
                self.assertEqual(len(finishes), 1)
                self.assertEqual(stored(site, "SELECT revision FROM owner_security"), [(1,)])

    def test_decision_slow_polls_and_lost_finish_reconcile_without_resubmission(self):
        with desktop() as (site, page, _, _):
            seed_pending(site, "lost-finish")
            enroll(page)
            page.get_by_role("checkbox").click()
            expect(page.get_by_role("checkbox")).to_be_checked()
            close_dialog(page)
            expect(page.locator("#live")).to_contain_text("Live updates")
            page.clock.install()
            finishes, polls = [], []

            def hold_activity(route):
                snapshot = site.owner.get("/activity").raise_for_status().json()
                polls.append((route, snapshot))

            def lose_response(route):
                result = route.fetch()
                finishes.append(result.status)
                route.abort("failed")

            def start_poll():
                with page.expect_event("request", predicate=lambda request: request.url.endswith("/activity")):
                    page.evaluate("void refresh()")

            def wait_for_poll(count):
                for _ in range(25):
                    if len(polls) >= count:
                        return
                    page.wait_for_timeout(40)
                self.fail(f"Expected {count} activity reads, observed {len(polls)}")

            def release_poll(index):
                wait_for_poll(index + 1)
                route, snapshot = polls[index]
                route.fulfill(json=snapshot)

            page.route("**/activity", hold_activity)
            page.route("**/review", lose_response)
            seed_pending(site, "slow-visible")
            start_poll()
            wait_for_poll(1)
            for _ in range(3):
                page.clock.fast_forward(2600)
            self.assertEqual(len(polls), 1)
            release_poll(0)
            expect(row(page, "slow-visible")).to_be_visible()

            start_poll()
            decide(page, "lost-finish", "Approve")
            for _ in range(20):
                if page.evaluate("freshActivity"):
                    break
                page.wait_for_timeout(50)
            self.assertTrue(page.evaluate("freshActivity"))
            for _ in range(3):
                page.clock.fast_forward(2600)
            self.assertEqual(len(polls), 2)
            expect(row(page, "lost-finish").get_by_role("button", name="Approve")).to_be_disabled()
            with page.expect_event("request", predicate=lambda request: request.url.endswith("/activity")):
                release_poll(1)
            release_poll(2)
            expect(row(page, "lost-finish").get_by_text("Approved", exact=True)).to_be_visible()
            expect(page.locator("#notice")).to_contain_text("This refund is approved.")
            self.assertEqual(finishes, [200])
            self.assertEqual(stored(site, "SELECT count(*) FROM owner_verifications"), [(1,)])

    def test_receipt_verified_approval_rejection_and_old_rows_after_restart(self):
        challenges = []
        with desktop(challenges=challenges) as (site, page, session, device):
            seed_pending(site, "old-row", "passkey-yes", "passkey-no")
            site.owner.post("/review", json={"order": "old-row", "approve": True}).raise_for_status()
            enroll(page)
            page.get_by_role("checkbox").click()
            expect(page.get_by_role("checkbox")).to_be_checked()
            close_dialog(page)
            original_device_key = session.send("WebAuthn.getCredentials", {
                "authenticatorId": device,
            })["credentials"][0]["credentialId"]
            initial_origin = site.origin
            self.assertIn((initial_origin, "basic", "HELM Owner"), challenges)
            challenges.clear()
            site.stop()
            site.origin = None
            site.start(excluded=site.standard_ports)
            self.assertNotEqual(site.origin, initial_origin)
            page.goto(site.origin)
            self.assertIn((site.origin, "basic", "HELM Owner"), challenges)
            self.assertEqual(session.send("WebAuthn.getCredentials", {
                "authenticatorId": device,
            })["credentials"][0]["credentialId"], original_device_key)
            for order, action, status in (("passkey-yes", "Approve", "Approved"), ("passkey-no", "Reject", "Rejected")):
                decide(page, order, action)
                expect(row(page, order).get_by_text(status, exact=True)).to_be_visible()
                row(page, order).get_by_role("button", name="View receipt").click()
                receipt = page.get_by_role("dialog", name="Decision receipt")
                expect(receipt.get_by_text(status + " by passkey", exact=False)).to_be_visible()
                expect(receipt.get_by_text("Passkey verification: Verified", exact=False)).to_be_visible()
                expect(receipt.get_by_text("Signed receipt verified at submission", exact=False)).to_be_visible()
                expect(receipt.get_by_text(re.compile(r"^[0-9a-f]{12}$"))).to_be_visible()
                expect(receipt.get_by_text("initial signature covers", exact=False)).to_be_visible()
                close_dialog(page)
            row(page, "old-row").get_by_role("button", name="View receipt").click()
            expect(page.get_by_role("dialog").get_by_text("Passkey verification:", exact=False)).to_have_count(0)
