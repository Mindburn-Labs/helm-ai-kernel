"""Build and verify passkey ceremonies with the pinned WebAuthn library."""
import json

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

PROOF_ERRORS = (WebAuthnException, ValueError)


def registration_options(owner, challenge):
    options = generate_registration_options(
        rp_id=challenge["rp_id"], rp_name="HELM investor demo",
        user_name=owner["owner"], user_id=challenge["user_handle"],
        challenge=challenge["challenge"], timeout=90000,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED, require_resident_key=True,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    return json.loads(options_to_json(options))


def verify_registration(owner, challenge, credential):
    checked = verify_registration_response(
        credential=credential, expected_challenge=challenge["challenge"],
        expected_rp_id=challenge["rp_id"], expected_origin=challenge["origin"],
        require_user_presence=True, require_user_verification=True,
    )
    verified_id = bytes_to_base64url(checked.credential_id)
    if credential["id"] != verified_id or credential["rawId"] != verified_id:
        raise ValueError("Wrong registration credential")
    return checked.credential_id, checked.credential_public_key, checked.sign_count


def assertion_options(owner, challenge):
    options = generate_authentication_options(
        rp_id=challenge["rp_id"], challenge=challenge["challenge"], timeout=90000,
        allow_credentials=[PublicKeyCredentialDescriptor(id=owner["credential_id"])],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return json.loads(options_to_json(options))


def verify_assertion(owner, challenge, credential):
    expected_id = bytes_to_base64url(owner["credential_id"])
    if credential["id"] != expected_id or credential["rawId"] != expected_id:
        raise ValueError("Wrong credential")
    handle = credential["response"].get("userHandle")
    if handle is not None and base64url_to_bytes(handle) != owner["user_handle"]:
        raise ValueError("Wrong user handle")
    checked = verify_authentication_response(
        credential=credential, expected_challenge=challenge["challenge"],
        expected_rp_id=challenge["rp_id"], expected_origin=challenge["origin"],
        credential_public_key=owner["public_key"], credential_current_sign_count=owner["sign_count"],
        require_user_verification=True,
    )
    return checked.new_sign_count
