"""Offline consistency checks for the recorded Testnet treasury profile."""
import json
import pathlib
import sys

TESTNET = pathlib.Path(__file__).resolve().parents[1] / "deployments/testnet"


def check_bindings(personal: dict, treasury: dict) -> list[str]:
    errors = []
    for manifest, profile in ((personal, "personal-passkey-v1"), (treasury, "treasury-v1")):
        if manifest["profile"] != profile:
            errors.append(f"expected {profile}")
        if manifest["network"] != "testnet" or manifest["networkPassphrase"] != "Test SDF Network ; September 2015":
            errors.append(f"{profile}: expected Stellar Testnet")

    deployment = personal["testnetDeployment"]
    shared = treasury["sharedWithPersonalPasskeyProfile"]
    for name in ("webauthnVerifier", "spendingLimitPolicy"):
        if not deployment[name]["id"] or shared.get(name) != deployment[name]["id"]:
            errors.append(f"{name}: treasury binding differs from the personal deployment")
    if treasury["poolWasmSha256"] != deployment["testAccount"]["poolWasmSha256"]:
        errors.append("the two profiles record different pool code")
    return errors


def check_teams(treasury: dict) -> list[str]:
    """Mirror the two-person minimum for each role independently."""
    errors = []
    account = treasury["testnetDeployment"]["testTreasury"]
    for role in ("approvers", "admins"):
        team = account[role]
        signers = team["signers"]
        if not isinstance(signers, list):
            errors.append(f"{role}: expected a signer list")
            continue
        members = set()
        for signer in signers:
            if not isinstance(signer, dict) or len(signer) != 1:
                errors.append(f"{role}: expected one signer type per member")
                continue
            kind, value = next(iter(signer.items()))
            if kind not in ("passkey", "wallet") or not isinstance(value, str) or not value.strip():
                errors.append(f"{role}: missing or unknown signer")
                continue
            identity = (kind, value.lower() if kind == "passkey" else value)
            if identity in members:
                errors.append(f"{role}: repeated signer")
            members.add(identity)
        threshold = team["threshold"]
        if type(threshold) is not int or not 2 <= threshold <= len(members):
            errors.append(f"{role}: threshold must be between two and the distinct signer count")
    return errors


def main() -> int:
    try:
        personal = json.loads((TESTNET / "personal-passkey-account.v1.json").read_text())
        treasury = json.loads((TESTNET / "business-treasury.v1.json").read_text())
        errors = check_bindings(personal, treasury) + check_teams(treasury)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"Cannot read account manifests ({type(exc).__name__})", file=sys.stderr)
        return 1
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print("Testnet treasury profile is consistent with the recorded account manifests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
