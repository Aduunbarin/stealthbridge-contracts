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


def main() -> int:
    try:
        personal = json.loads((TESTNET / "personal-passkey-account.v1.json").read_text())
        treasury = json.loads((TESTNET / "business-treasury.v1.json").read_text())
        errors = check_bindings(personal, treasury)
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
