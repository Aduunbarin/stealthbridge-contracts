#!/usr/bin/env bash
# End-to-end private payment with the pinned Stellar Private Payments (SPP)
# release: register, shield (deposit), private send, scan (notes) and withdraw.
#
#   scripts/spp_e2e.sh local   [--work DIR]
#   scripts/spp_e2e.sh testnet [--work DIR] [--asset xlm|eurc|usdc] [--sender ALIAS] [--recipient ALIAS]
#
# local:   deploys the pinned upstream contracts (pool WASM byte-identical to
#          Testnet, released verification keys) to a stellar/quickstart on
#          127.0.0.1:8000, with throwaway keys in an isolated Stellar CLI config.
#          Nothing is broadcast to Testnet.
# testnet: runs the same flow against the pool locked in
#          integrations/privacy-dependency-lock.v2.json, with disposable test
#          keys from the Stellar CLI keystore (default sb_customer_test pays,
#          sb_guardian_test receives). Never pass admin or relayer keys.
#          EURC and USDC need a trustline (created here) and test tokens from
#          Circle's faucet; the script stops and prints the address if short.
#          USDC uses StealthBridge's own pool (lock: stealthbridgePools), which
#          upstream's manifest does not list: the script adds it to a copy.
#
# Inputs are verified against the lock: the released spp binary, the released
# circuits (dist.tar.gz) and the upstream source at the deployment commit.
# Overrides (already-verified local copies): SPP_BIN, SPP_CIRCUITS_DIR.
# SPP_BOOTNODE_URL: history service (bootnode) for pools older than the RPC window.
# Output: every tx hash on stdout and in $WORK/<mode>/txs.json.
set -euo pipefail

die() { echo "spp_e2e: $*" >&2; exit 1; }
step() { echo "==> $*" >&2; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOCK="$ROOT/integrations/privacy-dependency-lock.v2.json"
MODE="${1:-}"; shift || true
case "$MODE" in local|testnet) ;; *) die "usage: spp_e2e.sh local|testnet [--work DIR] [--asset xlm|eurc|usdc] [--sender A] [--recipient B] [--capture-shield FILE]";; esac
WORK="${SPP_E2E_WORK:-$ROOT/target/spp-e2e}"
ASSET=xlm SENDER=sb_customer_test RECIPIENT=sb_guardian_test CAPTURE_SHIELD=""
while [ $# -gt 0 ]; do
  case "$1" in
    --capture-shield) CAPTURE_SHIELD="$2"; shift 2;;
    --work) WORK="$2"; shift 2;;
    --asset) ASSET="$2"; shift 2;;
    --sender) SENDER="$2"; shift 2;;
    --recipient) RECIPIENT="$2"; shift 2;;
    *) die "unknown option $1";;
  esac
done
case "$ASSET" in xlm|eurc|usdc) ;; *) die "--asset must be xlm, eurc or usdc";; esac
[ "$MODE" = local ] && [ "$ASSET" != xlm ] && die "the local deployment has a native pool only"
for k in "$SENDER" "$RECIPIENT"; do
  case "$k" in sb_protocol_deployer|operator_local|sb_relayer|sb_local_admin|sb_local_relayer) die "refusing admin/relayer key $k";; esac
done
mkdir -p "$WORK"
WORK="$(cd "$WORK" && pwd)"

eval "$(python3 -I - "$LOCK" "$ASSET" <<'PY'
import json, shlex, sys
rail = json.load(open(sys.argv[1]))["rails"]["personal-shielded-pool"]
up, asset = rail["upstream"], sys.argv[2]
own = rail.get("stealthbridgePools", {}).get("contracts", [])
pools = [c for c in rail["testnetDeployment"]["contracts"] + own if c["role"] == "pool" and c.get("gvk") == "off"]
want = "native" if asset == "xlm" else asset.upper() + ":"
pool = [c for c in pools if (c["asset"] == "native") == (asset == "xlm") and c["asset"].startswith(want)]
assert len(pool) == 1, f"lock has {len(pool)} plain {asset} pools"
out = {
  "COMMIT": up["deploymentCommit"], "CLI_TAG": up["cliRelease"]["tag"],
  "CLI_SHA": up["cliRelease"]["assetSha256"]["spp-x86_64-unknown-linux-gnu.tar.gz"],
  "DIST_SHA": up["cliRelease"]["assetSha256"]["dist.tar.gz"],
  "STELLAR_CLI": rail["toolchain"]["stellarCli"].split("#")[0],
  "TESTNET_POOL": pool[0]["id"], "TESTNET_ASSET": pool[0]["asset"],
  "OWN_POOL": json.dumps(pool[0]) if pool[0] in own else "",
}
for k, v in out.items(): print(f"{k}={shlex.quote(v)}")
PY
)"
have="$(stellar --version | head -1)"
case "$have" in "stellar $STELLAR_CLI "*) ;; *) die "need Stellar CLI $STELLAR_CLI, have: $have";; esac
RELEASE="https://github.com/NethermindEth/stellar-private-payments/releases/download/$CLI_TAG"

fetch() { # url sha256 dest
  [ -f "$3" ] && echo "$2  $3" | sha256sum -c --status - && return 0
  curl -fsSL --retry 3 -o "$3.part" "$1" && mv "$3.part" "$3"
  echo "$2  $3" | sha256sum -c --status - || die "sha256 mismatch for $1"
}

# --- pinned inputs ---------------------------------------------------------
if [ -z "${SPP_BIN:-}" ]; then
  step "spp $CLI_TAG (release binary, sha256 from the lock)"
  fetch "$RELEASE/spp-x86_64-unknown-linux-gnu.tar.gz" "$CLI_SHA" "$WORK/spp.tar.gz"
  mkdir -p "$WORK/bin" && tar -xzf "$WORK/spp.tar.gz" -C "$WORK/bin" spp
  SPP_BIN="$WORK/bin/spp"
fi
"$SPP_BIN" --version | grep -qx "spp ${CLI_TAG#cli-v}" || die "$SPP_BIN is not ${CLI_TAG}"
if [ -z "${SPP_CIRCUITS_DIR:-}" ]; then
  step "released circuits (dist.tar.gz, sha256 from the lock)"
  fetch "$RELEASE/dist.tar.gz" "$DIST_SHA" "$WORK/dist.tar.gz"
  [ -d "$WORK/dist/circuits" ] || { mkdir -p "$WORK/dist" && tar -xzf "$WORK/dist.tar.gz" -C "$WORK/dist"; }
  SPP_CIRCUITS_DIR="$WORK/dist/circuits"
fi
UP="$WORK/upstream"
if [ "$(git -C "$UP" rev-parse HEAD 2>/dev/null)" != "$COMMIT" ]; then
  step "upstream source at $COMMIT"
  mkdir -p "$UP"
  [ -d "$UP/.git" ] || { git -C "$UP" init -q && git -C "$UP" remote add origin https://github.com/NethermindEth/stellar-private-payments.git; }
  git -C "$UP" fetch -q --depth 1 origin "$COMMIT"
  git -C "$UP" checkout -q --detach FETCH_HEAD
fi
test "$(git -C "$UP" rev-parse HEAD)" = "$COMMIT"

# --- network and deployment ------------------------------------------------
RUN="$WORK/$MODE"
rm -rf "$RUN/spp-data" && mkdir -p "$RUN"
TXS="$RUN/txs.json"; echo '[]' > "$TXS"
if [ "$MODE" = local ]; then
  RPC=http://127.0.0.1:8000
  curl -sf -m 5 -X POST "$RPC/rpc" -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' | grep -q healthy \
    || die "no quickstart on 127.0.0.1:8000 (see CLAUDE.md 'Local network E2E')"
  # Throwaway keys and network config, isolated from the developer keystore.
  export XDG_CONFIG_HOME="$RUN/config"
  rm -rf "$XDG_CONFIG_HOME" && mkdir -p "$XDG_CONFIG_HOME"
  stellar network add local --rpc-url "$RPC/rpc" --network-passphrase "Standalone Network ; February 2017"
  NET=local
  fund() { curl -sf "$RPC/friendbot?addr=$(stellar keys address "$1")" >/dev/null || die "friendbot failed for $1"; }
  SENDER=e2e_alice RECIPIENT=e2e_bob
  for k in e2e_deployer "$SENDER" "$RECIPIENT"; do stellar keys generate "$k" --network local --overwrite >/dev/null 2>&1; fund "$k"; done
  stellar contract asset deploy --asset native --source-account e2e_deployer --network local >/dev/null 2>&1 || true
  step "deploy pinned SPP contracts to the local network"
  LD="$UP/deployments/local"; mkdir -p "$LD"
  ln -sfn "$UP/deployments/testnet/circuit_keys" "$LD/circuit_keys"
  ln -sf ../testnet/circuits.json "$LD/circuits.json"
  (cd "$UP" && bash deployments/scripts/deploy.sh local --deployer e2e_deployer --policy-flags blocklist \
     --asp-levels 10 --pool-levels 20 --fee 1000 --min-deposit 10000 --max-deposit 1000000000 \
     --kdf-domain tests) > "$RUN/deploy.log" 2>&1 || { tail -30 "$RUN/deploy.log" >&2; die "local deploy failed"; }
  for w in pool.wasm; do
    echo "local $w $(sha256sum "$UP/target/stellar/$w" | cut -d' ' -f1)" >&2
  done
  DEPLOYMENT="$LD/deployments.json"
  POOL="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["pools"][0]["poolContractId"])' "$DEPLOYMENT")"
  AMOUNT_IN=5 AMOUNT_SEND=2 AMOUNT_OUT=1
else
  NET=testnet
  DEPLOYMENT="$UP/deployments/testnet/deployments.json"
  POOL="$TESTNET_POOL"
  if [ -n "$OWN_POOL" ]; then
    # Upstream's manifest plus our pool; same verifier, trees and registry.
    OD="$RUN/deployment"; mkdir -p "$OD"
    ln -sfn "$UP/deployments/testnet/circuit_keys" "$OD/circuit_keys"
    cp "$UP/deployments/testnet/circuits.json" "$OD/circuits.json"
    python3 -I - "$DEPLOYMENT" "$OWN_POOL" "$OD/deployments.json" <<'PY'
import json, sys
d, c = json.load(open(sys.argv[1])), json.loads(sys.argv[2])
code, issuer = c["asset"].split(":")
d["pools"].append({"poolContractId": c["id"], "asset": {"kind": "classic", "code": code, "issuer": issuer},
                   "tokenContractId": c["tokenContractId"], "deploymentLedger": c["deploymentLedger"],
                   "enabled": True, "policyFlags": [c["policy"]]})
json.dump(d, open(sys.argv[3], "w"), indent=2)
PY
    DEPLOYMENT="$OD/deployments.json"
  fi
  python3 -I - "$DEPLOYMENT" "$POOL" <<'PY' || die "pool $POOL is not in upstream's deployments.json at the pinned commit"
import json, sys
assert any(p["poolContractId"] == sys.argv[2] for p in json.load(open(sys.argv[1]))["pools"])
PY
  stellar contract invoke --id "$POOL" --network testnet --source-account "$SENDER" --send=no -- deposits_paused | grep -qx false \
    || die "pool $POOL has deposits paused"
  if [ "$ASSET" != xlm ]; then
    CODE="${TESTNET_ASSET%%:*}" ISSUER="${TESTNET_ASSET#*:}"
    for k in "$SENDER" "$RECIPIENT"; do
      addr="$(stellar keys address "$k")"
      if ! curl -sf "https://horizon-testnet.stellar.org/accounts/$addr" | python3 -I -c 'import json,sys; b=json.load(sys.stdin)["balances"]; sys.exit(0 if any(x.get("asset_code")==sys.argv[2] and x.get("asset_issuer")==sys.argv[1] for x in b) else 1)' "$ISSUER" "$CODE"; then
        step "$CODE trustline for $k ($addr)"
        stellar tx new change-trust --source-account "$k" --line "$TESTNET_ASSET" --network testnet >/dev/null
      fi
    done
    sender_addr="$(stellar keys address "$SENDER")"
    have="$(curl -sf "https://horizon-testnet.stellar.org/accounts/$sender_addr" | python3 -I -c 'import json,sys; print(next((x["balance"] for x in json.load(sys.stdin)["balances"] if x.get("asset_code")==sys.argv[2] and x.get("asset_issuer")==sys.argv[1]),"0"))' "$ISSUER" "$CODE")"
    python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) >= 3 else 1)' "$have" \
      || die "sender $sender_addr holds $have $CODE; needs at least 3 test $CODE ($TESTNET_ASSET) from https://faucet.circle.com (Stellar Testnet, $CODE)"
    AMOUNT_IN=2 AMOUNT_SEND=1 AMOUNT_OUT=0.5
  else
    AMOUNT_IN=3 AMOUNT_SEND=1 AMOUNT_OUT=0.5
  fi
fi

SPP_COMMON=(--deployment "$DEPLOYMENT" --network "$NET" --circuits-dir "$SPP_CIRCUITS_DIR")
spp_as() { local who="$1"; shift; local sub="$1"; shift
  mkdir -p "$RUN/spp-data/$who"; touch "$RUN/spp-data/$who.toml"
  "$SPP_BIN" "$sub" --config "$RUN/spp-data/$who.toml" "${SPP_COMMON[@]}" --data-dir "$RUN/spp-data/$who" --account "$who" "$@" </dev/null; }
record() { # step json
  python3 -I - "$TXS" "$1" "$2" <<'PY'
import json, sys
path, step, raw = sys.argv[1], sys.argv[2], sys.argv[3]
data = json.loads(raw)
rows = data if isinstance(data, list) else [data]
hashes = [r.get("txHash") or r.get("tx_hash") for r in rows if isinstance(r, dict)]
hashes = [h for h in hashes if h]
assert hashes, f"{step}: no tx hash in {raw[:200]}"
txs = json.load(open(path))
txs += [{"step": step, "txHash": h} for h in hashes]
json.dump(txs, open(path, "w"), indent=1)
for h in hashes: print(f"{step} {h}")
PY
}
timed() { local t0=$SECONDS; "$@"; echo "   ($((SECONDS - t0)) s)" >&2; }

step "[$MODE] pool $POOL ($ASSET), sender $SENDER, recipient $RECIPIENT"
for who in "$SENDER" "$RECIPIENT"; do
  spp_as "$who" onboard --accept --no-register --no-bootnode >/dev/null
  # History service for pools older than the RPC's ~7-day event window.
  if [ -n "${SPP_BOOTNODE_URL:-}" ]; then spp_as "$who" config set-bootnode "$SPP_BOOTNODE_URL" >/dev/null; fi
  status="$(spp_as "$who" overview --json)"
  if python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if json.dumps(d).find("\"registered\": true")>=0 else 1)' "$status"; then
    echo "   $who already registered" >&2
  else
    step "register $who (public: links the account to its shielded keys)"
    record "register:$who" "$(timed spp_as "$who" register --json)"
  fi
done

if [ -n "$CAPTURE_SHIELD" ]; then
  # Prove a shield but do not sign or send it: a wrapper stands in for the
  # `stellar` binary spp calls for `tx sign`, saves the unsigned transaction
  # (pool.transact with a real proof) and refuses. The proof does not bind the
  # sender, so a passkey account can submit it as its own deposit.
  step "capture an unsigned shield of $AMOUNT_IN into $CAPTURE_SHIELD (nothing is signed or sent)"
  WRAP="$RUN/capture-bin"; mkdir -p "$WRAP"
  cat > "$WRAP/stellar" <<WRAPPER
#!/bin/sh
if [ "\$1" = tx ] && [ "\$2" = sign ]; then
  cat > "$CAPTURE_SHIELD"
  printf '%s\n' "\$@" > "$CAPTURE_SHIELD.args"
  echo "capture: unsigned shield saved, not signing" >&2
  exit 1
fi
exec "$(command -v stellar)" "\$@"
WRAPPER
  chmod +x "$WRAP/stellar"
  PATH="$WRAP:$PATH" spp_as "$SENDER" deposit "$POOL" "$AMOUNT_IN" --json || true
  [ -s "$CAPTURE_SHIELD" ] || [ -s "$CAPTURE_SHIELD.args" ] || die "no shield transaction captured"
  step "captured: $CAPTURE_SHIELD"
  exit 0
fi

step "shield $AMOUNT_IN (deposit: public amount and depositor)"
record shield "$(timed spp_as "$SENDER" deposit "$POOL" "$AMOUNT_IN" --json)"
step "private send $AMOUNT_SEND to $RECIPIENT"
record private-send "$(timed spp_as "$SENDER" transfer "$POOL" "$AMOUNT_SEND" --to "$(stellar keys address "$RECIPIENT")" --json)"
step "scan: recipient's notes"
notes="$(spp_as "$RECIPIENT" notes "$POOL" --unspent --json)"
echo "$notes" > "$RUN/recipient-notes.json"
python3 -I - "$notes" "$AMOUNT_SEND" <<'PY' || die "recipient did not find the private payment"
import json, sys
from decimal import Decimal
notes, want = json.loads(sys.argv[1]), Decimal(sys.argv[2])
rows = notes if isinstance(notes, list) else notes.get("notes", [])
def amount(n):
    for k in ("amount", "value", "amountDisplay"):
        if k in n:
            return Decimal(str(n[k]).split()[0])
    return Decimal(0)
assert any(amount(n) == want for n in rows), f"no unspent {want} note in {rows}"
print(f"   recipient sees an unspent {want} note", file=sys.stderr)
PY
step "withdraw $AMOUNT_OUT to the recipient's own account (public amount and destination)"
record withdraw "$(timed spp_as "$RECIPIENT" withdraw "$POOL" "$AMOUNT_OUT" --json)"
step "done: tx hashes in $TXS"
cat "$TXS"
