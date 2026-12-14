#!/bin/bash

# This script is used to deploy smart contracts to a specified Ethereum network.
# It accepts command line arguments for configuration and uses Foundry's Forge tool for deployment.
#
# Command Line Arguments:
# --rpc: The RPC URL of the network to which the contracts will be deployed (default: http://localhost:8545).
# --chain: Kept for backwards compatibility.
# --private-key: The private key of the deployer account (required if PRIVATE_KEY env var is unset).
# --help: Displays the help message with usage instructions.
#
# Example Usage:
# bash bin/deploy.sh --rpc http://localhost:8545 --private-key <PRIVATE_KEY>
#
# The script will terminate on any error due to the `set -euo pipefail` directive.

set -euo pipefail

ROOT="$(dirname "$(dirname "$(realpath "$0")")")"
OUT_FOLDER="$ROOT/out"

# Default values (never default to a hardcoded private key)
PRIVATE_KEY="${PRIVATE_KEY:-}"
RPC_URL="${RPC_URL:-http://localhost:8545}"

# Help function
display_help() {
    echo "This script accepts the following command line arguments:"
    echo "--rpc: the network RPC (default: http://localhost:8545)"
    echo "--private-key: The deployer private key (or set PRIVATE_KEY env var)"
    echo "--chain: Kept for backwards compatibility."
    echo ""
    echo "For example:"
    echo "bash bin/deploy.sh --rpc http://localhost:8545 --private-key <PRIVATE_KEY>"
}

# Parse command-line arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --rpc)
            RPC_URL="$2"
            shift 2
            ;;
        --private-key)
            PRIVATE_KEY="$2"
            shift 2
            ;;
        --chain)
            CHAIN_ID="$2"
            shift 2
            ;;
        --help)
            display_help
            exit 0
            ;;
        *)
            echo "Unknown option: $1. Use --help for more info."
            display_help
            exit 1
            ;;
    esac
done

if [[ -z "$PRIVATE_KEY" ]]; then
    echo "Error: deployer private key is required. Pass --private-key <KEY> or set PRIVATE_KEY." >&2
    exit 1
fi

DEPLOYER_ADDRESS="$(cast wallet address --private-key "$PRIVATE_KEY")"

echo "Deployer address: $DEPLOYER_ADDRESS"
echo "RPC URL: $RPC_URL"

# Export deployer key to Foundry without printing it
export PRIVATE_KEY="$PRIVATE_KEY"

# Ensure that the deploy script deploys a new proxy
export KEYRING_PROXY="0x0000000000000000000000000000000000000000"

# Get all production signature checker contracts in src/signatureCheckers
SIGNATURE_CHECKERS_NAMES=$(find "$ROOT/src/signatureCheckers" -name "*.sol" -exec basename {} .sol \;)

# Cleanup and build
forge clean && \
forge build

for SIGNATURE_CHECKER_NAME in $SIGNATURE_CHECKERS_NAMES; do
    export SIGNATURE_CHECKER_NAME="$SIGNATURE_CHECKER_NAME"
    export ADMIN="${ADMIN:-$DEPLOYER_ADDRESS}"
    export KEY_MANAGER="${KEY_MANAGER:-$DEPLOYER_ADDRESS}"
    export UPGRADER="${UPGRADER:-$DEPLOYER_ADDRESS}"
    export BLACKLIST_MANAGER="${BLACKLIST_MANAGER:-$DEPLOYER_ADDRESS}"
    export OPERATOR="${OPERATOR:-$DEPLOYER_ADDRESS}"
    echo "Deploying the contract with the signature checker $SIGNATURE_CHECKER_NAME..."
    forge script script/Deploy.s.sol \
            --broadcast \
            --rpc-url "$RPC_URL"
    echo "Proxy address for the signature checker $SIGNATURE_CHECKER_NAME: $(cat "$OUT_FOLDER/KeyringCoreProxy.address")"
    NEW_NAME=$(echo "$SIGNATURE_CHECKER_NAME" | sed 's/SignatureChecker//')
    mv "$OUT_FOLDER/KeyringCoreProxy.address" "$OUT_FOLDER/KeyringCore$NEW_NAME.address"
    mkdir -p "$OUT_FOLDER/KeyringCore$NEW_NAME.sol"
    ln -sf "$OUT_FOLDER/KeyringCore.sol/KeyringCore.json" "$OUT_FOLDER/KeyringCore$NEW_NAME.sol/KeyringCore$NEW_NAME.json"
    echo "Saved the contract to: $OUT_FOLDER/KeyringCore.sol/KeyringCore.json"
    echo "Created symlink at: $OUT_FOLDER/KeyringCore$NEW_NAME.sol/KeyringCore$NEW_NAME.json"
done
