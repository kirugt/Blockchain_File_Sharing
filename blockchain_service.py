import os
import json
from pathlib import Path

from dotenv import load_dotenv
from web3 import Web3


PROJECT_DIR = Path(__file__).resolve().parent
load_dotenv(PROJECT_DIR / ".env")

RPC_URL = os.getenv(
    "BLOCKCHAIN_RPC_URL",
    "http://127.0.0.1:8545"
)

CONTRACT_ADDRESS = os.getenv("CONTRACT_ADDRESS")
PRIVATE_KEY = os.getenv("BLOCKCHAIN_PRIVATE_KEY")

ARTIFACT_PATH = (
    PROJECT_DIR
    / "blockchain"
    / "default"
    / "artifacts"
    / "contracts"
    / "SecureFileStorage.sol"
    / "SecureFileStorage.json"
)

w3 = Web3(Web3.HTTPProvider(RPC_URL))


def get_contract():
    if not w3.is_connected():
        raise ConnectionError("Hardhat node is not running.")

    if not CONTRACT_ADDRESS:
        raise ValueError("CONTRACT_ADDRESS is missing in .env")

    if not ARTIFACT_PATH.exists():
        raise FileNotFoundError(
            f"Contract artifact not found: {ARTIFACT_PATH}"
        )

    with open(ARTIFACT_PATH, "r", encoding="utf-8") as file:
        artifact = json.load(file)

    return w3.eth.contract(
        address=Web3.to_checksum_address(CONTRACT_ADDRESS),
        abi=artifact["abi"]
    )


def get_app_wallet():
    if not PRIVATE_KEY:
        raise ValueError(
            "BLOCKCHAIN_PRIVATE_KEY is missing in .env"
        )

    return w3.eth.account.from_key(PRIVATE_KEY)


def send_transaction(function):
    account = get_app_wallet()

    transaction = function.build_transaction({
        "from": account.address,
        "nonce": w3.eth.get_transaction_count(
            account.address,
            "pending"
        ),
        "chainId": w3.eth.chain_id,
        "gas": 500000,
        "gasPrice": w3.eth.gas_price
    })

    signed = account.sign_transaction(transaction)

    tx_hash = w3.eth.send_raw_transaction(
        signed.raw_transaction
    )

    receipt = w3.eth.wait_for_transaction_receipt(
        tx_hash,
        timeout=120
    )

    if receipt.status != 1:
        raise RuntimeError("Blockchain transaction failed.")

    return tx_hash.hex()


def register_file_on_chain(ipfs_cid):

    contract = get_contract()

    # First check whether this CID is already registered.
    # This prevents duplicate registrations when recovering
    # an upload that previously showed as pending.

    current_count = contract.functions.fileCount().call()

    for file_id in range(1, current_count + 1):

        record = contract.functions.getFile(file_id).call()

        existing_cid = record[2]

        if existing_cid == ipfs_cid:

            return {
                "file_id": file_id,
                "tx_hash": None,
                "owner_address": record[1]
            }

    # Register only if this CID is not already on-chain.

    tx_hash = send_transaction(
        contract.functions.registerFile(ipfs_cid)
    )

    receipt = w3.eth.get_transaction_receipt(tx_hash)

    if receipt.status != 1:
        raise RuntimeError("Blockchain transaction failed.")

    # Find the registered file by its CID instead of
    # depending on event decoding.

    updated_count = contract.functions.fileCount().call()

    for file_id in range(1, updated_count + 1):

        record = contract.functions.getFile(file_id).call()

        if record[2] == ipfs_cid:

            return {
                "file_id": file_id,
                "tx_hash": tx_hash,
                "owner_address": record[1]
            }

    raise RuntimeError(
        "Transaction succeeded, but CID was not found on-chain."
    )


def grant_access_on_chain(file_id, recipient_address):
    contract = get_contract()

    recipient = Web3.to_checksum_address(recipient_address)

    tx_hash = send_transaction(
        contract.functions.grantAccess(
            int(file_id),
            recipient
        )
    )

    return tx_hash


def revoke_access_on_chain(file_id, recipient_address):
    contract = get_contract()

    recipient = Web3.to_checksum_address(recipient_address)

    tx_hash = send_transaction(
        contract.functions.revokeAccess(
            int(file_id),
            recipient
        )
    )

    return tx_hash


def check_access_on_chain(file_id, user_address):
    contract = get_contract()

    address = Web3.to_checksum_address(user_address)

    return contract.functions.canAccess(
        int(file_id),
        address
    ).call()


def test_blockchain_connection():
    contract = get_contract()

    print("Blockchain connected successfully!")
    print("Chain ID:", w3.eth.chain_id)
    print("Smart contract:", contract.address)
    print("App wallet:", get_app_wallet().address)
    print(
        "Registered files:",
        contract.functions.fileCount().call()
    )


if __name__ == "__main__":
    test_blockchain_connection()