"""Pure-Python Keccak-256, CIDv0 UnixFS SHA-256 verifier, OZ StandardMerkleTree & unsigned Safe builder."""

from __future__ import annotations

import hashlib
import re
from typing import Any

LAZY_ORACLE_ADDRESS = "0x5DB427080200c235F2Ae8Cd17A7be87921f7AD6c"
VAULT_HUB_ADDRESS = "0x1d201BE093d847f6446530Efb0E8Fb426d176709"
# bytes4(keccak256("updateVaultData(address,uint256,uint256,uint256,uint256,uint256,bytes32[])"))
UPDATE_VAULT_DATA_SELECTOR = "0x4c11a509"
SETTLE_LIDO_FEES_SELECTOR = "0xd779f380"

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]

_MASK64 = (1 << 64) - 1
_CID_RE = re.compile(r"\A(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{50,120})\Z")
_HEX20_RE = re.compile(r"\A(?:0x)?([0-9a-fA-F]{40})\Z")
_HEX32_RE = re.compile(r"\A(?:0x)?([0-9a-fA-F]{64})\Z")


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64 if shift else val


def _keccak_f1600(state: list[int]) -> None:
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            state[i] ^= d[i % 5]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y] & _MASK64) & b[((x + 2) % 5) + 5 * y])
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Original Ethereum Keccak-256 (0x01 domain padding, rate = 136 bytes)."""
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def validate_ipfs_cid(cid: str) -> str:
    """Strict CIDv0/CIDv1 allowlist check preventing path traversal, newline, or SSRF injection."""
    if not isinstance(cid, str) or not _CID_RE.match(cid):
        raise ValueError(f"Invalid IPFS CID rejected: {cid!r}")
    return cid


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def _base58_decode(s: str) -> bytes:
    num = 0
    for ch in s:
        num = num * 58 + _B58_MAP[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    pad = 0
    for ch in s:
        if ch == "1":
            pad += 1
        else:
            break
    return (b"\x00" * pad) + raw


def verify_ipfs_cid_bytes(cid: str, raw_bytes: bytes) -> bool:
    """Cryptographically verify single-block CIDv0 (`Qm...`) UnixFS DAG-PB SHA-256 content hash locally."""
    safe_cid = validate_ipfs_cid(cid)
    if not safe_cid.startswith("Qm"):
        raise ValueError(f"Unsupported non-CIDv0 report format for local DAG-PB verification: {safe_cid}")
    if len(raw_bytes) > 256 * 1024:
        raise ValueError(f"Single-block UnixFS verifier requires <= 262144 bytes; got {len(raw_bytes)}")
    mh = _base58_decode(safe_cid)
    if len(mh) != 34 or mh[:2] != b"\x12\x20":
        raise ValueError(f"Malformed CIDv0 multihash prefix in {safe_cid}")
    expected_sha256 = mh[2:]
    size_varint = _encode_varint(len(raw_bytes))
    unixfs_data = b"\x08\x02\x12" + size_varint + raw_bytes + b"\x18" + size_varint
    dag_pb = b"\x0a" + _encode_varint(len(unixfs_data)) + unixfs_data
    actual_sha256 = hashlib.sha256(dag_pb).digest()
    return actual_sha256 == expected_sha256


def parse_address_bytes(addr: str) -> bytes:
    """Strictly validate a canonical 20-byte hex Ethereum address (no embedded whitespace)."""
    m = _HEX20_RE.match(addr) if isinstance(addr, str) else None
    if not m:
        raise ValueError(f"Invalid 20-byte Ethereum address: {addr!r}")
    return bytes.fromhex(m.group(1))


def parse_bytes32(hex_str: str) -> bytes:
    """Strictly validate a canonical 32-byte hex word (no embedded whitespace or short padding)."""
    m = _HEX32_RE.match(hex_str) if isinstance(hex_str, str) else None
    if not m:
        raise ValueError(f"Invalid 32-byte hex value: {hex_str!r}")
    return bytes.fromhex(m.group(1))


def abi_encode_lazy_oracle_leaf(
    vault: str,
    total_value: int,
    cumulative_lido_fees: int,
    liability_shares: int,
    max_liability_shares: int,
    slashing_reserve: int,
) -> bytes:
    """ABI-encode (address, uint256, uint256, uint256, uint256, uint256) matching LazyOracle.sol."""
    addr_bytes = parse_address_bytes(vault)
    for val in (total_value, cumulative_lido_fees, liability_shares, max_liability_shares, slashing_reserve):
        if int(val) < 0 or int(val) >= (1 << 256):
            raise ValueError(f"uint256 leaf field out of bounds: {val}")
    words = [
        addr_bytes.rjust(32, b"\x00"),
        int(total_value).to_bytes(32, "big"),
        int(cumulative_lido_fees).to_bytes(32, "big"),
        int(liability_shares).to_bytes(32, "big"),
        int(max_liability_shares).to_bytes(32, "big"),
        int(slashing_reserve).to_bytes(32, "big"),
    ]
    return b"".join(words)


def compute_oz_leaf_hash(
    vault: str,
    total_value: int,
    cumulative_lido_fees: int,
    liability_shares: int,
    max_liability_shares: int,
    slashing_reserve: int,
) -> bytes:
    """Compute keccak256(bytes.concat(keccak256(abi.encode(...)))) per OpenZeppelin StandardMerkleTree."""
    encoded = abi_encode_lazy_oracle_leaf(
        vault,
        total_value,
        cumulative_lido_fees,
        liability_shares,
        max_liability_shares,
        slashing_reserve,
    )
    return keccak256(keccak256(encoded))


def extract_merkle_proof(tree_hex_nodes: list[str], tree_index: int) -> list[str]:
    """Extract canonical 32-byte sibling Merkle proof array from an OpenZeppelin StandardMerkleTree v1 array."""
    if tree_index < 0 or tree_index >= len(tree_hex_nodes):
        raise IndexError(f"tree_index {tree_index} out of bounds for tree size {len(tree_hex_nodes)}")
    proof: list[str] = []
    idx = tree_index
    while idx > 0:
        sibling = idx + 1 if (idx % 2 == 1) else idx - 1
        if sibling >= len(tree_hex_nodes):
            raise IndexError(f"Malformed tree: missing sibling index {sibling}")
        raw_sib = parse_bytes32(tree_hex_nodes[sibling])
        proof.append("0x" + raw_sib.hex())
        idx = (idx - 1) // 2
    return proof


def verify_oz_merkle_proof(proof_hex: list[str], root_hex: str, leaf_hash: bytes) -> bool:
    """Verify an OpenZeppelin sorted-pair Merkle proof against on-chain treeRoot."""
    if len(leaf_hash) != 32:
        raise ValueError(f"leaf_hash must be 32 bytes, got {len(leaf_hash)}")
    computed = leaf_hash
    for item in proof_hex:
        sibling = parse_bytes32(item)
        if computed <= sibling:
            computed = keccak256(computed + sibling)
        else:
            computed = keccak256(sibling + computed)
    expected = parse_bytes32(root_hex)
    return computed == expected


def encode_update_vault_data_calldata(
    vault: str,
    total_value: int,
    cumulative_lido_fees: int,
    liability_shares: int,
    max_liability_shares: int,
    slashing_reserve: int,
    proof_hex: list[str],
) -> str:
    """Build unsigned calldata for LazyOracle.updateVaultData(address,uint256,uint256,uint256,uint256,uint256,bytes32[])."""
    selector = keccak256(
        b"updateVaultData(address,uint256,uint256,uint256,uint256,uint256,bytes32[])"
    )[:4]
    head = abi_encode_lazy_oracle_leaf(
        vault,
        total_value,
        cumulative_lido_fees,
        liability_shares,
        max_liability_shares,
        slashing_reserve,
    )
    offset_proof = (7 * 32).to_bytes(32, "big")
    proof_len = len(proof_hex).to_bytes(32, "big")
    proof_words = b"".join(parse_bytes32(p) for p in proof_hex)
    return "0x" + (selector + head + offset_proof + proof_len + proof_words).hex()


def encode_settle_lido_fees_calldata(vault: str) -> str:
    """Build unsigned calldata for permissionless VaultHub.settleLidoFees(address)."""
    selector = keccak256(b"settleLidoFees(address)")[:4]
    addr_word = parse_address_bytes(vault).rjust(32, b"\x00")
    return "0x" + (selector + addr_word).hex()


def build_safe_tx_builder_json(
    vault: str,
    total_value: int,
    cumulative_lido_fees: int,
    liability_shares: int,
    max_liability_shares: int,
    slashing_reserve: int,
    proof_hex: list[str],
    lazy_oracle: str = LAZY_ORACLE_ADDRESS,
    vault_hub: str = VAULT_HUB_ADDRESS,
    include_update_vault_data: bool = True,
    include_settle_lido_fees: bool = False,
    chain_id: int = 1,
) -> dict[str, Any]:
    """Generate Safe Transaction Builder v1.0 unsigned JSON batch (updateVaultData and/or settleLidoFees)."""
    norm_proof = ["0x" + parse_bytes32(p).hex() for p in proof_hex]
    txs: list[dict[str, Any]] = []

    if include_update_vault_data:
        calldata = encode_update_vault_data_calldata(
            vault,
            total_value,
            cumulative_lido_fees,
            liability_shares,
            max_liability_shares,
            slashing_reserve,
            norm_proof,
        )
        txs.append(
            {
                "to": lazy_oracle,
                "value": "0",
                "data": calldata,
                "contractMethod": {
                    "name": "updateVaultData",
                    "payable": False,
                    "inputs": [
                        {"name": "_vault", "type": "address"},
                        {"name": "_totalValue", "type": "uint256"},
                        {"name": "_cumulativeLidoFees", "type": "uint256"},
                        {"name": "_liabilityShares", "type": "uint256"},
                        {"name": "_maxLiabilityShares", "type": "uint256"},
                        {"name": "_slashingReserve", "type": "uint256"},
                        {"name": "_proof", "type": "bytes32[]"},
                    ],
                },
                "contractInputsValues": {
                    "_vault": vault,
                    "_totalValue": str(total_value),
                    "_cumulativeLidoFees": str(cumulative_lido_fees),
                    "_liabilityShares": str(liability_shares),
                    "_maxLiabilityShares": str(max_liability_shares),
                    "_slashingReserve": str(slashing_reserve),
                    "_proof": "[" + ",".join(norm_proof) + "]",
                },
            }
        )

    if include_settle_lido_fees:
        settle_cd = encode_settle_lido_fees_calldata(vault)
        txs.append(
            {
                "to": vault_hub,
                "value": "0",
                "data": settle_cd,
                "contractMethod": {
                    "name": "settleLidoFees",
                    "payable": False,
                    "inputs": [{"name": "_vault", "type": "address"}],
                },
                "contractInputsValues": {"_vault": vault},
            }
        )

    steps_desc = []
    if include_update_vault_data:
        steps_desc.append("LazyOracle Refresh")
    if include_settle_lido_fees:
        steps_desc.append("Fee Settlement")
    label = " + ".join(steps_desc) or "No-Op"

    return {
        "version": "1.0",
        "chainId": str(chain_id),
        "meta": {
            "name": f"Lido V3 {label} ({vault[:10]}...)",
            "description": "Unsigned non-custodial Lido V3 LazyOracle Merkle proof refresh & fee settlement batch",
            "txBuilderVersion": "1.16.5",
        },
        "transactions": txs,
    }
