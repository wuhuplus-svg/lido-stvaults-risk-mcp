"""Pure-Python Keccak-256, EIP-55, CIDv0/CIDv1 UnixFS verifier, OZ Merkle proofs & Safe TX Builder v1.0."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from typing import Any

LAZY_ORACLE_ADDRESS = "0x5DB427080200c235F2Ae8Cd17A7be87921f7AD6c"
VAULT_HUB_ADDRESS = "0x1d201BE093d847f6446530Efb0E8Fb426d176709"
# bytes4(keccak256("updateVaultData(address,uint256,uint256,uint256,uint256,uint256,bytes32[])"))
UPDATE_VAULT_DATA_SELECTOR = "0x4c11a509"
SETTLE_LIDO_FEES_SELECTOR = "0xd779f380"

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}
_UNIXFS_CHUNK_SIZE = 256 * 1024  # 262,144 bytes (Kubo default)
_UNIXFS_MAX_LINKS = 174  # Kubo default balanced DAG fan-out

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
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[((x + 1) % 5) + 5 * y] & _MASK64) & b[((x + 2) % 5) + 5 * y]
                )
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


def parse_address_bytes(addr: str) -> bytes:
    """Strictly validate a canonical 20-byte hex Ethereum address (no embedded whitespace)."""
    m = _HEX20_RE.match(addr) if isinstance(addr, str) else None
    if not m:
        raise ValueError(f"Invalid 20-byte Ethereum address: {addr!r}")
    return bytes.fromhex(m.group(1))


def to_checksum_address(addr: str) -> str:
    """Return canonical EIP-55 mixed-case checksummed Ethereum address using Keccak-256."""
    hex_lower = parse_address_bytes(addr).hex()
    digest_hex = keccak256(hex_lower.encode("ascii")).hex()
    chars = [
        ch.upper() if (ch in "abcdef" and int(digest_hex[i], 16) >= 8) else ch
        for i, ch in enumerate(hex_lower)
    ]
    return "0x" + "".join(chars)


def parse_bytes32(hex_str: str) -> bytes:
    """Strictly validate a canonical 32-byte hex word (no embedded whitespace or short padding)."""
    m = _HEX32_RE.match(hex_str) if isinstance(hex_str, str) else None
    if not m:
        raise ValueError(f"Invalid 32-byte hex value: {hex_str!r}")
    return bytes.fromhex(m.group(1))


def validate_ipfs_cid(cid: str) -> str:
    """Strict CIDv0/CIDv1 allowlist check preventing path traversal, newline, or SSRF injection."""
    if not isinstance(cid, str) or not _CID_RE.match(cid):
        raise ValueError(f"Invalid IPFS CID rejected: {cid!r}")
    return cid


def _encode_varint(n: int) -> bytes:
    if n < 0:
        raise ValueError(f"Varint must be non-negative, got {n}")
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def _decode_varint(buf: bytes, offset: int = 0) -> tuple[int, int]:
    val = 0
    shift = 0
    pos = offset
    while pos < len(buf):
        byte = buf[pos]
        pos += 1
        val |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return val, pos
        shift += 7
        if shift > 63:
            raise ValueError("Varint overflow while decoding CID")
    raise ValueError("Truncated varint while decoding CID")


def _base58_decode(s: str) -> bytes:
    if not isinstance(s, str) or not s:
        raise ValueError("Empty or non-string Base58 input")
    num = 0
    for ch in s:
        digit = _B58_MAP.get(ch)
        if digit is None:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + digit
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    pad = 0
    for ch in s:
        if ch == "1":
            pad += 1
        else:
            break
    return (b"\x00" * pad) + raw


def _base32_decode_rfc4648(s: str) -> bytes:
    if not isinstance(s, str) or not s:
        raise ValueError("Empty or non-string Base32 input")
    upper = s.upper()
    rem = len(upper) % 8
    if rem in (1, 3, 6):
        raise ValueError(f"Invalid Base32 length: {len(upper)}")
    padded = upper + ("=" * ((8 - rem) % 8))
    try:
        return base64.b32decode(padded, casefold=False)
    except Exception as exc:
        raise ValueError(f"Invalid RFC 4648 Base32 payload: {exc}") from exc


def _build_unixfs_leaf_pb(chunk: bytes) -> bytes:
    """Encode canonical UnixFS File PBNode (omitting empty Data field 2 on 0-byte files)."""
    n = len(chunk)
    if n == 0:
        unixfs_data = b"\x08\x02\x18\x00"
    else:
        size_v = _encode_varint(n)
        unixfs_data = b"\x08\x02\x12" + size_v + chunk + b"\x18" + size_v
    return b"\x0a" + _encode_varint(len(unixfs_data)) + unixfs_data


def _build_balanced_unixfs_dag_pb_root_sha256(
    raw_bytes: bytes,
    cid_version: int = 0,
    raw_leaves: bool = False,
    chunk_size: int = _UNIXFS_CHUNK_SIZE,
    max_links: int = _UNIXFS_MAX_LINKS,
) -> bytes:
    """Reconstruct canonical Kubo balanced UnixFS DAG-PB root SHA-256 (0-byte, single-block, or multi-block)."""
    if len(raw_bytes) <= chunk_size:
        return hashlib.sha256(_build_unixfs_leaf_pb(raw_bytes)).digest()

    level: list[tuple[bytes, int, int]] = []
    for off in range(0, len(raw_bytes), chunk_size):
        chunk = raw_bytes[off : off + chunk_size]
        if raw_leaves:
            digest = hashlib.sha256(chunk).digest()
            cid_prefix = b"\x01\x55\x12\x20" if cid_version == 1 else b"\x12\x20"
            level.append((cid_prefix + digest, len(chunk), len(chunk)))
        else:
            pb = _build_unixfs_leaf_pb(chunk)
            digest = hashlib.sha256(pb).digest()
            cid_prefix = b"\x01\x70\x12\x20" if cid_version == 1 else b"\x12\x20"
            level.append((cid_prefix + digest, len(pb), len(chunk)))

    node_cid_prefix = b"\x01\x70\x12\x20" if cid_version == 1 else b"\x12\x20"
    while len(level) > 1:
        next_level: list[tuple[bytes, int, int]] = []
        for idx in range(0, len(level), max_links):
            group = level[idx : idx + max_links]
            if len(group) == 1:
                next_level.append(group[0])
                continue
            link_parts: list[bytes] = []
            for child_cid, child_tsize, _child_fsize in group:
                pblink = (
                    b"\x0a"
                    + _encode_varint(len(child_cid))
                    + child_cid
                    + b"\x12\x00"
                    + b"\x18"
                    + _encode_varint(child_tsize)
                )
                link_parts.append(b"\x12" + _encode_varint(len(pblink)) + pblink)
            total_fsize = sum(item[2] for item in group)
            unixfs_data = (
                b"\x08\x02\x18"
                + _encode_varint(total_fsize)
                + b"".join(b"\x20" + _encode_varint(item[2]) for item in group)
            )
            pb_node = b"".join(link_parts) + b"\x0a" + _encode_varint(len(unixfs_data)) + unixfs_data
            digest = hashlib.sha256(pb_node).digest()
            node_tsize = len(pb_node) + sum(item[1] for item in group)
            next_level.append((node_cid_prefix + digest, node_tsize, total_fsize))
        level = next_level

    return level[0][0][-32:]


def verify_ipfs_cid_bytes(cid: str, raw_bytes: bytes) -> bool:
    """Cryptographically verify CIDv0 (`Qm...`) or CIDv1 Base32 (`b...`) SHA-256 content hash locally."""
    safe_cid = validate_ipfs_cid(cid)
    if safe_cid.startswith("Qm"):
        mh = _base58_decode(safe_cid)
        if len(mh) != 34 or mh[:2] != b"\x12\x20":
            raise ValueError(f"Malformed CIDv0 multihash prefix in {safe_cid}")
        expected_sha256 = mh[2:]
        actual_sha256 = _build_balanced_unixfs_dag_pb_root_sha256(
            raw_bytes, cid_version=0, raw_leaves=False
        )
        return actual_sha256 == expected_sha256

    if safe_cid.startswith("b"):
        raw_cid = _base32_decode_rfc4648(safe_cid[1:])
        version, pos = _decode_varint(raw_cid, 0)
        if version != 1:
            raise ValueError(f"Unsupported CID version {version} in {safe_cid}")
        codec, pos = _decode_varint(raw_cid, pos)
        mh_code, pos = _decode_varint(raw_cid, pos)
        mh_len, pos = _decode_varint(raw_cid, pos)
        if mh_code != 0x12 or mh_len != 32 or pos + mh_len != len(raw_cid):
            raise ValueError(f"Unsupported CIDv1 multihash (code=0x{mh_code:x}, len={mh_len}) in {safe_cid}")
        expected_sha256 = raw_cid[pos : pos + mh_len]
        if codec == 0x55:  # raw
            return hashlib.sha256(raw_bytes).digest() == expected_sha256
        if codec == 0x70:  # dag-pb
            if len(raw_bytes) <= _UNIXFS_CHUNK_SIZE:
                return hashlib.sha256(_build_unixfs_leaf_pb(raw_bytes)).digest() == expected_sha256
            if (
                _build_balanced_unixfs_dag_pb_root_sha256(raw_bytes, cid_version=1, raw_leaves=True)
                == expected_sha256
            ):
                return True
            return (
                _build_balanced_unixfs_dag_pb_root_sha256(raw_bytes, cid_version=1, raw_leaves=False)
                == expected_sha256
            )
        raise ValueError(f"Unsupported CIDv1 codec 0x{codec:x} in {safe_cid}")

    raise ValueError(f"Unsupported IPFS CID format: {safe_cid}")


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


def _serialize_safe_json_object(value: Any) -> str:
    """Exact port of safe-global/safe-wallet-monorepo apps/tx-builder/src/lib/checksum.ts serializeJSONObject."""
    if isinstance(value, list):
        return "[" + ",".join(_serialize_safe_json_object(el) for el in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys())
        acc = "{" + json.dumps(keys, separators=(",", ":"), ensure_ascii=False)
        for key in keys:
            acc += _serialize_safe_json_object(value[key]) + ","
        return acc + "}"
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def calculate_safe_tx_builder_checksum(batch_file: dict[str, Any]) -> str:
    """Compute Safe TX Builder v1.0 meta.checksum (keccak256 over canonical JSON with meta.name = null)."""
    meta = dict(batch_file.get("meta") or {})
    meta.pop("checksum", None)
    meta["name"] = None
    payload = {**batch_file, "meta": meta}
    serialized = _serialize_safe_json_object(payload)
    return "0x" + keccak256(serialized.encode("utf-8")).hex()


def validate_safe_tx_builder_checksum(batch_file: dict[str, Any]) -> bool:
    """Validate Safe TX Builder v1.0 meta.checksum."""
    meta = batch_file.get("meta")
    if not isinstance(meta, dict) or not isinstance(meta.get("checksum"), str):
        return False
    return calculate_safe_tx_builder_checksum(batch_file) == meta["checksum"]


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
    created_at_ms: int | None = None,
) -> dict[str, Any] | None:
    """Generate Safe Transaction Builder v1.0 spec-compliant unsigned JSON batch, or None if 0 txs needed."""
    if not include_update_vault_data and not include_settle_lido_fees:
        return None

    vault_cs = to_checksum_address(vault)
    lazy_oracle_cs = to_checksum_address(lazy_oracle)
    vault_hub_cs = to_checksum_address(vault_hub)
    norm_proof = ["0x" + parse_bytes32(p).hex() for p in proof_hex]
    # Validate uint256 bounds consistently with ABI encoder
    abi_encode_lazy_oracle_leaf(
        vault_cs,
        total_value,
        cumulative_lido_fees,
        liability_shares,
        max_liability_shares,
        slashing_reserve,
    )

    txs: list[dict[str, Any]] = []
    if include_update_vault_data:
        txs.append(
            {
                "to": lazy_oracle_cs,
                "value": "0",
                "data": None,
                "contractMethod": {
                    "inputs": [
                        {"internalType": "address", "name": "_vault", "type": "address"},
                        {"internalType": "uint256", "name": "_totalValue", "type": "uint256"},
                        {"internalType": "uint256", "name": "_cumulativeLidoFees", "type": "uint256"},
                        {"internalType": "uint256", "name": "_liabilityShares", "type": "uint256"},
                        {"internalType": "uint256", "name": "_maxLiabilityShares", "type": "uint256"},
                        {"internalType": "uint256", "name": "_slashingReserve", "type": "uint256"},
                        {"internalType": "bytes32[]", "name": "_proof", "type": "bytes32[]"},
                    ],
                    "name": "updateVaultData",
                    "payable": False,
                },
                "contractInputsValues": {
                    "_vault": vault_cs,
                    "_totalValue": str(int(total_value)),
                    "_cumulativeLidoFees": str(int(cumulative_lido_fees)),
                    "_liabilityShares": str(int(liability_shares)),
                    "_maxLiabilityShares": str(int(max_liability_shares)),
                    "_slashingReserve": str(int(slashing_reserve)),
                    "_proof": json.dumps(norm_proof),
                },
            }
        )

    if include_settle_lido_fees:
        txs.append(
            {
                "to": vault_hub_cs,
                "value": "0",
                "data": None,
                "contractMethod": {
                    "inputs": [{"internalType": "address", "name": "_vault", "type": "address"}],
                    "name": "settleLidoFees",
                    "payable": False,
                },
                "contractInputsValues": {"_vault": vault_cs},
            }
        )

    steps_desc = []
    if include_update_vault_data:
        steps_desc.append("LazyOracle Refresh")
    if include_settle_lido_fees:
        steps_desc.append("Fee Settlement")
    label = " + ".join(steps_desc)

    created_ms = int(time.time() * 1000) if created_at_ms is None else int(created_at_ms)
    batch: dict[str, Any] = {
        "version": "1.0",
        "chainId": str(chain_id),
        "createdAt": created_ms,
        "meta": {
            "name": f"Lido V3 {label} ({vault_cs[:10]}...)",
            "description": "Unsigned non-custodial Lido V3 LazyOracle Merkle proof refresh & fee settlement batch",
            "txBuilderVersion": "1.16.5",
        },
        "transactions": txs,
    }
    batch["meta"]["checksum"] = calculate_safe_tx_builder_checksum(batch)
    return batch
