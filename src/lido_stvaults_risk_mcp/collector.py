"""Read-only live Ethereum Mainnet & IPFS Merkle collector (zero private keys, zero shell subprocesses)."""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .merkle import (
    LAZY_ORACLE_ADDRESS,
    compute_oz_leaf_hash,
    encode_update_vault_data_calldata,
    extract_merkle_proof,
    keccak256,
    parse_bytes32,
    validate_ipfs_cid,
    verify_oz_merkle_proof,
)

RPC_ENDPOINTS = (
    "https://ethereum-rpc.publicnode.com",
    "https://eth.llamarpc.com",
    "https://1rpc.io/eth",
)

IPFS_GATEWAYS = (
    "https://gateway.pinata.cloud/ipfs/",
    "https://4everland.io/ipfs/",
    "https://ipfs.filebase.io/ipfs/",
    "https://trustless-gateway.link/ipfs/",
)

MAX_IPFS_BYTES = 10 * 1024 * 1024  # Hard 10 MiB ceiling
UINT256_MAX = (1 << 256) - 1

ADDRESSES = {
    "LIDO_LOCATOR": "0xC1d0b3DE6792Bf6b4b37EccdcC24e45978Cfd2Eb",
    "STETH": "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84",
    "WSTETH": "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0",
    "WETH": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
    "WITHDRAWAL_QUEUE": "0x889edC2eDab5f40e902b864aD4d7AdE8E412F9B1",
    "VAULT_HUB": "0x1d201BE093d847f6446530Efb0E8Fb426d176709",
    "OPERATOR_GRID": "0xC69685E89Cefc327b43B7234AC646451B27c544d",
    "LAZY_ORACLE": LAZY_ORACLE_ADDRESS,
    "DUAL_GOVERNANCE": "0xC1db28B3301331277e307FDCfF8DE28242A4486E",
    "VETO_SIGNALING_ESCROW": "0x165813A31446a98c84E20Dda8C101BB3C8228e1c",
    "DG_CONFIG_PROVIDER": "0xa1692Af6FDfdD1030E4E9c4Bc429986FA64CB5EF",
    "CHAINLINK_ETH_USD": "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419",
    "CURVE_LEGACY_POOL": "0xDC24316b9AE028F1497c275EB9192a3Ea0f67022",
    "CURVE_NG_POOL": "0x21E27a5E5513D6e65C4f830167390997aA84843a",
    "FLUID_WSTETH_ETH_POOL": "0x0B1a513ee24972DAEf112bC777a5610d4325C9e7",
    "FLUID_RESERVES_RESOLVER": "0x05Bd8269A20C472b148246De20E6852091BF16Ff",
    "UNIV3_WSTETH_WETH_1BP": "0x109830a1AAaD605BbF02a9dFA7B0B92EC2FB7dAa",
    "UNIV3_WSTETH_WETH_5BP": "0xD340B57AAcDD10F96FC1CF10e15921936F41E29c",
    "UNIV3_QUOTER_V2": "0x61fFE014bA17989E743c5F6cB21bF9697530B21e",
}

EXIT_GRID_STETH = (100, 500, 1000, 2500, 5000, 10000, 25000)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SNAPSHOT_PATH = REPO_ROOT / "data" / "live_snapshot.json"


def validate_https_url(url: str) -> None:
    """Enforce HTTPS scheme and block localhost / private / link-local / loopback IP targets."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"HTTPS required; rejected non-HTTPS URL: {url!r}")
    host = (parsed.hostname or "").strip().lower()
    if not host or host == "localhost" or host.endswith((".localhost", ".local")):
        raise ValueError(f"Rejected unsafe or local hostname in URL: {url!r}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise ValueError(f"Rejected private/non-global IP target in URL: {url!r}")


class _SafeHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP protocol downgrades and private-IP redirects on 301/302/307/308."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        validate_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_SAFE_OPENER = urllib.request.build_opener(_SafeHTTPSRedirectHandler())


def _sel(sig: str) -> str:
    return "0x" + keccak256(sig.encode("ascii"))[:4].hex()


def _arg_addr(addr: str) -> str:
    return addr.lower().removeprefix("0x").rjust(64, "0")


def _arg_u256(val: int) -> str:
    return int(val).to_bytes(32, "big").hex()


def _arg_i128(val: int) -> str:
    return int(val).to_bytes(32, "big", signed=True).hex()


def _https_json(
    url: str,
    body: dict[str, Any] | list[dict[str, Any]] | None = None,
    timeout: int = 18,
    max_bytes: int = MAX_IPFS_BYTES,
) -> Any:
    validate_https_url(url)
    headers = {"User-Agent": "lido-stvaults-risk-mcp/0.1", "Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers)
    with _SAFE_OPENER.open(req, timeout=timeout) as resp:
        validate_https_url(resp.geturl())
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(f"Response from {url} exceeded {max_bytes} byte safety ceiling")
        return json.loads(raw.decode("utf-8"))


def _rpc_batch(
    calls: list[dict[str, Any]],
    chunk_size: int = 35,
    preferred_rpc: str | None = None,
    allow_call_errors: set[int] | None = None,
) -> tuple[dict[int, Any], str]:
    out: dict[int, Any] = {}
    allowed_err_ids = allow_call_errors or set()
    endpoints = list(RPC_ENDPOINTS)
    if preferred_rpc in endpoints:
        endpoints.remove(preferred_rpc)
        endpoints.insert(0, preferred_rpc)

    used_rpc = endpoints[0]
    for i in range(0, len(calls), chunk_size):
        chunk = calls[i : i + chunk_size]
        expected_ids = {c["id"] for c in chunk}
        last_err: Exception | None = None
        chunk_map: dict[int, Any] | None = None

        for rpc in endpoints:
            try:
                res = _https_json(rpc, chunk, timeout=18)
                parsed_chunk: dict[int, Any] = {}
                if isinstance(res, list):
                    for item in res:
                        if isinstance(item, dict) and item.get("id") in expected_ids:
                            parsed_chunk[item["id"]] = item
                elif isinstance(res, dict) and res.get("id") in expected_ids and len(expected_ids) == 1:
                    parsed_chunk[res["id"]] = res
                else:
                    raise ValueError(f"Invalid JSON-RPC batch response from {rpc}: {str(res)[:160]}")

                if set(parsed_chunk.keys()) != expected_ids:
                    raise ValueError(f"Incomplete JSON-RPC batch response from {rpc}")

                for cid, item in parsed_chunk.items():
                    if "error" in item and cid not in allowed_err_ids:
                        raise ValueError(f"Mandatory RPC call id={cid} failed on {rpc}: {item['error']}")

                chunk_map = parsed_chunk
                used_rpc = rpc
                break
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError) as exc:
                last_err = exc

        if chunk_map is None:
            raise RuntimeError(f"All Ethereum Mainnet RPC endpoints failed for batch: {last_err}")
        out.update(chunk_map)
    return out, used_rpc


def _fetch_verified_ipfs_tree(cid: str, expected_root: str) -> tuple[dict[str, Any], str]:
    safe_cid = validate_ipfs_cid(cid)
    exp_bytes = parse_bytes32(expected_root)
    last_err: Exception | None = None
    for gw in IPFS_GATEWAYS:
        url = gw + safe_cid
        try:
            payload = _https_json(url, timeout=15, max_bytes=MAX_IPFS_BYTES)
            tree = payload.get("tree") or []
            if not tree:
                raise ValueError("IPFS payload missing Merkle tree array")
            actual_bytes = parse_bytes32(str(tree[0]))
            if actual_bytes != exp_bytes:
                raise ValueError(
                    f"IPFS tree[0] mismatch: got 0x{actual_bytes.hex()}, expected 0x{exp_bytes.hex()}"
                )
            return payload, gw
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError) as exc:
            last_err = exc
    raise RuntimeError(f"Failed to fetch verified IPFS report {safe_cid}: {last_err}")


def _require_hex(item: dict[str, Any], label: str) -> str:
    if "error" in item:
        raise RuntimeError(f"RPC error on {label}: {item['error']}")
    val = item.get("result")
    if not isinstance(val, str) or not val.startswith("0x") or len(val) < 4:
        raise RuntimeError(f"Empty or invalid hex result on {label}: {val!r}")
    return val


def _words(hex_val: str) -> list[str]:
    if not hex_val.startswith("0x") or len(hex_val) < 66:
        return []
    body = hex_val[2:]
    return [body[i : i + 64] for i in range(0, (len(body) // 64) * 64, 64)]


def _req_u256(item: dict[str, Any], label: str) -> int:
    return int(_require_hex(item, label), 16)


def _req_addr(item: dict[str, Any], label: str) -> str:
    w = _words(_require_hex(item, label))
    if not w:
        raise RuntimeError(f"Failed to decode address on {label}")
    return "0x" + w[0][-40:].lower()


def _ceil_div(a: int, b: int) -> int:
    if a == 0:
        return 0
    return (a + b - 1) // b


def _decode_latest_report_data(hex_val: str) -> dict[str, Any]:
    w = _words(hex_val)
    if len(w) < 5:
        raise ValueError(f"Unexpected LazyOracle.latestReportData response: {hex_val!r}")
    timestamp = int(w[0], 16)
    ref_slot = int(w[1], 16)
    tree_root = "0x" + parse_bytes32(w[2]).hex()
    str_offset_words = int(w[3], 16) // 32
    raw = bytes.fromhex(hex_val[2:])
    byte_off = str_offset_words * 32
    str_len = int.from_bytes(raw[byte_off : byte_off + 32], "big")
    cid = validate_ipfs_cid(raw[byte_off + 32 : byte_off + 32 + str_len].decode("utf-8").strip())
    return {
        "timestamp": timestamp,
        "ref_slot": ref_slot,
        "tree_root": tree_root,
        "report_cid": cid,
    }


def collect_live_snapshot(save_path: Path | None = DEFAULT_SNAPSHOT_PATH) -> dict[str, Any]:
    """Collect a block-pinned, zero-mock, read-only Ethereum Mainnet + IPFS Merkle snapshot."""
    now_iso = datetime.now(UTC).isoformat()

    # Phase 0: Pin exact block header + dynamically resolve LidoLocator & DualGovernance active contracts
    loc = ADDRESSES["LIDO_LOCATOR"]
    dg_addr = ADDRESSES["DUAL_GOVERNANCE"]
    p0_calls = [
        {"jsonrpc": "2.0", "id": 0, "method": "eth_getBlockByNumber", "params": ["latest", False]},
        {"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{"to": loc, "data": _sel("vaultHub()")}, "latest"]},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_call", "params": [{"to": loc, "data": _sel("operatorGrid()")}, "latest"]},
        {"jsonrpc": "2.0", "id": 3, "method": "eth_call", "params": [{"to": loc, "data": _sel("lazyOracle()")}, "latest"]},
        {"jsonrpc": "2.0", "id": 4, "method": "eth_call", "params": [{"to": loc, "data": _sel("withdrawalQueue()")}, "latest"]},
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "eth_call",
            "params": [{"to": dg_addr, "data": _sel("getVetoSignallingEscrow()")}, "latest"],
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "eth_call",
            "params": [{"to": dg_addr, "data": _sel("getConfigProvider()")}, "latest"],
        },
    ]
    r0, active_rpc = _rpc_batch(p0_calls)
    block_obj = r0[0].get("result")
    if not isinstance(block_obj, dict) or not block_obj.get("number"):
        raise RuntimeError(f"Failed to retrieve latest block object: {r0[0]}")

    block_tag: str = block_obj["number"]
    block_number = int(block_tag, 16)
    block_timestamp = int(block_obj.get("timestamp", "0x0"), 16)

    vault_hub_addr = _req_addr(r0[1], "LidoLocator.vaultHub")
    operator_grid_addr = _req_addr(r0[2], "LidoLocator.operatorGrid")
    lazy_oracle_addr = _req_addr(r0[3], "LidoLocator.lazyOracle")
    wq_addr = _req_addr(r0[4], "LidoLocator.withdrawalQueue")
    veto_escrow_addr = _req_addr(r0[5], "DualGovernance.getVetoSignallingEscrow")
    dg_cfg_addr = _req_addr(r0[6], "DualGovernance.getConfigProvider")

    # Phase 1: Core protocol, WithdrawalQueue, DualGovernance, Chainlink ETH/USD, LazyOracle header at block_tag
    p1_calls = [
        {"jsonrpc": "2.0", "id": 2, "method": "eth_call", "params": [{"to": ADDRESSES["CHAINLINK_ETH_USD"], "data": _sel("latestRoundData()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 3, "method": "eth_call", "params": [{"to": ADDRESSES["STETH"], "data": _sel("getTotalPooledEther()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 4, "method": "eth_call", "params": [{"to": ADDRESSES["STETH"], "data": _sel("getTotalShares()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 5, "method": "eth_call", "params": [{"to": ADDRESSES["STETH"], "data": _sel("getBufferedEther()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 6, "method": "eth_call", "params": [{"to": wq_addr, "data": _sel("unfinalizedStETH()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 7, "method": "eth_call", "params": [{"to": wq_addr, "data": _sel("unfinalizedRequestNumber()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 8, "method": "eth_call", "params": [{"to": wq_addr, "data": _sel("getLockedEtherAmount()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 9, "method": "eth_call", "params": [{"to": wq_addr, "data": _sel("isPaused()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 10, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": _sel("vaultsCount()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 11, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": _sel("badDebtToInternalize()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 12, "method": "eth_call", "params": [{"to": operator_grid_addr, "data": _sel("nodeOperatorCount()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 13, "method": "eth_call", "params": [{"to": operator_grid_addr, "data": _sel("tiersCount()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 14, "method": "eth_call", "params": [{"to": lazy_oracle_addr, "data": _sel("latestReportData()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 15, "method": "eth_call", "params": [{"to": lazy_oracle_addr, "data": _sel("quarantinePeriod()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 16, "method": "eth_call", "params": [{"to": dg_addr, "data": _sel("getEffectiveState()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 17, "method": "eth_call", "params": [{"to": veto_escrow_addr, "data": _sel("getRageQuitSupport()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 18, "method": "eth_call", "params": [{"to": veto_escrow_addr, "data": _sel("getSignallingEscrowDetails()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 19, "method": "eth_call", "params": [{"to": dg_cfg_addr, "data": _sel("getDualGovernanceConfig()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 20, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_LEGACY_POOL"], "data": _sel("balances(uint256)") + _arg_u256(0)}, block_tag]},
        {"jsonrpc": "2.0", "id": 21, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_LEGACY_POOL"], "data": _sel("balances(uint256)") + _arg_u256(1)}, block_tag]},
        {"jsonrpc": "2.0", "id": 22, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_NG_POOL"], "data": _sel("balances(uint256)") + _arg_u256(0)}, block_tag]},
        {"jsonrpc": "2.0", "id": 23, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_NG_POOL"], "data": _sel("balances(uint256)") + _arg_u256(1)}, block_tag]},
        {"jsonrpc": "2.0", "id": 24, "method": "eth_call", "params": [{"to": ADDRESSES["WETH"], "data": _sel("balanceOf(address)") + _arg_addr(ADDRESSES["UNIV3_WSTETH_WETH_1BP"])}, block_tag]},
        {"jsonrpc": "2.0", "id": 25, "method": "eth_call", "params": [{"to": ADDRESSES["WSTETH"], "data": _sel("balanceOf(address)") + _arg_addr(ADDRESSES["UNIV3_WSTETH_WETH_1BP"])}, block_tag]},
        {"jsonrpc": "2.0", "id": 26, "method": "eth_call", "params": [{"to": ADDRESSES["WETH"], "data": _sel("balanceOf(address)") + _arg_addr(ADDRESSES["UNIV3_WSTETH_WETH_5BP"])}, block_tag]},
    ]
    r1, active_rpc = _rpc_batch(p1_calls, preferred_rpc=active_rpc)

    cl_words = _words(_require_hex(r1[2], "Chainlink.latestRoundData"))
    if len(cl_words) < 5:
        raise RuntimeError("Malformed Chainlink ETH/USD latestRoundData response")
    cl_answer = int.from_bytes(bytes.fromhex(cl_words[1]), "big", signed=True)
    if cl_answer <= 0:
        raise RuntimeError(f"Non-positive Chainlink ETH/USD answer: {cl_answer}")
    eth_usd = cl_answer / 1e8
    eth_usd_updated_at = int(cl_words[3], 16)

    total_pooled_eth_wei = _req_u256(r1[3], "stETH.getTotalPooledEther")
    total_shares_wei = _req_u256(r1[4], "stETH.getTotalShares")
    if total_pooled_eth_wei <= 0 or total_shares_wei <= 0:
        raise RuntimeError("Invalid zero stETH pooled ether or shares")
    share_rate = total_pooled_eth_wei / total_shares_wei
    buffered_eth_wei = _req_u256(r1[5], "stETH.getBufferedEther")

    wq_unfinalized_steth_wei = _req_u256(r1[6], "WQ.unfinalizedStETH")
    wq_unfinalized_requests = _req_u256(r1[7], "WQ.unfinalizedRequestNumber")
    wq_locked_eth_wei = _req_u256(r1[8], "WQ.getLockedEtherAmount")
    wq_is_paused = _req_u256(r1[9], "WQ.isPaused") == 1

    vaults_count = _req_u256(r1[10], "VaultHub.vaultsCount")
    bad_debt_wei = _req_u256(r1[11], "VaultHub.badDebtToInternalize")
    no_count = _req_u256(r1[12], "OperatorGrid.nodeOperatorCount")
    tiers_count = _req_u256(r1[13], "OperatorGrid.tiersCount")

    lazy_header = _decode_latest_report_data(_require_hex(r1[14], "LazyOracle.latestReportData"))
    quarantine_period_sec = _req_u256(r1[15], "LazyOracle.quarantinePeriod")

    dg_state_code = _req_u256(r1[16], "DualGovernance.getEffectiveState")
    dg_ragequit_support_d16 = _req_u256(r1[17], "Escrow.getRageQuitSupport")
    escrow_w = _words(_require_hex(r1[18], "Escrow.getSignallingEscrowDetails"))
    dg_cfg_w = _words(_require_hex(r1[19], "DGConfig.getDualGovernanceConfig"))
    if len(escrow_w) < 4 or len(dg_cfg_w) < 2:
        raise RuntimeError("Malformed DualGovernance escrow or config response")

    # Phase 2: Fetch & cryptographically verify IPFS Merkle tree + enumerate all VaultHub vaults at block_tag
    ipfs_tree_data, ipfs_gateway = _fetch_verified_ipfs_tree(
        lazy_header["report_cid"], lazy_header["tree_root"]
    )
    tree_nodes: list[str] = ipfs_tree_data["tree"]

    idx_calls = [
        {
            "jsonrpc": "2.0",
            "id": idx,
            "method": "eth_call",
            "params": [
                {
                    "to": vault_hub_addr,
                    "data": _sel("vaultByIndex(uint256)") + _arg_u256(idx + 1),
                },
                block_tag,
            ],
        }
        for idx in range(vaults_count)
    ]
    r_idx, active_rpc = _rpc_batch(idx_calls, preferred_rpc=active_rpc)
    onchain_vaults = [_req_addr(r_idx[idx], f"VaultHub.vaultByIndex({idx + 1})") for idx in range(vaults_count)]

    ipfs_values = ipfs_tree_data.get("values") or []
    if len(ipfs_values) > max(10_000, vaults_count * 10):
        raise ValueError(f"Unexpectedly large IPFS values array: {len(ipfs_values)}")

    ipfs_leaves: dict[str, dict[str, Any]] = {}
    for entry in ipfs_values:
        vals = entry["value"]
        v_addr = str(vals[0]).lower()
        if v_addr in ipfs_leaves:
            raise ValueError(f"Duplicate vault leaf in IPFS Merkle report: {v_addr}")
        t_val = int(vals[1])
        cum_fees = int(vals[2])
        liab_sh = int(vals[3])
        max_liab_sh = int(vals[4])
        slash_res = int(vals[5])
        t_idx = int(entry["treeIndex"])
        leaf_hash = compute_oz_leaf_hash(v_addr, t_val, cum_fees, liab_sh, max_liab_sh, slash_res)
        proof = extract_merkle_proof(tree_nodes, t_idx)
        if not verify_oz_merkle_proof(proof, lazy_header["tree_root"], leaf_hash):
            raise ValueError(f"Cryptographic Merkle proof verification failed for vault {v_addr}")
        ipfs_leaves[v_addr] = {
            "checksum_address": str(vals[0]),
            "ipfs_total_value_wei": t_val,
            "ipfs_cumulative_lido_fees_wei": cum_fees,
            "ipfs_liability_shares_wei": liab_sh,
            "ipfs_max_liability_shares_wei": max_liab_sh,
            "ipfs_slashing_reserve_wei": slash_res,
            "tree_index": t_idx,
            "leaf_hash": "0x" + leaf_hash.hex(),
            "proof": proof,
            "merkle_verified": True,
        }

    # Phase 3: Atomic block-pinned batch read of all VaultHub + OperatorGrid + LazyOracle per-vault states
    p3_calls: list[dict[str, Any]] = []
    optional_call_ids: set[int] = set()

    s_conn = _sel("vaultConnection(address)")
    s_rep = _sel("latestReport(address)")
    s_tv = _sel("totalValue(address)")
    s_liab = _sel("liabilityShares(address)")
    s_lock = _sel("locked(address)")
    s_wd = _sel("withdrawableValue(address)")
    s_hlth = _sel("isVaultHealthy(address)")
    s_frsh = _sel("isReportFresh(address)")
    s_fees = _sel("settleableLidoFeesValue(address)")
    s_hshort = _sel("healthShortfallShares(address)")
    s_oshort = _sel("obligationsShortfallValue(address)")
    s_tier = _sel("vaultTierInfo(address)")
    s_jail = _sel("isVaultInJail(address)")
    s_quar = _sel("quarantineValue(address)")

    for i, v in enumerate(onchain_vaults):
        base = i * 15
        arg = _arg_addr(v)
        p3_calls.extend(
            [
                {"jsonrpc": "2.0", "id": base + 0, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_conn + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 1, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_rep + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 2, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_tv + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 3, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_liab + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 4, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_lock + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 5, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_wd + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 6, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_hlth + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 7, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_frsh + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 8, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_fees + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 9, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_hshort + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 10, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_oshort + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 11, "method": "eth_call", "params": [{"to": operator_grid_addr, "data": s_tier + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 12, "method": "eth_call", "params": [{"to": operator_grid_addr, "data": s_jail + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 13, "method": "eth_call", "params": [{"to": lazy_oracle_addr, "data": s_quar + arg}, block_tag]},
            ]
        )
        if v in ipfs_leaves:
            lf = ipfs_leaves[v]
            sim_cd = encode_update_vault_data_calldata(
                lf["checksum_address"],
                lf["ipfs_total_value_wei"],
                lf["ipfs_cumulative_lido_fees_wei"],
                lf["ipfs_liability_shares_wei"],
                lf["ipfs_max_liability_shares_wei"],
                lf["ipfs_slashing_reserve_wei"],
                lf["proof"],
            )
            optional_call_ids.add(base + 14)
            p3_calls.append(
                {
                    "jsonrpc": "2.0",
                    "id": base + 14,
                    "method": "eth_call",
                    "params": [{"to": lazy_oracle_addr, "data": sim_cd}, block_tag],
                }
            )

    s_curve_dy = _sel("get_dy(int128,int128,uint256)")
    s_fluid_est = _sel("estimateSwapIn(address,bool,uint256,uint256)")
    s_uni_quote = _sel("quoteExactInputSingle((address,address,uint256,uint24,uint160))")

    for j, steth_amt in enumerate(EXIT_GRID_STETH):
        qbase = 10_000 + j * 5
        steth_wei = steth_amt * 10**18
        wsteth_wei = (steth_wei * total_shares_wei) // total_pooled_eth_wei
        curve_data = s_curve_dy + _arg_i128(1) + _arg_i128(0) + _arg_u256(steth_wei)
        fluid_data = (
            s_fluid_est
            + _arg_addr(ADDRESSES["FLUID_WSTETH_ETH_POOL"])
            + _arg_u256(1)
            + _arg_u256(wsteth_wei)
            + _arg_u256(0)
        )
        uni_1bp_data = (
            s_uni_quote
            + _arg_addr(ADDRESSES["WSTETH"])
            + _arg_addr(ADDRESSES["WETH"])
            + _arg_u256(wsteth_wei)
            + _arg_u256(100)
            + _arg_u256(0)
        )
        uni_5bp_data = (
            s_uni_quote
            + _arg_addr(ADDRESSES["WSTETH"])
            + _arg_addr(ADDRESSES["WETH"])
            + _arg_u256(wsteth_wei)
            + _arg_u256(500)
            + _arg_u256(0)
        )
        for k_off in range(5):
            optional_call_ids.add(qbase + k_off)
        p3_calls.extend(
            [
                {"jsonrpc": "2.0", "id": qbase + 0, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_LEGACY_POOL"], "data": curve_data}, block_tag]},
                {"jsonrpc": "2.0", "id": qbase + 1, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_NG_POOL"], "data": curve_data}, block_tag]},
                {"jsonrpc": "2.0", "id": qbase + 2, "method": "eth_call", "params": [{"to": ADDRESSES["FLUID_RESERVES_RESOLVER"], "data": fluid_data}, block_tag]},
                {"jsonrpc": "2.0", "id": qbase + 3, "method": "eth_call", "params": [{"to": ADDRESSES["UNIV3_QUOTER_V2"], "data": uni_1bp_data}, block_tag]},
                {"jsonrpc": "2.0", "id": qbase + 4, "method": "eth_call", "params": [{"to": ADDRESSES["UNIV3_QUOTER_V2"], "data": uni_5bp_data}, block_tag]},
            ]
        )

    r3, active_rpc = _rpc_batch(
        p3_calls,
        preferred_rpc=active_rpc,
        allow_call_errors=optional_call_ids,
    )

    vault_records: list[dict[str, Any]] = []
    for i, v in enumerate(onchain_vaults):
        base = i * 15
        conn_w = _words(_require_hex(r3[base + 0], f"vaultConnection({v})"))
        rep_w = _words(_require_hex(r3[base + 1], f"latestReport({v})"))
        tier_w = _words(_require_hex(r3[base + 11], f"vaultTierInfo({v})"))
        if len(conn_w) < 9 or len(rep_w) < 3 or len(tier_w) < 8:
            raise RuntimeError(f"Malformed struct tuple decoded for vault {v}")

        tv_wei = _req_u256(r3[base + 2], f"totalValue({v})")
        liab_sh_wei = _req_u256(r3[base + 3], f"liabilityShares({v})")
        # Match VaultHub._getPooledEthBySharesRoundUp ceiling division
        liab_steth_wei = _ceil_div(liab_sh_wei * total_pooled_eth_wei, total_shares_wei)
        locked_wei = _req_u256(r3[base + 4], f"locked({v})")
        wd_wei = _req_u256(r3[base + 5], f"withdrawableValue({v})")
        is_healthy = _req_u256(r3[base + 6], f"isVaultHealthy({v})") == 1
        is_fresh = _req_u256(r3[base + 7], f"isReportFresh({v})") == 1
        settleable_fees_wei = _req_u256(r3[base + 8], f"settleableLidoFeesValue({v})")
        health_shortfall_sh = _req_u256(r3[base + 9], f"healthShortfallShares({v})")
        oblig_shortfall_wei = _req_u256(r3[base + 10], f"obligationsShortfallValue({v})")
        in_jail = _req_u256(r3[base + 12], f"isVaultInJail({v})") == 1
        quar_wei = _req_u256(r3[base + 13], f"quarantineValue({v})")

        health_unrecoverable = health_shortfall_sh == UINT256_MAX
        oblig_unrecoverable = oblig_shortfall_wei == UINT256_MAX

        rep_ts = int(rep_w[2], 16)
        rep_tv_wei = int(rep_w[0], 16)
        rep_inout_wei = int.from_bytes(bytes.fromhex(rep_w[1]), "big", signed=True)

        lf = ipfs_leaves.get(v)
        sim_item = r3.get(base + 14) or {}
        sim_ok = ("result" in sim_item) and ("error" not in sim_item)

        conn_share_limit = round(int(conn_w[1], 16) / 1e18, 4)
        conn_rr_bp = int(conn_w[4], 16)
        conn_frt_bp = int(conn_w[5], 16)

        og_tier_share_limit = round(int(tier_w[2], 16) / 1e18, 4)
        og_tier_rr_bp = int(tier_w[3], 16)
        og_tier_frt_bp = int(tier_w[4], 16)

        vault_records.append(
            {
                "vault": lf["checksum_address"] if lf else v,
                "owner": "0x" + conn_w[0][-40:],
                "node_operator": "0x" + tier_w[0][-40:],
                "tier_id": int(tier_w[1], 16),
                "share_limit_shares": conn_share_limit,
                "reserve_ratio_bp": conn_rr_bp,
                "forced_rebalance_threshold_bp": conn_frt_bp,
                "operator_grid_tier_share_limit_shares": og_tier_share_limit,
                "operator_grid_tier_reserve_ratio_bp": og_tier_rr_bp,
                "operator_grid_tier_forced_rebalance_bp": og_tier_frt_bp,
                "tier_parameters_synced": (
                    conn_rr_bp == og_tier_rr_bp and conn_frt_bp == og_tier_frt_bp
                ),
                "infra_fee_bp": int(conn_w[6], 16),
                "liquidity_fee_bp": int(conn_w[7], 16),
                "reservation_fee_bp": int(conn_w[8], 16),
                "onchain_total_value_eth": round(tv_wei / 1e18, 6),
                "onchain_total_value_wei": str(tv_wei),
                "liability_shares": round(liab_sh_wei / 1e18, 6),
                "liability_shares_wei": str(liab_sh_wei),
                "liability_steth": round(liab_steth_wei / 1e18, 6),
                "locked_eth": round(locked_wei / 1e18, 6),
                "withdrawable_eth": round(wd_wei / 1e18, 6),
                "quarantine_eth": round(quar_wei / 1e18, 6),
                "settleable_lido_fees_eth": round(settleable_fees_wei / 1e18, 6),
                "health_shortfall_shares": None if health_unrecoverable else round(health_shortfall_sh / 1e18, 6),
                "health_shortfall_unrecoverable": health_unrecoverable,
                "obligations_shortfall_eth": None if oblig_unrecoverable else round(oblig_shortfall_wei / 1e18, 6),
                "obligations_shortfall_unrecoverable": oblig_unrecoverable,
                "is_healthy": is_healthy,
                "is_report_fresh": is_fresh,
                "is_in_jail": in_jail,
                "onchain_report_timestamp": rep_ts,
                "onchain_report_total_value_eth": round(rep_tv_wei / 1e18, 6),
                "onchain_report_inout_delta_eth": round(rep_inout_wei / 1e18, 6),
                "staleness_seconds": max(0, lazy_header["timestamp"] - rep_ts) if rep_ts else 0,
                "ipfs_leaf": {
                    "in_latest_tree": lf is not None,
                    "merkle_verified": bool(lf and lf["merkle_verified"]),
                    "ipfs_total_value_eth": round(lf["ipfs_total_value_wei"] / 1e18, 6) if lf else 0.0,
                    "ipfs_total_value_wei": str(lf["ipfs_total_value_wei"]) if lf else "0",
                    "ipfs_cumulative_lido_fees_eth": (
                        round(lf["ipfs_cumulative_lido_fees_wei"] / 1e18, 6) if lf else 0.0
                    ),
                    "ipfs_cumulative_lido_fees_wei": (
                        str(lf["ipfs_cumulative_lido_fees_wei"]) if lf else "0"
                    ),
                    "ipfs_liability_shares_wei": str(lf["ipfs_liability_shares_wei"]) if lf else "0",
                    "ipfs_max_liability_shares_wei": (
                        str(lf["ipfs_max_liability_shares_wei"]) if lf else "0"
                    ),
                    "ipfs_slashing_reserve_wei": str(lf["ipfs_slashing_reserve_wei"]) if lf else "0",
                    "tree_index": lf["tree_index"] if lf else -1,
                    "leaf_hash": lf["leaf_hash"] if lf else "",
                    "proof": lf["proof"] if lf else [],
                    "update_vault_data_eth_call_ok": sim_ok,
                },
            }
        )

    dex_quotes: list[dict[str, Any]] = []
    venue_keys = [
        ("curve_legacy_steth_eth", ADDRESSES["CURVE_LEGACY_POOL"]),
        ("curve_ng_steth_eth", ADDRESSES["CURVE_NG_POOL"]),
        ("fluid_wsteth_eth", ADDRESSES["FLUID_WSTETH_ETH_POOL"]),
        ("univ3_wsteth_weth_1bp", ADDRESSES["UNIV3_WSTETH_WETH_1BP"]),
        ("univ3_wsteth_weth_5bp", ADDRESSES["UNIV3_WSTETH_WETH_5BP"]),
    ]
    for j, steth_amt in enumerate(EXIT_GRID_STETH):
        qbase = 10_000 + j * 5
        wsteth_in = round(steth_amt / share_rate, 6)
        venues_out: dict[str, dict[str, Any]] = {}
        for k_idx, (v_name, v_addr) in enumerate(venue_keys):
            resp = r3.get(qbase + k_idx) or {}
            if (
                "result" in resp
                and "error" not in resp
                and isinstance(resp["result"], str)
                and resp["result"] != "0x"
            ):
                w = _words(resp["result"])
                eth_out = (int(w[0], 16) / 1e18) if w else 0.0
                loss_bps = round((1.0 - (eth_out / steth_amt)) * 10_000, 2) if eth_out > 0 else None
                venues_out[v_name] = {
                    "pool": v_addr,
                    "available": eth_out > 0,
                    "eth_out": round(eth_out, 6),
                    "effective_price_eth_per_steth": round(eth_out / steth_amt, 6) if eth_out > 0 else 0.0,
                    "discount_plus_slippage_bps": loss_bps,
                }
            else:
                venues_out[v_name] = {
                    "pool": v_addr,
                    "available": False,
                    "eth_out": 0.0,
                    "effective_price_eth_per_steth": 0.0,
                    "discount_plus_slippage_bps": None,
                }
        dex_quotes.append(
            {
                "input_steth": steth_amt,
                "equivalent_wsteth": wsteth_in,
                "venues": venues_out,
            }
        )

    dg_state_names = {
        0: "Unset",
        1: "Normal",
        2: "VetoSignalling",
        3: "VetoSignallingDeactivation",
        4: "VetoCooldown",
        5: "RageQuit",
    }

    locked_steth_shares_wei = int(escrow_w[0], 16)
    claimed_eth_wei = int(escrow_w[1], 16)
    unsteth_unfin_shares_wei = int(escrow_w[2], 16)
    unsteth_fin_eth_wei = int(escrow_w[3], 16)
    # Exact Escrow.sol getRageQuitSupport numerator: getPooledEthByShares(locked + unfinalized) + finalizedETH
    total_locked_equiv_wei = (
        ((locked_steth_shares_wei + unsteth_unfin_shares_wei) * total_pooled_eth_wei) // total_shares_wei
        + unsteth_fin_eth_wei
    )

    prev_cid_raw = ipfs_tree_data.get("prevTreeCID") or ""
    prev_cid = validate_ipfs_cid(prev_cid_raw) if prev_cid_raw else ""

    snapshot: dict[str, Any] = {
        "collected_at_utc": now_iso,
        "chain_id": 1,
        "rpc_endpoint": active_rpc,
        "ipfs_gateway": ipfs_gateway,
        "block_number": block_number,
        "block_tag": block_tag,
        "block_timestamp": block_timestamp,
        "eth_usd_chainlink": round(eth_usd, 2),
        "eth_usd_updated_at": eth_usd_updated_at,
        "core_steth": {
            "total_pooled_eth": round(total_pooled_eth_wei / 1e18, 4),
            "total_shares": round(total_shares_wei / 1e18, 4),
            "steth_per_wsteth_rate": round(share_rate, 8),
            "buffered_eth": round(buffered_eth_wei / 1e18, 4),
        },
        "withdrawal_queue": {
            "contract": wq_addr,
            "is_paused": wq_is_paused,
            "unfinalized_steth": round(wq_unfinalized_steth_wei / 1e18, 4),
            "unfinalized_requests": wq_unfinalized_requests,
            "claimable_locked_eth": round(wq_locked_eth_wei / 1e18, 4),
        },
        "stvaults_global": {
            "lido_locator": loc,
            "vault_hub": vault_hub_addr,
            "operator_grid": operator_grid_addr,
            "lazy_oracle": lazy_oracle_addr,
            "vaults_count": vaults_count,
            "bad_debt_to_internalize_eth": round(bad_debt_wei / 1e18, 6),
            "operator_grid_operators": no_count,
            "operator_grid_tiers": tiers_count,
            "lazy_oracle_report_timestamp": lazy_header["timestamp"],
            "lazy_oracle_ref_slot": lazy_header["ref_slot"],
            "lazy_oracle_tree_root": lazy_header["tree_root"],
            "lazy_oracle_report_cid": lazy_header["report_cid"],
            "lazy_oracle_prev_cid": prev_cid,
            "lazy_oracle_quarantine_period_hours": round(quarantine_period_sec / 3600.0, 2),
            "merkle_leaves_verified": len(ipfs_leaves),
        },
        "dual_governance": {
            "contract": dg_addr,
            "veto_signaling_escrow": veto_escrow_addr,
            "config_provider": dg_cfg_addr,
            "effective_state_code": dg_state_code,
            "effective_state": dg_state_names.get(dg_state_code, f"Unknown({dg_state_code})"),
            "ragequit_support_pct": round(dg_ragequit_support_d16 / 1e16, 10),
            "first_seal_threshold_pct": round(int(dg_cfg_w[0], 16) / 1e16, 4),
            "second_seal_threshold_pct": round(int(dg_cfg_w[1], 16) / 1e16, 4),
            "locked_steth_shares": round(locked_steth_shares_wei / 1e18, 6),
            "claimed_steth_eth": round(claimed_eth_wei / 1e18, 6),
            "locked_unsteth_unfinalized_shares": round(unsteth_unfin_shares_wei / 1e18, 6),
            "locked_unsteth_finalized_eth": round(unsteth_fin_eth_wei / 1e18, 6),
            "locked_steth_equivalent": round(total_locked_equiv_wei / 1e18, 6),
        },
        "dex_spot_reserves": {
            "curve_legacy_eth": round(_req_u256(r1[20], "CurveLegacy.balances(0)") / 1e18, 4),
            "curve_legacy_steth": round(_req_u256(r1[21], "CurveLegacy.balances(1)") / 1e18, 4),
            "curve_ng_eth": round(_req_u256(r1[22], "CurveNG.balances(0)") / 1e18, 4),
            "curve_ng_steth": round(_req_u256(r1[23], "CurveNG.balances(1)") / 1e18, 4),
            "univ3_1bp_weth": round(_req_u256(r1[24], "UniV3_1bp.WETH") / 1e18, 4),
            "univ3_1bp_wsteth": round(_req_u256(r1[25], "UniV3_1bp.wstETH") / 1e18, 4),
            "univ3_5bp_weth": round(_req_u256(r1[26], "UniV3_5bp.WETH") / 1e18, 4),
        },
        "dex_quote_grid": dex_quotes,
        "vaults": vault_records,
    }

    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        save_path.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return snapshot


def load_snapshot(path: Path = DEFAULT_SNAPSHOT_PATH) -> dict[str, Any]:
    if not path.exists():
        return collect_live_snapshot(path)
    return json.loads(path.read_text(encoding="utf-8"))
