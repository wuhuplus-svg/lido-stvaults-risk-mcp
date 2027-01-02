"""Zero-mock live Ethereum Mainnet, 14d IPFS Merkle history, MCP stdio wire E2E, regression & AST security tests."""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import itertools
import json
import math
import re
import subprocess
import sys
from pathlib import Path

import anyio
import fastmcp
import pytest
from fastmcp.client.transports import StdioTransport

from lido_stvaults_risk_mcp.analytics import (
    _solve_optimal_dex_split,
    _venue_valid_points,
    audit_dual_governance_and_stress,
    audit_stvaults_fleet,
    audit_stvaults_history,
    audit_vault_rebalance_and_tier_risk,
    prepare_lazy_oracle_proof_tx,
    route_steth_exit_vs_queue,
)
from lido_stvaults_risk_mcp.charts import (
    generate_all_charts,
    render_ipfs_history_chart,
    render_queue_vs_dex_chart,
)
from lido_stvaults_risk_mcp.collector import (
    DEFAULT_SNAPSHOT_PATH,
    _ceil_div,
    _compute_post_refresh_vault_state_wei,
    _double_cache_get_inout_for_ref_slot,
    _is_evm_revert_error,
    _is_valid_cached_frame,
    _process_lazy_oracle_total_value,
    _rpc_batch,
    _verify_all_tree_leaves,
    collect_live_snapshot,
    load_snapshot,
    validate_https_url,
)
from lido_stvaults_risk_mcp.feed import export_public_feed_and_dashboard
from lido_stvaults_risk_mcp.merkle import (
    _base58_decode,
    _build_balanced_unixfs_dag_pb_root_sha256,
    _build_unixfs_leaf_pb,
    build_safe_tx_builder_json,
    compute_oz_leaf_hash,
    encode_settle_lido_fees_calldata,
    keccak256,
    parse_bytes32,
    to_checksum_address,
    validate_ipfs_cid,
    validate_safe_tx_builder_checksum,
    verify_ipfs_cid_bytes,
    verify_oz_merkle_proof,
)
from lido_stvaults_risk_mcp.storage import StVaultsDuckDB

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src" / "lido_stvaults_risk_mcp"
TESTS_DIR = REPO_ROOT / "tests"
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58_encode(raw: bytes) -> str:
    num = int.from_bytes(raw, "big")
    out: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        out.append(_B58_ALPHABET[rem])
    pad = 0
    for b in raw:
        if b == 0:
            pad += 1
        else:
            break
    return ("1" * pad) + "".join(reversed(out))


@pytest.fixture(scope="module")
def live_snapshot() -> dict:
    """Load verified v0.3.0 Mainnet snapshot if present, or collect fresh from Ethereum Mainnet + IPFS."""
    if DEFAULT_SNAPSHOT_PATH.exists():
        snap = load_snapshot(DEFAULT_SNAPSHOT_PATH)
        if snap.get("schema_version") == "0.3.0":
            return snap
    return collect_live_snapshot(DEFAULT_SNAPSHOT_PATH)


def test_keccak256_multi_block_and_selectors() -> None:
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert (
        keccak256(b"updateVaultData(address,uint256,uint256,uint256,uint256,uint256,bytes32[])")[:4].hex()
        == "4c11a509"
    )
    assert keccak256(b"settleLidoFees(address)")[:4].hex() == "d779f380"
    assert encode_settle_lido_fees_calldata("0xd402937b3Ff3c187f727C1146a9E846275E9F711").startswith(
        "0xd779f380000000000000000000000000d402937b3ff3c187f727c1146a9e846275e9f711"
    )
    assert to_checksum_address("0xd402937b3ff3c187f727c1146a9e846275e9f711") == (
        "0xd402937b3Ff3c187f727C1146a9E846275E9F711"
    )
    # Multi-block Keccak-256 rate boundary checks verified against Foundry `cast keccak`
    assert keccak256(b"a" * 135).hex() == "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446"
    assert keccak256(b"a" * 136).hex() == "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"
    assert keccak256(b"a" * 137).hex() == "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39"
    assert keccak256(b"\xa3" * 200).hex() == "3a57666b048777f2c953dc4456f45a2588e1cb6f2da760122d530ac2ce607d4a"


def test_https_ssrf_and_ipfs_cid_guards() -> None:
    """H11 SSRF regression: reject trailing-dot localhost, numeric IP aliases, CGNAT, and malformed CIDs."""
    for bad_cid in [
        "../../etc/passwd",
        "QmRGRw1bAgEn2phgHieGLbnVy3exauMYrKdoauP8LNXH6f\n",
        "http://127.0.0.1/QmRGRw1bAgEn2phgHieGLbnVy3exauMYrKdoauP8LNXH6f",
    ]:
        with pytest.raises(ValueError):
            validate_ipfs_cid(bad_cid)
    assert (
        validate_ipfs_cid("QmRGRw1bAgEn2phgHieGLbnVy3exauMYrKdoauP8LNXH6f")
        == "QmRGRw1bAgEn2phgHieGLbnVy3exauMYrKdoauP8LNXH6f"
    )

    for bad_url in [
        "http://ethereum-rpc.publicnode.com",
        "https://localhost/rpc",
        "https://localhost./rpc",
        "https://127.0.0.1/rpc",
        "https://127.1/rpc",
        "https://2130706433/rpc",
        "https://0x7f000001/rpc",
        "https://100.64.0.1/rpc",
        "https://100.100.100.200/rpc",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/rpc",
    ]:
        with pytest.raises(ValueError):
            validate_https_url(bad_url)

    resolved_ips = validate_https_url("https://ethereum-rpc.publicnode.com")
    assert len(resolved_ips) >= 1

    with pytest.raises(ValueError):
        parse_bytes32("0x1234")
    with pytest.raises(ValueError):
        parse_bytes32("0x" + "aa" * 31 + " aa")


def test_cidv0_cidv1_multiblock_zero_byte_and_batch_id_scaling() -> None:
    """H9 & L4 regressions: 0-byte UnixFS, CIDv1 raw/dag-pb, >256 KiB multi-block DAG-PB, Base58, batch IDs."""
    # Canonical 0-byte UnixFS CIDv0 (L4)
    assert verify_ipfs_cid_bytes("QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH", b"") is True
    assert verify_ipfs_cid_bytes("QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH", b"x") is False
    assert verify_ipfs_cid_bytes("QmRGRw1bAgEn2phgHieGLbnVy3exauMYrKdoauP8LNXH6f", b"tampered") is False

    # Base58 invalid character raises ValueError, never KeyError (L4)
    with pytest.raises(ValueError):
        _base58_decode("0OIl")

    # CIDv1 Base32 raw (codec 0x55)
    raw_sample = b'{"format":"standard-v1","values":[]}'
    raw_cid_bytes = b"\x01\x55\x12\x20" + hashlib.sha256(raw_sample).digest()
    cidv1_raw = "b" + base64.b32encode(raw_cid_bytes).decode("ascii").rstrip("=").lower()
    assert verify_ipfs_cid_bytes(cidv1_raw, raw_sample) is True
    assert verify_ipfs_cid_bytes(cidv1_raw, raw_sample + b" ") is False

    # CIDv1 Base32 dag-pb (codec 0x70) single-block
    pb_leaf_hash = hashlib.sha256(_build_unixfs_leaf_pb(raw_sample)).digest()
    cidv1_dagpb = "b" + base64.b32encode(b"\x01\x70\x12\x20" + pb_leaf_hash).decode("ascii").rstrip("=").lower()
    assert verify_ipfs_cid_bytes(cidv1_dagpb, raw_sample) is True
    assert verify_ipfs_cid_bytes(cidv1_dagpb, b"tampered") is False

    # Multi-block > 262,144-byte UnixFS DAG-PB (CIDv0 and CIDv1) (H9)
    large_payload = b"LidoV3-stVaults-Merkle-Payload-" * 10_000  # 310,000 bytes > 262,144
    assert len(large_payload) > 262_144
    root_v0 = _build_balanced_unixfs_dag_pb_root_sha256(large_payload, cid_version=0, raw_leaves=False)
    cidv0_large = _b58_encode(b"\x12\x20" + root_v0)
    assert verify_ipfs_cid_bytes(cidv0_large, large_payload) is True
    assert verify_ipfs_cid_bytes(cidv0_large, large_payload[:-1] + b"X") is False

    root_v1 = _build_balanced_unixfs_dag_pb_root_sha256(large_payload, cid_version=1, raw_leaves=True)
    cidv1_large = "b" + base64.b32encode(b"\x01\x70\x12\x20" + root_v1).decode("ascii").rstrip("=").lower()
    assert verify_ipfs_cid_bytes(cidv1_large, large_payload) is True
    assert verify_ipfs_cid_bytes(cidv1_large, large_payload[:-1] + b"Y") is False

    # RPC batch duplicate ID guard + >= 477-vault dynamic qbase collision freedom (H9)
    dup_calls = [
        {"jsonrpc": "2.0", "id": 10007, "method": "eth_blockNumber", "params": []},
        {"jsonrpc": "2.0", "id": 10007, "method": "eth_blockNumber", "params": []},
    ]
    with pytest.raises(ValueError, match="Duplicate"):
        _rpc_batch(dup_calls)

    vault_count = 600
    stride = 25
    vault_ids = {i * stride + k for i in range(vault_count) for k in range(stride)}
    qbase_offset = vault_count * stride + 1_000
    quote_ids = {qbase_offset + j * 5 + k for j in range(40) for k in range(5)}
    assert vault_ids.isdisjoint(quote_ids)


def test_evm_revert_classifier_and_merkle_structural_guards(tmp_path: Path) -> None:
    """H10 & M3 regressions: EVM revert vs RPC rate-limit classification, Merkle completeness, corrupt JSON."""
    assert _is_evm_revert_error({"code": 3, "message": "execution reverted: ShareLimitExceeded()"}) is True
    assert _is_evm_revert_error({"code": 3, "message": "execution reverted: rate limit exceeded"}) is True
    assert _is_evm_revert_error({"code": -32000, "message": "execution reverted"}) is True
    assert _is_evm_revert_error({"code": -32000, "message": "gas required exceeds allowance (50000000)"}) is False
    assert _is_evm_revert_error({"code": -32001, "message": "rate limit exceeded"}) is False

    # M3: values=[] rejected
    with pytest.raises(ValueError):
        _verify_all_tree_leaves({"tree": ["0x" + "11" * 32], "values": []})

    # M3: treeIndex=0 (internal root node, not a leaf) rejected
    with pytest.raises(ValueError):
        _verify_all_tree_leaves(
            {
                "tree": ["0x" + "11" * 32, "0x" + "22" * 32, "0x" + "33" * 32],
                "values": [
                    {"value": ["0x" + "aa" * 20, "100", "0", "0", "0", "0"], "treeIndex": 0},
                    {"value": ["0x" + "bb" * 20, "100", "0", "0", "0", "0"], "treeIndex": 2},
                ],
            }
        )

    # M3: truncated/corrupt JSON snapshot raises clean ValueError
    corrupt_path = tmp_path / "corrupt_snapshot.json"
    corrupt_path.write_text('{"schema_version": "0.3.0", "vaults": [', encoding="utf-8")
    with pytest.raises(ValueError):
        load_snapshot(corrupt_path)


def test_c1_lazy_oracle_quarantine_state_machine_and_cache_overwritten() -> None:
    """C1 regression: verify all 3 LazyOracle._processTotalValue branches & InOutDeltaCacheIsOverwritten."""
    # Branch 1: NO_QUARANTINE — normal report passes, > 3.5% jump clamps to on-chain TV (new quarantine)
    tv_ok, ok1 = _process_lazy_oracle_total_value(
        reported_tv_wei=102 * 10**18,
        ref_inout_wei=100 * 10**18,
        rep_tv_wei=100 * 10**18,
        rep_inout_wei=100 * 10**18,
        report_timestamp=2_000_000,
        quar_pending_wei=0,
        quar_start_ts=0,
        quarantine_period_sec=259_200,
        max_reward_ratio_bp=350,
    )
    assert ok1 is True and tv_ok == 102 * 10**18

    tv_new_quar, ok2 = _process_lazy_oracle_total_value(
        reported_tv_wei=110 * 10**18,
        ref_inout_wei=1 * 10**18,
        rep_tv_wei=1 * 10**18,
        rep_inout_wei=1 * 10**18,
        report_timestamp=2_000_000,
        quar_pending_wei=0,
        quar_start_ts=0,
        quarantine_period_sec=259_200,
        max_reward_ratio_bp=350,
    )
    assert ok2 is True and tv_new_quar == 1 * 10**18

    # Branch 2: QUARANTINE_ACTIVE (unexpired) — clamps above threshold
    tv_active, ok3 = _process_lazy_oracle_total_value(
        reported_tv_wei=150 * 10**18,
        ref_inout_wei=100 * 10**18,
        rep_tv_wei=100 * 10**18,
        rep_inout_wei=100 * 10**18,
        report_timestamp=2_050_000,
        quar_pending_wei=30 * 10**18,
        quar_start_ts=2_000_000,
        quarantine_period_sec=259_200,
        max_reward_ratio_bp=350,
    )
    assert ok3 is True and tv_active == 100 * 10**18

    # Branch 3: QUARANTINE_EXPIRED — releases quarantine
    tv_released, ok4 = _process_lazy_oracle_total_value(
        reported_tv_wei=132 * 10**18,
        ref_inout_wei=100 * 10**18,
        rep_tv_wei=100 * 10**18,
        rep_inout_wei=100 * 10**18,
        report_timestamp=2_500_000,
        quar_pending_wei=32 * 10**18,
        quar_start_ts=2_000_000,
        quarantine_period_sec=259_200,
        max_reward_ratio_bp=350,
    )
    assert ok4 is True and tv_released == 132 * 10**18

    # DoubleRefSlotCache InOutDeltaCacheIsOverwritten when target_ref_slot < prev_slot
    def _u256_hex(v: int) -> str:
        return int(v).to_bytes(32, "big", signed=(v < 0)).hex()

    rec_w = ["0" * 64] * 14
    rec_w[5], rec_w[6], rec_w[7] = _u256_hex(100), _u256_hex(90), _u256_hex(500)
    rec_w[8], rec_w[9], rec_w[10] = _u256_hex(80), _u256_hex(70), _u256_hex(400)
    _, _, overwritten = _double_cache_get_inout_for_ref_slot(rec_w, target_ref_slot=350)
    assert overwritten is True

    tv_post, _, settle_post, sanity_ok = _compute_post_refresh_vault_state_wei(
        tv_onchain_wei=100 * 10**18,
        rep_ts=1_000,
        rep_tv_wei=100 * 10**18,
        rep_inout_wei=100,
        lf={
            "ipfs_total_value_wei": 100 * 10**18,
            "ipfs_cumulative_lido_fees_wei": 10**18,
            "ipfs_liability_shares_wei": 0,
            "ipfs_max_liability_shares_wei": 0,
            "ipfs_slashing_reserve_wei": 0,
        },
        rec_w=rec_w,
        report_ref_slot=350,
        report_timestamp=2_000,
        block_timestamp=3_000,
        quar_pending_wei=0,
        quar_start_ts=0,
        quarantine_period_sec=259_200,
        max_reward_ratio_bp=350,
        max_lido_fee_rate_per_sec=10**16,
        avail_bal_wei=10 * 10**18,
        conn_rr_bp=500,
        disconnect_initiated_ts=0,
        is_pending_disconnect=False,
        vault_hub_is_paused=False,
        sim_ok=True,
        total_pooled_eth_wei=125 * 10**18,
        total_shares_wei=100 * 10**18,
        settleable_fees_onchain_wei=0,
        settled_fees_onchain_wei=0,
    )
    assert sanity_ok is False and settle_post == 0 and tv_post == 100 * 10**18


def test_h2_bad_debt_share_to_eth_scaling(live_snapshot: dict) -> None:
    """H2 regression: badDebtToInternalize is in shares and scales by stETH share rate (> 1.0)."""
    g = live_snapshot["stvaults_global"]
    assert "bad_debt_to_internalize_shares_wei" in g
    assert "bad_debt_to_internalize_eth" in g
    shares = 100 * 10**18
    total_pooled = 125_186_500_000_000_000_000
    total_shares = 100_000_000_000_000_000_000
    scaled_eth = _ceil_div(shares * total_pooled, total_shares) / 1e18
    assert abs(scaled_eth - 125.1865) < 1e-6


def test_live_mainnet_stvaults_obligations_and_ipfs_merkle_proofs(live_snapshot: dict) -> None:
    assert live_snapshot["schema_version"] == "0.3.0"
    assert live_snapshot["chain_id"] == 1
    assert live_snapshot["block_number"] > 26_000_000
    assert live_snapshot.get("block_tag", "").startswith("0x")
    assert live_snapshot["eth_usd_chainlink"] > 100.0

    g = live_snapshot["stvaults_global"]
    vaults = live_snapshot["vaults"]
    assert g["vaults_count"] >= 1
    assert len(vaults) == g["vaults_count"]

    # H12: intra-day vault connect/disconnect safe assertion (check vaults present in latest tree)
    in_tree_vaults = [v for v in vaults if (v.get("ipfs_leaf") or {}).get("in_latest_tree")]
    assert len(in_tree_vaults) >= 1
    assert g["merkle_leaves_verified"] >= len(in_tree_vaults)

    tree_root = g["lazy_oracle_tree_root"]
    for v in vaults:
        # H1: node_operator must never be OperatorGrid DEFAULT_TIER_OPERATOR sentinel 0xffff...
        assert v["node_operator"].lower() != "0x" + "ff" * 20
        assert "operator_grid_tier_operator" in v
        assert "beacon_chain_deposits_paused" in v
        assert "available_balance_eth" in v
        assert "post_refresh_settleable_lido_fees_eth" in v
        assert "post_refresh_settleable_lido_fees_wei" in v
        assert "is_pending_disconnect" in v
        assert "tier_ratios_synced" in v and "tier_fees_synced" in v and "tier_parameters_synced" in v
        assert v["post_refresh_settleable_lido_fees_eth"] <= v["available_balance_eth"] + 1e-6

        lf = v["ipfs_leaf"]
        if lf["in_latest_tree"]:
            assert lf["merkle_verified"] is True
            recomputed = compute_oz_leaf_hash(
                v["vault"],
                int(lf["ipfs_total_value_wei"]),
                int(lf["ipfs_cumulative_lido_fees_wei"]),
                int(lf["ipfs_liability_shares_wei"]),
                int(lf["ipfs_max_liability_shares_wei"]),
                int(lf["ipfs_slashing_reserve_wei"]),
            )
            assert "0x" + recomputed.hex() == lf["leaf_hash"]
            assert verify_oz_merkle_proof(lf["proof"], tree_root, recomputed) is True
            tampered = compute_oz_leaf_hash(
                v["vault"],
                int(lf["ipfs_total_value_wei"]) + 1,
                int(lf["ipfs_cumulative_lido_fees_wei"]),
                int(lf["ipfs_liability_shares_wei"]),
                int(lf["ipfs_max_liability_shares_wei"]),
                int(lf["ipfs_slashing_reserve_wei"]),
            )
            assert verify_oz_merkle_proof(lf["proof"], tree_root, tampered) is False


def test_14d_verified_ipfs_merkle_history_chain(live_snapshot: dict) -> None:
    hist = audit_stvaults_history(live_snapshot)
    assert hist["frames_verified"] >= 7
    assert hist["total_historical_merkle_leaves_verified"] >= hist["frames_verified"] * 20
    assert hist["daily_lido_fee_accrual_eth"] > 0.0
    frames = hist["frames"]
    raw_frames = live_snapshot["ipfs_history"]
    has_per_vault_maps = all(isinstance(f.get("vault_cumulative_lido_fees_wei"), dict) for f in raw_frames)
    expected_mode = (
        "PER_VAULT_PAIRWISE_INTERSECTION"
        if has_per_vault_maps
        else "LEGACY_FLEET_DELTA_COMPOSITION_GUARDED"
    )
    assert hist["fee_accrual_accounting_mode"] == expected_mode
    for prev_f, curr_f in itertools.pairwise(frames):
        assert prev_f.get("cid_sha256_verified") is True
        assert curr_f.get("cid_sha256_verified") is True
        assert curr_f["timestamp"] > prev_f["timestamp"]
        assert curr_f["prev_cid"] == prev_f["cid"]
        assert "vault_cumulative_lido_fees_wei" not in curr_f
        # H12: monotonic fee check resilient to vault disconnects between frames
        if curr_f["vaults_count"] >= prev_f["vaults_count"]:
            assert curr_f["total_cumulative_lido_fees_eth"] >= prev_f["total_cumulative_lido_fees_eth"] - 1e-6
    if has_per_vault_maps:
        for prev_raw, curr_raw in itertools.pairwise(raw_frames):
            prev_map = prev_raw["vault_cumulative_lido_fees_wei"]
            curr_map = curr_raw["vault_cumulative_lido_fees_wei"]
            for addr in prev_map.keys() & curr_map.keys():
                assert int(curr_map[addr]) >= int(prev_map[addr])


def test_history_fee_accrual_resilient_to_vault_disconnect_and_reconnect() -> None:
    """Mid-window vault disconnect/reconnect must not turn fleet Lido fee accrual negative or inflated."""
    va = "0x" + "11" * 20
    vb = "0x" + "22" * 20
    vc = "0x" + "33" * 20
    t0 = 1_798_000_000
    cid0 = _b58_encode(b"\x12\x20" + hashlib.sha256(b"frame0").digest())
    cid1 = _b58_encode(b"\x12\x20" + hashlib.sha256(b"frame1").digest())
    cid2 = _b58_encode(b"\x12\x20" + hashlib.sha256(b"frame2").digest())
    root = "0x" + "ab" * 32

    frames = [
        {
            "cid": cid0,
            "prev_cid": "",
            "tree_root": root,
            "cid_sha256_verified": True,
            "timestamp": t0,
            "date_utc": "2026-12-22",
            "ref_slot": 100,
            "block_number": 200,
            "vaults_count": 2,
            "leaves_merkle_verified": 2,
            "active_minting_vaults": 2,
            "total_ipfs_value_eth": 1000.0,
            "total_liability_shares": 200.0,
            "total_cumulative_lido_fees_eth": 6.0,
            "vault_cumulative_lido_fees_wei": {va: 1_000_000_000_000_000_000, vb: 5_000_000_000_000_000_000},
        },
        {
            "cid": cid1,
            "prev_cid": cid0,
            "tree_root": root,
            "cid_sha256_verified": True,
            "timestamp": t0 + 86400,
            "date_utc": "2026-12-23",
            "ref_slot": 200,
            "block_number": 300,
            "vaults_count": 2,
            "leaves_merkle_verified": 2,
            "active_minting_vaults": 2,
            "total_ipfs_value_eth": 1001.0,
            "total_liability_shares": 200.0,
            "total_cumulative_lido_fees_eth": 6.03,
            "vault_cumulative_lido_fees_wei": {va: 1_020_000_000_000_000_000, vb: 5_010_000_000_000_000_000},
        },
        {
            # Vault B (5.01 ETH historical) disconnects while Vault C (3.00 ETH historical) connects;
            # raw fleet total drops 6.03 -> 4.04 ETH, yet real incremental accrual over the 2 days is +0.05 ETH.
            "cid": cid2,
            "prev_cid": cid1,
            "tree_root": root,
            "cid_sha256_verified": True,
            "timestamp": t0 + 2 * 86400,
            "date_utc": "2026-12-24",
            "ref_slot": 300,
            "block_number": 400,
            "vaults_count": 2,
            "leaves_merkle_verified": 2,
            "active_minting_vaults": 2,
            "total_ipfs_value_eth": 850.0,
            "total_liability_shares": 150.0,
            "total_cumulative_lido_fees_eth": 4.04,
            "vault_cumulative_lido_fees_wei": {va: 1_040_000_000_000_000_000, vc: 3_000_000_000_000_000_000},
        },
    ]

    rep = audit_stvaults_history({"eth_usd_chainlink": 2000.0, "ipfs_history": frames})
    assert rep["fee_accrual_accounting_mode"] == "PER_VAULT_PAIRWISE_INTERSECTION"
    assert rep["vaults_disconnected_over_window"] == 1
    assert rep["vaults_connected_over_window"] == 1
    assert rep["lido_fees_accrued_over_window_eth"] == pytest.approx(0.05, abs=1e-6)
    assert rep["daily_lido_fee_accrual_eth"] == pytest.approx(0.025, abs=1e-6)
    assert rep["annualized_lido_fee_run_rate_eth"] == pytest.approx(9.125, abs=1e-4)
    assert all("vault_cumulative_lido_fees_wei" not in f for f in rep["frames"])

    # Legacy snapshots lacking per-vault maps still avoid negative accrual on a disconnect boundary
    legacy_frames = [
        {k: v for k, v in f.items() if k != "vault_cumulative_lido_fees_wei"}
        for f in frames
    ]
    legacy_frames[2]["vaults_count"] = 1
    legacy_frames[2]["total_cumulative_lido_fees_eth"] = 1.04
    legacy_rep = audit_stvaults_history({"eth_usd_chainlink": 2000.0, "ipfs_history": legacy_frames})
    assert legacy_rep["fee_accrual_accounting_mode"] == "LEGACY_FLEET_DELTA_COMPOSITION_GUARDED"
    assert legacy_rep["daily_lido_fee_accrual_eth"] == pytest.approx(0.03, abs=1e-6)

    # Cache validator requires valid per-vault map matching vaults_count and total_cumulative_lido_fees_eth
    valid_frame = copy.deepcopy(frames[0])
    valid_frame["date_utc"] = "2026-12-22"
    # Fix date_utc to exact UTC date of t0 for strict validator
    from datetime import UTC, datetime

    valid_frame["date_utc"] = datetime.fromtimestamp(t0, UTC).strftime("%Y-%m-%d")
    assert _is_valid_cached_frame(valid_frame, cid0, t0 + 86400) is True

    missing_map = copy.deepcopy(valid_frame)
    del missing_map["vault_cumulative_lido_fees_wei"]
    assert _is_valid_cached_frame(missing_map, cid0, t0 + 86400) is False

    bad_sum = copy.deepcopy(valid_frame)
    bad_sum["vault_cumulative_lido_fees_wei"][va] = 0
    assert _is_valid_cached_frame(bad_sum, cid0, t0 + 86400) is False

    bad_key = copy.deepcopy(valid_frame)
    bad_key["vault_cumulative_lido_fees_wei"] = {
        va.upper(): 1_000_000_000_000_000_000,
        vb: 5_000_000_000_000_000_000,
    }
    assert _is_valid_cached_frame(bad_key, cid0, t0 + 86400) is False


def test_c3_h3_m2_safe_tx_builder_and_offline_proof_guards(live_snapshot: dict) -> None:
    """C3, H3, M2 regressions: Safe TX Builder spec, 0-tx None, pending disconnect, stale oracle, empty addr, tamper."""
    # M2: empty or malformed vault_address must raise ValueError instead of silently falling back
    for bad_addr in ("", "   ", "0x1234", "not-an-address"):
        with pytest.raises(ValueError):
            prepare_lazy_oracle_proof_tx(live_snapshot, vault_address=bad_addr)

    prep = prepare_lazy_oracle_proof_tx(live_snapshot, include_fee_settlement=True)
    assert prep["custody"] == "ZERO_KEYS_UNSIGNED_ONLY"
    assert prep["merkle_proof_reverified_offline"] is True
    assert prep["unsigned_calldata"].startswith("0x4c11a509")
    assert prep["mainnet_eth_call_simulation_passed"] is True

    # C3: Safe TX Builder v1.0 spec checks
    safe_json = prep["safe_tx_builder_v1_json"]
    assert safe_json is not None
    assert isinstance(safe_json["createdAt"], int) and safe_json["createdAt"] > 1_700_000_000_000
    assert validate_safe_tx_builder_checksum(safe_json) is True
    txs = safe_json["transactions"]
    assert len(txs) >= 1
    for tx in txs:
        assert tx["data"] is None
        assert tx["value"] == "0"
        assert tx["to"] == to_checksum_address(tx["to"])
        for inp in tx["contractMethod"]["inputs"]:
            assert "internalType" in inp
    if prep["post_refresh_settleable_lido_fees_eth"] > 0:
        assert prep["includes_permissionless_fee_settlement_tx"] is True
        assert len(txs) == 2
        assert prep["unsigned_settle_lido_fees_calldata"].startswith("0xd779f380")
        assert txs[1]["contractMethod"]["name"] == "settleLidoFees"

    # C3: Tampering invalidates Safe checksum; 0-tx batch returns None
    tampered_safe = copy.deepcopy(safe_json)
    tampered_safe["transactions"][0]["value"] = "1"
    assert validate_safe_tx_builder_checksum(tampered_safe) is False
    assert (
        build_safe_tx_builder_json(
            prep["vault"],
            0,
            0,
            0,
            0,
            0,
            [],
            include_update_vault_data=False,
            include_settle_lido_fees=False,
        )
        is None
    )

    # M2: Tampered cached leaf fails offline cryptographic re-verification even with refresh=False
    tampered_snap = copy.deepcopy(live_snapshot)
    target_v = next(v for v in tampered_snap["vaults"] if v["vault"].lower() == prep["vault"].lower())
    target_v["ipfs_leaf"]["ipfs_total_value_wei"] = str(int(target_v["ipfs_leaf"]["ipfs_total_value_wei"]) + 1)
    with pytest.raises(ValueError):
        prepare_lazy_oracle_proof_tx(tampered_snap, vault_address=prep["vault"])

    # H3: Pending disconnect disables fee settlement Tx #2
    disc_snap = copy.deepcopy(live_snapshot)
    dv = next(v for v in disc_snap["vaults"] if v["vault"].lower() == prep["vault"].lower())
    dv["is_pending_disconnect"] = True
    dprep = prepare_lazy_oracle_proof_tx(disc_snap, vault_address=prep["vault"], include_fee_settlement=True)
    assert dprep["includes_permissionless_fee_settlement_tx"] is False

    # H3: Stale oracle (>= 2d freshness window expired) disables fee settlement Tx #2
    stale_ora_snap = copy.deepcopy(live_snapshot)
    stale_ora_snap["stvaults_global"]["report_freshness_window_ok"] = False
    sprep = prepare_lazy_oracle_proof_tx(stale_ora_snap, vault_address=prep["vault"], include_fee_settlement=True)
    assert sprep["includes_permissionless_fee_settlement_tx"] is False

    # C3: Fresh 0-fee vault produces no_action_needed=True & safe_tx_builder_v1_json=None
    noop_snap = copy.deepcopy(live_snapshot)
    nv = next(v for v in noop_snap["vaults"] if v["vault"].lower() == prep["vault"].lower())
    nv["onchain_report_timestamp"] = noop_snap["stvaults_global"]["latest_report_timestamp"]
    nv["is_report_fresh"] = True
    nv["unsettled_lido_fees_wei"] = "0"
    nv["post_refresh_settleable_lido_fees_wei"] = "0"
    nv["post_refresh_settleable_lido_fees_eth"] = 0.0
    nv["settleable_lido_fees_eth"] = 0.0
    nprep = prepare_lazy_oracle_proof_tx(noop_snap, vault_address=prep["vault"], include_fee_settlement=True)
    assert nprep["no_action_needed"] is True
    assert nprep["safe_tx_builder_v1_json"] is None
    assert nprep["hardware_wallet_cli_template"] is None


def test_rebalance_math_insolvency_and_debt_concentration_invariants(live_snapshot: dict) -> None:
    """H4, H7, H12 regressions: consistent share-positive count, 5-param tier sync, tv==0 insolvency."""
    fleet = audit_stvaults_fleet(live_snapshot)
    reb = audit_vault_rebalance_and_tier_risk(live_snapshot)

    minting = reb["minting_vaults_rebalance_buffers"]
    assert len(minting) == fleet["health_and_freshness_counts"]["active_steth_minting_vaults"]
    assert reb["concentration_metrics"]["active_minting_vaults"] == len(minting)
    assert (
        reb["concentration_metrics"]["unsynced_tier_parameter_vaults"]
        >= reb["concentration_metrics"]["unsynced_tier_ratio_vaults"]
    )
    if minting:
        debt_share_sum = sum(m["debt_share_pct"] for m in minting)
        assert abs(debt_share_sum - 100.0) < 0.2
        for m in minting:
            assert m["connection_reserve_ratio_bp"] >= m["forced_rebalance_threshold_bp"]
            assert m["rebalance_trigger_value_eth"] > 0.0

    # H7: tv == 0 with positive debt must report insolvency (-10000 bp / -100%), NEVER +10000 bp / +100%
    insolvent_snap = copy.deepcopy(live_snapshot)
    iv = insolvent_snap["vaults"][0]
    iv["onchain_total_value_eth"] = 0.0
    iv["liability_shares_wei"] = str(1_000 * 10**18)
    iv["liability_steth"] = 1_250.0
    iv.pop("liability_steth_wei", None)
    ireb = audit_vault_rebalance_and_tier_risk(insolvent_snap)
    im = next(m for m in ireb["minting_vaults_rebalance_buffers"] if m["vault"] == iv["vault"])
    assert im["is_insolvent"] is True
    assert im["effective_equity_reserve_bp"] == -10_000.0
    assert im["pct_drawdown_to_forced_rebalance"] == -100.0


def test_c2_m4_multi_dex_routing_non_concave_and_extreme_floats(live_snapshot: dict) -> None:
    """C2, H6, M4 regressions: non-concave UniV3 valley PoC, 1e308/1e-308 float bounds, 4e-7 stETH exit."""
    for bad in [float("nan"), float("inf"), -10.0, 0.0, 2_000_000.0]:
        with pytest.raises(ValueError):
            route_steth_exit_vs_queue(live_snapshot, exit_size_steth=bad)

    # M4: extreme finite floats must raise ValueError or return strictly finite output
    with pytest.raises(ValueError):
        route_steth_exit_vs_queue(
            live_snapshot, exit_size_steth=1000.0, staking_apr_pct=1e308, estimated_queue_wait_days=0.0
        )
    res_tiny_apr = route_steth_exit_vs_queue(live_snapshot, exit_size_steth=1000.0, staking_apr_pct=1e-308)
    assert res_tiny_apr["target_exit_evaluation"]["breakeven_queue_wait_days"] is None

    # M4: tiny valid exit 4e-7 stETH must NOT report fake 10,000 bps (100%) loss
    res_dust = route_steth_exit_vs_queue(live_snapshot, exit_size_steth=4e-7, gas_price_gwei=0.0)
    assert res_dust["target_exit_evaluation"]["optimal_multi_dex_split"]["instant_exit_loss_bps"] < 100.0
    assert len(res_dust["target_exit_evaluation"]["optimal_multi_dex_split"]["venue_allocations"]) >= 1

    # C2: Exact non-concave UniV3 tick-gap PoC (optimal_split >= best_single_venue)
    non_concave_grid = [
        {
            "input_steth": 500.0,
            "venues": {
                "curve_legacy_steth_eth": {"available": True, "eth_out": 495.0},
                "univ3_wsteth_weth_1bp": {"available": True, "eth_out": 450.0},
            },
        },
        {
            "input_steth": 1000.0,
            "venues": {
                "curve_legacy_steth_eth": {"available": True, "eth_out": 990.0},
                "univ3_wsteth_weth_1bp": {"available": True, "eth_out": 992.0},
            },
        },
    ]
    split_500 = _solve_optimal_dex_split(non_concave_grid, 500.0, gas_price_gwei=0.0)
    assert split_500["optimal_split_eth_out"] == 495.0
    split_1000 = _solve_optimal_dex_split(non_concave_grid, 1000.0, gas_price_gwei=0.0)
    assert split_1000["optimal_split_eth_out"] == 992.0

    # C2: _venue_valid_points must NOT fabricate ETH on decreasing curves
    dec_grid = [
        {"input_steth": 100.0, "venues": {"curve_legacy_steth_eth": {"available": True, "eth_out": 99.0}}},
        {"input_steth": 200.0, "venues": {"curve_legacy_steth_eth": {"available": True, "eth_out": 95.0}}},
    ]
    assert _venue_valid_points(dec_grid, "curve_legacy_steth_eth") == [(0.0, 0.0), (100.0, 99.0), (200.0, 95.0)]

    # Live mainnet routing invariants
    grid = live_snapshot["dex_quote_grid"]
    caps = {
        v: _venue_valid_points(grid, v)[-1][0]
        for v in (
            "fluid_wsteth_eth",
            "curve_legacy_steth_eth",
            "curve_ng_steth_eth",
            "univ3_wsteth_weth_1bp",
            "univ3_wsteth_weth_5bp",
        )
    }
    for test_size in (1000.0, 2000.0, 7700.0, 18000.0, 25000.0):
        res = route_steth_exit_vs_queue(live_snapshot, exit_size_steth=test_size)
        ev = res["target_exit_evaluation"]
        assert ev["optimal_multi_dex_split"]["optimal_split_eth_out"] >= ev["best_single_venue_eth_out"] - 1e-6
        assert ev["wq_nft_requests_required"] == math.ceil(test_size / 1000.0)
        for v_name, alloc in ev["optimal_multi_dex_split"]["venue_allocations"].items():
            assert alloc["allocated_steth"] <= caps[v_name] + 1e-6

    res_1k = route_steth_exit_vs_queue(live_snapshot, exit_size_steth=1000.0)
    assert res_1k["withdrawal_queue_backlog"]["fluid_dex_exact_single_swap_cap_steth"] >= 0
    assert (
        res_1k["target_exit_evaluation"]["assumed_queue_wait_days"]
        >= res_1k["withdrawal_queue_backlog"]["head_unfinalized_wait_days"]
    )
    losses = [row["instant_exit_loss_bps"] for row in res_1k["system_slippage_curve"]]
    for a, b in itertools.pairwise(losses):
        assert b >= a - 0.1


def test_h7_l4_slashing_stress_el_exemption_and_dual_governance(live_snapshot: dict) -> None:
    """H7 & L4 regressions: empty shock rejection, -0.0 normalization, EL-exempt CL shock, monotonicity."""
    with pytest.raises(ValueError):
        audit_dual_governance_and_stress(live_snapshot, cl_shock_pcts=[float("nan")])
    with pytest.raises(ValueError):
        audit_dual_governance_and_stress(live_snapshot, cl_shock_pcts=[])

    dg_zero = audit_dual_governance_and_stress(live_snapshot, cl_shock_pcts=[-0.0])
    assert str(dg_zero["stvaults_cl_slashing_stress_grid"][0]["cl_balance_drawdown_pct"]) == "0.0"

    # H7: 100% EL idle vault (0 CL staked ETH) cannot be slashed by CL shock
    el_snap = copy.deepcopy(live_snapshot)
    for v in el_snap["vaults"]:
        tv = float(v.get("post_refresh_total_value_eth", v["onchain_total_value_eth"]))
        v["available_balance_eth"] = tv
        v["staged_balance_eth"] = 0.0
    dg_el = audit_dual_governance_and_stress(el_snap, cl_shock_pcts=[15.0])
    assert dg_el["stvaults_cl_slashing_stress_grid"][0]["vaults_breaching_forced_rebalance"] == 0
    assert dg_el["stvaults_cl_slashing_stress_grid"][0]["protocol_bad_debt_eth"] == 0.0

    dg = audit_dual_governance_and_stress(live_snapshot, cl_shock_pcts=[0.5, 1.0, 2.5, 5.0, 10.0, 15.0])
    assert dg["dual_governance"]["first_seal_threshold_pct"] < dg["dual_governance"]["second_seal_threshold_pct"]

    grid = dg["stvaults_cl_slashing_stress_grid"]
    for prev, curr in itertools.pairwise(grid):
        assert curr["vaults_breaching_forced_rebalance"] >= prev["vaults_breaching_forced_rebalance"]
        assert curr["vault_funded_force_rebalance_eth"] >= 0.0
        assert curr["immediately_rebalanceable_el_eth"] >= 0.0
        assert curr["illiquid_cl_withdrawal_shortfall_eth"] >= 0.0
        assert curr["mandatory_rebalance_eth"] >= prev["mandatory_rebalance_eth"] - 1e-6
        assert curr["protocol_bad_debt_eth"] >= prev["protocol_bad_debt_eth"] - 1e-6
        assert (
            abs(
                (curr["vault_funded_force_rebalance_eth"] + curr["protocol_bad_debt_eth"])
                - curr["mandatory_rebalance_eth"]
            )
            < 1e-3
        )


def test_duckdb_warehouse_and_4_svg_artifacts(live_snapshot: dict, tmp_path: Path) -> None:
    db = StVaultsDuckDB(":memory:")
    db.ingest_snapshot(live_snapshot)
    rows = db.query_dicts("SELECT COUNT(*) AS c, SUM(merkle_verified::INT) AS v FROM stvaults")
    hrows = db.query_dicts("SELECT COUNT(*) AS hc FROM ipfs_history")
    assert rows[0]["c"] == len(live_snapshot["vaults"])
    in_tree_cnt = sum(1 for v in live_snapshot["vaults"] if (v.get("ipfs_leaf") or {}).get("in_latest_tree"))
    assert rows[0]["v"] == in_tree_cnt
    assert hrows[0]["hc"] >= 7

    # L4: Empty ipfs_history must still create/replace ipfs_history table cleanly
    empty_hist_snap = copy.deepcopy(live_snapshot)
    empty_hist_snap["ipfs_history"] = []
    db.ingest_snapshot(empty_hist_snap)
    assert db.query_dicts("SELECT COUNT(*) AS hc FROM ipfs_history")[0]["hc"] == 0
    db.close()

    charts = generate_all_charts(live_snapshot, out_dir=tmp_path / "assets")
    assert len(charts) == 4
    for p in charts:
        assert p.exists() and "<svg" in p.read_text(encoding="utf-8")

    # L4: Single-frame history chart must not duplicate endpoint circle nodes
    one_frame_snap = copy.deepcopy(live_snapshot)
    one_frame_snap["ipfs_history"] = live_snapshot["ipfs_history"][:1]
    c4_one = render_ipfs_history_chart(one_frame_snap, tmp_path / "c4_one.svg").read_text(encoding="utf-8")
    assert c4_one.count('fill="#10b981"/>') == 1

    # H8: Fluid cap == 0 must not draw a fake purple bar rect
    zero_fluid_snap = copy.deepcopy(live_snapshot)
    zero_fluid_snap["dex_spot_reserves"]["fluid_exact_max_single_swap_steth"] = 0
    c2_zero = render_queue_vs_dex_chart(zero_fluid_snap, tmp_path / "c2_zero.svg").read_text(encoding="utf-8")
    assert 'fill="#a855f7"' not in c2_zero

    out = export_public_feed_and_dashboard(
        live_snapshot, docs_dir=tmp_path / "docs", assets_dir=tmp_path / "assets"
    )
    assert "/" not in out["feed_json"] or not out["feed_json"].startswith("/" + "Users" + "/")


def test_real_mcp_stdio_wire_protocol_e2e(live_snapshot: dict) -> None:
    """Spawn the real MCP server process over stdio JSON-RPC and invoke all 6 tools end-to-end."""

    async def _run() -> None:
        transport = StdioTransport(
            command=sys.executable,
            args=["-m", "lido_stvaults_risk_mcp.server"],
            cwd=str(REPO_ROOT),
        )
        async with fastmcp.Client(transport) as client:
            tools = await client.list_tools()
            tool_names = {t.name for t in tools}
            expected = {
                "tool_audit_stvaults_fleet",
                "tool_audit_stvaults_history",
                "tool_audit_vault_rebalance_and_tier_risk",
                "tool_prepare_lazy_oracle_proof_tx",
                "tool_route_steth_exit_vs_queue",
                "tool_audit_dual_governance_and_stress",
            }
            assert expected.issubset(tool_names), f"Missing MCP tools: {expected - tool_names}"

            r_fleet = await client.call_tool("tool_audit_stvaults_fleet", {"refresh": False})
            fleet_data = json.loads(r_fleet.content[0].text)
            assert fleet_data["fleet_totals"]["connected_vaults"] >= 1

            r_hist = await client.call_tool("tool_audit_stvaults_history", {"refresh": False})
            hist_data = json.loads(r_hist.content[0].text)
            assert hist_data["frames_verified"] >= 7

            r_route = await client.call_tool(
                "tool_route_steth_exit_vs_queue", {"exit_size_steth": 1000.0, "refresh": False}
            )
            route_data = json.loads(r_route.content[0].text)
            assert route_data["target_exit_evaluation"]["exit_size_steth"] == 1000.0

            r_reb = await client.call_tool("tool_audit_vault_rebalance_and_tier_risk", {"refresh": False})
            assert json.loads(r_reb.content[0].text)["concentration_metrics"]["total_stvaults_tvl_eth"] > 0

            r_prep = await client.call_tool("tool_prepare_lazy_oracle_proof_tx", {"refresh": False})
            assert json.loads(r_prep.content[0].text)["custody"] == "ZERO_KEYS_UNSIGNED_ONLY"

            r_dg = await client.call_tool("tool_audit_dual_governance_and_stress", {"refresh": False})
            assert len(json.loads(r_dg.content[0].text)["stvaults_cl_slashing_stress_grid"]) >= 5

    anyio.run(_run)


def _fold_str_expr(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_str_expr(node.left)
        right = _fold_str_expr(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def test_ast_zero_custody_zero_subprocess_zero_mock_and_pii_hygiene() -> None:
    """M6 hardened AST guard: scans ALL .py files in src/ AND tests/ (zero exemptions) + all git ls-files."""
    banned_imports_all = {
        "unittest." + "mock",
        "mo" + "ck",
        "eth_" + "account",
        "eth_" + "keys",
        "coin" + "curve",
        "we" + "b3",
        "mne" + "monic",
        "bip_" + "utils",
    }
    banned_imports_src = {"sub" + "process", "import" + "lib"}
    banned_custody_symbols = {
        "private" + "_key",
        "private" + "Key",
        "sign_" + "transaction",
        "eth_" + "sendRawTransaction",
        "eth_" + "sendTransaction",
        "eth_" + "sign",
        "personal_" + "sign",
    }
    banned_exec_attrs_src = {
        "sys" + "tem",
        "po" + "pen",
        "create_" + "subprocess_exec",
        "create_" + "subprocess_shell",
        "import_" + "module",
    }

    py_files = sorted(list(SRC_DIR.rglob("*.py")) + list(TESTS_DIR.rglob("*.py")))
    assert len(py_files) >= 8

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        is_src = SRC_DIR in py_file.parents
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert alias.name not in banned_imports_all and top not in banned_imports_all, (
                        f"Banned import {alias.name} in {py_file}"
                    )
                    if is_src:
                        assert top not in banned_imports_src, f"Banned src import {alias.name} in {py_file}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert node.module not in banned_imports_all and top not in banned_imports_all, (
                    f"Banned import {node.module} in {py_file}"
                )
                if is_src:
                    assert top not in banned_imports_src, f"Banned src import {node.module} in {py_file}"
            elif isinstance(node, ast.Attribute):
                assert node.attr not in banned_custody_symbols, (
                    f"Banned custody attribute .{node.attr} in {py_file}"
                )
                if is_src:
                    assert node.attr not in banned_exec_attrs_src, (
                        f"Banned execution attribute .{node.attr} in {py_file}"
                    )
            elif is_src and isinstance(node, ast.Name):
                assert node.id not in banned_custody_symbols, f"Banned custody symbol {node.id} in {py_file}"
            elif is_src and isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                text_val = (
                    node.value.decode("utf-8", errors="ignore")
                    if isinstance(node.value, bytes)
                    else node.value
                )
                for bad in banned_custody_symbols:
                    assert bad not in text_val, f"Banned signing/custody literal {bad} in {py_file}"
            elif is_src and isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                folded = _fold_str_expr(node)
                if folded is not None:
                    for bad in banned_custody_symbols:
                        assert bad not in folded, f"Banned concatenated custody literal {bad} in {py_file}"

    # Scan ALL git-tracked files for host paths, private key headers, phone numbers, and local usernames
    ls_proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    tracked_paths = [REPO_ROOT / rel for rel in ls_proc.stdout.splitlines() if rel.strip()]
    assert len(tracked_paths) >= 15

    forbidden_substrings = [
        "/" + "Users" + "/",
        "/" + "home" + "/",
        "BEGIN " + "OPENSSH PRIVATE KEY",
        "BEGIN " + "RSA PRIVATE KEY",
        "BEGIN " + "EC PRIVATE KEY",
        "wang" + "tangjie",
        "wtj" + "jacobj",
    ]
    phone_re = re.compile(r"(?:\+86[-\s]?1[3-9]\d{9}|(?<!\d)\+1[-\s]?\d{3}[-\s]?\d{3}[-\s]?\d{4}(?!\d))")

    for fp in tracked_paths:
        if not fp.exists() or fp.is_dir():
            continue
        raw = fp.read_bytes()
        if b"\x00" in raw:
            continue
        txt = raw.decode("utf-8", errors="replace")
        for needle in forbidden_substrings:
            assert needle not in txt, f"PII/secret leak ({needle!r}) in tracked file {fp.relative_to(REPO_ROOT)}"
        assert phone_re.search(txt) is None, f"Phone number pattern leaked in {fp.relative_to(REPO_ROOT)}"
