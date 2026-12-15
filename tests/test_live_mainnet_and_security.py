"""Zero-mock live Ethereum Mainnet, 14d IPFS Merkle history, MCP stdio wire E2E & AST security tests."""

from __future__ import annotations

import ast
import itertools
import json
import sys
from pathlib import Path

import anyio
import fastmcp
import pytest
from fastmcp.client.transports import StdioTransport

from lido_stvaults_risk_mcp.analytics import (
    _venue_valid_points,
    audit_dual_governance_and_stress,
    audit_stvaults_fleet,
    audit_stvaults_history,
    audit_vault_rebalance_and_tier_risk,
    prepare_lazy_oracle_proof_tx,
    route_steth_exit_vs_queue,
)
from lido_stvaults_risk_mcp.charts import generate_all_charts
from lido_stvaults_risk_mcp.collector import (
    DEFAULT_SNAPSHOT_PATH,
    collect_live_snapshot,
    load_snapshot,
    validate_https_url,
)
from lido_stvaults_risk_mcp.feed import export_public_feed_and_dashboard
from lido_stvaults_risk_mcp.merkle import (
    compute_oz_leaf_hash,
    encode_settle_lido_fees_calldata,
    keccak256,
    parse_bytes32,
    validate_ipfs_cid,
    verify_ipfs_cid_bytes,
    verify_oz_merkle_proof,
)
from lido_stvaults_risk_mcp.storage import StVaultsDuckDB

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src" / "lido_stvaults_risk_mcp"
TESTS_DIR = REPO_ROOT / "tests"


@pytest.fixture(scope="module")
def live_snapshot() -> dict:
    """Load verified v0.2.0 Mainnet snapshot if present, or collect fresh from Ethereum Mainnet + IPFS."""
    if DEFAULT_SNAPSHOT_PATH.exists():
        snap = load_snapshot(DEFAULT_SNAPSHOT_PATH)
        if snap.get("schema_version") == "0.2.0":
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
    # Multi-block Keccak-256 rate boundary checks verified against Foundry `cast keccak`
    assert keccak256(b"a" * 135).hex() == "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446"
    assert keccak256(b"a" * 136).hex() == "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"
    assert keccak256(b"a" * 137).hex() == "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39"
    assert keccak256(b"\xa3" * 200).hex() == "3a57666b048777f2c953dc4456f45a2588e1cb6f2da760122d530ac2ce607d4a"


def test_https_ssrf_and_ipfs_cid_guards() -> None:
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
        "https://127.0.0.1/rpc",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/rpc",
    ]:
        with pytest.raises(ValueError):
            validate_https_url(bad_url)
    validate_https_url("https://ethereum-rpc.publicnode.com")

    with pytest.raises(ValueError):
        parse_bytes32("0x1234")
    with pytest.raises(ValueError):
        parse_bytes32("0x" + "aa" * 31 + " aa")


def test_live_mainnet_stvaults_obligations_and_ipfs_merkle_proofs(live_snapshot: dict) -> None:
    assert live_snapshot["schema_version"] == "0.2.0"
    assert live_snapshot["chain_id"] == 1
    assert live_snapshot["block_number"] > 26_000_000
    assert live_snapshot.get("block_tag", "").startswith("0x")
    assert live_snapshot["eth_usd_chainlink"] > 100.0

    g = live_snapshot["stvaults_global"]
    vaults = live_snapshot["vaults"]
    assert g["vaults_count"] >= 1
    assert len(vaults) == g["vaults_count"]
    assert g["merkle_leaves_verified"] == g["vaults_count"]

    tree_root = g["lazy_oracle_tree_root"]
    for v in vaults:
        assert "beacon_chain_deposits_paused" in v
        assert "available_balance_eth" in v
        assert "post_refresh_settleable_lido_fees_eth" in v
        assert v["post_refresh_settleable_lido_fees_eth"] <= v["available_balance_eth"] + 1e-6

        lf = v["ipfs_leaf"]
        assert lf["in_latest_tree"] is True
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
    for prev_f, curr_f in itertools.pairwise(frames):
        assert prev_f.get("cid_sha256_verified") is True
        assert curr_f.get("cid_sha256_verified") is True
        assert curr_f["timestamp"] > prev_f["timestamp"]
        assert curr_f["prev_cid"] == prev_f["cid"]
        assert curr_f["total_cumulative_lido_fees_eth"] >= prev_f["total_cumulative_lido_fees_eth"] - 1e-6


def test_cidv0_unixfs_sha256_tamper_rejection() -> None:
    with pytest.raises(ValueError):
        verify_ipfs_cid_bytes("bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi", b"{}")
    assert verify_ipfs_cid_bytes("QmRGRw1bAgEn2phgHieGLbnVy3exauMYrKdoauP8LNXH6f", b"tampered") is False


def test_unsigned_update_and_fee_settlement_safe_batch(live_snapshot: dict) -> None:
    prep = prepare_lazy_oracle_proof_tx(live_snapshot, include_fee_settlement=True)
    assert prep["custody"] == "ZERO_KEYS_UNSIGNED_ONLY"
    assert prep["unsigned_calldata"].startswith("0x4c11a509")
    assert prep["mainnet_eth_call_simulation_passed"] is True
    txs = prep["safe_tx_builder_v1_json"]["transactions"]
    assert txs[0]["value"] == "0"
    if prep["post_refresh_settleable_lido_fees_eth"] > 0:
        assert prep["includes_permissionless_fee_settlement_tx"] is True
        assert len(txs) == 2
        assert txs[1]["data"].startswith("0xd779f380")
        assert txs[1]["value"] == "0"

    # Fresh vault mode must omit reverting updateVaultData Tx #1 and keep 1-tx settleLidoFees when fees > 0
    fresh_vaults = [v for v in live_snapshot["vaults"] if v["is_report_fresh"]]
    if fresh_vaults:
        fv = fresh_vaults[0]
        fprep = prepare_lazy_oracle_proof_tx(live_snapshot, vault_address=fv["vault"])
        assert fprep["includes_proof_refresh_tx"] is False
        assert fprep["unsigned_calldata"] is None
        assert fprep["mainnet_eth_call_simulation_passed"] is True
        for tx in fprep["safe_tx_builder_v1_json"]["transactions"]:
            assert not tx["data"].startswith("0x4c11a509")


def test_rebalance_math_and_debt_concentration_invariants(live_snapshot: dict) -> None:
    fleet = audit_stvaults_fleet(live_snapshot)
    reb = audit_vault_rebalance_and_tier_risk(live_snapshot)

    minting = reb["minting_vaults_rebalance_buffers"]
    assert len(minting) == fleet["health_and_freshness_counts"]["active_steth_minting_vaults"]
    if minting:
        debt_share_sum = sum(m["debt_share_pct"] for m in minting)
        assert abs(debt_share_sum - 100.0) < 0.1
        for m in minting:
            assert m["connection_reserve_ratio_bp"] >= m["forced_rebalance_threshold_bp"]
            assert m["rebalance_trigger_value_eth"] > m["liability_steth"]


def test_multi_dex_routing_fluid_exact_cap_and_nan_rejection(live_snapshot: dict) -> None:
    for bad in [float("nan"), float("inf"), -10.0, 0.0, 30_000.0]:
        with pytest.raises(ValueError):
            route_steth_exit_vs_queue(live_snapshot, exit_size_steth=bad)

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
        for v_name, alloc in ev["optimal_multi_dex_split"]["venue_allocations"].items():
            assert alloc["allocated_steth"] <= caps[v_name] + 1e-6, (
                f"Over-allocated {v_name} past verified ceiling {caps[v_name]} at {test_size}"
            )

    res_1k = route_steth_exit_vs_queue(live_snapshot, exit_size_steth=1000.0)
    assert res_1k["withdrawal_queue_backlog"]["fluid_dex_exact_single_swap_cap_steth"] >= 0
    losses = [row["instant_exit_loss_bps"] for row in res_1k["system_slippage_curve"]]
    for a, b in itertools.pairwise(losses):
        assert b >= a - 0.05


def test_slashing_stress_monotonicity_and_dual_governance(live_snapshot: dict) -> None:
    with pytest.raises(ValueError):
        audit_dual_governance_and_stress(live_snapshot, cl_shock_pcts=[float("nan")])

    dg = audit_dual_governance_and_stress(live_snapshot, cl_shock_pcts=[0.5, 1.0, 2.5, 5.0, 10.0, 15.0])
    assert dg["dual_governance"]["first_seal_threshold_pct"] < dg["dual_governance"]["second_seal_threshold_pct"]

    grid = dg["stvaults_cl_slashing_stress_grid"]
    for prev, curr in itertools.pairwise(grid):
        assert curr["vaults_breaching_forced_rebalance"] >= prev["vaults_breaching_forced_rebalance"]
        assert curr["vault_funded_force_rebalance_eth"] >= 0.0
        assert curr["mandatory_rebalance_eth"] >= prev["mandatory_rebalance_eth"] - 1e-6
        assert curr["protocol_bad_debt_eth"] >= prev["protocol_bad_debt_eth"] - 1e-6
        assert abs(
            (curr["vault_funded_force_rebalance_eth"] + curr["protocol_bad_debt_eth"])
            - curr["mandatory_rebalance_eth"]
        ) < 1e-3


def test_duckdb_warehouse_and_4_svg_artifacts(live_snapshot: dict, tmp_path: Path) -> None:
    db = StVaultsDuckDB(":memory:")
    db.ingest_snapshot(live_snapshot)
    rows = db.query_dicts("SELECT COUNT(*) AS c, SUM(merkle_verified::INT) AS v FROM stvaults")
    hrows = db.query_dicts("SELECT COUNT(*) AS hc FROM ipfs_history")
    db.close()
    assert rows[0]["c"] == len(live_snapshot["vaults"])
    assert rows[0]["v"] == len(live_snapshot["vaults"])
    assert hrows[0]["hc"] >= 7

    charts = generate_all_charts(live_snapshot, out_dir=tmp_path / "assets")
    assert len(charts) == 4
    for p in charts:
        assert p.exists() and "<svg" in p.read_text(encoding="utf-8")

    out = export_public_feed_and_dashboard(
        live_snapshot, docs_dir=tmp_path / "docs", assets_dir=tmp_path / "assets"
    )
    assert "/" not in out["feed_json"] or not out["feed_json"].startswith("/Users/")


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


def test_ast_zero_custody_zero_subprocess_zero_mock_and_pii_hygiene() -> None:
    """Enforce zero private-key APIs, zero shell subprocesses in src/, zero mocks, and zero local path leaks."""
    banned_imports_all = {"unittest.mock", "mock"}
    banned_imports_src = {"subprocess", "eth_account", "mnemonic", "bip_utils"}
    banned_identifiers_src = {
        "private_key",
        "privateKey",
        "eth_sendRawTransaction",
        "eth_sendTransaction",
        "eth_sign",
        "personal_sign",
        "sign_transaction",
    }

    for py_file in list(SRC_DIR.rglob("*.py")) + list(TESTS_DIR.rglob("*.py")):
        if py_file.name == "test_live_mainnet_and_security.py":
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        is_src = SRC_DIR in py_file.parents
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in banned_imports_all, f"Banned mock import in {py_file}"
                    if is_src:
                        assert alias.name.split(".")[0] not in banned_imports_src, (
                            f"Banned import {alias.name} in {py_file}"
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module not in banned_imports_all, f"Banned mock import in {py_file}"
                if is_src:
                    assert node.module.split(".")[0] not in banned_imports_src, (
                        f"Banned import {node.module} in {py_file}"
                    )
            elif is_src and isinstance(node, ast.Name):
                assert node.id not in banned_identifiers_src, f"Banned custody symbol {node.id} in {py_file}"
            elif is_src and isinstance(node, ast.Constant) and isinstance(node.value, str):
                for bad in banned_identifiers_src:
                    assert bad not in node.value, f"Banned signing RPC method {bad} in {py_file}"

    user_home_prefix = "/" + "Users" + "/"
    tracked_files = [
        REPO_ROOT / rel
        for rel in (
            "README.md",
            "LICENSE",
            "SECURITY.md",
            "pyproject.toml",
            "scripts/refresh_public_feed.sh",
            "docs/feed.json",
            "docs/index.html",
            "data/live_snapshot.json",
            "data/ipfs_history_cache.json",
        )
    ] + list((REPO_ROOT / "assets").glob("*.svg"))
    for fp in tracked_files:
        if fp.exists():
            txt = fp.read_text(encoding="utf-8")
            assert user_home_prefix not in txt, f"Local host path leaked in {fp.name}"
