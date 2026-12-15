"""Zero-mock live Ethereum Mainnet, IPFS Merkle proof, quantitative math, and AST zero-custody tests."""

from __future__ import annotations

import ast
import itertools
from pathlib import Path

import pytest

from lido_stvaults_risk_mcp.analytics import (
    _venue_valid_points,
    audit_dual_governance_and_stress,
    audit_stvaults_fleet,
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
    keccak256,
    parse_bytes32,
    validate_ipfs_cid,
    verify_oz_merkle_proof,
)
from lido_stvaults_risk_mcp.storage import StVaultsDuckDB

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src" / "lido_stvaults_risk_mcp"
TESTS_DIR = REPO_ROOT / "tests"


@pytest.fixture(scope="module")
def live_snapshot() -> dict:
    """Load verified Mainnet snapshot if present, or collect fresh from Ethereum Mainnet + IPFS (zero mocks)."""
    if DEFAULT_SNAPSHOT_PATH.exists():
        return load_snapshot(DEFAULT_SNAPSHOT_PATH)
    return collect_live_snapshot(DEFAULT_SNAPSHOT_PATH)


def test_keccak256_multi_block_official_vectors() -> None:
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert (
        keccak256(b"updateVaultData(address,uint256,uint256,uint256,uint256,uint256,bytes32[])")[:4].hex()
        == "4c11a509"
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


def test_live_mainnet_stvaults_and_ipfs_merkle_proofs(live_snapshot: dict) -> None:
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


def test_unsigned_update_vault_data_live_eth_call(live_snapshot: dict) -> None:
    prep = prepare_lazy_oracle_proof_tx(live_snapshot)
    assert prep["custody"] == "ZERO_KEYS_UNSIGNED_ONLY"
    assert prep["unsigned_calldata"].startswith("0x4c11a509")
    assert prep["mainnet_eth_call_simulation_passed"] is True
    assert prep["safe_tx_builder_v1_json"]["transactions"][0]["value"] == "0"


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


def test_multi_dex_routing_caps_and_nan_rejection(live_snapshot: dict) -> None:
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
    for test_size in (1000.0, 7700.0, 18000.0, 24000.0, 25000.0):
        res = route_steth_exit_vs_queue(live_snapshot, exit_size_steth=test_size)
        ev = res["target_exit_evaluation"]
        assert ev["optimal_multi_dex_split"]["optimal_split_eth_out"] >= ev["best_single_venue_eth_out"] - 1e-6
        for v_name, alloc in ev["optimal_multi_dex_split"]["venue_allocations"].items():
            assert alloc["allocated_steth"] <= caps[v_name] + 1e-6, (
                f"Over-allocated {v_name} past verified ceiling {caps[v_name]} at {test_size}"
            )

    res_1k = route_steth_exit_vs_queue(live_snapshot, exit_size_steth=1000.0)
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


def test_duckdb_warehouse_and_artifacts(live_snapshot: dict, tmp_path: Path) -> None:
    db = StVaultsDuckDB(":memory:")
    db.ingest_snapshot(live_snapshot)
    rows = db.query_dicts("SELECT COUNT(*) AS c, SUM(merkle_verified::INT) AS v FROM stvaults")
    db.close()
    assert rows[0]["c"] == len(live_snapshot["vaults"])
    assert rows[0]["v"] == len(live_snapshot["vaults"])

    charts = generate_all_charts(live_snapshot, out_dir=tmp_path / "assets")
    assert len(charts) == 3
    for p in charts:
        assert p.exists() and "<svg" in p.read_text(encoding="utf-8")

    out = export_public_feed_and_dashboard(
        live_snapshot, docs_dir=tmp_path / "docs", assets_dir=tmp_path / "assets"
    )
    assert "/" not in out["feed_json"] or not out["feed_json"].startswith("/Users/")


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

    # Scan tracked text files for accidental local workstation path leaks
    user_home_prefix = "/" + "Users" + "/"
    for rel in ["README.md", "LICENSE", "SECURITY.md", "pyproject.toml", "docs/feed.json", "docs/index.html"]:
        fp = REPO_ROOT / rel
        if fp.exists():
            txt = fp.read_text(encoding="utf-8")
            assert user_home_prefix not in txt, f"Local host path leaked in {rel}"
