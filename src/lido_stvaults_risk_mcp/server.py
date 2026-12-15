"""FastMCP server & CLI for Lido V3 stVaults, 14d LazyOracle Merkle Verification & stETH Exit-Risk Auditing."""

from __future__ import annotations

import argparse
import json
import time
from typing import Any

from fastmcp import FastMCP

from .analytics import (
    audit_dual_governance_and_stress,
    audit_stvaults_fleet,
    audit_stvaults_history,
    audit_vault_rebalance_and_tier_risk,
    prepare_lazy_oracle_proof_tx,
    route_steth_exit_vs_queue,
)
from .charts import generate_all_charts
from .collector import DEFAULT_SNAPSHOT_PATH, REPO_ROOT, collect_live_snapshot, load_snapshot
from .feed import export_public_feed_and_dashboard
from .storage import StVaultsDuckDB

mcp = FastMCP(
    "lido-stvaults-risk-mcp",
    instructions=(
        "100% read-only, non-custodial risk auditor for Lido V3 stVaults (VaultHub, OperatorGrid, "
        "14-day LazyOracle IPFS Merkle proof chains, fee obligations & beacon deposit pauses), stETH "
        "WithdrawalQueue vs multi-DEX exit routing, and Dual Governance risk. Never handles private keys."
    ),
)


def _get_snapshot(refresh: bool = False) -> dict[str, Any]:
    if refresh:
        return collect_live_snapshot(DEFAULT_SNAPSHOT_PATH)
    return load_snapshot(DEFAULT_SNAPSHOT_PATH)


@mcp.tool()
def tool_audit_stvaults_fleet(refresh: bool = False) -> dict[str, Any]:
    """Audit all Mainnet Lido V3 stVaults, obligations, beacon deposit pauses & LazyOracle IPFS staleness."""
    return audit_stvaults_fleet(_get_snapshot(refresh))


@mcp.tool()
def tool_audit_stvaults_history(refresh: bool = False) -> dict[str, Any]:
    """Verify and analyze the 14-day LazyOracle prevTreeCID IPFS Merkle history chain (TVL & fee velocity)."""
    return audit_stvaults_history(_get_snapshot(refresh))


@mcp.tool()
def tool_audit_vault_rebalance_and_tier_risk(refresh: bool = False) -> dict[str, Any]:
    """Compute Forced-Rebalance drawdown buffers, debt HHI concentration, and OperatorGrid tier sync."""
    return audit_vault_rebalance_and_tier_risk(_get_snapshot(refresh))


@mcp.tool()
def tool_prepare_lazy_oracle_proof_tx(
    vault_address: str | None = None,
    include_fee_settlement: bool = True,
    refresh: bool = False,
) -> dict[str, Any]:
    """Verify IPFS Merkle proof and prepare unsigned LazyOracle.updateVaultData (+ settleLidoFees) Safe batch."""
    return prepare_lazy_oracle_proof_tx(
        _get_snapshot(refresh),
        vault_address=vault_address,
        include_fee_settlement=include_fee_settlement,
    )


@mcp.tool()
def tool_route_steth_exit_vs_queue(
    exit_size_steth: float = 1000.0,
    estimated_queue_wait_days: float | None = None,
    staking_apr_pct: float | None = None,
    gas_price_gwei: float | None = None,
    refresh: bool = False,
) -> dict[str, Any]:
    """Compare Lido WithdrawalQueue 1:1 redemption backlog against optimal multi-DEX instant exit routing."""
    return route_steth_exit_vs_queue(
        _get_snapshot(refresh),
        exit_size_steth=exit_size_steth,
        estimated_queue_wait_days=estimated_queue_wait_days,
        staking_apr_pct=staking_apr_pct,
        gas_price_gwei=gas_price_gwei,
    )


@mcp.tool()
def tool_audit_dual_governance_and_stress(
    cl_shock_pcts: list[float] | None = None,
    refresh: bool = False,
) -> dict[str, Any]:
    """Audit Dual Governance rage-quit thresholds and run deterministic stVaults CL slashing stress tests."""
    return audit_dual_governance_and_stress(_get_snapshot(refresh), cl_shock_pcts=cl_shock_pcts)


def run_full_audit(
    refresh: bool = False,
    make_charts: bool = True,
    make_feed: bool = True,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    snap = _get_snapshot(refresh=refresh)

    db = StVaultsDuckDB(":memory:")
    db.ingest_snapshot(snap)
    t_db = time.perf_counter()
    tier_summary = db.query_dicts(
        "SELECT is_report_fresh, COUNT(*) AS vault_count, "
        "ROUND(SUM(onchain_total_value_eth), 3) AS total_eth, "
        "ROUND(SUM(liability_steth), 3) AS minted_steth "
        "FROM stvaults GROUP BY is_report_fresh ORDER BY total_eth DESC"
    )
    duckdb_ms = round((time.perf_counter() - t_db) * 1000.0, 2)
    db.close()

    report: dict[str, Any] = {
        "stvaults_fleet": audit_stvaults_fleet(snap),
        "stvaults_history_14d": audit_stvaults_history(snap),
        "rebalance_and_tiers": audit_vault_rebalance_and_tier_risk(snap),
        "sample_unsigned_proof_tx": prepare_lazy_oracle_proof_tx(snap),
        "exit_routing_1000_steth": route_steth_exit_vs_queue(snap, exit_size_steth=1000.0),
        "dual_governance_and_stress": audit_dual_governance_and_stress(snap),
        "duckdb_freshness_breakdown": tier_summary,
        "duckdb_query_ms": duckdb_ms,
        "total_runtime_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    if make_charts:
        chart_paths = generate_all_charts(snap)
        report["generated_charts"] = [
            str(p.relative_to(REPO_ROOT)) if p.is_relative_to(REPO_ROOT) else p.name
            for p in chart_paths
        ]
    if make_feed:
        report["published_artifacts"] = export_public_feed_and_dashboard(snap)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Lido V3 stVaults, 14d LazyOracle Merkle Verifier & stETH Exit-Risk MCP (v0.3.0)"
    )
    parser.add_argument("--demo", action="store_true", help="Run full audit from cached/live snapshot")
    parser.add_argument("--refresh", action="store_true", help="Fetch fresh live Ethereum Mainnet + IPFS snapshot")
    parser.add_argument("--charts", action="store_true", help="Regenerate 4 SVG evidence charts")
    parser.add_argument("--feed", action="store_true", help="Export docs/feed.json and docs/index.html")
    parser.add_argument(
        "--prepare-proof",
        metavar="VAULT_ADDR",
        help="Output unsigned LazyOracle.updateVaultData (+ settleLidoFees) Safe JSON for a specific stVault",
    )
    args = parser.parse_args()

    if args.prepare_proof is not None:
        snap = _get_snapshot(refresh=args.refresh)
        print(json.dumps(prepare_lazy_oracle_proof_tx(snap, args.prepare_proof), indent=2))
    elif args.demo or args.refresh or args.charts or args.feed:
        rep = run_full_audit(
            refresh=args.refresh,
            make_charts=args.charts or args.demo or args.refresh,
            make_feed=args.feed or args.demo or args.refresh,
        )
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        mcp.run()


if __name__ == "__main__":
    main()
