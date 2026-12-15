"""Deterministic quantitative risk analytics for Lido V3 stVaults, Exit Routing, History & Dual Governance."""

from __future__ import annotations

import itertools
import math
from typing import Any

from .merkle import (
    LAZY_ORACLE_ADDRESS,
    VAULT_HUB_ADDRESS,
    build_safe_tx_builder_json,
    encode_settle_lido_fees_calldata,
    encode_update_vault_data_calldata,
)

DEX_VENUES = (
    "fluid_wsteth_eth",
    "curve_legacy_steth_eth",
    "curve_ng_steth_eth",
    "univ3_wsteth_weth_1bp",
    "univ3_wsteth_weth_5bp",
)


def audit_stvaults_fleet(snap: dict[str, Any]) -> dict[str, Any]:
    """Audit all Lido V3 stVaults on Mainnet + obligations, deposit pauses & LazyOracle IPFS drift."""
    vaults = snap["vaults"]
    g = snap["stvaults_global"]
    eth_usd = snap["eth_usd_chainlink"]

    total_onchain_eth = sum(v["onchain_total_value_eth"] for v in vaults)
    total_ipfs_eth = sum(v["ipfs_leaf"]["ipfs_total_value_eth"] for v in vaults)
    total_minted_steth = sum(v["liability_steth"] for v in vaults)
    total_locked_eth = sum(v["locked_eth"] for v in vaults)
    total_quarantine_eth = sum(v["quarantine_eth"] for v in vaults)
    total_avail_eth = sum(v.get("available_balance_eth", 0.0) for v in vaults)
    total_redemption_sh = sum(v.get("redemption_shares", 0.0) for v in vaults)
    total_settleable_fees_eth = sum(v["settleable_lido_fees_eth"] for v in vaults)
    total_post_refresh_unsettled_eth = sum(v.get("post_refresh_unsettled_lido_fees_eth", 0.0) for v in vaults)
    total_post_refresh_settleable_eth = sum(
        v.get("post_refresh_settleable_lido_fees_eth", 0.0) for v in vaults
    )
    total_ipfs_cum_fees_eth = sum(v["ipfs_leaf"]["ipfs_cumulative_lido_fees_eth"] for v in vaults)

    stale_vaults = [v for v in vaults if not v["is_report_fresh"]]
    minting_vaults = [v for v in vaults if v["liability_steth"] > 0]
    quarantined_vaults = [v for v in vaults if v["quarantine_eth"] > 0]
    unhealthy_vaults = [v for v in vaults if not v["is_healthy"]]
    jailed_vaults = [v for v in vaults if v["is_in_jail"]]
    paused_vaults = [v for v in vaults if v.get("beacon_chain_deposits_paused")]
    fee_blocked_vaults = [
        v
        for v in vaults
        if v.get("obligations_fees_to_settle_eth", 0.0) >= 1.0
        or v.get("post_refresh_unsettled_lido_fees_eth", 0.0) >= 1.0
    ]

    stale_table = []
    for v in sorted(stale_vaults, key=lambda x: (x["liability_steth"], x["onchain_total_value_eth"]), reverse=True):
        ipfs_tv = v["ipfs_leaf"]["ipfs_total_value_eth"]
        live_tv = v["onchain_total_value_eth"]
        cl_plus_quar_drift_eth = round(ipfs_tv - live_tv, 6)
        stale_table.append(
            {
                "vault": v["vault"],
                "staleness_days": round(v["staleness_seconds"] / 86400.0, 2),
                "liability_steth": v["liability_steth"],
                "onchain_live_total_value_eth": live_tv,
                "ipfs_verified_value_eth": ipfs_tv,
                "unapplied_cl_plus_quarantine_delta_eth": cl_plus_quar_drift_eth,
                "available_balance_eth": v.get("available_balance_eth", 0.0),
                "beacon_chain_deposits_paused": v.get("beacon_chain_deposits_paused", False),
                "owner_deposit_pause_intent": v.get("owner_deposit_pause_intent", False),
                "obligations_fees_to_settle_eth": v.get("obligations_fees_to_settle_eth", 0.0),
                "post_refresh_unsettled_lido_fees_eth": v.get("post_refresh_unsettled_lido_fees_eth", 0.0),
                "post_refresh_settleable_lido_fees_eth": v.get("post_refresh_settleable_lido_fees_eth", 0.0),
                "merkle_verified": v["ipfs_leaf"]["merkle_verified"],
                "eth_call_update_sim_ok": v["ipfs_leaf"]["update_vault_data_eth_call_ok"],
            }
        )

    return {
        "layer": "OBSERVED_ONCHAIN_PLUS_IPFS_MERKLE_VERIFIED",
        "block_number": snap["block_number"],
        "eth_usd_chainlink": eth_usd,
        "lazy_oracle": {
            "contract": g["lazy_oracle"],
            "report_cid": g["lazy_oracle_report_cid"],
            "prev_cid": g["lazy_oracle_prev_cid"],
            "tree_root": g["lazy_oracle_tree_root"],
            "ref_slot": g["lazy_oracle_ref_slot"],
            "report_timestamp": g["lazy_oracle_report_timestamp"],
            "quarantine_period_hours": g["lazy_oracle_quarantine_period_hours"],
            "merkle_leaves_verified": f"{g['merkle_leaves_verified']}/{g['vaults_count']}",
            "verified_history_frames": g.get("verified_history_frames", len(snap.get("ipfs_history", []))),
        },
        "fleet_totals": {
            "connected_vaults": g["vaults_count"],
            "operator_grid_operators": g["operator_grid_operators"],
            "operator_grid_tiers": g["operator_grid_tiers"],
            "total_onchain_value_eth": round(total_onchain_eth, 4),
            "total_onchain_value_usd": round(total_onchain_eth * eth_usd, 2),
            "total_ipfs_report_value_eth": round(total_ipfs_eth, 4),
            "total_available_idle_eth": round(total_avail_eth, 4),
            "total_minted_steth": round(total_minted_steth, 4),
            "total_minted_steth_usd": round(total_minted_steth * eth_usd, 2),
            "total_locked_eth": round(total_locked_eth, 4),
            "total_quarantine_eth": round(total_quarantine_eth, 4),
            "total_redemption_shares": round(total_redemption_sh, 6),
            "total_onchain_settleable_fees_eth": round(total_settleable_fees_eth, 6),
            "total_post_refresh_unsettled_fees_eth": round(total_post_refresh_unsettled_eth, 6),
            "total_post_refresh_settleable_fees_eth": round(total_post_refresh_settleable_eth, 6),
            "total_post_refresh_settleable_fees_usd": round(total_post_refresh_settleable_eth * eth_usd, 2),
            "total_ipfs_cumulative_fees_eth": round(total_ipfs_cum_fees_eth, 6),
            "bad_debt_to_internalize_eth": g["bad_debt_to_internalize_eth"],
        },
        "health_and_freshness_counts": {
            "stale_onchain_reports": len(stale_vaults),
            "fresh_onchain_reports": len(vaults) - len(stale_vaults),
            "stale_ratio_pct": round(100.0 * len(stale_vaults) / max(1, len(vaults)), 2),
            "active_steth_minting_vaults": len(minting_vaults),
            "beacon_deposits_paused_vaults": len(paused_vaults),
            "fee_obligation_ge_1eth_vaults": len(fee_blocked_vaults),
            "active_quarantined_vaults": len(quarantined_vaults),
            "unhealthy_vaults": len(unhealthy_vaults),
            "jailed_vaults": len(jailed_vaults),
        },
        "deposit_paused_and_fee_obligated_vaults": [
            {
                "vault": v["vault"],
                "liability_steth": v["liability_steth"],
                "beacon_chain_deposits_paused": v.get("beacon_chain_deposits_paused", False),
                "owner_deposit_pause_intent": v.get("owner_deposit_pause_intent", False),
                "obligations_fees_to_settle_eth": v.get("obligations_fees_to_settle_eth", 0.0),
                "post_refresh_settleable_lido_fees_eth": v.get("post_refresh_settleable_lido_fees_eth", 0.0),
                "available_balance_eth": v.get("available_balance_eth", 0.0),
                "is_report_fresh": v["is_report_fresh"],
                "staleness_days": round(v["staleness_seconds"] / 86400.0, 2),
            }
            for v in vaults
            if v.get("beacon_chain_deposits_paused")
            or v.get("obligations_fees_to_settle_eth", 0.0) >= 1.0
            or v.get("post_refresh_unsettled_lido_fees_eth", 0.0) >= 1.0
        ],
        "top_stale_vaults_needing_proof_refresh": stale_table[:10],
        "active_quarantines": [
            {
                "vault": v["vault"],
                "quarantine_eth": v["quarantine_eth"],
                "onchain_total_value_eth": v["onchain_total_value_eth"],
            }
            for v in quarantined_vaults
        ],
    }


def audit_stvaults_history(snap: dict[str, Any]) -> dict[str, Any]:
    """Analyze the 14-frame cryptographically verified LazyOracle prevTreeCID IPFS Merkle history."""
    hist = snap.get("ipfs_history") or []
    eth_usd = snap["eth_usd_chainlink"]
    if not hist:
        return {
            "layer": "VERIFIED_IPFS_MERKLE_HISTORY_CHAIN",
            "frames_verified": 0,
            "frames": [],
        }

    oldest = hist[0]
    newest = hist[-1]
    span_days = max(1e-6, (newest["timestamp"] - oldest["timestamp"]) / 86400.0) if len(hist) > 1 else 0.0
    tvl_delta_eth = round(newest["total_ipfs_value_eth"] - oldest["total_ipfs_value_eth"], 4)
    shares_delta = round(newest["total_liability_shares"] - oldest["total_liability_shares"], 4)
    fee_accrued_eth = round(
        newest["total_cumulative_lido_fees_eth"] - oldest["total_cumulative_lido_fees_eth"], 6
    )
    daily_fee_rate_eth = round(fee_accrued_eth / span_days, 6) if span_days > 0 else 0.0
    annualized_fee_run_rate_eth = round(daily_fee_rate_eth * 365.0, 4)
    total_leaves_verified = sum(int(f["leaves_merkle_verified"]) for f in hist)

    max_daily_outflow_eth = 0.0
    max_outflow_date = ""
    for prev_f, curr_f in itertools.pairwise(hist):
        d_eth = round(curr_f["total_ipfs_value_eth"] - prev_f["total_ipfs_value_eth"], 4)
        if d_eth < max_daily_outflow_eth:
            max_daily_outflow_eth = d_eth
            max_outflow_date = curr_f["date_utc"]

    return {
        "layer": "VERIFIED_IPFS_MERKLE_HISTORY_CHAIN",
        "head_report_cid": newest["cid"],
        "oldest_report_cid": oldest["cid"],
        "frames_verified": len(hist),
        "total_historical_merkle_leaves_verified": total_leaves_verified,
        "window_start_utc": oldest["date_utc"],
        "window_end_utc": newest["date_utc"],
        "window_span_days": round(span_days, 2),
        "tvl_start_eth": oldest["total_ipfs_value_eth"],
        "tvl_end_eth": newest["total_ipfs_value_eth"],
        "tvl_net_change_eth": tvl_delta_eth,
        "liability_shares_net_change": shares_delta,
        "lido_fees_accrued_over_window_eth": fee_accrued_eth,
        "daily_lido_fee_accrual_eth": daily_fee_rate_eth,
        "annualized_lido_fee_run_rate_eth": annualized_fee_run_rate_eth,
        "annualized_lido_fee_run_rate_usd": round(annualized_fee_run_rate_eth * eth_usd, 2),
        "largest_single_frame_tvl_change_eth": max_daily_outflow_eth,
        "largest_single_frame_change_date": max_outflow_date,
        "frames": hist,
    }


def audit_vault_rebalance_and_tier_risk(snap: dict[str, Any]) -> dict[str, Any]:
    """Compute Forced-Rebalance drawdown buffers, debt HHI concentration, and connection/tier ratios."""
    vaults = snap["vaults"]
    total_debt = sum(v["liability_steth"] for v in vaults)
    total_tvl = sum(v["onchain_total_value_eth"] for v in vaults)

    debt_shares_pct = [
        (v["liability_steth"] / total_debt) * 100.0 for v in vaults if total_debt > 0 and v["liability_steth"] > 0
    ]
    debt_hhi = round(sum((s / 100.0) ** 2 for s in debt_shares_pct) * 10_000, 1) if debt_shares_pct else 0.0
    max_single_vault_debt_pct = round(max(debt_shares_pct), 2) if debt_shares_pct else 0.0

    profiles = []
    for v in sorted(vaults, key=lambda x: (x["liability_steth"], x["onchain_total_value_eth"]), reverse=True):
        tv = v["onchain_total_value_eth"]
        debt = v["liability_steth"]
        frt_bp = v["forced_rebalance_threshold_bp"]
        rr_bp = v["reserve_ratio_bp"]

        if debt > 0 and tv > 0:
            eff_reserve_bp = round(((tv - debt) / tv) * 10_000, 2)
            buffer_above_frt_bp = round(eff_reserve_bp - frt_bp, 2)
            denom = max(1e-9, 1.0 - (frt_bp / 10_000.0))
            tv_trigger_eth = debt / denom
            max_eth_loss_before_rebalance = max(0.0, tv - tv_trigger_eth)
            max_pct_drop_before_rebalance = (max_eth_loss_before_rebalance / tv) * 100.0
        else:
            eff_reserve_bp = 10_000.0
            buffer_above_frt_bp = round(10_000.0 - frt_bp, 2)
            tv_trigger_eth = 0.0
            max_eth_loss_before_rebalance = tv
            max_pct_drop_before_rebalance = 100.0

        conn_share_util_pct = (
            round((v["liability_shares"] / v["share_limit_shares"]) * 100.0, 2)
            if v["share_limit_shares"] > 0
            else 0.0
        )

        profiles.append(
            {
                "vault": v["vault"],
                "node_operator": v["node_operator"],
                "tier_id": v["tier_id"],
                "total_value_eth": tv,
                "tvl_share_pct": round((tv / total_tvl) * 100.0, 2) if total_tvl > 0 else 0.0,
                "liability_steth": debt,
                "debt_share_pct": round((debt / total_debt) * 100.0, 2) if total_debt > 0 else 0.0,
                "connection_share_limit_utilization_pct": conn_share_util_pct,
                "connection_reserve_ratio_bp": rr_bp,
                "forced_rebalance_threshold_bp": frt_bp,
                "operator_grid_tier_reserve_ratio_bp": v.get("operator_grid_tier_reserve_ratio_bp", rr_bp),
                "tier_parameters_synced": v.get("tier_parameters_synced", True),
                "connection_nominal_gap_bp": rr_bp - frt_bp,
                "effective_equity_reserve_bp": eff_reserve_bp,
                "buffer_above_forced_rebalance_bp": buffer_above_frt_bp,
                "rebalance_trigger_value_eth": round(tv_trigger_eth, 4),
                "eth_loss_to_forced_rebalance": round(max_eth_loss_before_rebalance, 4),
                "pct_drawdown_to_forced_rebalance": round(max_pct_drop_before_rebalance, 3),
                "beacon_chain_deposits_paused": v.get("beacon_chain_deposits_paused", False),
                "obligations_fees_to_settle_eth": v.get("obligations_fees_to_settle_eth", 0.0),
                "post_refresh_settleable_lido_fees_eth": v.get("post_refresh_settleable_lido_fees_eth", 0.0),
                "is_report_fresh": v["is_report_fresh"],
                "staleness_days": round(v["staleness_seconds"] / 86400.0, 2),
            }
        )

    return {
        "layer": "OBSERVED_ONCHAIN_FACT",
        "block_number": snap["block_number"],
        "concentration_metrics": {
            "total_stvaults_tvl_eth": round(total_tvl, 4),
            "total_minted_steth": round(total_debt, 4),
            "debt_herfindahl_hirschman_index": debt_hhi,
            "top1_vault_debt_concentration_pct": max_single_vault_debt_pct,
            "active_minting_vaults": len([p for p in profiles if p["liability_steth"] > 0]),
            "unsynced_tier_parameter_vaults": len([p for p in profiles if not p["tier_parameters_synced"]]),
        },
        "minting_vaults_rebalance_buffers": [p for p in profiles if p["liability_steth"] > 0],
        "largest_unleveraged_vaults": [p for p in profiles if p["liability_steth"] == 0][:6],
    }


def prepare_lazy_oracle_proof_tx(
    snap: dict[str, Any],
    vault_address: str | None = None,
    include_fee_settlement: bool = True,
) -> dict[str, Any]:
    """Prepare unsigned LazyOracle.updateVaultData (+ optional VaultHub.settleLidoFees) Safe batch."""
    vaults = snap["vaults"]
    lazy_addr = snap["stvaults_global"].get("lazy_oracle", LAZY_ORACLE_ADDRESS)
    vh_addr = snap["stvaults_global"].get("vault_hub", VAULT_HUB_ADDRESS)
    if vault_address:
        target_norm = vault_address.strip().lower()
        matches = [v for v in vaults if v["vault"].lower() == target_norm]
        if not matches:
            raise ValueError(f"Vault {vault_address} not found among {len(vaults)} connected Mainnet stVaults")
        v = matches[0]
    else:
        stale = [x for x in vaults if not x["is_report_fresh"] and x["ipfs_leaf"]["in_latest_tree"]]
        candidates = sorted(
            stale or vaults,
            key=lambda x: (x["liability_steth"], x["onchain_total_value_eth"]),
            reverse=True,
        )
        v = candidates[0]

    lf = v["ipfs_leaf"]
    if not lf["in_latest_tree"] or not lf["merkle_verified"]:
        raise ValueError(f"Vault {v['vault']} has no verified Merkle leaf in current LazyOracle tree")

    needs_proof_refresh = not v["is_report_fresh"]
    post_settleable = float(v.get("post_refresh_settleable_lido_fees_eth", 0.0))
    if needs_proof_refresh:
        can_settle_fees = bool(include_fee_settlement and post_settleable > 0.0)
        sim_passed = bool(lf["update_vault_data_eth_call_ok"])
    else:
        can_settle_fees = bool(
            include_fee_settlement
            and post_settleable > 0.0
            and v.get("settle_lido_fees_direct_eth_call_ok", True)
        )
        sim_passed = bool(v.get("settle_lido_fees_direct_eth_call_ok", True)) if can_settle_fees else True

    calldata = (
        encode_update_vault_data_calldata(
            v["vault"],
            int(lf["ipfs_total_value_wei"]),
            int(lf["ipfs_cumulative_lido_fees_wei"]),
            int(lf["ipfs_liability_shares_wei"]),
            int(lf["ipfs_max_liability_shares_wei"]),
            int(lf["ipfs_slashing_reserve_wei"]),
            lf["proof"],
        )
        if needs_proof_refresh
        else None
    )
    settle_calldata = encode_settle_lido_fees_calldata(v["vault"]) if can_settle_fees else None
    safe_json = build_safe_tx_builder_json(
        v["vault"],
        int(lf["ipfs_total_value_wei"]),
        int(lf["ipfs_cumulative_lido_fees_wei"]),
        int(lf["ipfs_liability_shares_wei"]),
        int(lf["ipfs_max_liability_shares_wei"]),
        int(lf["ipfs_slashing_reserve_wei"]),
        lf["proof"],
        lazy_oracle=lazy_addr,
        vault_hub=vh_addr,
        include_update_vault_data=needs_proof_refresh,
        include_settle_lido_fees=can_settle_fees,
        chain_id=snap["chain_id"],
    )
    proof_arg = "[" + ",".join(lf["proof"]) + "]"
    cmds = []
    if needs_proof_refresh:
        cmds.append(
            f"cast send --ledger --rpc-url https://ethereum-rpc.publicnode.com {lazy_addr} "
            f"\"updateVaultData(address,uint256,uint256,uint256,uint256,uint256,bytes32[])\" "
            f"{v['vault']} {lf['ipfs_total_value_wei']} {lf['ipfs_cumulative_lido_fees_wei']} "
            f"{lf['ipfs_liability_shares_wei']} {lf['ipfs_max_liability_shares_wei']} "
            f"{lf['ipfs_slashing_reserve_wei']} \"{proof_arg}\""
        )
    if can_settle_fees:
        cmds.append(
            f"cast send --ledger --rpc-url https://ethereum-rpc.publicnode.com {vh_addr} "
            f"\"settleLidoFees(address)\" {v['vault']}"
        )
    ledger_cmd = " && ".join(cmds)

    return {
        "layer": "UNSIGNED_CALLDATA_LIVE_SIMULATED",
        "custody": "ZERO_KEYS_UNSIGNED_ONLY",
        "vault": v["vault"],
        "was_stale_onchain": needs_proof_refresh,
        "staleness_days": round(v["staleness_seconds"] / 86400.0, 2),
        "liability_steth": v["liability_steth"],
        "beacon_chain_deposits_paused": v.get("beacon_chain_deposits_paused", False),
        "available_balance_eth": v.get("available_balance_eth", 0.0),
        "post_refresh_settleable_lido_fees_eth": post_settleable,
        "includes_proof_refresh_tx": needs_proof_refresh,
        "includes_permissionless_fee_settlement_tx": can_settle_fees,
        "lazy_oracle_contract": lazy_addr,
        "vault_hub_contract": vh_addr,
        "report_cid": snap["stvaults_global"]["lazy_oracle_report_cid"],
        "tree_root": snap["stvaults_global"]["lazy_oracle_tree_root"],
        "tree_index": lf["tree_index"],
        "leaf_hash": lf["leaf_hash"],
        "merkle_proof_length": len(lf["proof"]),
        "mainnet_eth_call_simulation_passed": sim_passed,
        "unsigned_calldata": calldata,
        "unsigned_settle_lido_fees_calldata": settle_calldata,
        "hardware_wallet_cli_template": ledger_cmd,
        "safe_tx_builder_v1_json": safe_json,
    }


def _venue_valid_points(grid: list[dict[str, Any]], venue: str) -> list[tuple[float, float]]:
    """Extract contiguous verified (input_steth, eth_out) points, stopping at first revert/limit."""
    pts: list[tuple[float, float]] = [(0.0, 0.0)]
    for row in grid:
        v = row["venues"].get(venue) or {}
        eth_out = float(v.get("eth_out") or 0.0)
        if not v.get("available") or eth_out <= 0.0:
            break
        pts.append((float(row["input_steth"]), max(pts[-1][1], eth_out)))
    return pts


def _interp_venue_output(grid: list[dict[str, Any]], venue: str, amount_steth: float) -> float:
    """Piecewise-linear interpolation strictly bounded by a venue's verified non-reverting domain."""
    if amount_steth <= 0.0:
        return 0.0
    pts = _venue_valid_points(grid, venue)
    if len(pts) <= 1:
        return 0.0
    if amount_steth >= pts[-1][0]:
        return pts[-1][1]
    for k in range(len(pts) - 1):
        x0, y0 = pts[k]
        x1, y1 = pts[k + 1]
        if x0 <= amount_steth <= x1:
            w = (amount_steth - x0) / (x1 - x0)
            return y0 + w * (y1 - y0)
    return 0.0


def _venue_concave_segments(grid: list[dict[str, Any]], venue: str) -> list[tuple[float, float, str]]:
    """Build upper-concave-envelope segments (slope, dx_capacity, venue) up to verified ceiling pts[-1][0]."""
    pts = _venue_valid_points(grid, venue)
    if len(pts) <= 1:
        return []
    hull: list[tuple[float, float]] = [pts[0]]
    for x, y in pts[1:]:
        while len(hull) >= 2:
            x0, y0 = hull[-2]
            x1, y1 = hull[-1]
            if (y1 - y0) * (x - x1) < (y - y1) * (x1 - x0) - 1e-12:
                hull.pop()
            else:
                break
        hull.append((x, y))

    segs: list[tuple[float, float, str]] = []
    for (x0, y0), (x1, y1) in itertools.pairwise(hull):
        dx = x1 - x0
        dy = y1 - y0
        if dx > 0 and dy > 0:
            segs.append((dy / dx, dx, venue))
    return segs


def _solve_optimal_dex_split(grid: list[dict[str, Any]], total_steth: float) -> dict[str, Any]:
    """Exact analytical convex split router over upper-concave piecewise-linear venue segments."""
    all_segs: list[tuple[float, float, str]] = []
    for v in DEX_VENUES:
        all_segs.extend(_venue_concave_segments(grid, v))
    all_segs.sort(key=lambda s: s[0], reverse=True)

    alloc = {v: 0.0 for v in DEX_VENUES}
    remaining = float(total_steth)
    for _slope, cap, v in all_segs:
        if remaining <= 1e-9:
            break
        take = min(remaining, cap)
        alloc[v] += take
        remaining -= take

    unallocated = round(max(0.0, remaining), 6)
    breakdown = {}
    total_eth_out = 0.0
    for v in DEX_VENUES:
        amt = round(alloc[v], 6)
        if amt > 0:
            out = _interp_venue_output(grid, v, alloc[v])
            total_eth_out += out
            breakdown[v] = {
                "allocated_steth": round(amt, 4),
                "share_pct": round((amt / total_steth) * 100.0, 2),
                "expected_eth_out": round(out, 6),
            }
    loss_eth = max(0.0, total_steth - total_eth_out)
    loss_bps = (loss_eth / total_steth) * 10_000.0 if total_steth > 0 else 0.0
    result: dict[str, Any] = {
        "input_steth": round(total_steth, 4),
        "optimal_split_eth_out": round(total_eth_out, 6),
        "instant_exit_loss_eth": round(loss_eth, 6),
        "instant_exit_loss_bps": round(loss_bps, 2),
        "venue_allocations": breakdown,
    }
    if unallocated > 0:
        result["unallocated_beyond_verified_capacity_steth"] = unallocated
    return result


def route_steth_exit_vs_queue(
    snap: dict[str, Any],
    exit_size_steth: float = 1000.0,
    estimated_queue_wait_days: float | None = None,
    staking_apr_pct: float = 2.85,
) -> dict[str, Any]:
    """Compare WithdrawalQueue 1:1 redemption backlog against optimal multi-DEX instant exit routing."""
    if not math.isfinite(exit_size_steth) or not (0.0 < exit_size_steth <= 25_000.0):
        raise ValueError("exit_size_steth must be a finite number in (0, 25000]")
    if not math.isfinite(staking_apr_pct) or staking_apr_pct < 0.0:
        raise ValueError("staking_apr_pct must be a finite non-negative number")
    if estimated_queue_wait_days is not None and (
        not math.isfinite(estimated_queue_wait_days) or estimated_queue_wait_days < 0.0
    ):
        raise ValueError("estimated_queue_wait_days must be a finite non-negative number")

    wq = snap["withdrawal_queue"]
    core = snap["core_steth"]
    res = snap["dex_spot_reserves"]
    grid = snap["dex_quote_grid"]
    eth_usd = snap["eth_usd_chainlink"]

    unfin = wq["unfinalized_steth"]
    buf = core["buffered_eth"]
    queue_to_buffer_ratio = round(unfin / max(1e-6, buf), 2)

    est_days = (
        estimated_queue_wait_days
        if estimated_queue_wait_days is not None
        else round(max(1.0, (unfin - buf) / 45_000.0), 2)
    )
    queue_opp_cost_bps = round((staking_apr_pct * 100.0) * (est_days / 365.0), 2)
    queue_opp_cost_eth = round(exit_size_steth * (queue_opp_cost_bps / 10_000.0), 6)

    split_target = _solve_optimal_dex_split(grid, exit_size_steth)
    single_venue_best_eth = max(
        (
            _interp_venue_output(grid, v, exit_size_steth)
            if exit_size_steth <= _venue_valid_points(grid, v)[-1][0]
            else 0.0
        )
        for v in DEX_VENUES
    )
    split_gain_over_best_single_eth = round(
        max(0.0, split_target["optimal_split_eth_out"] - single_venue_best_eth), 6
    )

    dex_loss_bps = split_target["instant_exit_loss_bps"]
    breakeven_wait_days = (
        round((dex_loss_bps / (staking_apr_pct * 100.0)) * 365.0, 2) if staking_apr_pct > 0 else None
    )

    if wq["is_paused"]:
        recommendation = "INSTANT_DEX_SPLIT_QUEUE_PAUSED"
    elif dex_loss_bps <= queue_opp_cost_bps:
        recommendation = "INSTANT_DEX_SPLIT"
    elif dex_loss_bps <= queue_opp_cost_bps * 1.35:
        recommendation = "HYBRID_50_50_DEX_AND_QUEUE"
    else:
        recommendation = "WITHDRAWAL_QUEUE_1TO1"

    curve_summary = [
        _solve_optimal_dex_split(grid, float(amt))
        for amt in (100, 500, 1000, 2500, 5000, 10000, 25000)
    ]

    observable_dex_eth = round(
        res["curve_legacy_eth"] + res["curve_ng_eth"] + res["univ3_1bp_weth"] + res["univ3_5bp_weth"], 2
    )
    fluid_cap = res.get("fluid_exact_max_single_swap_steth", int(_venue_valid_points(grid, "fluid_wsteth_eth")[-1][0]))

    return {
        "layer": "OBSERVED_ONCHAIN_QUOTES_PLUS_CONVEX_ROUTING",
        "block_number": snap["block_number"],
        "withdrawal_queue_backlog": {
            "is_paused": wq["is_paused"],
            "unfinalized_steth": unfin,
            "unfinalized_usd": round(unfin * eth_usd, 2),
            "unfinalized_requests": wq["unfinalized_requests"],
            "protocol_buffered_eth": buf,
            "claimable_locked_eth": wq["claimable_locked_eth"],
            "queue_to_buffer_ratio_x": queue_to_buffer_ratio,
            "curve_plus_univ3_spot_eth_liquidity": observable_dex_eth,
            "fluid_dex_exact_single_swap_cap_steth": fluid_cap,
        },
        "target_exit_evaluation": {
            "exit_size_steth": exit_size_steth,
            "exit_size_usd": round(exit_size_steth * eth_usd, 2),
            "best_single_venue_eth_out": round(single_venue_best_eth, 6),
            "optimal_multi_dex_split": split_target,
            "multi_dex_split_improvement_eth": split_gain_over_best_single_eth,
            "assumed_queue_wait_days": est_days,
            "assumed_staking_apr_pct": staking_apr_pct,
            "queue_opportunity_cost_bps": queue_opp_cost_bps,
            "queue_opportunity_cost_eth": queue_opp_cost_eth,
            "breakeven_queue_wait_days": breakeven_wait_days,
            "recommendation": recommendation,
        },
        "system_slippage_curve": curve_summary,
    }


def audit_dual_governance_and_stress(
    snap: dict[str, Any],
    cl_shock_pcts: list[float] | None = None,
) -> dict[str, Any]:
    """Audit Dual Governance rage-quit thresholds and run deterministic stVaults CL slashing stress tests."""
    dg = snap["dual_governance"]
    core = snap["core_steth"]
    vaults = snap["vaults"]
    eth_usd = snap["eth_usd_chainlink"]

    finalized_escrow_eth = float(dg.get("locked_unsteth_finalized_eth", 0.0))
    effective_denom = core["total_pooled_eth"] + finalized_escrow_eth
    cur_pct = dg["ragequit_support_pct"]
    first_seal_pct = dg["first_seal_threshold_pct"]
    second_seal_pct = dg["second_seal_threshold_pct"]

    first_seal_steth = effective_denom * (first_seal_pct / 100.0)
    second_seal_steth = effective_denom * (second_seal_pct / 100.0)
    locked_equiv = float(dg["locked_steth_equivalent"])

    raw_shocks = cl_shock_pcts if cl_shock_pcts is not None else [0.5, 1.0, 2.5, 5.0, 10.0]
    validated_shocks: set[float] = set()
    for x in raw_shocks:
        val = float(x)
        if not math.isfinite(val) or not (0.0 <= val < 100.0):
            raise ValueError(f"Shock percentage must be a finite number in [0, 100): got {x!r}")
        validated_shocks.add(val)

    stress_rows = []
    for s_pct in sorted(validated_shocks):
        breached_count = 0
        insolvent_count = 0
        vault_funded_rebalance_eth = 0.0
        bad_debt_eth = 0.0
        for v in vaults:
            debt = v["liability_steth"]
            if debt <= 0:
                continue
            tv_post = v["onchain_total_value_eth"] * (1.0 - s_pct / 100.0)
            rr = v["reserve_ratio_bp"] / 10_000.0
            frt = v["forced_rebalance_threshold_bp"] / 10_000.0
            if tv_post < debt:
                insolvent_count += 1
                breached_count += 1
                bad_debt_eth += debt - tv_post
                vault_funded_rebalance_eth += tv_post
            elif debt > tv_post * (1.0 - frt):
                breached_count += 1
                target_repay = max(0.0, (debt - tv_post * (1.0 - rr)) / max(1e-6, rr))
                vault_funded_rebalance_eth += min(tv_post, target_repay)

        total_extinguished = vault_funded_rebalance_eth + bad_debt_eth
        stress_rows.append(
            {
                "cl_balance_drawdown_pct": s_pct,
                "vaults_breaching_forced_rebalance": breached_count,
                "vaults_underwater_bad_debt": insolvent_count,
                "vault_funded_force_rebalance_eth": round(vault_funded_rebalance_eth, 4),
                "mandatory_rebalance_eth": round(total_extinguished, 4),
                "protocol_bad_debt_eth": round(bad_debt_eth, 4),
                "protocol_bad_debt_usd": round(bad_debt_eth * eth_usd, 2),
            }
        )

    return {
        "layer": "OBSERVED_ONCHAIN_PLUS_DETERMINISTIC_STRESS",
        "block_number": snap["block_number"],
        "dual_governance": {
            "contract": dg["contract"],
            "veto_signaling_escrow": dg["veto_signaling_escrow"],
            "effective_state": dg["effective_state"],
            "current_ragequit_support_pct": cur_pct,
            "locked_steth_equivalent": round(locked_equiv, 6),
            "locked_unsteth_finalized_eth": round(finalized_escrow_eth, 6),
            "first_seal_threshold_pct": first_seal_pct,
            "first_seal_required_steth": round(first_seal_steth, 2),
            "additional_steth_to_first_seal": round(max(0.0, first_seal_steth - locked_equiv), 2),
            "additional_usd_to_first_seal": round(max(0.0, first_seal_steth - locked_equiv) * eth_usd, 2),
            "second_seal_threshold_pct": second_seal_pct,
            "second_seal_required_steth": round(second_seal_steth, 2),
            "additional_steth_to_second_seal": round(max(0.0, second_seal_steth - locked_equiv), 2),
        },
        "stvaults_cl_slashing_stress_grid": stress_rows,
    }
