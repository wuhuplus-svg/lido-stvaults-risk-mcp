"""Deterministic quantitative risk analytics for Lido V3 stVaults, Exit Routing, History & Dual Governance."""

from __future__ import annotations

import itertools
import math
from typing import Any

from . import merkle as _merkle
from .merkle import (
    LAZY_ORACLE_ADDRESS,
    VAULT_HUB_ADDRESS,
    build_safe_tx_builder_json,
    compute_oz_leaf_hash,
    encode_settle_lido_fees_calldata,
    encode_update_vault_data_calldata,
    keccak256,
    parse_address_bytes,
    verify_oz_merkle_proof,
)

DEX_VENUES = (
    "fluid_wsteth_eth",
    "curve_legacy_steth_eth",
    "curve_ng_steth_eth",
    "univ3_wsteth_weth_1bp",
    "univ3_wsteth_weth_5bp",
)

VENUE_SWAP_GAS: dict[str, int] = {
    "curve_legacy_steth_eth": 125_000,
    "curve_ng_steth_eth": 125_000,
    "fluid_wsteth_eth": 165_000,
    "univ3_wsteth_weth_1bp": 145_000,
    "univ3_wsteth_weth_5bp": 145_000,
}
WSTETH_WRAP_GAS = 62_000
WETH_WITHDRAW_GAS = 28_000
WSTETH_VENUES = frozenset({"fluid_wsteth_eth", "univ3_wsteth_weth_1bp", "univ3_wsteth_weth_5bp"})
WETH_VENUES = frozenset({"univ3_wsteth_weth_1bp", "univ3_wsteth_weth_5bp"})

WQ_MAX_STETH_PER_NFT = 1000.0
WQ_REQUEST_GAS_PER_NFT = 95_000
WQ_CLAIM_GAS_PER_NFT = 55_000
WQ_TOTAL_GAS_PER_NFT = WQ_REQUEST_GAS_PER_NFT + WQ_CLAIM_GAS_PER_NFT

MIN_EFFECTIVE_MARGINAL_RATE = 0.05
GAS_ECONOMIC_FEE_THRESHOLD_ETH = 0.005
DUST_LIABILITY_THRESHOLD_STETH = 0.01
DEFAULT_FALLBACK_APR_PCT = 2.85
DEFAULT_FALLBACK_WQ_FINALIZATION_RATE_ETH_DAY = 20_000.0


def _to_checksum_address(addr: str) -> str:
    """Validate a 20-byte Ethereum address and return EIP-55 checksummed hex."""
    fn = getattr(_merkle, "to_checksum_address", None)
    if callable(fn):
        return fn(addr)
    raw = parse_address_bytes(addr).hex()
    digest = keccak256(raw.encode("ascii")).hex()
    return "0x" + "".join(
        ch.upper() if int(digest[i], 16) >= 8 else ch for i, ch in enumerate(raw)
    )


def _assert_finite_tree(obj: Any, path: str = "root") -> None:
    """Ensure no NaN or Inf floats can leak into MCP/JSON responses."""
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"Non-finite float {obj!r} computed at {path}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _assert_finite_tree(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_finite_tree(item, f"{path}[{idx}]")


def _liability_shares_wei(v: dict[str, Any]) -> int:
    raw = v.get("liability_shares_wei")
    if raw is not None:
        return int(raw)
    return 1 if float(v.get("liability_steth", 0.0)) > 0.0 else 0


def _has_liability(v: dict[str, Any]) -> bool:
    return _liability_shares_wei(v) > 0


def _exact_liability_steth(v: dict[str, Any], snap: dict[str, Any] | None = None) -> float:
    """Return unrounded stETH liability for share-positive vaults (preserving dust shares)."""
    sh_wei = _liability_shares_wei(v)
    if sh_wei <= 0:
        return 0.0
    if v.get("liability_steth_wei") is not None:
        return int(v["liability_steth_wei"]) / 1e18
    reported = float(v.get("liability_steth", 0.0))
    if reported > 0.0:
        return reported
    share_rate = 1.0
    if snap is not None:
        share_rate = float(snap.get("core_steth", {}).get("steth_per_wsteth_rate", 1.0))
    return (sh_wei / 1e18) * share_rate


def _post_refresh_settleable_wei(v: dict[str, Any]) -> int:
    raw = v.get("post_refresh_settleable_lido_fees_wei")
    if raw is not None:
        return int(raw)
    return round(float(v.get("post_refresh_settleable_lido_fees_eth", 0.0)) * 1e18)


def _latest_report_timestamp(g: dict[str, Any]) -> int:
    ts = g.get("latest_report_timestamp")
    if ts is not None:
        return int(ts)
    return int(g.get("lazy_oracle_report_timestamp", 0))


def _needs_proof_refresh(v: dict[str, Any], g: dict[str, Any]) -> bool:
    latest_ts = _latest_report_timestamp(g)
    if latest_ts > 0 and v.get("onchain_report_timestamp") is not None:
        return int(v["onchain_report_timestamp"]) < latest_ts
    return not bool(v.get("is_report_fresh", False))


def _is_active_unexpired_quarantine(v: dict[str, Any]) -> bool:
    if "quarantine_is_active_unexpired" in v:
        return bool(v["quarantine_is_active_unexpired"])
    return float(v.get("quarantine_eth", 0.0)) > 0.0


def _is_expired_pending_release_quarantine(v: dict[str, Any]) -> bool:
    if v.get("quarantine_expired_pending_release_eth") is not None:
        return float(v["quarantine_expired_pending_release_eth"]) > 0.0
    if "quarantine_is_active_unexpired" in v:
        return (not bool(v["quarantine_is_active_unexpired"])) and float(v.get("quarantine_eth", 0.0)) > 0.0
    return False


def _post_refresh_tv_eth(v: dict[str, Any]) -> float:
    """Resolve post-refresh vault total value (using exact LazyOracle simulation when available)."""
    if v.get("post_refresh_total_value_eth") is not None:
        return float(v["post_refresh_total_value_eth"])
    if v.get("post_refresh_total_value_wei") is not None:
        return int(v["post_refresh_total_value_wei"]) / 1e18
    lf = v.get("ipfs_leaf") or {}
    if not v.get("is_report_fresh", True) and lf.get("in_latest_tree"):
        ipfs_tv = float(lf.get("ipfs_total_value_eth", v["onchain_total_value_eth"]))
        if _is_active_unexpired_quarantine(v):
            quar = float(v.get("quarantine_pending_eth", v.get("quarantine_eth", 0.0)))
            return max(0.0, ipfs_tv - quar)
        return max(0.0, ipfs_tv)
    return float(v["onchain_total_value_eth"])


def _round_preserve_small(val: float, decimals: int) -> float:
    """Round normal values to fixed decimals, preserving scientific precision for tiny positive dust."""
    if val == 0.0:
        return 0.0
    if abs(val) < (10.0 ** (-decimals)):
        return float(f"{val:.6g}")
    return round(val, decimals)


def audit_stvaults_fleet(snap: dict[str, Any]) -> dict[str, Any]:
    """Audit all Lido V3 stVaults on Mainnet + obligations, deposit pauses & LazyOracle IPFS drift."""
    vaults = snap["vaults"]
    g = snap["stvaults_global"]
    eth_usd = float(snap["eth_usd_chainlink"])

    total_onchain_eth = sum(float(v["onchain_total_value_eth"]) for v in vaults)
    total_ipfs_eth = sum(float(v.get("ipfs_leaf", {}).get("ipfs_total_value_eth", 0.0)) for v in vaults)
    total_minted_steth = sum(_exact_liability_steth(v, snap) for v in vaults)
    total_locked_eth = sum(float(v["locked_eth"]) for v in vaults)
    total_quarantine_eth = sum(float(v["quarantine_eth"]) for v in vaults)
    total_avail_eth = sum(float(v.get("available_balance_eth", 0.0)) for v in vaults)
    total_redemption_sh = sum(float(v.get("redemption_shares", 0.0)) for v in vaults)
    total_settleable_fees_eth = sum(float(v["settleable_lido_fees_eth"]) for v in vaults)
    total_post_refresh_unsettled_eth = sum(float(v.get("post_refresh_unsettled_lido_fees_eth", 0.0)) for v in vaults)

    total_post_refresh_settleable_wei = sum(_post_refresh_settleable_wei(v) for v in vaults)
    total_post_refresh_settleable_eth = total_post_refresh_settleable_wei / 1e18

    # Sum exact integer wei across vaults in the latest tree so fleet total matches ipfs_history to 6 decimals
    has_wei_fees = any(
        (v.get("ipfs_leaf") or {}).get("ipfs_cumulative_lido_fees_wei") is not None for v in vaults
    )
    if has_wei_fees:
        total_ipfs_cum_fees_wei = sum(
            int((v.get("ipfs_leaf") or {}).get("ipfs_cumulative_lido_fees_wei", 0))
            for v in vaults
            if (v.get("ipfs_leaf") or {}).get("in_latest_tree", False)
        )
        total_ipfs_cum_fees_eth = total_ipfs_cum_fees_wei / 1e18
    else:
        total_ipfs_cum_fees_eth = sum(
            float((v.get("ipfs_leaf") or {}).get("ipfs_cumulative_lido_fees_eth", 0.0)) for v in vaults
        )

    stale_vaults = [v for v in vaults if not v["is_report_fresh"]]
    minting_vaults = [v for v in vaults if _has_liability(v)]
    substantive_minting_vaults = [
        v for v in minting_vaults if _exact_liability_steth(v, snap) >= DUST_LIABILITY_THRESHOLD_STETH
    ]
    dust_minting_vaults = [
        v for v in minting_vaults if _exact_liability_steth(v, snap) < DUST_LIABILITY_THRESHOLD_STETH
    ]
    active_unexpired_quar_vaults = [v for v in vaults if _is_active_unexpired_quarantine(v)]
    expired_pending_quar_vaults = [v for v in vaults if _is_expired_pending_release_quarantine(v)]
    unhealthy_vaults = [v for v in vaults if not v["is_healthy"]]
    jailed_vaults = [v for v in vaults if v["is_in_jail"]]
    paused_vaults = [v for v in vaults if v.get("beacon_chain_deposits_paused")]
    pending_disconnect_vaults = [v for v in vaults if v.get("is_pending_disconnect", False)]
    fee_blocked_vaults = [
        v
        for v in vaults
        if float(v.get("obligations_fees_to_settle_eth", 0.0)) >= 1.0
        or float(v.get("post_refresh_unsettled_lido_fees_eth", 0.0)) >= 1.0
    ]

    in_latest_tree_vaults = [v for v in vaults if (v.get("ipfs_leaf") or {}).get("in_latest_tree")]
    in_latest_tree_verified = [
        v for v in in_latest_tree_vaults if (v.get("ipfs_leaf") or {}).get("merkle_verified")
    ]

    # Single-vault vs fleet-wide fee settlement summary (H5)
    fee_positive_vaults = [v for v in vaults if _post_refresh_settleable_wei(v) > 0]
    gas_economic_fee_vaults = [
        v
        for v in fee_positive_vaults
        if (_post_refresh_settleable_wei(v) / 1e18) >= GAS_ECONOMIC_FEE_THRESHOLD_ETH
    ]
    top_fee_vault = max(fee_positive_vaults, key=_post_refresh_settleable_wei, default=None)
    top_fee_eth = (_post_refresh_settleable_wei(top_fee_vault) / 1e18) if top_fee_vault else 0.0
    gas_econ_fee_eth = sum(_post_refresh_settleable_wei(v) for v in gas_economic_fee_vaults) / 1e18
    fleet_txs_required = sum(
        (2 if _needs_proof_refresh(v, g) else 1) for v in fee_positive_vaults
    )
    gas_econ_txs_required = sum(
        (2 if _needs_proof_refresh(v, g) else 1) for v in gas_economic_fee_vaults
    )

    total_active_unexpired_quar_eth = sum(
        float(v.get("quarantine_pending_eth", v.get("quarantine_eth", 0.0)))
        for v in active_unexpired_quar_vaults
    )
    total_expired_pending_quar_eth = sum(
        float(v.get("quarantine_expired_pending_release_eth", v.get("quarantine_eth", 0.0)))
        for v in expired_pending_quar_vaults
    )

    stale_table = []
    for v in sorted(
        stale_vaults,
        key=lambda x: (_exact_liability_steth(x, snap), float(x["onchain_total_value_eth"])),
        reverse=True,
    ):
        lf = v.get("ipfs_leaf") or {}
        ipfs_tv = float(lf.get("ipfs_total_value_eth", 0.0))
        live_tv = float(v["onchain_total_value_eth"])
        post_tv = _post_refresh_tv_eth(v)
        cl_plus_quar_drift_eth = round(ipfs_tv - live_tv, 6)
        stale_table.append(
            {
                "vault": v["vault"],
                "staleness_days": round(float(v["staleness_seconds"]) / 86400.0, 2),
                "oracle_lag_seconds": int(v.get("oracle_lag_seconds", v["staleness_seconds"])),
                "report_age_seconds": int(v.get("report_age_seconds", v["staleness_seconds"])),
                "liability_steth": _round_preserve_small(_exact_liability_steth(v, snap), 6),
                "onchain_live_total_value_eth": live_tv,
                "ipfs_verified_value_eth": ipfs_tv,
                "post_refresh_total_value_eth": round(post_tv, 6),
                "unapplied_cl_plus_quarantine_delta_eth": cl_plus_quar_drift_eth,
                "available_balance_eth": float(v.get("available_balance_eth", 0.0)),
                "beacon_chain_deposits_paused": bool(v.get("beacon_chain_deposits_paused", False)),
                "owner_deposit_pause_intent": bool(v.get("owner_deposit_pause_intent", False)),
                "is_pending_disconnect": bool(v.get("is_pending_disconnect", False)),
                "obligations_fees_to_settle_eth": float(v.get("obligations_fees_to_settle_eth", 0.0)),
                "post_refresh_unsettled_lido_fees_eth": float(v.get("post_refresh_unsettled_lido_fees_eth", 0.0)),
                "post_refresh_settleable_lido_fees_eth": round(_post_refresh_settleable_wei(v) / 1e18, 6),
                "merkle_verified": bool(lf.get("merkle_verified", False)),
                "eth_call_update_sim_ok": bool(
                    v.get("update_vault_data_sim_ok", lf.get("update_vault_data_eth_call_ok", False))
                ),
            }
        )

    active_unexpired_list = [
        {
            "vault": v["vault"],
            "quarantine_eth": float(v.get("quarantine_pending_eth", v["quarantine_eth"])),
            "quarantine_pending_eth": float(v.get("quarantine_pending_eth", v["quarantine_eth"])),
            "onchain_total_value_eth": float(v["onchain_total_value_eth"]),
            "post_refresh_total_value_eth": round(_post_refresh_tv_eth(v), 6),
        }
        for v in active_unexpired_quar_vaults
    ]
    expired_pending_list = [
        {
            "vault": v["vault"],
            "quarantine_eth": float(v.get("quarantine_expired_pending_release_eth", v["quarantine_eth"])),
            "quarantine_expired_pending_release_eth": float(
                v.get("quarantine_expired_pending_release_eth", v["quarantine_eth"])
            ),
            "onchain_total_value_eth": float(v["onchain_total_value_eth"]),
            "post_refresh_total_value_eth": round(_post_refresh_tv_eth(v), 6),
        }
        for v in expired_pending_quar_vaults
    ]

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
            "report_timestamp": _latest_report_timestamp(g),
            "report_freshness_window_ok": bool(g.get("report_freshness_window_ok", True)),
            "quarantine_period_hours": g["lazy_oracle_quarantine_period_hours"],
            "merkle_leaves_verified": f"{len(in_latest_tree_verified)}/{len(in_latest_tree_vaults)}",
            "in_latest_tree_vaults_count": len(in_latest_tree_vaults),
            "connected_vaults_count": g["vaults_count"],
            "total_tree_leaves_verified": g["merkle_leaves_verified"],
            "verified_history_frames": g.get("verified_history_frames", len(snap.get("ipfs_history", []))),
        },
        "fleet_totals": {
            "connected_vaults": g["vaults_count"],
            "in_latest_tree_vaults": len(in_latest_tree_vaults),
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
            "total_active_unexpired_quarantine_eth": round(total_active_unexpired_quar_eth, 4),
            "total_expired_pending_release_quarantine_eth": round(total_expired_pending_quar_eth, 4),
            "total_redemption_shares": round(total_redemption_sh, 6),
            "total_onchain_settleable_fees_eth": round(total_settleable_fees_eth, 6),
            "total_post_refresh_unsettled_fees_eth": round(total_post_refresh_unsettled_eth, 6),
            "total_post_refresh_settleable_fees_eth": round(total_post_refresh_settleable_eth, 6),
            "total_post_refresh_settleable_fees_usd": round(total_post_refresh_settleable_eth * eth_usd, 2),
            "total_ipfs_cumulative_fees_eth": round(total_ipfs_cum_fees_eth, 6),
            "bad_debt_to_internalize_eth": g["bad_debt_to_internalize_eth"],
        },
        "fee_settlement_summary": {
            "largest_single_vault": top_fee_vault["vault"] if top_fee_vault else None,
            "largest_single_vault_settleable_fees_eth": round(top_fee_eth, 6),
            "largest_single_vault_settleable_fees_usd": round(top_fee_eth * eth_usd, 2),
            "largest_single_vault_txs_required": (
                (2 if _needs_proof_refresh(top_fee_vault, g) else 1) if top_fee_vault else 0
            ),
            "fleet_fee_positive_vaults_count": len(fee_positive_vaults),
            "fleet_post_refresh_settleable_fees_eth": round(total_post_refresh_settleable_eth, 6),
            "fleet_post_refresh_settleable_fees_usd": round(total_post_refresh_settleable_eth * eth_usd, 2),
            "fleet_txs_required_all_fee_positive": fleet_txs_required,
            "gas_economic_threshold_eth": GAS_ECONOMIC_FEE_THRESHOLD_ETH,
            "fleet_gas_economic_vaults_count": len(gas_economic_fee_vaults),
            "fleet_gas_economic_settleable_fees_eth": round(gas_econ_fee_eth, 6),
            "fleet_gas_economic_settleable_fees_usd": round(gas_econ_fee_eth * eth_usd, 2),
            "fleet_txs_required_gas_economic": gas_econ_txs_required,
        },
        "health_and_freshness_counts": {
            "stale_onchain_reports": len(stale_vaults),
            "fresh_onchain_reports": len(vaults) - len(stale_vaults),
            "stale_ratio_pct": round(100.0 * len(stale_vaults) / max(1, len(vaults)), 2),
            "active_steth_minting_vaults": len(minting_vaults),
            "substantive_steth_minting_vaults": len(substantive_minting_vaults),
            "dust_steth_minting_vaults": len(dust_minting_vaults),
            "beacon_deposits_paused_vaults": len(paused_vaults),
            "pending_disconnect_vaults": len(pending_disconnect_vaults),
            "fee_obligation_ge_1eth_vaults": len(fee_blocked_vaults),
            "active_quarantined_vaults": len(active_unexpired_quar_vaults),
            "active_unexpired_quarantined_vaults": len(active_unexpired_quar_vaults),
            "expired_pending_release_quarantined_vaults": len(expired_pending_quar_vaults),
            "unhealthy_vaults": len(unhealthy_vaults),
            "jailed_vaults": len(jailed_vaults),
        },
        "deposit_paused_and_fee_obligated_vaults": [
            {
                "vault": v["vault"],
                "liability_steth": _round_preserve_small(_exact_liability_steth(v, snap), 6),
                "beacon_chain_deposits_paused": bool(v.get("beacon_chain_deposits_paused", False)),
                "owner_deposit_pause_intent": bool(v.get("owner_deposit_pause_intent", False)),
                "is_pending_disconnect": bool(v.get("is_pending_disconnect", False)),
                "obligations_fees_to_settle_eth": float(v.get("obligations_fees_to_settle_eth", 0.0)),
                "post_refresh_settleable_lido_fees_eth": round(_post_refresh_settleable_wei(v) / 1e18, 6),
                "available_balance_eth": float(v.get("available_balance_eth", 0.0)),
                "is_report_fresh": bool(v["is_report_fresh"]),
                "staleness_days": round(float(v["staleness_seconds"]) / 86400.0, 2),
            }
            for v in vaults
            if v.get("beacon_chain_deposits_paused")
            or float(v.get("obligations_fees_to_settle_eth", 0.0)) >= 1.0
            or float(v.get("post_refresh_unsettled_lido_fees_eth", 0.0)) >= 1.0
        ],
        "top_stale_vaults_needing_proof_refresh": stale_table[:10],
        "active_quarantines": active_unexpired_list,
        "active_unexpired_quarantines": active_unexpired_list,
        "expired_pending_release_quarantines": expired_pending_list,
    }


def audit_stvaults_history(snap: dict[str, Any]) -> dict[str, Any]:
    """Analyze the 14-frame cryptographically verified LazyOracle prevTreeCID IPFS Merkle history."""
    hist = snap.get("ipfs_history") or []
    eth_usd = float(snap["eth_usd_chainlink"])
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

    all_have_per_vault_fees = all(
        isinstance(f.get("vault_cumulative_lido_fees_wei"), dict) for f in hist
    )
    disconnected_vaults: set[str] = set()
    connected_vaults: set[str] = set()
    if len(hist) <= 1:
        fee_accrued_eth = 0.0
        daily_fee_rate_eth = 0.0
        accounting_mode = (
            "PER_VAULT_PAIRWISE_INTERSECTION"
            if all_have_per_vault_fees
            else "LEGACY_FLEET_DELTA_COMPOSITION_GUARDED"
        )
    elif all_have_per_vault_fees:
        accrued_wei = 0
        for prev_f, curr_f in itertools.pairwise(hist):
            prev_map = prev_f["vault_cumulative_lido_fees_wei"]
            curr_map = curr_f["vault_cumulative_lido_fees_wei"]
            for addr in prev_map.keys() & curr_map.keys():
                accrued_wei += int(curr_map[addr]) - int(prev_map[addr])
            disconnected_vaults.update(prev_map.keys() - curr_map.keys())
            connected_vaults.update(curr_map.keys() - prev_map.keys())
        fee_accrued_eth = round(accrued_wei / 1e18, 6)
        daily_fee_rate_eth = round(fee_accrued_eth / span_days, 6) if span_days > 0 else 0.0
        accounting_mode = "PER_VAULT_PAIRWISE_INTERSECTION"
    else:
        accrued_eth_accum = 0.0
        measured_days = 0.0
        for prev_f, curr_f in itertools.pairwise(hist):
            dt_days = max(0.0, (curr_f["timestamp"] - prev_f["timestamp"]) / 86400.0)
            prev_map = prev_f.get("vault_cumulative_lido_fees_wei")
            curr_map = curr_f.get("vault_cumulative_lido_fees_wei")
            if isinstance(prev_map, dict) and isinstance(curr_map, dict):
                step_wei = sum(
                    int(curr_map[addr]) - int(prev_map[addr])
                    for addr in prev_map.keys() & curr_map.keys()
                )
                accrued_eth_accum += step_wei / 1e18
                measured_days += dt_days
                disconnected_vaults.update(prev_map.keys() - curr_map.keys())
                connected_vaults.update(curr_map.keys() - prev_map.keys())
            elif int(curr_f["vaults_count"]) == int(prev_f["vaults_count"]):
                accrued_eth_accum += float(curr_f["total_cumulative_lido_fees_eth"]) - float(
                    prev_f["total_cumulative_lido_fees_eth"]
                )
                measured_days += dt_days
        fee_accrued_eth = round(accrued_eth_accum, 6)
        daily_fee_rate_eth = round(fee_accrued_eth / measured_days, 6) if measured_days > 0 else 0.0
        accounting_mode = "LEGACY_FLEET_DELTA_COMPOSITION_GUARDED"

    annualized_fee_run_rate_eth = round(daily_fee_rate_eth * 365.0, 4)
    total_leaves_verified = sum(int(f["leaves_merkle_verified"]) for f in hist)

    max_daily_outflow_eth = 0.0
    max_outflow_date = ""
    for prev_f, curr_f in itertools.pairwise(hist):
        d_eth = round(curr_f["total_ipfs_value_eth"] - prev_f["total_ipfs_value_eth"], 4)
        if d_eth < max_daily_outflow_eth:
            max_daily_outflow_eth = d_eth
            max_outflow_date = curr_f["date_utc"]

    public_frames = [
        {k: v for k, v in f.items() if k != "vault_cumulative_lido_fees_wei"}
        for f in hist
    ]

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
        "fee_accrual_accounting_mode": accounting_mode,
        "vaults_disconnected_over_window": len(disconnected_vaults),
        "vaults_connected_over_window": len(connected_vaults),
        "lido_fees_accrued_over_window_eth": fee_accrued_eth,
        "daily_lido_fee_accrual_eth": daily_fee_rate_eth,
        "annualized_lido_fee_run_rate_eth": annualized_fee_run_rate_eth,
        "annualized_lido_fee_run_rate_usd": round(annualized_fee_run_rate_eth * eth_usd, 2),
        "largest_single_frame_tvl_change_eth": max_daily_outflow_eth,
        "largest_single_frame_change_date": max_outflow_date,
        "frames": public_frames,
    }


def audit_vault_rebalance_and_tier_risk(snap: dict[str, Any]) -> dict[str, Any]:
    """Compute Forced-Rebalance drawdown buffers, debt HHI concentration, and OperatorGrid tier sync."""
    vaults = snap["vaults"]
    share_rate = float(snap.get("core_steth", {}).get("steth_per_wsteth_rate", 1.0))

    vault_debts = {id(v): _exact_liability_steth(v, snap) for v in vaults}
    total_debt = sum(vault_debts.values())
    total_tvl = sum(float(v["onchain_total_value_eth"]) for v in vaults)

    debt_shares_pct = [
        (vault_debts[id(v)] / total_debt) * 100.0
        for v in vaults
        if total_debt > 0.0 and _has_liability(v)
    ]
    debt_hhi = round(sum((s / 100.0) ** 2 for s in debt_shares_pct) * 10_000, 1) if debt_shares_pct else 0.0
    max_single_vault_debt_pct = round(max(debt_shares_pct), 2) if debt_shares_pct else 0.0

    profiles = []
    for v in sorted(
        vaults,
        key=lambda x: (_liability_shares_wei(x), vault_debts[id(x)], float(x["onchain_total_value_eth"])),
        reverse=True,
    ):
        tv = float(v["onchain_total_value_eth"])
        has_debt = _has_liability(v)
        exact_debt = vault_debts[id(v)]
        is_dust_liability = has_debt and (exact_debt < DUST_LIABILITY_THRESHOLD_STETH)
        frt_bp = int(v["forced_rebalance_threshold_bp"])
        rr_bp = int(v["reserve_ratio_bp"])

        if has_debt:
            denom = max(1e-9, 1.0 - (frt_bp / 10_000.0))
            tv_trigger_eth = exact_debt / denom
            signed_eth_buffer = tv - tv_trigger_eth
            if tv <= 0.0:
                is_insolvent = True
                eff_reserve_bp = -10_000.0
                buffer_above_frt_bp = round(eff_reserve_bp - frt_bp, 2)
                max_eth_loss_before_rebalance = signed_eth_buffer
                max_pct_drop_before_rebalance = -100.0
            else:
                is_insolvent = tv < exact_debt
                eff_reserve_bp = round(((tv - exact_debt) / tv) * 10_000.0, 2)
                buffer_above_frt_bp = round(eff_reserve_bp - frt_bp, 2)
                max_eth_loss_before_rebalance = signed_eth_buffer
                max_pct_drop_before_rebalance = (signed_eth_buffer / tv) * 100.0
        else:
            is_insolvent = False
            eff_reserve_bp = 10_000.0
            buffer_above_frt_bp = round(10_000.0 - frt_bp, 2)
            tv_trigger_eth = 0.0
            max_eth_loss_before_rebalance = tv
            max_pct_drop_before_rebalance = 100.0

        liab_shares_val = _liability_shares_wei(v) / 1e18
        share_limit_shares = float(v.get("share_limit_shares", 0.0))
        conn_share_util_pct = (
            round((liab_shares_val / share_limit_shares) * 100.0, 2)
            if share_limit_shares > 0.0
            else 0.0
        )

        # OperatorGrid effective share limit & jail status (H4)
        if v.get("effective_share_limit_steth") is not None:
            eff_limit_steth = float(v["effective_share_limit_steth"])
        elif v.get("effective_share_limit_wei") is not None:
            eff_limit_steth = (int(v["effective_share_limit_wei"]) / 1e18) * share_rate
        else:
            eff_limit_steth = share_limit_shares * share_rate

        is_in_jail = bool(v.get("is_in_jail", False))
        if eff_limit_steth > 0.0:
            eff_limit_util_pct = round((exact_debt / eff_limit_steth) * 100.0, 2)
        elif has_debt:
            eff_limit_util_pct = 100.0
        else:
            eff_limit_util_pct = 0.0

        # Full 5-parameter OperatorGrid tier sync (ratios + fees) (H4)
        og_rr = int(v.get("operator_grid_tier_reserve_ratio_bp", rr_bp))
        og_frt = int(v.get("operator_grid_tier_forced_rebalance_bp", frt_bp))
        tier_ratios_synced = bool(
            v.get("tier_ratios_synced", (rr_bp == og_rr and frt_bp == og_frt))
        )
        conn_infra = int(v.get("conn_infra_fee_bp", v.get("infra_fee_bp", 0)))
        conn_liq = int(v.get("conn_liquidity_fee_bp", v.get("liquidity_fee_bp", 0)))
        conn_res = int(v.get("conn_reservation_fee_bp", v.get("reservation_fee_bp", 0)))
        tier_infra = int(v.get("tier_infra_fee_bp", conn_infra))
        tier_liq = int(v.get("tier_liquidity_fee_bp", conn_liq))
        tier_res = int(v.get("tier_reservation_fee_bp", conn_res))
        tier_fees_synced = bool(
            v.get(
                "tier_fees_synced",
                (conn_infra == tier_infra and conn_liq == tier_liq and conn_res == tier_res),
            )
        )
        tier_parameters_synced = bool(
            v.get("tier_parameters_synced", tier_ratios_synced and tier_fees_synced)
        )

        profiles.append(
            {
                "vault": v["vault"],
                "node_operator": v["node_operator"],
                "operator_grid_tier_operator": v.get("operator_grid_tier_operator", v["node_operator"]),
                "tier_id": v["tier_id"],
                "total_value_eth": tv,
                "tvl_share_pct": round((tv / total_tvl) * 100.0, 2) if total_tvl > 0.0 else 0.0,
                "has_liability": has_debt,
                "is_dust_liability": is_dust_liability,
                "is_insolvent": is_insolvent,
                "is_in_jail": is_in_jail,
                "liability_shares_wei": str(_liability_shares_wei(v)),
                "liability_steth": _round_preserve_small(exact_debt, 6),
                "debt_share_pct": round((exact_debt / total_debt) * 100.0, 2) if total_debt > 0.0 else 0.0,
                "connection_share_limit_utilization_pct": conn_share_util_pct,
                "effective_share_limit_steth": round(eff_limit_steth, 4),
                "effective_share_limit_utilization_pct": eff_limit_util_pct,
                "connection_reserve_ratio_bp": rr_bp,
                "forced_rebalance_threshold_bp": frt_bp,
                "operator_grid_tier_reserve_ratio_bp": og_rr,
                "tier_ratios_synced": tier_ratios_synced,
                "tier_fees_synced": tier_fees_synced,
                "tier_parameters_synced": tier_parameters_synced,
                "connection_nominal_gap_bp": rr_bp - frt_bp,
                "effective_equity_reserve_bp": eff_reserve_bp,
                "buffer_above_forced_rebalance_bp": buffer_above_frt_bp,
                "rebalance_trigger_value_eth": _round_preserve_small(tv_trigger_eth, 4),
                "eth_loss_to_forced_rebalance": round(max_eth_loss_before_rebalance, 4),
                "pct_drawdown_to_forced_rebalance": round(max_pct_drop_before_rebalance, 3),
                "beacon_chain_deposits_paused": bool(v.get("beacon_chain_deposits_paused", False)),
                "obligations_fees_to_settle_eth": float(v.get("obligations_fees_to_settle_eth", 0.0)),
                "post_refresh_settleable_lido_fees_eth": round(_post_refresh_settleable_wei(v) / 1e18, 6),
                "is_report_fresh": bool(v["is_report_fresh"]),
                "staleness_days": round(float(v["staleness_seconds"]) / 86400.0, 2),
            }
        )

    minting_profiles = [p for p in profiles if p["has_liability"]]
    substantive_profiles = [p for p in minting_profiles if not p["is_dust_liability"]]
    dust_profiles = [p for p in minting_profiles if p["is_dust_liability"]]

    return {
        "layer": "OBSERVED_ONCHAIN_FACT",
        "block_number": snap["block_number"],
        "concentration_metrics": {
            "total_stvaults_tvl_eth": round(total_tvl, 4),
            "total_minted_steth": round(total_debt, 4),
            "debt_herfindahl_hirschman_index": debt_hhi,
            "top1_vault_debt_concentration_pct": max_single_vault_debt_pct,
            "active_minting_vaults": len(minting_profiles),
            "substantive_steth_minting_vaults": len(substantive_profiles),
            "dust_steth_minting_vaults": len(dust_profiles),
            "unsynced_tier_parameter_vaults": len([p for p in profiles if not p["tier_parameters_synced"]]),
            "unsynced_tier_ratio_vaults": len([p for p in profiles if not p["tier_ratios_synced"]]),
            "unsynced_tier_fee_vaults": len([p for p in profiles if not p["tier_fees_synced"]]),
            "jailed_vaults": len([p for p in profiles if p["is_in_jail"]]),
        },
        "minting_vaults_rebalance_buffers": minting_profiles,
        "largest_unleveraged_vaults": [p for p in profiles if not p["has_liability"]][:6],
    }


def prepare_lazy_oracle_proof_tx(
    snap: dict[str, Any],
    vault_address: str | None = None,
    include_fee_settlement: bool = True,
) -> dict[str, Any]:
    """Prepare unsigned LazyOracle.updateVaultData (+ optional VaultHub.settleLidoFees) Safe batch."""
    vaults = snap["vaults"]
    g = snap["stvaults_global"]
    eth_usd = float(snap["eth_usd_chainlink"])

    # Always validate & EIP-55 checksum target contracts even when refresh=False (M2, C3)
    lazy_addr = _to_checksum_address(g.get("lazy_oracle", LAZY_ORACLE_ADDRESS))
    vh_addr = _to_checksum_address(g.get("vault_hub", VAULT_HUB_ADDRESS))

    # Strict input validation: check `is not None` so "" raises ValueError instead of falling back (M2)
    if vault_address is not None:
        if not isinstance(vault_address, str) or not vault_address.strip():
            raise ValueError(f"Invalid 20-byte Ethereum address: {vault_address!r}")
        normalized_target = _to_checksum_address(vault_address.strip())
        target_lower = normalized_target.lower()
        matches = [v for v in vaults if v["vault"].lower() == target_lower]
        if not matches:
            raise ValueError(
                f"Vault {normalized_target} not found among {len(vaults)} connected Mainnet stVaults"
            )
        v = matches[0]
    else:
        stale = [
            x
            for x in vaults
            if _needs_proof_refresh(x, g) and (x.get("ipfs_leaf") or {}).get("in_latest_tree")
        ]
        in_tree = [x for x in vaults if (x.get("ipfs_leaf") or {}).get("in_latest_tree")]
        candidates = sorted(
            stale or in_tree or vaults,
            key=lambda x: (_exact_liability_steth(x, snap), float(x["onchain_total_value_eth"])),
            reverse=True,
        )
        if not candidates:
            raise ValueError("No connected stVaults found in snapshot")
        v = candidates[0]

    vault_addr = _to_checksum_address(v["vault"])
    lf = v.get("ipfs_leaf") or {}
    if not lf.get("in_latest_tree") or not lf.get("merkle_verified"):
        raise ValueError(f"Vault {vault_addr} has no verified Merkle leaf in current LazyOracle tree")

    # Mandatory cryptographic re-verification even on refresh=False cached snapshots (M2)
    tree_root = g.get("lazy_oracle_tree_root", "")
    ipfs_tv_wei = int(lf["ipfs_total_value_wei"])
    ipfs_fees_wei = int(lf["ipfs_cumulative_lido_fees_wei"])
    ipfs_liab_wei = int(lf["ipfs_liability_shares_wei"])
    ipfs_max_liab_wei = int(lf["ipfs_max_liability_shares_wei"])
    ipfs_slash_wei = int(lf["ipfs_slashing_reserve_wei"])
    proof_list = list(lf.get("proof") or [])

    recomputed_leaf = compute_oz_leaf_hash(
        vault_addr,
        ipfs_tv_wei,
        ipfs_fees_wei,
        ipfs_liab_wei,
        ipfs_max_liab_wei,
        ipfs_slash_wei,
    )
    recomputed_leaf_hex = "0x" + recomputed_leaf.hex()
    cached_leaf_hash = lf.get("leaf_hash") or ""
    if cached_leaf_hash and cached_leaf_hash.lower() != recomputed_leaf_hex.lower():
        raise ValueError(
            f"Vault {vault_addr} cached leaf_hash {cached_leaf_hash} mismatches recomputed {recomputed_leaf_hex}"
        )
    if not verify_oz_merkle_proof(proof_list, tree_root, recomputed_leaf):
        raise ValueError(
            f"Vault {vault_addr} failed offline cryptographic OZ Merkle proof verification against tree_root {tree_root}"
        )

    # Gate proof refresh & fee settlement strictly per VaultHub/LazyOracle Solidity rules (C1, H3)
    needs_proof_refresh = _needs_proof_refresh(v, g)
    is_pending_disconnect = bool(v.get("is_pending_disconnect", False))
    report_freshness_window_ok = bool(g.get("report_freshness_window_ok", True))
    update_sim_ok = bool(
        v.get("update_vault_data_sim_ok", lf.get("update_vault_data_eth_call_ok", True))
    )
    direct_settle_ok = bool(v.get("settle_lido_fees_direct_eth_call_ok", True))

    if needs_proof_refresh:
        settleable_wei = _post_refresh_settleable_wei(v)
    else:
        if v.get("unsettled_lido_fees_wei") is not None:
            unsettled_wei = int(v["unsettled_lido_fees_wei"])
            if v.get("available_balance_eth") is not None:
                avail_wei = round(float(v["available_balance_eth"]) * 1e18)
                settleable_wei = min(unsettled_wei, avail_wei)
            else:
                settleable_wei = unsettled_wei
        elif v.get("post_refresh_settleable_lido_fees_wei") is not None:
            settleable_wei = int(v["post_refresh_settleable_lido_fees_wei"])
        else:
            settleable_wei = round(
                float(
                    v.get(
                        "settleable_lido_fees_eth",
                        v.get("post_refresh_settleable_lido_fees_eth", 0.0),
                    )
                )
                * 1e18
            )

    can_settle_fees = bool(
        include_fee_settlement
        and (not is_pending_disconnect)
        and report_freshness_window_ok
        and (not needs_proof_refresh or update_sim_ok)
        and (needs_proof_refresh or direct_settle_ok)
        and settleable_wei > 0
    )

    no_action_needed = (not needs_proof_refresh) and (not can_settle_fees)
    single_vault_settleable_eth = round(settleable_wei / 1e18, 6)

    if no_action_needed:
        calldata: str | None = None
        settle_calldata: str | None = None
        safe_json: dict[str, Any] | None = None
        ledger_cmd: str | None = None
        sim_passed = True
    else:
        sim_passed = update_sim_ok if needs_proof_refresh else direct_settle_ok
        calldata = (
            encode_update_vault_data_calldata(
                vault_addr,
                ipfs_tv_wei,
                ipfs_fees_wei,
                ipfs_liab_wei,
                ipfs_max_liab_wei,
                ipfs_slash_wei,
                proof_list,
            )
            if needs_proof_refresh
            else None
        )
        settle_calldata = encode_settle_lido_fees_calldata(vault_addr) if can_settle_fees else None
        safe_json = build_safe_tx_builder_json(
            vault_addr,
            ipfs_tv_wei,
            ipfs_fees_wei,
            ipfs_liab_wei,
            ipfs_max_liab_wei,
            ipfs_slash_wei,
            proof_list,
            lazy_oracle=lazy_addr,
            vault_hub=vh_addr,
            include_update_vault_data=needs_proof_refresh,
            include_settle_lido_fees=can_settle_fees,
            chain_id=snap["chain_id"],
        )
        proof_arg = "[" + ",".join(proof_list) + "]"
        cmds = []
        if needs_proof_refresh:
            cmds.append(
                f"cast send --ledger --rpc-url https://ethereum-rpc.publicnode.com {lazy_addr} "
                f'"updateVaultData(address,uint256,uint256,uint256,uint256,uint256,bytes32[])" '
                f"{vault_addr} {ipfs_tv_wei} {ipfs_fees_wei} "
                f'{ipfs_liab_wei} {ipfs_max_liab_wei} {ipfs_slash_wei} "{proof_arg}"'
            )
        if can_settle_fees:
            cmds.append(
                f"cast send --ledger --rpc-url https://ethereum-rpc.publicnode.com {vh_addr} "
                f'"settleLidoFees(address)" {vault_addr}'
            )
        ledger_cmd = " && ".join(cmds)

    # Single-vault vs fleet-wide settlement context (H5)
    fleet_fee_positive = [x for x in vaults if _post_refresh_settleable_wei(x) > 0]
    fleet_gas_economic = [
        x
        for x in fleet_fee_positive
        if (_post_refresh_settleable_wei(x) / 1e18) >= GAS_ECONOMIC_FEE_THRESHOLD_ETH
    ]
    fleet_settleable_eth = sum(_post_refresh_settleable_wei(x) for x in fleet_fee_positive) / 1e18
    fleet_gas_econ_eth = sum(_post_refresh_settleable_wei(x) for x in fleet_gas_economic) / 1e18

    return {
        "layer": "UNSIGNED_CALLDATA_LIVE_SIMULATED",
        "custody": "ZERO_KEYS_UNSIGNED_ONLY",
        "vault": vault_addr,
        "no_action_needed": no_action_needed,
        "merkle_proof_reverified_offline": True,
        "was_stale_onchain": needs_proof_refresh,
        "staleness_days": round(float(v["staleness_seconds"]) / 86400.0, 2),
        "is_pending_disconnect": is_pending_disconnect,
        "report_freshness_window_ok": report_freshness_window_ok,
        "liability_steth": _round_preserve_small(_exact_liability_steth(v, snap), 6),
        "beacon_chain_deposits_paused": bool(v.get("beacon_chain_deposits_paused", False)),
        "available_balance_eth": float(v.get("available_balance_eth", 0.0)),
        "post_refresh_settleable_lido_fees_eth": single_vault_settleable_eth,
        "single_vault_settleable_lido_fees_wei": str(settleable_wei),
        "single_vault_settleable_lido_fees_eth": single_vault_settleable_eth,
        "single_vault_settleable_lido_fees_usd": round((settleable_wei / 1e18) * eth_usd, 2),
        "fleet_fee_settlement_context": {
            "fleet_fee_positive_vaults_count": len(fleet_fee_positive),
            "fleet_post_refresh_settleable_lido_fees_eth": round(fleet_settleable_eth, 6),
            "fleet_post_refresh_settleable_lido_fees_usd": round(fleet_settleable_eth * eth_usd, 2),
            "gas_economic_threshold_eth": GAS_ECONOMIC_FEE_THRESHOLD_ETH,
            "fleet_gas_economic_vaults_count": len(fleet_gas_economic),
            "fleet_gas_economic_settleable_lido_fees_eth": round(fleet_gas_econ_eth, 6),
            "fleet_gas_economic_settleable_lido_fees_usd": round(fleet_gas_econ_eth * eth_usd, 2),
        },
        "includes_proof_refresh_tx": needs_proof_refresh,
        "includes_permissionless_fee_settlement_tx": can_settle_fees,
        "lazy_oracle_contract": lazy_addr,
        "vault_hub_contract": vh_addr,
        "report_cid": g["lazy_oracle_report_cid"],
        "tree_root": tree_root,
        "tree_index": lf["tree_index"],
        "leaf_hash": recomputed_leaf_hex,
        "merkle_proof_length": len(proof_list),
        "mainnet_eth_call_simulation_passed": sim_passed,
        "unsigned_calldata": calldata,
        "unsigned_settle_lido_fees_calldata": settle_calldata,
        "hardware_wallet_cli_template": ledger_cmd,
        "safe_tx_builder_v1_json": safe_json,
    }


def _venue_valid_points(grid: list[dict[str, Any]], venue: str) -> list[tuple[float, float]]:
    """Extract contiguous verified (input_steth, eth_out) points without fabricating monotonic floors."""
    pts: list[tuple[float, float]] = [(0.0, 0.0)]
    for row in sorted(grid, key=lambda r: float(r["input_steth"])):
        x = float(row["input_steth"])
        if x <= pts[-1][0]:
            continue
        v = row["venues"].get(venue) or {}
        eth_out = float(v.get("eth_out") or 0.0)
        if not v.get("available") or not math.isfinite(eth_out) or eth_out <= 0.0:
            break
        pts.append((x, eth_out))
    return pts


def _venue_effective_points(
    grid: list[dict[str, Any]],
    venue: str,
    min_marginal_rate: float = MIN_EFFECTIVE_MARGINAL_RATE,
) -> list[tuple[float, float]]:
    """Trim trailing exhausted tail segments where marginal dy/dx falls below min_marginal_rate."""
    pts = _venue_valid_points(grid, venue)
    while len(pts) >= 2:
        x0, y0 = pts[-2]
        x1, y1 = pts[-1]
        slope = (y1 - y0) / (x1 - x0) if x1 > x0 else 0.0
        if slope < min_marginal_rate:
            pts.pop()
        else:
            break
    return pts


def _interp_pts(pts: list[tuple[float, float]], amount_steth: float) -> float:
    """Piecewise-linear evaluation on a venue's observed (input_steth, eth_out) breakpoints."""
    if amount_steth <= 0.0 or len(pts) <= 1:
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


def _interp_venue_output(grid: list[dict[str, Any]], venue: str, amount_steth: float) -> float:
    """Piecewise-linear interpolation strictly bounded by a venue's verified non-reverting domain."""
    return _interp_pts(_venue_valid_points(grid, venue), amount_steth)


def _estimate_dex_gas_units(active_venues: set[str] | frozenset[str]) -> int:
    if not active_venues:
        return 0
    gas = sum(VENUE_SWAP_GAS.get(v, 150_000) for v in active_venues)
    if active_venues & WSTETH_VENUES:
        gas += WSTETH_WRAP_GAS
    if active_venues & WETH_VENUES:
        gas += WETH_WITHDRAW_GAS
    return gas


def _solve_mode_exact_dp(
    pts_by_venue: dict[str, list[tuple[float, float]]],
    mode_venues: list[str],
    target: float,
    gas_price_gwei: float,
) -> tuple[float, dict[str, float]]:
    """Exact globally optimal allocation for a venue subset via the piecewise-linear Breakpoint Theorem.

    In any optimal allocation of sum_v h_v(x_v) subject to sum x_v = target where each h_v is
    piecewise linear with a possible fixed-cost jump at 0, at most one venue r sits strictly
    inside a segment while every other venue v != r sits exactly on a breakpoint in B_v.
    """
    active_list = [v for v in mode_venues if len(pts_by_venue[v]) > 1 and pts_by_venue[v][-1][0] > 0.0]
    if not active_list or target <= 0.0:
        return (0.0, {v: 0.0 for v in mode_venues})

    total_mode_cap = sum(pts_by_venue[v][-1][0] for v in active_list)
    if total_mode_cap < target - 1e-9:
        return (-math.inf, {v: 0.0 for v in mode_venues})

    swap_gas_eth = {v: VENUE_SWAP_GAS.get(v, 150_000) * gas_price_gwei * 1e-9 for v in active_list}
    best_obj = -math.inf
    best_alloc: dict[str, float] = {v: 0.0 for v in mode_venues}

    # Order venues by fewest breakpoints first for compact DP state tables
    ordered = sorted(active_list, key=lambda v: len(pts_by_venue[v]))

    for r in ordered:
        others = [v for v in ordered if v != r]
        cap_r = pts_by_venue[r][-1][0]

        # Suffix max capacities for exact reachability pruning
        rem_caps: list[float] = [cap_r] * (len(others) + 1)
        for idx in range(len(others) - 1, -1, -1):
            rem_caps[idx] = rem_caps[idx + 1] + pts_by_venue[others[idx]][-1][0]

        # dp maps rounded sum_x -> (best_net_val, exact_sum_x, tuple_of_allocs)
        dp: dict[float, tuple[float, float, tuple[float, ...]]] = {0.0: (0.0, 0.0, ())}
        for idx, v in enumerate(others):
            pts_v = pts_by_venue[v]
            sg_v = swap_gas_eth[v]
            rem_after = rem_caps[idx + 1]
            # Only breakpoints <= target are feasible
            bp_v = [(x, (y - sg_v if x > 0.0 else 0.0)) for x, y in pts_v if x <= target + 1e-12]
            next_dp: dict[float, tuple[float, float, tuple[float, ...]]] = {}
            for cur_val, cur_x, cur_allocs in dp.values():
                for bx, bval in bp_v:
                    nx = cur_x + bx
                    if nx > target + 1e-12:
                        continue
                    if nx + rem_after < target - 1e-9:
                        continue
                    nv = cur_val + bval
                    key = round(nx, 9)
                    prev = next_dp.get(key)
                    if prev is None or nv > prev[0]:
                        next_dp[key] = (nv, nx, cur_allocs + (bx,))
            dp = next_dp
            if not dp:
                break

        pts_r = pts_by_venue[r]
        sg_r = swap_gas_eth[r]
        for val_others, sum_others, allocs_others in dp.values():
            rem = target - sum_others
            if rem < -1e-12 or rem > cap_r + 1e-12:
                continue
            xr = min(cap_r, max(0.0, rem))
            if xr <= target * 1e-15:
                xr = 0.0
            val_r = (_interp_pts(pts_r, xr) - sg_r) if xr > 0.0 else 0.0
            tot_val = val_others + val_r
            if tot_val > best_obj:
                best_obj = tot_val
                cand = {v: 0.0 for v in mode_venues}
                for v_o, x_o in zip(others, allocs_others, strict=True):
                    cand[v_o] = x_o
                cand[r] = xr
                best_alloc = cand

    return best_obj, best_alloc


def _solve_optimal_dex_split(
    grid: list[dict[str, Any]],
    total_steth: float,
    gas_price_gwei: float = 0.0,
    min_marginal_rate: float = MIN_EFFECTIVE_MARGINAL_RATE,
) -> dict[str, Any]:
    """Exact non-concave piecewise-linear multi-DEX split optimizer with L1 gas/wrap pruning."""
    eff_pts = {v: _venue_effective_points(grid, v, min_marginal_rate=min_marginal_rate) for v in DEX_VENUES}
    total_cap = sum(eff_pts[v][-1][0] for v in DEX_VENUES)
    target = min(float(total_steth), total_cap)
    unallocated_raw = max(0.0, float(total_steth) - target)

    alloc = {v: 0.0 for v in DEX_VENUES}
    if target > 0.0:
        if gas_price_gwei <= 0.0:
            _obj, best_sub = _solve_mode_exact_dp(eff_pts, list(DEX_VENUES), target, 0.0)
            alloc.update(best_sub)
        else:
            # Exact 3-regime wrapper-gas decomposition:
            # Mode 0: Curve only (0 wrap/unwrap gas)
            # Mode 1: Curve + Fluid (WSTETH_WRAP_GAS)
            # Mode 2: All 5 venues (WSTETH_WRAP_GAS + WETH_WITHDRAW_GAS)
            modes: list[tuple[list[str], int]] = [
                (["curve_legacy_steth_eth", "curve_ng_steth_eth"], 0),
                (["curve_legacy_steth_eth", "curve_ng_steth_eth", "fluid_wsteth_eth"], WSTETH_WRAP_GAS),
                (list(DEX_VENUES), WSTETH_WRAP_GAS + WETH_WITHDRAW_GAS),
            ]
            best_net = -math.inf
            best_alloc = {v: 0.0 for v in DEX_VENUES}
            for mode_venues, wrap_gas in modes:
                mode_cap = sum(eff_pts[v][-1][0] for v in mode_venues)
                if mode_cap < target - 1e-9:
                    continue
                mode_obj, mode_alloc = _solve_mode_exact_dp(eff_pts, mode_venues, target, gas_price_gwei)
                if not math.isfinite(mode_obj):
                    continue
                # Compute exact true net output for this candidate (avoiding over-penalizing unused wrappers)
                active_set = {v for v, amt in mode_alloc.items() if amt > 0.0}
                gross_cand = sum(_interp_pts(eff_pts[v], mode_alloc[v]) for v in active_set)
                true_gas_eth = _estimate_dex_gas_units(active_set) * gas_price_gwei * 1e-9
                # Mode bound check uses mode_obj - wrap_gas_eth; also verify true net for tie consistency
                _ = wrap_gas
                true_net = gross_cand - true_gas_eth
                if true_net > best_net:
                    best_net = true_net
                    best_alloc = {v: mode_alloc.get(v, 0.0) for v in DEX_VENUES}
            alloc = best_alloc

    # Evaluate output on unrounded alloc[v] > 0.0 BEFORE display rounding (M4)
    active_venues: set[str] = set()
    breakdown: dict[str, dict[str, Any]] = {}
    total_eth_out = 0.0
    for v in DEX_VENUES:
        amt = alloc[v]
        if amt > 0.0:
            active_venues.add(v)
            out = _interp_pts(eff_pts[v], amt)
            total_eth_out += out
            breakdown[v] = {
                "allocated_steth": _round_preserve_small(amt, 4),
                "share_pct": round((amt / total_steth) * 100.0, 2) if total_steth > 0.0 else 0.0,
                "expected_eth_out": _round_preserve_small(out, 6),
            }

    gas_units = _estimate_dex_gas_units(active_venues)
    gas_cost_eth = gas_units * gas_price_gwei * 1e-9
    net_eth_out = total_eth_out - gas_cost_eth

    loss_eth = max(0.0, total_steth - total_eth_out)
    loss_bps = (loss_eth / total_steth) * 10_000.0 if total_steth > 0.0 else 0.0
    net_loss_eth = max(0.0, total_steth - net_eth_out)
    net_loss_bps = (net_loss_eth / total_steth) * 10_000.0 if total_steth > 0.0 else 0.0

    unallocated = _round_preserve_small(unallocated_raw, 6) if unallocated_raw > 1e-9 else 0.0

    result: dict[str, Any] = {
        "input_steth": _round_preserve_small(total_steth, 4),
        "optimal_split_eth_out": _round_preserve_small(total_eth_out, 6),
        "optimal_split_net_after_gas_eth_out": _round_preserve_small(net_eth_out, 6),
        "estimated_gas_units": gas_units,
        "estimated_gas_cost_eth": round(gas_cost_eth, 6),
        "gas_price_gwei": round(gas_price_gwei, 4),
        "instant_exit_loss_eth": _round_preserve_small(loss_eth, 6),
        "instant_exit_loss_bps": round(loss_bps, 2),
        "instant_exit_net_loss_bps": round(net_loss_bps, 2),
        "venue_allocations": breakdown,
    }
    if unallocated > 0.0:
        result["unallocated_beyond_verified_capacity_steth"] = unallocated
    return result


def _compute_usable_depth_under_bps(
    grid: list[dict[str, Any]],
    max_loss_bps: float = 50.0,
    min_marginal_rate: float = MIN_EFFECTIVE_MARGINAL_RATE,
) -> float:
    """Binary-search largest multi-DEX exit size whose gross average exit loss <= max_loss_bps."""
    eff_pts = {v: _venue_effective_points(grid, v, min_marginal_rate=min_marginal_rate) for v in DEX_VENUES}
    total_cap = sum(eff_pts[v][-1][0] for v in DEX_VENUES)
    if total_cap <= 0.0:
        return 0.0

    min_ratio = 1.0 - (max_loss_bps / 10_000.0)
    probe_lo = min(1.0, total_cap)
    s_lo = _solve_optimal_dex_split(grid, probe_lo, gas_price_gwei=0.0, min_marginal_rate=min_marginal_rate)
    if s_lo["optimal_split_eth_out"] / probe_lo < min_ratio:
        return 0.0

    s_hi = _solve_optimal_dex_split(grid, total_cap, gas_price_gwei=0.0, min_marginal_rate=min_marginal_rate)
    if s_hi["optimal_split_eth_out"] / total_cap >= min_ratio:
        return round(total_cap, 2)

    lo, hi = probe_lo, total_cap
    for _ in range(18):
        if hi - lo <= 1.0:
            break
        mid = 0.5 * (lo + hi)
        s_mid = _solve_optimal_dex_split(grid, mid, gas_price_gwei=0.0, min_marginal_rate=min_marginal_rate)
        if (s_mid["optimal_split_eth_out"] / mid) >= min_ratio:
            lo = mid
        else:
            hi = mid
    return round(lo, 2)


def _compute_optimal_hybrid_dex_amount(
    grid: list[dict[str, Any]],
    exit_size_steth: float,
    queue_opp_cost_rate: float,
    gas_price_gwei: float,
    min_marginal_rate: float = MIN_EFFECTIVE_MARGINAL_RATE,
) -> tuple[float, dict[str, Any]]:
    """Compute exact marginal-indifference hybrid split x_dex* where 1 - marginal_slope <= queue_opp_cost_rate.

    Maximizes V(x_dex) = F_net(x_dex) + (Q - x_dex)*(1 - c_wq) - wq_gas(Q - x_dex) over x_dex in [0, Q].
    """
    eff_pts = {v: _venue_effective_points(grid, v, min_marginal_rate=min_marginal_rate) for v in DEX_VENUES}
    keep_slope = 1.0 - queue_opp_cost_rate

    # Exact per-venue unconstrained surplus maximizer of f_v(x) - (1 - c_wq) * x on breakpoints B_v
    indiff_x_by_venue: dict[str, float] = {}
    for v in DEX_VENUES:
        pts_v = eff_pts[v]
        best_x = 0.0
        best_surplus = 0.0
        for bx, by in pts_v:
            surplus = by - keep_slope * bx
            if surplus > best_surplus + 1e-12:
                best_surplus = surplus
                best_x = bx
        indiff_x_by_venue[v] = best_x

    unconstrained_dex = sum(indiff_x_by_venue.values())
    total_cap = sum(eff_pts[v][-1][0] for v in DEX_VENUES)
    x_dex_cand = min(exit_size_steth, total_cap, unconstrained_dex)

    # Compare 3 clean economic candidates after gas: 0 (100% Queue), x_dex_cand (Hybrid), min(Q, cap) (100% DEX)
    def _eval_candidate(x_dex: float) -> tuple[float, dict[str, Any]]:
        x_q = max(0.0, exit_size_steth - x_dex)
        wq_nfts = math.ceil(x_q / WQ_MAX_STETH_PER_NFT) if x_q > 0.0 else 0
        wq_gas_eth = wq_nfts * WQ_TOTAL_GAS_PER_NFT * gas_price_gwei * 1e-9
        q_net_eth = x_q * (1.0 - queue_opp_cost_rate) - wq_gas_eth
        if x_dex > 0.0:
            dex_res = _solve_optimal_dex_split(
                grid, x_dex, gas_price_gwei=gas_price_gwei, min_marginal_rate=min_marginal_rate
            )
            dex_net_eth = float(dex_res["optimal_split_net_after_gas_eth_out"])
            dex_gross_eth = float(dex_res["optimal_split_eth_out"])
            dex_gas_eth = float(dex_res["estimated_gas_cost_eth"])
        else:
            dex_res = None
            dex_net_eth = 0.0
            dex_gross_eth = 0.0
            dex_gas_eth = 0.0
        total_net = dex_net_eth + q_net_eth
        combined_loss_bps = (
            max(0.0, (exit_size_steth - total_net) / exit_size_steth) * 10_000.0
            if exit_size_steth > 0.0
            else 0.0
        )
        return total_net, {
            "dex_steth": _round_preserve_small(x_dex, 4),
            "queue_steth": _round_preserve_small(x_q, 4),
            "queue_nft_requests_required": wq_nfts,
            "dex_gross_eth_out": _round_preserve_small(dex_gross_eth, 6),
            "dex_gas_cost_eth": round(dex_gas_eth, 6),
            "queue_gas_cost_eth": round(wq_gas_eth, 6),
            "combined_net_eth_equivalent": _round_preserve_small(total_net, 6),
            "combined_net_cost_bps": round(combined_loss_bps, 2),
            "dex_split": dex_res,
        }

    candidates_x = [0.0]
    if 0.0 < x_dex_cand < exit_size_steth:
        candidates_x.append(x_dex_cand)
    if total_cap >= exit_size_steth:
        candidates_x.append(exit_size_steth)
    elif total_cap > 0.0 and total_cap != x_dex_cand:
        candidates_x.append(total_cap)

    best_net = -math.inf
    best_x = 0.0
    best_info: dict[str, Any] = {}
    for cx in candidates_x:
        cnet, cinfo = _eval_candidate(cx)
        if cnet > best_net + 1e-12:
            best_net = cnet
            best_x = cx
            best_info = cinfo

    return best_x, best_info


def route_steth_exit_vs_queue(
    snap: dict[str, Any],
    exit_size_steth: float = 1000.0,
    estimated_queue_wait_days: float | None = None,
    staking_apr_pct: float | None = None,
    gas_price_gwei: float | None = None,
) -> dict[str, Any]:
    """Compare WithdrawalQueue 1:1 redemption backlog against optimal multi-DEX instant exit routing."""
    if not math.isfinite(exit_size_steth) or not (0.0 < exit_size_steth <= 1_000_000.0):
        raise ValueError("exit_size_steth must be a finite number in (0, 1000000]")
    if estimated_queue_wait_days is not None and (
        not math.isfinite(estimated_queue_wait_days) or not (0.0 <= estimated_queue_wait_days <= 3650.0)
    ):
        raise ValueError("estimated_queue_wait_days must be a finite number in [0, 3650]")
    if gas_price_gwei is not None and (
        not math.isfinite(gas_price_gwei) or not (0.0 <= gas_price_gwei <= 100_000.0)
    ):
        raise ValueError("gas_price_gwei must be a finite number in [0, 100000]")

    wq = snap["withdrawal_queue"]
    core = snap["core_steth"]
    res = snap["dex_spot_reserves"]
    grid = snap["dex_quote_grid"]
    eth_usd = float(snap["eth_usd_chainlink"])

    # Resolve staking APR: explicit caller > live 14d on-chain share-rate APR > fallback 2.85% (H6)
    if staking_apr_pct is not None:
        resolved_apr_pct = float(staking_apr_pct)
        apr_source = "caller_override"
    else:
        live_14d_apr = wq.get("live_14d_staking_apr_pct")
        if (
            live_14d_apr is not None
            and math.isfinite(float(live_14d_apr))
            and 0.0 <= float(live_14d_apr) <= 100.0
        ):
            resolved_apr_pct = float(live_14d_apr)
            apr_source = "live_14d_onchain_share_rate"
        else:
            resolved_apr_pct = DEFAULT_FALLBACK_APR_PCT
            apr_source = "default_fallback"

    if not math.isfinite(resolved_apr_pct) or not (0.0 <= resolved_apr_pct <= 100.0):
        raise ValueError("staking_apr_pct must be a finite number in [0, 100]")

    # Resolve L1 gas price (gwei): explicit caller > pinned block base_fee_gwei > 1.0 gwei (M1)
    if gas_price_gwei is not None:
        resolved_gas_gwei = float(gas_price_gwei)
    else:
        snap_base_fee = snap.get("base_fee_gwei")
        if snap_base_fee is not None and math.isfinite(float(snap_base_fee)) and float(snap_base_fee) >= 0.0:
            resolved_gas_gwei = float(snap_base_fee)
        else:
            resolved_gas_gwei = 1.0

    unfin = float(wq["unfinalized_steth"])
    buf = float(core["buffered_eth"])
    queue_to_buffer_ratio = round(unfin / max(1e-6, buf), 2)

    # Live WithdrawalQueue finalization rate & head wait telemetry (H6)
    live_rate_raw = wq.get("trailing_finalization_eth_per_day")
    if live_rate_raw is not None and math.isfinite(float(live_rate_raw)) and float(live_rate_raw) > 0.0:
        finalization_rate_eth_day = float(live_rate_raw)
        wait_rate_source = "live_trailing_finalization_rate"
    else:
        finalization_rate_eth_day = DEFAULT_FALLBACK_WQ_FINALIZATION_RATE_ETH_DAY
        wait_rate_source = "default_fallback_rate"

    head_wait_days = max(0.0, float(wq.get("head_unfinalized_wait_days") or 0.0))

    if estimated_queue_wait_days is not None:
        est_days = float(estimated_queue_wait_days)
    elif unfin + exit_size_steth > buf:
        raw_days = max(head_wait_days, max(0.0, unfin + exit_size_steth - buf) / finalization_rate_eth_day)
        est_days = round(min(3650.0, raw_days), 2)
    else:
        est_days = round(min(3650.0, max(head_wait_days, 1.0)), 2)

    # Unrounded opportunity cost rate + WithdrawalQueue NFT request/claim gas (H6, M1)
    queue_opp_cost_rate = (resolved_apr_pct / 100.0) * (est_days / 365.0)
    queue_opp_cost_bps = round(queue_opp_cost_rate * 10_000.0, 2)
    queue_opp_cost_eth = _round_preserve_small(exit_size_steth * queue_opp_cost_rate, 6)

    wq_nft_requests_required = math.ceil(exit_size_steth / WQ_MAX_STETH_PER_NFT)
    wq_gas_units = wq_nft_requests_required * WQ_TOTAL_GAS_PER_NFT
    wq_gas_cost_eth = wq_gas_units * resolved_gas_gwei * 1e-9
    queue_total_cost_eth = exit_size_steth * queue_opp_cost_rate + wq_gas_cost_eth
    queue_total_cost_bps = round((queue_total_cost_eth / exit_size_steth) * 10_000.0, 2)

    split_target = _solve_optimal_dex_split(grid, exit_size_steth, gas_price_gwei=resolved_gas_gwei)

    eff_pts_all = {v: _venue_effective_points(grid, v) for v in DEX_VENUES}
    verified_effective_capacity_steth = round(sum(eff_pts_all[v][-1][0] for v in DEX_VENUES), 2)

    single_venue_best_eth = max(
        (
            _interp_pts(eff_pts_all[v], exit_size_steth)
            if exit_size_steth <= eff_pts_all[v][-1][0] + 1e-12
            else 0.0
        )
        for v in DEX_VENUES
    )
    single_venue_best_net_eth = max(
        (
            _interp_pts(eff_pts_all[v], exit_size_steth)
            - _estimate_dex_gas_units({v}) * resolved_gas_gwei * 1e-9
            if exit_size_steth <= eff_pts_all[v][-1][0] + 1e-12
            else -math.inf
        )
        for v in DEX_VENUES
    )
    if not math.isfinite(single_venue_best_net_eth):
        single_venue_best_net_eth = 0.0

    split_gain_over_best_single_eth = round(
        max(0.0, float(split_target["optimal_split_eth_out"]) - single_venue_best_eth), 6
    )

    dex_loss_bps = float(split_target["instant_exit_loss_bps"])
    if resolved_apr_pct > 0.0:
        raw_breakeven = (dex_loss_bps / (resolved_apr_pct * 100.0)) * 365.0
        breakeven_wait_days: float | None = (
            round(raw_breakeven, 2) if (math.isfinite(raw_breakeven) and raw_breakeven <= 36_500.0) else None
        )
    else:
        breakeven_wait_days = None

    # Exact marginal-indifference hybrid split (H6)
    opt_hybrid_dex_steth, hybrid_plan = _compute_optimal_hybrid_dex_amount(
        grid=grid,
        exit_size_steth=exit_size_steth,
        queue_opp_cost_rate=queue_opp_cost_rate,
        gas_price_gwei=resolved_gas_gwei,
    )

    if wq["is_paused"]:
        recommendation = "INSTANT_DEX_SPLIT_QUEUE_PAUSED"
    elif opt_hybrid_dex_steth >= exit_size_steth - 1e-6:
        recommendation = "INSTANT_DEX_SPLIT"
    elif opt_hybrid_dex_steth > 0.0:
        recommendation = "HYBRID_DEX_AND_QUEUE"
    else:
        recommendation = "WITHDRAWAL_QUEUE_1TO1"

    curve_summary = [
        _solve_optimal_dex_split(grid, float(amt), gas_price_gwei=resolved_gas_gwei)
        for amt in (100, 500, 1000, 2500, 5000, 10000, 25000)
    ]

    observable_dex_eth = round(
        float(res["curve_legacy_eth"])
        + float(res["curve_ng_eth"])
        + float(res["univ3_1bp_weth"])
        + float(res["univ3_5bp_weth"]),
        2,
    )
    fluid_cap = res.get(
        "fluid_exact_max_single_swap_steth",
        int(_venue_valid_points(grid, "fluid_wsteth_eth")[-1][0]),
    )
    usable_depth_50bps = _compute_usable_depth_under_bps(grid, max_loss_bps=50.0)

    out: dict[str, Any] = {
        "layer": "OBSERVED_ONCHAIN_QUOTES_PLUS_EXACT_PIECEWISE_ROUTING",
        "block_number": snap["block_number"],
        "withdrawal_queue_backlog": {
            "is_paused": bool(wq["is_paused"]),
            "unfinalized_steth": unfin,
            "unfinalized_usd": round(unfin * eth_usd, 2),
            "unfinalized_requests": int(wq["unfinalized_requests"]),
            "protocol_buffered_eth": buf,
            "claimable_locked_eth": float(wq["claimable_locked_eth"]),
            "queue_to_buffer_ratio_x": queue_to_buffer_ratio,
            "head_unfinalized_wait_days": round(head_wait_days, 2),
            "trailing_finalization_eth_per_day": round(finalization_rate_eth_day, 2),
            "finalization_rate_source": wait_rate_source,
            "curve_plus_univ3_spot_eth_liquidity": observable_dex_eth,
            "verified_effective_dex_capacity_steth": verified_effective_capacity_steth,
            "usable_exit_depth_under_50bps_steth": usable_depth_50bps,
            "fluid_dex_exact_single_swap_cap_steth": fluid_cap,
        },
        "target_exit_evaluation": {
            "exit_size_steth": _round_preserve_small(exit_size_steth, 6),
            "exit_size_usd": round(exit_size_steth * eth_usd, 2),
            "best_single_venue_eth_out": _round_preserve_small(single_venue_best_eth, 6),
            "best_single_venue_net_after_gas_eth_out": _round_preserve_small(single_venue_best_net_eth, 6),
            "optimal_multi_dex_split": split_target,
            "multi_dex_split_improvement_eth": split_gain_over_best_single_eth,
            "gas_price_gwei": round(resolved_gas_gwei, 4),
            "assumed_queue_wait_days": est_days,
            "assumed_staking_apr_pct": round(resolved_apr_pct, 4),
            "staking_apr_source": apr_source,
            "queue_opportunity_cost_bps": queue_opp_cost_bps,
            "queue_opportunity_cost_eth": queue_opp_cost_eth,
            "wq_nft_requests_required": wq_nft_requests_required,
            "wq_estimated_gas_units": wq_gas_units,
            "wq_estimated_gas_cost_eth": round(wq_gas_cost_eth, 6),
            "queue_total_cost_bps_including_gas": queue_total_cost_bps,
            "breakeven_queue_wait_days": breakeven_wait_days,
            "optimal_marginal_hybrid_plan": hybrid_plan,
            "recommendation": recommendation,
        },
        "system_slippage_curve": curve_summary,
    }
    _assert_finite_tree(out, "route_steth_exit_vs_queue")
    return out


def audit_dual_governance_and_stress(
    snap: dict[str, Any],
    cl_shock_pcts: list[float] | None = None,
) -> dict[str, Any]:
    """Audit Dual Governance rage-quit thresholds and run deterministic stVaults CL slashing stress tests."""
    dg = snap["dual_governance"]
    core = snap["core_steth"]
    vaults = snap["vaults"]
    eth_usd = float(snap["eth_usd_chainlink"])
    share_rate = float(core.get("steth_per_wsteth_rate", 1.0))

    finalized_escrow_eth = float(dg.get("locked_unsteth_finalized_eth", 0.0))
    effective_denom = float(core["total_pooled_eth"]) + finalized_escrow_eth
    cur_pct = float(dg["ragequit_support_pct"])
    first_seal_pct = float(dg["first_seal_threshold_pct"])
    second_seal_pct = float(dg["second_seal_threshold_pct"])

    first_seal_steth = effective_denom * (first_seal_pct / 100.0)
    second_seal_steth = effective_denom * (second_seal_pct / 100.0)
    locked_equiv = float(dg["locked_steth_equivalent"])

    raw_shocks = cl_shock_pcts if cl_shock_pcts is not None else [0.5, 1.0, 2.5, 5.0, 10.0]
    if not isinstance(raw_shocks, (list, tuple)) or not (1 <= len(raw_shocks) <= 50):
        raise ValueError("cl_shock_pcts must be a non-empty list of 1 to 50 shock percentages")

    validated_shocks: set[float] = set()
    for x in raw_shocks:
        val = float(x)
        if not math.isfinite(val) or not (0.0 <= val < 100.0):
            raise ValueError(f"Shock percentage must be a finite number in [0, 100): got {x!r}")
        if val == 0.0:
            val = 0.0  # normalize -0.0 -> 0.0 (L4)
        validated_shocks.add(val)

    # 100-share rounding buffer converted to ETH matching VaultHub._healthShortfallShares
    rounding_buffer_eth = (100.0 / 1e18) * share_rate

    stress_rows = []
    for s_pct in sorted(validated_shocks):
        breached_count = 0
        insolvent_count = 0
        vault_funded_rebalance_eth = 0.0
        immediately_rebalanceable_el_eth = 0.0
        illiquid_cl_shortfall_eth = 0.0
        bad_debt_eth = 0.0

        for v in vaults:
            if not _has_liability(v):
                continue
            liab_sh_wei = _liability_shares_wei(v)
            debt = _exact_liability_steth(v, snap)

            # Shock ONLY Consensus Layer staked ETH on top of post-refresh TVL; EL balances cannot be slashed (H7)
            avail_eth = max(0.0, float(v.get("available_balance_eth", 0.0)))
            staged_eth = max(0.0, float(v.get("staged_balance_eth", 0.0)))
            el_idle = avail_eth + staged_eth
            base_tv = _post_refresh_tv_eth(v)
            cl_staked = max(0.0, base_tv - el_idle)
            tv_post = el_idle + cl_staked * (1.0 - s_pct / 100.0)

            rr = int(v["reserve_ratio_bp"]) / 10_000.0
            frt = int(v["forced_rebalance_threshold_bp"]) / 10_000.0

            if tv_post < debt:
                insolvent_count += 1
                breached_count += 1
                bad_debt_eth += debt - tv_post
                vault_funded = tv_post
                imm_el = min(avail_eth, vault_funded)
                vault_funded_rebalance_eth += vault_funded
                immediately_rebalanceable_el_eth += imm_el
                illiquid_cl_shortfall_eth += max(0.0, vault_funded - imm_el)
            elif debt > tv_post * (1.0 - frt):
                breached_count += 1
                # VaultHub._healthShortfallShares parity: full repay when liabilityShares <= 100,
                # +100 share rounding buffer, and strictly capped at liability (min(debt, target_repay))
                if liab_sh_wei <= 100:
                    target_repay = debt
                else:
                    raw_repay = max(0.0, (debt - tv_post * (1.0 - rr)) / max(1e-6, rr))
                    target_repay = min(debt, raw_repay + rounding_buffer_eth)
                imm_el = min(avail_eth, target_repay)
                vault_funded_rebalance_eth += target_repay
                immediately_rebalanceable_el_eth += imm_el
                illiquid_cl_shortfall_eth += max(0.0, target_repay - imm_el)

        total_extinguished = vault_funded_rebalance_eth + bad_debt_eth
        stress_rows.append(
            {
                "cl_balance_drawdown_pct": s_pct,
                "vaults_breaching_forced_rebalance": breached_count,
                "vaults_underwater_bad_debt": insolvent_count,
                "vault_funded_force_rebalance_eth": round(vault_funded_rebalance_eth, 4),
                "immediately_rebalanceable_el_eth": round(immediately_rebalanceable_el_eth, 4),
                "illiquid_cl_withdrawal_shortfall_eth": round(illiquid_cl_shortfall_eth, 4),
                "mandatory_rebalance_eth": round(total_extinguished, 4),
                "protocol_bad_debt_eth": round(bad_debt_eth, 4),
                "protocol_bad_debt_usd": round(bad_debt_eth * eth_usd, 2),
            }
        )

    dg_out: dict[str, Any] = {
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
    }
    if "persisted_state" in dg:
        dg_out["persisted_state"] = dg["persisted_state"]
    if "rage_quit_escrow" in dg:
        dg_out["rage_quit_escrow"] = dg["rage_quit_escrow"]
    if "ragequit_support_d16" in dg:
        dg_out["ragequit_support_d16"] = dg["ragequit_support_d16"]

    return {
        "layer": "OBSERVED_ONCHAIN_PLUS_DETERMINISTIC_STRESS",
        "block_number": snap["block_number"],
        "dual_governance": dg_out,
        "stvaults_cl_slashing_stress_grid": stress_rows,
    }
