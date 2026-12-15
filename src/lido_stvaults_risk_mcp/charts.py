"""Generate 4 publication-grade SVG forensic charts directly from verified Mainnet & IPFS snapshots."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from .analytics import (
    audit_stvaults_fleet,
    audit_stvaults_history,
    audit_vault_rebalance_and_tier_risk,
    route_steth_exit_vs_queue,
)

DEFAULT_ASSETS_DIR = Path(__file__).resolve().parents[2] / "assets"


def _esc(val: Any) -> str:
    return html.escape(str(val))


def render_stvaults_chart(snap: dict[str, Any], out_path: Path) -> Path:
    fleet = audit_stvaults_fleet(snap)
    reb = audit_vault_rebalance_and_tier_risk(snap)
    minting = reb["minting_vaults_rebalance_buffers"]
    stale_pct = fleet["health_and_freshness_counts"]["stale_ratio_pct"]
    stale_cnt = fleet["health_and_freshness_counts"]["stale_onchain_reports"]
    tot_cnt = fleet["fleet_totals"]["connected_vaults"]
    settleable = fleet["fleet_totals"]["total_post_refresh_settleable_fees_eth"]

    w, h = 900, 425
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif">',
        '<rect width="100%" height="100%" fill="#0b1020" rx="14"/>',
        f'<text x="32" y="40" fill="#f8fafc" font-size="19" font-weight="700">Lido V3 stVaults — Rebalance Buffers, Deposit Pauses &amp; Fee Obligations (Block {_esc(snap["block_number"])})</text>',
        f'<text x="32" y="64" fill="#94a3b8" font-size="13">{stale_cnt}/{tot_cnt} ({stale_pct}%) stale on-chain · {settleable:.3f} ETH permissionlessly settleable Lido Treasury fees post-refresh</text>',
    ]

    max_bp = max([m["effective_equity_reserve_bp"] for m in minting[:4]] + [1200.0]) * 1.15
    bar_x = 250
    bar_w_max = 430
    y0 = 108
    row_h = 70

    for idx, m in enumerate(minting[:4]):
        y = y0 + idx * row_h
        short_v = m["vault"][:8] + "…" + m["vault"][-6:]
        eff_w = max(0, min(bar_w_max, int((m["effective_equity_reserve_bp"] / max_bp) * bar_w_max)))
        frt_x = bar_x + max(0, min(bar_w_max, int((m["forced_rebalance_threshold_bp"] / max_bp) * bar_w_max)))
        paused = m.get("beacon_chain_deposits_paused", False)
        badge_color = "#ef4444" if paused else ("#f59e0b" if not m["is_report_fresh"] else "#10b981")
        pause_tag = " · DEPOSITS PAUSED" if paused else ""
        stale_txt = f"{m['staleness_days']:.1f}d stale{pause_tag}" if not m["is_report_fresh"] else f"Fresh{pause_tag}"

        lines.extend(
            [
                f'<text x="32" y="{y + 16}" fill="#e2e8f0" font-size="13" font-weight="600">{_esc(short_v)} (Tier {_esc(m["tier_id"])})</text>',
                f'<text x="32" y="{y + 35}" fill="{badge_color}" font-size="11">{m["liability_steth"]:,.1f} stETH ({m["debt_share_pct"]}%) · {_esc(stale_txt)}</text>',
                f'<rect x="{bar_x}" y="{y + 4}" width="{bar_w_max}" height="26" fill="#1e293b" rx="5"/>',
                f'<rect x="{bar_x}" y="{y + 4}" width="{max(4, eff_w)}" height="26" fill="#38bdf8" rx="5"/>',
                f'<line x1="{frt_x}" y1="{y - 2}" x2="{frt_x}" y2="{y + 36}" stroke="#ef4444" stroke-width="2.5" stroke-dasharray="4,3"/>',
                f'<text x="{bar_x + eff_w + 10}" y="{y + 22}" fill="#e2e8f0" font-size="12" font-weight="600">Res {m["effective_equity_reserve_bp"]/100:.2f}% / FRT {m["forced_rebalance_threshold_bp"]/100:.2f}% (-{m["pct_drawdown_to_forced_rebalance"]:.2f}%)</text>',
            ]
        )

    lines.extend(
        [
            '<line x1="32" y1="388" x2="54" y2="388" stroke="#ef4444" stroke-width="2.5" stroke-dasharray="4,3"/>',
            '<text x="62" y="392" fill="#cbd5e1" font-size="12">Red dashed line = VaultHub Forced-Rebalance Threshold (FRT). Unsettled fees &gt;= 1 ETH pause new beacon deposits.</text>',
            "</svg>",
        ]
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def render_queue_vs_dex_chart(snap: dict[str, Any], out_path: Path) -> Path:
    wq = snap["withdrawal_queue"]
    core = snap["core_steth"]
    res = snap["dex_spot_reserves"]
    spot_eth = res["curve_legacy_eth"] + res["curve_ng_eth"] + res["univ3_1bp_weth"] + res["univ3_5bp_weth"]
    fluid_cap = float(res.get("fluid_exact_max_single_swap_steth") or 0.0)

    items = [
        ("Unfinalized WithdrawalQueue", wq["unfinalized_steth"], "#ef4444", f"{wq['unfinalized_requests']} pending reqs"),
        ("Claimable Locked Queue ETH", wq["claimable_locked_eth"], "#f59e0b", "Already finalized, unclaimed"),
        ("Curve + UniV3 Spot ETH Pools", spot_eth, "#38bdf8", "Instant DEX spot ETH reserves"),
        ("Lido Core Buffered ETH", core["buffered_eth"], "#10b981", "Immediate finalization buffer"),
        ("Fluid DexT1 Single-Swap Cap", fluid_cap, "#a855f7", "Exact binary-probed per-swap band limit"),
    ]
    max_val = max(x[1] for x in items) * 1.15
    w, h = 900, 410
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif">',
        '<rect width="100%" height="100%" fill="#0b1020" rx="14"/>',
        f'<text x="32" y="40" fill="#f8fafc" font-size="19" font-weight="700">Lido stETH Exit Backlog vs. Instant On-Chain ETH Buffers (Block {_esc(snap["block_number"])})</text>',
        f'<text x="32" y="64" fill="#94a3b8" font-size="13">Queue-to-Buffer: {wq["unfinalized_steth"]/max(1.0, core["buffered_eth"]):.1f}x · Fluid DexT1 live single-swap cap: {fluid_cap:,.0f} stETH-equiv</text>',
    ]
    bar_x = 270
    bar_max = 430
    for i, (label, val, color, note) in enumerate(items):
        y = 100 + i * 58
        bw = max(5, int((val / max_val) * bar_max)) if max_val > 0 else 5
        lines.extend(
            [
                f'<text x="32" y="{y + 16}" fill="#e2e8f0" font-size="13" font-weight="600">{_esc(label)}</text>',
                f'<text x="32" y="{y + 33}" fill="#64748b" font-size="11">{_esc(note)}</text>',
                f'<rect x="{bar_x}" y="{y + 2}" width="{bar_max}" height="25" fill="#1e293b" rx="5"/>',
                f'<rect x="{bar_x}" y="{y + 2}" width="{bw}" height="25" fill="{color}" rx="5"/>',
                f'<text x="{bar_x + bw + 10}" y="{y + 19}" fill="#f8fafc" font-size="12" font-weight="600">{val:,.1f} ETH</text>',
            ]
        )
    lines.append("</svg>")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def render_slippage_curve_chart(snap: dict[str, Any], out_path: Path) -> Path:
    routing = route_steth_exit_vs_queue(snap, exit_size_steth=1000.0)
    curve = routing["system_slippage_curve"]
    opp_bps = routing["target_exit_evaluation"]["queue_opportunity_cost_bps"]
    wait_d = routing["target_exit_evaluation"]["assumed_queue_wait_days"]

    w, h = 900, 380
    plot_x0, plot_y0, plot_w, plot_h = 85, 88, 750, 225
    max_bps = max([c["instant_exit_loss_bps"] for c in curve] + [opp_bps * 1.4, 25.0]) * 1.12

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif">',
        '<rect width="100%" height="100%" fill="#0b1020" rx="14"/>',
        '<text x="32" y="40" fill="#f8fafc" font-size="19" font-weight="700">Multi-DEX Optimal Exit Split Cost vs. WithdrawalQueue Wait Cost (bps)</text>',
        f'<text x="32" y="64" fill="#94a3b8" font-size="13">Exact upper-concave split across Fluid DEX + Curve Legacy + Curve NG + Uniswap V3 vs. {wait_d:.1f}d queue APR cost ({opp_bps:.2f} bps)</text>',
        f'<rect x="{plot_x0}" y="{plot_y0}" width="{plot_w}" height="{plot_h}" fill="#111827" stroke="#1e293b" rx="6"/>',
    ]

    opp_y = plot_y0 + plot_h - int((opp_bps / max_bps) * plot_h)
    lines.extend(
        [
            f'<line x1="{plot_x0}" y1="{opp_y}" x2="{plot_x0 + plot_w}" y2="{opp_y}" stroke="#10b981" stroke-width="2" stroke-dasharray="6,4"/>',
            f'<text x="{plot_x0 + 12}" y="{opp_y - 8}" fill="#10b981" font-size="12" font-weight="600">1:1 WithdrawalQueue Opportunity Cost = {opp_bps:.2f} bps ({wait_d:.1f}d wait @ 2.85% APR)</text>',
        ]
    )

    pts = []
    n = len(curve)
    for idx, row in enumerate(curve):
        cx = plot_x0 + 40 + int((idx / max(1, n - 1)) * (plot_w - 80))
        cy = plot_y0 + plot_h - int((row["instant_exit_loss_bps"] / max_bps) * plot_h)
        pts.append((cx, cy, row))

    poly = " ".join(f"{cx},{cy}" for cx, cy, _ in pts)
    lines.append(f'<polyline fill="none" stroke="#38bdf8" stroke-width="3" points="{poly}"/>')

    for cx, cy, row in pts:
        lines.extend(
            [
                f'<circle cx="{cx}" cy="{cy}" r="5" fill="#38bdf8" stroke="#0b1020" stroke-width="2"/>',
                f'<text x="{cx}" y="{cy - 11}" text-anchor="middle" fill="#f8fafc" font-size="10.5" font-weight="600">{row["instant_exit_loss_bps"]:.1f} bp</text>',
                f'<text x="{cx}" y="{plot_y0 + plot_h + 22}" text-anchor="middle" fill="#94a3b8" font-size="10.5">{int(row["input_steth"]):,}</text>',
            ]
        )

    lines.append("</svg>")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def render_ipfs_history_chart(snap: dict[str, Any], out_path: Path) -> Path:
    hist_rep = audit_stvaults_history(snap)
    frames = hist_rep.get("frames") or []
    w, h = 900, 385
    plot_x0, plot_y0, plot_w, plot_h = 85, 92, 735, 220

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif">',
        '<rect width="100%" height="100%" fill="#0b1020" rx="14"/>',
        '<text x="32" y="40" fill="#f8fafc" font-size="19" font-weight="700">14-Day Verified LazyOracle IPFS Merkle Chain — stVaults TVL &amp; Cumulative Lido Fees</text>',
        f'<text x="32" y="64" fill="#94a3b8" font-size="13">{hist_rep.get("frames_verified", 0)} daily CIDs ({hist_rep.get("total_historical_merkle_leaves_verified", 0)} verified Merkle proofs) · Annualized fee run-rate: {hist_rep.get("annualized_lido_fee_run_rate_eth", 0.0):.2f} ETH/yr</text>',
        f'<rect x="{plot_x0}" y="{plot_y0}" width="{plot_w}" height="{plot_h}" fill="#111827" stroke="#1e293b" rx="6"/>',
    ]

    if frames:
        tvls = [f["total_ipfs_value_eth"] for f in frames]
        fees = [f["total_cumulative_lido_fees_eth"] for f in frames]
        min_t, max_t = min(tvls) * 0.985, max(tvls) * 1.01
        min_f, max_f = min(fees) * 0.99, max(fees) * 1.01
        t_span = max(1e-6, max_t - min_t)
        f_span = max(1e-6, max_f - min_f)

        n = len(frames)
        tvl_pts = []
        fee_pts = []
        for idx, f in enumerate(frames):
            cx = plot_x0 + 30 + int((idx / max(1, n - 1)) * (plot_w - 60))
            ty = plot_y0 + plot_h - 15 - int(((f["total_ipfs_value_eth"] - min_t) / t_span) * (plot_h - 35))
            fy = plot_y0 + plot_h - 15 - int(((f["total_cumulative_lido_fees_eth"] - min_f) / f_span) * (plot_h - 35))
            tvl_pts.append((cx, ty, f))
            fee_pts.append((cx, fy, f))

        lines.append(f'<polyline fill="none" stroke="#38bdf8" stroke-width="3" points="{" ".join(f"{x},{y}" for x,y,_ in tvl_pts)}"/>')
        lines.append(f'<polyline fill="none" stroke="#10b981" stroke-width="2.5" stroke-dasharray="5,3" points="{" ".join(f"{x},{y}" for x,y,_ in fee_pts)}"/>')

        for idx, (cx, ty, f) in enumerate(tvl_pts):
            lines.append(f'<circle cx="{cx}" cy="{ty}" r="4" fill="#38bdf8"/>')
            if idx in (0, n // 2, n - 2, n - 1):
                lines.append(f'<text x="{cx}" y="{ty - 10}" text-anchor="middle" fill="#38bdf8" font-size="10.5" font-weight="600">{f["total_ipfs_value_eth"]:,.0f} ETH</text>')
            if idx % 2 == 0 or idx == n - 1:
                lines.append(f'<text x="{cx}" y="{plot_y0 + plot_h + 20}" text-anchor="middle" fill="#94a3b8" font-size="10">{_esc(f["date_utc"][5:])}</text>')

        for idx in (0, n - 1):
            cx, fy, f = fee_pts[idx]
            lines.append(f'<circle cx="{cx}" cy="{fy}" r="4" fill="#10b981"/>')
            lines.append(f'<text x="{cx}" y="{fy + 16}" text-anchor="middle" fill="#10b981" font-size="10.5" font-weight="600">{f["total_cumulative_lido_fees_eth"]:.3f} ETH fees</text>')

    lines.extend(
        [
            '<text x="85" y="358" fill="#38bdf8" font-size="12" font-weight="600">● Solid Blue = Total Verified stVaults Value (ETH)</text>',
            '<text x="450" y="358" fill="#10b981" font-size="12" font-weight="600">--- Dashed Green = Cumulative Accrued Lido Protocol Fees (ETH)</text>',
            "</svg>",
        ]
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def generate_all_charts(snap: dict[str, Any], out_dir: Path = DEFAULT_ASSETS_DIR) -> list[Path]:
    return [
        render_stvaults_chart(snap, out_dir / "01_stvaults_staleness_and_reserve_buffers.svg"),
        render_queue_vs_dex_chart(snap, out_dir / "02_withdrawal_queue_vs_dex_liquidity.svg"),
        render_slippage_curve_chart(snap, out_dir / "03_multi_dex_exit_slippage_curve.svg"),
        render_ipfs_history_chart(snap, out_dir / "04_stvaults_14d_verified_ipfs_history.svg"),
    ]
