"""Generate 4 publication-grade SVG forensic charts directly from verified Mainnet & IPFS snapshots."""

from __future__ import annotations

import html
import math
import os
import tempfile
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


def _atomic_write_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def _fmt_drawdown_tag(eff_bp: float, frt_bp: float, dd_pct: float) -> str:
    if eff_bp < frt_bp or dd_pct < 0.0:
        breach = abs(dd_pct)
        if breach < 1e-9:
            return "BREACHED"
        return f"BREACHED (-{breach:.2f}%)"
    if abs(dd_pct) < 1e-9:
        return "0.00% buf"
    return f"-{dd_pct:.2f}% buf"


def render_stvaults_chart(snap: dict[str, Any], out_path: Path) -> Path:
    fleet = audit_stvaults_fleet(snap)
    reb = audit_vault_rebalance_and_tier_risk(snap)
    all_minting = reb["minting_vaults_rebalance_buffers"]
    substantive = [
        m for m in all_minting if not m.get("is_dust_liability", float(m.get("liability_steth", 0.0)) < 0.01)
    ]
    dust_cnt = len(all_minting) - len(substantive)
    shown = substantive[:6] if substantive else all_minting[:6]

    stale_pct = fleet["health_and_freshness_counts"]["stale_ratio_pct"]
    stale_cnt = fleet["health_and_freshness_counts"]["stale_onchain_reports"]
    tot_cnt = fleet["fleet_totals"]["connected_vaults"]
    settleable = fleet["fleet_totals"]["total_post_refresh_settleable_fees_eth"]

    w = 960
    y0 = 104
    row_h = 68
    h = max(350, y0 + max(1, len(shown)) * row_h + 56)

    dust_note = f" · {dust_cnt} dust vault(s) < 0.01 stETH omitted" if dust_cnt > 0 and substantive else ""
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif">',
        '<rect width="100%" height="100%" fill="#0b1020" rx="14"/>',
        f'<text x="32" y="40" fill="#f8fafc" font-size="18.5" font-weight="700">Lido V3 stVaults — Rebalance Buffers, Deposit Pauses &amp; Fee Obligations (Block {_esc(snap["block_number"])})</text>',
        f'<text x="32" y="64" fill="#94a3b8" font-size="12.5">{stale_cnt}/{tot_cnt} ({stale_pct}%) stale on-chain · {settleable:.3f} ETH settleable Lido Treasury fees post-refresh{_esc(dust_note)}</text>',
    ]

    positive_bps = [max(0.0, float(m["effective_equity_reserve_bp"])) for m in shown]
    frt_bps = [max(0.0, float(m["forced_rebalance_threshold_bp"])) for m in shown]
    max_bp = max(positive_bps + frt_bps + [1200.0]) * 1.15

    # Dedicated non-overlapping columns:
    # Left labels:  x=32 .. ~345
    # Bar track:    x=370 .. 670 (width=300)
    # Right metrics: x=686 .. 940 (width=254)
    bar_x = 370
    bar_w_max = 300
    label_x = bar_x + bar_w_max + 16

    for idx, m in enumerate(shown):
        y = y0 + idx * row_h
        short_v = m["vault"][:8] + "…" + m["vault"][-6:]
        eff_bp = float(m["effective_equity_reserve_bp"])
        frt_bp = float(m["forced_rebalance_threshold_bp"])
        dd_pct = float(m["pct_drawdown_to_forced_rebalance"])
        breached = eff_bp < frt_bp or dd_pct < 0.0
        insolvent = eff_bp <= 0.0

        eff_w = max(0, min(bar_w_max, int((max(0.0, eff_bp) / max_bp) * bar_w_max)))
        frt_x = bar_x + max(0, min(bar_w_max, int((max(0.0, frt_bp) / max_bp) * bar_w_max)))
        paused = bool(m.get("beacon_chain_deposits_paused", False))
        badge_color = "#ef4444" if (paused or breached) else ("#f59e0b" if not m["is_report_fresh"] else "#10b981")
        pause_tag = " · DEPOSITS PAUSED" if paused else ""
        stale_txt = f"{m['staleness_days']:.1f}d stale{pause_tag}" if not m["is_report_fresh"] else f"Fresh{pause_tag}"
        liab = float(m["liability_steth"])
        liab_str = f"{liab:,.1f} stETH ({m['debt_share_pct']}%)" if liab >= 0.01 else f"{liab:.2e} stETH (dust)"

        bar_color = "#ef4444" if breached else "#38bdf8"
        dd_tag = _fmt_drawdown_tag(eff_bp, frt_bp, dd_pct)
        metric_color = "#fca5a5" if breached else "#e2e8f0"
        metric_txt = f"Res {eff_bp/100:.2f}% / FRT {frt_bp/100:.2f}% ({dd_tag})"

        lines.extend(
            [
                f'<text x="32" y="{y + 16}" fill="#e2e8f0" font-size="13" font-weight="600">{_esc(short_v)} (Tier {_esc(m["tier_id"])})</text>',
                f'<text x="32" y="{y + 35}" fill="{badge_color}" font-size="11">{_esc(liab_str)} · {_esc(stale_txt)}</text>',
                f'<rect x="{bar_x}" y="{y + 4}" width="{bar_w_max}" height="26" fill="#1e293b" rx="5"/>',
            ]
        )
        if not insolvent and eff_w > 0:
            lines.append(
                f'<rect x="{bar_x}" y="{y + 4}" width="{max(3, eff_w)}" height="26" fill="{bar_color}" rx="5"/>'
            )
        elif insolvent:
            lines.append(
                f'<rect x="{bar_x}" y="{y + 4}" width="6" height="26" fill="#ef4444" rx="2"/>'
            )
        lines.extend(
            [
                f'<line x1="{frt_x}" y1="{y - 2}" x2="{frt_x}" y2="{y + 36}" stroke="#ef4444" stroke-width="2.5" stroke-dasharray="4,3"/>',
                f'<text x="{label_x}" y="{y + 21}" fill="{metric_color}" font-size="11.5" font-weight="600">{_esc(metric_txt)}</text>',
            ]
        )

    footer_y = h - 22
    lines.extend(
        [
            f'<line x1="32" y1="{footer_y - 4}" x2="54" y2="{footer_y - 4}" stroke="#ef4444" stroke-width="2.5" stroke-dasharray="4,3"/>',
            f'<text x="62" y="{footer_y}" fill="#cbd5e1" font-size="11.5">Red dashed line = VaultHub Forced-Rebalance Threshold (FRT). Unsettled fees &gt;= 1 ETH pause new beacon deposits.</text>',
            "</svg>",
        ]
    )
    return _atomic_write_text(out_path, "\n".join(lines) + "\n")


def render_queue_vs_dex_chart(snap: dict[str, Any], out_path: Path) -> Path:
    wq = snap["withdrawal_queue"]
    core = snap["core_steth"]
    res = snap["dex_spot_reserves"]
    routing = route_steth_exit_vs_queue(snap, exit_size_steth=1000.0)
    backlog = routing.get("withdrawal_queue_backlog", {})

    spot_eth = (
        float(res.get("curve_legacy_eth", 0.0))
        + float(res.get("curve_ng_eth", 0.0))
        + float(res.get("univ3_1bp_weth", 0.0))
        + float(res.get("univ3_5bp_weth", 0.0))
    )
    usable_50bps = float(backlog.get("usable_exit_depth_under_50bps_steth") or 0.0)
    if usable_50bps <= 0.0:
        curve = routing.get("system_slippage_curve") or []
        under_50 = [float(r["input_steth"]) for r in curve if float(r.get("instant_exit_loss_bps", 9999.0)) <= 50.0]
        usable_50bps = max(under_50) if under_50 else 0.0

    fluid_cap = float(res.get("fluid_exact_max_single_swap_steth") or 0.0)
    fluid_exceeds = bool(res.get("fluid_cap_exceeds_probe_ceiling", False))
    if fluid_cap <= 0.0:
        fluid_note = "Per-block withdrawal band currently at 0 stETH"
    elif fluid_exceeds:
        fluid_note = "Exceeds 25,000 stETH probe ceiling"
    else:
        fluid_note = "Exact binary-probed per-swap band limit"

    items = [
        (
            "Unfinalized WithdrawalQueue",
            float(wq["unfinalized_steth"]),
            "stETH",
            "#ef4444",
            f"{wq['unfinalized_requests']} pending reqs",
        ),
        (
            "Claimable Locked Queue ETH",
            float(wq["claimable_locked_eth"]),
            "ETH",
            "#f59e0b",
            "Already finalized, unclaimed",
        ),
        (
            "Usable DEX Exit Depth (<50 bps)",
            usable_50bps,
            "stETH-equiv",
            "#38bdf8",
            f"Raw Curve+UniV3 pool ETH: {spot_eth:,.0f} ETH",
        ),
        (
            "Lido Core Buffered ETH",
            float(core["buffered_eth"]),
            "ETH",
            "#10b981",
            "Immediate finalization buffer",
        ),
        (
            "Fluid DexT1 Single-Swap Cap",
            fluid_cap,
            "stETH-equiv",
            "#a855f7",
            fluid_note,
        ),
    ]
    max_val = max([x[1] for x in items] + [1.0]) * 1.12
    w, h = 960, 415
    bar_x = 300
    bar_max = 460
    label_x = bar_x + bar_max + 16
    fluid_sub = f">{fluid_cap:,.0f} stETH-equiv" if fluid_exceeds else f"{fluid_cap:,.0f} stETH-equiv"

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif">',
        '<rect width="100%" height="100%" fill="#0b1020" rx="14"/>',
        f'<text x="32" y="40" fill="#f8fafc" font-size="18.5" font-weight="700">Lido stETH Exit Backlog vs. Instant On-Chain Liquidity &amp; Buffers (Block {_esc(snap["block_number"])})</text>',
        f'<text x="32" y="64" fill="#94a3b8" font-size="12.5">Queue-to-Buffer: {wq["unfinalized_steth"]/max(1.0, core["buffered_eth"]):.1f}x · Usable &lt;50 bps DEX exit: {usable_50bps:,.0f} stETH · Fluid cap: {_esc(fluid_sub)}</text>',
    ]
    for i, (label, val, unit, color, note) in enumerate(items):
        y = 100 + i * 58
        lines.extend(
            [
                f'<text x="32" y="{y + 16}" fill="#e2e8f0" font-size="13" font-weight="600">{_esc(label)}</text>',
                f'<text x="32" y="{y + 33}" fill="#64748b" font-size="11">{_esc(note)}</text>',
                f'<rect x="{bar_x}" y="{y + 2}" width="{bar_max}" height="25" fill="#1e293b" rx="5"/>',
            ]
        )
        if val > 0.0:
            bw = max(3, min(bar_max, int((val / max_val) * bar_max)))
            lines.append(f'<rect x="{bar_x}" y="{y + 2}" width="{bw}" height="25" fill="{color}" rx="5"/>')
        val_color = "#94a3b8" if val <= 0.0 else "#f8fafc"
        lines.append(
            f'<text x="{label_x}" y="{y + 19}" fill="{val_color}" font-size="12" font-weight="600">{val:,.1f} {_esc(unit)}</text>'
        )
    lines.append("</svg>")
    return _atomic_write_text(out_path, "\n".join(lines) + "\n")


def _symlog(val: float) -> float:
    return math.log10(1.0 + max(0.0, val))


def _seg_intersects_box(
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    bx0: float,
    by0: float,
    bx1: float,
    by1: float,
) -> bool:
    dx, dy = x2 - x1, y2 - y1
    t0, t1 = 0.0, 1.0
    for p, q in (
        (-dx, x1 - bx0),
        (dx, bx1 - x1),
        (-dy, y1 - by0),
        (dy, by1 - y1),
    ):
        if abs(p) < 1e-9:
            if q < 0.0:
                return False
        else:
            t = q / p
            if p < 0.0:
                if t > t1:
                    return False
                t0 = max(t0, t)
            else:
                if t < t0:
                    return False
                t1 = min(t1, t)
    return t0 <= t1


def render_slippage_curve_chart(snap: dict[str, Any], out_path: Path) -> Path:
    routing = route_steth_exit_vs_queue(snap, exit_size_steth=1000.0)
    curve = routing["system_slippage_curve"]
    te = routing["target_exit_evaluation"]
    opp_bps = float(te["queue_opportunity_cost_bps"])
    wait_d = float(te["assumed_queue_wait_days"])
    apr_pct = float(te.get("assumed_staking_apr_pct", 2.85))

    w, h = 960, 420
    plot_x0, plot_y0, plot_w, plot_h = 92, 112, 748, 224
    raw_max_bps = max([float(c["instant_exit_loss_bps"]) for c in curve] + [opp_bps * 1.4, 25.0])
    y_max_log = _symlog(raw_max_bps * 1.25)

    def _y_px(bps: float) -> int:
        frac = min(1.0, max(0.0, _symlog(bps) / max(1e-9, y_max_log)))
        return plot_y0 + plot_h - round(frac * (plot_h - 32)) - 8

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif">',
        '<rect width="100%" height="100%" fill="#0b1020" rx="14"/>',
        '<text x="32" y="38" fill="#f8fafc" font-size="18.5" font-weight="700">Multi-DEX Optimal Exit Split Cost vs. WithdrawalQueue Wait Cost (log₁₀(1 + bps))</text>',
        '<text x="32" y="60" fill="#94a3b8" font-size="12.5">Exact 5-pool split (Fluid DEX + Curve Legacy + Curve NG + UniV3 1bp &amp; 5bp) · Log scale separates 5–50 bps &amp; 1,000+ bps regimes</text>',
        # Unobstructed legend bar strictly above plot box (y=74..98)
        '<rect x="92" y="74" width="748" height="26" fill="#0f172a" stroke="#1e293b" rx="6"/>',
        '<line x1="108" y1="87" x2="132" y2="87" stroke="#38bdf8" stroke-width="3"/>',
        '<text x="140" y="91" fill="#e2e8f0" font-size="11.5" font-weight="600">Optimal Multi-DEX Split (bps)</text>',
        '<line x1="358" y1="87" x2="384" y2="87" stroke="#10b981" stroke-width="2" stroke-dasharray="6,4"/>',
        f'<text x="392" y="91" fill="#10b981" font-size="11.5" font-weight="600">1:1 WithdrawalQueue Cost = {opp_bps:.2f} bps ({wait_d:.1f}d wait @ {apr_pct:.2f}% APR)</text>',
        f'<rect x="{plot_x0}" y="{plot_y0}" width="{plot_w}" height="{plot_h}" fill="#111827" stroke="#1e293b" rx="6"/>',
    ]

    # Clean log-spaced horizontal gridlines and Y-axis ticks
    candidate_ticks = [0, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000]
    placed_tick_ys: list[int] = []
    for t in candidate_ticks:
        if t > raw_max_bps * 1.15 and t > 25:
            continue
        ty = _y_px(float(t))
        if all(abs(ty - py) >= 20 for py in placed_tick_ys):
            placed_tick_ys.append(ty)
            lines.append(
                f'<line x1="{plot_x0}" y1="{ty}" x2="{plot_x0 + plot_w}" y2="{ty}" stroke="#1e293b" stroke-width="1"/>'
            )
            lines.append(
                f'<text x="{plot_x0 - 10}" y="{ty + 4}" text-anchor="end" fill="#94a3b8" font-size="10.5">{t:,}</text>'
            )

    # Green dashed WithdrawalQueue reference line + right-margin badge outside plot
    opp_y = _y_px(opp_bps)
    lines.extend(
        [
            f'<line x1="{plot_x0}" y1="{opp_y}" x2="{plot_x0 + plot_w}" y2="{opp_y}" stroke="#10b981" stroke-width="2" stroke-dasharray="6,4"/>',
            f'<text x="{plot_x0 + plot_w + 10}" y="{opp_y + 4}" fill="#10b981" font-size="11" font-weight="600">{opp_bps:.1f} bp (WQ)</text>',
        ]
    )

    pts: list[tuple[int, int, dict[str, Any]]] = []
    n = len(curve)
    for idx, row in enumerate(curve):
        cx = plot_x0 + 42 + int((idx / max(1, n - 1)) * (plot_w - 84))
        cy = _y_px(float(row["instant_exit_loss_bps"]))
        pts.append((cx, cy, row))

    segs: list[tuple[float, float, float, float]] = [
        (float(pts[k][0]), float(pts[k][1]), float(pts[k + 1][0]), float(pts[k + 1][1]))
        for k in range(len(pts) - 1)
    ]

    if pts:
        poly = " ".join(f"{cx},{cy}" for cx, cy, _ in pts)
        lines.append(f'<polyline fill="none" stroke="#38bdf8" stroke-width="3" points="{poly}"/>')

    # Smart collision-free label placement (avoids other labels, green WQ line, AND blue polyline segments)
    placed_boxes: list[tuple[float, float, float, float]] = []
    for idx, (cx, cy, row) in enumerate(pts):
        bps_val = float(row["instant_exit_loss_bps"])
        lbl = f"{bps_val:.1f} bp" if bps_val < 1000.0 else f"{bps_val:,.0f} bp"
        est_w = len(lbl) * 6.8 + 10.0

        # Candidate positions: (text_x, text_y, anchor)
        candidates = [
            (cx, cy - 12, "middle"),
            (cx, cy + 20, "middle"),
            (cx - 10, cy - 10, "end"),
            (cx + 10, cy + 18, "start"),
            (cx, cy - 26, "middle"),
            (cx, cy + 32, "middle"),
        ]
        chosen_x, chosen_y, chosen_anchor = candidates[0]
        for tx, ty, anc in candidates:
            top = ty - 11.5
            bot = ty + 3.5
            if anc == "middle":
                left, right = tx - est_w / 2.0, tx + est_w / 2.0
            elif anc == "end":
                left, right = tx - est_w, float(tx)
            else:
                left, right = float(tx), tx + est_w
            if top < plot_y0 + 2 or bot > plot_y0 + plot_h - 2 or left < plot_x0 + 2 or right > plot_x0 + plot_w - 2:
                continue
            if top - 3 <= opp_y <= bot + 3:
                continue
            label_overlap = any(
                not (right + 4 < bx0 or left - 4 > bx1 or bot + 2 < by0 or top - 2 > by1)
                for bx0, by0, bx1, by1 in placed_boxes
            )
            if label_overlap:
                continue
            line_hit = any(
                _seg_intersects_box(x1, y1, x2, y2, left - 2, top - 2, right + 2, bot + 2)
                for x1, y1, x2, y2 in segs
            )
            if not line_hit:
                chosen_x, chosen_y, chosen_anchor = tx, ty, anc
                break

        if chosen_anchor == "middle":
            box = (chosen_x - est_w / 2.0, chosen_y - 11.5, chosen_x + est_w / 2.0, chosen_y + 3.5)
        elif chosen_anchor == "end":
            box = (chosen_x - est_w, chosen_y - 11.5, float(chosen_x), chosen_y + 3.5)
        else:
            box = (float(chosen_x), chosen_y - 11.5, chosen_x + est_w, chosen_y + 3.5)
        placed_boxes.append(box)
        lines.extend(
            [
                f'<circle cx="{cx}" cy="{cy}" r="4.5" fill="#38bdf8" stroke="#0b1020" stroke-width="2"/>',
                f'<text x="{chosen_x}" y="{chosen_y}" text-anchor="{chosen_anchor}" fill="#f8fafc" font-size="10.5" font-weight="600">{_esc(lbl)}</text>',
                f'<text x="{cx}" y="{plot_y0 + plot_h + 20}" text-anchor="middle" fill="#94a3b8" font-size="10.5">{round(float(row["input_steth"])):,}</text>',
            ]
        )

    lines.extend(
        [
            f'<text x="{plot_x0 + plot_w // 2}" y="{h - 24}" text-anchor="middle" fill="#cbd5e1" font-size="12" font-weight="600">Exit Size (stETH)</text>',
            f'<text x="26" y="{plot_y0 + plot_h // 2}" text-anchor="middle" fill="#cbd5e1" font-size="12" font-weight="600" transform="rotate(-90 26 {plot_y0 + plot_h // 2})">Cost (bps, log₁₀ scale)</text>',
            "</svg>",
        ]
    )
    return _atomic_write_text(out_path, "\n".join(lines) + "\n")


def render_ipfs_history_chart(snap: dict[str, Any], out_path: Path) -> Path:
    hist_rep = audit_stvaults_history(snap)
    frames = hist_rep.get("frames") or []
    w, h = 960, 410
    plot_x0, plot_y0, plot_w, plot_h = 84, 94, 720, 224
    # Dedicated right callout margin: x = 816 .. 950 (width=134) — guarantees end labels NEVER touch polylines or clip border

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif">',
        '<rect width="100%" height="100%" fill="#0b1020" rx="14"/>',
        '<text x="32" y="40" fill="#f8fafc" font-size="18.5" font-weight="700">14-Day Verified LazyOracle IPFS Merkle Chain — stVaults TVL &amp; Cumulative Lido Fees</text>',
        f'<text x="32" y="64" fill="#94a3b8" font-size="12.5">{hist_rep.get("frames_verified", 0)} daily CIDs ({hist_rep.get("total_historical_merkle_leaves_verified", 0)} verified Merkle proofs) · Annualized fee run-rate: {hist_rep.get("annualized_lido_fee_run_rate_eth", 0.0):.2f} ETH/yr</text>',
        f'<rect x="{plot_x0}" y="{plot_y0}" width="{plot_w}" height="{plot_h}" fill="#111827" stroke="#1e293b" rx="6"/>',
    ]

    if frames:
        tvls = [float(f["total_ipfs_value_eth"]) for f in frames]
        fees = [float(f["total_cumulative_lido_fees_eth"]) for f in frames]
        min_t, max_t = min(tvls) * 0.985, max(tvls) * 1.012
        min_f, max_f = min(fees) * 0.988, max(fees) * 1.012
        t_span = max(1e-6, max_t - min_t)
        f_span = max(1e-6, max_f - min_f)

        n = len(frames)
        tvl_pts: list[tuple[int, int, dict[str, Any]]] = []
        fee_pts: list[tuple[int, int, dict[str, Any]]] = []
        inner_pad_x = 34
        for idx, f in enumerate(frames):
            cx = (
                plot_x0 + plot_w // 2
                if n == 1
                else plot_x0 + inner_pad_x + int((idx / (n - 1)) * (plot_w - 2 * inner_pad_x))
            )
            ty = plot_y0 + plot_h - 24 - int(((float(f["total_ipfs_value_eth"]) - min_t) / t_span) * (plot_h - 52))
            fy = plot_y0 + plot_h - 24 - int(((float(f["total_cumulative_lido_fees_eth"]) - min_f) / f_span) * (plot_h - 52))
            tvl_pts.append((cx, ty, f))
            fee_pts.append((cx, fy, f))

        if n > 1:
            lines.append(
                f'<polyline fill="none" stroke="#38bdf8" stroke-width="3" points="{" ".join(f"{x},{y}" for x, y, _ in tvl_pts)}"/>'
            )
            lines.append(
                f'<polyline fill="none" stroke="#10b981" stroke-width="2.5" stroke-dasharray="5,3" points="{" ".join(f"{x},{y}" for x, y, _ in fee_pts)}"/>'
            )

        # Draw all TVL dots & date ticks
        for idx, (cx, ty, f) in enumerate(tvl_pts):
            lines.append(f'<circle cx="{cx}" cy="{ty}" r="4" fill="#38bdf8"/>')
            if idx % 2 == 0 or idx == n - 1:
                lines.append(
                    f'<text x="{cx}" y="{plot_y0 + plot_h + 20}" text-anchor="middle" fill="#94a3b8" font-size="10">{_esc(str(f["date_utc"])[5:])}</text>'
                )

        # Deduplicated fee dots at start & end (L4: when n == 1, only index 0)
        fee_end_indices = [0] if n == 1 else [0, n - 1]
        for idx in fee_end_indices:
            cx, fy, _ = fee_pts[idx]
            lines.append(f'<circle cx="{cx}" cy="{fy}" r="4" fill="#10b981"/>')

        # Left-side / interior annotations (strictly inside plot and away from polylines)
        # 1) Start TVL + Start Fee (idx == 0)
        sx, sty, sf = tvl_pts[0]
        _, sfy, _ = fee_pts[0]
        start_tvl_y = sty - 12 if sty > plot_y0 + 24 else sty + 18
        start_fee_y = sfy + 18 if sfy < plot_y0 + plot_h - 14 else sfy - 12
        if abs(start_tvl_y - start_fee_y) < 16:
            start_tvl_y = max(plot_y0 + 16, min(sty, sfy) - 12)
            start_fee_y = min(plot_y0 + plot_h - 6, max(sty, sfy) + 18)

        if n > 1:
            lines.append(
                f'<text x="{sx + 6}" y="{start_tvl_y}" text-anchor="start" fill="#38bdf8" font-size="10.5" font-weight="600">{sf["total_ipfs_value_eth"]:,.0f} ETH</text>'
            )
            lines.append(
                f'<text x="{sx + 6}" y="{start_fee_y}" text-anchor="start" fill="#10b981" font-size="10.5" font-weight="600">{sf["total_cumulative_lido_fees_eth"]:.3f} ETH fees</text>'
            )

        # 2) Midpoint & pre-drop peak TVL labels (only when well separated from both curves)
        if n >= 5:
            mid_idx = n // 2
            mx, mty, mf = tvl_pts[mid_idx]
            _, mfy, _ = fee_pts[mid_idx]
            mid_y = mty - 12 if (mty - 12 >= plot_y0 + 16 and abs((mty - 12) - mfy) >= 16) else mty + 18
            lines.append(
                f'<text x="{mx}" y="{mid_y}" text-anchor="middle" fill="#38bdf8" font-size="10.5" font-weight="600">{mf["total_ipfs_value_eth"]:,.0f} ETH</text>'
            )

            pre_idx = n - 2
            px, pty, pf = tvl_pts[pre_idx]
            _, pfy, _ = fee_pts[pre_idx]
            if px - mx >= 90:
                pre_y = pty - 12 if pty - 12 >= plot_y0 + 16 else pty + 18
                if abs(pre_y - pfy) < 16:
                    pre_y = pty - 14 if pty <= pfy else pty + 18
                lines.append(
                    f'<text x="{px}" y="{pre_y}" text-anchor="middle" fill="#38bdf8" font-size="10.5" font-weight="600">{pf["total_ipfs_value_eth"]:,.0f} ETH</text>'
                )

        # 3) Right-margin end-of-series callouts (outside plot box -> zero polyline slicing & zero border overflow)
        ex, ety, ef = tvl_pts[-1]
        _, efy, _ = fee_pts[-1]
        callout_x = plot_x0 + plot_w + 12
        end_tvl_y = ety + 4
        end_fee_y = efy + 4
        if abs(end_tvl_y - end_fee_y) < 20:
            if ety <= efy:
                end_tvl_y = max(plot_y0 + 16, end_tvl_y - 10)
                end_fee_y = min(plot_y0 + plot_h - 6, end_tvl_y + 20)
            else:
                end_fee_y = max(plot_y0 + 16, end_fee_y - 10)
                end_tvl_y = min(plot_y0 + plot_h - 6, end_fee_y + 20)

        lines.extend(
            [
                f'<line x1="{ex + 5}" y1="{ety}" x2="{callout_x - 4}" y2="{end_tvl_y - 4}" stroke="#38bdf8" stroke-width="1" stroke-opacity="0.55"/>',
                f'<text x="{callout_x}" y="{end_tvl_y}" text-anchor="start" fill="#38bdf8" font-size="11" font-weight="700">{ef["total_ipfs_value_eth"]:,.0f} ETH TVL</text>',
                f'<line x1="{ex + 5}" y1="{efy}" x2="{callout_x - 4}" y2="{end_fee_y - 4}" stroke="#10b981" stroke-width="1" stroke-opacity="0.55"/>',
                f'<text x="{callout_x}" y="{end_fee_y}" text-anchor="start" fill="#10b981" font-size="11" font-weight="700">{ef["total_cumulative_lido_fees_eth"]:.3f} ETH fees</text>',
            ]
        )

    lines.extend(
        [
            f'<text x="84" y="{h - 32}" fill="#38bdf8" font-size="12" font-weight="600">● Solid Blue = Total Verified stVaults Value (ETH)</text>',
            f'<text x="450" y="{h - 32}" fill="#10b981" font-size="12" font-weight="600">--- Dashed Green = Cumulative Accrued Lido Protocol Fees (ETH)</text>',
            "</svg>",
        ]
    )
    return _atomic_write_text(out_path, "\n".join(lines) + "\n")


def generate_all_charts(snap: dict[str, Any], out_dir: Path = DEFAULT_ASSETS_DIR) -> list[Path]:
    return [
        render_stvaults_chart(snap, out_dir / "01_stvaults_staleness_and_reserve_buffers.svg"),
        render_queue_vs_dex_chart(snap, out_dir / "02_withdrawal_queue_vs_dex_liquidity.svg"),
        render_slippage_curve_chart(snap, out_dir / "03_multi_dex_exit_slippage_curve.svg"),
        render_ipfs_history_chart(snap, out_dir / "04_stvaults_14d_verified_ipfs_history.svg"),
    ]
