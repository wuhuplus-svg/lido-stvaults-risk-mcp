"""Export public machine-readable JSON feed and static GitHub Pages monitor dashboard (v0.3.0)."""

from __future__ import annotations

import html
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .analytics import (
    audit_dual_governance_and_stress,
    audit_stvaults_fleet,
    audit_stvaults_history,
    audit_vault_rebalance_and_tier_risk,
    route_steth_exit_vs_queue,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DOCS_DIR = REPO_ROOT / "docs"
DEFAULT_ASSETS_DIR = REPO_ROOT / "assets"


def _rel_str(path: Path) -> str:
    return str(path.relative_to(REPO_ROOT)) if path.is_relative_to(REPO_ROOT) else path.name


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


def _atomic_copy_bytes(src: Path, dst: Path) -> Path:
    dst.parent.mkdir(parents=True, exist_ok=True)
    data = src.read_bytes()
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=str(dst.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dst)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return dst


def _fmt_liability_cell(m: dict[str, Any]) -> str:
    liab = float(m.get("liability_steth", 0.0))
    is_dust = bool(m.get("is_dust_liability", liab < 0.01))
    if is_dust:
        if liab >= 1e-6:
            return f"{liab:.2e} stETH <span style='color:#94a3b8'>(dust)</span>"
        return "&lt;0.0001 stETH <span style='color:#94a3b8'>(dust)</span>"
    return f"{liab:,.2f} stETH ({m['debt_share_pct']}%)"


def _fmt_buffer_cell(m: dict[str, Any]) -> str:
    dd = float(m["pct_drawdown_to_forced_rebalance"])
    eff_bp = float(m["effective_equity_reserve_bp"])
    frt_bp = float(m["forced_rebalance_threshold_bp"])
    if eff_bp < frt_bp or dd < 0.0:
        return f"<span style='color:#ef4444;font-weight:700'>BREACHED ({dd:+.2f}%)</span>"
    if abs(dd) < 1e-9:
        return "0.00%"
    return f"-{dd:.2f}%"


def export_public_feed_and_dashboard(
    snap: dict[str, Any],
    docs_dir: Path = DEFAULT_DOCS_DIR,
    assets_dir: Path = DEFAULT_ASSETS_DIR,
) -> dict[str, str]:
    docs_dir.mkdir(parents=True, exist_ok=True)
    fleet = audit_stvaults_fleet(snap)
    history = audit_stvaults_history(snap)
    rebalance = audit_vault_rebalance_and_tier_risk(snap)
    routing_1k = route_steth_exit_vs_queue(snap, exit_size_steth=1000.0)
    dg_stress = audit_dual_governance_and_stress(snap)

    schema_ver = str(snap.get("schema_version") or "0.3.0")
    feed_payload = {
        "schema_version": schema_ver,
        "generator": "lido-stvaults-risk-mcp",
        "custody_model": "READ_ONLY_ZERO_KEYS",
        "as_of_utc": snap["collected_at_utc"],
        "ethereum_block": snap["block_number"],
        "eth_usd_chainlink": snap["eth_usd_chainlink"],
        "stvaults_fleet": fleet,
        "stvaults_history_14d": history,
        "rebalance_and_concentration": rebalance,
        "exit_routing_1000_steth": routing_1k,
        "dual_governance_and_stress": dg_stress,
    }
    feed_path = docs_dir / "feed.json"
    _atomic_write_text(feed_path, json.dumps(feed_payload, indent=2, ensure_ascii=False) + "\n")

    docs_assets = docs_dir / "assets"
    docs_assets.mkdir(parents=True, exist_ok=True)
    for svg in sorted(assets_dir.glob("*.svg")):
        _atomic_copy_bytes(svg, docs_assets / svg.name)

    ft = fleet["fleet_totals"]
    hc = fleet["health_and_freshness_counts"]
    wq = routing_1k["withdrawal_queue_backlog"]
    te = routing_1k["target_exit_evaluation"]
    dg = dg_stress["dual_governance"]

    # Hero Card #4: headline bps MUST match the actually recommended exit path
    rec = str(te["recommendation"])
    dex_bps = float(te["optimal_multi_dex_split"]["instant_exit_loss_bps"])
    wq_bps = float(te["queue_opportunity_cost_bps"])
    wait_d = float(te["assumed_queue_wait_days"])
    fluid_cap = float(wq.get("fluid_dex_exact_single_swap_cap_steth") or 0.0)
    fluid_cap_str = f"{fluid_cap:,.0f} stETH"

    if rec == "WITHDRAWAL_QUEUE_1TO1":
        hero4_val = f"{wq_bps:.2f} bps (Queue)"
        hero4_note = f"{rec} ({wait_d:.1f}d wait) · Instant DEX split: {dex_bps:.2f} bps · Fluid cap: {fluid_cap_str}"
    elif rec in ("INSTANT_DEX_SPLIT", "INSTANT_DEX_SPLIT_QUEUE_PAUSED"):
        hero4_val = f"{dex_bps:.2f} bps (DEX)"
        hero4_note = f"{rec} · 1:1 Queue wait: {wq_bps:.2f} bps ({wait_d:.1f}d) · Fluid cap: {fluid_cap_str}"
    elif rec == "HYBRID_DEX_AND_QUEUE" and te.get("optimal_marginal_hybrid_plan"):
        hp = te["optimal_marginal_hybrid_plan"]
        hero4_val = f"{float(hp['combined_net_cost_bps']):.2f} bps (Hybrid)"
        hero4_note = (
            f"{rec} ({hp['dex_steth']:,.0f} DEX + {hp['queue_steth']:,.0f} Queue) · "
            f"100% DEX: {dex_bps:.2f} bps · Queue: {wq_bps:.2f} bps · Fluid cap: {fluid_cap_str}"
        )
    else:
        hero4_val = f"{dex_bps:.2f} / {wq_bps:.2f} bps"
        hero4_note = f"{rec} (DEX vs {wait_d:.1f}d Queue) · Fluid cap: {fluid_cap_str}"

    minting_rows = rebalance["minting_vaults_rebalance_buffers"]
    total_minting = len(minting_rows)
    substantive_cnt = sum(
        1 for m in minting_rows if not m.get("is_dust_liability", float(m.get("liability_steth", 0.0)) < 0.01)
    )
    dust_cnt = total_minting - substantive_cnt

    rows_html = []
    for m in minting_rows:
        st_badge = (
            f"<span style='color:#f59e0b'>{m['staleness_days']:.1f}d stale</span>"
            if not m["is_report_fresh"]
            else "<span style='color:#10b981'>Fresh</span>"
        )
        pause_badge = (
            "<span style='color:#ef4444;font-weight:700'>PAUSED</span>"
            if m.get("beacon_chain_deposits_paused")
            else "<span style='color:#10b981'>Active</span>"
        )
        rows_html.append(
            f"<tr>"
            f"<td><code>{html.escape(m['vault'])}</code></td>"
            f"<td>{m['tier_id']}</td>"
            f"<td>{m['total_value_eth']:,.2f} ETH</td>"
            f"<td>{_fmt_liability_cell(m)}</td>"
            f"<td>{m['effective_equity_reserve_bp']/100:.2f}% / {m['forced_rebalance_threshold_bp']/100:.2f}%</td>"
            f"<td>{_fmt_buffer_cell(m)}</td>"
            f"<td>{pause_badge} ({m.get('post_refresh_settleable_lido_fees_eth', 0.0):.3f} ETH fee)</td>"
            f"<td>{st_badge}</td>"
            f"</tr>"
        )

    minting_subtitle = (
        f"{total_minting} share-positive vaults ({substantive_cnt} substantive &ge; 0.01 stETH, {dust_cnt} dust &lt; 0.01 stETH)"
        if dust_cnt > 0
        else f"{total_minting} active stETH-minting vaults"
    )

    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>Lido V3 stVaults &amp; stETH Exit-Liquidity Risk Monitor (v{html.escape(schema_ver)})</title>
  <style>
    body {{ background:#070b16; color:#e2e8f0; font-family:Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif; margin:0; padding:32px 20px; }}
    .wrap {{ max-width:1120px; margin:0 auto; }}
    h1 {{ font-size:26px; margin:0 0 8px; color:#f8fafc; }}
    .sub {{ color:#94a3b8; font-size:14px; margin-bottom:24px; }}
    .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:14px; margin-bottom:28px; }}
    .card {{ background:#0f172a; border:1px solid #1e293b; border-radius:12px; padding:16px; }}
    .k {{ color:#94a3b8; font-size:12px; text-transform:uppercase; letter-spacing:.04em; }}
    .v {{ font-size:21px; font-weight:700; color:#38bdf8; margin-top:6px; }}
    .note {{ font-size:12px; color:#cbd5e1; margin-top:4px; }}
    table {{ width:100%; border-collapse:collapse; background:#0f172a; border:1px solid #1e293b; border-radius:12px; overflow:hidden; margin-bottom:28px; font-size:13px; }}
    th, td {{ padding:11px 12px; text-align:left; border-bottom:1px solid #1e293b; }}
    th {{ background:#111827; color:#94a3b8; font-weight:600; }}
    img {{ width:100%; height:auto; border-radius:12px; border:1px solid #1e293b; margin-bottom:20px; }}
    a {{ color:#38bdf8; text-decoration:none; }}
    code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Lido V3 stVaults, LazyOracle 14d Merkle Audit &amp; stETH Exit-Liquidity Monitor</h1>
    <div class="sub">
      Block <strong>{snap['block_number']}</strong> · As of <code>{html.escape(snap['collected_at_utc'])}</code> ·
      ETH/USD (Chainlink): <strong>${snap['eth_usd_chainlink']:,.2f}</strong> ·
      Machine-readable feed: <a href="feed.json"><code>feed.json</code></a> ·
      Source: <a href="https://github.com/wuhuplus-svg/lido-stvaults-risk-mcp">GitHub v{html.escape(schema_ver)} (MIT, Zero-Custody MCP)</a>
    </div>
    <div class="grid">
      <div class="card">
        <div class="k">Connected Lido V3 stVaults</div>
        <div class="v">{ft['connected_vaults']} Vaults ({ft['total_onchain_value_eth']:,.1f} ETH)</div>
        <div class="note">Minted: {ft['total_minted_steth']:,.1f} stETH ({total_minting} share-positive) · {history.get('total_historical_merkle_leaves_verified', 0)} 14d Merkle leaves verified</div>
      </div>
      <div class="card">
        <div class="k">Staleness &amp; Deposit Pauses</div>
        <div class="v" style="color:#f59e0b">{hc['stale_onchain_reports']}/{ft['connected_vaults']} ({hc['stale_ratio_pct']}%) Stale</div>
        <div class="note">{hc['beacon_deposits_paused_vaults']} paused · {ft['total_post_refresh_settleable_fees_eth']:.3f} ETH (${ft['total_post_refresh_settleable_fees_usd']:,.0f}) fleet settleable fees</div>
      </div>
      <div class="card">
        <div class="k">WithdrawalQueue Unfinalized</div>
        <div class="v" style="color:#ef4444">{wq['unfinalized_steth']:,.0f} stETH</div>
        <div class="note">{wq['unfinalized_requests']} reqs vs {wq['protocol_buffered_eth']:,.0f} buffered ETH ({wq['queue_to_buffer_ratio_x']}x)</div>
      </div>
      <div class="card">
        <div class="k">1,000 stETH Optimal Exit</div>
        <div class="v" style="color:#10b981">{html.escape(hero4_val)}</div>
        <div class="note">{html.escape(hero4_note)}</div>
      </div>
    </div>

    <h2>Active stETH-Minting stVaults — Rebalance Buffers &amp; Beacon Deposit Status</h2>
    <div class="sub" style="margin-bottom:12px;">{minting_subtitle}</div>
    <table>
      <thead>
        <tr>
          <th>stVault Address</th><th>Tier</th><th>Total Value</th><th>Minted stETH</th>
          <th>Reserve / FRT</th><th>Rebalance Buffer</th><th>Beacon Deposits &amp; Fees</th><th>On-Chain Report</th>
        </tr>
      </thead>
      <tbody>
        {''.join(rows_html)}
      </tbody>
    </table>

    <h2>Live On-Chain &amp; 14-Day Verified IPFS Merkle Charts</h2>
    <img src="assets/01_stvaults_staleness_and_reserve_buffers.svg" alt="stVaults Forced-Rebalance Buffers"/>
    <img src="assets/04_stvaults_14d_verified_ipfs_history.svg" alt="14-Day Verified IPFS Merkle History"/>
    <img src="assets/02_withdrawal_queue_vs_dex_liquidity.svg" alt="WithdrawalQueue vs DEX Liquidity"/>
    <img src="assets/03_multi_dex_exit_slippage_curve.svg" alt="Multi-DEX Slippage Curve"/>

    <div class="sub">
      Dual Governance State: <strong>{html.escape(dg['effective_state'])}</strong> ·
      RageQuit Support: <strong>{dg['current_ragequit_support_pct']:.10f}%</strong>
      ({dg['additional_steth_to_first_seal']:,.0f} stETH to 1.0% First Seal).
      Method caveat: All metrics derive strictly from block-pinned Ethereum Mainnet JSON-RPC and cryptographically verified LazyOracle IPFS Merkle trees; zero private keys or off-chain identity guesses.
    </div>
  </div>
</body>
</html>
"""
    index_path = docs_dir / "index.html"
    _atomic_write_text(index_path, page)
    return {"feed_json": _rel_str(feed_path), "dashboard_html": _rel_str(index_path)}
