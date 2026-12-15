"""Export public machine-readable JSON feed and static GitHub Pages monitor dashboard."""

from __future__ import annotations

import html
import json
import shutil
from pathlib import Path
from typing import Any

from .analytics import (
    audit_dual_governance_and_stress,
    audit_stvaults_fleet,
    audit_vault_rebalance_and_tier_risk,
    route_steth_exit_vs_queue,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DOCS_DIR = REPO_ROOT / "docs"
DEFAULT_ASSETS_DIR = REPO_ROOT / "assets"


def _rel_str(path: Path) -> str:
    return str(path.relative_to(REPO_ROOT)) if path.is_relative_to(REPO_ROOT) else path.name


def export_public_feed_and_dashboard(
    snap: dict[str, Any],
    docs_dir: Path = DEFAULT_DOCS_DIR,
    assets_dir: Path = DEFAULT_ASSETS_DIR,
) -> dict[str, str]:
    docs_dir.mkdir(parents=True, exist_ok=True)
    fleet = audit_stvaults_fleet(snap)
    rebalance = audit_vault_rebalance_and_tier_risk(snap)
    routing_1k = route_steth_exit_vs_queue(snap, exit_size_steth=1000.0)
    dg_stress = audit_dual_governance_and_stress(snap)

    feed_payload = {
        "schema_version": "1.0.0",
        "generator": "lido-stvaults-risk-mcp",
        "custody_model": "READ_ONLY_ZERO_KEYS",
        "as_of_utc": snap["collected_at_utc"],
        "ethereum_block": snap["block_number"],
        "eth_usd_chainlink": snap["eth_usd_chainlink"],
        "stvaults_fleet": fleet,
        "rebalance_and_concentration": rebalance,
        "exit_routing_1000_steth": routing_1k,
        "dual_governance_and_stress": dg_stress,
    }
    feed_path = docs_dir / "feed.json"
    feed_path.write_text(json.dumps(feed_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Copy SVGs into docs/assets so GitHub Pages renders them standalone
    docs_assets = docs_dir / "assets"
    docs_assets.mkdir(parents=True, exist_ok=True)
    for svg in assets_dir.glob("*.svg"):
        shutil.copy2(svg, docs_assets / svg.name)

    ft = fleet["fleet_totals"]
    hc = fleet["health_and_freshness_counts"]
    wq = routing_1k["withdrawal_queue_backlog"]
    te = routing_1k["target_exit_evaluation"]
    dg = dg_stress["dual_governance"]

    rows_html = []
    for m in rebalance["minting_vaults_rebalance_buffers"]:
        st_badge = (
            f"<span style='color:#f59e0b'>{m['staleness_days']:.1f}d stale</span>"
            if not m["is_report_fresh"]
            else "<span style='color:#10b981'>Fresh</span>"
        )
        rows_html.append(
            f"<tr>"
            f"<td><code>{html.escape(m['vault'])}</code></td>"
            f"<td>{m['tier_id']}</td>"
            f"<td>{m['total_value_eth']:,.2f} ETH</td>"
            f"<td>{m['liability_steth']:,.2f} stETH ({m['debt_share_pct']}%)</td>"
            f"<td>{m['effective_equity_reserve_bp']/100:.2f}% / {m['forced_rebalance_threshold_bp']/100:.2f}%</td>"
            f"<td>-{m['pct_drawdown_to_forced_rebalance']:.2f}% (-{m['eth_loss_to_forced_rebalance']:,.2f} ETH)</td>"
            f"<td>{st_badge}</td>"
            f"</tr>"
        )

    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>Lido V3 stVaults &amp; stETH Exit-Liquidity Risk Monitor</title>
  <style>
    body {{ background:#070b16; color:#e2e8f0; font-family:Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif; margin:0; padding:32px 20px; }}
    .wrap {{ max-width:1080px; margin:0 auto; }}
    h1 {{ font-size:26px; margin:0 0 8px; color:#f8fafc; }}
    .sub {{ color:#94a3b8; font-size:14px; margin-bottom:24px; }}
    .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:14px; margin-bottom:28px; }}
    .card {{ background:#0f172a; border:1px solid #1e293b; border-radius:12px; padding:16px; }}
    .k {{ color:#94a3b8; font-size:12px; text-transform:uppercase; letter-spacing:.04em; }}
    .v {{ font-size:22px; font-weight:700; color:#38bdf8; margin-top:6px; }}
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
    <h1>Lido V3 stVaults, LazyOracle Merkle Audit &amp; stETH Exit-Liquidity Monitor</h1>
    <div class="sub">
      Block <strong>{snap['block_number']}</strong> · As of <code>{html.escape(snap['collected_at_utc'])}</code> ·
      ETH/USD (Chainlink): <strong>${snap['eth_usd_chainlink']:,.2f}</strong> ·
      Machine-readable feed: <a href="feed.json"><code>feed.json</code></a> ·
      Source: <a href="https://github.com/wuhuplus-svg/lido-stvaults-risk-mcp">GitHub (MIT, Zero-Custody MCP)</a>
    </div>
    <div class="grid">
      <div class="card">
        <div class="k">Connected Lido V3 stVaults</div>
        <div class="v">{ft['connected_vaults']} Vaults ({ft['total_onchain_value_eth']:,.1f} ETH)</div>
        <div class="note">Minted: {ft['total_minted_steth']:,.1f} stETH · Merkle Proofs: {html.escape(fleet['lazy_oracle']['merkle_leaves_verified'])} verified</div>
      </div>
      <div class="card">
        <div class="k">LazyOracle On-Chain Staleness</div>
        <div class="v" style="color:#f59e0b">{hc['stale_onchain_reports']}/{ft['connected_vaults']} ({hc['stale_ratio_pct']}%) Stale</div>
        <div class="note">Active 72h Quarantine: {ft['total_quarantine_eth']:,.2f} ETH · Bad debt: {ft['bad_debt_to_internalize_eth']} ETH</div>
      </div>
      <div class="card">
        <div class="k">WithdrawalQueue Unfinalized</div>
        <div class="v" style="color:#ef4444">{wq['unfinalized_steth']:,.0f} stETH</div>
        <div class="note">{wq['unfinalized_requests']} reqs vs {wq['protocol_buffered_eth']:,.0f} buffered ETH ({wq['queue_to_buffer_ratio_x']}x)</div>
      </div>
      <div class="card">
        <div class="k">1,000 stETH Optimal Exit Route</div>
        <div class="v" style="color:#10b981">{te['optimal_multi_dex_split']['instant_exit_loss_bps']} bps</div>
        <div class="note">{html.escape(te['recommendation'])} (Queue wait cost: {te['queue_opportunity_cost_bps']} bps)</div>
      </div>
    </div>

    <h2>Active stETH-Minting stVaults — Forced-Rebalance Buffers</h2>
    <table>
      <thead>
        <tr>
          <th>stVault Address</th><th>Tier</th><th>Total Value</th><th>Minted stETH Share</th>
          <th>Reserve / FRT</th><th>Drawdown to Rebalance</th><th>On-Chain Report</th>
        </tr>
      </thead>
      <tbody>
        {''.join(rows_html)}
      </tbody>
    </table>

    <h2>Live On-Chain Forensic Charts</h2>
    <img src="assets/01_stvaults_staleness_and_reserve_buffers.svg" alt="stVaults Forced-Rebalance Buffers"/>
    <img src="assets/02_withdrawal_queue_vs_dex_liquidity.svg" alt="WithdrawalQueue vs DEX Liquidity"/>
    <img src="assets/03_multi_dex_exit_slippage_curve.svg" alt="Multi-DEX Slippage Curve"/>

    <div class="sub">
      Dual Governance State: <strong>{html.escape(dg['effective_state'])}</strong> ·
      RageQuit Support: <strong>{dg['current_ragequit_support_pct']:.4f}%</strong> ({dg['locked_steth_equivalent']:,.1f} stETH locked;
      {dg['additional_steth_to_first_seal']:,.0f} stETH to 1.0% First Seal).
      Method caveat: All metrics derive strictly from public Ethereum Mainnet JSON-RPC and verified LazyOracle IPFS Merkle trees; zero private keys or off-chain identity guesses.
    </div>
  </div>
</body>
</html>
"""
    index_path = docs_dir / "index.html"
    index_path.write_text(page, encoding="utf-8")
    return {"feed_json": _rel_str(feed_path), "dashboard_html": _rel_str(index_path)}
