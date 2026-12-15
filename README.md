# Lido V3 `stVaults`, 14-Day `LazyOracle` Merkle Verifier & `stETH` Exit-Liquidity Risk MCP (`lido-stvaults-risk-mcp` `v0.3.0`)

> **Read-only, non-custodial MCP server, CLI, and live cryptographic audit feed for Lido V3 `stVaults` (`VaultHub`, `OperatorGrid`, 14-day `LazyOracle` IPFS Merkle proof chains, quarantine state machine, fee obligations & beacon deposit pauses), `stETH` `WithdrawalQueueERC721` vs. multi-DEX optimal exit routing (`Fluid DEX` + `Curve` + `Uniswap V3`), and `DualGovernance` rage-quit risk on Ethereum Mainnet.**

[![CI](https://github.com/wuhuplus-svg/lido-stvaults-risk-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/wuhuplus-svg/lido-stvaults-risk-mcp/actions/workflows/ci.yml)
[![Version: 0.3.0](https://img.shields.io/badge/version-0.3.0-0ea5e9.svg)](https://github.com/wuhuplus-svg/lido-stvaults-risk-mcp/releases)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Custody: Read-Only](https://img.shields.io/badge/Custody-Read--Only-brightgreen)](SECURITY.md)

---

## Live Ethereum Mainnet Forensic Findings (Block `26,634,470` — December 15, 2026)

Reconciling block-pinned Ethereum Mainnet storage (`LidoLocator`, `VaultHub`, `OperatorGrid`, `LazyOracle`, `IStakingVault`, `Lido`, `WithdrawalQueueERC721`, `DualGovernance`, `Chainlink ETH/USD` at `$1,364.42`), **14 daily `prevTreeCID` IPFS Merkle trees (`14/14` SHA-256 content hashes + `336/336` verified OpenZeppelin `StandardMerkleTree` proofs)**, and live `eth_call` swap quotes across `Fluid DEX`, `Curve`, and `Uniswap V3` with zero API keys and zero signing keys:

| Forensic Dimension | Live Mainnet Measurement (`Block 26,634,470`) | Operational Relevance for Lido V3 & DAO Treasury |
| --- | --- | --- |
| **1. Fee-Triggered Beacon Deposit Auto-Pause & Settleable Treasury Fees** | **`2` Mainnet `stVaults`** have `beaconChainDepositsPaused() == true`: `0x54bA...B506` is voluntary (`pauseIntent == true`), whereas top debt vault **`0xd402...F711` (`5,445.73 stETH`, `96.41%` of `stVaults` debt, `19.85d` stale) is involuntary (`pauseIntent == false`)** due to **`2.145 ETH` (`>= 1 ETH` `MIN_BEACON_DEPOSIT`) unsettled Lido fees**. On `0xd402...F711` alone (backed by `10.45 ETH` idle `availableBalance`), **`2.689 ETH` (`$3,669`)** is immediately settleable via a **2-tx batch** (`updateVaultData` + `settleLidoFees`). Fleet-wide across `16` fee-positive vaults (`21/24` = `87.5%` stale on-chain), **`2.898 ETH` (`$3,954`)** is settleable post-refresh (`29` txs total; **`8` gas-economic vaults `>= 0.005 ETH` account for `2.891 ETH` / `$3,945` in `13` txs**). | `VaultHub.settleLidoFees(vault)` is permissionless, **but reverts when `!isReportFresh(vault)`**. `tool_prepare_lazy_oracle_proof_tx` emits a spec-compliant **2-tx unsigned Safe TX Builder v1.0 batch (`"data": null`, EIP-55 `"to"`, `meta.checksum`)** for `0xd402...F711` that flushes `2.689 ETH` (`$3,669`) to Lido Treasury and auto-resumes beacon deposits (`eth_simulateV1` verified). |
| **2. 14-Day Verified `prevTreeCID` IPFS Merkle History (`336/336` Leaves)** | Walking `14` daily `LazyOracle` IPFS reports (`2026-12-01` `QmSDPntZ...` -> `2026-12-14` `QmRGRw1b...`, **`336/336` double-`keccak256` Merkle proofs verified**) shows `stVaults` accrued **`+0.5371 ETH` fees over `13.0d`** (**`15.08 ETH/yr` / `$20,574/yr`** run-rate) and recorded a **`-1,018.82 ETH` fleet-wide net daily TVL change** on `2026-12-14` (`18,259.01 -> 17,240.19 ETH`), driven by vault `0x2df8...8ca7`'s **`-1,051.25 ETH` withdrawal** (`10,696.44 -> 9,645.19 ETH`) partially offset by `+32.43 ETH` elsewhere. | Reconstructs multi-week `stVaults` TVL, share minting (`+30.13` shares), and fee accrual time-series directly from content-addressed IPFS Merkle trees without trusting HTTP gateways or centralized indexers. |
| **3. Thin Rebalance Buffers (`25 bps` Tier Gap), `6/24` Unsynced Tiers & EL-Exempt Stress** | **`5,648.35 stETH`** (`$7.71M`) minted across **`6` share-positive vaults (`4` substantive `>= 0.01 stETH` + `2` dust `< 0.01 stETH`)** out of `24` vaults (`17,052.17 ETH` on-chain TVL, `43` operators, `205` tiers; `HHI = 9,300.3`). Nominal gap (`reserveRatioBP - forcedRebalanceThresholdBP`) is **`25 bps` (e.g., `5.00%` vs `4.75%` on Tier 29)**; a `-2.40%` (`-140.46 ETH`) drawdown on `0xd402...F711` hits its FRT trigger. Checking all 5 `OperatorGrid.syncTier` BP fields reveals **`6 / 24` unsynced vaults** (`5` fee-unsynced with `infraFeeBP = 0` vs tier `100` including `0xd402...F711`, plus `1` ratio-unsynced `0x3eda...d9c4`), and `1` expired pending-release quarantine (`32.01 ETH` on `0x5E25...`, `0` active unexpired quarantines). | Exact `LazyOracle._processTotalValue` (24/24 exact wei `eth_simulateV1` parity) and EL-exempt CL slashing stress: `0` breaches at `-2.5%` CL shock; `2` breaches (`3,066.95 ETH` rebalance, only `10.50 ETH` liquid on EL) at `-5.0%`; `4` breaches / `3` underwater (`168.83 ETH` / `$230,350` bad debt) at `-10.0%`. |
| **4. `316,532 stETH` Queue (`18.3d` Wait) vs. `Fluid` Band Drop to `0 stETH`** | `WithdrawalQueueERC721` holds **`316,532.01 stETH` (`$431.88M`, `871` requests)** unfinalized vs. **`2,148.27 ETH`** `bufferedEther` (**`147.3x`**). Live `getWithdrawalStatus` probing shows the queue head has already waited **`8.58 days`**, trailing finalization rate is **`17,209 ETH/day`**, and estimated tail wait is **`18.33 days`** (`14.09 bps` APR cost @ `2.81%` live 14d on-chain share-rate APR). Meanwhile `Fluid DEX wstETH/ETH`'s per-block `DexT1` single-swap cap contracted intraday from **`1,560 -> 712 -> 0 stETH`**. Exact piecewise-linear routing splits `1,000 stETH` across `Curve Legacy` (`68.2%`) + `Curve NG` (`18.0%`) + `UniV3 1bp` (`13.8%`) at **`9.10 bps`** (`INSTANT_DEX_SPLIT`, beating `14.09 bps` queue wait), with **`13,553 stETH`** usable `<50 bps` instant exit depth (`27.40 bps` at `10,000 stETH`, `3,317.34 bps` at `25,000 stETH`). | Adaptive ETH-knee grid probing + exact Breakpoint-Theorem non-concave DP solver with L1 gas pruning (`0.0926 gwei` live) avoids on-chain reverts when `Fluid` withdrawal bands contract to zero and accurately prices instant DEX exits vs. live queue wait times. |

---

## Visual Evidence (Generated Directly from Block-Pinned `data/live_snapshot.json`)

### 1. Lido V3 `stVaults` — Forced-Rebalance Buffers, Deposit Pauses & Fee Obligations
![stVaults Forced-Rebalance Buffers](assets/01_stvaults_staleness_and_reserve_buffers.svg)

### 2. 14-Day Cryptographically Verified `LazyOracle` IPFS Merkle History (`336/336` Proofs)
![14-Day Verified IPFS Merkle History](assets/04_stvaults_14d_verified_ipfs_history.svg)

### 3. Core `stETH` Unfinalized `WithdrawalQueue` Backlog vs. Usable `<50 bps` DEX Exit Depth & Buffers
![WithdrawalQueue vs DEX Liquidity](assets/02_withdrawal_queue_vs_dex_liquidity.svg)

### 4. Multi-DEX Optimal Split Exit Cost vs. `1:1` `WithdrawalQueue` Opportunity Cost (`log₁₀(1 + bps)`)
![Multi-DEX Slippage Curve](assets/03_multi_dex_exit_slippage_curve.svg)

---

## Quick Start (Reproduce Locally in ~60s Cold Run)

```bash
git clone https://github.com/wuhuplus-svg/lido-stvaults-risk-mcp.git
cd lido-stvaults-risk-mcp
uv venv --python 3.11
uv pip install -e ".[dev]"

# 1. Run all 15 live Mainnet, regression, MCP stdio E2E & AST security tests
.venv/bin/pytest -v

# 2. Fetch fresh block-pinned Mainnet + 14d IPFS snapshot, regenerate 4 SVGs & docs/feed.json
.venv/bin/lido-stvaults-risk-mcp --refresh --charts --feed

# 3. Emit live-simulated unsigned Safe TX Builder v1.0 batch (updateVaultData + settleLidoFees)
.venv/bin/lido-stvaults-risk-mcp --prepare-proof 0xd402937b3Ff3c187f727C1146a9E846275E9F711
```

---

## Connect as an MCP Server (Claude Code / Codex / Cursor / Antigravity)

```json
{
  "mcpServers": {
    "lido-stvaults-risk": {
      "command": "/path/to/lido-stvaults-risk-mcp/.venv/bin/lido-stvaults-risk-mcp"
    }
  }
}
```

### Exposed Read-Only MCP Tools (6 Tools, Stdio E2E Verified)

| Tool | Provenance Layer | Description |
| --- | --- | --- |
| `tool_audit_stvaults_fleet` | `OBSERVED_ONCHAIN_PLUS_IPFS_MERKLE_VERIFIED` | Block-pinned scan of all Mainnet `stVaults`, `VaultRecord`, `obligations()`, `beaconChainDepositsPaused()`, `IStakingVault.nodeOperator()`, exact `LazyOracle._processTotalValue` quarantine state machine, `24/24` double-`keccak256` IPFS Merkle proofs, and single-vault vs. fleet settleable Lido Treasury fees. |
| `tool_audit_stvaults_history` | `VERIFIED_IPFS_MERKLE_HISTORY_CHAIN` | Walks `LazyOracle`'s `prevTreeCID` chain across `14` daily IPFS reports, verifying all `336/336` historical Merkle proofs to measure TVL inflows/outflows, share minting, and annualized Lido fee velocity. |
| `tool_audit_vault_rebalance_and_tier_risk` | `OBSERVED_ONCHAIN_FACT` | Exact `VaultHub` Forced-Rebalance ETH/percentage drawdown buffers (with explicit `tv <= 0` insolvency handling), `stETH` debt HHI concentration (`substantive` vs `dust`), full 5-parameter `OperatorGrid` tier sync checks, `effectiveShareLimit`, and jail status. |
| `tool_prepare_lazy_oracle_proof_tx` | `UNSIGNED_CALLDATA_LIVE_SIMULATED` | Offline cryptographic OZ Merkle proof re-verification (even on `refresh=False`), `isPendingDisconnect` / `2d` freshness-window guards, live `eth_call` simulation, and spec-compliant **unsigned Safe TX Builder v1.0 batch (`"data": null`, EIP-55 `"to"`, `meta.checksum`)** + `cast send --ledger` template. |
| `tool_route_steth_exit_vs_queue` | `OBSERVED_ONCHAIN_QUOTES_PLUS_EXACT_PIECEWISE_ROUTING` | Binary-probes `Fluid DEX`'s exact `DexT1` single-swap cap (down to `0 stETH`), injects per-pool ETH depletion knees, solves exact non-concave piecewise-linear DP routing with L1 gas pruning, and compares against live `WithdrawalQueue` wait-time APR cost & marginal-indifference hybrid split. |
| `tool_audit_dual_governance_and_stress` | `OBSERVED_ONCHAIN_PLUS_DETERMINISTIC_STRESS` | Dynamically resolves `LidoLocator`, `DualGovernance.getVetoSignallingEscrow()`, `getPersistedState()`, and `getRageQuitEscrow()`, preserves exact `PercentD16` precision, and runs EL-exempt CL slashing stress tests splitting immediately liquid EL rebalance vs. illiquid CL withdrawal shortfall. |

---

## Security, Ops & Methodology Boundaries

- **Zero Custody & Zero Subprocesses in `src/`**: `src/` contains no wallet/key/signing APIs, no `subprocess` or `importlib` calls, and no telemetry. Enforced across all Python files (`src/` and `tests/`, zero file exemptions) alongside full `git ls-files` PII scanning in [`tests/test_live_mainnet_and_security.py`](tests/test_live_mainnet_and_security.py) and documented in [`SECURITY.md`](SECURITY.md).
- **Hardened HTTPS, DNS-Pinned SSRF Defense & IPFS Verification**: Enforces `https://` only, resolves DNS via `socket.getaddrinfo` blocking trailing-dot/numeric loopback and RFC 6598 CGNAT (`100.64.0.0/10`), pins resolved IPs during TLS connections, caps redirect bodies (`<= 64 KiB`), enforces a `10 MiB` IPFS byte ceiling, verifies CIDv0 (single-block, 0-byte, and multi-block balanced 256 KiB UnixFS DAG-PB) & CIDv1 Base32 (`raw`/`dag-pb`) content hashes, and checks OpenZeppelin `StandardMerkleTree` structural completeness (`tree[0] == treeRoot`, `len(tree) == 2*len(values) - 1`).
- **Automated Refresh & Workflow Templates**: [`scripts/refresh_public_feed.sh`](scripts/refresh_public_feed.sh) runs lock-protected, branch-checked refreshes with `pytest -q` gating and path-scoped commits. Ready-to-enable GitHub Actions templates (`ci.yml` and `refresh-feed.yml`) live in [`scripts/github-workflows/`](scripts/github-workflows/) (kept outside `.github/workflows/` until workflow-scoped push credentials are attached).
- **Explicit Scope Caveats**: Does not claim off-chain identity attribution for vault owners, does not cover CSM solo-operator bond/strike accounting or `Lido Lend` markets, and models multi-DEX routing strictly over observed block-pinned `eth_call` quote points.
