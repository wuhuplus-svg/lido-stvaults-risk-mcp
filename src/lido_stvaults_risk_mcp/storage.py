"""Sub-50ms local DuckDB analytical warehouse for Lido V3 stVaults & DEX exit quote snapshots."""

from __future__ import annotations

from typing import Any

import duckdb


class StVaultsDuckDB:
    """In-memory or file-backed DuckDB engine over verified Lido V3 stVaults & exit quotes."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = duckdb.connect(db_path)

    def ingest_snapshot(self, snap: dict[str, Any]) -> None:
        self.conn.execute(
            """
            CREATE OR REPLACE TABLE stvaults (
                vault VARCHAR,
                node_operator VARCHAR,
                operator_grid_tier_operator VARCHAR,
                tier_id INTEGER,
                reserve_ratio_bp INTEGER,
                forced_rebalance_threshold_bp INTEGER,
                onchain_total_value_eth DOUBLE,
                ipfs_total_value_eth DOUBLE,
                liability_steth DOUBLE,
                locked_eth DOUBLE,
                withdrawable_eth DOUBLE,
                quarantine_eth DOUBLE,
                is_healthy BOOLEAN,
                is_report_fresh BOOLEAN,
                staleness_days DOUBLE,
                merkle_verified BOOLEAN
            )
            """
        )
        v_rows = [
            (
                v["vault"],
                v["node_operator"],
                v.get("operator_grid_tier_operator", v["node_operator"]),
                v["tier_id"],
                v["reserve_ratio_bp"],
                v["forced_rebalance_threshold_bp"],
                v["onchain_total_value_eth"],
                v.get("ipfs_leaf", {}).get("ipfs_total_value_eth", 0.0),
                v["liability_steth"],
                v["locked_eth"],
                v["withdrawable_eth"],
                v["quarantine_eth"],
                v["is_healthy"],
                v["is_report_fresh"],
                round(v["staleness_seconds"] / 86400.0, 4),
                bool(v.get("ipfs_leaf", {}).get("merkle_verified", False)),
            )
            for v in snap.get("vaults", [])
        ]
        if v_rows:
            self.conn.executemany(
                "INSERT INTO stvaults VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                v_rows,
            )

        self.conn.execute(
            """
            CREATE OR REPLACE TABLE dex_quotes (
                input_steth DOUBLE,
                venue VARCHAR,
                available BOOLEAN,
                eth_out DOUBLE,
                discount_plus_slippage_bps DOUBLE
            )
            """
        )
        q_rows = []
        for row in snap.get("dex_quote_grid", []):
            amt = float(row["input_steth"])
            for venue, info in row["venues"].items():
                q_rows.append(
                    (
                        amt,
                        venue,
                        bool(info["available"]),
                        float(info["eth_out"]),
                        float(info["discount_plus_slippage_bps"] or 0.0),
                    )
                )
        if q_rows:
            self.conn.executemany("INSERT INTO dex_quotes VALUES (?, ?, ?, ?, ?)", q_rows)

        self.conn.execute(
            """
            CREATE OR REPLACE TABLE ipfs_history (
                cid VARCHAR,
                date_utc VARCHAR,
                timestamp BIGINT,
                vaults_count INTEGER,
                leaves_merkle_verified INTEGER,
                total_ipfs_value_eth DOUBLE,
                total_liability_shares DOUBLE,
                total_cumulative_lido_fees_eth DOUBLE
            )
            """
        )
        h_rows = [
            (
                f["cid"],
                f["date_utc"],
                int(f["timestamp"]),
                int(f["vaults_count"]),
                int(f["leaves_merkle_verified"]),
                float(f["total_ipfs_value_eth"]),
                float(f["total_liability_shares"]),
                float(f["total_cumulative_lido_fees_eth"]),
            )
            for f in (snap.get("ipfs_history") or [])
        ]
        if h_rows:
            self.conn.executemany("INSERT INTO ipfs_history VALUES (?, ?, ?, ?, ?, ?, ?, ?)", h_rows)

    def query_dicts(self, sql: str) -> list[dict[str, Any]]:
        cur = self.conn.execute(sql)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, r, strict=False)) for r in cur.fetchall()]

    def close(self) -> None:
        self.conn.close()
