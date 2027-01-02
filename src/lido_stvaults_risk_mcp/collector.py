"""Read-only live Ethereum Mainnet & 14-day CID-verified IPFS Merkle history collector (v0.3.0)."""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .merkle import (
    LAZY_ORACLE_ADDRESS,
    compute_oz_leaf_hash,
    encode_settle_lido_fees_calldata,
    encode_update_vault_data_calldata,
    extract_merkle_proof,
    keccak256,
    parse_address_bytes,
    parse_bytes32,
    to_checksum_address,
    validate_ipfs_cid,
    verify_ipfs_cid_bytes,
    verify_oz_merkle_proof,
)

RPC_ENDPOINTS = (
    "https://ethereum-rpc.publicnode.com",
    "https://eth.drpc.org",
    "https://eth.llamarpc.com",
    "https://1rpc.io/eth",
)

RPC_MAX_BATCH_SIZE: dict[str, int] = {
    "https://ethereum-rpc.publicnode.com": 35,
    "https://eth.drpc.org": 25,
    "https://eth.llamarpc.com": 20,
    "https://1rpc.io/eth": 10,
}

IPFS_GATEWAYS = (
    "https://gateway.pinata.cloud/ipfs/",
    "https://4everland.io/ipfs/",
    "https://ipfs.filebase.io/ipfs/",
    "https://trustless-gateway.link/ipfs/",
)

MAX_IPFS_BYTES = 10 * 1024 * 1024  # Hard 10 MiB ceiling
MAX_REDIRECT_BODY_BYTES = 64 * 1024  # Hard 64 KiB cap on 3xx redirect bodies
MAX_REDIRECTS = 5
UINT256_MAX = (1 << 256) - 1
UINT48_MAX = (1 << 48) - 1
MAX_SANE_TOTAL_VALUE = (1 << 96) - 1
REPORT_FRESHNESS_DELTA_SEC = 172_800  # 2 days (VaultHub.REPORT_FRESHNESS_DELTA)
DEFAULT_HISTORY_FRAMES = 14

ADDRESSES = {
    "LIDO_LOCATOR": "0xC1d0b3DE6792Bf6b4b37EccdcC24e45978Cfd2Eb",
    "STETH": "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84",
    "WSTETH": "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0",
    "WETH": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
    "WITHDRAWAL_QUEUE": "0x889edC2eDab5f40e902b864aD4d7AdE8E412F9B1",
    "VAULT_HUB": "0x1d201BE093d847f6446530Efb0E8Fb426d176709",
    "OPERATOR_GRID": "0xC69685E89Cefc327b43B7234AC646451B27c544d",
    "LAZY_ORACLE": LAZY_ORACLE_ADDRESS,
    "DUAL_GOVERNANCE": "0xC1db28B3301331277e307FDCfF8DE28242A4486E",
    "VETO_SIGNALING_ESCROW": "0x165813A31446a98c84E20Dda8C101BB3C8228e1c",
    "DG_CONFIG_PROVIDER": "0xa1692Af6FDfdD1030E4E9c4Bc429986FA64CB5EF",
    "CHAINLINK_ETH_USD": "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419",
    "CURVE_LEGACY_POOL": "0xDC24316b9AE028F1497c275EB9192a3Ea0f67022",
    "CURVE_NG_POOL": "0x21E27a5E5513D6e65C4f830167390997aA84843a",
    "FLUID_WSTETH_ETH_POOL": "0x0B1a513ee24972DAEf112bC777a5610d4325C9e7",
    "FLUID_RESERVES_RESOLVER": "0x05Bd8269A20C472b148246De20E6852091BF16Ff",
    "UNIV3_WSTETH_WETH_1BP": "0x109830a1AAaD605BbF02a9dFA7B0B92EC2FB7dAa",
    "UNIV3_WSTETH_WETH_5BP": "0xD340B57AAcDD10F96FC1CF10e15921936F41E29c",
    "UNIV3_QUOTER_V2": "0x61fFE014bA17989E743c5F6cB21bF9697530B21e",
}

BASE_EXIT_GRID_STETH = (100, 250, 500, 1000, 1500, 2500, 5000, 10000, 25000)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SNAPSHOT_PATH = REPO_ROOT / "data" / "live_snapshot.json"
DEFAULT_IPFS_HISTORY_CACHE_PATH = REPO_ROOT / "data" / "ipfs_history_cache.json"

_NUMERIC_LABEL_RE = re.compile(r"\A(?:0x[0-9a-f]+|[0-9]+)\Z")


def _atomic_write_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text via temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = fh.name
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def _validate_global_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, url: str) -> None:
    """Enforce strictly global, non-private, non-CGNAT, non-loopback IP (including IPv4-mapped IPv6)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        _validate_global_ip(ip.ipv4_mapped, url)
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise ValueError(f"Rejected non-global/private/CGNAT IP target ({ip}) in URL: {url!r}")


def _is_obfuscated_numeric_ip_host(host: str) -> bool:
    """Detect POSIX inet_aton numeric IP aliases (127.1, 2130706433, 0x7f000001, 0177.0.0.1)."""
    labels = host.split(".")
    if not (1 <= len(labels) <= 4):
        return False
    return all(bool(_NUMERIC_LABEL_RE.match(lbl)) for lbl in labels)


def validate_https_url(url: str) -> list[str]:
    """Enforce HTTPS, reject local/obfuscated/CGNAT/private hosts, resolve DNS A/AAAA, return validated IPs."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"Invalid empty URL: {url!r}")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"HTTPS required; rejected non-HTTPS URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Embedded credentials rejected in URL: {url!r}")

    raw_host = (parsed.hostname or "").strip().lower()
    host = raw_host.rstrip(".")
    if (
        not host
        or host == "localhost"
        or host.endswith((".localhost", ".local", ".internal"))
    ):
        raise ValueError(f"Rejected unsafe or local hostname in URL: {url!r}")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        _validate_global_ip(ip, url)
        return [str(ip)]

    if _is_obfuscated_numeric_ip_host(host):
        raise ValueError(f"Rejected obfuscated numeric IP alias in URL: {url!r}")

    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for host {host!r} in URL {url!r}: {exc}") from exc

    resolved_ips: list[str] = []
    seen_ips: set[str] = set()
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if ip_str in seen_ips:
            continue
        seen_ips.add(ip_str)
        _validate_global_ip(ipaddress.ip_address(ip_str), url)
        resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ValueError(f"No valid global IP addresses resolved for host {host!r}")
    return resolved_ips


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that validates global destination IPs and pins TCP connect when direct."""

    def connect(self) -> None:
        if self._tunnel_host:
            tunnel_port = self._tunnel_port or 443
            validate_https_url(f"https://{self._tunnel_host}:{tunnel_port}/")
            raw_sock = socket.create_connection(
                (self.host, self.port), self.timeout, self.source_address
            )
            try:
                self.sock = raw_sock
                self._tunnel()
                self.sock = self._context.wrap_socket(
                    self.sock, server_hostname=self._tunnel_host
                )
            except Exception:
                raw_sock.close()
                raise
            return

        port = self.port or 443
        pinned_ips = validate_https_url(f"https://{self.host}:{port}/")
        last_err: OSError | None = None
        raw_sock = None
        for ip_str in pinned_ips:
            try:
                raw_sock = socket.create_connection((ip_str, port), self.timeout, self.source_address)
                break
            except OSError as exc:
                last_err = exc
        if raw_sock is None:
            raise last_err or OSError(f"Failed to connect to pinned IP for {self.host}")
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


class _SafeHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPS-only handler backed by _PinnedHTTPSConnection (TLS SNI + pinned global IP)."""

    def __init__(self) -> None:
        super().__init__(context=ssl.create_default_context())

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:  # type: ignore[override]
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


class _RejectHTTPHandler(urllib.request.BaseHandler):
    """Explicitly reject any plain HTTP request."""

    def http_open(self, req: urllib.request.Request) -> Any:
        raise ValueError(f"HTTPS required; rejected plain HTTP request: {req.full_url!r}")


class _SafeHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP downgrades, validate redirect target DNS/IP, and cap/close 3xx bodies (<= 64 KiB)."""

    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        validate_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

    def http_error_302(self, req, fp, code, msg, headers):  # type: ignore[override]
        if "location" in headers:
            newurl = headers["location"]
        elif "uri" in headers:
            newurl = headers["uri"]
        else:
            return
        newurl = urllib.parse.urljoin(req.full_url, newurl)
        validate_https_url(newurl)

        # Drain at most MAX_REDIRECT_BODY_BYTES and close the redirect body immediately.
        if fp is not None:
            try:
                fp.read(MAX_REDIRECT_BODY_BYTES)
            finally:
                fp.close()

        new_req = self.redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return
        visited = getattr(req, "redirect_dict", {})
        if len(visited) >= self.max_redirections or visited.get(newurl, 0) >= 2:
            raise urllib.error.HTTPError(
                req.full_url, code, f"{self.inf_msg}{msg}", headers, None
            )
        new_req.redirect_dict = visited  # type: ignore[attr-defined]
        visited[newurl] = visited.get(newurl, 0) + 1
        return self.parent.open(new_req, timeout=req.timeout)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_SAFE_OPENER = urllib.request.build_opener(
    _RejectHTTPHandler(),
    _SafeHTTPSHandler(),
    _SafeHTTPSRedirectHandler(),
)


def _sel(sig: str) -> str:
    return "0x" + keccak256(sig.encode("ascii"))[:4].hex()


def _arg_addr(addr: str) -> str:
    return parse_address_bytes(addr).hex().rjust(64, "0")


def _arg_u256(val: int) -> str:
    return int(val).to_bytes(32, "big").hex()


def _arg_i128(val: int) -> str:
    return int(val).to_bytes(32, "big", signed=True).hex()


def _https_bytes(
    url: str,
    body: dict[str, Any] | list[dict[str, Any]] | None = None,
    timeout: int = 18,
    max_bytes: int = MAX_IPFS_BYTES,
) -> bytes:
    validate_https_url(url)
    headers = {"User-Agent": "lido-stvaults-risk-mcp/0.3", "Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers)
    with _SAFE_OPENER.open(req, timeout=timeout) as resp:
        validate_https_url(resp.geturl())
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(f"Response from {url} exceeded {max_bytes} byte safety ceiling")
        return raw


def _https_json(
    url: str,
    body: dict[str, Any] | list[dict[str, Any]] | None = None,
    timeout: int = 18,
    max_bytes: int = MAX_IPFS_BYTES,
) -> Any:
    return json.loads(_https_bytes(url, body=body, timeout=timeout, max_bytes=max_bytes).decode("utf-8"))


def _is_evm_revert_error(err: Any) -> bool:
    """Distinguish genuine EVM execution reverts from RPC rate-limits, gas-cap, or node outages."""
    if not isinstance(err, dict):
        return False
    code = err.get("code")
    msg = str(err.get("message") or "").lower()
    if code == 3 or "execution reverted" in msg or "invalid opcode" in msg:
        return True
    if any(
        tok in msg
        for tok in (
            "rate",
            "limit",
            "timeout",
            "too many",
            "unavailable",
            "capacity",
            "gas required exceeds allowance",
            "out of gas",
        )
    ):
        return False
    return "revert" in msg


def _rpc_batch(
    calls: list[dict[str, Any]],
    chunk_size: int = 35,
    preferred_rpc: str | None = None,
    allow_call_errors: set[int] | None = None,
) -> tuple[dict[int, Any], str]:
    if not calls:
        return {}, preferred_rpc or RPC_ENDPOINTS[0]

    call_ids = [c.get("id") for c in calls]
    if len(set(call_ids)) != len(call_ids):
        raise ValueError("Duplicate JSON-RPC batch call IDs detected in _rpc_batch")

    out: dict[int, Any] = {}
    allowed_err_ids = allow_call_errors or set()
    endpoints = list(RPC_ENDPOINTS)
    if preferred_rpc in endpoints:
        endpoints.remove(preferred_rpc)
        endpoints.insert(0, preferred_rpc)

    used_rpc = endpoints[0]
    for i in range(0, len(calls), chunk_size):
        chunk = calls[i : i + chunk_size]
        last_err: Exception | None = None
        chunk_map: dict[int, Any] | None = None

        for rpc in endpoints:
            rpc_limit = max(1, min(chunk_size, RPC_MAX_BATCH_SIZE.get(rpc, chunk_size)))
            try:
                parsed_chunk: dict[int, Any] = {}
                for sub_i in range(0, len(chunk), rpc_limit):
                    sub_chunk = chunk[sub_i : sub_i + rpc_limit]
                    expected_ids = {c["id"] for c in sub_chunk}
                    res = _https_json(rpc, sub_chunk, timeout=18)
                    sub_parsed: dict[int, Any] = {}
                    if isinstance(res, list):
                        for item in res:
                            if isinstance(item, dict) and item.get("id") in expected_ids:
                                sub_parsed[item["id"]] = item
                    elif (
                        isinstance(res, dict)
                        and res.get("id") in expected_ids
                        and len(expected_ids) == 1
                    ):
                        sub_parsed[res["id"]] = res
                    else:
                        raise ValueError(f"Invalid JSON-RPC batch response from {rpc}: {str(res)[:160]}")

                    if set(sub_parsed.keys()) != expected_ids:
                        raise ValueError(f"Incomplete JSON-RPC batch response from {rpc}")

                    for cid, item in sub_parsed.items():
                        if "error" in item and (
                            cid not in allowed_err_ids or not _is_evm_revert_error(item["error"])
                        ):
                            raise ValueError(f"RPC call id={cid} error on {rpc}: {item['error']}")
                    parsed_chunk.update(sub_parsed)

                chunk_map = parsed_chunk
                used_rpc = rpc
                break
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError) as exc:
                last_err = exc

        if chunk_map is None:
            raise RuntimeError(f"All Ethereum Mainnet RPC endpoints failed for batch: {last_err}")
        out.update(chunk_map)
    return out, used_rpc


def _verify_all_tree_leaves(payload: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], str]:
    """Verify structural completeness + 100% of OpenZeppelin double-keccak256 leaves in an IPFS Merkle doc."""
    if not isinstance(payload, dict) or not payload:
        raise ValueError("IPFS Merkle tree payload must be a non-empty JSON object")
    tree_nodes = payload.get("tree")
    if not isinstance(tree_nodes, list) or not tree_nodes:
        raise ValueError("Missing or invalid tree array in IPFS report")
    root_hex = "0x" + parse_bytes32(str(tree_nodes[0])).hex()

    values = payload.get("values")
    if not isinstance(values, list) or len(values) == 0:
        raise ValueError("IPFS report values array must be a non-empty list")
    if len(values) > 10_000:
        raise ValueError(f"Unexpectedly large IPFS values array: {len(values)}")

    expected_tree_len = 2 * len(values) - 1
    if len(tree_nodes) != expected_tree_len:
        raise ValueError(
            f"Malformed Merkle tree length: got {len(tree_nodes)}, expected {expected_tree_len} for {len(values)} leaves"
        )
    leaf_start_idx = len(tree_nodes) - len(values)

    leaves: dict[str, dict[str, Any]] = {}
    seen_tree_indices: set[int] = set()
    for entry in values:
        if not isinstance(entry, dict) or "value" not in entry or "treeIndex" not in entry:
            raise ValueError("Malformed leaf entry in IPFS report")
        vals = entry["value"]
        raw_t_idx = entry["treeIndex"]
        if not isinstance(vals, list) or len(vals) < 6:
            raise ValueError("Malformed leaf value tuple in IPFS report")
        if isinstance(raw_t_idx, bool) or not isinstance(raw_t_idx, int) or raw_t_idx < 0:
            raise ValueError(f"Invalid leaf treeIndex: {raw_t_idx!r}")
        t_idx = raw_t_idx
        if t_idx < leaf_start_idx or t_idx >= len(tree_nodes):
            raise ValueError(
                f"Invalid leaf treeIndex {t_idx}: must be in leaf range [{leaf_start_idx}, {len(tree_nodes) - 1}]"
            )
        if t_idx in seen_tree_indices:
            raise ValueError(f"Duplicate leaf treeIndex in IPFS Merkle report: {t_idx}")
        seen_tree_indices.add(t_idx)

        v_addr = "0x" + parse_address_bytes(str(vals[0])).hex()
        v_checksum = to_checksum_address(v_addr)
        if v_addr in leaves:
            raise ValueError(f"Duplicate vault leaf in IPFS Merkle report: {v_addr}")
        try:
            t_val = int(vals[1])
            cum_fees = int(vals[2])
            liab_sh = int(vals[3])
            max_liab_sh = int(vals[4])
            slash_res = int(vals[5])
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid integer field in leaf for {v_addr}: {exc}") from exc

        leaf_hash = compute_oz_leaf_hash(v_addr, t_val, cum_fees, liab_sh, max_liab_sh, slash_res)
        proof = extract_merkle_proof(tree_nodes, t_idx)
        if not verify_oz_merkle_proof(proof, root_hex, leaf_hash):
            raise ValueError(f"Cryptographic Merkle proof verification failed for vault {v_addr}")
        leaves[v_addr] = {
            "checksum_address": v_checksum,
            "ipfs_total_value_wei": t_val,
            "ipfs_cumulative_lido_fees_wei": cum_fees,
            "ipfs_liability_shares_wei": liab_sh,
            "ipfs_max_liability_shares_wei": max_liab_sh,
            "ipfs_slashing_reserve_wei": slash_res,
            "tree_index": t_idx,
            "leaf_hash": "0x" + leaf_hash.hex(),
            "proof": proof,
            "merkle_verified": True,
        }
    return leaves, root_hex


def _fetch_ipfs_tree_doc(cid: str, expected_root: str | None = None) -> tuple[dict[str, Any], str]:
    """Fetch IPFS report and verify CID SHA-256 content hash (+ on-chain expected_root fallback if non-standard chunking)."""
    safe_cid = validate_ipfs_cid(cid)
    exp_bytes = parse_bytes32(expected_root) if expected_root is not None else None
    last_err: Exception | None = None
    for gw in IPFS_GATEWAYS:
        url = gw + safe_cid
        try:
            raw_bytes = _https_bytes(url, timeout=15, max_bytes=MAX_IPFS_BYTES)
            used_root_fallback = False
            try:
                cid_match = verify_ipfs_cid_bytes(safe_cid, raw_bytes)
            except ValueError:
                if exp_bytes is None:
                    raise
                cid_match = False
                used_root_fallback = True

            if not cid_match and not used_root_fallback:
                raise ValueError(f"CID SHA-256 content-hash mismatch for {safe_cid} from {gw}")

            payload = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(payload, dict) or not payload:
                raise ValueError("IPFS payload root must be a non-empty JSON object")
            tree = payload.get("tree")
            if not isinstance(tree, list) or not tree:
                raise ValueError("IPFS payload missing Merkle tree array")
            actual_bytes = parse_bytes32(str(tree[0]))
            if exp_bytes is not None and actual_bytes != exp_bytes:
                raise ValueError(
                    f"IPFS tree[0] mismatch: got 0x{actual_bytes.hex()}, expected 0x{exp_bytes.hex()}"
                )
            if used_root_fallback:
                # Non-standard UnixFS chunking on head report: require full structural & 100% leaf verification against on-chain root
                _verify_all_tree_leaves(payload)
            return payload, gw
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError) as exc:
            last_err = exc
    raise RuntimeError(f"Failed to fetch CID-verified IPFS report {safe_cid}: {last_err}")


def _is_valid_cached_frame(cached: Any, expected_cid: str, newer_timestamp: int) -> bool:
    """Strictly validate all 15 required fields of a cached historical IPFS Merkle frame."""
    if not isinstance(cached, dict) or cached.get("cid") != expected_cid:
        return False
    if cached.get("cid_sha256_verified") is not True:
        return False
    required_keys = (
        "cid",
        "prev_cid",
        "tree_root",
        "cid_sha256_verified",
        "timestamp",
        "date_utc",
        "ref_slot",
        "block_number",
        "vaults_count",
        "leaves_merkle_verified",
        "active_minting_vaults",
        "total_ipfs_value_eth",
        "total_liability_shares",
        "total_cumulative_lido_fees_eth",
        "vault_cumulative_lido_fees_wei",
    )
    if any(k not in cached for k in required_keys):
        return False

    try:
        parse_bytes32(str(cached["tree_root"]))
        prev_raw = cached["prev_cid"]
        if not isinstance(prev_raw, str):
            return False
        if prev_raw:
            validate_ipfs_cid(prev_raw)

        for int_key in (
            "timestamp",
            "ref_slot",
            "block_number",
            "vaults_count",
            "leaves_merkle_verified",
            "active_minting_vaults",
        ):
            val = cached[int_key]
            if isinstance(val, bool) or not isinstance(val, int):
                return False

        ts = cached["timestamp"]
        vc = cached["vaults_count"]
        lv = cached["leaves_merkle_verified"]
        amv = cached["active_minting_vaults"]
        if not (0 < ts < newer_timestamp and vc > 0 and lv == vc and 0 <= amv <= vc):
            return False
        if cached["ref_slot"] < 0 or cached["block_number"] < 0:
            return False

        expected_date = datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d")
        if cached["date_utc"] != expected_date:
            return False

        for flt_key in (
            "total_ipfs_value_eth",
            "total_liability_shares",
            "total_cumulative_lido_fees_eth",
        ):
            fval = cached[flt_key]
            if isinstance(fval, bool) or not isinstance(fval, (int, float)):
                return False
            if not math.isfinite(float(fval)) or float(fval) < 0.0:
                return False

        vault_fees = cached["vault_cumulative_lido_fees_wei"]
        if not isinstance(vault_fees, dict) or len(vault_fees) != vc:
            return False
        sum_fees_wei = 0
        for v_addr, v_fee in vault_fees.items():
            if not isinstance(v_addr, str) or ("0x" + parse_address_bytes(v_addr).hex()) != v_addr:
                return False
            if isinstance(v_fee, bool) or not isinstance(v_fee, int) or v_fee < 0:
                return False
            sum_fees_wei += v_fee
        if abs(round(sum_fees_wei / 1e18, 6) - float(cached["total_cumulative_lido_fees_eth"])) > 1e-6:
            return False
    except (ValueError, TypeError, OverflowError):
        return False
    return True


def _collect_verified_ipfs_history(
    head_cid: str,
    head_payload: dict[str, Any],
    head_leaves: dict[str, dict[str, Any]],
    head_root: str,
    max_frames: int = DEFAULT_HISTORY_FRAMES,
    cache_path: Path = DEFAULT_IPFS_HISTORY_CACHE_PATH,
    write_cache: bool = True,
) -> list[dict[str, Any]]:
    """Walk prevTreeCID chain backward, verifying CID SHA-256 content hashes + 100% of Merkle leaves."""
    cache: dict[str, dict[str, Any]] = {}
    if cache_path.exists():
        try:
            loaded = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cache = loaded
        except (json.JSONDecodeError, OSError):
            cache = {}

    def _summarize_doc(
        cid: str, doc: dict[str, Any], leaves: dict[str, dict[str, Any]], root_hex: str
    ) -> dict[str, Any]:
        prev_raw = doc.get("prevTreeCID") or ""
        prev_safe = validate_ipfs_cid(prev_raw) if prev_raw else ""
        ts = int(doc.get("timestamp") or 0)
        tot_val_wei = sum(x["ipfs_total_value_wei"] for x in leaves.values())
        tot_fees_wei = sum(x["ipfs_cumulative_lido_fees_wei"] for x in leaves.values())
        tot_liab_sh_wei = sum(x["ipfs_liability_shares_wei"] for x in leaves.values())
        minting_cnt = sum(1 for x in leaves.values() if x["ipfs_liability_shares_wei"] > 0)
        vault_fees_wei = {
            addr: int(leaf["ipfs_cumulative_lido_fees_wei"])
            for addr, leaf in sorted(leaves.items())
        }
        return {
            "cid": cid,
            "prev_cid": prev_safe,
            "tree_root": root_hex,
            "cid_sha256_verified": True,
            "timestamp": ts,
            "date_utc": datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d") if ts else "",
            "ref_slot": int(doc.get("refSlot") or 0),
            "block_number": int(doc.get("blockNumber") or 0),
            "vaults_count": len(leaves),
            "leaves_merkle_verified": len(leaves),
            "active_minting_vaults": minting_cnt,
            "total_ipfs_value_eth": round(tot_val_wei / 1e18, 4),
            "total_liability_shares": round(tot_liab_sh_wei / 1e18, 4),
            "total_cumulative_lido_fees_eth": round(tot_fees_wei / 1e18, 6),
            "vault_cumulative_lido_fees_wei": vault_fees_wei,
        }

    frames: list[dict[str, Any]] = []
    head_summary = _summarize_doc(head_cid, head_payload, head_leaves, head_root)
    cache[head_cid] = head_summary
    cache_dirty = True
    frames.append(head_summary)

    cur_cid = head_summary["prev_cid"]
    seen = {head_cid}
    while cur_cid and len(frames) < max_frames and cur_cid not in seen:
        seen.add(cur_cid)
        safe_cid = validate_ipfs_cid(cur_cid)
        newer_ts = int(frames[-1]["timestamp"])
        cached = cache.get(safe_cid)
        if _is_valid_cached_frame(cached, safe_cid, newer_ts):
            frames.append(cached)  # type: ignore[arg-type]
            cur_cid = str(cached.get("prev_cid") or "")  # type: ignore[union-attr]
            continue

        doc, _ = _fetch_ipfs_tree_doc(safe_cid, expected_root=None)
        leaves, root_hex = _verify_all_tree_leaves(doc)
        summary = _summarize_doc(safe_cid, doc, leaves, root_hex)
        if not (0 < summary["timestamp"] < newer_ts):
            raise ValueError(f"Non-monotonic timestamp in historical IPFS frame {safe_cid}")
        cache[safe_cid] = summary
        cache_dirty = True
        frames.append(summary)
        cur_cid = summary["prev_cid"]

    if cache_dirty and write_cache:
        _atomic_write_text(cache_path, json.dumps(cache, indent=2, ensure_ascii=False) + "\n")

    return list(reversed(frames))


def _discover_exact_fluid_swap_cap(
    block_tag: str,
    total_shares_wei: int,
    total_pooled_eth_wei: int,
    active_rpc: str,
) -> tuple[int, int | None, str]:
    """Multi-stage parallel block-pinned search for Fluid DEX's exact single-swap ceiling (1 stETH res)."""
    s_fluid_est = _sel("estimateSwapIn(address,bool,uint256,uint256)")
    stage1 = [
        1, 10, 50, 100, 250, 500, 750, 1000, 1250, 1500, 1750, 2000,
        2500, 3000, 4000, 5000, 7500, 10000, 12500, 15000, 20000, 25000,
    ]

    def _probe_points(pts: list[int], rpc_in: str) -> tuple[int, int | None, str]:
        calls = []
        opt_ids = set()
        for idx, amt in enumerate(pts):
            wst_wei = (amt * 10**18 * total_shares_wei) // total_pooled_eth_wei
            data = (
                s_fluid_est
                + _arg_addr(ADDRESSES["FLUID_WSTETH_ETH_POOL"])
                + _arg_u256(1)
                + _arg_u256(wst_wei)
                + _arg_u256(0)
            )
            opt_ids.add(idx)
            calls.append(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "eth_call",
                    "params": [{"to": ADDRESSES["FLUID_RESERVES_RESOLVER"], "data": data}, block_tag],
                }
            )
        rmap, rpc_out = _rpc_batch(calls, preferred_rpc=rpc_in, allow_call_errors=opt_ids)
        best_ok = 0
        first_fail: int | None = None
        for idx, amt in enumerate(pts):
            resp = rmap.get(idx) or {}
            w = _words(resp.get("result", "0x")) if "result" in resp and "error" not in resp else []
            out_eth = (int(w[0], 16) / 1e18) if w else 0.0
            if out_eth > 0:
                best_ok = amt
            else:
                first_fail = amt
                break
        return best_ok, first_fail, rpc_out

    lo, hi, rpc_used = _probe_points(stage1, active_rpc)
    if hi is None:
        return lo, None, rpc_used

    while hi - lo > 1:
        if hi - lo <= 20:
            sub = list(range(lo + 1, hi))
        else:
            sub = sorted({round(lo + (hi - lo) * k / 20) for k in range(1, 20)} - {lo, hi})
        if not sub:
            break
        sub_ok, sub_fail, rpc_used = _probe_points(sub, rpc_used)
        lo = max(lo, sub_ok)
        if sub_fail is not None:
            hi = sub_fail
        else:
            break
    return lo, hi, rpc_used


def _encode_get_withdrawal_status(req_ids: list[int]) -> str:
    return (
        _sel("getWithdrawalStatus(uint256[])")
        + _arg_u256(32)
        + _arg_u256(len(req_ids))
        + "".join(_arg_u256(r) for r in req_ids)
    )


def _decode_withdrawal_statuses(hex_val: str) -> list[tuple[int, int, int, bool]]:
    """Decode WithdrawalRequestStatus[] into [(amountOfStETH_wei, amountOfShares_wei, timestamp, isFinalized)]."""
    w = _words(hex_val)
    if len(w) < 2:
        return []
    count = int(w[1], 16)
    rows: list[tuple[int, int, int, bool]] = []
    for k in range(count):
        off = 2 + k * 6
        if off + 5 >= len(w):
            break
        amt_steth = int(w[off], 16)
        amt_shares = int(w[off + 1], 16)
        ts = int(w[off + 3], 16)
        is_fin = int(w[off + 4], 16) == 1
        rows.append((amt_steth, amt_shares, ts, is_fin))
    return rows


def _collect_withdrawal_queue_telemetry(
    wq_addr: str,
    block_tag: str,
    block_timestamp: int,
    last_finalized_id: int,
    last_request_id: int,
    unfinalized_steth_wei: int,
    buffered_eth_wei: int,
    share_rate: float,
    active_rpc: str,
) -> tuple[dict[str, Any], str]:
    """Derive live head wait age, trailing finalization ETH/day, tail wait, and 7d/14d share-rate APR."""
    calls: list[dict[str, Any]] = []
    # Fetch 4 contiguous chunks of 350 finalized requests (~1400 requests) for exact trailing finalization rate
    chunk_n = 350
    for b_idx in range(4):
        hi = last_finalized_id - b_idx * chunk_n
        lo = max(1, hi - chunk_n + 1)
        if hi >= lo and hi >= 1:
            ids = list(range(lo, hi + 1))
            calls.append(
                {
                    "jsonrpc": "2.0",
                    "id": b_idx,
                    "method": "eth_call",
                    "params": [{"to": wq_addr, "data": _encode_get_withdrawal_status(ids)}, block_tag],
                }
            )

    # Sample unfinalized requests (including head last_finalized_id + 1 and tail last_request_id) for head wait & 7d APR
    unfin_sample_ids: list[int] = []
    if last_request_id > last_finalized_id:
        span = last_request_id - last_finalized_id
        step = max(1, span // 24)
        sample_set = set(range(last_finalized_id + 1, last_request_id + 1, step))
        sample_set.add(last_finalized_id + 1)
        sample_set.add(last_request_id)
        unfin_sample_ids = sorted(sample_set)
        calls.append(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "eth_call",
                "params": [
                    {"to": wq_addr, "data": _encode_get_withdrawal_status(unfin_sample_ids)},
                    block_tag,
                ],
            }
        )

    # Extra older checkpoints in case 1400 finalized requests cover < 14 days
    older_ids = sorted({max(1, last_finalized_id - d) for d in (2000, 3000, 4500) if last_finalized_id > d})
    if older_ids:
        calls.append(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "eth_call",
                "params": [{"to": wq_addr, "data": _encode_get_withdrawal_status(older_ids)}, block_tag],
            }
        )

    if not calls:
        return (
            {
                "last_finalized_request_id": last_finalized_id,
                "last_request_id": last_request_id,
                "head_unfinalized_wait_days": 0.0,
                "trailing_finalization_eth_per_day": 20_000.0,
                "estimated_tail_wait_days": 0.0,
                "live_7d_staking_apr_pct": 2.8,
                "live_14d_staking_apr_pct": 2.8,
            },
            active_rpc,
        )

    res_map, rpc_used = _rpc_batch(calls, preferred_rpc=active_rpc)
    fin_rows: list[tuple[int, int, int, bool]] = []
    for b_idx in reversed(range(4)):
        if b_idx in res_map:
            fin_rows.extend(_decode_withdrawal_statuses(_require_hex(res_map[b_idx], f"WQ.status[{b_idx}]")))
    unfin_rows = (
        _decode_withdrawal_statuses(_require_hex(res_map[10], "WQ.unfinalizedStatus"))
        if 10 in res_map
        else []
    )
    older_rows = (
        _decode_withdrawal_statuses(_require_hex(res_map[11], "WQ.olderStatus"))
        if 11 in res_map
        else []
    )

    head_wait_days = (
        max(0.0, (block_timestamp - unfin_rows[0][2]) / 86400.0)
        if unfin_rows and unfin_rows[0][2] > 0
        else 0.0
    )

    # Trailing finalized cohort throughput (ETH/day)
    trailing_rate_eth_per_day = 20_000.0
    if len(fin_rows) >= 2:
        newest_fin_ts = fin_rows[-1][2]
        oldest_fin_ts = fin_rows[0][2]
        span_days = (newest_fin_ts - oldest_fin_ts) / 86400.0
        if span_days >= 0.25:
            tot_fin_eth = sum(r[0] for r in fin_rows) / 1e18
            if tot_fin_eth > 0:
                trailing_rate_eth_per_day = tot_fin_eth / span_days

    unfin_eth = unfinalized_steth_wei / 1e18
    buf_eth = buffered_eth_wei / 1e18
    if last_request_id <= last_finalized_id or unfin_eth <= 0.0:
        tail_wait_days = 0.0
    elif unfin_eth <= buf_eth:
        tail_wait_days = head_wait_days
    else:
        tail_wait_days = max(head_wait_days, (unfin_eth - buf_eth) / max(1.0, trailing_rate_eth_per_day))

    all_rate_rows = [
        r for r in (older_rows + fin_rows + unfin_rows) if r[0] > 0 and r[1] > 0 and 0 < r[2] < block_timestamp - 3600
    ]

    def _estimate_apr(target_days: float) -> float:
        if not all_rate_rows:
            return 2.8
        target_ts = block_timestamp - int(target_days * 86400)
        best = min(all_rate_rows, key=lambda r: abs(r[2] - target_ts))
        dt_days = (block_timestamp - best[2]) / 86400.0
        if dt_days <= 0.05:
            return 2.8
        old_rate = best[0] / best[1]
        if old_rate <= 0:
            return 2.8
        apr = ((share_rate / old_rate) - 1.0) * (365.0 / dt_days) * 100.0
        return round(max(0.0, min(50.0, apr)), 4)

    return (
        {
            "last_finalized_request_id": last_finalized_id,
            "last_request_id": last_request_id,
            "head_unfinalized_wait_days": round(head_wait_days, 4),
            "trailing_finalization_eth_per_day": round(trailing_rate_eth_per_day, 2),
            "estimated_tail_wait_days": round(tail_wait_days, 4),
            "live_7d_staking_apr_pct": _estimate_apr(7.0),
            "live_14d_staking_apr_pct": _estimate_apr(14.0),
        },
        rpc_used,
    )


def _double_cache_get_inout_for_ref_slot(rec_w: list[str], target_ref_slot: int) -> tuple[int, int, bool]:
    """Exact port of RefSlotCache.sol currentValue() and getValueForRefSlot(_refSlot).

    Returns (current_in_out_delta, in_out_delta_on_ref_slot, cache_overwritten).
    """
    val0 = int.from_bytes(bytes.fromhex(rec_w[5]), "big", signed=True)
    on_ref0 = int.from_bytes(bytes.fromhex(rec_w[6]), "big", signed=True)
    slot0 = int(rec_w[7], 16)

    val1 = int.from_bytes(bytes.fromhex(rec_w[8]), "big", signed=True)
    on_ref1 = int.from_bytes(bytes.fromhex(rec_w[9]), "big", signed=True)
    slot1 = int(rec_w[10], 16)

    cache = [(val0, on_ref0, slot0), (val1, on_ref1, slot1)]
    active_idx = 0 if slot0 >= slot1 else 1
    prev_idx = 1 - active_idx

    cur_val = cache[active_idx][0]
    if target_ref_slot > cache[active_idx][2]:
        return cur_val, cache[active_idx][0], False
    if target_ref_slot > cache[prev_idx][2]:
        return cur_val, cache[active_idx][1], False
    if target_ref_slot == cache[prev_idx][2]:
        return cur_val, cache[prev_idx][1], False
    # RefSlotCache.sol:152 -> revert InOutDeltaCacheIsOverwritten()
    return cur_val, cur_val, True


def _process_lazy_oracle_total_value(
    reported_tv_wei: int,
    ref_inout_wei: int,
    rep_tv_wei: int,
    rep_inout_wei: int,
    report_timestamp: int,
    quar_pending_wei: int,
    quar_start_ts: int,
    quarantine_period_sec: int,
    max_reward_ratio_bp: int,
) -> tuple[int, bool]:
    """Exact port of LazyOracle.sol _processTotalValue & _determineQuarantineState (all 3 branches)."""
    if reported_tv_wei > MAX_SANE_TOTAL_VALUE:
        return 0, False

    onchain_tv_on_ref_slot = rep_tv_wei + ref_inout_wei - rep_inout_wei
    if onchain_tv_on_ref_slot < 0:
        return 0, False

    total_bp = 10_000
    quarantine_threshold = (onchain_tv_on_ref_slot * (total_bp + max_reward_ratio_bp)) // total_bp

    if quar_pending_wei == 0:
        # QuarantineState.NO_QUARANTINE
        if reported_tv_wei <= quarantine_threshold:
            return reported_tv_wei, True
        return onchain_tv_on_ref_slot, True

    is_expired = (report_timestamp - quar_start_ts) >= quarantine_period_sec
    if not is_expired:
        # QuarantineState.QUARANTINE_ACTIVE
        if reported_tv_wei <= quarantine_threshold:
            return reported_tv_wei, True
        return onchain_tv_on_ref_slot, True

    # QuarantineState.QUARANTINE_EXPIRED
    quarantine_threshold_with_rewards = quarantine_threshold + (
        quar_pending_wei * (total_bp + max_reward_ratio_bp)
    ) // total_bp
    if reported_tv_wei <= quarantine_threshold_with_rewards:
        return reported_tv_wei, True
    return onchain_tv_on_ref_slot + quar_pending_wei, True


def _compute_post_refresh_vault_state_wei(
    *,
    tv_onchain_wei: int,
    rep_ts: int,
    rep_tv_wei: int,
    rep_inout_wei: int,
    lf: dict[str, Any] | None,
    rec_w: list[str],
    report_ref_slot: int,
    report_timestamp: int,
    block_timestamp: int,
    quar_pending_wei: int,
    quar_start_ts: int,
    quarantine_period_sec: int,
    max_reward_ratio_bp: int,
    max_lido_fee_rate_per_sec: int,
    avail_bal_wei: int,
    conn_rr_bp: int,
    disconnect_initiated_ts: int,
    is_pending_disconnect: bool,
    vault_hub_is_paused: bool,
    sim_ok: bool,
    total_pooled_eth_wei: int,
    total_shares_wei: int,
    settleable_fees_onchain_wei: int,
    settled_fees_onchain_wei: int,
) -> tuple[int, int, int, bool]:
    """Exact port of LazyOracle._handleSanityChecks + _processTotalValue + VaultHub._applyVaultReport + _settleableLidoFeesValue.

    Returns (post_refresh_total_value_wei, post_refresh_unsettled_fees_wei, post_refresh_settleable_fees_wei, sanity_ok).
    """
    prev_cum_fees_wei = int(rec_w[13], 16)
    unsettled_onchain_wei = max(0, prev_cum_fees_wei - settled_fees_onchain_wei)
    freshness_window_ok = (block_timestamp - report_timestamp) < REPORT_FRESHNESS_DELTA_SEC

    # Already applied (or vault not yet in latest LazyOracle tree)
    if lf is None or report_timestamp <= rep_ts:
        can_settle_now = freshness_window_ok and (not is_pending_disconnect) and (not vault_hub_is_paused)
        return (
            tv_onchain_wei,
            unsettled_onchain_wei,
            settleable_fees_onchain_wei if can_settle_now else 0,
            True,
        )

    # _handleSanityChecks step 1: DoubleRefSlotCache
    cur_inout, ref_inout, cache_overwritten = _double_cache_get_inout_for_ref_slot(rec_w, report_ref_slot)
    if cache_overwritten or vault_hub_is_paused or not sim_ok:
        return tv_onchain_wei, unsettled_onchain_wei, 0, False

    # _handleSanityChecks step 2: _processTotalValue (3-branch quarantine state machine)
    reported_tv_wei = int(lf["ipfs_total_value_wei"])
    checked_tv_wei, tv_ok = _process_lazy_oracle_total_value(
        reported_tv_wei=reported_tv_wei,
        ref_inout_wei=ref_inout,
        rep_tv_wei=rep_tv_wei,
        rep_inout_wei=rep_inout_wei,
        report_timestamp=report_timestamp,
        quar_pending_wei=quar_pending_wei,
        quar_start_ts=quar_start_ts,
        quarantine_period_sec=quarantine_period_sec,
        max_reward_ratio_bp=max_reward_ratio_bp,
    )
    if not tv_ok:
        return tv_onchain_wei, unsettled_onchain_wei, 0, False

    # _handleSanityChecks step 3: dynamic total value underflow
    tv_post_signed = checked_tv_wei + cur_inout - ref_inout
    if tv_post_signed < 0:
        return tv_onchain_wei, unsettled_onchain_wei, 0, False

    # _handleSanityChecks step 4: cumulative Lido fees monotonicity + max fee rate per second
    rep_cum_fees_wei = int(lf["ipfs_cumulative_lido_fees_wei"])
    if prev_cum_fees_wei > rep_cum_fees_wei:
        return tv_onchain_wei, unsettled_onchain_wei, 0, False
    max_fee_delta = (report_timestamp - rep_ts) * max_lido_fee_rate_per_sec
    if (rep_cum_fees_wei - prev_cum_fees_wei) > max_fee_delta:
        return tv_onchain_wei, unsettled_onchain_wei, 0, False

    # _handleSanityChecks step 5: maxLiabilityShares >= liabilityShares
    rep_liab = int(lf["ipfs_liability_shares_wei"])
    rep_max_liab = int(lf["ipfs_max_liability_shares_wei"])
    if rep_max_liab < rep_liab:
        return tv_onchain_wei, unsettled_onchain_wei, 0, False

    # VaultHub.applyVaultReport disconnect completion branch (VaultHub.sol:542-555)
    rec_liab = int(rec_w[4], 16)
    rep_slashing_reserve = int(lf["ipfs_slashing_reserve_wei"])
    post_unsettled_wei = max(0, rep_cum_fees_wei - settled_fees_onchain_wei)
    if (
        is_pending_disconnect
        and disconnect_initiated_ts <= report_timestamp
        and rep_slashing_reserve == 0
        and rec_liab == 0
    ):
        # Vault disconnect completes and deletes vault; Tx #2 settleLidoFees would revert NotConnectedToHub
        return tv_post_signed, post_unsettled_wei, 0, True

    # VaultHub._applyVaultReport + _settleableLidoFeesValue
    tv_post = tv_post_signed
    rec_max_liab = int(rec_w[3], 16)
    max_liab_post = max(rec_liab, rep_liab) if rec_max_liab == rep_max_liab else rec_max_liab

    min_res_post = max(10**18, rep_slashing_reserve)
    liab_eth_post = _ceil_div(max_liab_post * total_pooled_eth_wei, total_shares_wei)
    reserve_part = (
        _ceil_div(liab_eth_post * conn_rr_bp, 10_000 - conn_rr_bp)
        if conn_rr_bp < 10_000
        else tv_post
    )
    locked_post = liab_eth_post + max(reserve_part, min_res_post)

    redemption_eth = _ceil_div(int(rec_w[12], 16) * total_pooled_eth_wei, total_shares_wei)
    liquid_after_redemptions = max(0, min(avail_bal_wei, tv_post) - redemption_eth)
    unlocked_post = max(0, tv_post - locked_post)
    wd_incl_fees_post = min(liquid_after_redemptions, unlocked_post)
    settleable_post_wei = min(wd_incl_fees_post, post_unsettled_wei)

    if is_pending_disconnect or not freshness_window_ok:
        settleable_post_wei = 0

    return tv_post, post_unsettled_wei, settleable_post_wei, True


def _require_hex(item: dict[str, Any], label: str) -> str:
    if "error" in item:
        raise RuntimeError(f"RPC error on {label}: {item['error']}")
    val = item.get("result")
    if not isinstance(val, str) or not val.startswith("0x") or len(val) < 4:
        raise RuntimeError(f"Empty or invalid hex result on {label}: {val!r}")
    return val


def _words(hex_val: str) -> list[str]:
    if not hex_val.startswith("0x") or len(hex_val) < 66:
        return []
    body = hex_val[2:]
    return [body[i : i + 64] for i in range(0, (len(body) // 64) * 64, 64)]


def _req_u256(item: dict[str, Any], label: str) -> int:
    return int(_require_hex(item, label), 16)


def _req_addr(item: dict[str, Any], label: str) -> str:
    w = _words(_require_hex(item, label))
    if not w:
        raise RuntimeError(f"Failed to decode address on {label}")
    return to_checksum_address("0x" + w[0][-40:])


def _ceil_div(a: int, b: int) -> int:
    if a == 0:
        return 0
    return (a + b - 1) // b


def _decode_latest_report_data(hex_val: str) -> dict[str, Any]:
    w = _words(hex_val)
    if len(w) < 5:
        raise ValueError(f"Unexpected LazyOracle.latestReportData response: {hex_val!r}")
    timestamp = int(w[0], 16)
    ref_slot = int(w[1], 16)
    tree_root = "0x" + parse_bytes32(w[2]).hex()
    str_offset_words = int(w[3], 16) // 32
    raw = bytes.fromhex(hex_val[2:])
    byte_off = str_offset_words * 32
    str_len = int.from_bytes(raw[byte_off : byte_off + 32], "big")
    cid = validate_ipfs_cid(raw[byte_off + 32 : byte_off + 32 + str_len].decode("utf-8").strip())
    return {
        "timestamp": timestamp,
        "ref_slot": ref_slot,
        "tree_root": tree_root,
        "report_cid": cid,
    }


def _build_adaptive_exit_grid(
    spot_eth_reserves: list[float],
    fluid_exact_cap_steth: int,
    fluid_revert_bound_steth: int | None,
) -> list[int]:
    """Inject adaptive per-pool ETH depletion knee points into exit_grid without Fluid-zero pollution."""
    pts: set[int] = {int(x) for x in BASE_EXIT_GRID_STETH}
    if fluid_exact_cap_steth > 0:
        pts.add(fluid_exact_cap_steth)
        if fluid_revert_bound_steth is not None and 1 <= fluid_revert_bound_steth <= 25_000:
            pts.add(fluid_revert_bound_steth)

    for reserve_eth in spot_eth_reserves:
        if reserve_eth <= 0.0:
            continue
        for mult in (0.5, 0.85, 0.95, 1.0, 1.05):
            pt = round(reserve_eth * mult)
            if 1 <= pt <= 25_000:
                pts.add(pt)

    return sorted(pts)


def collect_live_snapshot(
    save_path: Path | None = DEFAULT_SNAPSHOT_PATH,
    history_frames: int = DEFAULT_HISTORY_FRAMES,
) -> dict[str, Any]:
    """Collect a block-pinned, zero-mock Ethereum Mainnet + 14-day CID-verified IPFS Merkle snapshot."""
    now_iso = datetime.now(UTC).isoformat()

    # Step 0a: Pin latest block header FIRST so every subsequent call (incl. LidoLocator & DG) reads one block
    r_blk, active_rpc = _rpc_batch(
        [{"jsonrpc": "2.0", "id": 0, "method": "eth_getBlockByNumber", "params": ["latest", False]}]
    )
    block_obj = r_blk[0].get("result")
    if not isinstance(block_obj, dict) or not block_obj.get("number"):
        raise RuntimeError(f"Failed to retrieve latest block object: {r_blk[0]}")

    block_tag: str = block_obj["number"]
    block_number = int(block_tag, 16)
    block_timestamp = int(block_obj.get("timestamp", "0x0"), 16)
    base_fee_wei = int(block_obj.get("baseFeePerGas", "0x0"), 16)
    base_fee_gwei = round(base_fee_wei / 1e9, 4)

    # Step 0b: Resolve LidoLocator & DualGovernance contracts strictly at block_tag
    loc = to_checksum_address(ADDRESSES["LIDO_LOCATOR"])
    dg_addr = to_checksum_address(ADDRESSES["DUAL_GOVERNANCE"])
    p0_calls = [
        {"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{"to": loc, "data": _sel("vaultHub()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_call", "params": [{"to": loc, "data": _sel("operatorGrid()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 3, "method": "eth_call", "params": [{"to": loc, "data": _sel("lazyOracle()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 4, "method": "eth_call", "params": [{"to": loc, "data": _sel("withdrawalQueue()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 5, "method": "eth_call", "params": [{"to": dg_addr, "data": _sel("getVetoSignallingEscrow()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 6, "method": "eth_call", "params": [{"to": dg_addr, "data": _sel("getConfigProvider()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 7, "method": "eth_call", "params": [{"to": dg_addr, "data": _sel("getRageQuitEscrow()")}, block_tag]},
    ]
    r0, active_rpc = _rpc_batch(p0_calls, preferred_rpc=active_rpc)

    vault_hub_addr = _req_addr(r0[1], "LidoLocator.vaultHub")
    operator_grid_addr = _req_addr(r0[2], "LidoLocator.operatorGrid")
    lazy_oracle_addr = _req_addr(r0[3], "LidoLocator.lazyOracle")
    wq_addr = _req_addr(r0[4], "LidoLocator.withdrawalQueue")
    veto_escrow_addr = _req_addr(r0[5], "DualGovernance.getVetoSignallingEscrow")
    dg_cfg_addr = _req_addr(r0[6], "DualGovernance.getConfigProvider")
    dg_ragequit_escrow_addr = _req_addr(r0[7], "DualGovernance.getRageQuitEscrow")

    p1_calls = [
        {"jsonrpc": "2.0", "id": 2, "method": "eth_call", "params": [{"to": ADDRESSES["CHAINLINK_ETH_USD"], "data": _sel("latestRoundData()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 3, "method": "eth_call", "params": [{"to": ADDRESSES["STETH"], "data": _sel("getTotalPooledEther()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 4, "method": "eth_call", "params": [{"to": ADDRESSES["STETH"], "data": _sel("getTotalShares()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 5, "method": "eth_call", "params": [{"to": ADDRESSES["STETH"], "data": _sel("getBufferedEther()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 6, "method": "eth_call", "params": [{"to": wq_addr, "data": _sel("unfinalizedStETH()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 7, "method": "eth_call", "params": [{"to": wq_addr, "data": _sel("unfinalizedRequestNumber()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 8, "method": "eth_call", "params": [{"to": wq_addr, "data": _sel("getLockedEtherAmount()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 9, "method": "eth_call", "params": [{"to": wq_addr, "data": _sel("isPaused()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 10, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": _sel("vaultsCount()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 11, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": _sel("badDebtToInternalize()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 12, "method": "eth_call", "params": [{"to": operator_grid_addr, "data": _sel("nodeOperatorCount()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 13, "method": "eth_call", "params": [{"to": operator_grid_addr, "data": _sel("tiersCount()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 14, "method": "eth_call", "params": [{"to": lazy_oracle_addr, "data": _sel("latestReportData()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 15, "method": "eth_call", "params": [{"to": lazy_oracle_addr, "data": _sel("quarantinePeriod()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 16, "method": "eth_call", "params": [{"to": dg_addr, "data": _sel("getEffectiveState()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 17, "method": "eth_call", "params": [{"to": veto_escrow_addr, "data": _sel("getRageQuitSupport()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 18, "method": "eth_call", "params": [{"to": veto_escrow_addr, "data": _sel("getSignallingEscrowDetails()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 19, "method": "eth_call", "params": [{"to": dg_cfg_addr, "data": _sel("getDualGovernanceConfig()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 20, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_LEGACY_POOL"], "data": _sel("balances(uint256)") + _arg_u256(0)}, block_tag]},
        {"jsonrpc": "2.0", "id": 21, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_LEGACY_POOL"], "data": _sel("balances(uint256)") + _arg_u256(1)}, block_tag]},
        {"jsonrpc": "2.0", "id": 22, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_NG_POOL"], "data": _sel("balances(uint256)") + _arg_u256(0)}, block_tag]},
        {"jsonrpc": "2.0", "id": 23, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_NG_POOL"], "data": _sel("balances(uint256)") + _arg_u256(1)}, block_tag]},
        {"jsonrpc": "2.0", "id": 24, "method": "eth_call", "params": [{"to": ADDRESSES["WETH"], "data": _sel("balanceOf(address)") + _arg_addr(ADDRESSES["UNIV3_WSTETH_WETH_1BP"])}, block_tag]},
        {"jsonrpc": "2.0", "id": 25, "method": "eth_call", "params": [{"to": ADDRESSES["WSTETH"], "data": _sel("balanceOf(address)") + _arg_addr(ADDRESSES["UNIV3_WSTETH_WETH_1BP"])}, block_tag]},
        {"jsonrpc": "2.0", "id": 26, "method": "eth_call", "params": [{"to": ADDRESSES["WETH"], "data": _sel("balanceOf(address)") + _arg_addr(ADDRESSES["UNIV3_WSTETH_WETH_5BP"])}, block_tag]},
        {"jsonrpc": "2.0", "id": 27, "method": "eth_call", "params": [{"to": ADDRESSES["WSTETH"], "data": _sel("balanceOf(address)") + _arg_addr(ADDRESSES["UNIV3_WSTETH_WETH_5BP"])}, block_tag]},
        {"jsonrpc": "2.0", "id": 28, "method": "eth_call", "params": [{"to": lazy_oracle_addr, "data": _sel("maxRewardRatioBP()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 29, "method": "eth_call", "params": [{"to": lazy_oracle_addr, "data": _sel("maxLidoFeeRatePerSecond()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 30, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": _sel("isPaused()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 31, "method": "eth_call", "params": [{"to": dg_addr, "data": _sel("getPersistedState()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 32, "method": "eth_call", "params": [{"to": wq_addr, "data": _sel("getLastFinalizedRequestId()")}, block_tag]},
        {"jsonrpc": "2.0", "id": 33, "method": "eth_call", "params": [{"to": wq_addr, "data": _sel("getLastRequestId()")}, block_tag]},
    ]
    r1, active_rpc = _rpc_batch(p1_calls, preferred_rpc=active_rpc)

    cl_words = _words(_require_hex(r1[2], "Chainlink.latestRoundData"))
    if len(cl_words) < 5:
        raise RuntimeError("Malformed Chainlink ETH/USD latestRoundData response")
    cl_answer = int.from_bytes(bytes.fromhex(cl_words[1]), "big", signed=True)
    if cl_answer <= 0:
        raise RuntimeError(f"Non-positive Chainlink ETH/USD answer: {cl_answer}")
    eth_usd = cl_answer / 1e8
    eth_usd_updated_at = int(cl_words[3], 16)

    total_pooled_eth_wei = _req_u256(r1[3], "stETH.getTotalPooledEther")
    total_shares_wei = _req_u256(r1[4], "stETH.getTotalShares")
    if total_pooled_eth_wei <= 0 or total_shares_wei <= 0:
        raise RuntimeError("Invalid zero stETH pooled ether or shares")
    share_rate = total_pooled_eth_wei / total_shares_wei
    buffered_eth_wei = _req_u256(r1[5], "stETH.getBufferedEther")

    wq_unfinalized_steth_wei = _req_u256(r1[6], "WQ.unfinalizedStETH")
    wq_unfinalized_requests = _req_u256(r1[7], "WQ.unfinalizedRequestNumber")
    wq_locked_eth_wei = _req_u256(r1[8], "WQ.getLockedEtherAmount")
    wq_is_paused = _req_u256(r1[9], "WQ.isPaused") == 1
    wq_last_finalized_id = _req_u256(r1[32], "WQ.getLastFinalizedRequestId")
    wq_last_request_id = _req_u256(r1[33], "WQ.getLastRequestId")

    vaults_count = _req_u256(r1[10], "VaultHub.vaultsCount")
    bad_debt_shares_wei = _req_u256(r1[11], "VaultHub.badDebtToInternalize")
    bad_debt_eth_wei = _ceil_div(bad_debt_shares_wei * total_pooled_eth_wei, total_shares_wei)
    vault_hub_is_paused = _req_u256(r1[30], "VaultHub.isPaused") == 1
    no_count = _req_u256(r1[12], "OperatorGrid.nodeOperatorCount")
    tiers_count = _req_u256(r1[13], "OperatorGrid.tiersCount")

    lazy_header = _decode_latest_report_data(_require_hex(r1[14], "LazyOracle.latestReportData"))
    quarantine_period_sec = _req_u256(r1[15], "LazyOracle.quarantinePeriod")
    max_reward_ratio_bp = _req_u256(r1[28], "LazyOracle.maxRewardRatioBP")
    max_lido_fee_rate_per_sec = _req_u256(r1[29], "LazyOracle.maxLidoFeeRatePerSecond")
    report_freshness_window_ok = (block_timestamp - lazy_header["timestamp"]) < REPORT_FRESHNESS_DELTA_SEC

    dg_state_code = _req_u256(r1[16], "DualGovernance.getEffectiveState")
    dg_persisted_state_code = _req_u256(r1[31], "DualGovernance.getPersistedState")
    dg_ragequit_support_d16 = _req_u256(r1[17], "Escrow.getRageQuitSupport")
    escrow_w = _words(_require_hex(r1[18], "Escrow.getSignallingEscrowDetails"))
    dg_cfg_w = _words(_require_hex(r1[19], "DGConfig.getDualGovernanceConfig"))
    if len(escrow_w) < 4 or len(dg_cfg_w) < 2:
        raise RuntimeError("Malformed DualGovernance escrow or config response")

    curve_legacy_eth = _req_u256(r1[20], "CurveLegacy.balances(0)") / 1e18
    curve_legacy_steth = _req_u256(r1[21], "CurveLegacy.balances(1)") / 1e18
    curve_ng_eth = _req_u256(r1[22], "CurveNG.balances(0)") / 1e18
    curve_ng_steth = _req_u256(r1[23], "CurveNG.balances(1)") / 1e18
    univ3_1bp_weth = _req_u256(r1[24], "UniV3_1bp.WETH") / 1e18
    univ3_1bp_wsteth = _req_u256(r1[25], "UniV3_1bp.wstETH") / 1e18
    univ3_5bp_weth = _req_u256(r1[26], "UniV3_5bp.WETH") / 1e18
    univ3_5bp_wsteth = _req_u256(r1[27], "UniV3_5bp.wstETH") / 1e18

    wq_telemetry, active_rpc = _collect_withdrawal_queue_telemetry(
        wq_addr=wq_addr,
        block_tag=block_tag,
        block_timestamp=block_timestamp,
        last_finalized_id=wq_last_finalized_id,
        last_request_id=wq_last_request_id,
        unfinalized_steth_wei=wq_unfinalized_steth_wei,
        buffered_eth_wei=buffered_eth_wei,
        share_rate=share_rate,
        active_rpc=active_rpc,
    )

    ipfs_tree_data, ipfs_gateway = _fetch_ipfs_tree_doc(
        lazy_header["report_cid"], expected_root=lazy_header["tree_root"]
    )
    ipfs_leaves, verified_head_root = _verify_all_tree_leaves(ipfs_tree_data)
    ipfs_history = _collect_verified_ipfs_history(
        lazy_header["report_cid"],
        ipfs_tree_data,
        ipfs_leaves,
        verified_head_root,
        max_frames=max(1, history_frames),
        write_cache=(save_path is not None),
    )

    fluid_exact_cap_steth, fluid_revert_bound_steth, active_rpc = _discover_exact_fluid_swap_cap(
        block_tag, total_shares_wei, total_pooled_eth_wei, active_rpc
    )
    fluid_cap_exceeds_probe_ceiling = fluid_revert_bound_steth is None
    exit_grid = _build_adaptive_exit_grid(
        spot_eth_reserves=[curve_legacy_eth, curve_ng_eth, univ3_1bp_weth, univ3_5bp_weth],
        fluid_exact_cap_steth=fluid_exact_cap_steth,
        fluid_revert_bound_steth=fluid_revert_bound_steth,
    )

    idx_calls = [
        {
            "jsonrpc": "2.0",
            "id": idx,
            "method": "eth_call",
            "params": [
                {"to": vault_hub_addr, "data": _sel("vaultByIndex(uint256)") + _arg_u256(idx + 1)},
                block_tag,
            ],
        }
        for idx in range(vaults_count)
    ]
    r_idx, active_rpc = _rpc_batch(idx_calls, preferred_rpc=active_rpc)
    onchain_vaults = [_req_addr(r_idx[idx], f"VaultHub.vaultByIndex({idx + 1})") for idx in range(vaults_count)]

    p3_calls: list[dict[str, Any]] = []
    optional_call_ids: set[int] = set()

    s_conn = _sel("vaultConnection(address)")
    s_rec = _sel("vaultRecord(address)")
    s_tv = _sel("totalValue(address)")
    s_liab = _sel("liabilityShares(address)")
    s_lock = _sel("locked(address)")
    s_wd = _sel("withdrawableValue(address)")
    s_hlth = _sel("isVaultHealthy(address)")
    s_frsh = _sel("isReportFresh(address)")
    s_fees = _sel("settleableLidoFeesValue(address)")
    s_hshort = _sel("healthShortfallShares(address)")
    s_oshort = _sel("obligationsShortfallValue(address)")
    s_oblig = _sel("obligations(address)")
    s_tier = _sel("vaultTierInfo(address)")
    s_jail = _sel("isVaultInJail(address)")
    s_eff_limit = _sel("effectiveShareLimit(address)")
    s_quar = _sel("quarantineValue(address)")
    s_vquar = _sel("vaultQuarantine(address)")
    s_paused = _sel("beaconChainDepositsPaused()")
    s_avail = _sel("availableBalance()")
    s_staged = _sel("stagedBalance()")
    s_node_op = _sel("nodeOperator()")

    stride = 24
    for i, v in enumerate(onchain_vaults):
        v_lower = v.lower()
        base = i * stride
        arg = _arg_addr(v)
        p3_calls.extend(
            [
                {"jsonrpc": "2.0", "id": base + 0, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_conn + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 1, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_rec + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 2, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_tv + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 3, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_liab + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 4, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_lock + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 5, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_wd + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 6, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_hlth + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 7, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_frsh + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 8, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_fees + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 9, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_hshort + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 10, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_oshort + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 11, "method": "eth_call", "params": [{"to": operator_grid_addr, "data": s_tier + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 12, "method": "eth_call", "params": [{"to": operator_grid_addr, "data": s_jail + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 13, "method": "eth_call", "params": [{"to": lazy_oracle_addr, "data": s_quar + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 15, "method": "eth_call", "params": [{"to": vault_hub_addr, "data": s_oblig + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 16, "method": "eth_call", "params": [{"to": v, "data": s_paused}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 17, "method": "eth_call", "params": [{"to": v, "data": s_avail}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 18, "method": "eth_call", "params": [{"to": v, "data": s_staged}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 20, "method": "eth_call", "params": [{"to": lazy_oracle_addr, "data": s_vquar + arg}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 21, "method": "eth_call", "params": [{"to": v, "data": s_node_op}, block_tag]},
                {"jsonrpc": "2.0", "id": base + 22, "method": "eth_call", "params": [{"to": operator_grid_addr, "data": s_eff_limit + arg}, block_tag]},
            ]
        )
        settle_sim_cd = encode_settle_lido_fees_calldata(v)
        optional_call_ids.add(base + 19)
        p3_calls.append(
            {
                "jsonrpc": "2.0",
                "id": base + 19,
                "method": "eth_call",
                "params": [{"to": vault_hub_addr, "data": settle_sim_cd}, block_tag],
            }
        )
        if v_lower in ipfs_leaves:
            lf = ipfs_leaves[v_lower]
            sim_cd = encode_update_vault_data_calldata(
                lf["checksum_address"],
                lf["ipfs_total_value_wei"],
                lf["ipfs_cumulative_lido_fees_wei"],
                lf["ipfs_liability_shares_wei"],
                lf["ipfs_max_liability_shares_wei"],
                lf["ipfs_slashing_reserve_wei"],
                lf["proof"],
            )
            optional_call_ids.add(base + 14)
            p3_calls.append(
                {
                    "jsonrpc": "2.0",
                    "id": base + 14,
                    "method": "eth_call",
                    "params": [{"to": lazy_oracle_addr, "data": sim_cd}, block_tag],
                }
            )

    s_curve_dy = _sel("get_dy(int128,int128,uint256)")
    s_fluid_est = _sel("estimateSwapIn(address,bool,uint256,uint256)")
    s_uni_quote = _sel("quoteExactInputSingle((address,address,uint256,uint24,uint160))")

    # Dynamic offset strictly above max per-vault batch ID (prevents collision at >= 477 vaults)
    qbase_offset = len(onchain_vaults) * stride + 1_000
    for j, steth_amt in enumerate(exit_grid):
        qbase = qbase_offset + j * 5
        steth_wei = steth_amt * 10**18
        wsteth_wei = (steth_wei * total_shares_wei) // total_pooled_eth_wei
        curve_data = s_curve_dy + _arg_i128(1) + _arg_i128(0) + _arg_u256(steth_wei)
        fluid_data = (
            s_fluid_est
            + _arg_addr(ADDRESSES["FLUID_WSTETH_ETH_POOL"])
            + _arg_u256(1)
            + _arg_u256(wsteth_wei)
            + _arg_u256(0)
        )
        uni_1bp_data = (
            s_uni_quote
            + _arg_addr(ADDRESSES["WSTETH"])
            + _arg_addr(ADDRESSES["WETH"])
            + _arg_u256(wsteth_wei)
            + _arg_u256(100)
            + _arg_u256(0)
        )
        uni_5bp_data = (
            s_uni_quote
            + _arg_addr(ADDRESSES["WSTETH"])
            + _arg_addr(ADDRESSES["WETH"])
            + _arg_u256(wsteth_wei)
            + _arg_u256(500)
            + _arg_u256(0)
        )
        for k_off in range(5):
            optional_call_ids.add(qbase + k_off)
        p3_calls.extend(
            [
                {"jsonrpc": "2.0", "id": qbase + 0, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_LEGACY_POOL"], "data": curve_data}, block_tag]},
                {"jsonrpc": "2.0", "id": qbase + 1, "method": "eth_call", "params": [{"to": ADDRESSES["CURVE_NG_POOL"], "data": curve_data}, block_tag]},
                {"jsonrpc": "2.0", "id": qbase + 2, "method": "eth_call", "params": [{"to": ADDRESSES["FLUID_RESERVES_RESOLVER"], "data": fluid_data}, block_tag]},
                {"jsonrpc": "2.0", "id": qbase + 3, "method": "eth_call", "params": [{"to": ADDRESSES["UNIV3_QUOTER_V2"], "data": uni_1bp_data}, block_tag]},
                {"jsonrpc": "2.0", "id": qbase + 4, "method": "eth_call", "params": [{"to": ADDRESSES["UNIV3_QUOTER_V2"], "data": uni_5bp_data}, block_tag]},
            ]
        )

    r3, active_rpc = _rpc_batch(
        p3_calls,
        preferred_rpc=active_rpc,
        allow_call_errors=optional_call_ids,
    )

    vault_records: list[dict[str, Any]] = []
    for i, v in enumerate(onchain_vaults):
        v_lower = v.lower()
        base = i * stride
        conn_w = _words(_require_hex(r3[base + 0], f"vaultConnection({v})"))
        rec_w = _words(_require_hex(r3[base + 1], f"vaultRecord({v})"))
        tier_w = _words(_require_hex(r3[base + 11], f"vaultTierInfo({v})"))
        oblig_w = _words(_require_hex(r3[base + 15], f"obligations({v})"))
        vquar_w = _words(_require_hex(r3[base + 20], f"vaultQuarantine({v})"))
        if (
            len(conn_w) < 10
            or len(rec_w) < 15
            or len(tier_w) < 8
            or len(oblig_w) < 2
            or len(vquar_w) < 5
        ):
            raise RuntimeError(f"Malformed struct tuple decoded for vault {v}")

        tv_wei = _req_u256(r3[base + 2], f"totalValue({v})")
        liab_sh_wei = _req_u256(r3[base + 3], f"liabilityShares({v})")
        liab_steth_wei = _ceil_div(liab_sh_wei * total_pooled_eth_wei, total_shares_wei)
        locked_wei = _req_u256(r3[base + 4], f"locked({v})")
        wd_wei = _req_u256(r3[base + 5], f"withdrawableValue({v})")
        is_healthy = _req_u256(r3[base + 6], f"isVaultHealthy({v})") == 1
        is_fresh = _req_u256(r3[base + 7], f"isReportFresh({v})") == 1
        settleable_fees_wei = _req_u256(r3[base + 8], f"settleableLidoFeesValue({v})")
        health_shortfall_sh = _req_u256(r3[base + 9], f"healthShortfallShares({v})")
        oblig_shortfall_wei = _req_u256(r3[base + 10], f"obligationsShortfallValue({v})")
        in_jail = _req_u256(r3[base + 12], f"isVaultInJail({v})") == 1
        quar_wei = _req_u256(r3[base + 13], f"quarantineValue({v})")
        deposits_paused = _req_u256(r3[base + 16], f"beaconChainDepositsPaused({v})") == 1
        avail_bal_wei = _req_u256(r3[base + 17], f"availableBalance({v})")
        staged_bal_wei = _req_u256(r3[base + 18], f"stagedBalance({v})")
        node_operator_addr = _req_addr(r3[base + 21], f"StakingVault.nodeOperator({v})")
        eff_share_limit_wei = _req_u256(r3[base + 22], f"OperatorGrid.effectiveShareLimit({v})")
        eff_share_limit_steth_wei = _ceil_div(eff_share_limit_wei * total_pooled_eth_wei, total_shares_wei)

        quar_struct_active = int(vquar_w[0], 16) == 1
        quar_pending_wei = int(vquar_w[1], 16)
        quar_start_ts = int(vquar_w[2], 16)
        quar_end_ts = int(vquar_w[3], 16)
        quar_has_entry = quar_struct_active and quar_pending_wei > 0
        quar_is_expired = quar_has_entry and ((lazy_header["timestamp"] - quar_start_ts) >= quarantine_period_sec)
        quar_is_active_unexpired = quar_has_entry and not quar_is_expired

        health_unrecoverable = health_shortfall_sh == UINT256_MAX
        oblig_unrecoverable = oblig_shortfall_wei == UINT256_MAX

        rep_tv_wei = int(rec_w[0], 16)
        rep_inout_wei = int.from_bytes(bytes.fromhex(rec_w[1]), "big", signed=True)
        rep_ts = int(rec_w[2], 16)
        min_reserve_wei = int(rec_w[11], 16)
        redemption_sh_wei = int(rec_w[12], 16)
        cum_fees_onchain_wei = int(rec_w[13], 16)
        settled_fees_onchain_wei = int(rec_w[14], 16)
        unsettled_fees_onchain_wei = max(0, cum_fees_onchain_wei - settled_fees_onchain_wei)

        oblig_shares_raw = int(oblig_w[0], 16)
        oblig_shares_unrec = oblig_shares_raw == UINT256_MAX
        oblig_fees_wei = int(oblig_w[1], 16)

        lf = ipfs_leaves.get(v_lower)
        sim_item = r3.get(base + 14) or {}
        sim_ok = ("result" in sim_item) and ("error" not in sim_item)
        settle_sim_item = r3.get(base + 19) or {}
        settle_sim_ok = ("result" in settle_sim_item) and ("error" not in settle_sim_item)

        owner_addr = to_checksum_address("0x" + conn_w[0][-40:])
        og_tier_operator_addr = to_checksum_address("0x" + tier_w[0][-40:])
        conn_share_limit = round(int(conn_w[1], 16) / 1e18, 4)
        disconnect_initiated_ts = int(conn_w[3], 16)
        is_pending_disconnect = 0 < disconnect_initiated_ts < UINT48_MAX
        conn_rr_bp = int(conn_w[4], 16)
        conn_frt_bp = int(conn_w[5], 16)
        conn_infra_fee_bp = int(conn_w[6], 16)
        conn_liquidity_fee_bp = int(conn_w[7], 16)
        conn_reservation_fee_bp = int(conn_w[8], 16)
        pause_intent = int(conn_w[9], 16) == 1

        og_tier_share_limit = round(int(tier_w[2], 16) / 1e18, 4)
        og_tier_rr_bp = int(tier_w[3], 16)
        og_tier_frt_bp = int(tier_w[4], 16)
        tier_infra_fee_bp = int(tier_w[5], 16)
        tier_liquidity_fee_bp = int(tier_w[6], 16)
        tier_reservation_fee_bp = int(tier_w[7], 16)

        tier_ratios_synced = (conn_rr_bp == og_tier_rr_bp) and (conn_frt_bp == og_tier_frt_bp)
        tier_fees_synced = (
            conn_infra_fee_bp == tier_infra_fee_bp
            and conn_liquidity_fee_bp == tier_liquidity_fee_bp
            and conn_reservation_fee_bp == tier_reservation_fee_bp
        )
        tier_parameters_synced = tier_ratios_synced and tier_fees_synced

        (
            post_refresh_tv_wei,
            post_refresh_unsettled_wei,
            post_refresh_settleable_wei,
            _sanity_ok,
        ) = _compute_post_refresh_vault_state_wei(
            tv_onchain_wei=tv_wei,
            rep_ts=rep_ts,
            rep_tv_wei=rep_tv_wei,
            rep_inout_wei=rep_inout_wei,
            lf=lf,
            rec_w=rec_w,
            report_ref_slot=lazy_header["ref_slot"],
            report_timestamp=lazy_header["timestamp"],
            block_timestamp=block_timestamp,
            quar_pending_wei=quar_pending_wei if quar_struct_active else 0,
            quar_start_ts=quar_start_ts,
            quarantine_period_sec=quarantine_period_sec,
            max_reward_ratio_bp=max_reward_ratio_bp,
            max_lido_fee_rate_per_sec=max_lido_fee_rate_per_sec,
            avail_bal_wei=avail_bal_wei,
            conn_rr_bp=conn_rr_bp,
            disconnect_initiated_ts=disconnect_initiated_ts,
            is_pending_disconnect=is_pending_disconnect,
            vault_hub_is_paused=vault_hub_is_paused,
            sim_ok=sim_ok,
            total_pooled_eth_wei=total_pooled_eth_wei,
            total_shares_wei=total_shares_wei,
            settleable_fees_onchain_wei=settleable_fees_wei,
            settled_fees_onchain_wei=settled_fees_onchain_wei,
        )

        oracle_lag_seconds = max(0, lazy_header["timestamp"] - rep_ts) if rep_ts else 0
        report_age_seconds = max(0, block_timestamp - rep_ts) if rep_ts else 0

        vault_records.append(
            {
                "vault": lf["checksum_address"] if lf else v,
                "owner": owner_addr,
                "node_operator": node_operator_addr,
                "operator_grid_tier_operator": og_tier_operator_addr,
                "tier_id": int(tier_w[1], 16),
                "share_limit_shares": conn_share_limit,
                "effective_share_limit_wei": str(eff_share_limit_wei),
                "effective_share_limit_shares": round(eff_share_limit_wei / 1e18, 4),
                "effective_share_limit_steth": round(eff_share_limit_steth_wei / 1e18, 4),
                "reserve_ratio_bp": conn_rr_bp,
                "forced_rebalance_threshold_bp": conn_frt_bp,
                "operator_grid_tier_share_limit_shares": og_tier_share_limit,
                "operator_grid_tier_reserve_ratio_bp": og_tier_rr_bp,
                "operator_grid_tier_forced_rebalance_bp": og_tier_frt_bp,
                "conn_infra_fee_bp": conn_infra_fee_bp,
                "tier_infra_fee_bp": tier_infra_fee_bp,
                "conn_liquidity_fee_bp": conn_liquidity_fee_bp,
                "tier_liquidity_fee_bp": tier_liquidity_fee_bp,
                "conn_reservation_fee_bp": conn_reservation_fee_bp,
                "tier_reservation_fee_bp": tier_reservation_fee_bp,
                "infra_fee_bp": conn_infra_fee_bp,
                "liquidity_fee_bp": conn_liquidity_fee_bp,
                "reservation_fee_bp": conn_reservation_fee_bp,
                "tier_ratios_synced": tier_ratios_synced,
                "tier_fees_synced": tier_fees_synced,
                "tier_parameters_synced": tier_parameters_synced,
                "disconnect_initiated_ts": disconnect_initiated_ts,
                "is_pending_disconnect": is_pending_disconnect,
                "owner_deposit_pause_intent": pause_intent,
                "beacon_chain_deposits_paused": deposits_paused,
                "available_balance_eth": round(avail_bal_wei / 1e18, 6),
                "staged_balance_eth": round(staged_bal_wei / 1e18, 6),
                "minimal_reserve_eth": round(min_reserve_wei / 1e18, 6),
                "redemption_shares": round(redemption_sh_wei / 1e18, 6),
                "onchain_total_value_eth": round(tv_wei / 1e18, 6),
                "onchain_total_value_wei": str(tv_wei),
                "post_refresh_total_value_wei": str(post_refresh_tv_wei),
                "post_refresh_total_value_eth": round(post_refresh_tv_wei / 1e18, 6),
                "liability_shares": round(liab_sh_wei / 1e18, 6),
                "liability_shares_wei": str(liab_sh_wei),
                "liability_steth": round(liab_steth_wei / 1e18, 6),
                "locked_eth": round(locked_wei / 1e18, 6),
                "withdrawable_eth": round(wd_wei / 1e18, 6),
                "quarantine_eth": round(quar_wei / 1e18, 6),
                "quarantine_is_active_unexpired": quar_is_active_unexpired,
                "quarantine_pending_eth": round(quar_pending_wei / 1e18, 6) if quar_is_active_unexpired else 0.0,
                "quarantine_expired_pending_release_eth": (
                    round(quar_pending_wei / 1e18, 6) if quar_is_expired else 0.0
                ),
                "quarantine_start_timestamp": quar_start_ts,
                "quarantine_end_timestamp": quar_end_ts,
                "onchain_cumulative_lido_fees_eth": round(cum_fees_onchain_wei / 1e18, 6),
                "onchain_settled_lido_fees_eth": round(settled_fees_onchain_wei / 1e18, 6),
                "onchain_unsettled_lido_fees_eth": round(unsettled_fees_onchain_wei / 1e18, 6),
                "unsettled_lido_fees_wei": str(unsettled_fees_onchain_wei),
                "settleable_lido_fees_eth": round(settleable_fees_wei / 1e18, 6),
                "settle_lido_fees_direct_eth_call_ok": settle_sim_ok,
                "update_vault_data_sim_ok": sim_ok,
                "post_refresh_unsettled_lido_fees_wei": str(post_refresh_unsettled_wei),
                "post_refresh_unsettled_lido_fees_eth": round(post_refresh_unsettled_wei / 1e18, 6),
                "post_refresh_settleable_lido_fees_wei": str(post_refresh_settleable_wei),
                "post_refresh_settleable_lido_fees_eth": round(post_refresh_settleable_wei / 1e18, 6),
                "obligations_shares_to_burn": None if oblig_shares_unrec else round(oblig_shares_raw / 1e18, 6),
                "obligations_fees_to_settle_eth": round(oblig_fees_wei / 1e18, 6),
                "health_shortfall_shares": None if health_unrecoverable else round(health_shortfall_sh / 1e18, 6),
                "health_shortfall_unrecoverable": health_unrecoverable,
                "obligations_shortfall_eth": None if oblig_unrecoverable else round(oblig_shortfall_wei / 1e18, 6),
                "obligations_shortfall_unrecoverable": oblig_unrecoverable,
                "is_healthy": is_healthy,
                "is_report_fresh": is_fresh,
                "is_in_jail": in_jail,
                "onchain_report_timestamp": rep_ts,
                "onchain_report_total_value_eth": round(rep_tv_wei / 1e18, 6),
                "onchain_report_inout_delta_eth": round(rep_inout_wei / 1e18, 6),
                "oracle_lag_seconds": oracle_lag_seconds,
                "report_age_seconds": report_age_seconds,
                "staleness_seconds": report_age_seconds,
                "ipfs_leaf": {
                    "in_latest_tree": lf is not None,
                    "merkle_verified": bool(lf and lf["merkle_verified"]),
                    "ipfs_total_value_eth": round(lf["ipfs_total_value_wei"] / 1e18, 6) if lf else 0.0,
                    "ipfs_total_value_wei": str(lf["ipfs_total_value_wei"]) if lf else "0",
                    "ipfs_cumulative_lido_fees_eth": (
                        round(lf["ipfs_cumulative_lido_fees_wei"] / 1e18, 6) if lf else 0.0
                    ),
                    "ipfs_cumulative_lido_fees_wei": (
                        str(lf["ipfs_cumulative_lido_fees_wei"]) if lf else "0"
                    ),
                    "ipfs_liability_shares_wei": str(lf["ipfs_liability_shares_wei"]) if lf else "0",
                    "ipfs_max_liability_shares_wei": (
                        str(lf["ipfs_max_liability_shares_wei"]) if lf else "0"
                    ),
                    "ipfs_slashing_reserve_wei": str(lf["ipfs_slashing_reserve_wei"]) if lf else "0",
                    "tree_index": lf["tree_index"] if lf else -1,
                    "leaf_hash": lf["leaf_hash"] if lf else "",
                    "proof": lf["proof"] if lf else [],
                    "update_vault_data_eth_call_ok": sim_ok,
                },
            }
        )

    dex_quotes: list[dict[str, Any]] = []
    venue_keys = [
        ("curve_legacy_steth_eth", ADDRESSES["CURVE_LEGACY_POOL"]),
        ("curve_ng_steth_eth", ADDRESSES["CURVE_NG_POOL"]),
        ("fluid_wsteth_eth", ADDRESSES["FLUID_WSTETH_ETH_POOL"]),
        ("univ3_wsteth_weth_1bp", ADDRESSES["UNIV3_WSTETH_WETH_1BP"]),
        ("univ3_wsteth_weth_5bp", ADDRESSES["UNIV3_WSTETH_WETH_5BP"]),
    ]
    for j, steth_amt in enumerate(exit_grid):
        qbase = qbase_offset + j * 5
        wsteth_in = round(steth_amt / share_rate, 6)
        venues_out: dict[str, dict[str, Any]] = {}
        for k_idx, (v_name, v_addr) in enumerate(venue_keys):
            resp = r3.get(qbase + k_idx) or {}
            if (
                "result" in resp
                and "error" not in resp
                and isinstance(resp["result"], str)
                and resp["result"] != "0x"
            ):
                w = _words(resp["result"])
                eth_out = (int(w[0], 16) / 1e18) if w else 0.0
                loss_bps = round((1.0 - (eth_out / steth_amt)) * 10_000, 2) if eth_out > 0 else None
                venues_out[v_name] = {
                    "pool": v_addr,
                    "available": eth_out > 0,
                    "eth_out": round(eth_out, 6),
                    "effective_price_eth_per_steth": round(eth_out / steth_amt, 6) if eth_out > 0 else 0.0,
                    "discount_plus_slippage_bps": loss_bps,
                }
            else:
                venues_out[v_name] = {
                    "pool": v_addr,
                    "available": False,
                    "eth_out": 0.0,
                    "effective_price_eth_per_steth": 0.0,
                    "discount_plus_slippage_bps": None,
                }
        dex_quotes.append(
            {
                "input_steth": steth_amt,
                "equivalent_wsteth": wsteth_in,
                "venues": venues_out,
            }
        )

    dg_state_names = {
        0: "Unset",
        1: "Normal",
        2: "VetoSignalling",
        3: "VetoSignallingDeactivation",
        4: "VetoCooldown",
        5: "RageQuit",
    }

    locked_steth_shares_wei = int(escrow_w[0], 16)
    claimed_eth_wei = int(escrow_w[1], 16)
    unsteth_unfin_shares_wei = int(escrow_w[2], 16)
    unsteth_fin_eth_wei = int(escrow_w[3], 16)
    total_locked_equiv_wei = (
        ((locked_steth_shares_wei + unsteth_unfin_shares_wei) * total_pooled_eth_wei) // total_shares_wei
        + unsteth_fin_eth_wei
    )

    prev_cid_raw = ipfs_tree_data.get("prevTreeCID") or ""
    prev_cid = validate_ipfs_cid(prev_cid_raw) if prev_cid_raw else ""

    snapshot: dict[str, Any] = {
        "schema_version": "0.3.0",
        "collected_at_utc": now_iso,
        "chain_id": 1,
        "rpc_endpoint": active_rpc,
        "ipfs_gateway": ipfs_gateway,
        "block_number": block_number,
        "block_tag": block_tag,
        "block_timestamp": block_timestamp,
        "base_fee_gwei": base_fee_gwei,
        "eth_usd_chainlink": round(eth_usd, 2),
        "eth_usd_updated_at": eth_usd_updated_at,
        "core_steth": {
            "total_pooled_eth": round(total_pooled_eth_wei / 1e18, 4),
            "total_shares": round(total_shares_wei / 1e18, 4),
            "steth_per_wsteth_rate": round(share_rate, 8),
            "buffered_eth": round(buffered_eth_wei / 1e18, 4),
        },
        "withdrawal_queue": {
            "contract": wq_addr,
            "is_paused": wq_is_paused,
            "unfinalized_steth": round(wq_unfinalized_steth_wei / 1e18, 4),
            "unfinalized_requests": wq_unfinalized_requests,
            "claimable_locked_eth": round(wq_locked_eth_wei / 1e18, 4),
            **wq_telemetry,
        },
        "stvaults_global": {
            "lido_locator": loc,
            "vault_hub": vault_hub_addr,
            "vault_hub_is_paused": vault_hub_is_paused,
            "operator_grid": operator_grid_addr,
            "lazy_oracle": lazy_oracle_addr,
            "vaults_count": vaults_count,
            "bad_debt_to_internalize_shares_wei": str(bad_debt_shares_wei),
            "bad_debt_to_internalize_shares": round(bad_debt_shares_wei / 1e18, 6),
            "bad_debt_to_internalize_eth": round(bad_debt_eth_wei / 1e18, 6),
            "operator_grid_operators": no_count,
            "operator_grid_tiers": tiers_count,
            "lazy_oracle_report_timestamp": lazy_header["timestamp"],
            "latest_report_timestamp": lazy_header["timestamp"],
            "report_freshness_window_ok": report_freshness_window_ok,
            "lazy_oracle_ref_slot": lazy_header["ref_slot"],
            "lazy_oracle_tree_root": lazy_header["tree_root"],
            "lazy_oracle_report_cid": lazy_header["report_cid"],
            "lazy_oracle_prev_cid": prev_cid,
            "lazy_oracle_quarantine_period_hours": round(quarantine_period_sec / 3600.0, 2),
            "lazy_oracle_max_reward_ratio_bp": max_reward_ratio_bp,
            "lazy_oracle_max_lido_fee_rate_per_second_wei": str(max_lido_fee_rate_per_sec),
            "merkle_leaves_verified": len(ipfs_leaves),
            "verified_history_frames": len(ipfs_history),
        },
        "dual_governance": {
            "contract": dg_addr,
            "veto_signaling_escrow": veto_escrow_addr,
            "rage_quit_escrow": dg_ragequit_escrow_addr,
            "config_provider": dg_cfg_addr,
            "effective_state_code": dg_state_code,
            "effective_state": dg_state_names.get(dg_state_code, f"Unknown({dg_state_code})"),
            "persisted_state_code": dg_persisted_state_code,
            "persisted_state": dg_state_names.get(
                dg_persisted_state_code, f"Unknown({dg_persisted_state_code})"
            ),
            "ragequit_support_d16": str(dg_ragequit_support_d16),
            "ragequit_support_pct": dg_ragequit_support_d16 / 1e16,
            "first_seal_threshold_pct": round(int(dg_cfg_w[0], 16) / 1e16, 4),
            "second_seal_threshold_pct": round(int(dg_cfg_w[1], 16) / 1e16, 4),
            "locked_steth_shares": round(locked_steth_shares_wei / 1e18, 6),
            "claimed_steth_eth": round(claimed_eth_wei / 1e18, 6),
            "locked_unsteth_unfinalized_shares": round(unsteth_unfin_shares_wei / 1e18, 6),
            "locked_unsteth_finalized_eth": round(unsteth_fin_eth_wei / 1e18, 6),
            "locked_steth_equivalent": round(total_locked_equiv_wei / 1e18, 6),
        },
        "dex_spot_reserves": {
            "curve_legacy_eth": round(curve_legacy_eth, 4),
            "curve_legacy_steth": round(curve_legacy_steth, 4),
            "curve_ng_eth": round(curve_ng_eth, 4),
            "curve_ng_steth": round(curve_ng_steth, 4),
            "univ3_1bp_weth": round(univ3_1bp_weth, 4),
            "univ3_1bp_wsteth": round(univ3_1bp_wsteth, 4),
            "univ3_5bp_weth": round(univ3_5bp_weth, 4),
            "univ3_5bp_wsteth": round(univ3_5bp_wsteth, 4),
            "fluid_exact_max_single_swap_steth": fluid_exact_cap_steth,
            "fluid_cap_exceeds_probe_ceiling": fluid_cap_exceeds_probe_ceiling,
        },
        "dex_quote_grid": dex_quotes,
        "ipfs_history": ipfs_history,
        "vaults": vault_records,
    }

    if save_path is not None:
        _atomic_write_text(save_path, json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n")
    return snapshot


def load_snapshot(path: Path = DEFAULT_SNAPSHOT_PATH) -> dict[str, Any]:
    if not path.exists():
        return collect_live_snapshot(path)
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"Corrupted or unreadable snapshot JSON at {path}: {exc}") from exc
    if not isinstance(loaded, dict) or "vaults" not in loaded or "stvaults_global" not in loaded:
        raise ValueError(f"Malformed snapshot JSON structure at {path}")
    return loaded
