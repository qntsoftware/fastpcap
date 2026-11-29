"""Security-oriented helpers working on the columnar flow table (pure NumPy)."""
from __future__ import annotations

import numpy as np

from ._core import ips_to_str


def _void(a: np.ndarray) -> np.ndarray:
    a = np.ascontiguousarray(a)
    return a.view(np.dtype((np.void, a.shape[1]))).ravel()


def _ver_of(rows16: np.ndarray) -> np.ndarray:
    mapped = (rows16[:, :10] == 0).all(axis=1) & (rows16[:, 10] == 0xFF) & (rows16[:, 11] == 0xFF)
    return np.where(mapped, 4, 6).astype(np.uint8)


def _addr_strings(rows16: np.ndarray) -> list:
    rows16 = np.ascontiguousarray(rows16, dtype=np.uint8)
    return ips_to_str(rows16, _ver_of(rows16))


def beacon_candidates(flows: dict, min_packets: int = 8, max_cv: float = 0.25, min_interval: float = 0.5,
                      limit: int = 50) -> list:
    """Flows with suspiciously regular timing (C2 'beaconing').

    Score = periodicity = 1 / (1 + CV) where CV = std/mean of inter-arrival times (1.0 = perfectly regular).
    Only flows with at least `min_packets` packets, CV <= `max_cv` and mean gap >= `min_interval` seconds.
    """
    pk = flows["fwd_packets"] + flows["bwd_packets"]
    m = (pk >= min_packets) & (flows["iat_cv"] <= max_cv) & (flows["iat_mean"] >= min_interval)
    idx = np.flatnonzero(m)
    if idx.size == 0:
        return []
    order = idx[np.argsort(-flows["periodicity"][idx], kind="stable")][:limit]
    src, dst = _addr_strings(flows["src"][order]), _addr_strings(flows["dst"][order])
    out = []
    for k, i in enumerate(order):
        out.append({
            "src": src[k], "dst": dst[k], "dport": int(flows["dport"][i]), "proto": int(flows["proto"][i]),
            "packets": int(pk[i]), "mean_interval": float(flows["iat_mean"][i]),
            "cv": float(flows["iat_cv"][i]), "periodicity": float(flows["periodicity"][i]),
            "payload_entropy": float(flows["payload_entropy"][i]), "info": flows["info"][i],
        })
    return out


def _distinct_per_src(src: np.ndarray, other: np.ndarray):
    rows = np.concatenate([src, other], axis=1)
    _, first = np.unique(_void(rows), return_index=True)
    rows = rows[first]
    usrc, counts = np.unique(_void(rows[:, :16]), return_counts=True)
    return usrc.view(np.uint8).reshape(-1, 16), counts


def port_scan_candidates(flows: dict, min_targets: int = 20, max_packets_per_flow: int = 3, limit: int = 50) -> list:
    """Sources that touch many distinct (host, port) targets with tiny flows (horizontal / vertical scans)."""
    pk = flows["fwd_packets"] + flows["bwd_packets"]
    m = (pk <= max_packets_per_flow) & np.isin(flows["proto"], (6, 17))
    if not m.any():
        return []
    src = np.ascontiguousarray(flows["src"][m])
    dst = np.ascontiguousarray(flows["dst"][m])
    dport = np.ascontiguousarray(flows["dport"][m].astype(">u2")).view(np.uint8).reshape(-1, 2)
    s_t, c_t = _distinct_per_src(src, np.concatenate([dst, dport], axis=1))
    s_h, c_h = _distinct_per_src(src, dst)
    s_p, c_p = _distinct_per_src(src, dport)
    hosts = {bytes(r): int(c) for r, c in zip(s_h, c_h)}
    ports = {bytes(r): int(c) for r, c in zip(s_p, c_p)}
    keep = np.flatnonzero(c_t >= min_targets)
    keep = keep[np.argsort(-c_t[keep], kind="stable")][:limit]
    names = _addr_strings(s_t[keep]) if keep.size else []
    return [{"src": names[k], "targets": int(c_t[i]), "hosts": hosts[bytes(s_t[i])],
             "ports": ports[bytes(s_t[i])]} for k, i in enumerate(keep)]


def top_talkers(flows: dict, n: int = 10) -> list:
    """Initiators ranked by total bytes (both directions) over the flow table."""
    if len(flows["proto"]) == 0:
        return []
    total = flows["fwd_bytes"].astype(np.float64) + flows["bwd_bytes"]
    usrc, inv = np.unique(_void(flows["src"]), return_inverse=True)
    sums = np.bincount(inv, weights=total, minlength=len(usrc))
    flows_n = np.bincount(inv, minlength=len(usrc))
    order = np.argsort(-sums, kind="stable")[:n]
    rows = usrc.view(np.uint8).reshape(-1, 16)[order]
    names = _addr_strings(rows)
    return [{"ip": names[k], "bytes": int(sums[i]), "flows": int(flows_n[i])} for k, i in enumerate(order)]
