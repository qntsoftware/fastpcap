"""fastpcap - fast, safe packet-capture analysis (C++ core, NumPy columns).

Quick start::

    import fastpcap
    cap = fastpcap.read("capture.pcap")
    print(cap.summary["packets"], cap.summary["packet_size"]["mean"])
    print(cap.flows["bps"].max())
    print(fastpcap.beacon_candidates(cap.flows))
"""
from __future__ import annotations

from collections import namedtuple
from typing import Iterator, Optional

import numpy as np

from . import _core
from ._core import L7_NAMES, __version__, checksum16, entropy, ips_to_str
from .analysis import beacon_candidates, port_scan_candidates, top_talkers

__all__ = [
    "Capture", "Packet", "read", "read_bytes", "read_flows", "read_streams", "summary", "iter_packets", "read_pcap",
    "ips", "entropy", "checksum16", "beacon_candidates", "port_scan_candidates", "top_talkers",
    "L7_NAMES", "__version__",
]

Packet = namedtuple(
    "Packet",
    "ts src_ip dst_ip src_port dst_port proto length ttl tcp_flags payload_len l7 info extra",
)


class Capture:
    """Result of one pass over a capture file.

    Attributes
    ----------
    meta     : dict   - file format, link type, truncation flags
    summary  : dict   - capture-level statistics (see README)
    packets  : dict[str, ndarray | list]  - columnar per-packet data (or None)
    flows    : dict[str, ndarray | list]  - columnar bidirectional flows (or None)
    """

    def __init__(self, raw: dict):
        self.meta = raw["meta"]
        self.summary = raw["summary"]
        self.packets = raw.get("packets")
        self.flows = raw.get("flows")
        self.streams = raw.get("streams")

    def __len__(self) -> int:
        return int(self.summary["packets"])

    def __repr__(self) -> str:
        s = self.summary
        n_flows = len(self.flows["proto"]) if self.flows else 0
        return (f"<fastpcap.Capture {self.meta['format']} packets={s['packets']} flows={n_flows} "
                f"duration={s['duration']:.3f}s>")

    @staticmethod
    def _col_ips(cols: dict, key: str) -> list:
        return ips_to_str(cols[key], cols["ip_ver"])

    def src_ips(self) -> list:
        return self._col_ips(self.packets, "src")

    def dst_ips(self) -> list:
        return self._col_ips(self.packets, "dst")

    def to_pandas(self, what: str = "packets"):
        """Return a pandas DataFrame (pandas is an optional dependency)."""
        import pandas as pd

        cols = getattr(self, what)
        if cols is None:
            raise ValueError(f"{what!r} was not collected")
        data = {}
        for k, v in cols.items():
            if k in ("src", "dst"):
                data[k] = self._col_ips(cols, k)
            elif isinstance(v, np.ndarray) and v.ndim == 1:
                data[k] = v
            elif isinstance(v, list):
                data[k] = v
        df = pd.DataFrame(data)
        if what == "packets":
            df.insert(0, "ts", df["ts_ns"].to_numpy() / 1e9)
        return df


def _opts(packets, flows, l7, verify_checksums, entropy_, max_packets, flow_timeout,
          streams=True, max_stream_bytes=4 * 1024 * 1024, keylog="", keylog_text=""):
    return dict(packets=packets, flows=flows, l7=l7, verify_checksums=verify_checksums,
                entropy=entropy_, max_packets=max_packets, flow_timeout=flow_timeout,
                streams=streams, max_stream_bytes=max_stream_bytes,
                keylog=str(keylog) if keylog else "", keylog_text=keylog_text or "")


def read(path, *, packets: bool = True, flows: bool = True, l7: bool = True,
         verify_checksums: bool = False, entropy: bool = True, max_packets: int = 0,
         flow_timeout: float = 0.0, streams: bool = True,
         max_stream_bytes: int = 4 * 1024 * 1024, keylog: str = "",
         keylog_text: str = "") -> Capture:
    """Parse a pcap / pcapng file in one pass.

    packets=False skips the per-packet columns (much less memory for huge files).
    flow_timeout (seconds) splits a 5-tuple into several flows after that much idle time (0 = off).
    streams=True reassembles bidirectional TCP streams into ``cap.streams``.
    keylog / keylog_text provide an SSLKEYLOGFILE for decrypting QUIC Handshake/1-RTT traffic.
    """
    return Capture(_core.analyze_file(str(path), **_opts(packets, flows, l7, verify_checksums, entropy,
                                                        max_packets, flow_timeout, streams,
                                                        max_stream_bytes, keylog, keylog_text)))


def read_bytes(data, *, packets: bool = True, flows: bool = True, l7: bool = True,
               verify_checksums: bool = False, entropy: bool = True, max_packets: int = 0,
               flow_timeout: float = 0.0, streams: bool = True,
               max_stream_bytes: int = 4 * 1024 * 1024, keylog: str = "",
               keylog_text: str = "") -> Capture:
    """Same as :func:`read` for an in-memory capture (bytes / bytearray / memoryview / uint8 array)."""
    return Capture(_core.analyze_bytes(data, **_opts(packets, flows, l7, verify_checksums, entropy,
                                                    max_packets, flow_timeout, streams,
                                                    max_stream_bytes, keylog, keylog_text)))


def read_flows(path, **kw) -> dict:
    """Only the flow table (no per-packet columns or streams kept)."""
    kw.setdefault("packets", False)
    kw.setdefault("streams", False)
    return read(path, **kw).flows


def read_streams(path, **kw) -> list:
    """Only reassembled TCP streams (no per-packet columns or flows kept)."""
    kw.setdefault("packets", False)
    kw.setdefault("flows", False)
    kw["streams"] = True
    return read(path, **kw).streams


def summary(path, **kw) -> dict:
    """Only capture-level statistics (fastest, minimal memory)."""
    kw["packets"] = False
    kw["flows"] = False
    kw["streams"] = False
    return read(path, **kw).summary


def iter_packets(path, **kw) -> Iterator[Packet]:
    """Convenience iterator of :class:`Packet` tuples (slower than the columnar API; fine for small files)."""
    kw.setdefault("streams", False)
    cap = read(path, flows=False, **kw)
    p = cap.packets
    src, dst = cap.src_ips(), cap.dst_ips()
    for i in range(len(cap)):
        yield Packet(
            ts=float(p["ts_ns"][i]) / 1e9, src_ip=src[i], dst_ip=dst[i],
            src_port=int(p["sport"][i]), dst_port=int(p["dport"][i]), proto=int(p["proto"][i]),
            length=int(p["wirelen"][i]), ttl=int(p["ttl"][i]), tcp_flags=int(p["tcp_flags"][i]),
            payload_len=int(p["payload_len"][i]), l7=L7_NAMES[int(p["l7"][i])],
            info=p["info"][i], extra=p["extra"][i],
        )


def read_pcap(path, max_packets: int = 0) -> list:
    """Drop-in for the first prototype: list of :class:`Packet` tuples."""
    return list(iter_packets(path, max_packets=max_packets))


def ips(cols: dict, key: str = "src") -> list:
    """Dotted/colon text for the 16-byte address column ``key`` of a packets or flows dict."""
    return ips_to_str(cols[key], cols["ip_ver"])
