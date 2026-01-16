from __future__ import annotations

import asyncio
import os

from .common import BaseProtoHandler
from .protocol import Frame, FrameType, encode_frame, encode_stats_frame, make_ping_payload

async def periodic_quality_probe(proto: BaseProtoHandler, *, interval_s: float = 1.0) -> None:
    """Send PING requests periodically.

    Semantics:
    - request: flags=0
    - reply:   flags includes FLAG_REPLY
    """
    try:
        await proto.wait_ready()
        while True:
            await asyncio.sleep(interval_s)
            if proto._pstats is not None:
                proto._pstats.pings_sent += 1
            proto.send_frame_bytes(encode_frame(Frame(typ=FrameType.PING, flags=0, payload=make_ping_payload())))
    except asyncio.CancelledError:
        return


async def periodic_stats(proto: BaseProtoHandler, *, side: str, interval_s: float = 5.0) -> None:
    """Send STATS frames periodically (if counters are enabled)."""
    try:
        await proto.wait_ready()
        while True:
            await asyncio.sleep(interval_s)
            if proto._rate is None or proto._pstats is None:
                continue
            snap = proto._rate.snapshot()
            qual = proto._pstats.snapshot()
            proto.send_frame_bytes(
                encode_stats_frame(
                    side=side,
                    rate_snapshot=snap,
                    packet_snapshot=qual,
                )
            )
    except asyncio.CancelledError:
        return


async def blast_datagrams(proto: BaseProtoHandler, *, size: int, rate: int) -> None:
    """Continuously send QUIC DATAGRAM payloads at a given rate."""
    if rate <= 0:
        return

    # Conservative clamp; path MTU varies.
    size = max(1, min(size, 1450))

    try:
        await proto.wait_ready()
        while True:
            payload = os.urandom(size)
            proto.send_datagram(payload)
            await asyncio.sleep(1.0 / rate)
    except asyncio.CancelledError:
        return


async def blast_stream(proto: BaseProtoHandler, *, bytes_per_sec: int, chunk_size: int) -> None:
    """Continuously send DATA frames over the stream to push throughput."""
    if bytes_per_sec <= 0:
        return

    chunk_size = max(1, min(chunk_size, 1024 * 1024))
    period = chunk_size / max(1, bytes_per_sec)

    try:
        await proto.wait_ready()
        while True:
            t0 = asyncio.get_running_loop().time()
            raw = os.urandom(chunk_size)
            proto.send_frame_bytes(encode_frame(Frame(typ=FrameType.DATA, flags=0, payload=raw)))
            elapsed = asyncio.get_running_loop().time() - t0
            await asyncio.sleep(max(0.0, period - elapsed))
    except asyncio.CancelledError:
        return
