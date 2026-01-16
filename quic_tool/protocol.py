from __future__ import annotations

import enum
import json
import struct
import time
from dataclasses import dataclass


class FrameType(enum.IntEnum):
    HELLO = 0x01
    DATA = 0x02
    PING = 0x03
    STATS = 0x04


# Frame flags (bitfield in the frame header)
FLAG_REPLY = 0x01  # frame is a reply to a previous request (e.g., PING reply)
FLAG_ACK = 0x02  # frame is an acknowledgement (e.g., empty DATA payload ACK)


@dataclass(frozen=True)
class Frame:
    typ: int
    flags: int
    payload: bytes


# 6-byte fixed header: type(u8), flags(u8), length(u32 big-endian).
_HEADER = struct.Struct("!BBI")

# Guardrail so a remote peer cannot force unbounded buffering.
MAX_FRAME_PAYLOAD = 8 * 1024 * 1024  # 8 MiB


def encode_frame(frame: Frame) -> bytes:
    payload = frame.payload or b""
    # Pack header then append payload bytes.
    return _HEADER.pack(int(frame.typ) & 0xFF, int(frame.flags) & 0xFF, len(payload)) + payload


def try_decode_frames(buffer: bytearray) -> list[Frame]:
    """Decode as many complete frames as possible.

    Note: this expects a reliable byte stream (QUIC stream). It does not attempt
    resync if the stream content is corrupted; instead it raises ValueError
    through the strict variant below.
    """
    frames: list[Frame] = []
    while True:
        if len(buffer) < _HEADER.size:
            return frames  # not enough bytes to read the fixed header yet
        typ, flags, length = _HEADER.unpack(buffer[: _HEADER.size])
        total = _HEADER.size + length  # header + payload length
        if len(buffer) < total:
            return frames  # incomplete frame; wait for more stream data
        payload = bytes(buffer[_HEADER.size : total])
        del buffer[:total]  # consume bytes for this frame from the rolling buffer
        frames.append(Frame(typ=typ, flags=flags, payload=payload))


def try_decode_frames_strict(buffer: bytearray) -> tuple[list[Frame], int]:
    """Decode frames and detect invalid headers.

    Returns (frames, invalid_count). On invalid header, drops the entire buffer
    to avoid infinite growth / desync.
    """
    frames: list[Frame] = []
    invalid = 0

    while True:
        if len(buffer) < _HEADER.size:
            return frames, invalid

        typ, flags, length = _HEADER.unpack(buffer[: _HEADER.size])

        # Validate known types and sane lengths.
        if (typ not in set(int(t) for t in FrameType)) or length > MAX_FRAME_PAYLOAD:
            invalid += 1
            buffer.clear()  # drop buffered bytes to avoid desync / unbounded growth
            return frames, invalid

        total = _HEADER.size + length
        if len(buffer) < total:
            return frames, invalid

        payload = bytes(buffer[_HEADER.size : total])
        del buffer[:total]
        frames.append(Frame(typ=typ, flags=flags, payload=payload))


def encode_json_frame(typ: FrameType, obj: object, flags: int = 0) -> bytes:
    return encode_frame(Frame(typ=int(typ), flags=flags, payload=json.dumps(obj).encode("utf-8")))


# --- Delay / timeout probing helpers ---
# Payload includes:
# - wall clock time.time() (float64) for human correlation/logging
# - monotonic time.monotonic() (float64) for stable RTT/jitter measurement
_PING = struct.Struct("!dd")


def make_ping_payload(*, wall: float | None = None, mono: float | None = None) -> bytes:
    return _PING.pack(
        time.time() if wall is None else float(wall),
        time.monotonic() if mono is None else float(mono),
    )


def parse_ping_payload(payload: bytes) -> tuple[float, float] | None:
    if len(payload) != _PING.size:
        return None
    wall, mono = _PING.unpack(payload)
    return float(wall), float(mono)


@dataclass(frozen=True)
class StatsPayloadV1:
    """Typed payload for FrameType.STATS.

    This mirrors what `RateCounter.snapshot()` and `PacketStats.snapshot()` emit.
    Keep it permissive (optional fields) so older/newer peers can interop.
    """

    # Schema version for forward compatibility.
    v: int

    # Identity / context
    side: str | None = None
    client_id: str | None = None

    # RateCounter fields
    seconds: float | None = None
    sent_bytes: int | None = None
    recv_bytes: int | None = None
    sent_Bps: float | None = None
    recv_Bps: float | None = None

    # PacketStats fields
    frames_ok: int | None = None
    frames_invalid: int | None = None
    datagrams_recv: int | None = None
    stream_events_recv: int | None = None

    # Stream DATA ack counters
    data_sent: int | None = None
    data_recv: int | None = None
    data_acks_recv: int | None = None

    pings_sent: int | None = None
    pings_recv: int | None = None
    rtt_samples: int | None = None
    rtt_min_ms: float | None = None
    rtt_max_ms: float | None = None
    rtt_avg_ms: float | None = None
    jitter_samples: int | None = None
    jitter_avg_ms: float | None = None


def encode_stats_payload(
    *,
    side: str,
    rate_snapshot: dict,
    packet_snapshot: dict,
    client_id: str | None = None,
    v: int = 1,
) -> bytes:
    """Encode a STATS payload.

    The on-wire format is JSON (UTF-8) with a version field `v`.

    Floats are rounded to 3 decimals to keep output stable and compact.
    """

    def _round3(x: object) -> object:
        if isinstance(x, float):
            return round(x, 3)
        return x

    obj = {"v": int(v), "side": str(side), **rate_snapshot, **packet_snapshot}
    if client_id is not None:
        obj["client_id"] = str(client_id)

    obj = {k: _round3(v) for k, v in obj.items()}

    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def decode_stats_payload(payload: bytes) -> StatsPayloadV1 | None:
    """Decode STATS payload bytes into a typed object.

    Returns None if payload is not valid JSON or doesn't match expected shape.
    """
    try:
        obj = json.loads(payload.decode("utf-8"))
        if not isinstance(obj, dict):
            return None

        v = int(obj.get("v", 1))
        return StatsPayloadV1(
            v=v,
            side=obj.get("side"),
            client_id=obj.get("client_id"),
            seconds=obj.get("seconds"),
            sent_bytes=obj.get("sent_bytes"),
            recv_bytes=obj.get("recv_bytes"),
            sent_Bps=obj.get("sent_Bps"),
            recv_Bps=obj.get("recv_Bps"),
            frames_ok=obj.get("frames_ok"),
            frames_invalid=obj.get("frames_invalid"),
            datagrams_recv=obj.get("datagrams_recv"),
            stream_events_recv=obj.get("stream_events_recv"),
            data_sent=obj.get("data_sent"),
            data_recv=obj.get("data_recv"),
            data_acks_recv=obj.get("data_acks_recv"),
            pings_sent=obj.get("pings_sent"),
            pings_recv=obj.get("pings_recv"),
            rtt_samples=obj.get("rtt_samples"),
            rtt_min_ms=obj.get("rtt_min_ms"),
            rtt_max_ms=obj.get("rtt_max_ms"),
            rtt_avg_ms=obj.get("rtt_avg_ms"),
            jitter_samples=obj.get("jitter_samples"),
            jitter_avg_ms=obj.get("jitter_avg_ms"),
        )
    except Exception:
        return None


def encode_stats_frame(
    *,
    side: str,
    rate_snapshot: dict,
    packet_snapshot: dict,
    client_id: str | None = None,
    flags: int = 0,
) -> bytes:
    """Convenience: build an encoded FrameType.STATS frame."""
    return encode_frame(
        Frame(
            typ=int(FrameType.STATS),
            flags=int(flags) & 0xFF,
            payload=encode_stats_payload(
                side=side,
                rate_snapshot=rate_snapshot,
                packet_snapshot=packet_snapshot,
                client_id=client_id,
            ),
        )
    )
