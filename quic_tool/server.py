from __future__ import annotations

import asyncio
import logging

from aioquic.asyncio import serve
from aioquic.quic.configuration import QuicConfiguration

from .certs import ensure_self_signed_cert
from .common import BaseProtoHandler, PacketStats, RateCounter
from .protocol import Frame, FrameType, encode_frame
from .tasks import blast_datagrams, blast_stream, periodic_quality_probe, periodic_stats

log = logging.getLogger("quic_tool.server")


class ServerProtoHandler(BaseProtoHandler):
    """QUIC server protocol handler."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, logger=log, rate=RateCounter(), stats=PacketStats(), **kwargs)
        self._tasks: list[asyncio.Task] = []

        # Config injected by run_server factory.
        self._datagram_rate: int = 0
        self._datagram_size: int = 1200
        self._stream_bps: int = 0
        self._stream_chunk_size: int = 64 * 1024

    def hello_payload(self) -> bytes:
        return b"server"

    def on_protocol_negotiated(self, stream_id: int) -> None:
        super().on_protocol_negotiated(stream_id)

        # Start per-connection background tasks.
        self._tasks = [
            asyncio.create_task(periodic_quality_probe(self)),
            asyncio.create_task(periodic_stats(self, side="server")),
        ]

        if self._datagram_rate > 0:
            self.log.debug("Enabling datagram blast: size=%d rate=%d", self._datagram_size, self._datagram_rate)
            self._tasks.append(
                asyncio.create_task(
                    blast_datagrams(
                        self,
                        size=self._datagram_size,
                        rate=self._datagram_rate
                    )
                )
            )

        if self._stream_bps > 0:
            self.log.debug("Enabling stream blast: bytes_per_sec=%d chunk_size=%d", self._stream_bps, self._stream_chunk_size)
            self._tasks.append(
                asyncio.create_task(
                    blast_stream(
                        self,
                        bytes_per_sec=self._stream_bps,
                        chunk_size=self._stream_chunk_size,
                    )
                )
            )

    def connection_lost(self, exc: Exception | None) -> None:
        for t in self._tasks:
            t.cancel()
        self._tasks.clear()
        super().connection_lost(exc)

    def on_hello(self, frame: Frame) -> None:
        # Client HELLO contains the client UUID.
        log.info("Client HELLO id=%s", frame.payload.decode("utf-8", "replace"))

    def on_data(self, frame: Frame) -> None:
        # First, handle ACK semantics (and generate ACK for non-ACK DATA).
        # If this frame is an ACK, BaseProtoHandler will count it and return.
        super().on_data(frame)

        # Only echo for non-ACK payload data.
        if frame.flags & 0x02:  # FLAG_ACK
            return

        echo = frame.payload[:32]
        if echo:
            self.send_frame_bytes(encode_frame(Frame(typ=FrameType.DATA, flags=0, payload=echo)))


async def run_server(args) -> None:
    """Start a QUIC server.

    Supports multiple simultaneous connections:
    - Each connected peer gets its own protocol instance.
    - Each instance runs its own stats/ping/datagram tasks and maintains its own counters.
    """

    cert, key = ensure_self_signed_cert(args.cert, args.key, host=args.host)

    cfg = QuicConfiguration(
        is_client=False,
        alpn_protocols=[args.alpn],
    )
    cfg.load_cert_chain(certfile=cert, keyfile=key)

    log.info("Starting QUIC server on %s:%d", args.host, args.port)

    def _factory(*p_args, **p_kwargs):
        proto = ServerProtoHandler(*p_args, **p_kwargs)
        proto._datagram_size = int(args.datagram_size)  # type: ignore[attr-defined]
        proto._datagram_rate = int(args.datagram_rate)  # type: ignore[attr-defined]
        proto._stream_bps = int(args.stream_bytes_per_sec)  # type: ignore[attr-defined]
        proto._stream_chunk_size = int(args.stream_chunk_size)  # type: ignore[attr-defined]
        return proto

    server = await serve(
        host=args.host,
        port=args.port,
        configuration=cfg,
        create_protocol=_factory,
    )
    try:
        await asyncio.Event().wait()
    except asyncio.CancelledError:
        log.info("Server shutdown requested")
    finally:
        server.close()
