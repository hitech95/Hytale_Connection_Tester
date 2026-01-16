from __future__ import annotations

import asyncio
import logging
import ssl
import uuid

from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration

from .common import BaseProtoHandler, PacketStats, RateCounter
from .tasks import blast_datagrams, blast_stream, periodic_quality_probe, periodic_stats

log = logging.getLogger("quic_tool.client")


class ClientProtoHandler(BaseProtoHandler):
    """QUIC client protocol handler."""

    def __init__(self, *args, **kwargs):
        self.client_id = uuid.uuid4()
        super().__init__(*args, logger=log, rate=RateCounter(), stats=PacketStats(), **kwargs)
        self._tasks: list[asyncio.Task] = []

        # Config injected by run_client factory.
        self._datagram_rate: int = 0
        self._datagram_size: int = 1200
        self._stream_bps: int = 0
        self._stream_chunk_size: int = 64 * 1024

    def on_protocol_negotiated(self, stream_id: int) -> None:
        super().on_protocol_negotiated(stream_id)

        # Start per-connection background tasks.
        self._tasks = [
            asyncio.create_task(periodic_quality_probe(self)),
            asyncio.create_task(periodic_stats(self, side="client")),
        ]

        if self._datagram_rate > 0:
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
            self._tasks.append(
                asyncio.create_task(
                    blast_stream(
                        self,
                        bytes_per_sec=self._stream_bps,
                        chunk_size=self._stream_chunk_size,
                    )
                )
            )

    def hello_payload(self) -> bytes:
        # Send UUID so the server can identify this client instance.
        return str(self.client_id).encode("utf-8")
    
    def connection_lost(self, exc: Exception | None) -> None:
        for t in self._tasks:
            t.cancel()
        self._tasks.clear()
        super().connection_lost(exc)

async def run_client(args) -> None:
    cfg = QuicConfiguration(
        is_client=True,
        alpn_protocols=[args.alpn],
        verify_mode=ssl.CERT_NONE if args.insecure else ssl.CERT_REQUIRED,
    )

    # aioquic expects SNI / server name via configuration on some versions.
    # (Older aioquic connect() does not accept server_name=...)
    try:
        cfg.server_name = args.host  # type: ignore[attr-defined]
    except Exception:
        pass

    log.info("Connecting QUIC client to %s:%d", args.host, args.port)

    def _factory(*p_args, **p_kwargs):
        proto = ClientProtoHandler(*p_args, **p_kwargs)
        proto._datagram_size = int(args.datagram_size)  # type: ignore[attr-defined]
        proto._datagram_rate = int(args.datagram_rate)  # type: ignore[attr-defined]
        proto._stream_bps = int(args.stream_bytes_per_sec)  # type: ignore[attr-defined]
        proto._stream_chunk_size = int(args.stream_chunk_size)  # type: ignore[attr-defined]
        return proto

    async with connect(
        args.host,
        args.port,
        configuration=cfg,
        create_protocol=_factory,
    ) as proto:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            log.info("Client shutdown requested")
        finally:
            # Ensure we send CONNECTION_CLOSE before leaving context.
            try:
                proto._quic.close(error_code=0)
                proto.transmit()
            except Exception:
                pass
