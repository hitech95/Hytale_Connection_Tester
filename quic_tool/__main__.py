from __future__ import annotations

import argparse
import asyncio
import logging
import os
from dataclasses import dataclass

from .client import run_client
from .server import run_server


@dataclass(frozen=True)
class CommonArgs:
    host: str
    port: int
    alpn: str
    insecure: bool
    cert: str | None
    key: str | None
    datagram_size: int
    datagram_rate: int
    stream_bytes_per_sec: int
    stream_chunk_size: int
    log_level: str


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="quic_tool", description="QUIC client/server test tool")
    p.add_argument("--log-level", default=os.environ.get("LOG_LEVEL", "INFO"))
    sub = p.add_subparsers(dest="mode", required=True)

    def add_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--host", required=True, help="Host to bind/connect")
        sp.add_argument("--port", type=int, required=True, help="UDP port")
        sp.add_argument("--alpn", default="hytale-tool", help="ALPN protocol string")
        sp.add_argument("--cert", default=None, help="Path to TLS certificate PEM")
        sp.add_argument("--key", default=None, help="Path to TLS private key PEM")
        sp.add_argument(
            "--insecure",
            action="store_true",
            help="Disable certificate verification (client) / allow self-signed",
        )
        sp.add_argument(
            "--datagram-size",
            type=int,
            default=1200,
            help="Datagram payload size (bytes). Near-MTU testing; default is QUIC-friendly 1200.",
        )
        sp.add_argument(
            "--datagram-rate",
            type=int,
            default=0,
            help="Datagrams per second to send (0 disables)",
        )
        sp.add_argument(
            "--stream-bytes-per-sec",
            type=int,
            default=0,
            help="Target bytes/sec to send on a bidirectional stream (0 disables)",
        )
        sp.add_argument(
            "--stream-chunk-size",
            type=int,
            default=64 * 1024,
            help="Chunk size for streaming writes",
        )

    sps = sub.add_parser("server", help="Run in server mode")
    add_common(sps)

    spc = sub.add_parser("client", help="Run in client mode")
    add_common(spc)

    return p


async def _amain() -> None:
    parser = _build_parser()
    ns = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, str(ns.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    args = CommonArgs(
        host=str(ns.host),
        port=int(ns.port),
        alpn=str(ns.alpn),
        insecure=bool(ns.insecure),
        cert=ns.cert,
        key=ns.key,
        datagram_size=int(ns.datagram_size),
        datagram_rate=float(ns.datagram_rate),
        stream_bytes_per_sec=int(ns.stream_bytes_per_sec),
        stream_chunk_size=int(ns.stream_chunk_size),
        log_level=str(ns.log_level),
    )

    if ns.mode == "server":
        await run_server(args)
    else:
        await run_client(args)


def main() -> None:
    try:
        asyncio.run(_amain())
    except KeyboardInterrupt:
        # asyncio.run will cancel the main task; avoid printing a noisy traceback.
        return


if __name__ == "__main__":
    main()
