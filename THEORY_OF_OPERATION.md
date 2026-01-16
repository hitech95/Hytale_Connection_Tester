# Theory of Operation (QUIC connectivity test tool)

This document explains the key concepts behind the code in this repository and how the pieces work together.

## Goals

The tool is intended for **connectivity testing** between two devices using **QUIC over UDP**:

- Verify that two endpoints can establish a QUIC connection.
- Exchange application data in **both directions**.
- Measure **throughput**, **delay/RTT**, and observe **loss symptoms**.
- Stress the network path by pushing:
  - near-MTU sized UDP payloads using QUIC **DATAGRAM** frames
  - high data-rate **stream** traffic

It is a test tool, not a production protocol implementation.

## QUIC basics used by this tool

QUIC is a transport protocol built on top of UDP. It provides (among other things):

- **TLS 1.3 encryption** integrated into the transport.
- **Streams**: reliable, ordered byte streams (similar to TCP streams), multiplexed within a single QUIC connection.
- **Datagrams** (optional extension): unreliable message payloads (loss is allowed), sent alongside streams.

The tool uses both:

- **Streams** to send framed “packets” reliably (for correctness and throughput tests).
- **Datagrams** to stress MTU and observe loss when blasting (because datagrams are allowed to drop).

## High-level architecture

There are two processes:

- **Server**: listens on `--host` / `--port` and accepts QUIC connections.
- **Client**: connects to a server and starts sending probes and optional traffic.

Both sides use `aioquic`’s event-driven model:

- The QUIC stack emits events like:
  - `ProtocolNegotiated`
  - `StreamDataReceived`
  - `DatagramFrameReceived`
- The code reacts to events and may write data back (streams) or send datagrams.

### Important note about “loss”

- **Stream data** is reliable: if packets are lost on the network, QUIC retransmits.
  - You don’t typically see “missing bytes”; instead you see **increased latency**, **retransmissions**, or **stalls**.
- **Datagrams** are unreliable: they can be dropped.
  - This is the easiest way to observe loss under load.

## TLS certificates

QUIC requires TLS.

- The server can be started with `--cert` and `--key`.
- If not provided, the server auto-generates a **self-signed** certificate and key under `./certs/`.
- The client can run with `--insecure` to disable certificate verification for local testing.

Implementation: `quic_tool/certs.py`.

## Application protocol framing (packet format)

Streams are byte-oriented, so the application must define how to split a byte stream into messages.

This tool uses a simple length-prefixed frame format inspired by packet-style protocols:

```
| type: u8 | flags: u8 | length: u32 (big-endian) | payload: bytes[length] |
```

- `type` identifies the frame kind.
- `flags` is reserved for small modifiers.
- `length` allows the receiver to know how many bytes to read for the payload.

Implementation: `quic_tool/protocol.py`.

### Invalid packet detection

Because a malicious or buggy peer could send corrupted headers (e.g., absurd lengths), the decoder provides:

- `MAX_FRAME_PAYLOAD` guard (default 8 MiB)
- `try_decode_frames_strict(buffer)` which:
  - validates frame type is known
  - validates frame length is within bounds
  - counts invalid frames and clears the buffer on detection (prevents memory growth / desync loops)

The server/client count invalid frames in `PacketStats.frames_invalid`.

## What traffic is exchanged

### HELLO

Upon handshake completion:

- Client opens a bidirectional stream and sends a `HELLO` frame.
- Server opens a bidirectional stream and sends a `HELLO` frame.

This confirms basic framing and bidirectional communication.

### PING (delay and timeout probing)

Both sides periodically send `PING` frames.

- The PING payload contains a timestamp in seconds (`float64`).
- When the peer receives a `PING`, it echoes it back.
- The sender computes RTT:

```
RTT_ms = (now - sent_timestamp) * 1000
```

This gives a practical measure of **end-to-end delay** through the QUIC connection.

If RTT grows or pings stop being echoed, it indicates congestion, stalls, or connectivity failure.

### DATA (throughput / bidirectional verification)

When enabled on the client (`--stream-bytes-per-sec`):

- The client continuously sends `DATA` frames (payload is random bytes).
- The server optionally echoes a small prefix back.

This:

- pushes the data rate over streams
- verifies the server is receiving and able to send responses

### DATAGRAM blasting (MTU and loss probing)

When enabled (`--datagram-rate` > 0), the process sends fixed-size QUIC datagrams:

- `--datagram-size` is clamped to a conservative upper bound (currently 1450 bytes).
- The receiver counts how many datagrams it sees (`PacketStats.datagrams_recv`).

Because datagrams may be dropped, comparing sent-rate vs received-rate helps estimate loss.

## Statistics and observability

Two categories are tracked:

1. **Throughput** (`RateCounter` in `quic_tool/common.py`)

- bytes sent / received
- derived bytes/sec

2. **Quality / health counters** (`PacketStats` in `quic_tool/common.py`)

- valid frames vs invalid frames
- datagrams received
- ping counts and RTT summary (min/max/avg)

### STATS frames

Every second, each side sends `STATS` frames (JSON payload) over the stream.

This is not meant for efficiency; it is meant to make debugging connectivity easy.

## Files and responsibilities

- `quic_tool/__main__.py`: CLI parsing and mode selection.
- `quic_tool/server.py`: server protocol + background tasks (stats, pings, datagram blasting).
- `quic_tool/client.py`: client protocol + background tasks (stats, pings, datagram + stream blasting).
- `quic_tool/protocol.py`: frame encoding/decoding, strict validation, ping timestamp helpers.
- `quic_tool/certs.py`: self-signed certificate generation.
- `quic_tool/common.py`: shared counters and helper structures.

## Interpreting results

- **Connection fails**: usually certificate verification, firewall/port, or ALPN mismatch.
- **High RTT / RTT spikes**: congestion, bufferbloat, poor Wi‑Fi, CPU overload.
- **Stream throughput low**: congestion control, receiver backpressure, CPU limits.
- **Datagram receive rate lower than send rate**: expected under stress; indicates loss.
- **Invalid frames**: protocol mismatch (different frame format), bugs, or corrupted stream data.

## Next improvements (optional)

- Add sequence numbers to DATAGRAM payloads to compute loss percentage and reordering.
