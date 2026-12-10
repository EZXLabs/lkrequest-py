"""
Extract TLS and HTTP/2 fingerprint profiles from pcap files.

Requires ``dpkt`` (install with ``pip install dpkt``).

Usage::

    from lkrequest.pcap import profiles_from_pcap

    for tls, h2 in profiles_from_pcap("capture.pcap"):
        print(tls.name, tls.cipher_suites)
"""

from __future__ import annotations

import struct
from typing import Iterable, Iterator, Optional

from lkrequest import TlsProfile, H2Profile

# Room for a ClientHello with many large key shares; a connection's bytes that
# grow past this without completing one are given up on.
_MAX_CLIENT_HELLO_FLIGHT = 64 * 1024


def _client_hello_records(payload: bytes) -> Optional[bytes]:
    """Return the TLS records at the start of a TCP payload that hold one whole
    ClientHello, or ``None`` if the payload does not start with them.

    The result ends where the ClientHello does, leaving out a ChangeCipherSpec
    or 0-RTT data sent in the same segment: ``TlsProfile.from_client_hello``
    takes exactly one ClientHello and rejects anything after it. A ClientHello
    whose records continue in a later segment gives ``None``.
    """
    handshake = b""
    pos = 0
    # TLS record: content_type=22 (handshake), version 0x03xx
    while pos + 5 <= len(payload) and payload[pos] == 0x16 and payload[pos + 1] == 0x03:
        record_len = struct.unpack("!H", payload[pos + 3 : pos + 5])[0]
        if pos + 5 + record_len > len(payload):
            return None
        handshake += payload[pos + 5 : pos + 5 + record_len]
        pos += 5 + record_len
        # Handshake type 1 = ClientHello
        if handshake and handshake[0] != 0x01:
            return None
        if len(handshake) >= 4:
            hello_len = 4 + int.from_bytes(handshake[1:4], "big")
            if len(handshake) >= hello_len:
                return payload[:pos] if len(handshake) == hello_len else None
    return None


def _seq_distance(seq: int, start: int) -> int:
    """How far ``seq`` lies past ``start`` in TCP's 32-bit sequence space,
    negative when it lies before it."""
    distance = (seq - start) & 0xFFFFFFFF
    return distance - (1 << 32) if distance >= (1 << 31) else distance


def _starts_client_hello(payload: bytes) -> bool:
    """Whether a TCP payload begins with a TLS handshake record whose first
    message is a ClientHello."""
    return (
        len(payload) >= 6
        and payload[0] == 0x16
        and payload[1] == 0x03
        and payload[5] == 0x01
    )


class _Flight:
    """The bytes one TCP connection sent from the segment that began a
    ClientHello, in sequence order.

    Bytes already taken, as in a retransmission, are dropped, and a segment
    that arrives ahead of a gap waits until the gap is filled.
    """

    def __init__(self, seq: int) -> None:
        self.start = seq
        self.data = bytearray()
        self._next_seq = seq
        self._waiting: dict[int, bytes] = {}

    @property
    def size(self) -> int:
        """The bytes held so far, in order or waiting."""
        return len(self.data) + sum(len(segment) for segment in self._waiting.values())

    def add(self, seq: int, payload: bytes) -> None:
        """Take one segment, then every waiting segment it lets follow."""
        if len(payload) > len(self._waiting.get(seq, b"")):
            self._waiting[seq] = payload
        progressed = True
        while progressed:
            progressed = False
            for waiting_seq in list(self._waiting):
                taken = _seq_distance(self._next_seq, waiting_seq)
                if taken < 0:
                    continue  # a gap still lies before this segment
                segment = self._waiting.pop(waiting_seq)
                if taken < len(segment):
                    self.data += segment[taken:]
                    self._next_seq = (
                        self._next_seq + len(segment) - taken
                    ) & 0xFFFFFFFF
                    progressed = True


def _client_hellos_from_segments(
    segments: Iterable[tuple[tuple[bytes, int, bytes, int], int, bytes]],
) -> list[bytes]:
    """Return the TLS records of each ClientHello in a capture's TCP segments,
    given in capture order as ``(direction, seq, payload)``, where
    ``direction`` is ``(source, source port, destination, destination port)``.

    A ClientHello is followed from the segment that begins it through the
    later segments of its direction, put in sequence order, until its records
    are whole, so one split across segments is found. A retransmitted
    ClientHello is found once; one whose first segment the capture lacks is
    not found.
    """
    hellos: list[bytes] = []
    flights: dict[tuple[bytes, int, bytes, int], _Flight] = {}
    found: set[tuple[tuple[bytes, int, bytes, int], int]] = set()
    for direction, seq, payload in segments:
        if not payload:
            continue
        flight = flights.get(direction)
        if flight is None:
            if not _starts_client_hello(payload) or (direction, seq) in found:
                continue
            flight = flights[direction] = _Flight(seq)
        flight.add(seq, payload)
        records = _client_hello_records(bytes(flight.data))
        if records is not None:
            hellos.append(records)
            found.add((direction, flight.start))
            del flights[direction]
        elif flight.size > _MAX_CLIENT_HELLO_FLIGHT:
            del flights[direction]
    return hellos


def _tcp_segments(
    pcap_path: str,
) -> Iterator[tuple[tuple[bytes, int, bytes, int], int, bytes]]:
    """Yield ``(direction, seq, payload)`` for each TCP segment over IPv4 in
    an Ethernet capture, in capture order."""
    try:
        import dpkt
    except ImportError:
        raise ImportError(
            "dpkt is required for pcap parsing. Install with: pip install dpkt"
        )

    with open(pcap_path, "rb") as f:
        try:
            reader = dpkt.pcap.Reader(f)
        except ValueError:
            f.seek(0)
            reader = dpkt.pcapng.Reader(f)

        for _, buf in reader:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except (dpkt.NeedData, dpkt.UnpackError):
                continue

            if not isinstance(eth.data, dpkt.ip.IP):
                continue
            ip = eth.data
            if not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            tcp = ip.data
            yield (ip.src, tcp.sport, ip.dst, tcp.dport), tcp.seq, bytes(tcp.data)


def _extract_client_hellos(pcap_path: str) -> list[bytes]:
    """Parse a pcap file and return the TLS records of each ClientHello in it,
    following a ClientHello across the TCP segments it was split into."""
    return _client_hellos_from_segments(_tcp_segments(pcap_path))


def _extract_h2_preface_and_frames(pcap_path: str) -> list[bytes]:
    """Extract raw HTTP/2 connection preface + initial frames from a pcap."""
    try:
        import dpkt
    except ImportError:
        raise ImportError(
            "dpkt is required for pcap parsing. Install with: pip install dpkt"
        )

    H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    results: list[bytes] = []
    streams: dict[tuple, bytearray] = {}

    with open(pcap_path, "rb") as f:
        try:
            reader = dpkt.pcap.Reader(f)
        except ValueError:
            f.seek(0)
            reader = dpkt.pcapng.Reader(f)

        for _, buf in reader:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except (dpkt.NeedData, dpkt.UnpackError):
                continue
            if not isinstance(eth.data, dpkt.ip.IP):
                continue
            ip = eth.data
            if not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            tcp = ip.data
            payload = bytes(tcp.data)
            if not payload:
                continue

            key = (ip.src, tcp.sport, ip.dst, tcp.dport)
            if key not in streams:
                if payload.startswith(H2_PREFACE):
                    streams[key] = bytearray(payload)
                continue

            streams[key].extend(payload)

    for data in streams.values():
        if len(data) > len(H2_PREFACE):
            results.append(bytes(data))

    return results


def profiles_from_pcap(
    path: str,
    *,
    name: str = "pcap_capture",
) -> list[tuple[TlsProfile, Optional[H2Profile]]]:
    """Extract TLS and H2 profiles from a pcap file.

    Parameters
    ----------
    path : str
        Path to the pcap or pcapng file.
    name : str
        Name to assign to extracted TLS profiles.

    Returns
    -------
    list[tuple[TlsProfile, Optional[H2Profile]]]
        List of (TlsProfile, H2Profile or None) tuples for each
        ClientHello found in the capture.
    """
    results: list[tuple[TlsProfile, Optional[H2Profile]]] = []

    hellos = _extract_client_hellos(path)
    h2_data_list = _extract_h2_preface_and_frames(path)

    h2_profile: Optional[H2Profile] = None
    if h2_data_list:
        try:
            h2_profile = H2Profile.from_h2_frames(h2_data_list[0])
        except Exception:
            pass

    for i, hello_data in enumerate(hellos):
        suffix = f"_{i}" if len(hellos) > 1 else ""
        try:
            tls = TlsProfile.from_client_hello(hello_data, name=f"{name}{suffix}")
            results.append((tls, h2_profile))
        except Exception:
            continue

    return results
