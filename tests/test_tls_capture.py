"""Captured ClientHellos: `TlsProfile.from_client_hello`, `TlsProfile.extract`,
strict mirroring with `TlsMirror`, and how `lkrequest.pcap` cuts a ClientHello
out of a TCP payload.

The ClientHellos are the ones lkrequest sends, caught by a local listener, so
the tests need neither the network nor dpkt.
"""

from __future__ import annotations

import json
import socket
import struct
import threading
from typing import Any, Callable
from urllib.parse import urlsplit

import pytest

import lkrequest
from lkrequest import TlsMirror, TlsProfile
from lkrequest.blocking import Client as BlockingClient
from lkrequest.pcap import (
    _client_hello_records,
    _client_hellos_from_segments,
    profiles_from_pcap,
)

HOST = "localhost"
CHANGE_CIPHER_SPEC = b"\x14\x03\x03\x00\x01\x01"
EARLY_DATA = b"\x17\x03\x03\x00\x05hello"
SERVER_NAME = 0x0000
TRUST_ANCHORS = 0xCA34
# TCP directions as lkrequest.pcap keys them, on documentation addresses
# (RFC 5737) that the public-mirror cleaner leaves alone.
CLIENT = (socket.inet_aton("192.0.2.1"), 50000, socket.inet_aton("198.51.100.2"), 443)
OTHER_CLIENT = (
    socket.inet_aton("192.0.2.3"),
    50001,
    socket.inet_aton("198.51.100.2"),
    443,
)


def is_grease(value: int) -> bool:
    """Whether a code point is a GREASE value (RFC 8701)."""
    return value & 0x0F0F == 0x0A0A


def wire_extension_types(hello: bytes) -> list[int]:
    """The extension types of a one-record ClientHello, in wire order."""
    body = hello[5 + 4 :]  # record and handshake headers
    pos = 2 + 32  # legacy_version, random
    pos += 1 + body[pos]  # session ID
    pos += 2 + int.from_bytes(body[pos : pos + 2], "big")  # cipher suites
    pos += 1 + body[pos]  # compression methods
    pos += 2  # extensions length
    found = []
    while pos < len(body):
        found.append(int.from_bytes(body[pos : pos + 2], "big"))
        pos += 4 + int.from_bytes(body[pos + 2 : pos + 4], "big")
    return found


def record(fragment: bytes) -> bytes:
    """Wrap handshake bytes in one TLS handshake record."""
    return b"\x16\x03\x01" + len(fragment).to_bytes(2, "big") + fragment


def split_in_two(hello: bytes, at: int = 100) -> bytes:
    """Carry the handshake of a one-record ClientHello in two records."""
    handshake = hello[5:]
    return record(handshake[:at]) + record(handshake[at:])


def holds_one_handshake(data: bytes) -> bool:
    """Whether the complete TLS records in `data` carry a whole handshake message."""
    handshake = b""
    pos = 0
    while pos + 5 <= len(data):
        end = pos + 5 + int.from_bytes(data[pos + 3 : pos + 5], "big")
        if end > len(data):
            return False
        handshake += data[pos + 5 : end]
        pos = end
        if len(handshake) >= 4 and len(handshake) >= 4 + int.from_bytes(
            handshake[1:4], "big"
        ):
            return True
    return False


def first_flight(conn: socket.socket) -> bytes:
    """Read a client's TLS records until they hold its ClientHello."""
    conn.settimeout(5.0)
    data = b""
    while not holds_one_handshake(data):
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
    return data


def capture_client_hello(tls_profile: str | TlsProfile, **client_options: Any) -> bytes:
    """The records of the ClientHello lkrequest sends to `HOST` with a TLS
    profile, caught by a listener that hangs up once it has them."""
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    caught: list[bytes] = []

    def serve() -> None:
        conn, _ = listener.accept()
        with conn:
            caught.append(first_flight(conn))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client = BlockingClient(
        tls_profile=tls_profile,
        connect_to={f"{HOST}:{port}": f"127.0.0.1:{port}"},
        **client_options,
    )
    try:
        with pytest.raises(lkrequest.RequestError):
            client.get(f"https://{HOST}:{port}/", timeout=5.0)
        thread.join(timeout=5.0)
    finally:
        listener.close()
    return caught[0]


@pytest.fixture(scope="module")
def chrome_hello() -> bytes:
    """The one-record ClientHello of the `chrome_158` preset."""
    return capture_client_hello("chrome_158")


def parsed(data: bytes) -> dict[str, Any]:
    """`TlsProfile.from_client_hello`, as a dict."""
    return json.loads(TlsProfile.from_client_hello(data).to_json())


class TestFromClientHello:
    def test_reads_the_fields_of_a_captured_clienthello(self, chrome_hello):
        profile = parsed(chrome_hello)
        preset = json.loads(TlsProfile.chrome_158().to_json())
        for field in (
            "cipher_suites",
            "supported_groups",
            "signature_algorithms",
            "key_share_curves",
            "alpn_protocols",
            "grease",
        ):
            assert profile[field] == preset[field], field

    def test_takes_the_records_or_the_bare_handshake(self, chrome_hello):
        assert parsed(chrome_hello[5:]) == parsed(chrome_hello)

    def test_joins_a_clienthello_split_across_records(self, chrome_hello):
        # The parser used to read on past the first record, taking the next
        # record header for ClientHello bytes, and built a profile from them.
        assert parsed(split_in_two(chrome_hello)) == parsed(chrome_hello)

    @pytest.mark.parametrize(
        "mangle",
        [
            pytest.param(lambda hello: hello[:-10], id="truncated"),
            pytest.param(lambda hello: hello[:1460], id="first-tcp-segment"),
            pytest.param(lambda hello: hello + EARLY_DATA, id="early-data-after"),
            pytest.param(lambda hello: hello + b"\x00", id="trailing-byte"),
        ],
    )
    def test_refuses_anything_but_one_whole_clienthello(
        self, chrome_hello, mangle: Callable[[bytes], bytes]
    ):
        # A truncated ClientHello used to give a profile of what was there, and
        # bytes after one were ignored; both are errors now.
        with pytest.raises(ValueError, match="Failed to parse ClientHello"):
            TlsProfile.from_client_hello(mangle(chrome_hello))


class TestPcapClientHelloRecords:
    def test_leaves_out_what_follows_the_clienthello(self, chrome_hello):
        # A 0-RTT ClientHello shares its segment with a ChangeCipherSpec and the
        # early data, which the parser would refuse along with it.
        payload = chrome_hello + CHANGE_CIPHER_SPEC + EARLY_DATA
        assert _client_hello_records(payload) == chrome_hello

    def test_keeps_every_record_of_a_split_clienthello(self, chrome_hello):
        split = split_in_two(chrome_hello)
        assert _client_hello_records(split + EARLY_DATA) == split
        assert parsed(split) == parsed(chrome_hello)

    @pytest.mark.parametrize(
        "make_payload",
        [
            pytest.param(lambda hello: hello[:1460], id="continues-in-next-segment"),
            pytest.param(
                lambda hello: hello[:5] + b"\x02" + hello[6:], id="not-a-clienthello"
            ),
            pytest.param(lambda _: b"GET / HTTP/1.1\r\n\r\n", id="not-tls"),
            pytest.param(lambda _: b"", id="empty"),
        ],
    )
    def test_skips_a_segment_without_a_whole_clienthello(
        self, chrome_hello, make_payload: Callable[[bytes], bytes]
    ):
        assert _client_hello_records(make_payload(chrome_hello)) is None


def sent_shape(observed: dict[str, Any]) -> tuple[list[int], list[int]]:
    """The cipher suites and extension order of an observed ClientHello,
    without the GREASE values, which are new on every connection."""
    return (
        [suite for suite in observed["cipher_suites"] if not is_grease(suite)],
        [
            extension["extension_type"]
            for extension in observed["extensions"]
            if not is_grease(extension["extension_type"])
        ],
    )


class TestExtract:
    def test_keeps_trust_anchor_ids_as_a_list(self, chrome_hello):
        extracted = json.loads(TlsProfile.extract(chrome_hello).profile.to_json())
        [source] = [
            extension["source"]
            for extension in extracted["extensions"]
            if extension["extension_type"] == TRUST_ANCHORS
        ]
        [preset] = [
            extension["source"]
            for extension in json.loads(TlsProfile.chrome_158().to_json())["extensions"]
            if extension["extension_type"] == TRUST_ANCHORS
        ]
        assert source["type"] == "trust_anchor_ids"
        assert source["ids"] == preset["ids"]
        assert source["shuffle"] is False

    def test_builds_from_client_hellos_profile_otherwise(self, chrome_hello):
        def without_trust_anchors(profile: dict[str, Any]) -> dict[str, Any]:
            profile["extensions"] = [
                extension
                for extension in profile["extensions"]
                if extension["extension_type"] != TRUST_ANCHORS
            ]
            return profile

        extracted = json.loads(TlsProfile.extract(chrome_hello).profile.to_json())
        assert without_trust_anchors(extracted) == without_trust_anchors(
            parsed(chrome_hello)
        )

    def test_observes_the_clienthello_as_it_was_sent(self, chrome_hello):
        observed = TlsProfile.extract(chrome_hello).observed
        assert observed["protocol_version"] == 0x0303
        assert observed["session_id_length"] == 32
        assert observed["compression_methods"] == [0]
        # The GREASE values stay in, where a profile only says to send some.
        assert is_grease(observed["cipher_suites"][0])
        suites, _ = sent_shape(observed)
        assert suites == TlsProfile.chrome_158().cipher_suites
        types = [extension["extension_type"] for extension in observed["extensions"]]
        assert types == wire_extension_types(chrome_hello)
        [server_name] = [
            extension["data"]
            for extension in observed["extensions"]
            if extension["extension_type"] == SERVER_NAME
        ]
        assert server_name.endswith(HOST.encode())

    def test_lists_what_one_capture_cannot_establish(self, chrome_hello):
        notes = TlsProfile.extract(chrome_hello).requires_review
        assert "trust_anchor_ids.shuffle" in [note["field"] for note in notes]
        assert all(note["field"] and note["reason"] for note in notes)

    def test_the_profile_sends_the_captured_clienthello_again(self, chrome_hello):
        # The captured extension order comes back on every connection; GREASE
        # values, key shares and the ECH GREASE payload are new each time.
        extraction = TlsProfile.extract(chrome_hello, name="captured chrome")
        assert extraction.profile.name == "captured chrome"
        resent = TlsProfile.extract(capture_client_hello(extraction.profile))
        assert sent_shape(resent.observed) == sent_shape(extraction.observed)

    def test_refuses_what_from_client_hello_refuses(self, chrome_hello):
        with pytest.raises(ValueError, match="Failed to parse ClientHello"):
            TlsProfile.extract(chrome_hello[:-10])


def pipe(source: socket.socket, sink: socket.socket) -> None:
    """Copy bytes from one socket to the other until either side stops, then
    shut both down."""
    try:
        while data := source.recv(65536):
            sink.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (source, sink):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Relay:
    """Forwards one connection to `port` on the loopback, keeping the records
    of the ClientHello the client sent on it."""

    def __init__(self, port: int) -> None:
        self._port = port
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]
        self.sent: list[bytes] = []
        threading.Thread(target=self._relay, daemon=True).start()

    def _relay(self) -> None:
        downstream, _ = self._listener.accept()
        flight = first_flight(downstream)
        self.sent.append(flight)
        upstream = socket.create_connection(("127.0.0.1", self._port))
        with downstream, upstream:
            upstream.sendall(flight)
            back = threading.Thread(target=pipe, args=(upstream, downstream))
            back.start()
            pipe(downstream, upstream)
            back.join(timeout=5.0)

    def close(self) -> None:
        self._listener.close()


@pytest.fixture(scope="module")
def chrome_mirror(chrome_hello) -> TlsMirror:
    """`chrome_hello` prepared for strict mirroring, its record included."""
    return TlsMirror(
        chrome_hello,
        HOST,
        scope="initial_records",
        confirmed_ech_grease=True,
        client_hello_style="chromium_boringssl",
    )


def mirror_client(
    mirror: TlsMirror, server_url: str, dial_port: int, **options: Any
) -> tuple[BlockingClient, str]:
    """A client sending the mirror to `HOST` at the local server's port, which
    it dials at `dial_port` on the loopback, and the URL to request."""
    port = urlsplit(server_url).port
    client = BlockingClient(
        tls_profile=mirror.profile,
        connect_to={f"{HOST}:{port}": f"127.0.0.1:{dial_port}"},
        **options,
    )
    return client, f"https://{HOST}:{port}/get"


class TestTlsMirror:
    def test_sends_the_capture_again_but_for_its_key_shares(
        self, chrome_hello, chrome_mirror, server_url, server_ca
    ):
        relay = Relay(urlsplit(server_url).port)
        try:
            client, url = mirror_client(
                chrome_mirror, server_url, relay.port, ca_cert_pem=server_ca
            )
            assert client.get(url, timeout=10.0).status_code == 200
        finally:
            relay.close()
        [sent] = relay.sent
        proof = chrome_mirror.verify_outbound(sent)
        assert proof["verified_scope"] == "initial_records"
        changes = proof["report"]["allowed_changes"]
        assert proof["changed_offsets"]
        assert all(
            any(c["offset"] <= at < c["offset"] + c["length"] for c in changes)
            for at in proof["changed_offsets"]
        )
        # Put the captured public keys back: the rest is the capture, byte for
        # byte, its ClientRandom and the record header included.
        restored = bytearray(sent)
        for change in changes:
            start = 5 + change["offset"]  # past the one record header
            end = start + change["length"]
            restored[start:end] = chrome_hello[start:end]
        assert bytes(restored) == chrome_hello

    def test_reports_the_key_shares_a_handshake_replaces(self, chrome_hello):
        report = TlsMirror(chrome_hello, HOST, confirmed_ech_grease=True).report
        assert report["requested_scope"] == "client_hello"
        assert report["source_has_records"] is True
        # X25519MLKEM768 and X25519; the GREASE share is sent as captured.
        changes = report["allowed_changes"]
        assert sorted(change["length"] for change in changes) == [32, 1216]
        assert all(change["field"].startswith("key_share.") for change in changes)

    def test_verify_outbound_refuses_another_clienthello(self, chrome_mirror):
        with pytest.raises(ValueError, match="Outbound ClientHello differs"):
            chrome_mirror.verify_outbound(capture_client_hello("chrome_158"))

    def test_verify_outbound_wants_the_records_it_was_asked_to_keep(
        self, chrome_hello, chrome_mirror
    ):
        # The capture's own handshake matches; without its record header the
        # records cannot be checked, and the scope is not narrowed to fit.
        with pytest.raises(ValueError, match="records"):
            chrome_mirror.verify_outbound(chrome_hello[5:])

    @pytest.mark.parametrize(
        "prepare, error",
        [
            pytest.param(
                lambda hello: TlsMirror(hello, HOST), "ECH", id="ech-unconfirmed"
            ),
            pytest.param(
                lambda hello: TlsMirror(
                    hello, "example.com", confirmed_ech_grease=True
                ),
                "hostname differs",
                id="other-host",
            ),
            pytest.param(
                lambda hello: TlsMirror(
                    hello[5:], HOST, scope="initial_records", confirmed_ech_grease=True
                ),
                "record boundaries",
                id="records-from-bare-handshake",
            ),
            pytest.param(
                lambda hello: TlsMirror(hello, HOST, scope="records"),
                "Unknown mirror scope",
                id="unknown-scope",
            ),
        ],
    )
    def test_refuses_what_it_cannot_send_as_captured(
        self, chrome_hello, prepare: Callable[[bytes], TlsMirror], error: str
    ):
        with pytest.raises(ValueError, match=error):
            prepare(chrome_hello)

    def test_refuses_delegated_credentials(self):
        # The Firefox presets offer them; verifying one is not implemented.
        firefox = capture_client_hello("firefox_156")
        with pytest.raises(ValueError, match="delegated"):
            TlsMirror(firefox, HOST, confirmed_ech_grease=True)

    def test_a_client_refuses_trust_anchor_negotiation(self, chrome_mirror):
        with pytest.raises(ValueError, match="strict ClientHello mirror"):
            BlockingClient(
                tls_profile=chrome_mirror.profile, trust_anchor_advertisement="trusted"
            )

    @pytest.mark.parametrize(
        "change, error",
        [
            pytest.param({"host": "127.0.0.1"}, "hostname differs", id="other-host"),
            pytest.param({"http1_only": True}, "ALPN", id="http1-only"),
            pytest.param(
                {"randomize": lkrequest.Randomize.extension_order()},
                "randomization",
                id="randomize",
            ),
            pytest.param(
                {"session_resumption": lkrequest.SessionResumptionConfig.chrome()},
                "resumption",
                id="resumption",
            ),
        ],
    )
    def test_a_request_that_would_change_the_clienthello_fails(
        self, chrome_mirror, server_url, change: dict[str, Any], error: str
    ):
        options = dict(change)
        host = options.pop("host", None)
        http1_only = options.pop("http1_only", False)
        client, url = mirror_client(
            chrome_mirror,
            server_url,
            urlsplit(server_url).port,
            verify=False,
            **options,
        )
        if host is not None:
            url = url.replace(HOST, host)
        with pytest.raises(lkrequest.TlsError, match=error):
            client.session(http1_only=http1_only).get(url, timeout=10.0)

    def test_json_refuses_a_mirror_template(self, chrome_mirror, tmp_path):
        text = chrome_mirror.profile.to_json()
        assert "client_hello_mirror" in json.loads(text)
        with pytest.raises(ValueError, match="TlsMirror"):
            TlsProfile.from_json(text)
        path = tmp_path / "mirror.json"
        path.write_text(text)
        with pytest.raises(ValueError, match="TlsMirror"):
            TlsProfile.from_json_file(str(path))

    @pytest.mark.skipif(
        not hasattr(lkrequest, "QuicProfile"),
        reason="built without the quic-h3 feature (maturin develop --features quic-h3)",
    )
    def test_fails_http3_as_the_quic_fingerprint(self, chrome_mirror, h3_server_url):
        client = BlockingClient(
            quic_profile="chrome_158",
            quic_fingerprint=chrome_mirror.profile,
            verify=False,
        )
        with pytest.raises(lkrequest.RequestError, match="TCP ClientHello captures"):
            client.session(http3_only=True).get(f"{h3_server_url}/get", timeout=10.0)


Segment = tuple[tuple[bytes, int, bytes, int], int, bytes]


def segments_of(
    stream: bytes,
    cuts: list[int],
    start: int = 1000,
    direction: tuple[bytes, int, bytes, int] = CLIENT,
) -> list[Segment]:
    """Cut a TCP byte stream into segments at the given offsets, numbering
    them from sequence number `start`."""
    bounds = [0, *cuts, len(stream)]
    return [
        (direction, (start + begin) & 0xFFFFFFFF, stream[begin:end])
        for begin, end in zip(bounds, bounds[1:])
    ]


def ethernet_frame(
    direction: tuple[bytes, int, bytes, int], seq: int, payload: bytes
) -> bytes:
    """An Ethernet frame carrying a TCP segment over IPv4, checksums left zero."""
    source, source_port, destination, destination_port = direction
    tcp = struct.pack(
        "!HHIIBBHHH", source_port, destination_port, seq, 0, 5 << 4, 0x18, 65535, 0, 0
    )
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(tcp) + len(payload),
        0,
        0,
        64,
        6,
        0,
        source,
        destination,
    )
    macs = bytes.fromhex("020000000002020000000001")
    return macs + b"\x08\x00" + ip + tcp + payload


def write_pcap(path: Any, segments: list[Segment]) -> None:
    """Write TCP segments as the Ethernet frames of a classic pcap file."""
    with open(path, "wb") as pcap:
        pcap.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for number, (direction, seq, payload) in enumerate(segments):
            frame = ethernet_frame(direction, seq, payload)
            pcap.write(struct.pack("<IIII", number, 0, len(frame), len(frame)))
            pcap.write(frame)


class TestPcapReassembly:
    def test_joins_a_clienthello_split_across_segments(self, chrome_hello):
        # Chrome's ClientHello is larger than a 1,460-byte segment, so on the
        # wire it arrives in two.
        segments = segments_of(chrome_hello, [1460])
        assert _client_hellos_from_segments(segments) == [chrome_hello]

    def test_puts_reordered_segments_in_sequence(self, chrome_hello):
        first, second, third = segments_of(chrome_hello, [600, 1200])
        found = _client_hellos_from_segments([first, third, second])
        assert found == [chrome_hello]

    def test_drops_retransmitted_bytes(self, chrome_hello):
        first, second = segments_of(chrome_hello, [1000])
        # A retransmission that repeats the end of the first segment and
        # carries the rest.
        overlap = (CLIENT, first[1] + 900, chrome_hello[900:])
        found = _client_hellos_from_segments([first, first, overlap, second])
        assert found == [chrome_hello]

    def test_counts_a_retransmitted_clienthello_once(self, chrome_hello):
        [whole] = segments_of(chrome_hello, [])
        assert _client_hellos_from_segments([whole, whole]) == [chrome_hello]

    def test_keeps_connections_apart(self, chrome_hello):
        split = split_in_two(chrome_hello)
        a1, a2 = segments_of(chrome_hello, [700])
        b1, b2 = segments_of(split, [700], start=5000, direction=OTHER_CLIENT)
        found = _client_hellos_from_segments([a1, b1, a2, b2])
        assert found == [chrome_hello, split]

    def test_follows_the_sequence_number_through_zero(self, chrome_hello):
        segments = segments_of(chrome_hello, [1460], start=0xFFFFFFFF - 700)
        assert segments[1][1] < segments[0][1]
        assert _client_hellos_from_segments(segments) == [chrome_hello]

    def test_leaves_out_what_follows_the_clienthello(self, chrome_hello):
        stream = chrome_hello + CHANGE_CIPHER_SPEC + EARLY_DATA
        segments = segments_of(stream, [1460])
        assert _client_hellos_from_segments(segments) == [chrome_hello]

    def test_misses_a_clienthello_a_segment_of_which_is_lost(self, chrome_hello):
        first, _, third = segments_of(chrome_hello, [600, 1200])
        assert _client_hellos_from_segments([first, third]) == []

    def test_profiles_from_pcap_reads_a_split_clienthello(self, chrome_hello, tmp_path):
        pytest.importorskip("dpkt")
        path = tmp_path / "chrome.pcap"
        write_pcap(path, segments_of(chrome_hello, [1460]))
        [(tls, h2)] = profiles_from_pcap(str(path), name="from pcap")
        assert tls.name == "from pcap"
        assert tls.cipher_suites == TlsProfile.chrome_158().cipher_suites
        assert h2 is None
