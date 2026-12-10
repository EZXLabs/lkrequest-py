"""Type stubs for the lkrequest native extension module."""

import json
import os
from typing import (
    Any,
    AsyncIterable,
    AsyncIterator,
    Callable,
    Iterable,
    Iterator,
    Optional,
    Protocol,
)

class _SupportsRead(Protocol):
    """A binary file-like object, as accepted by ``body_stream``."""

    def read(self, size: int = ..., /) -> bytes: ...

class _DnsResolver(Protocol):
    """An object ``dns=`` takes; it may also have ``lookup_https(host)``."""

    def resolve(self, host: str, port: int, /) -> list[str]: ...

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class RequestError(Exception):
    """Base class for all lkrequest errors.

    A raised error also says what the Rust library knows about the failure; an
    error built by hand, or one an attribute does not apply to, has its
    default (``None``, or ``False`` for the two flags):

    - ``phase``: where the connection failed — ``"dns_resolution"``,
      ``"tcp_connect"``, ``"proxy_tunnel"``, ``"tls_handshake"``,
      ``"h2_negotiation"``, ``"h2c_upgrade"``, ``"quic_handshake"``,
      ``"h3_negotiation"``, ``"quic_fallback"`` or ``"http_request"``.
    - ``retryable``: whether trying again could succeed — a timeout, a network,
      proxy or TLS failure, a 5xx status — as opposed to a 4xx, a malformed
      URL or a body over its limit.
    - ``safe_to_replay``: whether the server cannot have processed the request,
      because it failed before being sent or the server refused its stream, so
      that sending it again cannot repeat a side effect, even for a POST.
    - ``status_code``: the status of an ``HttpStatusError``.
    - ``proxy_error_kind``: for a ``ProxyError``, ``"tcp_connect_failed"``,
      ``"authentication_required"``, ``"authentication_failed"``,
      ``"tunnel_refused"``, ``"socks5_error"``, ``"protocol_error"`` or
      ``"io_error"``.
    - ``tls_alert``: for a ``TlsError`` that ended in a TLS alert, its name,
      such as ``"handshake_failure"``; the message says whether the server
      sent it or the client did. An alert after the handshake, such as
      ``"certificate_required"`` from a server that wants a client
      certificate, comes with ``phase`` ``"http_request"``.
    - ``diagnostics``: for a request that failed, its timings and transport so
      far, in the form of ``Response.diagnostics``; for ``error_for_status()``,
      the response's own. ``None`` for a streamed request, a WebSocket and
      ``preconnect()``.
    - ``attempt_summary``: what a request that failed did, in the form of
      ``Response.attempt_summary``, a streamed one's up to the moment its
      response would have been handed over; for ``error_for_status()``, the
      response's own. ``None`` for an error reading a streamed body, a
      WebSocket and ``preconnect()``.
    """

    phase: Optional[str]
    retryable: bool
    safe_to_replay: bool
    status_code: Optional[int]
    proxy_error_kind: Optional[str]
    tls_alert: Optional[str]
    diagnostics: Optional[dict[str, Any]]
    attempt_summary: Optional[dict[str, Any]]

class TlsError(RequestError):
    """Raised when the TLS handshake fails, or a server ends the connection
    with a TLS alert after it."""

class ProxyError(RequestError):
    """Raised when connecting through a proxy fails."""

class HttpStatusError(RequestError):
    """Raised by ``Response.error_for_status()`` for 4xx/5xx responses."""

class ConnectionError(RequestError):  # noqa: A001
    """Raised when the underlying connection fails."""

class TimeoutError(RequestError):  # noqa: A001
    """Raised when a request exceeds its configured timeout."""

class TooManyRedirectsError(RequestError):
    """Raised when a request exceeds the maximum number of redirects."""

class ResourceLimitError(RequestError):
    """Raised when a configured resource limit (e.g. body size) is exceeded."""

class JsonDecodeError(json.JSONDecodeError, RequestError):
    """Raised by ``Response.json()`` when the body is not valid JSON.

    Subclasses both ``RequestError`` and ``json.JSONDecodeError``, so either
    ``except`` catches it, and it carries the stdlib exception's ``msg``,
    ``doc``, ``pos``, ``lineno`` and ``colno``.
    """

# ---------------------------------------------------------------------------
# Configuration types
# ---------------------------------------------------------------------------

class HttpVersion:
    """HTTP protocol version constants reported by ``Response.version``."""

    HTTP10: int
    HTTP11: int
    H2: int
    Unknown: int
    H3: int

class SessionResumptionConfig:
    """Controls TLS session resumption: TLS 1.3 PSK and TLS 1.2 session tickets."""

    def __init__(
        self,
        *,
        tls13_psk: bool = True,
        tls12_session_ticket: bool = True,
        store_tickets: bool = True,
        max_tickets_per_host: Optional[int] = None,
    ) -> None: ...
    @staticmethod
    def disabled() -> SessionResumptionConfig:
        """Disable all session resumption."""
    @staticmethod
    def chrome() -> SessionResumptionConfig:
        """Resumption settings matching Chrome's behavior."""
    @staticmethod
    def firefox() -> SessionResumptionConfig:
        """Resumption settings matching Firefox's behavior."""
    @property
    def tls13_psk(self) -> bool: ...
    @property
    def tls12_session_ticket(self) -> bool: ...
    @property
    def store_tickets(self) -> bool: ...
    @property
    def max_tickets_per_host(self) -> Optional[int]: ...

class H2DataFramePolicy:
    """How outbound HTTP/2 DATA payloads are capped; pass to ``Client(h2_data_frame_policy=...)``."""

    BROWSER_DEFAULT: H2DataFramePolicy
    PEER_MAX_FRAME_SIZE: H2DataFramePolicy
    @staticmethod
    def fixed_payload(max_payload: int) -> H2DataFramePolicy:
        """Cap each DATA payload to ``max_payload`` bytes; raises ValueError if not positive."""

    @staticmethod
    def socket_write_aligned(max_write_size: int) -> H2DataFramePolicy:
        """Reserve the 9-byte frame header inside ``max_write_size``; raises ValueError if <= 9."""

class AttemptLimits:
    """Caps on what one request may do, for ``Client(attempt_limits=...)``,
    ``Client.session(attempt_limits=...)`` and each request's
    ``attempt_limits=``.

    ``extra_http_attempts`` caps the HTTP submissions a request makes beyond
    its first and its redirects: retries and recoveries. ``connect_attempts``
    caps the TCP and QUIC connections it starts; reusing a pooled connection,
    or waiting for one being set up, starts none. ``None`` sets no cap at that
    scope. A session or request inherits the cap above it and may only lower
    it: one above raises ``ValueError``, from ``session()`` for a session and
    before anything is sent for a request. Caps do not turn retries on, and
    do not replace a timeout. Concurrent requests count separately.

    What a request did is in ``Response.attempt_summary``,
    ``StreamingResponse.attempt_summary`` and the ``attempt_summary`` of the
    exception it failed with, a dict of ``started``, ``http_submissions``
    (every submission, redirects included), ``extra_http_submissions``,
    ``redirects``, ``recoveries``, ``connect_initiations`` (failed ones and
    race losers included), ``probe_suppressed_by_connect_limit``,
    ``outcome`` (``"pending"``, ``"active"``, ``"succeeded"``, ``"failed"``
    or ``"cancelled"``; a response of any status succeeded), ``final``,
    ``denial_reason`` (``None``, or why a recovery the request could have
    made was refused, such as ``"extra_http_limit"`` or ``"connect_limit"``)
    and ``effective_limits``, the limits in effect in the form of
    ``Client.effective_attempt_limits``.
    """

    def __init__(
        self,
        *,
        extra_http_attempts: Optional[int] = None,
        connect_attempts: Optional[int] = None,
    ) -> None: ...
    @property
    def extra_http_attempts(self) -> Optional[int]: ...
    @property
    def connect_attempts(self) -> Optional[int]: ...

class TlsSessionResumptionPolicy:
    """Whether TLS sessions are cached and resumed: TLS 1.2 sessions by ticket
    or session ID, TLS 1.3 and QUIC ones by ticket (offered as a PSK).

    Distinct from ``SessionResumptionConfig``, which is a TLS-profile setting that
    decides which resumption modes the ClientHello *advertises* (fingerprint shape).
    """

    BROWSER_DEFAULT: TlsSessionResumptionPolicy
    DISABLED: TlsSessionResumptionPolicy
    @staticmethod
    def enabled(max_tickets_per_server: int) -> TlsSessionResumptionPolicy:
        """Enable resumption with an explicit ticket capacity; raises ValueError if not positive."""

class TlsSessionCachePartitionPolicy:
    """Browser-style partitioning of the TLS/QUIC session-ticket cache.

    Browser presets already carry the matching policy (Chromium for Chrome,
    Firefox for Firefox, Unpartitioned for Safari); set it explicitly only when
    building a client by hand.
    """

    UNPARTITIONED: TlsSessionCachePartitionPolicy
    TOP_LEVEL_SITE: TlsSessionCachePartitionPolicy
    TOP_LEVEL_AND_FRAME_SITE: TlsSessionCachePartitionPolicy
    CHROMIUM: TlsSessionCachePartitionPolicy
    FIREFOX: TlsSessionCachePartitionPolicy

class NetworkPartitionContext:
    """Browsing context used to derive a session-cache partition key.

    Both sites must be canonical schemeful sites (``https://example.com``), not
    arbitrary document URLs.
    """

    def __init__(self, top_level_site: str, frame_site: str) -> None: ...
    def nonce(self, nonce: str) -> NetworkPartitionContext:
        """Return a copy with a transient partition nonce attached."""

    def browser_context(self, context: str) -> NetworkPartitionContext:
        """Return a copy with an opaque browser context (e.g. Firefox OriginAttributes) attached."""

class AcceptEncoding:
    """Content encodings to advertise; combine with ``|`` (e.g. ``AcceptEncoding.GZIP | AcceptEncoding.BR``)."""

    GZIP: AcceptEncoding
    BR: AcceptEncoding
    DEFLATE: AcceptEncoding
    ZSTD: AcceptEncoding
    ALL: AcceptEncoding
    def __or__(self, other: AcceptEncoding) -> AcceptEncoding: ...

class PoolStats:
    """Connection pool statistics returned by ``Session.pool_stats()``."""

    h2_connections: int
    h1_connections: int
    total: int
    max_total: int
    at_capacity: bool

class SessionPoolStats:
    """Session pool statistics returned by ``SessionPool.stats()``."""

    idle_sessions: int
    max_sessions: int

# ---------------------------------------------------------------------------
# Multipart
# ---------------------------------------------------------------------------

class Multipart:
    """Builder for ``multipart/form-data`` request bodies (text and file parts).

    A form can be sent any number of times: each request encodes its fields
    afresh, with a boundary of its own, and a field added after a request goes
    out with the next one.
    """

    def __init__(self) -> None: ...
    def text(self, name: str, value: str) -> None:
        """Add a text field."""
    def file(self, name: str, filename: str, content_type: str, data: bytes) -> None:
        """Add a file part with the given filename, content type, and bytes."""
    def part(self, part: Part) -> None:
        """Add a ``Part`` as it is now, for what ``text()`` and ``file()`` cannot
        say, such as binary data without a filename. The same ``Part`` can be
        added to any number of forms."""

class Part:
    """A single multipart part with fine-grained filename/content-type control; add it with ``Multipart.part()``."""

    def __init__(self, name: str, body: bytes) -> None: ...
    def filename(self, filename: str) -> None:
        """Set the part's filename."""
    def content_type(self, ct: str) -> None:
        """Set the part's content type."""

# ---------------------------------------------------------------------------
# Retry
# ---------------------------------------------------------------------------

class ExponentialBackoff:
    """Retry policy with exponentially growing delay and optional jitter."""

    def __init__(
        self,
        max_retries: int = 3,
        base_delay: float = 1.0,
        max_delay: float = 30.0,
        jitter: bool = True,
    ) -> None: ...

class FixedInterval:
    """Retry policy that waits a fixed interval between attempts."""

    def __init__(self, max_retries: int = 3, interval: float = 1.0) -> None: ...

# ---------------------------------------------------------------------------
# Request priority (RFC 9218)
# ---------------------------------------------------------------------------

class RequestPriority:
    """RFC 9218 request priority (urgency 0-7, incremental flag); pass via ``priority=``."""

    def __init__(self, urgency: int, incremental: bool = False) -> None: ...
    @staticmethod
    def navigation() -> RequestPriority:
        """Priority preset for top-level navigation requests."""
    @staticmethod
    def fetch() -> RequestPriority:
        """Priority preset for fetch/XHR requests."""
    @staticmethod
    def image() -> RequestPriority:
        """Priority preset for image resources."""
    @staticmethod
    def background() -> RequestPriority:
        """Priority preset for low-urgency background requests."""
    @property
    def urgency(self) -> int: ...
    @property
    def incremental(self) -> bool: ...
    def to_header_value(self) -> str:
        """Render this priority as a ``Priority`` header value."""

# ---------------------------------------------------------------------------
# Protocol policy
# ---------------------------------------------------------------------------

class HttpIntent:
    """Intent constants steering H2/H3 selection, acquisition, and fallback."""

    H2Only: HttpIntent
    H3Only: HttpIntent
    AcquireH3WhenViable: HttpIntent
    ReuseExistingProtocol: HttpIntent

class ProtocolPolicy:
    """Policy controlling HTTP/2 vs HTTP/3 selection, acquisition, and fallback.

    Four axes: the ``intent``, how a new connection is acquired, whether to
    upgrade to HTTP/3, and whether to fall back from it. Start from a preset
    and change one axis at a time with the ``with_*`` methods, each of which
    returns a copy. A combination whose axes contradict one another (an
    H3-only intent that falls back to TCP, a race of neither TCP nor QUIC)
    raises ``ValueError`` from ``validate()``, and from the session or client
    it is given to.
    """

    @staticmethod
    def chrome_standard() -> ProtocolPolicy:
        """Chrome-like default H2/H3 policy."""
    @staticmethod
    def chrome_conservative() -> ProtocolPolicy:
        """More cautious Chrome-like policy."""
    @staticmethod
    def crawler_throughput() -> ProtocolPolicy:
        """Throughput-oriented policy for crawlers."""
    @staticmethod
    def h3_strict() -> ProtocolPolicy:
        """Policy requiring HTTP/3."""
    def with_intent(self, intent: HttpIntent) -> ProtocolPolicy:
        """Return a copy of this policy with the given protocol intent."""
    def with_acquisition(
        self, acquisition: AcquisitionPolicy | RacePolicy
    ) -> ProtocolPolicy:
        """Return a copy acquiring connections as ``acquisition`` says; a ``RacePolicy`` races TCP against QUIC."""
    def with_upgrade(self, upgrade: UpgradePolicy) -> ProtocolPolicy:
        """Return a copy with the upgrade policy replaced."""
    def with_fallback(self, fallback: FallbackPolicy) -> ProtocolPolicy:
        """Return a copy with the fallback policy replaced."""
    def validate(self) -> None:
        """Raise ``ValueError`` if the axes contradict one another."""
    @property
    def intent(self) -> HttpIntent: ...
    @property
    def acquisition(self) -> AcquisitionPolicy | RacePolicy:
        """An ``AcquisitionPolicy``, or the ``RacePolicy`` of a TCP/QUIC race."""
    @property
    def upgrade(self) -> UpgradePolicy: ...
    @property
    def fallback(self) -> FallbackPolicy: ...

class AcquisitionPolicy:
    """How a request acquires a transport when no pooled connection is selected.

    ``ReuseExistingFirst`` reuses a healthy connection first and opens no new
    HTTP/3 path just to upgrade; ``EstablishBestAvailable`` establishes the
    best protocol currently known. The third way, racing TCP against QUIC, is
    a ``RacePolicy``.
    """

    ReuseExistingFirst: AcquisitionPolicy
    EstablishBestAvailable: AcquisitionPolicy

class RacePolicy:
    """The timing of a TCP-versus-QUIC race, for ``ProtocolPolicy.with_acquisition()``.

    Every value left out keeps that of ``RacePolicy.chrome_like()``: both
    attempts enabled, QUIC at once, TCP 0.3 s later, and only for an origin
    that has advertised HTTP/3. Delays are in seconds; one that is negative or
    not finite raises ``ValueError``.
    """

    def __init__(
        self,
        *,
        enable_tcp: Optional[bool] = None,
        enable_quic: Optional[bool] = None,
        tcp_delay: Optional[float] = None,
        quic_delay: Optional[float] = None,
        only_when_h3_advertised: Optional[bool] = None,
    ) -> None: ...
    @staticmethod
    def chrome_like() -> RacePolicy:
        """Chrome's race timing."""
    @property
    def enable_tcp(self) -> bool: ...
    @property
    def enable_quic(self) -> bool: ...
    @property
    def tcp_delay(self) -> float: ...
    @property
    def quic_delay(self) -> float: ...
    @property
    def only_when_h3_advertised(self) -> bool: ...

class UpgradePolicy:
    """How a session upgrades from TCP-based HTTP to HTTP/3 once an origin may support it.

    ``Off`` never upgrades; ``ProbeOnly`` probes for HTTP/3 in the background
    but keeps requests on TCP; ``ProbeAndMigrate`` moves new requests over
    once HTTP/3 has proved healthy; ``ForceForNewRequests`` puts new requests
    on HTTP/3 as soon as the origin is known to support it.
    """

    Off: UpgradePolicy
    ProbeOnly: UpgradePolicy
    ProbeAndMigrate: UpgradePolicy
    ForceForNewRequests: UpgradePolicy

class FallbackPolicy:
    """Whether a failure over QUIC/HTTP3 may fall back to TCP-based HTTP.

    ``AllowFallbackOnNetworkErrors`` falls back on network failures only, not
    on protocol errors; ``NoFallback`` raises the failure.
    """

    AllowFallback: FallbackPolicy
    AllowFallbackOnNetworkErrors: FallbackPolicy
    NoFallback: FallbackPolicy

class PreferredHttpVersion:
    """Per-request HTTP version preference passed via ``preferred_http_version=``."""

    Auto: PreferredHttpVersion
    Http1Only: PreferredHttpVersion
    Http2Only: PreferredHttpVersion
    Http3Only: PreferredHttpVersion
    Http3WithFallback: PreferredHttpVersion

class Idempotency:
    """Per-request idempotency declaration affecting 0-RTT replay safety and retries."""

    Default: Idempotency
    Idempotent: Idempotency
    NotIdempotent: Idempotency

class BrokenQuicPolicy:
    """How long a session keeps an origin whose QUIC/HTTP3 connection failed on TCP.

    ``Strict``, the default, keeps it there 5 minutes after the first failure,
    up to an hour after repeated ones. ``Resilient`` keeps it 1 second, up to 10,
    for a transparent proxy or a UDP relay whose failures pass quickly.
    ``Disabled`` never keeps it there, so every request tries HTTP/3 again. For
    other cooldowns, pass a ``BrokenQuicConfig`` instead.
    """

    Strict: BrokenQuicPolicy
    Resilient: BrokenQuicPolicy
    Disabled: BrokenQuicPolicy

class BrokenQuicConfig:
    """Cooldowns for origins whose QUIC/HTTP3 connection failed, for when none of
    the ``BrokenQuicPolicy`` presets fits; pass it as ``broken_quic_policy=``.

    Durations are in seconds, and each value left out keeps that of
    ``BrokenQuicPolicy.Strict``. To never keep an origin on TCP, use
    ``BrokenQuicPolicy.Disabled``.

    ``initial_cooldown`` (300) is how long an origin stays on TCP after its
    first failure. The cooldown grows evenly with each failure in a row, up to
    ``max_cooldown`` (3600) at ``failure_escalation_threshold`` (4) failures.
    ``route_cooldown`` (1800) is how long a whole proxy route that cannot carry
    QUIC, such as a SOCKS5 proxy that refuses UDP, stays on TCP.
    ``max_entries`` (1024) and ``max_route_entries`` (256) cap how many origins
    and routes are remembered; past the cap, the one that failed longest ago is
    forgotten.

    Raises ``ValueError`` for a duration that is negative, NaN or infinite, for
    an ``initial_cooldown`` above ``max_cooldown`` and for a count of zero.
    """

    def __init__(
        self,
        *,
        initial_cooldown: Optional[float] = None,
        max_cooldown: Optional[float] = None,
        failure_escalation_threshold: Optional[int] = None,
        route_cooldown: Optional[float] = None,
        max_entries: Optional[int] = None,
        max_route_entries: Optional[int] = None,
    ) -> None: ...
    @property
    def initial_cooldown(self) -> float: ...
    @property
    def max_cooldown(self) -> float: ...
    @property
    def failure_escalation_threshold(self) -> int: ...
    @property
    def route_cooldown(self) -> float: ...
    @property
    def max_entries(self) -> int: ...
    @property
    def max_route_entries(self) -> int: ...

class H3RetryMode:
    """Whether a session replays a request after selected HTTP/3 protocol errors.

    Pass via ``Client.session(h3_retry_mode=...)``. Independent of the session's
    retry policy and of QUIC 0-RTT. Without the ``quic-h3`` build feature only
    ``Safe`` is accepted.

    ``Safe`` is the default: no replay beyond the usual safety checks.
    ``Chrome155ProtocolErrors`` retries selected HTTP/3 protocol errors up to twice
    per redirect hop, before response headers arrive, as Chrome 155 does. That
    replays a finite buffered request, **including a POST the server may already
    have processed**. Streaming uploads are not retried, and a request sent with
    ``Idempotency.NotIdempotent`` opts out. It adds no status-code retries and
    does not touch 0-RTT eligibility. A request that is not HTTP/3-only also
    needs a protocol policy that allows falling back to TCP.
    """

    Safe: H3RetryMode
    Chrome155ProtocolErrors: H3RetryMode

class Hsts:
    """HTTP→HTTPS scheme-upgrade (HSTS) policy for a session, passed via
    ``Client.session(hsts=...)``.

    A fresh session is a stateless first visit, so omitting ``hsts`` performs no
    upgrades (equivalent to :meth:`none`). Plug a policy in to mirror Chrome's
    preloaded gTLDs, replay a session that already learned HSTS, or enforce your
    own rules. A host listed in a static policy or seeded into a dynamic one
    covers its subdomains too; a host a dynamic policy learns covers them only
    when its header carried ``includeSubDomains``.

    An ``Hsts`` object holds one policy, shared by every session it is given
    to: what a dynamic one learns in one session applies in all of them, as in
    one browser profile. Give each session an object of its own to keep what
    they learn apart.
    """

    @staticmethod
    def none() -> Hsts:
        """Never upgrade ``http://`` to ``https://`` (the default)."""
    @staticmethod
    def static_(hosts: list[str], preloaded_tlds: bool = False) -> Hsts:
        """Upgrade a fixed set of hosts. Set ``preloaded_tlds=True`` to also
        upgrade every host under a gTLD Chrome preloads in full (``.dev``,
        ``.app``, …)."""
    @staticmethod
    def dynamic(seed: list[str] | None = None) -> Hsts:
        """Learn HSTS hosts from ``Strict-Transport-Security`` response headers,
        for every session given this object, optionally pre-seeded with known
        HSTS hosts.

        A learned host is upgraded until its ``max-age`` runs out, and its
        subdomains only if the header carried ``includeSubDomains``;
        ``max-age=0`` forgets it. A header with a malformed or repeated
        directive is ignored. Seeded hosts cover their subdomains and do not
        expire until a valid header replaces or removes them."""
    @staticmethod
    def custom(
        should_upgrade: Callable[[str], bool],
        record_sts: Optional[Callable[[str, str], None]] = None,
    ) -> Hsts:
        """A policy written in Python.

        ``should_upgrade(host)`` says whether an ``http://`` URL to ``host``, a
        redirect's included, is upgraded; its answer is taken for its truth.
        ``record_sts(host, header)``, if given, is told the value of each
        ``Strict-Transport-Security`` header received over HTTPS from a host
        that is not an IP address. Both are called on the thread running the
        request, which waits for them, and must be plain functions; an
        ``async def`` raises ``TypeError``. One that raises is logged as a
        warning, and the URL is not upgraded.
        """
    def should_upgrade(self, host: str) -> bool:
        """Whether a request to ``host`` would be upgraded now, as a session
        would ask the policy: for a dynamic one, after what it has learned."""

# ---------------------------------------------------------------------------
# Fingerprint randomization
# ---------------------------------------------------------------------------

class Randomize:
    """Fingerprint randomization policy passed via ``Client(randomize=...)``.

    Tiers 0/1 (``off`` / ``extension_order``) are always available. The
    synthetic tiers 3a/3b (``recombine`` / ``full``, with the ``Layers`` mask)
    require building the extension with the ``synthetic-fp`` feature and produce
    fingerprints that match no real browser (negative-model targets only).
    """

    @staticmethod
    def off() -> Randomize:
        """Tier 0 — no added randomization (the default)."""
    @staticmethod
    def extension_order() -> Randomize:
        """Tier 1 — force per-connection TLS extension-order permutation (drifts JA3, stays a real browser)."""
    @staticmethod
    def recombine() -> Randomize:
        """Tier 3a — a synthetic identity per session across all layers (requires the ``synthetic-fp`` feature)."""
    @staticmethod
    def recombine_layers(layers: Layers) -> Randomize:
        """Tier 3a restricted to a ``Layers`` subset (requires the ``synthetic-fp`` feature)."""
    @staticmethod
    def full() -> Randomize:
        """Tier 3b — like ``recombine`` but with out-of-corpus H2/QUIC values (requires the ``synthetic-fp`` feature)."""
    @staticmethod
    def full_layers(layers: Layers) -> Randomize:
        """Tier 3b restricted to a ``Layers`` subset (requires the ``synthetic-fp`` feature)."""
    def negotiability(self, floor: NegotiabilityFloor) -> Randomize:
        """Set the sig-alg negotiability floor for this synthetic policy; returns a new policy (requires the ``synthetic-fp`` feature)."""

class Layers:
    """Layer mask for synthetic ``Randomize`` policies; compose with ``|`` (only available with the ``synthetic-fp`` feature)."""

    TLS: Layers
    H2: Layers
    QUIC: Layers
    @staticmethod
    def all() -> Layers:
        """All fingerprint layers (the safe "no layer left constant" default)."""
    def __or__(self, other: Layers) -> Layers: ...

class NegotiabilityFloor:
    """Sig-alg negotiability floor for synthetic ``Randomize`` policies (only available with the ``synthetic-fp`` feature)."""

    UNIVERSAL: NegotiabilityFloor
    PRESET_FAMILY: NegotiabilityFloor
    @staticmethod
    def custom(sig_algs: list[int]) -> NegotiabilityFloor:
        """Guarantee a caller-supplied set of sig-alg code points (advanced; caller owns negotiability)."""

# ---------------------------------------------------------------------------
# QUIC / HTTP3 (only available when built with the `quic-h3` feature)
# ---------------------------------------------------------------------------

class QuicProfile:
    """QUIC/HTTP3 transport fingerprint (only available with the ``quic-h3`` feature)."""

    @staticmethod
    def chrome() -> QuicProfile:
        """Chrome QUIC fingerprint preset."""
    @staticmethod
    def chrome_146() -> QuicProfile:
        """Chrome 146 QUIC fingerprint preset."""
    @staticmethod
    def chrome_150() -> QuicProfile:
        """Chrome 150 QUIC fingerprint preset."""
    @staticmethod
    def chrome_151() -> QuicProfile:
        """Chrome 151 QUIC fingerprint preset (no ML-DSA signature algorithms)."""
    @staticmethod
    def chrome_152() -> QuicProfile:
        """Chrome 152 QUIC fingerprint preset (drops the obsolete ``google_initial_rtt`` transport parameter)."""
    @staticmethod
    def chrome_153() -> QuicProfile:
        """Chrome 153 QUIC fingerprint preset.

        Like the other captured Chromium profiles it follows Chromium's own
        GREASE generation rules, so the reserved H3 SETTINGS, the reserved
        transport parameters and the Initial packet layout are re-randomized per
        connection rather than fixed.
        """
    @staticmethod
    def chrome_154() -> QuicProfile:
        """Chrome 154 QUIC fingerprint preset, identical to Chrome 153.

        The public capture verified QUIC through the Initial flight; the H3
        SETTINGS and request priority carry over from Chrome 153's completed
        navigation, since that capture path never received a QUIC response.
        """
    @staticmethod
    def chrome_155() -> QuicProfile:
        """Chrome 155 QUIC fingerprint preset, identical to Chrome 154.

        Unlike the Chrome 154 capture, this one completed an HTTP/3 navigation,
        so the H3 SETTINGS it carries over were observed directly rather than
        inherited.
        """
    @staticmethod
    def chrome_156() -> QuicProfile:
        """Chrome 156 QUIC fingerprint preset, identical to Chrome 155.

        The capture confirmed its transport values, H3 SETTINGS and priority
        updates; timing, loss and resumption behaviour carry over from Chrome 155
        without being observed again.
        """
    @staticmethod
    def chrome_157() -> QuicProfile:
        """Chrome 157 QUIC fingerprint preset, identical to Chrome 156.

        The capture confirmed its transport values, H3 SETTINGS and
        navigation/favicon priority; timing, loss and resumption behaviour carry
        over from Chrome 156 without being observed again.
        """
    @staticmethod
    def chrome_158() -> QuicProfile:
        """Chrome 158 QUIC fingerprint preset, identical to Chrome 157.

        The capture confirmed its transport values, H3 SETTINGS and
        navigation/favicon priority; timing, loss and resumption behaviour carry
        over from Chrome 157 without being observed again.
        """
    @staticmethod
    def chrome_159() -> QuicProfile:
        """Chrome 159 QUIC fingerprint preset, identical to Chrome 158.

        The capture confirmed its transport values, H3 SETTINGS and
        navigation/favicon priority; timing, loss and resumption behaviour carry
        over from Chrome 157 without being observed again.
        """
    @staticmethod
    def from_json(json_str: str) -> QuicProfile:
        """Build a QuicProfile from a JSON string."""
    def to_json(self) -> str:
        """Serialize this profile to a JSON string."""
    def validate(self) -> None:
        """Validate the profile, raising on inconsistent settings."""
    @property
    def connection_id_length(self) -> int: ...

# ---------------------------------------------------------------------------
# MASQUE (only available when built with the `masque` feature)
# ---------------------------------------------------------------------------

class MasqueConfig:
    """The hop to a MASQUE (RFC 9298 CONNECT-UDP) proxy: the outer HTTP/3 connection tunnels ride on.

    **Experimental** upstream and in this binding: this class, the
    ``masque=`` / ``tunnel_probe=`` parameters and the behaviour of
    ``masque://`` routes may change in any release without a deprecation
    period. Pass it as ``Client(masque=...)`` and, to probe MASQUE proxies in a
    pool, as ``HealthCheckConfig(masque=...)``.

    Trust is configured here separately from the client's ``verify`` /
    ``ca_cert*`` options, and neither inherits from the other. ``ca_cert`` is a
    PEM file path, ``ca_cert_pem`` PEM bytes and ``ca_cert_der`` one DER
    certificate; a bundle that is malformed or holds no certificate, and DER
    bytes that are not a usable certificate, raise ``ValueError``. Given more
    than one, the proxy may present a certificate from any of them.
    ``verify=False`` skips outer
    certificate verification entirely and is for development only: anything
    answering on the proxy's address then sees every tunnel's target.

    ``tunnel_idle_timeout`` (seconds; ``None`` never retires an idle tunnel)
    and ``max_idle_tunnels`` (``0`` removes the cap) bound how many tunnels the
    proxy is asked to keep open.

    The outer connection is not a browser fingerprint; the tunneled connection
    to the origin still is.
    """

    def __init__(
        self,
        *,
        server_name: Optional[str] = None,
        ca_cert: Optional[str] = None,
        ca_cert_pem: Optional[bytes] = None,
        ca_cert_der: Optional[bytes] = None,
        use_native_certs: bool = True,
        verify: bool = True,
        tunnel_idle_timeout: Optional[float] = 120.0,
        max_idle_tunnels: int = 256,
    ) -> None: ...
    @property
    def server_name(self) -> Optional[str]: ...
    @property
    def use_native_certs(self) -> bool: ...
    @property
    def verify(self) -> bool: ...
    @property
    def ca_cert_count(self) -> int:
        """Number of extra trust anchors loaded from ``ca_cert`` / ``ca_cert_pem`` / ``ca_cert_der``."""
    @property
    def tunnel_idle_timeout(self) -> Optional[float]: ...
    @property
    def max_idle_tunnels(self) -> int: ...

# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

class Middleware:
    """Request/response interceptor (onion model) that can observe or modify requests and responses."""

    def __init__(
        self,
        name: str,
        *,
        on_request: Optional[
            Callable[[dict[str, Any]], Optional[dict[str, Any]]]
        ] = None,
        on_response: Optional[
            Callable[[dict[str, Any]], Optional[dict[str, Any]]]
        ] = None,
    ) -> None: ...

# ---------------------------------------------------------------------------
# Proxy
# ---------------------------------------------------------------------------

class ProxyConfig:
    """Immutable single-proxy or ordered multi-hop proxy-chain configuration."""

    def __init__(self, url: str) -> None:
        """Parse a single HTTP CONNECT, SOCKS5, SOCKS5H or (with the ``masque`` feature) MASQUE proxy URL.

        A ``masque://`` proxy carries HTTP/3 only: HTTP/1.1 and HTTP/2 requests
        through it raise ``ProxyError``, and a failed tunnel never falls back to
        a direct connection, even with ``proxy_fallback_direct``. It cannot be
        a hop in a proxy chain.
        """
    @staticmethod
    def parse(url: str) -> ProxyConfig:
        """Parse a single proxy URL."""
    @staticmethod
    def parse_chain(urls: Iterable[str]) -> ProxyConfig:
        """Build an ordered proxy chain from client-facing hop to final hop."""
    def through(self, hops: Iterable[str | ProxyConfig]) -> ProxyConfig:
        """Return a new config with the supplied upstream hops prepended."""
    def with_user_pass(self, username: str, password: str) -> ProxyConfig:
        """Return a new config authenticating this hop with a username and password.

        Replaces any credential already set, including one from the URL.
        """
    def with_http_auth(self, scheme: str, credentials: str) -> ProxyConfig:
        """Return a new config authenticating this hop with a static HTTP credential.

        ``credentials`` is sent as-is after ``scheme`` (``Bearer``,
        ``Preshared``, ...), so it must already be encoded. Replaces any
        credential already set. Raises ``ValueError`` on a SOCKS5 proxy, which
        has no header to carry it in.
        """
    def with_custom_auth(
        self,
        identity: str,
        authorize: Callable[[], Optional[str]],
        on_challenge: Optional[Callable[[list[str]], Optional[str]]] = None,
    ) -> ProxyConfig:
        """Return a new config whose credential ``authorize()`` works out for each
        connection through this hop, such as a short-lived token.

        ``authorize`` takes no arguments and returns the header's value, such
        as ``"Bearer <token>"``, or ``None`` to send no credential. It is called
        on the thread setting the connection up, which waits for it, once for
        each CONNECT sent: for a connection's first, and again for the one more
        a proxy that answers 407 with a ``Proxy-Authenticate`` challenge is
        sent, where ``None`` gives up with ``ProxyError``. If it raises or
        returns something other than a string, the connection goes without a
        credential and a warning is logged, so the request fails with what the
        proxy answers.

        ``on_challenge``, if given, answers that 407 in place of ``authorize``:
        it is called with the proxy's ``Proxy-Authenticate`` values, each whole
        and in the order sent, realm and nonce included, and returns the header
        value for the CONNECT sent again, which is how a challenge-based scheme
        such as Digest works. ``None``, an exception or anything but a string
        declines the challenge, and the request fails with a ``ProxyError``
        whose ``proxy_error_kind`` is ``"authentication_required"``.

        Both must be plain functions; an ``async def`` raises ``TypeError``.

        ``identity`` is a stable string, not a secret, that tells this
        credential apart from others on the same proxy address. It becomes
        part of ``identity()``, which pools track failures by, so that one
        failing credential does not cool down another.

        Replaces any credential already set. Raises ``ValueError`` on a SOCKS5
        proxy, which has no header to carry it in.
        """
    def with_auth_header(self, header: str) -> ProxyConfig:
        """Return a new config that sends the credential in ``header``.

        ``"proxy-authorization"`` (the default) or ``"authorization"``, case
        insensitive; anything else raises ``ValueError``. Some MASQUE deployments read
        ``Authorization`` instead; RFC 9298 does not specify proxy
        authentication, so there is no single right answer.
        """
    def hop_count(self) -> int:
        """Return the total number of proxy hops."""
    @property
    def host(self) -> str:
        """Host of the proxy the client talks to last: the only one, or a chain's
        final hop, which connects to the target. An IPv6 address is in
        brackets, as in the URL."""
    @property
    def port(self) -> int:
        """Port of the proxy the client talks to last, the scheme's own when the
        URL gives none."""
    @property
    def forbids_direct_fallback(self) -> bool:
        """Whether a failed tunnel never falls back to a direct connection, even
        with ``proxy_fallback_direct``: true when a MASQUE hop is involved, as
        falling back would reveal the address it hides."""
    def identity(self) -> str:
        """Return the stable identity used for pooling and failure tracking."""
    def __str__(self) -> str: ...

class BadProxyConfig:
    """Configures how a ProxyPool detects and cools down failing proxies."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        window: float = 60.0,
        cooldown_duration: float = 300.0,
        max_cooldowns: int = 5,
    ) -> None: ...

class HealthCheckConfig:
    """Configures periodic proxy health checks against a target host/port."""

    def __init__(
        self,
        *,
        interval: float = 60.0,
        timeout: float = 5.0,
        target_host: str = "www.google.com",
        target_port: int = 443,
        tunnel_probe: bool = False,
        masque: Optional[MasqueConfig] = None,
    ) -> None:
        """A plain check only proves a TCP connect, which says nothing about a
        MASQUE proxy, so MASQUE proxies are skipped by default: neither credited
        nor blacklisted. ``tunnel_probe=True`` opens a real CONNECT-UDP tunnel to
        the target instead, verifying the proxy against ``masque``, which is
        then required (``ValueError`` otherwise). Both need the ``masque``
        feature.
        """

class ProxyPool:
    """Pool of proxies with rotation, bad-proxy cooldown, and optional health checks.

    ``proxies`` is a list of proxies, or a function called with no arguments
    for every proxy the pool hands out, returning a URL or a ``ProxyConfig``:
    the way to use a gateway that picks the exit by a session id in the
    username, with a new id each time. Every proxy from a function is a new
    one, so ``rotation``, ``bad_proxy_config`` and ``health_check`` do not
    apply to them: they are neither cooled down nor checked. The function must
    be a plain one (an ``async def`` raises ``TypeError``) and should be quick:
    the async pools call it on a worker thread of the runtime, which waits for
    it. ``proxy_buffer`` has that many proxies made ahead of time, on a thread
    of their own.

    ``max_proxies`` (default 100) caps how many leases can be out at once; a
    further ``acquire()`` waits until one is released.
    """

    def __init__(
        self,
        proxies: Iterable[str | ProxyConfig] | Callable[[], str | ProxyConfig],
        *,
        max_proxies: Optional[int] = None,
        rotation: Optional[str] = None,
        bad_proxy_config: Optional[BadProxyConfig] = None,
        health_check: Optional[HealthCheckConfig] = None,
        proxy_buffer: Optional[int] = None,
    ) -> None:
        """``proxy_buffer`` applies only when ``proxies`` is a function
        (``ValueError`` otherwise); 0 makes none ahead of time."""
    async def acquire(self) -> ProxyLease:
        """Lease the next available proxy according to the rotation policy.

        Pass ``lease.proxy`` to ``session(proxy=...)``, and release the lease
        when done with it: ``release()``, or a ``with`` / ``async with`` block.

        A pool that has proxies never answers with "no proxy" (which a caller
        would take for a direct connection): while every proxy is cooling down
        this waits for one to recover, so bound it with ``asyncio.wait_for`` if
        needed. Only a pool created with an empty list hands out a lease whose
        ``proxy`` is ``None``.

        When ``proxies`` is a function, this raises what the function raised
        when it called it: its own exception, ``ValueError`` for a URL that
        does not parse, or ``TypeError`` for anything but a URL or a
        ``ProxyConfig``. A failure while making proxies ahead of time is only
        logged, and the function is called again a second later.
        """
    async def acquire_fresh(self, lease: ProxyLease) -> ProxyLease:
        """Record a failure of ``lease``'s proxy, release ``lease`` and lease another proxy.

        Releasing first means a pool whose ``max_proxies`` are all taken does
        not wait on the share the old lease held.
        """
    def mark_bad(self, identity: str) -> None:
        """Mark the proxy whose ``ProxyConfig.identity()`` this is as failing, so it is cooled down."""
    @property
    def max_concurrent(self) -> int:
        """How many leases can be out at once (``max_proxies``)."""

class BlockingProxyPool:
    """Synchronous ``ProxyPool``, exported as ``lkrequest.blocking.ProxyPool``.

    It takes the same arguments, and hands out the same ``ProxyLease``: release
    it with ``release()`` or a ``with`` block.
    """

    def __init__(
        self,
        proxies: Iterable[str | ProxyConfig] | Callable[[], str | ProxyConfig],
        *,
        max_proxies: Optional[int] = None,
        rotation: Optional[str] = None,
        bad_proxy_config: Optional[BadProxyConfig] = None,
        health_check: Optional[HealthCheckConfig] = None,
        proxy_buffer: Optional[int] = None,
    ) -> None: ...
    def acquire(self) -> ProxyLease:
        """As ``ProxyPool.acquire()``, blocking until a proxy is leased."""
    def acquire_fresh(self, lease: ProxyLease) -> ProxyLease:
        """As ``ProxyPool.acquire_fresh()``, blocking until a proxy is leased."""
    def mark_bad(self, identity: str) -> None:
        """Mark the proxy whose ``ProxyConfig.identity()`` this is as failing, so it is cooled down."""
    @property
    def max_concurrent(self) -> int:
        """How many leases can be out at once (``max_proxies``)."""

class ProxyLease:
    """A proxy leased from a ``ProxyPool`` or ``BlockingProxyPool``, holding one of the pool's ``max_proxies`` shares.

    The share goes back to the pool on ``release()``, at the end of a ``with``
    or ``async with`` block, or when the lease is garbage collected.
    """

    @property
    def proxy(self) -> Optional[ProxyConfig]:
        """The proxy, credentials included, to pass to ``session(proxy=...)``.

        ``None`` only from a pool created with an empty list, which means a
        direct connection.
        """
    @property
    def released(self) -> bool:
        """Whether the share has gone back to the pool."""
    def mark_bad(self) -> None:
        """Record a failure of this proxy, as ``ProxyPool.mark_bad()`` does; also works after release."""
    def release(self) -> None:
        """Give the share back to the pool. Releasing twice is harmless."""
    def __enter__(self) -> ProxyLease: ...
    def __exit__(
        self,
        exc_type: Optional[type] = None,
        exc_val: Optional[BaseException] = None,
        exc_tb: Optional[Any] = None,
    ) -> bool: ...
    async def __aenter__(self) -> ProxyLease: ...
    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool: ...

# ---------------------------------------------------------------------------
# Response
# ---------------------------------------------------------------------------

class HeaderMap:
    """Case-insensitive, multi-value view of HTTP response headers."""

    def __getitem__(self, name: str) -> str:
        """Return the header value, raising ``KeyError`` if absent."""
    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        """Return the header value, or ``default`` if absent."""
    def get_all(self, name: str) -> list[str]:
        """Return all values for a repeated header."""
    def __contains__(self, name: str) -> bool: ...
    def __len__(self) -> int: ...
    def __iter__(self) -> Iterator[str]: ...
    def keys(self) -> list[str]:
        """Return all header names."""
    def values(self) -> list[str]:
        """Return all header values."""
    def items(self) -> list[tuple[str, str]]:
        """Return all (name, value) pairs."""
    def to_dict(self) -> dict[str, str]:
        """Return the headers as a plain dict."""

class RedirectRecord:
    """One hop in a redirect chain (see ``Response.history``)."""

    url: str
    status_code: int
    redirect_to: str
    @property
    def headers(self) -> HeaderMap: ...

class Cookie:
    """A cookie from a session's jar, with the attributes that decide when it is sent.

    Returned by ``get_cookies_with_attrs()`` and ``get_all_cookies()``. Unlike
    the ``(name, value)`` pairs from ``get_cookies()``, this distinguishes two
    cookies that share a name at different paths, and carries what a browser
    context or an on-disk jar needs.

    Hashable and comparable, so two jars can be diffed with set operations.
    """

    @property
    def name(self) -> str: ...
    @property
    def value(self) -> str: ...
    @property
    def domain(self) -> Optional[str]:
        """The domain the cookie is scoped to."""
    @property
    def host_only(self) -> bool:
        """True when only :attr:`domain` itself matches, because no ``Domain``
        attribute was sent; False when subdomains match too."""
    @property
    def path(self) -> str:
        """The effective path: the ``Path`` attribute, or the default path
        derived from the request URI when the server sent none."""
    @property
    def secure(self) -> bool: ...
    @property
    def http_only(self) -> bool: ...
    @property
    def same_site(self) -> Optional[str]:
        """``"Strict"``, ``"Lax"`` or ``"None"``, or ``None`` when unset."""
    @property
    def expires(self) -> Optional[int]:
        """Expiry as a Unix timestamp in whole seconds, or ``None`` for a
        session cookie. Pass to ``datetime.fromtimestamp()`` for a datetime."""
    @property
    def is_persistent(self) -> bool:
        """True when the cookie has an expiry, and so is worth persisting."""

class Response:
    """A completed HTTP response with status, headers, body, cookies, and diagnostics."""

    @property
    def status_code(self) -> int:
        """The HTTP status code."""
    @property
    def url(self) -> str:
        """The final URL after any redirects."""
    @property
    def version(self) -> HttpVersion:
        """The HTTP protocol version used for the response."""
    @property
    def content_length(self) -> Optional[int]:
        """The ``Content-Length`` value, if present."""
    @property
    def headers(self) -> HeaderMap:
        """The response headers as a case-insensitive ``HeaderMap``."""
    @property
    def headers_list(self) -> list[tuple[str, str]]:
        """The response headers as an ordered list of (name, value) pairs."""
    @property
    def cookies(self) -> dict[str, str]:
        """Cookies set by this response."""
    @property
    def encoding(self) -> Optional[str]:
        """The charset declared in ``Content-Type``, if any."""
    @property
    def elapsed(self) -> float:
        """Total request duration in seconds."""
    @property
    def history(self) -> list[RedirectRecord]:
        """The chain of redirects that led to this response."""
    @property
    def attempt_summary(self) -> dict[str, Any]:
        """What the request did to get this response; see ``AttemptLimits``
        for the keys."""
    @property
    def diagnostics(self) -> dict[str, Any]:
        """Per-phase timings (dns/tcp/tls/quic/ttfb/total ms) plus remote_addr/protocol/cipher_suite.

        ``quic_ms`` times the QUIC handshake of a connection an HTTP/3 request
        opened, as ``tls_ms`` does a TLS one. A phase the request did not go
        through is ``None``, such as every connection phase on a pooled
        connection. ``protocol`` is always given; ``remote_addr`` and
        ``cipher_suite`` come with a connection the request opened and, over
        HTTP/3, with a pooled one too.

        ``trust_anchor`` is the Trust Anchor Identifiers negotiation of the TLS
        connection the request opened, ``None`` if it opened none, as on a
        pooled connection: a dict of ``requested_ids`` and ``available_ids``
        (hex; the server's are unverified until ``authenticated``),
        ``matched_request``, ``verified_anchor`` (the
        :func:`trust_anchor_identity` of the root that verified the chain),
        ``authenticated``, ``ech_rejected``, ``recovered``, ``failure``,
        ``recovery_eligible`` and, after a recovery, the first attempt as
        ``previous_attempt``.
        """
    @property
    def content(self) -> bytes:
        """The raw response body bytes."""
    @property
    def ok(self) -> bool:
        """True if the status code is below 400."""
    @property
    def was_redirected(self) -> bool:
        """True if the request went through one or more redirects."""
    def text(self, encoding: Optional[str] = None) -> str:
        """Decode and return the body as text.

        Uses the charset declared in ``Content-Type`` (see :attr:`encoding`),
        resolved against the WHATWG Encoding Standard as a browser would, and
        falls back to UTF-8 when none is declared or the label is unusable.

        Pass ``encoding`` to override it. That argument is looked up in Python's
        own codec registry, so Python spellings work (``latin-1``,
        ``utf-8-sig``, ``cp936``); an unknown codec raises ``LookupError``,
        as ``bytes.decode`` would.

        Malformed bytes become U+FFFD rather than raising — use :attr:`content`
        when the exact bytes matter. A leading BOM is stripped, and one that
        contradicts the declared charset is believed over it, as a browser would.

        Cached after the first call, except when ``encoding`` is given.
        """
    def json(self) -> Any:
        """Parse and return the body as JSON (cached after first call).

        Raises ``JsonDecodeError`` if the body is not valid JSON.
        """
    def error_for_status(self) -> None:
        """Raise ``HttpStatusError`` if the status code is 4xx or 5xx."""
    def __len__(self) -> int: ...
    def __bool__(self) -> bool: ...

class StreamingResponse:
    """An async streaming response read chunk by chunk via iteration or ``chunk()``."""

    @property
    def status_code(self) -> int:
        """The HTTP status code."""
    @property
    def attempt_summary(self) -> dict[str, Any]:
        """What the request did before this response was handed over; see
        ``AttemptLimits`` for the keys. Reading the body sends no more HTTP."""
    @property
    def headers(self) -> HeaderMap:
        """The response headers."""
    async def chunk(self) -> Optional[bytes]:
        """Read the next raw body chunk, or ``None`` at end of stream."""
    async def chunk_decoded(self) -> Optional[bytes]:
        """Read the next decompressed body chunk, or ``None`` at end of stream."""
    async def bytes(self) -> bytes:
        """Read the entire remaining body into bytes."""
    async def text(self, encoding: Optional[str] = None) -> str:
        """Read the entire remaining body and decode it as text.

        Decoded exactly like ``Response.text()``: the charset ``Content-Type``
        declares (UTF-8 when there is none), or the codec named by
        ``encoding``, which is looked up in Python's codec registry. Bytes
        that cannot be decoded become U+FFFD instead of raising, and an unknown
        ``encoding`` raises ``LookupError``.
        """
    def __aiter__(self) -> AsyncIterator[bytes]: ...
    async def __anext__(self) -> bytes: ...

class BlockingStreamingResponse:
    """A synchronous streaming response read chunk by chunk via iteration or ``chunk()``."""

    @property
    def status_code(self) -> int:
        """The HTTP status code."""
    @property
    def attempt_summary(self) -> dict[str, Any]:
        """What the request did before this response was handed over; see
        ``AttemptLimits`` for the keys. Reading the body sends no more HTTP."""
    @property
    def headers(self) -> HeaderMap:
        """The response headers."""
    def chunk(self) -> Optional[bytes]:
        """Read the next raw body chunk, or ``None`` at end of stream."""
    def chunk_decoded(self) -> Optional[bytes]:
        """Read the next decompressed body chunk, or ``None`` at end of stream."""
    def bytes(self) -> bytes:
        """Read the entire remaining body into bytes."""
    def text(self, encoding: Optional[str] = None) -> str:
        """Read the entire remaining body and decode it as text.

        Decoded exactly like ``Response.text()``: the charset ``Content-Type``
        declares (UTF-8 when there is none), or the codec named by
        ``encoding``, which is looked up in Python's codec registry. Bytes
        that cannot be decoded become U+FFFD instead of raising, and an unknown
        ``encoding`` raises ``LookupError``.
        """
    def __iter__(self) -> Iterator[bytes]: ...
    def __next__(self) -> bytes: ...

# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------

class WsMessage:
    """A WebSocket message; variants are exposed as the nested Text/Binary/Ping/Pong/Close subclasses."""

    # Complex-enum variants are exposed as nested subclasses of WsMessage.
    class Text(WsMessage):
        """A text WebSocket message."""

        data: str

    class Binary(WsMessage):
        """A binary WebSocket message."""

        data: bytes

    class Ping(WsMessage):
        """A WebSocket ping control frame."""

        data: bytes

    class Pong(WsMessage):
        """A WebSocket pong control frame."""

        data: bytes

    class Close(WsMessage):
        """A WebSocket close frame with an optional code and reason."""

        code: Optional[int]
        reason: str

    @staticmethod
    def text(data: str) -> WsMessage:
        """Construct a text message."""
    @staticmethod
    def binary(data: bytes) -> WsMessage:
        """Construct a binary message."""
    def is_text(self) -> bool:
        """True if this is a text message."""
    def is_binary(self) -> bool:
        """True if this is a binary message."""
    def is_close(self) -> bool:
        """True if this is a close frame."""

class WsConnection:
    """An open async WebSocket connection; iterate it to receive messages."""

    @property
    def url(self) -> str:
        """The URL the connection was opened to; still there once it is closed."""
    async def ping(self, data: bytes = b"") -> None:
        """Send a ping; the peer answers with a pong carrying the same ``data``, which ``recv()`` returns.

        A ping or pong carries at most 125 bytes (``ValueError`` beyond that,
        before anything is sent). Pings from the peer are answered
        automatically, and ``recv()`` returns them too.
        """
    async def pong(self, data: bytes = b"") -> None:
        """Send a pong the peer did not ask for, as a heartbeat it need not answer."""
    async def send_text(self, text: str) -> None:
        """Send a text message."""
    async def send_binary(self, data: bytes) -> None:
        """Send a binary message."""
    async def recv(self) -> WsMessage:
        """Receive the next message."""
    async def close(self, code: Optional[int] = None, reason: str = "") -> None:
        """Close the connection with an optional code and reason."""
    def __aiter__(self) -> AsyncIterator[WsMessage]: ...
    async def __anext__(self) -> WsMessage: ...

class BlockingWsConnection:
    """An open synchronous WebSocket connection; iterate it to receive messages."""

    @property
    def url(self) -> str:
        """As ``WsConnection.url``."""
    def ping(self, data: bytes = b"") -> None:
        """As ``WsConnection.ping()``."""
    def pong(self, data: bytes = b"") -> None:
        """As ``WsConnection.pong()``."""
    def send_text(self, text: str) -> None:
        """Send a text message."""
    def send_binary(self, data: bytes) -> None:
        """Send a binary message."""
    def recv(self) -> WsMessage:
        """Receive the next message."""
    def close(self, code: Optional[int] = None, reason: str = "") -> None:
        """Close the connection with an optional code and reason."""
    def __iter__(self) -> Iterator[WsMessage]: ...
    def __next__(self) -> Optional[WsMessage]: ...

# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------

class Session:
    """An async HTTP session sharing connections, cookies, and configuration across requests."""

    async def get(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a GET request."""
    async def post(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        multipart: Optional[Multipart] = None,
        body_stream: Optional[
            _SupportsRead | Iterable[bytes] | AsyncIterable[bytes]
        ] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a POST request with optional json/data/body/multipart payload."""
    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        multipart: Optional[Multipart] = None,
        body_stream: Optional[
            _SupportsRead | Iterable[bytes] | AsyncIterable[bytes]
        ] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a request with an explicit HTTP method (e.g. ``"GET"``, ``"POST"``)."""
    async def put(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        multipart: Optional[Multipart] = None,
        body_stream: Optional[
            _SupportsRead | Iterable[bytes] | AsyncIterable[bytes]
        ] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a PUT request with optional json/data/body/multipart payload."""
    async def delete(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        body_stream: Optional[
            _SupportsRead | Iterable[bytes] | AsyncIterable[bytes]
        ] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a DELETE request."""
    async def head(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a HEAD request."""
    async def patch(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        multipart: Optional[Multipart] = None,
        body_stream: Optional[
            _SupportsRead | Iterable[bytes] | AsyncIterable[bytes]
        ] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a PATCH request with optional json/data/body/multipart payload."""
    async def options(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send an OPTIONS request."""
    @property
    def attempt_limits(self) -> AttemptLimits:
        """The ``attempt_limits`` this session was given; what it leaves out
        comes from the client."""
    @property
    def effective_attempt_limits(self) -> dict[str, Any]:
        """The limits its requests start from, in the form of
        ``Client.effective_attempt_limits``, the scope ``"session"`` where this
        session set the cap."""
    def pool_stats(self) -> PoolStats:
        """Return current connection pool statistics."""
    def pool_clear(self) -> None:
        """Close all pooled connections and abort their driver tasks."""
    async def ws_connect(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        protocols: Optional[list[str]] = None,
        extensions: Optional[list[str]] = None,
    ) -> WsConnection:
        """Open a WebSocket connection (preserving the session's fingerprint).

        ``extensions`` are offered, in the order given, in the upgrade's
        ``Sec-WebSocket-Extensions`` header, which is part of what a browser's
        handshake looks like. ``permessage-deflate`` is the one extension the
        connection speaks: offer it, as Chrome does with
        ``"permessage-deflate; client_max_window_bits"``, and once the server
        accepts it messages are compressed and decompressed for you, with
        context takeover, fragmented messages and client windows of 9 to 15
        bits; a message that decompresses to more than 64 MiB fails the
        connection. Compression is used only when offered. A server that
        accepts any other extension, more than one, or deflate parameters that
        match no offer fails the handshake with ``RequestError``.
        """
    def set_cookie(self, url: str, name: str, value: str) -> None:
        """Set a cookie for the given URL in the session's cookie jar."""
    def set_cookie_with_attrs(
        self,
        url: str,
        name: str,
        value: str,
        *,
        path: Optional[str] = None,
        domain: Optional[str] = None,
        secure: bool = False,
        http_only: bool = False,
    ) -> None:
        """Set a cookie with explicit path/domain/secure/http_only attributes."""
    def set_cookie_raw(self, url: str, set_cookie_header: str) -> None:
        """Set a cookie by parsing a raw ``Set-Cookie`` header value."""
    def get_cookie(self, url: str, name: str) -> Optional[str]:
        """Return the value of a cookie for the URL, or ``None`` if absent.

        With the same name set at several paths this is the longest-path match,
        which is the one a browser lists first.
        """
    def get_cookies(self, url: str) -> list[tuple[str, str]]:
        """Return all (name, value) cookies applicable to the URL.

        In the order they would be sent: longer paths first, then older cookies
        first, as Chrome orders the ``Cookie`` header. The same name may appear
        more than once when it is set at different paths or domains.
        """
    def get_cookies_with_attrs(self, url: str) -> list[Cookie]:
        """Like :meth:`get_cookies`, but each cookie keeps its attributes.

        Use this when a name and a value are not enough: to tell apart two
        cookies sharing a name at different paths, to hand the jar to a browser
        context, or to find out why a cookie the jar holds was not sent.
        """
    def get_all_cookies(self) -> list[Cookie]:
        """Every unexpired cookie in the jar, across all domains.

        :meth:`get_cookies_with_attrs` answers "what would be sent to this
        URL"; this answers "what does this session hold", which is the question
        to ask when persisting a jar.

        Cookies come back oldest first. Chrome orders the ``Cookie`` header by
        path length and then by creation time, so setting these into a fresh
        session in this order reproduces the same ``Cookie`` headers.
        """
    def get_cookie_values(self, url: str, name: str) -> list[str]:
        """Return all values for a cookie name applicable to the URL, longest path first."""
    def cookie_header(self, url: str) -> Optional[str]:
        """Return the ``Cookie`` header that would be sent for the URL, verbatim.

        ``None`` when no cookie matches.
        """
    def remove_cookie(self, url: str, name: str) -> None:
        """Remove a cookie from the jar."""
    def clear_cookies(self) -> None:
        """Remove all cookies from the jar."""
    async def preconnect(self, url: str) -> None:
        """Establish a connection to the URL ahead of time to reduce first-request latency."""
    async def preconnect_many(self, urls: list[str]) -> list[dict[str, Any]]:
        """Preconnect to multiple URLs, returning a per-URL result dict for each."""
    async def prefetch(self, urls: list[str]) -> list[dict[str, Any]]:
        """Warm connections to multiple URLs, returning a per-URL result dict for each."""
    async def send_streaming(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        multipart: Optional[Multipart] = None,
        body_stream: Optional[
            _SupportsRead | Iterable[bytes] | AsyncIterable[bytes]
        ] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> StreamingResponse:
        """Send a request and return a streaming response read chunk by chunk."""
    def on_request(self, callback: Callable[..., Any]) -> None:
        """Register an event hook called before each request."""
    def on_response(self, callback: Callable[..., Any]) -> None:
        """Register an event hook called after each response."""
    @property
    def closed(self) -> bool:
        """Whether ``close()`` has been called."""
    def close(self) -> None:
        """Close the session and release what it holds.

        Aborts the pooled connections, abandons the requests still in flight
        (they raise ``RuntimeError``), drops the event hooks and the callbacks of
        any session-level ``middleware``, and makes further requests raise
        ``RuntimeError``. Closing twice is harmless.

        Cookies stay readable. Callbacks of a ``Client(middleware=...)`` belong
        to the client and are not released by closing a session.
        """
    async def __aenter__(self) -> Session: ...
    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool: ...

class BlockingSession:
    """A synchronous HTTP session sharing connections, cookies, and configuration across requests."""

    def get(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a GET request."""
    def post(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        multipart: Optional[Multipart] = None,
        body_stream: Optional[_SupportsRead | Iterable[bytes]] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a POST request with optional json/data/body/multipart payload."""
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        multipart: Optional[Multipart] = None,
        body_stream: Optional[_SupportsRead | Iterable[bytes]] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a request with an explicit HTTP method (e.g. ``"GET"``, ``"POST"``)."""
    def put(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        multipart: Optional[Multipart] = None,
        body_stream: Optional[_SupportsRead | Iterable[bytes]] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a PUT request with optional json/data/body/multipart payload."""
    def delete(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        body_stream: Optional[_SupportsRead | Iterable[bytes]] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a DELETE request."""
    def head(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a HEAD request."""
    def patch(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        multipart: Optional[Multipart] = None,
        body_stream: Optional[_SupportsRead | Iterable[bytes]] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send a PATCH request with optional json/data/body/multipart payload."""
    def options(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Response:
        """Send an OPTIONS request."""
    @property
    def attempt_limits(self) -> AttemptLimits:
        """The ``attempt_limits`` this session was given; what it leaves out
        comes from the client."""
    @property
    def effective_attempt_limits(self) -> dict[str, Any]:
        """The limits its requests start from, in the form of
        ``Client.effective_attempt_limits``, the scope ``"session"`` where this
        session set the cap."""
    def pool_stats(self) -> PoolStats:
        """Return current connection pool statistics."""
    def pool_clear(self) -> None:
        """Close all pooled connections and abort their driver tasks."""
    def ws_connect(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        protocols: Optional[list[str]] = None,
        extensions: Optional[list[str]] = None,
    ) -> BlockingWsConnection:
        """Open a WebSocket connection (preserving the session's fingerprint); see ``Session.ws_connect()`` on ``extensions``."""
    def set_cookie(self, url: str, name: str, value: str) -> None:
        """Set a cookie for the given URL in the session's cookie jar."""
    def set_cookie_with_attrs(
        self,
        url: str,
        name: str,
        value: str,
        *,
        path: Optional[str] = None,
        domain: Optional[str] = None,
        secure: bool = False,
        http_only: bool = False,
    ) -> None:
        """Set a cookie with explicit path/domain/secure/http_only attributes."""
    def set_cookie_raw(self, url: str, set_cookie_header: str) -> None:
        """Set a cookie by parsing a raw ``Set-Cookie`` header value."""
    def get_cookie(self, url: str, name: str) -> Optional[str]:
        """Return the value of a cookie for the URL, or ``None`` if absent.

        With the same name set at several paths this is the longest-path match,
        which is the one a browser lists first.
        """
    def get_cookies(self, url: str) -> list[tuple[str, str]]:
        """Return all (name, value) cookies applicable to the URL.

        In the order they would be sent: longer paths first, then older cookies
        first, as Chrome orders the ``Cookie`` header. The same name may appear
        more than once when it is set at different paths or domains.
        """
    def get_cookies_with_attrs(self, url: str) -> list[Cookie]:
        """Like :meth:`get_cookies`, but each cookie keeps its attributes.

        Use this when a name and a value are not enough: to tell apart two
        cookies sharing a name at different paths, to hand the jar to a browser
        context, or to find out why a cookie the jar holds was not sent.
        """
    def get_all_cookies(self) -> list[Cookie]:
        """Every unexpired cookie in the jar, across all domains.

        :meth:`get_cookies_with_attrs` answers "what would be sent to this
        URL"; this answers "what does this session hold", which is the question
        to ask when persisting a jar.

        Cookies come back oldest first. Chrome orders the ``Cookie`` header by
        path length and then by creation time, so setting these into a fresh
        session in this order reproduces the same ``Cookie`` headers.
        """
    def get_cookie_values(self, url: str, name: str) -> list[str]:
        """Return all values for a cookie name applicable to the URL, longest path first."""
    def cookie_header(self, url: str) -> Optional[str]:
        """Return the ``Cookie`` header that would be sent for the URL, verbatim.

        ``None`` when no cookie matches.
        """
    def remove_cookie(self, url: str, name: str) -> None:
        """Remove a cookie from the jar."""
    def clear_cookies(self) -> None:
        """Remove all cookies from the jar."""
    def preconnect(self, url: str) -> None:
        """Establish a connection to the URL ahead of time to reduce first-request latency."""
    def preconnect_many(self, urls: list[str]) -> list[dict[str, Any]]:
        """Preconnect to multiple URLs, returning a per-URL result dict for each."""
    def prefetch(self, urls: list[str]) -> list[dict[str, Any]]:
        """Warm connections to multiple URLs, returning a per-URL result dict for each."""
    def send_streaming(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        params: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        json: Optional[Any] = None,
        data: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        multipart: Optional[Multipart] = None,
        body_stream: Optional[_SupportsRead | Iterable[bytes]] = None,
        content_length: Optional[int] = None,
        cookies: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        cookie_override: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        timeout: Optional[float] = None,
        bearer_auth: Optional[str] = None,
        basic_auth: Optional[tuple[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        no_decompress: bool = False,
        accept_encoding: Optional[AcceptEncoding] = None,
        priority: Optional[RequestPriority] = None,
        h2_priority_weight: Optional[int] = None,
        preferred_http_version: Optional[PreferredHttpVersion] = None,
        idempotency: Optional[Idempotency] = None,
        header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> BlockingStreamingResponse:
        """Send a request and return a streaming response read chunk by chunk."""
    def on_request(self, callback: Callable[..., Any]) -> None:
        """Register an event hook called before each request."""
    def on_response(self, callback: Callable[..., Any]) -> None:
        """Register an event hook called after each response."""
    @property
    def closed(self) -> bool:
        """Whether ``close()`` has been called."""
    def close(self) -> None:
        """Close the session and release what it holds.

        Aborts the pooled connections, abandons the requests still in flight
        (they raise ``RuntimeError``), drops the event hooks and the callbacks of
        any session-level ``middleware``, and makes further requests raise
        ``RuntimeError``. Closing twice is harmless.

        Cookies stay readable. Callbacks of a ``Client(middleware=...)`` belong
        to the client and are not released by closing a session.
        """
    def __enter__(self) -> BlockingSession: ...
    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool: ...

# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

class Client:
    """Async HTTP client holding shared TLS/HTTP2/HTTP3/TCP fingerprint
    and connection configuration. Create sessions via ``session()``.
    """

    def __init__(
        self,
        *,
        tls_profile: Optional[str | TlsProfile] = None,
        h2_profile: Optional[str | H2Profile] = None,
        tcp_fingerprint: Optional[str | TcpFingerprint] = None,
        default_headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        header_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        http1_title_case_headers: Optional[bool] = None,
        dns_timeout: Optional[float] = None,
        tcp_connect_timeout: Optional[float] = None,
        tls_handshake_timeout: Optional[float] = None,
        ttfb_timeout: Optional[float] = None,
        total_timeout: Optional[float] = None,
        max_response_body_size: Optional[int] = None,
        max_connections_per_session: Optional[int] = None,
        max_pending_h2_requests: Optional[int] = None,
        h2_dispatch_batch_size: Optional[int] = None,
        quic_connect_timeout: Optional[float] = None,
        read_idle_timeout: Optional[float] = None,
        max_header_count: Optional[int] = None,
        max_header_size: Optional[int] = None,
        max_headers_total_size: Optional[int] = None,
        min_transfer_rate: Optional[int] = None,
        min_transfer_rate_window: Optional[float] = None,
        h2_fallback_h1: Optional[bool] = None,
        proxy_fallback_direct: Optional[bool] = None,
        retry_on_connection_close: Optional[bool] = None,
        middleware: Optional[list[Middleware]] = None,
        ca_cert: Optional[str] = None,
        ca_cert_pem: Optional[bytes] = None,
        ca_cert_der: Optional[bytes] = None,
        verify: Optional[bool] = None,
        use_native_certs: bool = False,
        trust_anchor_advertisement: Optional[str] = None,
        trust_anchor_recovery: Optional[str] = None,
        trust_anchor_bindings: Optional[dict[str, str]] = None,
        ech_config: Optional[bytes] = None,
        dns: Optional[str | Callable[[str, int], list[str]] | _DnsResolver] = None,
        ip_family: Optional[str] = None,
        connect_to: Optional[dict[str, str]] = None,
        system_dns_cache_ttl: Optional[float] = None,
        system_dns_cache_max_entries: Optional[int] = None,
        keylog: Optional[str | os.PathLike[str] | Callable[[str], None]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        session_resumption: Optional[SessionResumptionConfig] = None,
        disable_http3: bool = False,
        quic_fingerprint: Optional[str | TlsProfile] = None,
        quic_profile: Optional[str | QuicProfile] = None,
        randomize: Optional[Randomize] = None,
        h2_data_frame_policy: Optional[H2DataFramePolicy] = None,
        require_close_notify: Optional[bool] = None,
        tls_session_resumption_policy: Optional[TlsSessionResumptionPolicy] = None,
        tls_session_cache_partition_policy: Optional[
            TlsSessionCachePartitionPolicy
        ] = None,
        tls_session_cache_ttl: Optional[float] = None,
        attempt_limits: Optional[AttemptLimits] = None,
        masque: Optional[MasqueConfig] = None,
    ) -> None:
        """Build a client with explicit fingerprints, headers, timeouts, certificates, and protocol options.

        ``dns`` picks where names are looked up: ``"system"`` (the operating
        system's resolver, the default), ``"google"``, ``"cloudflare"`` or
        ``"quad9"`` over UDP, their ``"*_https"`` DNS-over-HTTPS variants (the
        ``doh`` feature), or a DNS server of your own as ``"ip"`` (port 53) or
        ``"ip:port"``, an IPv6 address with a port in brackets
        (``"[2606:4700::1111]:53"``). A DNS server, unlike the system resolver,
        also answers HTTPS records, which is how the client learns a site's ECH
        configuration and HTTP/3 support from DNS.

        ``dns`` may also be Python code that looks names up: a function
        ``resolve(host, port)`` returning a list of addresses, each an IP,
        which takes the requested port, or ``"ip:port"``; or an object with
        that ``resolve`` method and, optionally, ``lookup_https(host)``, which
        returns ``None`` or the host's HTTPS record as a dict of any of
        ``alpn``, ``no_default_alpn``, ``target``, ``port``,
        ``ech_config_list`` (bytes), ``ipv4_hints`` and ``ipv6_hints``. The
        code must be synchronous (an ``async def`` raises ``TypeError``) and
        runs on the runtime's blocking pool; ``dns_timeout`` bounds each call,
        and ``ip_family`` filters the answers. What ``resolve`` raises becomes
        the ``__cause__`` of the request's error; a ``lookup_https`` that fails
        is logged, and counts as no record.

        ``ip_family`` restricts which address family this client connects over:
        ``"any"`` (the default) keeps the resolver's own order, which on a
        dual-stack host puts IPv6 first; ``"ipv4"`` or ``"ipv6"`` drops every
        other address, so a session cannot leave over two families and present
        two source addresses to the target. It covers every address this
        process picks — the target, a proxy's ingress, a SOCKS5 UDP relay, QUIC
        — and ``"ipv6"`` also refuses IPv4-mapped addresses. An address outside
        the family raises rather than falling back, not even to a direct
        connection under ``proxy_fallback_direct=True``. An unknown value raises
        ``ValueError``.

        It does not reach a proxy that resolves the target itself: an HTTP
        ``CONNECT`` proxy, ``socks5h`` or MASQUE handed a hostname dials it over
        whichever family it likes. ``connect_to`` hands such a proxy an address
        instead.

        ``connect_to`` dials a fixed address for an origin, as
        ``{"host:port": "ip:port"}`` (IPv6 in brackets on either side, e.g.
        ``{"[::1]:8443": "127.0.0.1:8443"}``). The URL, TLS SNI and certificate
        name, ``Host``, cookies and connection pooling keep the original host;
        through an HTTP ``CONNECT`` proxy the ``CONNECT`` line carries the
        address. It applies to direct, proxied and QUIC connections and takes
        precedence over Alt-Svc / SVCB endpoints, never to the proxy's own
        address. The mapping is fixed — nothing re-resolves or refreshes it. A
        malformed entry, a zero port, the same origin listed twice, or an
        address ``ip_family`` excludes raises ``ValueError``.

        ``http1_title_case_headers`` picks the casing of HTTP/1.1 header names:
        ``None`` or ``True`` sends ``Content-Type``, ``False`` sends
        ``content-type``, including generated headers (``content-length``),
        except for ``Host``, which keeps its capital ``H`` in either mode.
        It covers ordinary and streaming requests,
        preconnected connections and WebSocket handshakes. The spelling a header
        was given in is not kept, and HTTP/2 and HTTP/3 always send lowercase
        names.

        The timeouts are in seconds. Left out, ``dns_timeout`` is 5,
        ``tcp_connect_timeout``, ``tls_handshake_timeout`` and
        ``quic_connect_timeout`` are 10, ``ttfb_timeout`` (until the response
        headers) is 30 and ``total_timeout`` is 120, while
        ``read_idle_timeout``, how long a response body may go without
        anything arriving, is off. ``total_timeout``, or a request's
        ``timeout=``, bounds the whole request: connecting, redirects, retries
        and their backoff, and reading the body, a streamed one included, so a
        download that may take longer needs a deadline that fits it.
        ``math.inf`` turns any of these deadlines off.

        A client caches the TLS sessions of its connections and resumes them
        on later ones, as a browser does, over TLS 1.2 (by ticket or session
        ID) and TLS 1.3 and QUIC (by ticket); a fatal TLS error drops a
        session. ``tls_session_cache_ttl`` sets how many seconds a cached
        session lives, for all three: by default an hour for TLS 1.2, counted
        from its first full handshake, and seven days for TLS 1.3, which is
        also the most it can be. A shorter lifetime from the server still
        wins, and ``0`` caches nothing. To turn the cache off, pass
        ``tls_session_resumption_policy=TlsSessionResumptionPolicy.DISABLED``.

        ``attempt_limits`` caps, for each request of this client, the HTTP
        submissions beyond the first and its redirects, and the connections it
        starts; see ``AttemptLimits``. A session or request can only lower it.

        ``h2_fallback_h1`` and ``retry_on_connection_close`` are off unless
        set to ``True``: an HTTP/2 connection that fails is not retried over
        HTTP/1.1, whose fingerprint differs from the browser's, and a request
        whose pooled connection the server has closed fails instead of going
        out again on a new one. Neither overrides the method's idempotency or a
        body that cannot be sent twice. HTTP/2 forbids the connection-specific
        headers ``Connection``, ``Keep-Alive``, ``Proxy-Connection``,
        ``Transfer-Encoding``, ``Upgrade`` and a ``TE`` other than
        ``trailers``: given one, a request over HTTP/2 still sends it and logs
        a warning, and a strict server fails the request.

        ``quic_fingerprint`` is the ClientHello sent inside QUIC, which for
        Chrome differs from the one it sends over TCP: a ``TlsProfile``, or a
        name. A preset's name stands for the one that preset sends over QUIC,
        so ``"chrome_158"`` is ``TlsProfile.chrome_158_quic()``, as
        ``Client.chrome_158()`` sends it, and a preset without a QUIC
        ClientHello of its own (Chrome 131, Firefox, Safari) gives its TLS
        profile. The QUIC-TLS presets can be named too, as
        ``"chrome_158_quic"``. Left out, HTTP/3 reuses the TLS profile.

        ``masque`` configures the hop to a ``masque://`` proxy (requires the
        ``masque`` feature). It is independent of ``verify`` and ``ca_cert*``,
        which only govern the tunneled connection to the origin.

        ``keylog`` takes the TLS secrets of every handshake, a line each in the
        NSS key log format Wireshark reads: a file path, which is appended to,
        or a function called with each line, without its newline. The function
        runs on the thread doing the handshake, which waits for it, and is
        called several times per handshake; it must be a plain function (an
        ``async def`` raises ``TypeError``), and one that raises is logged as a
        warning. Anyone holding these lines can decrypt the traffic.

        ``trust_anchor_advertisement``, ``trust_anchor_recovery`` and
        ``trust_anchor_bindings`` negotiate Trust Anchor Identifiers
        (draft-ietf-tls-trust-anchor-ids): IDs of the roots a client accepts,
        which a ClientHello carries in extension ``0xca34``. Only the Chrome 152
        to 159 profiles have that extension; a profile without it refuses
        ``"trusted"`` and ``"once"``. ``"profile"``, the default, sends the IDs
        the TLS profile lists, in its order; ``"trusted"`` sends the sorted IDs
        of the roots this client trusts instead. ``trust_anchor_recovery="once"``
        dials once more when a server lists the IDs it can serve and then its
        certificate chain fails to verify, or it ends the handshake: the second
        connection asks for the first of those IDs this client trusts. It needs
        ``verify`` on and cannot be combined with ``proxy_fallback_direct=True``;
        ``"disabled"`` is the default. A second connection that fails too raises
        the error of its cause, with a message beginning ``trust anchor recovery
        failed``, and is not retried. ``trust_anchor_bindings`` maps more IDs, in
        hex, to the :func:`trust_anchor_identity` of roots loaded with
        ``ca_cert*``; the bundled IDs of the Mozilla roots need no binding. None
        of this changes which certificates are trusted. A setting upstream
        rejects raises ``ValueError``.
        """
    @staticmethod
    def chrome_131() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_144() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_145() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_146() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_147() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_148() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_149() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_150() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_151() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_152() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_153() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_154() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_155() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_156() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_157() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_158() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_159() -> Client:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def firefox_133() -> Client:
        """Create a client preconfigured with this browser's TLS/HTTP2/TCP fingerprint."""
    @staticmethod
    def firefox_147() -> Client:
        """Create a client preconfigured with this browser's TLS/HTTP2/TCP fingerprint."""
    @staticmethod
    def firefox_156() -> Client:
        """Create a client preconfigured with this browser's TLS/HTTP2/TCP fingerprint.

        TLS and HTTP/2 only: like the other Firefox presets it configures no
        QUIC profile, so HTTP/3 is not attempted with Firefox's fingerprint.
        """
    @staticmethod
    def safari_18() -> Client:
        """Create a client preconfigured with this browser's TLS/HTTP2/TCP fingerprint."""
    @staticmethod
    def safari_26() -> Client:
        """Create a client preconfigured with this browser's TLS/HTTP2/TCP fingerprint."""
    @staticmethod
    def from_preset_json(
        json: str | bytes,
        *,
        tcp_fingerprint: Optional[str | TcpFingerprint] = None,
    ) -> Client:
        """A client built from a complete profile bundle, lkrequest's v2 preset
        JSON as :func:`export_preset_json` writes it: the TLS, QUIC TLS, HTTP/2
        and QUIC profiles, the header and cookie order, the protocol policy and
        the TLS session-cache partitioning, as a ``Client.<name>()`` preset
        has them. A bundle has no TCP fingerprint; give one as
        ``tcp_fingerprint``, or the client has none, as ``Client()``.

        Upstream validates the bundle as it reads it, within limits of its own
        (1 MiB, nesting depth and the like). A bundle it refuses raises
        ``ValueError`` naming the reason (``InvalidJson``, ``UnknownField``,
        ``InvalidProfile``, …) and the JSON pointer of the value at fault,
        such as ``UnknownField at /runtime/surprise``.
        """
    @staticmethod
    def from_preset_file(
        path: str | os.PathLike[str],
        *,
        tcp_fingerprint: Optional[str | TcpFingerprint] = None,
    ) -> Client:
        """``from_preset_json()`` for the bundle in the file at ``path``, a
        regular file of at most 1 MiB. A file that cannot be read raises
        ``ValueError`` too."""
    def session(
        self,
        *,
        proxy: Optional[str | ProxyConfig] = None,
        max_redirects: Optional[int] = None,
        allow_redirects: bool = True,
        http1_only: bool = False,
        http2_only: bool = False,
        http3_only: bool = False,
        http3_with_fallback: bool = False,
        retry: Optional[
            ExponentialBackoff | FixedInterval | Callable[..., Optional[float]]
        ] = None,
        middleware: Optional[list[Middleware]] = None,
        accept_encoding: Optional[AcceptEncoding] = None,
        ech_config: Optional[bytes] = None,
        max_connections: Optional[int] = None,
        idle_timeout: Optional[float] = None,
        on_request: Optional[Callable[..., Any]] = None,
        on_response: Optional[Callable[..., Any]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        broken_quic_policy: Optional[BrokenQuicPolicy | BrokenQuicConfig] = None,
        h3_retry_mode: Optional[H3RetryMode] = None,
        header_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        https_only: bool = False,
        hsts: Optional[Hsts] = None,
        base_url: Optional[str] = None,
        network_partition_context: Optional[NetworkPartitionContext] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> Session:
        """Create a new session, optionally overriding proxy, retry, protocol, and hook settings.

        ``proxy`` takes a URL or a ``ProxyConfig``; a URL that does not parse
        raises ``ValueError`` rather than leaving the session without a proxy.

        A ``retry`` callable is called as ``retry(attempt, error, status)``,
        with the error's message or ``None`` and the response status or
        ``None``, and returns the seconds to wait before the next attempt, or
        ``None`` to stop. One that also takes ``exception=`` (or ``**kwargs``)
        is given the exception the failure raises, with its ``retryable``,
        ``phase`` and other attributes, or ``None`` when it is the status that
        is being retried.

        Set ``allow_redirects=False`` to stop following 3xx redirects and return
        the redirect response as-is; it takes precedence over ``max_redirects``.
        (Note: ``max_redirects=0`` instead raises ``TooManyRedirectsError`` on the
        first redirect, so use ``allow_redirects=False`` to inspect a 3xx response.)
        """
    def fingerprint_info(self) -> dict[str, Any]:
        """Return a dict describing the client's active TLS/HTTP2/TCP fingerprint."""
    @property
    def h2_dispatch_batch_size(self) -> int:
        """Ready HTTP/2 requests coalesced into one driver write turn (default 1)."""

    @property
    def http1_title_case_headers(self) -> bool:
        """Whether HTTP/1.1 header names use Title-Case (default True); ``Host`` stays capitalized in either mode."""

    @property
    def require_close_notify(self) -> bool:
        """Whether a bare socket EOF without TLS ``close_notify`` is treated as an error."""

    @property
    def tls_session_resumption_policy(self) -> TlsSessionResumptionPolicy:
        """The TLS session-ticket resumption policy in effect for this client."""
    @property
    def tls_session_cache_ttl(self) -> Optional[float]:
        """The lifetime ``tls_session_cache_ttl`` gives cached sessions, in
        seconds, or ``None`` for the defaults: an hour for TLS 1.2, seven days
        for TLS 1.3 and QUIC."""
    @property
    def tls_session_cache_enabled(self) -> bool:
        """Whether sessions are cached for resumption: ``False`` under
        ``TlsSessionResumptionPolicy.DISABLED`` or a lifetime of zero."""
    @property
    def attempt_limits(self) -> AttemptLimits:
        """The ``attempt_limits`` this client was given."""
    @property
    def effective_attempt_limits(self) -> dict[str, Any]:
        """The limits its sessions start from: ``extra_http_attempts`` and
        ``connect_attempts``, ``None`` for no cap, each with the scope that set
        it (``extra_http_scope``, ``connect_scope``: ``"client"`` or ``None``)."""
    # What the client was built with, a preset applied: mostly under the name
    # of the constructor argument that sets each.
    @property
    def tls_profile(self) -> TlsProfile:
        """The TLS profile its ClientHello is built from."""
    @property
    def h2_profile(self) -> H2Profile: ...
    @property
    def tcp_fingerprint(self) -> Optional[TcpFingerprint]:
        """``None`` leaves sockets as the OS sets them up."""
    @property
    def default_headers(self) -> list[tuple[str, str]]:
        """The default headers, names lowercased, in the order they go out
        wherever ``header_order`` does not place them."""
    @property
    def header_order(self) -> Optional[list[str]]: ...
    @property
    def h3_header_order(self) -> Optional[list[str]]: ...
    @property
    def cookie_order(self) -> Optional[list[str]]: ...
    @property
    def timeouts(self) -> dict[str, Optional[float]]:
        """``dns_timeout``, ``tcp_connect_timeout``, ``tls_handshake_timeout``,
        ``ttfb_timeout``, ``total_timeout``, ``quic_connect_timeout`` and
        ``read_idle_timeout``, in seconds, the defaults included; ``None``
        where that deadline is off."""
    @property
    def resource_limits(self) -> dict[str, Any]:
        """``max_response_body_size``, ``max_connections_per_session`` (``None``
        for no cap), ``max_header_count``, ``max_header_size``,
        ``max_headers_total_size``, ``min_transfer_rate`` and
        ``min_transfer_rate_window`` (seconds), the defaults included."""
    @property
    def protocol_policy(self) -> ProtocolPolicy:
        """The protocol policy its sessions start from."""
    @property
    def verify(self) -> bool: ...
    @property
    def ip_family(self) -> str:
        """``"any"``, ``"ipv4"`` or ``"ipv6"``."""
    @property
    def h2_fallback_h1(self) -> bool: ...
    @property
    def proxy_fallback_direct(self) -> bool: ...
    @property
    def retry_on_connection_close(self) -> bool: ...
    @property
    def max_pending_h2_requests(self) -> Optional[int]: ...
    @property
    def ech_config(self) -> Optional[bytes]: ...
    def randomize_fingerprint(
        self,
        *,
        shuffle_extensions: bool = True,
    ) -> Client:
        """Return a copy of this client whose TLS profile shuffles its extensions per connection.

        Everything else carries over: the copy is built again from the same
        options, or the same preset, with only the TLS profile's
        ``randomization`` replaced (``shuffle_extensions=False`` sets it
        explicitly off). A CA file named by ``ca_cert`` is read again.
        """
    async def check_proxy(
        self,
        proxy: str | ProxyConfig,
        target_host: str = "www.google.com",
        target_port: int = 443,
        timeout: float = 5.0,
    ) -> float:
        """Set a tunnel up to ``target_host:target_port`` through ``proxy``, and
        return the seconds that took.

        A health check, as a ``ProxyPool`` given ``health_check=`` runs in the
        background, made once: nothing is sent through the tunnel, and its
        defaults are a pool's. The proxy's address, and the target's for a
        SOCKS5 proxy that leaves the lookup to the client, are resolved as this
        client resolves names, so ``dns=`` applies. Every hop of a chain is
        gone through, with the credentials each carries. Raises ``ProxyError``
        when the proxy refuses the tunnel or cannot be reached, and
        ``TimeoutError`` when it is not set up within ``timeout`` seconds. A
        MASQUE proxy carries no TCP, so checking one raises ``ProxyError``; a
        pool's ``HealthCheckConfig(tunnel_probe=True)`` checks those.
        """
    async def get(self, url: str, **kwargs: Any) -> Response:
        """``session().get(url, **kwargs)``: a GET from a session of its own.

        Takes what ``Session.get()`` takes. The session is made for the
        call and dropped after it, so no connection or cookie is kept from one
        call to the next, and the options of ``session()`` (``proxy``,
        ``retry``, ``hsts``, ...) keep their defaults. For more than one
        request, make a session.
        """
    async def post(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().post(url, **kwargs)``."""
    async def put(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().put(url, **kwargs)``."""
    async def delete(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().delete(url, **kwargs)``."""
    async def head(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().head(url, **kwargs)``."""
    async def patch(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().patch(url, **kwargs)``."""
    async def options(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().options(url, **kwargs)``."""

class BlockingClient:
    """Synchronous HTTP client holding shared TLS/HTTP2/HTTP3/TCP fingerprint
    and connection configuration. Create sessions via ``session()``.
    """

    def __init__(
        self,
        *,
        tls_profile: Optional[str | TlsProfile] = None,
        h2_profile: Optional[str | H2Profile] = None,
        tcp_fingerprint: Optional[str | TcpFingerprint] = None,
        default_headers: Optional[dict[str, str] | list[tuple[str, str]]] = None,
        header_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        http1_title_case_headers: Optional[bool] = None,
        dns_timeout: Optional[float] = None,
        tcp_connect_timeout: Optional[float] = None,
        tls_handshake_timeout: Optional[float] = None,
        ttfb_timeout: Optional[float] = None,
        total_timeout: Optional[float] = None,
        max_response_body_size: Optional[int] = None,
        max_connections_per_session: Optional[int] = None,
        max_pending_h2_requests: Optional[int] = None,
        h2_dispatch_batch_size: Optional[int] = None,
        quic_connect_timeout: Optional[float] = None,
        read_idle_timeout: Optional[float] = None,
        max_header_count: Optional[int] = None,
        max_header_size: Optional[int] = None,
        max_headers_total_size: Optional[int] = None,
        min_transfer_rate: Optional[int] = None,
        min_transfer_rate_window: Optional[float] = None,
        h2_fallback_h1: Optional[bool] = None,
        proxy_fallback_direct: Optional[bool] = None,
        retry_on_connection_close: Optional[bool] = None,
        middleware: Optional[list[Middleware]] = None,
        ca_cert: Optional[str] = None,
        ca_cert_pem: Optional[bytes] = None,
        ca_cert_der: Optional[bytes] = None,
        verify: Optional[bool] = None,
        use_native_certs: bool = False,
        trust_anchor_advertisement: Optional[str] = None,
        trust_anchor_recovery: Optional[str] = None,
        trust_anchor_bindings: Optional[dict[str, str]] = None,
        ech_config: Optional[bytes] = None,
        dns: Optional[str | Callable[[str, int], list[str]] | _DnsResolver] = None,
        ip_family: Optional[str] = None,
        connect_to: Optional[dict[str, str]] = None,
        system_dns_cache_ttl: Optional[float] = None,
        system_dns_cache_max_entries: Optional[int] = None,
        keylog: Optional[str | os.PathLike[str] | Callable[[str], None]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        session_resumption: Optional[SessionResumptionConfig] = None,
        disable_http3: bool = False,
        quic_fingerprint: Optional[str | TlsProfile] = None,
        quic_profile: Optional[str | QuicProfile] = None,
        randomize: Optional[Randomize] = None,
        h2_data_frame_policy: Optional[H2DataFramePolicy] = None,
        require_close_notify: Optional[bool] = None,
        tls_session_resumption_policy: Optional[TlsSessionResumptionPolicy] = None,
        tls_session_cache_partition_policy: Optional[
            TlsSessionCachePartitionPolicy
        ] = None,
        tls_session_cache_ttl: Optional[float] = None,
        attempt_limits: Optional[AttemptLimits] = None,
        masque: Optional[MasqueConfig] = None,
    ) -> None:
        """Build a client with explicit fingerprints, headers, timeouts, certificates, and protocol options.

        ``dns`` picks where names are looked up: ``"system"`` (the operating
        system's resolver, the default), ``"google"``, ``"cloudflare"`` or
        ``"quad9"`` over UDP, their ``"*_https"`` DNS-over-HTTPS variants (the
        ``doh`` feature), or a DNS server of your own as ``"ip"`` (port 53) or
        ``"ip:port"``, an IPv6 address with a port in brackets
        (``"[2606:4700::1111]:53"``). A DNS server, unlike the system resolver,
        also answers HTTPS records, which is how the client learns a site's ECH
        configuration and HTTP/3 support from DNS.

        ``dns`` may also be Python code that looks names up: a function
        ``resolve(host, port)`` returning a list of addresses, each an IP,
        which takes the requested port, or ``"ip:port"``; or an object with
        that ``resolve`` method and, optionally, ``lookup_https(host)``, which
        returns ``None`` or the host's HTTPS record as a dict of any of
        ``alpn``, ``no_default_alpn``, ``target``, ``port``,
        ``ech_config_list`` (bytes), ``ipv4_hints`` and ``ipv6_hints``. The
        code must be synchronous (an ``async def`` raises ``TypeError``) and
        runs on the runtime's blocking pool; ``dns_timeout`` bounds each call,
        and ``ip_family`` filters the answers. What ``resolve`` raises becomes
        the ``__cause__`` of the request's error; a ``lookup_https`` that fails
        is logged, and counts as no record.

        ``ip_family`` restricts which address family this client connects over:
        ``"any"`` (the default) keeps the resolver's own order, which on a
        dual-stack host puts IPv6 first; ``"ipv4"`` or ``"ipv6"`` drops every
        other address, so a session cannot leave over two families and present
        two source addresses to the target. It covers every address this
        process picks — the target, a proxy's ingress, a SOCKS5 UDP relay, QUIC
        — and ``"ipv6"`` also refuses IPv4-mapped addresses. An address outside
        the family raises rather than falling back, not even to a direct
        connection under ``proxy_fallback_direct=True``. An unknown value raises
        ``ValueError``.

        It does not reach a proxy that resolves the target itself: an HTTP
        ``CONNECT`` proxy, ``socks5h`` or MASQUE handed a hostname dials it over
        whichever family it likes. ``connect_to`` hands such a proxy an address
        instead.

        ``connect_to`` dials a fixed address for an origin, as
        ``{"host:port": "ip:port"}`` (IPv6 in brackets on either side, e.g.
        ``{"[::1]:8443": "127.0.0.1:8443"}``). The URL, TLS SNI and certificate
        name, ``Host``, cookies and connection pooling keep the original host;
        through an HTTP ``CONNECT`` proxy the ``CONNECT`` line carries the
        address. It applies to direct, proxied and QUIC connections and takes
        precedence over Alt-Svc / SVCB endpoints, never to the proxy's own
        address. The mapping is fixed — nothing re-resolves or refreshes it. A
        malformed entry, a zero port, the same origin listed twice, or an
        address ``ip_family`` excludes raises ``ValueError``.

        ``http1_title_case_headers`` picks the casing of HTTP/1.1 header names:
        ``None`` or ``True`` sends ``Content-Type``, ``False`` sends
        ``content-type``, including generated headers (``content-length``),
        except for ``Host``, which keeps its capital ``H`` in either mode.
        It covers ordinary and streaming requests,
        preconnected connections and WebSocket handshakes. The spelling a header
        was given in is not kept, and HTTP/2 and HTTP/3 always send lowercase
        names.

        The timeouts are in seconds. Left out, ``dns_timeout`` is 5,
        ``tcp_connect_timeout``, ``tls_handshake_timeout`` and
        ``quic_connect_timeout`` are 10, ``ttfb_timeout`` (until the response
        headers) is 30 and ``total_timeout`` is 120, while
        ``read_idle_timeout``, how long a response body may go without
        anything arriving, is off. ``total_timeout``, or a request's
        ``timeout=``, bounds the whole request: connecting, redirects, retries
        and their backoff, and reading the body, a streamed one included, so a
        download that may take longer needs a deadline that fits it.
        ``math.inf`` turns any of these deadlines off.

        A client caches the TLS sessions of its connections and resumes them
        on later ones, as a browser does, over TLS 1.2 (by ticket or session
        ID) and TLS 1.3 and QUIC (by ticket); a fatal TLS error drops a
        session. ``tls_session_cache_ttl`` sets how many seconds a cached
        session lives, for all three: by default an hour for TLS 1.2, counted
        from its first full handshake, and seven days for TLS 1.3, which is
        also the most it can be. A shorter lifetime from the server still
        wins, and ``0`` caches nothing. To turn the cache off, pass
        ``tls_session_resumption_policy=TlsSessionResumptionPolicy.DISABLED``.

        ``attempt_limits`` caps, for each request of this client, the HTTP
        submissions beyond the first and its redirects, and the connections it
        starts; see ``AttemptLimits``. A session or request can only lower it.

        ``h2_fallback_h1`` and ``retry_on_connection_close`` are off unless
        set to ``True``: an HTTP/2 connection that fails is not retried over
        HTTP/1.1, whose fingerprint differs from the browser's, and a request
        whose pooled connection the server has closed fails instead of going
        out again on a new one. Neither overrides the method's idempotency or a
        body that cannot be sent twice. HTTP/2 forbids the connection-specific
        headers ``Connection``, ``Keep-Alive``, ``Proxy-Connection``,
        ``Transfer-Encoding``, ``Upgrade`` and a ``TE`` other than
        ``trailers``: given one, a request over HTTP/2 still sends it and logs
        a warning, and a strict server fails the request.

        ``quic_fingerprint`` is the ClientHello sent inside QUIC, which for
        Chrome differs from the one it sends over TCP: a ``TlsProfile``, or a
        name. A preset's name stands for the one that preset sends over QUIC,
        so ``"chrome_158"`` is ``TlsProfile.chrome_158_quic()``, as
        ``Client.chrome_158()`` sends it, and a preset without a QUIC
        ClientHello of its own (Chrome 131, Firefox, Safari) gives its TLS
        profile. The QUIC-TLS presets can be named too, as
        ``"chrome_158_quic"``. Left out, HTTP/3 reuses the TLS profile.

        ``masque`` configures the hop to a ``masque://`` proxy (requires the
        ``masque`` feature). It is independent of ``verify`` and ``ca_cert*``,
        which only govern the tunneled connection to the origin.

        ``trust_anchor_advertisement``, ``trust_anchor_recovery`` and
        ``trust_anchor_bindings`` negotiate Trust Anchor Identifiers
        (draft-ietf-tls-trust-anchor-ids): IDs of the roots a client accepts,
        which a ClientHello carries in extension ``0xca34``. Only the Chrome 152
        to 159 profiles have that extension; a profile without it refuses
        ``"trusted"`` and ``"once"``. ``"profile"``, the default, sends the IDs
        the TLS profile lists, in its order; ``"trusted"`` sends the sorted IDs
        of the roots this client trusts instead. ``trust_anchor_recovery="once"``
        dials once more when a server lists the IDs it can serve and then its
        certificate chain fails to verify, or it ends the handshake: the second
        connection asks for the first of those IDs this client trusts. It needs
        ``verify`` on and cannot be combined with ``proxy_fallback_direct=True``;
        ``"disabled"`` is the default. A second connection that fails too raises
        the error of its cause, with a message beginning ``trust anchor recovery
        failed``, and is not retried. ``trust_anchor_bindings`` maps more IDs, in
        hex, to the :func:`trust_anchor_identity` of roots loaded with
        ``ca_cert*``; the bundled IDs of the Mozilla roots need no binding. None
        of this changes which certificates are trusted. A setting upstream
        rejects raises ``ValueError``.
        """
    @staticmethod
    def chrome_131() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_144() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_145() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_146() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_147() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_148() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_149() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_150() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_151() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_152() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_153() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_154() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_155() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_156() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_157() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_158() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def chrome_159() -> BlockingClient:
        """Create a client with Chrome's TLS/HTTP2/TCP and optional HTTP3 fingerprints."""
    @staticmethod
    def firefox_133() -> BlockingClient:
        """Create a client preconfigured with this browser's TLS/HTTP2/TCP fingerprint."""
    @staticmethod
    def firefox_147() -> BlockingClient:
        """Create a client preconfigured with this browser's TLS/HTTP2/TCP fingerprint."""
    @staticmethod
    def firefox_156() -> BlockingClient:
        """Create a client preconfigured with this browser's TLS/HTTP2/TCP fingerprint.

        TLS and HTTP/2 only: like the other Firefox presets it configures no
        QUIC profile, so HTTP/3 is not attempted with Firefox's fingerprint.
        """
    @staticmethod
    def safari_18() -> BlockingClient:
        """Create a client preconfigured with this browser's TLS/HTTP2/TCP fingerprint."""
    @staticmethod
    def safari_26() -> BlockingClient:
        """Create a client preconfigured with this browser's TLS/HTTP2/TCP fingerprint."""
    @staticmethod
    def from_preset_json(
        json: str | bytes,
        *,
        tcp_fingerprint: Optional[str | TcpFingerprint] = None,
    ) -> BlockingClient:
        """A client built from a complete profile bundle, lkrequest's v2 preset
        JSON as :func:`export_preset_json` writes it: the TLS, QUIC TLS, HTTP/2
        and QUIC profiles, the header and cookie order, the protocol policy and
        the TLS session-cache partitioning, as a ``BlockingClient.<name>()`` preset
        has them. A bundle has no TCP fingerprint; give one as
        ``tcp_fingerprint``, or the client has none, as ``BlockingClient()``.

        Upstream validates the bundle as it reads it, within limits of its own
        (1 MiB, nesting depth and the like). A bundle it refuses raises
        ``ValueError`` naming the reason (``InvalidJson``, ``UnknownField``,
        ``InvalidProfile``, …) and the JSON pointer of the value at fault,
        such as ``UnknownField at /runtime/surprise``.
        """
    @staticmethod
    def from_preset_file(
        path: str | os.PathLike[str],
        *,
        tcp_fingerprint: Optional[str | TcpFingerprint] = None,
    ) -> BlockingClient:
        """``from_preset_json()`` for the bundle in the file at ``path``, a
        regular file of at most 1 MiB. A file that cannot be read raises
        ``ValueError`` too."""
    def session(
        self,
        *,
        proxy: Optional[str | ProxyConfig] = None,
        max_redirects: Optional[int] = None,
        allow_redirects: bool = True,
        http1_only: bool = False,
        http2_only: bool = False,
        http3_only: bool = False,
        http3_with_fallback: bool = False,
        retry: Optional[
            ExponentialBackoff | FixedInterval | Callable[..., Optional[float]]
        ] = None,
        middleware: Optional[list[Middleware]] = None,
        accept_encoding: Optional[AcceptEncoding] = None,
        ech_config: Optional[bytes] = None,
        max_connections: Optional[int] = None,
        idle_timeout: Optional[float] = None,
        on_request: Optional[Callable[..., Any]] = None,
        on_response: Optional[Callable[..., Any]] = None,
        protocol_policy: Optional[ProtocolPolicy] = None,
        http_intent: Optional[HttpIntent] = None,
        broken_quic_policy: Optional[BrokenQuicPolicy | BrokenQuicConfig] = None,
        h3_retry_mode: Optional[H3RetryMode] = None,
        header_order: Optional[list[str]] = None,
        h3_header_order: Optional[list[str]] = None,
        cookie_order: Optional[list[str]] = None,
        https_only: bool = False,
        hsts: Optional[Hsts] = None,
        base_url: Optional[str] = None,
        network_partition_context: Optional[NetworkPartitionContext] = None,
        attempt_limits: Optional[AttemptLimits] = None,
    ) -> BlockingSession:
        """Create a new session, optionally overriding proxy, retry, protocol, and hook settings.

        ``proxy`` takes a URL or a ``ProxyConfig``; a URL that does not parse
        raises ``ValueError`` rather than leaving the session without a proxy.

        A ``retry`` callable is called as ``retry(attempt, error, status)``,
        with the error's message or ``None`` and the response status or
        ``None``, and returns the seconds to wait before the next attempt, or
        ``None`` to stop. One that also takes ``exception=`` (or ``**kwargs``)
        is given the exception the failure raises, with its ``retryable``,
        ``phase`` and other attributes, or ``None`` when it is the status that
        is being retried.

        Set ``allow_redirects=False`` to stop following 3xx redirects and return
        the redirect response as-is; it takes precedence over ``max_redirects``.
        (Note: ``max_redirects=0`` instead raises ``TooManyRedirectsError`` on the
        first redirect, so use ``allow_redirects=False`` to inspect a 3xx response.)
        """
    def fingerprint_info(self) -> dict[str, Any]:
        """Return a dict describing the client's active TLS/HTTP2/TCP fingerprint."""
    @property
    def h2_dispatch_batch_size(self) -> int:
        """Ready HTTP/2 requests coalesced into one driver write turn (default 1)."""

    @property
    def http1_title_case_headers(self) -> bool:
        """Whether HTTP/1.1 header names use Title-Case (default True); ``Host`` stays capitalized in either mode."""

    @property
    def require_close_notify(self) -> bool:
        """Whether a bare socket EOF without TLS ``close_notify`` is treated as an error."""

    @property
    def tls_session_resumption_policy(self) -> TlsSessionResumptionPolicy:
        """The TLS session-ticket resumption policy in effect for this client."""
    @property
    def tls_session_cache_ttl(self) -> Optional[float]:
        """The lifetime ``tls_session_cache_ttl`` gives cached sessions, in
        seconds, or ``None`` for the defaults: an hour for TLS 1.2, seven days
        for TLS 1.3 and QUIC."""
    @property
    def tls_session_cache_enabled(self) -> bool:
        """Whether sessions are cached for resumption: ``False`` under
        ``TlsSessionResumptionPolicy.DISABLED`` or a lifetime of zero."""
    @property
    def attempt_limits(self) -> AttemptLimits:
        """The ``attempt_limits`` this client was given."""
    @property
    def effective_attempt_limits(self) -> dict[str, Any]:
        """The limits its sessions start from: ``extra_http_attempts`` and
        ``connect_attempts``, ``None`` for no cap, each with the scope that set
        it (``extra_http_scope``, ``connect_scope``: ``"client"`` or ``None``)."""
    # What the client was built with, a preset applied: mostly under the name
    # of the constructor argument that sets each.
    @property
    def tls_profile(self) -> TlsProfile:
        """The TLS profile its ClientHello is built from."""
    @property
    def h2_profile(self) -> H2Profile: ...
    @property
    def tcp_fingerprint(self) -> Optional[TcpFingerprint]:
        """``None`` leaves sockets as the OS sets them up."""
    @property
    def default_headers(self) -> list[tuple[str, str]]:
        """The default headers, names lowercased, in the order they go out
        wherever ``header_order`` does not place them."""
    @property
    def header_order(self) -> Optional[list[str]]: ...
    @property
    def h3_header_order(self) -> Optional[list[str]]: ...
    @property
    def cookie_order(self) -> Optional[list[str]]: ...
    @property
    def timeouts(self) -> dict[str, Optional[float]]:
        """``dns_timeout``, ``tcp_connect_timeout``, ``tls_handshake_timeout``,
        ``ttfb_timeout``, ``total_timeout``, ``quic_connect_timeout`` and
        ``read_idle_timeout``, in seconds, the defaults included; ``None``
        where that deadline is off."""
    @property
    def resource_limits(self) -> dict[str, Any]:
        """``max_response_body_size``, ``max_connections_per_session`` (``None``
        for no cap), ``max_header_count``, ``max_header_size``,
        ``max_headers_total_size``, ``min_transfer_rate`` and
        ``min_transfer_rate_window`` (seconds), the defaults included."""
    @property
    def protocol_policy(self) -> ProtocolPolicy:
        """The protocol policy its sessions start from."""
    @property
    def verify(self) -> bool: ...
    @property
    def ip_family(self) -> str:
        """``"any"``, ``"ipv4"`` or ``"ipv6"``."""
    @property
    def h2_fallback_h1(self) -> bool: ...
    @property
    def proxy_fallback_direct(self) -> bool: ...
    @property
    def retry_on_connection_close(self) -> bool: ...
    @property
    def max_pending_h2_requests(self) -> Optional[int]: ...
    @property
    def ech_config(self) -> Optional[bytes]: ...
    def randomize_fingerprint(
        self,
        *,
        shuffle_extensions: bool = True,
    ) -> BlockingClient:
        """Return a copy of this client whose TLS profile shuffles its extensions per connection.

        Everything else carries over: the copy is built again from the same
        options, or the same preset, with only the TLS profile's
        ``randomization`` replaced (``shuffle_extensions=False`` sets it
        explicitly off). A CA file named by ``ca_cert`` is read again.
        """
    def check_proxy(
        self,
        proxy: str | ProxyConfig,
        target_host: str = "www.google.com",
        target_port: int = 443,
        timeout: float = 5.0,
    ) -> float:
        """As ``Client.check_proxy()``, blocking until the check is done."""
    def get(self, url: str, **kwargs: Any) -> Response:
        """``session().get(url, **kwargs)``: a GET from a session of its own.

        Takes what ``BlockingSession.get()`` takes. The session is made for the
        call and dropped after it, so no connection or cookie is kept from one
        call to the next, and the options of ``session()`` (``proxy``,
        ``retry``, ``hsts``, ...) keep their defaults. For more than one
        request, make a session.
        """
    def post(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().post(url, **kwargs)``."""
    def put(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().put(url, **kwargs)``."""
    def delete(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().delete(url, **kwargs)``."""
    def head(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().head(url, **kwargs)``."""
    def patch(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().patch(url, **kwargs)``."""
    def options(self, url: str, **kwargs: Any) -> Response:
        """As ``get()``, for ``session().options(url, **kwargs)``."""

# ---------------------------------------------------------------------------
# Session Pool
# ---------------------------------------------------------------------------

class SessionPool:
    """Async pool of sessions over a set of proxies, with rotation and bad-session handling.

    ``proxies``, ``rotation``, ``bad_proxy_config``, ``health_check`` and
    ``proxy_buffer`` work as they do in ``ProxyPool``, a function included;
    ``max_sessions`` is its ``max_proxies``.
    """

    def __init__(
        self,
        client: Client,
        proxies: Iterable[str | ProxyConfig] | Callable[[], str | ProxyConfig],
        *,
        max_sessions: Optional[int] = None,
        idle_timeout: Optional[float] = None,
        rotation: Optional[str] = None,
        bad_proxy_config: Optional[BadProxyConfig] = None,
        health_check: Optional[HealthCheckConfig] = None,
        proxy_buffer: Optional[int] = None,
    ) -> None: ...
    async def acquire(self) -> SessionGuard:
        """Acquire a session guard for use as an async context manager.

        Raises what a ``proxies`` function raised, as ``ProxyPool.acquire()`` does.
        """
    async def acquire_fresh(self, bad_guard: SessionGuard) -> SessionGuard:
        """Replace a bad session with a fresh one and return its guard."""
    async def mark_bad(self, session_guard: SessionGuard) -> None:
        """Mark the guarded session as bad so it is not reused."""
    async def stats(self) -> SessionPoolStats:
        """Return current session pool statistics."""

class SessionGuard:
    """Async context manager yielding a pooled ``Session`` and returning it on exit."""

    @property
    def session(self) -> Session: ...  # type: ignore[override]
    async def __aenter__(self) -> Session: ...
    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool: ...

class BlockingSessionPool:
    """Synchronous pool of sessions over a set of proxies, with rotation and bad-session handling.

    Takes the same arguments as ``SessionPool``.
    """

    def __init__(
        self,
        client: BlockingClient,
        proxies: Iterable[str | ProxyConfig] | Callable[[], str | ProxyConfig],
        *,
        max_sessions: Optional[int] = None,
        idle_timeout: Optional[float] = None,
        rotation: Optional[str] = None,
        bad_proxy_config: Optional[BadProxyConfig] = None,
        health_check: Optional[HealthCheckConfig] = None,
        proxy_buffer: Optional[int] = None,
    ) -> None: ...
    def acquire(self) -> BlockingSessionGuard:
        """Acquire a session guard for use as a context manager.

        Raises what a ``proxies`` function raised, as ``ProxyPool.acquire()`` does.
        """
    def acquire_fresh(self, bad_guard: BlockingSessionGuard) -> BlockingSessionGuard:
        """Replace a bad session with a fresh one and return its guard."""
    def mark_bad(self, session_guard: BlockingSessionGuard) -> None:
        """Mark the guarded session as bad so it is not reused."""
    def stats(self) -> SessionPoolStats:
        """Return current session pool statistics."""

class BlockingSessionGuard:
    """Context manager yielding a pooled ``BlockingSession`` and returning it on exit."""

    @property
    def session(self) -> BlockingSession: ...
    def __enter__(self) -> BlockingSession: ...
    def __exit__(
        self,
        exc_type: Optional[type] = None,
        exc_val: Optional[BaseException] = None,
        exc_tb: Optional[Any] = None,
    ) -> bool: ...

# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

class MetricsCollector:
    """Collects Prometheus-style request metrics; returned by ``enable_metrics()``."""

    def snapshot(self) -> dict[str, Any]:
        """Return a dict snapshot of the collected metrics."""
    def prometheus_text(self) -> str:
        """Render the collected metrics in Prometheus exposition format."""
    def reset(self) -> None:
        """Reset all collected metrics to zero."""

# ---------------------------------------------------------------------------
# Fingerprint configuration
# ---------------------------------------------------------------------------

class ExtType:
    """Numeric constants for TLS extension types used when building an ``ExtensionSpec``."""

    SNI: int
    EC_POINT_FORMATS: int
    SUPPORTED_GROUPS: int
    SESSION_TICKET: int
    ENCRYPT_THEN_MAC: int
    EXTENDED_MASTER_SECRET: int
    SIGNATURE_ALGORITHMS: int
    SUPPORTED_VERSIONS: int
    PSK_KEY_EXCHANGE_MODES: int
    KEY_SHARE: int
    ALPN: int
    STATUS_REQUEST: int
    SIGNED_CERTIFICATE_TIMESTAMP: int
    COMPRESS_CERTIFICATE: int
    APPLICATION_SETTINGS: int
    APPLICATION_SETTINGS_NEW: int
    RENEGOTIATION_INFO: int
    DELEGATED_CREDENTIALS: int
    RECORD_SIZE_LIMIT: int
    PADDING: int
    COOKIE: int
    PRE_SHARED_KEY: int
    ENCRYPTED_CLIENT_HELLO: int
    TRUST_ANCHOR_IDS: int

class ExtensionSpec:
    """Specification of a single TLS extension within a ``TlsProfile``."""

    def __init__(
        self,
        extension_type: int,
        *,
        source: str = "auto",
        raw_data: Optional[str] = None,
        trust_anchor_ids: Optional[list[str]] = None,
        shuffle: bool = False,
    ) -> None: ...
    @property
    def extension_type(self) -> int: ...
    @property
    def source(self) -> str: ...
    @property
    def trust_anchor_ids(self) -> Optional[list[str]]:
        """Hex trust-anchor identifiers when ``source='trust_anchor_ids'``, else None."""

    @property
    def shuffle(self) -> Optional[bool]:
        """Whether the identifiers are reshuffled on every new handshake (a HelloRetryRequest retry resends the first order), else None."""

class GreaseConfig:
    """Controls which TLS ClientHello fields receive GREASE values."""

    def __init__(
        self,
        *,
        cipher_suite: bool = False,
        extensions: bool = False,
        supported_groups: bool = False,
        supported_versions: bool = False,
        signature_algorithms: bool = False,
        key_share: bool = False,
    ) -> None: ...

class PaddingStrategy:
    """TLS ClientHello padding strategy (block alignment, fixed target, or none)."""

    @staticmethod
    def block_align(min_length: int, block_size: int) -> PaddingStrategy:
        """Pad to a multiple of ``block_size`` (at least ``min_length``)."""
    @staticmethod
    def fixed_target(target_length: int) -> PaddingStrategy:
        """Pad up to a fixed target length."""
    @staticmethod
    def no_padding() -> PaddingStrategy:
        """Disable padding."""

class EchMode:
    """The ECH extension (0xFE0D) a ``TlsProfile`` sends, passed as ``TlsProfile(ech=...)``."""

    @staticmethod
    def grease(
        *,
        kdf_id: int = 1,
        aead_id: int = 1,
        enc_length: int = 32,
        payload_length_min: Optional[int] = None,
        payload_length_max: Optional[int] = None,
    ) -> EchMode:
        """ECH GREASE, which browsers send to a site they have no ECH
        configuration for: an extension that looks real and matches no server.

        The defaults are Chrome's HPKE suite (HKDF-SHA256, AES-128-GCM) and
        ``enc`` length. Without a payload length the payload follows the host
        name; Chrome keeps it from 128 to 224 bytes, Firefox at 240. A minimum
        above the maximum raises ``ValueError``.
        """
    @staticmethod
    def real(ech_config_list: bytes) -> EchMode:
        """Real ECH: the inner ClientHello encrypted with ``ech_config_list``, an
        ECHConfigList as a site's DNS HTTPS record carries it."""
    @staticmethod
    def disabled() -> EchMode:
        """No ECH extension."""

class RandomizationConfig:
    """Configures fingerprint randomization, such as shuffling TLS extensions."""

    def __init__(
        self,
        *,
        shuffle_extensions: bool = False,
    ) -> None: ...

class TlsProfile:
    """Fully programmable TLS fingerprint (cipher suites, extensions, groups, etc.); supports presets and JSON serialization."""

    def __init__(
        self,
        name: str,
        *,
        cipher_suites: Optional[list[int]] = None,
        extensions: Optional[list[ExtensionSpec]] = None,
        supported_groups: Optional[list[int]] = None,
        signature_algorithms: Optional[list[int]] = None,
        key_share_curves: Optional[list[int]] = None,
        alpn_protocols: Optional[list[str]] = None,
        tls_min_version: Optional[str] = None,
        tls_max_version: Optional[str] = None,
        ec_point_formats: Optional[list[int]] = None,
        compression_methods: Optional[list[int]] = None,
        grease: Optional[GreaseConfig] = None,
        padding: Optional[PaddingStrategy] = None,
        alps_protocols: Optional[list[str]] = None,
        compress_cert_algorithms: Optional[list[int]] = None,
        record_size_limit: Optional[int] = None,
        delegated_credentials_sig_algs: Optional[list[int]] = None,
        session_id_length: int = 32,
        randomization: Optional[RandomizationConfig] = None,
        tls_client_hello_style: Optional[str] = None,
        ech: Optional[EchMode] = None,
        ech_outer_extensions: Optional[list[int]] = None,
    ) -> None:
        """``tls_client_hello_style`` is the TLS stack the ClientHello copies,
        for the rules no list can say, such as where GREASE goes and which
        extensions may be permuted: ``"generic"`` (the default, none of them),
        ``"chromium_boringssl"``, ``"firefox_nss"``, ``"safari_cfnetwork"`` or
        ``"java_jsse"``; anything else raises ``ValueError``.

        ``ech`` is the ECH extension to send, an ``EchMode``; without it none is
        sent unless ``extensions`` carries one. ``ech_outer_extensions`` lists
        the extension types an inner ClientHello compresses under real ECH;
        without it, ``key_share`` (51) alone.

        ``TlsProfile.from_json()`` takes all three as well.
        """
    @staticmethod
    def chrome_131() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def chrome_144() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def chrome_145() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def chrome_146() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def chrome_147() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def chrome_148() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def chrome_149() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def chrome_150() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def chrome_151() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def chrome_152() -> TlsProfile:
        """Chrome 152: first Chromium preset that GREASEs ``signature_algorithms`` and carries shuffled trust-anchor IDs."""
    @staticmethod
    def chrome_153() -> TlsProfile:
        """Chrome 153: Chrome 152's shape with the shuffled trust-anchor list narrowed from 32 identifiers to 28."""
    @staticmethod
    def chrome_154() -> TlsProfile:
        """Chrome 154: the capture kept Chrome 153's TLS shape; only the profile name differs."""
    @staticmethod
    def chrome_155() -> TlsProfile:
        """Chrome 155: the capture kept Chrome 154's TLS shape, but its trust-anchor IDs go out in one fixed, sorted order instead of shuffled on every handshake."""
    @staticmethod
    def chrome_156() -> TlsProfile:
        """Chrome 156: the capture kept Chrome 155's TLS shape, sorted trust-anchor IDs included; only the profile name differs."""
    @staticmethod
    def chrome_157() -> TlsProfile:
        """Chrome 157: the capture kept Chrome 156's TLS shape, sorted trust-anchor IDs included; only the profile name differs."""
    @staticmethod
    def chrome_158() -> TlsProfile:
        """Chrome 158: the capture kept Chrome 157's TLS shape, sorted trust-anchor IDs included; only the profile name differs."""
    @staticmethod
    def chrome_159() -> TlsProfile:
        """Chrome 159: the capture kept Chrome 158's TLS shape, sorted trust-anchor IDs included; only the profile name differs."""
    @staticmethod
    def chrome_146_quic() -> TlsProfile:
        """Chrome 146 QUIC-TLS preset (the ClientHello sent inside QUIC), for ``Client(quic_fingerprint=...)``."""
    @staticmethod
    def chrome_150_quic() -> TlsProfile:
        """Chrome 150 QUIC-TLS preset, for ``Client(quic_fingerprint=...)``."""
    @staticmethod
    def chrome_151_quic() -> TlsProfile:
        """Chrome 151 QUIC-TLS preset: Chrome 150's QUIC ClientHello without the three ML-DSA signature algorithms."""
    @staticmethod
    def chrome_152_quic() -> TlsProfile:
        """Chrome 152 QUIC-TLS preset, for ``Client(quic_fingerprint=...)``."""
    @staticmethod
    def chrome_153_quic() -> TlsProfile:
        """Chrome 153 QUIC-TLS preset: keeps the nine classic signature algorithms (no ML-DSA) and sends no TLS GREASE slots."""
    @staticmethod
    def chrome_154_quic() -> TlsProfile:
        """Chrome 154 QUIC-TLS preset: Chrome 153's QUIC ClientHello, for ``Client(quic_fingerprint=...)``."""
    @staticmethod
    def chrome_155_quic() -> TlsProfile:
        """Chrome 155 QUIC-TLS preset: Chrome 154's QUIC ClientHello with the trust-anchor IDs in a fixed, sorted order, for ``Client(quic_fingerprint=...)``."""
    @staticmethod
    def chrome_156_quic() -> TlsProfile:
        """Chrome 156 QUIC-TLS preset: Chrome 155's QUIC ClientHello, for ``Client(quic_fingerprint=...)``."""
    @staticmethod
    def chrome_157_quic() -> TlsProfile:
        """Chrome 157 QUIC-TLS preset: Chrome 156's QUIC ClientHello, for ``Client(quic_fingerprint=...)``."""
    @staticmethod
    def chrome_158_quic() -> TlsProfile:
        """Chrome 158 QUIC-TLS preset: Chrome 157's QUIC ClientHello, for ``Client(quic_fingerprint=...)``."""
    @staticmethod
    def chrome_159_quic() -> TlsProfile:
        """Chrome 159 QUIC-TLS preset: Chrome 158's QUIC ClientHello, for ``Client(quic_fingerprint=...)``."""
    @staticmethod
    def firefox_133() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def firefox_147() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def firefox_156() -> TlsProfile:
        """Firefox 156: drops two ECDSA CBC suites and both FFDHE groups from Firefox 147; ECH GREASE uses AES-128-GCM with a fixed 240-byte payload."""
    @staticmethod
    def safari_18() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def safari_26() -> TlsProfile:
        """TLS fingerprint preset for this browser version."""
    @staticmethod
    def from_json(json_str: str) -> TlsProfile:
        """Build a TlsProfile from a JSON string.

        JSON holding a strict ClientHello mirror template, as ``to_json()``
        writes a ``TlsMirror``'s profile, raises ``ValueError``: a template
        belongs to its capture and host, so prepare it with ``TlsMirror``.
        """
    @staticmethod
    def from_json_file(path: str) -> TlsProfile:
        """Build a TlsProfile from a JSON file path, refusing a mirror
        template as ``from_json()`` does."""
    @staticmethod
    def from_client_hello(data: bytes, *, name: str = "captured") -> TlsProfile:
        """Build a TlsProfile from one captured ClientHello.

        ``data`` is exactly one ClientHello: the bare handshake message, or
        the complete TLS records it was sent in, one or several. A truncated
        ClientHello, or bytes after one, raises ``ValueError``, so cut its
        records out of a TCP payload first, as ``lkrequest.pcap`` does.
        ``extract()`` builds the same profile and also says what one capture
        cannot establish.
        """
    @staticmethod
    def extract(data: bytes, *, name: str = "captured") -> TlsProfileExtraction:
        """Take one captured ClientHello apart: an editable profile, the
        fields it was built from and what one capture cannot establish.

        ``data`` is what ``from_client_hello()`` takes, and the profile is the
        one it builds, except that the Trust Anchor IDs extension holds the
        IDs as a list, in their captured order, as a preset's does, where
        ``from_client_hello()`` keeps the extension's bytes. Read
        ``requires_review`` before reusing the profile: one ClientHello does
        not show whether its extensions are shuffled per connection, how its
        padding varies or whether its ECH is GREASE.
        """
    def to_json(self) -> str:
        """Serialize this profile to a JSON string."""
    def to_dict(self) -> dict[str, Any]:
        """Serialize this profile to a dict."""
    @property
    def name(self) -> str: ...
    @property
    def cipher_suites(self) -> list[int]: ...
    @property
    def supported_groups(self) -> list[int]: ...
    @property
    def signature_algorithms(self) -> list[int]: ...
    @property
    def alpn_protocols(self) -> list[str]: ...

class TlsProfileExtraction:
    """One captured ClientHello taken apart by ``TlsProfile.extract()``."""

    @property
    def profile(self) -> TlsProfile:
        """The editable profile, a fresh copy on every access.

        It sends the captured extensions in their captured order on every
        connection, with the ``"generic"`` ClientHello style and the default
        session resumption, since one capture establishes none of these;
        ``requires_review`` lists them.
        """
    @property
    def observed(self) -> dict[str, Any]:
        """The ClientHello's fields as captured, GREASE values and extension
        order included: ``protocol_version``, ``session_id_length``,
        ``cipher_suites`` and ``compression_methods`` as ints, and
        ``extensions`` as ``{"extension_type": int, "data": bytes}`` dicts.
        """
    @property
    def requires_review(self) -> list[dict[str, str]]:
        """What one capture cannot establish, as ``{"field": ..., "reason":
        ...}`` dicts, each naming a profile field and why it needs review."""

class TlsMirror:
    """A captured ClientHello prepared to be sent again as it was, its key
    shares aside, on new TCP connections to the host it was captured for.

    ``data`` is one captured ClientHello, as ``TlsProfile.extract()`` takes
    it, and ``hostname`` the host the client will connect to, which must be
    the SNI in the capture. Pass ``profile`` to ``tls_profile=``: every
    handshake then sends the captured bytes, ClientRandom, session ID, GREASE
    values, padding and extension order included, except the public keys of
    the key shares, which are generated afresh with private keys the TLS
    engine keeps. Certificates are verified as usual. Every connection sends
    the same ClientRandom and session ID, so a server can link them.

    ``scope="initial_records"`` also keeps the captured TLS record headers
    and fragmentation, and so needs ``data`` as records rather than a bare
    handshake. ``client_hello_style`` names the TLS stack whose handshake
    rules apply, as ``TlsProfile(tls_client_hello_style=...)`` does. A
    capture with ECH needs ``confirmed_ech_grease=True``, to be given only
    when other evidence shows that its ECH is GREASE, and an extension
    lkrequest does not know needs its type in ``confirmed_static_extensions``.

    Raises ``ValueError`` for a capture strict mirroring cannot send, such as
    one offering a pre-shared key or early data, one with delegated
    credentials or one whose SNI is not ``hostname``. A client given the
    profile with ``trust_anchor_*`` options raises ``ValueError``, and fails
    a request that would change the ClientHello: one to another host, one
    over an ``http1_only`` session, whose ALPN differs from the capture's, or
    one with ``randomize=`` or session resumption turned on. As
    ``quic_fingerprint=`` it fails every HTTP/3 connection, and a server that
    answers with a HelloRetryRequest fails the handshake.
    """

    def __init__(
        self,
        data: bytes,
        hostname: str,
        *,
        name: str = "mirror",
        scope: str = "client_hello",
        client_hello_style: Optional[str] = None,
        confirmed_ech_grease: bool = False,
        confirmed_static_extensions: Optional[list[int]] = None,
    ) -> None: ...
    @property
    def profile(self) -> TlsProfile:
        """The profile that sends the capture, for ``tls_profile=``, a fresh
        copy on every access."""
    @property
    def report(self) -> dict[str, Any]:
        """What preparing the mirror established: ``requested_scope``,
        ``source_has_records``, and ``allowed_changes``, the byte ranges a
        handshake may change, as ``{"field", "offset", "length", "reason"}``
        dicts whose offsets count from the start of the handshake message."""
    def verify_outbound(self, data: bytes) -> dict[str, Any]:
        """Check what a client sent on a connection against the capture.

        Returns ``verified_scope``, ``changed_offsets``, the handshake offsets
        whose bytes differ, and ``report``. Raises ``ValueError`` if the bytes
        differ outside ``report["allowed_changes"]``, or, with
        ``scope="initial_records"``, if their records differ from the
        capture's or ``data`` is a bare handshake.
        """

class H2Setting:
    """A single HTTP/2 SETTINGS entry, keyed by string name or numeric id."""

    def __init__(self, id: str | int, value: int) -> None: ...
    @property
    def value(self) -> int: ...

class HeadersPriority:
    """HTTP/2 priority info (stream dependency, weight, exclusive flag) for the HEADERS frame."""

    def __init__(
        self, stream_dependency: int, weight: int, exclusive: bool
    ) -> None: ...

class PriorityFrame:
    """An HTTP/2 PRIORITY frame definition for a given stream."""

    def __init__(
        self, stream_id: int, dependency: int, weight: int, exclusive: bool
    ) -> None: ...

class PriorityConfig:
    """HTTP/2 priority strategy (urgency weights, stream dependency policy, defaults).

    ``stream_dep_policy`` is ``"flat"`` (every stream depends on stream 0),
    ``"chain"`` (each stream depends on the previous one the client opened,
    closed or not) or ``"priority_chain"`` (Chrome's: each stream depends on the
    newest still-active stream of equal or higher priority; finished streams
    leave the chain).
    """

    def __init__(
        self,
        *,
        urgency_weights: Optional[list[int]] = None,
        exclusive: bool = False,
        stream_dep_policy: str = "flat",
        auto_priority_header: bool = False,
        default_urgency: int = 3,
        default_incremental: bool = False,
    ) -> None: ...
    @staticmethod
    def default_config() -> PriorityConfig:
        """Return the library's default priority configuration."""
    @staticmethod
    def chrome() -> PriorityConfig:
        """Priority configuration matching Chrome (``"priority_chain"`` dependencies)."""
    @staticmethod
    def firefox() -> PriorityConfig:
        """Priority configuration matching Firefox."""
    @staticmethod
    def safari18() -> PriorityConfig:
        """Priority configuration matching Safari 18."""
    @staticmethod
    def safari26() -> PriorityConfig:
        """Priority configuration matching Safari 26."""
    @property
    def urgency_weights(self) -> Optional[list[int]]: ...
    @property
    def exclusive(self) -> bool: ...
    @property
    def stream_dep_policy(self) -> str: ...
    @property
    def auto_priority_header(self) -> bool: ...
    @property
    def default_urgency(self) -> int: ...
    @property
    def default_incremental(self) -> bool: ...

class H2Profile:
    """Programmable HTTP/2 fingerprint (SETTINGS, window update, pseudo-header order, priority); supports presets and JSON."""

    def __init__(
        self,
        settings: list[H2Setting],
        window_update: int,
        pseudo_header_order: list[str],
        *,
        headers_priority: Optional[HeadersPriority] = None,
        priority_frames: Optional[list[PriorityFrame]] = None,
        priority_config: Optional[PriorityConfig] = None,
        initial_stream_id: int = 1,
    ) -> None:
        """``initial_stream_id`` is the ID of the first request stream opened on
        a connection: an odd number up to 2**31 - 1 (``ValueError`` otherwise)."""
    @property
    def priority_config(self) -> PriorityConfig: ...
    @property
    def initial_stream_id(self) -> int:
        """The ID of the first request stream opened on a connection."""
    @staticmethod
    def chrome_131() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def chrome_144() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def chrome_145() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def chrome_146() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def chrome_147() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def chrome_148() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def chrome_149() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def chrome_150() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def chrome_151() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def chrome_152() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version (retains Chrome 151's shape)."""
    @staticmethod
    def chrome_153() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version (the Chrome 153 capture reproduced Chrome 152's shape)."""
    @staticmethod
    def chrome_154() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version (unchanged from Chrome 153)."""
    @staticmethod
    def chrome_155() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version (unchanged from Chrome 154)."""
    @staticmethod
    def chrome_156() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version (unchanged from Chrome 155)."""
    @staticmethod
    def chrome_157() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version (unchanged from Chrome 156)."""
    @staticmethod
    def chrome_158() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version (unchanged from Chrome 157)."""
    @staticmethod
    def chrome_159() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version (unchanged from Chrome 158)."""
    @staticmethod
    def firefox_133() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def firefox_147() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def firefox_156() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version (Firefox 147's SETTINGS, window and
        pseudo-header order; the first request opens stream 3 and navigation HEADERS carry weight 41)."""
    @staticmethod
    def safari_18() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def safari_26() -> H2Profile:
        """HTTP/2 fingerprint preset for this browser version."""
    @staticmethod
    def from_json(json_str: str) -> H2Profile:
        """Build an H2Profile from a JSON string."""
    @staticmethod
    def from_json_file(path: str) -> H2Profile:
        """Build an H2Profile from a JSON file path."""
    @staticmethod
    def from_h2_frames(data: bytes) -> H2Profile:
        """Build an H2Profile by parsing captured HTTP/2 frame bytes."""
    def to_json(self) -> str:
        """Serialize this profile to a JSON string."""
    def to_dict(self) -> dict[str, Any]:
        """Serialize this profile to a dict."""
    def validate(self) -> None:
        """Raise ``ValueError`` if the profile breaks a rule of HTTP/2 that a
        usable fingerprint keeps: the four pseudo-headers once each, no SETTINGS
        id twice, ``ENABLE_PUSH`` 0 or 1, ``INITIAL_WINDOW_SIZE`` at most
        2**31 - 1, ``MAX_FRAME_SIZE`` from 16384 to 16777215, and a
        ``window_update`` that keeps the connection window at most 2**31 - 1.

        Nothing else checks: a client sends a profile that breaks one, made by
        hand or read from JSON, as it is.
        """

class TcpFingerprint:
    """TCP-layer fingerprint (window size, MSS, scale, TTL, buffers); supports OS presets and JA4T.

    These are socket settings the library asks the OS for, on new direct
    connections and on the hop to the first proxy. The OS still builds the SYN, so
    a JA4T match is not guaranteed: window size and scale only steer the receive
    buffer, MSS is applied on Linux only, and TCP options are descriptive.

    ``tcp_options`` is the SYN's option order as kind numbers, JA4T's second
    part: 0 (EOL), 1 (NOP), 2 (MSS), 3 (window scale), 4 (SACK permitted), 8
    (timestamps); any other number raises ``ValueError``. Being descriptive, it
    shows in ``to_ja4t()`` and nowhere on the wire. Keep-alive, unlike it, is set
    on the socket: ``keepalive=True`` turns it on with the OS's timing,
    ``keepalive_idle`` and ``keepalive_interval`` (seconds) give the idle time
    before the first probe and the time between probes and turn it on as well,
    and ``keepalive=False`` turns it off, which together with either timing
    raises ``ValueError``.
    """

    def __init__(
        self,
        *,
        window_size: Optional[int] = None,
        mss: Optional[int] = None,
        window_scale: Optional[int] = None,
        ttl: Optional[int] = None,
        tcp_nodelay: Optional[bool] = None,
        recv_buf_size: Optional[int] = None,
        send_buf_size: Optional[int] = None,
        tcp_options: Optional[list[int]] = None,
        keepalive: Optional[bool] = None,
        keepalive_idle: Optional[float] = None,
        keepalive_interval: Optional[float] = None,
    ) -> None: ...
    @staticmethod
    def from_ja4t(ja4t: str) -> TcpFingerprint:
        """Build a TcpFingerprint from a JA4T fingerprint string."""
    def to_ja4t(self) -> Optional[str]:
        """Render this fingerprint as a JA4T string, if possible."""
    def to_dict(self) -> dict[str, Any]:
        """Every setting under its constructor argument's name: ``None`` for one left to the OS, options as kind numbers, times in seconds."""
    @staticmethod
    def none() -> TcpFingerprint:
        """No settings at all: the OS's own, apart from ``TCP_NODELAY``, which the transport turns on regardless."""
    @staticmethod
    def chrome() -> TcpFingerprint:
        """TCP fingerprint preset for this browser/OS."""
    @staticmethod
    def chrome_win() -> TcpFingerprint:
        """TCP fingerprint preset for this browser/OS."""
    @staticmethod
    def chrome_linux() -> TcpFingerprint:
        """TCP fingerprint preset for this browser/OS."""
    @staticmethod
    def chrome_macos() -> TcpFingerprint:
        """TCP fingerprint preset for this browser/OS."""
    @staticmethod
    def firefox() -> TcpFingerprint:
        """TCP fingerprint preset for this browser/OS."""
    @staticmethod
    def firefox_win() -> TcpFingerprint:
        """TCP fingerprint preset for this browser/OS."""
    @staticmethod
    def firefox_linux() -> TcpFingerprint:
        """TCP fingerprint preset for this browser/OS."""
    @staticmethod
    def firefox_macos() -> TcpFingerprint:
        """TCP fingerprint preset for this browser/OS."""
    @staticmethod
    def safari() -> TcpFingerprint:
        """TCP fingerprint preset for this browser/OS."""
    @staticmethod
    def safari_ios() -> TcpFingerprint:
        """TCP fingerprint preset for this browser/OS."""

# ---------------------------------------------------------------------------
# Client Pool
# ---------------------------------------------------------------------------

class ClientPool:
    """Pool of clients that rotates across multiple fingerprints to reduce correlation."""

    def __init__(
        self,
        clients: list[Client],
        *,
        rotation: str = "round_robin",
    ) -> None: ...
    def acquire(self) -> Client:
        """Return the next client according to the rotation policy."""
    def add(self, client: Client) -> None:
        """Add a client to the pool."""
    def __len__(self) -> int: ...

# ---------------------------------------------------------------------------
# Module-level functions
# ---------------------------------------------------------------------------

def pending_requests() -> int:
    """Number of async operations handed to Python that have not finished yet (process-wide)."""

async def drain_pending(timeout: Optional[float] = None) -> bool:
    """Wait until nothing is in flight; ``timeout`` in seconds, ``None`` waits forever. True if it drained."""

def blocking_drain_pending(timeout: Optional[float] = None) -> bool:
    """Blocking counterpart of :func:`drain_pending`."""

def set_log_level(level: str, *, format: str = "compact") -> bool:
    """Set the global log level (e.g. ``"info"`` or a filter like ``"lkrequest=debug"``); ``format`` selects the output style.

    ``"compact"``, ``"full"`` and ``"json"`` write to stderr. ``"logging"``
    hands every event that passes ``level`` to Python's ``logging``, on the
    logger ``lkrequest.`` followed by the event's Rust target with ``::`` as
    ``.`` (``lkrequest.lkrequest.session``, ``lkrequest.lktls.handshake``), so
    ``logging.getLogger("lkrequest")`` takes them all; the message carries the
    event's fields as ``name=value``, and a TRACE event has level 5. The events
    are queued and passed on from a thread of their own, so a request never
    waits for the GIL to log, and a full queue drops events.

    Only the first call in a process takes effect: it returns ``True``, and
    every later call ``False``.
    """

def enable_metrics() -> MetricsCollector:
    """Enable Prometheus metrics collection and return the ``MetricsCollector``."""

def validate_fingerprint_consistency(
    *,
    tls_profile: Optional[str] = None,
    h2_profile: Optional[str] = None,
    tcp_fingerprint: Optional[str] = None,
) -> dict[str, Any]:
    """Validate that a TLS/HTTP2/TCP fingerprint combination is consistent; returns a dict with ``valid`` and ``warnings``."""

def metrics_snapshot() -> dict[str, Any]:
    """Return a process-level counters dict (bytes in/out, requests, connections); requires the ``telemetry`` feature for real values."""

def features() -> dict[str, bool]:
    """Which optional features this build has, by their Cargo names: ``quic-h3``,
    ``masque``, ``doh``, ``telemetry`` and ``synthetic-fp``.

    The wheels on PyPI have every one. A build from source may lack some, and
    then the classes a feature brings are missing and the options it brings
    are refused.
    """

def list_presets() -> list[dict[str, Any]]:
    """The browser presets this build knows, in a stable order.

    Each is a dict of ``name`` (``"chrome_155"``), ``browser`` (``"chrome"``,
    ``"firefox"`` or ``"safari"``) and ``http3``, whether the preset's client
    speaks HTTP/3 in this build. A name is what ``Client.<name>()``,
    ``tls_profile=`` and ``h2_profile=`` take.
    """

def export_preset_json(name: str) -> str:
    """The browser preset ``name`` (one :func:`list_presets` gives) as a
    complete profile bundle, lkrequest's v2 preset JSON, which
    ``Client.from_preset_json()`` reads back. Edit it to make a preset of your
    own. An unknown name raises ``ValueError``."""

def trust_anchor_identity(der: bytes) -> str:
    """The identity of a DER root certificate, for ``Client(trust_anchor_bindings=...)``.

    64 lowercase hex digits over the root's subject, key and name constraints,
    as ``diagnostics["trust_anchor"]["verified_anchor"]`` names the root that
    verified a connection. It adds no trust: the root must still be loaded with
    ``ca_cert*``. Bytes that are not a usable certificate raise ``ValueError``.
    """
