"""
lkrequest - Python HTTP client with TLS/HTTP2/HTTP3/TCP fingerprint control.

Powered by Rust for high performance and accurate browser fingerprinting.
"""

from importlib.metadata import version as _distribution_version

from lkrequest._lkrequest import (
    # Async API
    Client,
    Session,
    Response,
    StreamingResponse,
    HeaderMap,
    RedirectRecord,
    Cookie,
    # Blocking API
    BlockingStreamingResponse,
    BlockingClient,
    BlockingSession,
    # Configuration
    HttpVersion,
    AcceptEncoding,
    PoolStats,
    SessionPoolStats,
    SessionResumptionConfig,
    H2DataFramePolicy,
    AttemptLimits,
    # Browser network session policies
    TlsSessionResumptionPolicy,
    TlsSessionCachePartitionPolicy,
    NetworkPartitionContext,
    # Multipart
    Multipart,
    Part,
    # Proxy
    ProxyConfig,
    ProxyPool,
    BlockingProxyPool,
    ProxyLease,
    BadProxyConfig,
    HealthCheckConfig,
    # Session Pool
    SessionPool,
    SessionGuard,
    BlockingSessionPool,
    BlockingSessionGuard,
    # Retry
    ExponentialBackoff,
    FixedInterval,
    # Request priority (RFC 9218)
    RequestPriority,
    # Protocol policy
    ProtocolPolicy,
    AcquisitionPolicy,
    RacePolicy,
    UpgradePolicy,
    FallbackPolicy,
    HttpIntent,
    PreferredHttpVersion,
    Idempotency,
    BrokenQuicPolicy,
    BrokenQuicConfig,
    H3RetryMode,
    # HSTS / scheme-upgrade policy
    Hsts,
    # Fingerprint randomization
    Randomize,
    # Middleware
    Middleware,
    # WebSocket
    WsMessage,
    WsConnection,
    BlockingWsConnection,
    # Metrics
    MetricsCollector,
    # Fingerprint configuration (v0.6.0)
    ExtType,
    ExtensionSpec,
    GreaseConfig,
    PaddingStrategy,
    EchMode,
    RandomizationConfig,
    TlsProfile,
    TlsProfileExtraction,
    TlsMirror,
    H2Setting,
    HeadersPriority,
    PriorityFrame,
    PriorityConfig,
    H2Profile,
    TcpFingerprint,
    # Client Pool (v0.6.0)
    ClientPool,
    # Exceptions
    RequestError,
    TlsError,
    ProxyError,
    HttpStatusError,
    ConnectionError as LkConnectionError,
    TimeoutError as LkTimeoutError,
    TooManyRedirectsError,
    ResourceLimitError,
    JsonDecodeError,
    # Functions
    set_log_level,
    enable_metrics,
    metrics_snapshot,
    validate_fingerprint_consistency,
    pending_requests,
    drain_pending,
    blocking_drain_pending,
    features,
    list_presets,
    export_preset_json,
    trust_anchor_identity,
)

# QuicProfile is only present when built with the `quic-h3` feature
# (maturin develop --features quic-h3). The `as` redundant alias marks it as an
# intentional re-export (added to __all__ below), suppressing the unused-import
# warning for this conditional import.
try:
    from lkrequest._lkrequest import QuicProfile as QuicProfile
except ImportError:
    pass

# MasqueConfig (the MASQUE proxy's outer-hop configuration) is only present when
# built with the `masque` feature (maturin develop --features masque).
try:
    from lkrequest._lkrequest import MasqueConfig as MasqueConfig
except ImportError:
    pass

# Layers (the synthetic-fingerprint layer mask) and NegotiabilityFloor (the
# sig-alg negotiability floor for synthetic policies) are only present when built
# with the `synthetic-fp` feature (maturin develop --features synthetic-fp). The
# `Randomize` policy type itself is always available (Tiers 0/1).
try:
    from lkrequest._lkrequest import Layers as Layers
except ImportError:
    pass

try:
    from lkrequest._lkrequest import NegotiabilityFloor as NegotiabilityFloor
except ImportError:
    pass

__version__ = _distribution_version("lkrequest")

__all__ = [
    # Async API
    "Client",
    "Session",
    "Response",
    "StreamingResponse",
    "HeaderMap",
    "RedirectRecord",
    "Cookie",
    # Blocking API
    "BlockingClient",
    "BlockingSession",
    "BlockingStreamingResponse",
    # Configuration
    "HttpVersion",
    "AcceptEncoding",
    "PoolStats",
    "SessionPoolStats",
    "SessionResumptionConfig",
    "H2DataFramePolicy",
    "AttemptLimits",
    # Browser network session policies
    "TlsSessionResumptionPolicy",
    "TlsSessionCachePartitionPolicy",
    "NetworkPartitionContext",
    # Multipart
    "Multipart",
    "Part",
    # Proxy
    "ProxyConfig",
    "ProxyPool",
    "BlockingProxyPool",
    "ProxyLease",
    "BadProxyConfig",
    "HealthCheckConfig",
    # Session Pool
    "SessionPool",
    "SessionGuard",
    "BlockingSessionPool",
    "BlockingSessionGuard",
    # Retry
    "ExponentialBackoff",
    "FixedInterval",
    # Request priority (RFC 9218)
    "RequestPriority",
    # Protocol policy
    "ProtocolPolicy",
    "AcquisitionPolicy",
    "RacePolicy",
    "UpgradePolicy",
    "FallbackPolicy",
    "HttpIntent",
    "PreferredHttpVersion",
    "Idempotency",
    "BrokenQuicPolicy",
    "BrokenQuicConfig",
    "H3RetryMode",
    # HSTS / scheme-upgrade policy
    "Hsts",
    # Fingerprint randomization
    "Randomize",
    # Middleware
    "Middleware",
    # WebSocket
    "WsMessage",
    "WsConnection",
    "BlockingWsConnection",
    # Metrics
    "MetricsCollector",
    # Fingerprint configuration (v0.6.0)
    "ExtType",
    "ExtensionSpec",
    "GreaseConfig",
    "PaddingStrategy",
    "EchMode",
    "RandomizationConfig",
    "TlsProfile",
    "TlsProfileExtraction",
    "TlsMirror",
    "H2Setting",
    "HeadersPriority",
    "PriorityFrame",
    "PriorityConfig",
    "H2Profile",
    "TcpFingerprint",
    # Client Pool (v0.6.0)
    "ClientPool",
    # Exceptions
    "RequestError",
    "TlsError",
    "ProxyError",
    "HttpStatusError",
    "LkConnectionError",
    "LkTimeoutError",
    "TooManyRedirectsError",
    "ResourceLimitError",
    "JsonDecodeError",
    # Functions
    "set_log_level",
    "enable_metrics",
    "metrics_snapshot",
    "validate_fingerprint_consistency",
    "pending_requests",
    "drain_pending",
    "blocking_drain_pending",
    "features",
    "list_presets",
    "export_preset_json",
    "trust_anchor_identity",
]

# Feature-gated symbols: only export the ones that were actually importable so
# that `from lkrequest import *` does not fail on a build without the feature.
# - QuicProfile requires the `quic-h3` build feature
# - MasqueConfig requires the `masque` build feature
# - Layers / NegotiabilityFloor require the `synthetic-fp` build feature
# Each name is spelled out because type checkers only follow `__all__.append()`
# with a literal; a loop would hide these names from `*` imports under mypy.
if "QuicProfile" in globals():
    __all__.append("QuicProfile")
if "MasqueConfig" in globals():
    __all__.append("MasqueConfig")
if "Layers" in globals():
    __all__.append("Layers")
if "NegotiabilityFloor" in globals():
    __all__.append("NegotiabilityFloor")
