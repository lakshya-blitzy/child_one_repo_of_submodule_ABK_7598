"""Entry point for ``python -m app``.

TLS is served in-process when ``TLS_CERT_FILE`` and ``TLS_KEY_FILE`` both name
operator-supplied key material, so a plaintext request to that port fails the
handshake instead of reaching the application. The bind is loopback
``127.0.0.1:8000``, with ``PORT`` overriding the port for a run that needs a
different one.

``TLS_ENABLED`` is deliberately not read here. It declares only that the service
is reachable over TLS somewhere, and ``app.security`` gates
``Strict-Transport-Security`` on it, so an operator whose proxy terminates TLS
sets it while this process keeps serving plaintext behind that proxy.
"""

import os
import sys

import uvicorn

__all__ = ["main"]

_BIND_HOST = "127.0.0.1"
_DEFAULT_PORT = 8000


def _non_empty(name: str) -> str:
    """Read a variable, treating a blank value as unset."""
    return os.environ.get(name, "").strip()


def _tls_settings() -> dict[str, str] | None:
    """Return the uvicorn TLS options, or ``None`` to serve plain HTTP.

    Half a configuration is refused rather than downgraded: falling back to
    cleartext on a mistyped path would serve the traffic the operator believed was
    encrypted, so the process exits non-zero naming the variable that is missing.
    """
    certfile = _non_empty("TLS_CERT_FILE")
    keyfile = _non_empty("TLS_KEY_FILE")
    if not certfile and not keyfile:
        return None
    if not certfile:
        print("TLS_KEY_FILE is set but TLS_CERT_FILE is not; refusing to start", file=sys.stderr)
        sys.exit(1)
    if not keyfile:
        print("TLS_CERT_FILE is set but TLS_KEY_FILE is not; refusing to start", file=sys.stderr)
        sys.exit(1)
    settings = {"ssl_certfile": certfile, "ssl_keyfile": keyfile}
    # Passed only when it is genuinely set: uvicorn reads ``None`` as an
    # unencrypted key, and handing it an empty password for one fails the load.
    # The value is taken verbatim, since stripping a passphrase would change it.
    password = os.environ.get("TLS_KEY_PASSWORD", "")
    if password:
        settings["ssl_keyfile_password"] = password
    return settings


def _port() -> int:
    """Return the port to bind, defaulting to 8000 when ``PORT`` is unset."""
    raw = _non_empty("PORT")
    if not raw:
        return _DEFAULT_PORT
    try:
        port = int(raw)
    except ValueError:
        print(f"PORT is not an integer: {raw!r}; refusing to start", file=sys.stderr)
        sys.exit(1)
    # A port outside this range cannot bind: refusing here names the variable the
    # operator mistyped, where letting it through would surface as a socket error.
    if not 0 <= port <= 65535:
        print(f"PORT is outside the range 0-65535: {raw!r}; refusing to start", file=sys.stderr)
        sys.exit(1)
    return port


def main() -> None:
    """Serve the application, over TLS when certificate and key are both set."""
    tls = _tls_settings() or {}
    # uvicorn's proxy-header handling is switched off on purpose. Left at its
    # default it rewrites the ASGI client address from ``X-Forwarded-For`` for the
    # loopback peer (``proxy_headers=True`` trusting ``127.0.0.1``), which hands
    # the limiter in ``app.security`` a caller-supplied value and defeats its
    # socket-peer default. ``TRUST_PROXY_HOPS`` is the single switch that lets the
    # limiter read the header, and only when the operator declares the hops.
    uvicorn.run("app.main:app", host=_BIND_HOST, port=_port(), proxy_headers=False, **tls)


if __name__ == "__main__":
    main()
