"""The rate limiter's client address, asserted on a live listener.

``app.security`` keys its counter on the socket peer unless ``TRUST_PROXY_HOPS`` declares how
many proxy hops sit in front, which is the spoof-resistant default the runbook documents. That
resolution only holds end to end if the server in front of the application leaves the ASGI
client address alone: uvicorn rewrites ``scope["client"]`` from ``X-Forwarded-For`` for the
loopback peer when its own ``proxy_headers`` handling is on, which is the default, and it does so
before any application middleware runs. The header would then be the limiter's key, and one
caller could mint a fresh bucket with every request. No ``TestClient`` case can observe that,
because ``TestClient`` never passes through uvicorn's middleware stack, so every case here spawns
a real server on a port it reserves and drives it over loopback TCP: two spawn ``python -m app``,
which switches that handling off, and one spawns the explicit ``uvicorn app.main:app`` form left
unflagged, which cannot be switched off from inside the application.

The readiness probe is a bare TCP connect rather than a request, so waiting for the child costs
its rate limit no budget: how many requests one address may make is the whole subject here.
"""

import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx

# The service root rather than the tests directory: the child must run with the package's own
# directory as its cwd for ``python -m app`` to resolve.
SERVICE_ROOT = Path(__file__).resolve().parents[1]
READY_TIMEOUT_SECONDS = 10.0
POLL_INTERVAL_SECONDS = 0.1
CONNECT_TIMEOUT_SECONDS = 0.25
REQUEST_TIMEOUT_SECONDS = 5.0
STOP_TIMEOUT_SECONDS = 5.0

HEALTH_PATH = "/health"
LOGIN_PATH = "/login"
# A syntactically valid address and a password inside the 8..128 bound, so the login reaches the
# credential check and answers 401 rather than being refused as malformed.
LOGIN_BODY = {"email": "nobody@example.com", "password": "wrongpassword"}
TOO_MANY_REQUESTS = {"detail": "too many requests"}

# The primary launcher, which passes ``proxy_headers=False`` to uvicorn. A case that asserts on the
# explicit uvicorn form supplies that command instead, because it is a different launch path.
_DEFAULT_COMMAND = ("-m", "app")

# Settings inherited from this process would change what these cases observe: the limits are set
# per case, and an ambient proxy declaration, forwarded-allow list, window length or TLS
# configuration would alter the key, the window or the listener the child serves.
_CHILD_SETTINGS = (
    "AUTH_RATE_LIMIT_MAX",
    # uvicorn reads this to decide which peers it trusts for ``X-Forwarded-For``; an ambient value
    # could make the unflagged-form case vacuous by stopping the rewrite it exists to observe.
    "FORWARDED_ALLOW_IPS",
    "RATE_LIMIT_MAX",
    "RATE_LIMIT_MAX_TRACKED",
    "RATE_LIMIT_WINDOW_SECONDS",
    "TRUST_PROXY_HOPS",
    "TLS_CERT_FILE",
    "TLS_ENABLED",
    "TLS_KEY_FILE",
    "TLS_KEY_PASSWORD",
)


class _Service:
    """A spawned service process, the port it serves, and its collected output."""

    __slots__ = ("process", "port", "base_url", "drain", "_chunks")

    def __init__(self, process, port, chunks, drain):
        self.process = process
        self.port = port
        self.base_url = f"http://127.0.0.1:{port}"
        self.drain = drain
        self._chunks = chunks

    def output(self):
        """Return everything the child has written, for an error message."""
        return "".join(self._chunks)


def _free_port():
    """Return a port reserved from the kernel and released before it is handed to the child."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]
    finally:
        # Closed here so the child is not handed a port still held by this process.
        probe.close()


def _child_environment(port, **settings):
    """Build the child's environment: inherited values minus the settings above, plus settings."""
    env = {key: value for key, value in os.environ.items() if key not in _CHILD_SETTINGS}
    env["PORT"] = str(port)
    env.update(settings)
    return env


def _drain_output(process, chunks):
    """Collect the child's merged output until it ends.

    The pipe is read continuously rather than left until teardown: an unread pipe blocks the child
    once the OS buffer fills, and the collected text is what turns a failed start into a diagnosable
    error instead of a bare timeout.
    """
    stream = process.stdout
    if stream is None:
        return
    try:
        for line in stream:
            chunks.append(line)
    finally:
        stream.close()


def _wait_until_listening(service):
    """Poll a plain TCP connect until the child accepts one, or fail with its output.

    The child runs the app's startup before it creates the listening socket, so a completed
    connect means requests will be served. Nothing is sent, so the wait charges no request to any
    counter.
    """
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    last_failure = "no attempt completed"
    while time.monotonic() < deadline:
        if service.process.poll() is not None:
            # Nothing to kill, but the drain thread still needs joining and the exit code and
            # output are what name the cause.
            _stop_service(service)
            raise RuntimeError(
                f"service exited with code {service.process.returncode} before accepting a "
                f"connection on port {service.port}\n{service.output()}"
            )
        try:
            socket.create_connection(
                ("127.0.0.1", service.port),
                timeout=min(CONNECT_TIMEOUT_SECONDS, max(deadline - time.monotonic(), 0.05)),
            ).close()
            return
        except OSError as error:
            # A refused connect while the listener is still binding: poll again.
            last_failure = f"connect to 127.0.0.1:{service.port} failed: {error!r}"
        time.sleep(POLL_INTERVAL_SECONDS)

    _stop_service(service)
    raise RuntimeError(
        f"service did not accept a connection on port {service.port} within "
        f"{READY_TIMEOUT_SECONDS} s\nlast attempt: {last_failure}\n{service.output()}"
    )


def _start_service(port, command=_DEFAULT_COMMAND, **settings):
    """Start the service on ``port`` and wait until it listens, or fail with its output.

    ``command`` is the child's argument list after the interpreter: the primary launcher by
    default, and the explicit uvicorn form for the case that asserts on a launch path where
    uvicorn's own proxy-header handling sits in front of the application.
    """
    process = subprocess.Popen(
        [sys.executable, *command],
        cwd=str(SERVICE_ROOT),
        env=_child_environment(port, **settings),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    chunks = []
    drain = threading.Thread(target=_drain_output, args=(process, chunks), daemon=True)
    drain.start()
    service = _Service(process, port, chunks, drain)
    _wait_until_listening(service)
    return service


def _stop_service(service):
    """Stop the child and reap it, escalating from termination to a kill. Idempotent."""
    process = service.process
    try:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=STOP_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    finally:
        service.drain.join(timeout=STOP_TIMEOUT_SECONDS)


def _get_health(service, forwarded_for):
    """GET ``/health`` once, offering ``forwarded_for`` as the forwarding header."""
    try:
        return httpx.get(
            f"{service.base_url}{HEALTH_PATH}",
            headers={"X-Forwarded-For": forwarded_for},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as error:
        raise RuntimeError(f"GET {HEALTH_PATH} failed: {error!r}\n{service.output()}") from error


def _post_login(service, forwarded_for):
    """POST ``/login`` with a wrong password once, offering ``forwarded_for`` as that header."""
    try:
        return httpx.post(
            f"{service.base_url}{LOGIN_PATH}",
            json=LOGIN_BODY,
            headers={"X-Forwarded-For": forwarded_for},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as error:
        raise RuntimeError(f"POST {LOGIN_PATH} failed: {error!r}\n{service.output()}") from error


def test_undeclared_hops_ignore_the_forwarding_header():
    """At the default ``TRUST_PROXY_HOPS``, three spoofed addresses are one socket peer.

    The bound of 2 makes the third request the refusal, so the case proves the three requests
    shared one bucket even though each carried a different ``X-Forwarded-For`` value.
    """
    service = _start_service(_free_port(), RATE_LIMIT_MAX="2")
    try:
        responses = [_get_health(service, f"10.7.7.{index}") for index in (1, 2, 3)]
        assert [response.status_code for response in responses] == [200, 200, 429], (
            service.output()
        )
        refusal = responses[-1]
        assert refusal.json() == TOO_MANY_REQUESTS
        assert int(refusal.headers["retry-after"]) >= 1
        assert refusal.headers["x-content-type-options"] == "nosniff"
    finally:
        _stop_service(service)


def test_declared_hops_key_the_counter_on_the_forwarding_header():
    """With ``TRUST_PROXY_HOPS=1`` the header is the key, and one repeated value still trips it.

    The bound of 1 lets both halves show with the fewest requests: three distinct addresses must
    each be admitted, and the address they repeat must be refused on its very next request. At a
    bound of 2 that repeat would be the same address's second request and so still admitted.
    """
    service = _start_service(_free_port(), RATE_LIMIT_MAX="1", TRUST_PROXY_HOPS="1")
    try:
        admitted = [_get_health(service, f"10.7.7.{index}").status_code for index in (1, 2, 3)]
        assert admitted == [200, 200, 200], service.output()
        repeated = _get_health(service, "10.7.7.3")
        assert repeated.status_code == 429, service.output()
        assert repeated.json() == TOO_MANY_REQUESTS
    finally:
        _stop_service(service)


def test_the_unflagged_explicit_uvicorn_form_still_bounds_the_login_throttle():
    """The plain ``uvicorn app.main:app`` form refuses the third login, not none of them.

    That form cannot be made to leave the socket peer alone from inside the application: uvicorn
    replaces ``scope["client"]`` with the caller's ``X-Forwarded-For`` value for the loopback peer
    before any application middleware runs. What the service can do is recognise the replacement —
    an established connection always carries a peer port and the rewrite drops it — and count
    every such request on one shared bucket, so five credential checks against a bound of two are
    three refusals rather than five 401s, and a caller cannot mint a bucket per request. The single
    warning on the child's stderr is the other half: it names the flag that restores per-client
    keying.
    """
    port = _free_port()
    command = ("-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port))
    service = _start_service(port, command, AUTH_RATE_LIMIT_MAX="2", RATE_LIMIT_MAX="1000")
    try:
        responses = [
            _post_login(service, f"172.16.0.{last_octet}") for last_octet in (1, 2, 3, 4, 5)
        ]
    finally:
        _stop_service(service)
    assert [response.status_code for response in responses] == [401, 401, 429, 429, 429], (
        service.output()
    )
    for refusal in responses[2:]:
        assert refusal.json() == TOO_MANY_REQUESTS
        assert int(refusal.headers["retry-after"]) >= 1
    assert "FORWARDED_ALLOW_IPS" in service.output(), service.output()
