"""HTTPS of the Customer Orders API, observed against a live listener.

The transport control lives in the launcher ``app.__main__`` and in uvicorn's SSL options, so no
``TestClient`` can exercise it: every other case in this suite drives the app in-process, and this
module instead spawns ``python -m app`` and addresses it over loopback TCP. A real handshake is
completed against it, a plaintext request to the same port is shown to be unanswered, and a
half-configured certificate/key pair is shown to stop the process rather than serve cleartext.

The certificate is a throwaway self-signed one minted with ``openssl`` under ``tmp_path`` seconds
before it is used. Issuance, renewal and custody of a real certificate are deployment obligations
this code cannot supply, so nothing here asserts anything about a certificate's provenance.
"""

import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import warnings
from pathlib import Path

import httpx
import pytest

# The service root rather than the tests directory: the child must run with the package's own
# directory as its cwd for ``python -m app`` to resolve.
SERVICE_ROOT = Path(__file__).resolve().parents[1]
READY_TIMEOUT_SECONDS = 10.0
POLL_INTERVAL_SECONDS = 0.1
ATTEMPT_TIMEOUT_SECONDS = 2.0
REQUEST_TIMEOUT_SECONDS = 5.0
STOP_TIMEOUT_SECONDS = 5.0
HSTS = "max-age=31536000; includeSubDomains"

# Minting a certificate is an environment capability, not the behaviour under test: without
# ``openssl`` the module skips with this reason instead of failing.
pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None,
    reason="openssl is required to mint a throwaway certificate",
)


class _Service:
    """A spawned service process, the port it serves, and its collected output."""

    __slots__ = ("process", "port", "base_url", "drain", "_chunks")

    def __init__(self, process, port, chunks, drain):
        self.process = process
        self.port = port
        self.base_url = f"https://127.0.0.1:{port}"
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
    """Build the child's environment: inherited values minus every ``TLS_*`` key, plus settings.

    An ambient ``TLS_*`` value would change the outcome of the case, so all of them are dropped
    before the test applies its own. The copy leaves this process's environment untouched.
    """
    env = {key: value for key, value in os.environ.items() if not key.startswith("TLS_")}
    env["PORT"] = str(port)
    env.update(settings)
    return env


def _mint_certificate(directory):
    """Mint a self-signed certificate and key under ``directory``, returning both paths."""
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    result = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0 or not cert.is_file() or not key.is_file():
        pytest.skip(f"could not mint a throwaway certificate: {result.stderr}")
    return cert, key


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


def _wait_until_ready(service):
    """Poll the health probe over TLS until it answers, the child ends, or the deadline passes.

    Each attempt is a fresh request with its own bound, so a connection that is accepted but never
    answered cannot outlive the wait it belongs to.
    """
    url = f"{service.base_url}/health"
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    last_failure = "no attempt completed"
    # Verification cannot succeed against a certificate minted seconds ago, so it is disabled here
    # deliberately rather than as a concession. httpx does not route through urllib3 and raises no
    # InsecureRequestWarning of its own; warnings are filtered anyway so that anything the TLS stack
    # says about the throwaway certificate cannot bury a passing run's output.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        while time.monotonic() < deadline:
            if service.process.poll() is not None:
                # Nothing to kill, but the drain thread still needs joining and the exit code and
                # output are what name the cause.
                _stop_service(service)
                raise RuntimeError(
                    f"service exited with code {service.process.returncode} before becoming ready "
                    f"on port {service.port}\n{service.output()}"
                )
            try:
                response = httpx.get(
                    url,
                    verify=False,
                    timeout=min(ATTEMPT_TIMEOUT_SECONDS, max(deadline - time.monotonic(), 0.1)),
                )
            except httpx.HTTPError as error:
                # A refused or abandoned attempt while the listener is still binding: poll again.
                last_failure = f"GET /health failed: {error!r}"
            else:
                if response.status_code == 200:
                    return
                last_failure = f"GET /health responded {response.status_code}: {response.text}"
            time.sleep(POLL_INTERVAL_SECONDS)

    _stop_service(service)
    raise RuntimeError(
        f"service did not become ready on port {service.port} within "
        f"{READY_TIMEOUT_SECONDS} s\nlast attempt: {last_failure}\n{service.output()}"
    )


def _start_service(cert, key, port):
    """Start the service over TLS on ``port`` and wait until it answers, or fail with its output."""
    env = _child_environment(
        port,
        TLS_CERT_FILE=str(cert),
        TLS_KEY_FILE=str(key),
        # The operator's declaration that this process is reachable over TLS, which is the only
        # gate on Strict-Transport-Security in app.security.
        TLS_ENABLED="1",
    )
    process = subprocess.Popen(
        [sys.executable, "-m", "app"],
        cwd=str(SERVICE_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    chunks = []
    drain = threading.Thread(target=_drain_output, args=(process, chunks), daemon=True)
    drain.start()
    service = _Service(process, port, chunks, drain)
    _wait_until_ready(service)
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


def test_tls_handshake_serves_health_with_hsts(tmp_path):
    cert, key = _mint_certificate(tmp_path)
    port = _free_port()
    service = _start_service(cert, key, port)
    try:
        response = httpx.get(
            f"{service.base_url}/health",
            verify=False,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
        assert response.headers["strict-transport-security"] == HSTS
        assert response.headers["x-content-type-options"] == "nosniff"
    finally:
        _stop_service(service)


def test_plaintext_request_to_the_tls_port_is_not_served(tmp_path):
    cert, key = _mint_certificate(tmp_path)
    port = _free_port()
    service = _start_service(cert, key, port)
    try:
        # The handshake fails, so there is no HTTP response at all: not a 200, and deliberately not
        # a redirect, since a redirect would itself have to be served in cleartext and would confirm
        # the endpoint. The subclass is left unasserted because it depends on how the connection is
        # aborted.
        with pytest.raises(httpx.HTTPError):
            httpx.get(f"http://127.0.0.1:{port}/health", timeout=REQUEST_TIMEOUT_SECONDS)
    finally:
        _stop_service(service)


def test_half_configured_tls_pair_exits_non_zero(tmp_path):
    cert, key = _mint_certificate(tmp_path)
    for settings, missing in (
        ({"TLS_CERT_FILE": str(cert)}, "TLS_KEY_FILE"),
        ({"TLS_KEY_FILE": str(key)}, "TLS_CERT_FILE"),
    ):
        result = subprocess.run(
            [sys.executable, "-m", "app"],
            cwd=str(SERVICE_ROOT),
            env=_child_environment(_free_port(), **settings),
            capture_output=True,
            text=True,
            timeout=READY_TIMEOUT_SECONDS + 5,
            check=False,
        )
        combined = result.stdout + result.stderr
        # The process exits before binding, so no readiness poll is needed: the non-zero exit code
        # is itself the proof that a half-configured pair refuses to start rather than falling back
        # to serving the traffic in cleartext.
        assert result.returncode != 0, (settings, combined)
        assert missing in combined, (settings, combined)
