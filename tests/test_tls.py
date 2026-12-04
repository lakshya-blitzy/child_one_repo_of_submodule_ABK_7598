"""HTTPS of the Customer Orders API, observed against a live listener.

The transport control lives in the launcher ``app.__main__`` and in uvicorn's SSL options, so no
``TestClient`` can exercise it: every other case in this suite drives the app in-process, and this
module instead spawns ``python -m app`` and addresses it over loopback TCP. A real handshake is
completed against it, a plaintext request to the same port is shown to be unanswered, and a
half-configured certificate/key pair is shown to stop the process rather than serve cleartext. A
passphrase-protected key is shown both ways as well: refused without prompting when
``TLS_KEY_PASSWORD`` is unset, and served when it is.

The certificate is a throwaway self-signed one minted with ``openssl`` under ``tmp_path`` seconds
before it is used. Issuance, renewal and custody of a real certificate are deployment obligations
this code cannot supply, so nothing here asserts anything about a certificate's provenance.
"""

import os
import pty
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
# The passphrase the encrypted-key cases mint their key under. A fixture rather than a secret:
# the key it protects is a throwaway minted under ``tmp_path`` and discarded with the run.
ENCRYPTED_KEY_PASSPHRASE = "throwaway-passphrase-for-the-encrypted-key"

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


# Every security setting the service reads that would otherwise be inherited from this process's
# own environment, alongside the ``TLS_*`` keys the prefix test below catches.
_SECURITY_ENVIRONMENT_NAMES = frozenset(
    {
        "AUTH_RATE_LIMIT_MAX",
        "CORS_ALLOWED_ORIGINS",
        "RATE_LIMIT_MAX",
        "RATE_LIMIT_MAX_TRACKED",
        "RATE_LIMIT_WINDOW_SECONDS",
        "TRUST_PROXY_HOPS",
    }
)


def _child_environment(port, **settings):
    """Build the child's environment from an explicit minimum: settings, not the shell's.

    The case must observe the transport it configures, so a setting inherited from the operator's
    shell would decide the limiter's or CORS's behaviour instead: an ambient ``TLS_*`` key, a low
    ``RATE_LIMIT_MAX`` or a foreign allowlist would change what the child does before this module
    applies the case's own settings. Every one of them is therefore dropped first, leaving only
    ``PORT`` plus what the case sets. The copy leaves this process's environment untouched.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("TLS_") and key not in _SECURITY_ENVIRONMENT_NAMES
    }
    env["PORT"] = str(port)
    env.update(settings)
    return env


def _mint_certificate(directory, passphrase=None):
    """Mint a self-signed certificate and key under ``directory``, returning both paths.

    The key is minted unencrypted unless ``passphrase`` is given, in which case it is encrypted
    under it: ``-nodes`` and ``-passout`` are mutually exclusive, so the flag the encrypted-key
    cases need replaces the one every other case takes.
    """
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    key_encryption = ["-nodes"] if passphrase is None else ["-passout", f"pass:{passphrase}"]
    result = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            *key_encryption,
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
    # A failed mint is a defect in this run rather than an absent capability, so it fails the cases
    # that need the certificate instead of skipping them: only the absent binary above is a skip, and
    # anything reaching here that does not produce both files would silently remove the transport
    # control from the suite's coverage.
    assert result.returncode == 0, f"openssl could not mint a throwaway certificate: {result.stderr}"
    missing = [str(path) for path in (cert, key) if not path.is_file()]
    assert not missing, f"openssl exited 0 without writing {missing}: {result.stderr}"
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


def _start_service(cert, key, port, **settings):
    """Start the service over TLS on ``port`` and wait until it answers, or fail with its output.

    ``settings`` joins the pair and the HSTS switch in the child's environment, which is how the
    encrypted-key case hands the child the passphrase its key was minted under.
    """
    env = _child_environment(
        port,
        TLS_CERT_FILE=str(cert),
        TLS_KEY_FILE=str(key),
        # The operator's declaration that this process is reachable over TLS, which is the only
        # gate on Strict-Transport-Security in app.security.
        TLS_ENABLED="1",
        **settings,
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
        # aborted. What settles that the refusal is the handshake's, and not a connection refused by
        # a child that had already exited, is the child's liveness on both sides of the attempt.
        assert service.process.poll() is None, service.output()
        with pytest.raises(httpx.HTTPError):
            httpx.get(f"http://127.0.0.1:{port}/health", timeout=REQUEST_TIMEOUT_SECONDS)
        assert service.process.poll() is None, service.output()
        # The same listener still serves TLS once the plaintext attempt has been refused, so the
        # port is being held by a live listener whose handshake turned the request away.
        response = httpx.get(
            f"{service.base_url}/health",
            verify=False,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        assert response.status_code == 200
    finally:
        _stop_service(service)


def test_encrypted_key_serves_tls_when_the_password_is_set(tmp_path):
    cert, key = _mint_certificate(tmp_path, passphrase=ENCRYPTED_KEY_PASSPHRASE)
    port = _free_port()
    service = _start_service(cert, key, port, TLS_KEY_PASSWORD=ENCRYPTED_KEY_PASSPHRASE)
    try:
        # The passphrase reaches the load as the operator's own string, so an encrypted key is
        # served exactly as an unencrypted one is: only the launch that supplies no passphrase is
        # refused, and the refusal must not cost the honoured path its listener.
        response = httpx.get(
            f"{service.base_url}/health",
            verify=False,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
    finally:
        _stop_service(service)


def test_encrypted_key_without_password_is_refused_without_prompting(tmp_path):
    cert, key = _mint_certificate(tmp_path, passphrase=ENCRYPTED_KEY_PASSPHRASE)
    # The terminal on the child's stdin is the reproduction rather than a detail: OpenSSL prompts
    # for the passphrase on the terminal it inherits, so a launch attached to one waits on that
    # prompt instead of exiting, while a launch with a closed stdin already refused the load.
    master, slave = pty.openpty()
    try:
        process = subprocess.Popen(
            [sys.executable, "-m", "app"],
            cwd=str(SERVICE_ROOT),
            env=_child_environment(
                _free_port(),
                TLS_CERT_FILE=str(cert),
                TLS_KEY_FILE=str(key),
            ),
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            output = process.communicate(timeout=READY_TIMEOUT_SECONDS + 5)[0]
        except subprocess.TimeoutExpired:
            process.kill()
            output = process.communicate()[0]
            pytest.fail(
                "the launcher neither served nor refused an encrypted key with a terminal on "
                "stdin and TLS_KEY_PASSWORD unset: it waited on the passphrase prompt\n" + output
            )
    finally:
        os.close(slave)
        os.close(master)
    # The refusal is the launcher's own: it names the variable that would fix the launch, and the
    # prompt OpenSSL would have printed on the attached terminal appears nowhere in the output.
    assert process.returncode != 0, output
    assert "TLS_KEY_PASSWORD" in output, output
    assert "Enter PEM pass phrase" not in output, output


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


def test_tls_path_misconfiguration_is_refused_before_binding(tmp_path):
    key = tmp_path / "key.pem"
    key.write_text("an existing file that is not a key\n", encoding="utf-8")
    for settings in (
        # A path that is present but blank is a configuration error rather than an absent setting:
        # reading it as unset would serve cleartext to the operator who declared TLS.
        {"TLS_ENABLED": "1", "TLS_CERT_FILE": "   ", "TLS_KEY_FILE": "  "},
        # A path that names nothing is refused by name instead of surfacing as an unhandled
        # FileNotFoundError traceback out of uvicorn's own configuration loading.
        {"TLS_CERT_FILE": str(tmp_path / "absent.pem"), "TLS_KEY_FILE": str(key)},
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
        # As with the half-configured pair, the child exits before binding, so the non-zero exit code
        # with the offending variable named is the proof that the misconfiguration is refused rather
        # than served as cleartext; the absent traceback is what keeps the refusal the launcher's own
        # message rather than a framework one.
        assert result.returncode != 0, (settings, combined)
        assert "TLS_CERT_FILE" in combined, (settings, combined)
        assert "Traceback" not in combined, (settings, combined)
