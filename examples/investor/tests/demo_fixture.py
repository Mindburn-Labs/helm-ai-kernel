"""Start the sample app and optional local kernel on disposable loopback ports."""
# quantum_posture: The virtual authenticator uses classical ES256 for test credentials only.
from contextlib import closing, contextmanager, ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

import httpx

from demo_origin import origin_config

DEMO = Path(__file__).resolve().parents[1]
WORK = DEMO.parents[1]
TEST_TMP = Path(tempfile.gettempdir()).resolve()
KERNEL = WORK / "bin/helm-ai-kernel"
KERNEL_SHA = os.environ.get("DEMO_TEST_KERNEL_SHA256")
LIVE_PORTS = {18750, 18751, 18752, 18770, 18771, 18772}


def loopback_socket(port=0, *, excluded=()):
    if port in LIVE_PORTS or port in excluded:
        raise ValueError("Reserved demo port")
    sock = socket.socket(socket.AF_INET)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        chosen = sock.getsockname()[1]
        if chosen in LIVE_PORTS or chosen in excluded:
            if port:
                raise ValueError("Reserved demo port")
            selected = loopback_socket(excluded=excluded)
            sock.close()
            return selected
        return sock
    except BaseException:
        sock.close()
        raise


def assert_closed(*ports):
    for port in ports:
        if port in LIVE_PORTS:
            raise ValueError("Reserved demo port")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.5):
                raise AssertionError(f"Unexpected loopback listener on {port}")
        except ConnectionRefusedError:
            pass


def assert_listener(process, port):
    # Check that readiness came from the child and that it listens on IPv4 loopback only.
    addresses = []
    for protocol in ("tcp", "tcp6"):
        lines = Path(f"/proc/{process.pid}/net/{protocol}").read_text().splitlines()[1:]
        addresses.extend((protocol, fields[1], fields[9]) for line in lines
                         if (fields := line.split())[3] == "0A"
                         and int(fields[1].split(":")[1], 16) == port)
    if len(addresses) != 1 or addresses[0][:2] != ("tcp", f"0100007F:{port:04X}"):
        raise AssertionError(f"Unexpected listener addresses on {port}")
    inode = f"socket:[{addresses[0][2]}]"
    for fd in Path(f"/proc/{process.pid}/fd").iterdir():
        try:
            if os.readlink(fd) == inode:
                return
        except FileNotFoundError:
            pass
    raise AssertionError(f"Listener on {port} belongs to another process")


def stop_process(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


class DemoSite:
    def __init__(self, data, *, origin, kernel):
        self.data = data
        self.origin = origin
        self.use_kernel = kernel
        self.standard_ports = None
        self.resources = None
        # Generate disposable credentials inside the private fixture directory.
        # Never copy a developer's credentials or overwrite an existing file.
        for name in ("owner", "employee"):
            fd = os.open(data / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w") as stream:
                stream.write(secrets.token_urlsafe(24))
        self.password = (data / "owner").read_text()
        self.token = (data / "employee").read_text()
        (data / "limit").write_text("10000")
        (data / "home").mkdir()

    @property
    def host(self):
        return urlsplit(self.origin).netloc

    def env(self, *, kernel_port=None, health_port=None):
        data = self.data
        if data.resolve() != data or data.parent != TEST_TMP:
            raise ValueError("Demo test data must be in the test temp directory")
        env = dict(PATH="/usr/bin:/bin", HOME=str(data / "home"), TMPDIR=str(data))
        if health_port is not None:
            if health_port <= 1024 or health_port in LIVE_PORTS:
                raise ValueError("Unexpected health port")
            return dict(env, HELM_SAMPLE_REFUND_LIMIT=str(data / "limit"), HELM_HEALTH_PORT=str(health_port))
        if not kernel_port or kernel_port <= 1024 or kernel_port in LIVE_PORTS:
            raise ValueError("Unexpected Kernel port")
        origin_config(self.origin)
        return dict(env, DEMO_DATA=str(data), DEMO_ORIGIN=self.origin,
                    DEMO_KERNEL=f"http://127.0.0.1:{kernel_port}")

    def spawn(self, label, command, env, *, fds=()):
        with (self.data / f"{label}.log").open("ab") as log:
            process = subprocess.Popen(command, cwd=self.data, stdin=subprocess.DEVNULL,
                                       stdout=log, stderr=subprocess.STDOUT, env=env, pass_fds=fds)
        self.resources.callback(stop_process, process)
        return process

    @staticmethod
    def ready(process, client, path, port):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and process.poll() is None:
            try:
                if client.get(path).status_code == 200:
                    assert_listener(process, port)
                    return
            except httpx.TransportError:
                pass
            time.sleep(.05)
        raise AssertionError(f"Fixture process did not become ready on {port}")

    def start(self, *, ports=None, read_only=False, excluded=()):
        if self.resources is not None:
            raise ValueError("Fixture is already running")
        self.resources = ExitStack()
        try:
            with ExitStack() as reservations:
                sockets = [reservations.enter_context(loopback_socket(port, excluded=excluded)) for port in (ports or (0, 0, 0))]
                self.ports = tuple(sock.getsockname()[1] for sock in sockets)
                app_port, kernel_port, health_port = self.ports
                if self.standard_ports is None:
                    self.standard_ports = self.ports
                if self.origin is None:
                    self.origin = f"http://localhost:{app_port}"
                self.url = f"http://127.0.0.1:{app_port}"
                self.kernel_url = f"http://127.0.0.1:{kernel_port}"
                self.kernel_client = self.resources.enter_context(
                    httpx.Client(base_url=self.kernel_url, trust_env=False, timeout=1))
                if self.use_kernel:
                    if KERNEL.is_symlink() or not KERNEL.is_file():
                        raise ValueError("Build bin/helm-ai-kernel before running the demo tests")
                    if KERNEL_SHA and sha256(KERNEL.read_bytes()).hexdigest() != KERNEL_SHA:
                        raise ValueError("Kernel does not match DEMO_TEST_KERNEL_SHA256")
                    sockets[1].close()
                    sockets[2].close()
                    policy = WORK / "examples/launch/policies/agent_tool_call_boundary.toml"
                    kernel = self.spawn("kernel", [str(KERNEL), "serve", "--policy", str(policy),
                                        "--addr", "127.0.0.1", "--port", str(kernel_port),
                                        "--data-dir", str(self.data / "state")],
                                        self.env(health_port=health_port))
                    self.ready(kernel, self.kernel_client, "/api/health", kernel_port)
                    assert_listener(kernel, health_port)
                sockets[0].listen(128)
                fd = sockets[0].fileno()
                self.read_only = read_only
                def require_read(request):
                    if read_only and request.method != "GET":
                        raise ValueError("Read-only probe")

                self.owner = self.resources.enter_context(httpx.Client(
                    base_url=self.url, auth=("owner", self.password), trust_env=False, timeout=3,
                    headers={"Host": self.host, "Origin": self.origin, "X-Helm-Owner": "1"},
                    event_hooks={"request": [require_read]}))
                self.employee = self.resources.enter_context(httpx.Client(
                    base_url=self.url, trust_env=False, timeout=3,
                    headers={"Host": self.host, "Origin": self.origin,
                             "Authorization": "Bearer " + self.token}))
                process = self.spawn("app", [sys.executable, "-B", "-m", "uvicorn", "app:app",
                                     "--app-dir", str(DEMO), "--fd", str(fd), "--no-access-log"],
                                     self.env(kernel_port=kernel_port), fds=(fd,))
                self.ready(process, self.owner, "/activity", app_port)
        except BaseException:
            self.stop()
            raise

    def stop(self):
        if self.resources is not None:
            self.resources.close()
            self.resources = None
            assert_closed(*self.ports)

    def restart(self, *, origin=None):
        self.stop()
        if origin is not None:
            self.origin = origin
        self.start(ports=self.standard_ports)

    def tool(self, name, **arguments):
        if self.read_only and name == "request_refund":
            raise ValueError("Read-only probe")
        response = self.employee.post("/mcp", headers={"Accept": "application/json, text/event-stream"},
                                      json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                            "params": {"name": name, "arguments": arguments}})
        result = response.raise_for_status().json()["result"]
        if result.get("isError"):
            raise AssertionError("Employee tool returned an error")
        if "structuredContent" in result:
            return result["structuredContent"]
        return json.loads(result["content"][0]["text"])

    def refund(self, order, amount="100.00"):
        return self.tool("request_refund", order_id=order, amount_usd=amount, customer="Sample Person")


@contextmanager
def demo_site(*, origin=None, kernel=False, start=True):
    requested = Path(os.environ.get("TMPDIR", TEST_TMP))
    scratch = requested.resolve(strict=True)
    if not requested.is_absolute() or scratch != TEST_TMP:
        raise ValueError("TMPDIR must be the absolute test temp directory")
    with tempfile.TemporaryDirectory(prefix="investor-", dir=scratch) as root:
        site = DemoSite(Path(root), origin=origin, kernel=kernel)
        try:
            if start:
                site.start()
            yield site
        finally:
            site.stop()


def stored(site, sql, params=()):
    """Read or seed the disposable database through a separate connection."""
    import sqlite3

    with closing(sqlite3.connect(site.data / "refunds.db")) as db, db:
        return db.execute(sql, params).fetchall()


class SamplePasskey:
    """A synthetic ES256 passkey for API tests without a browser."""
    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import ec

        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = secrets.token_bytes(32)
        self.handle = None
        self.counter = 0

    @staticmethod
    def client_data(kind, options, origin):
        import json

        return json.dumps(dict(type=kind, challenge=options["challenge"], origin=origin,
                               crossOrigin=False)).encode()

    def credential(self, response):
        from webauthn.helpers import bytes_to_base64url

        key_id = bytes_to_base64url(self.credential_id)
        return dict(id=key_id, rawId=key_id, type="public-key",
                    response={name: bytes_to_base64url(value) for name, value in response.items()})

    def registration(self, options, origin, *, flags=0x45):
        import cbor2
        from webauthn.helpers import base64url_to_bytes

        self.handle = base64url_to_bytes(options["user"]["id"])
        numbers = self.key.public_key().public_numbers()
        public = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"),
                              -3: numbers.y.to_bytes(32, "big")})
        auth_data = (sha256(options["rp"]["id"].encode()).digest() + bytes([flags])
                     + bytes(20) + len(self.credential_id).to_bytes(2, "big")
                     + self.credential_id + public)
        return self.credential(dict(
            clientDataJSON=self.client_data("webauthn.create", options, origin),
            attestationObject=cbor2.dumps(dict(fmt="none", attStmt={}, authData=auth_data)),
        ))

    def assertion(self, options, origin, *, flags=5, counter=None):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        if counter is None:
            self.counter += 1
            counter = self.counter
        client_data = self.client_data("webauthn.get", options, origin)
        auth_data = sha256(options["rpId"].encode()).digest() + bytes([flags]) + counter.to_bytes(4, "big")
        signature = self.key.sign(auth_data + sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        return self.credential(dict(clientDataJSON=client_data, authenticatorData=auth_data,
                                    signature=signature, userHandle=self.handle))

    def enroll(self, site, *, enabled=True):
        status = site.owner.get("/security").raise_for_status().json()
        begin = site.owner.post("/security/register/begin", json={"revision": status["revision"]})
        attempt = begin.raise_for_status().json()
        response = site.owner.post("/security/register/finish", json=dict(
            attempt=attempt["attempt"], credential=self.registration(attempt["publicKey"], site.origin)))
        status = response.raise_for_status().json()
        if enabled:
            response = site.owner.post("/security/setting", json=dict(revision=status["revision"], enabled=True))
            status = response.raise_for_status().json()
        return status

    def review(self, site, order, approve, **proof_options):
        request = dict(order=order, approve=approve)
        begin = site.owner.post("/review/begin", json=request).raise_for_status().json()
        return dict(request, revision=begin["revision"], attempt=begin["attempt"],
                    credential=self.assertion(begin["publicKey"], site.origin, **proof_options))


def seed_pending(site, *orders):
    for order in orders:
        stored(site, "INSERT INTO refunds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
               (order, "Sample Person", 10000, 10000, "Needs review", 1, None,
                "synthetic-receipt", "synthetic-hash", "synthetic-details", "Employee MCP"))
