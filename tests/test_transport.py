"""Linux CI only. Exercise real SSH and HTTPS on loopback, with disposable credentials."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from detector import validate
from monitor import command, snapshots
from notify import NoRedirect, Ntfy


@unittest.skipUnless(__name__ == "__main__", "run on the Linux integration runner")
class TransportTests(unittest.TestCase):
    def setUp(self):
        # OpenSSH checks ownership all the way up to the user's home directory.
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path.home())))

    def test_authenticated_https_and_failed_trust(self):
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True)
        requests = []

        class Endpoint(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                requests.append((self.path, self.headers["Authorization"],
                                 self.rfile.read(int(self.headers["Content-Length"]))))
                if self.path == "/redirect":
                    self.send_response(307)
                    self.send_header("Location", "/unexpected")
                else:
                    self.send_response(200)
                self.end_headers()

        server = self.enterContext(HTTPServer(("127.0.0.1", 0), Endpoint))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(server.shutdown)
        origin = f"https://127.0.0.1:{server.server_port}"
        client = Ntfy(origin + "/alert", "test-token")
        with self.assertRaises(URLError):
            client.send({"monitor_offline": 1})
        self.assertEqual(requests, [])
        trusted = ssl.create_default_context(cafile=str(cert))
        client.opener = build_opener(NoRedirect(), HTTPSHandler(context=trusted))
        client.send({"monitor_offline": 1})
        self.assertEqual(requests, [("/alert", "Bearer test-token", b"Process monitoring interrupted (1)")])
        client.url = origin + "/redirect"
        with self.assertRaises(HTTPError) as response:
            client.send({"monitor_restored": 1})
        response.exception.close()
        self.assertEqual([r[0] for r in requests], ["/alert", "/redirect"])

    def test_ssh_pinned_host(self):
        self.assertNotEqual(self.root.owner(), "root")
        identity, host = self.root / "client", self.root / "host"
        for path in (identity, host):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config, known = self.root / "config", self.root / "known"
        config.write_text(f"""Host fixture
    HostName 127.0.0.1
    Port {port}
    IdentitiesOnly yes
    IdentityFile {identity}
    UserKnownHostsFile {known}
    GlobalKnownHostsFile /dev/null
""")
        known.write_text(f"[127.0.0.1]:{port} " + host.with_suffix(".pub").read_text())
        server_config = self.root / "sshd_config"
        server_config.write_text(f"""ListenAddress 127.0.0.1
Port {port}
PidFile {self.root}/sshd.pid
HostKey {host}
AuthorizedKeysFile {identity}.pub
AuthenticationMethods publickey
AllowUsers {self.root.owner()}
PermitRootLogin no
PermitTTY no
DisableForwarding yes
PasswordAuthentication no
KbdInteractiveAuthentication no
SshdAuthPath {sshd_root}/usr/lib/openssh/sshd-auth
SshdSessionPath {sshd_root}/usr/lib/openssh/sshd-session
""")
        with subprocess.Popen([sshd_root / "usr/sbin/sshd", "-D", "-e", "-f", server_config]) as server:
            try:
                for _ in range(100):
                    if server.poll() is not None:
                        self.fail("fixture SSH server exited early")
                    if (self.root / "sshd.pid").exists():
                        break
                    time.sleep(0.02)
                cmd = command(str(collector), "fixture", 1)
                cmd[1:1] = ["-F", str(config)]
                with snapshots(cmd, 10) as frames:
                    first, second = next(frames), next(frames)
                    validate(first)
                    validate(second)
                    self.assertGreater(second["time_ms"], first["time_ms"])
                known.write_text("")
                with snapshots(cmd, 10) as frames, self.assertRaises(EOFError):
                    next(frames)
            finally:
                server.terminate()


if __name__ == "__main__":
    collector = Path(sys.argv.pop(1)).resolve()
    sshd_root = Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
