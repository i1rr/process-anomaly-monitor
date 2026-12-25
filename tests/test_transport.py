"""Linux CI only. Exercise SSH, HTTPS and SMTP over TLS with disposable credentials."""

from contextlib import closing
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
from socketserver import TCPServer, StreamRequestHandler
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
from ledger import Ledger
from routes import send
from witness import validate as validate_export


@unittest.skipUnless(__name__ == "__main__", "run on the Linux integration runner")
class TransportTests(unittest.TestCase):
    def setUp(self):
        # OpenSSH checks ownership all the way up to the user's home directory.
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path.home())))

    def certificates(self):
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        return context, ssl.create_default_context(cafile=str(cert))

    def serve(self, server, context):
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(server.shutdown)

    def test_mail_delivery_to_private_tls_fixture(self):
        received = []

        class Inbox(StreamRequestHandler):
            def handle(self):
                self.request.settimeout(4)
                self.wfile.write(b"220 localhost fixture\r\n")
                for command, response in (
                    (b"ehlo ", b"250-localhost\r\n250 AUTH PLAIN"),
                    (b"auth plain ", b"235 Accepted"),
                    (b"mail from:<monitor@example.org>", b"250 OK"),
                    (b"rcpt to:<review@example.org>", b"250 OK"),
                    (b"data", b"354 Continue"),
                ):
                    if not self.rfile.readline(512).lower().startswith(command):
                        self.wfile.write(b"503 Bad sequence\r\n")
                        return
                    self.wfile.write(response + b"\r\n")
                body = bytearray()
                while len(body) < 8192:
                    line = self.rfile.readline(1024)
                    if line == b".\r\n":
                        received.append(BytesParser(policy=policy.default).parsebytes(body))
                        self.wfile.write(b"250 Saved\r\n")
                        if self.rfile.readline(128).lower().startswith(b"quit"):
                            self.wfile.write(b"221 Bye\r\n")
                        return
                    if not line:
                        return
                    body.extend(line)

        context, trusted = self.certificates()
        server = self.enterContext(TCPServer(("127.0.0.1", 0), Inbox))
        self.serve(server, context)
        options = dict(host="127.0.0.1", port=server.server_address[1], user="fixture",
                       password="fixture-only", sender="monitor@example.org", recipient="review@example.org")
        with closing(Ledger(self.root, ["email"])) as journal:
            journal.record([{"event": "anomaly", "severity": "high", "image": "/private/canary"}], now=1)
            batch = journal.next_delivery("email", 2)
            with self.assertRaises(ssl.SSLError):
                send("email", options, "fixture", batch)
            self.assertFalse(received)
            send("email", options, "fixture", batch, trusted)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["To"], options["recipient"])
            self.assertIn("Anomaly × 1", received[0].get_content())
            self.assertNotIn("canary", received[0].get_content())
            journal.delivered("email", batch, True, 3)
            self.assertFalse(journal.next_delivery("email", 100))

    def test_authenticated_https_and_failed_trust(self):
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
        context, trusted = self.certificates()
        self.serve(server, context)
        origin = f"https://127.0.0.1:{server.server_port}"
        client = Ntfy(origin + "/alert", "test-token")
        with self.assertRaises(URLError):
            client.send({"monitor_offline": 1})
        self.assertEqual(requests, [])
        client.opener = build_opener(NoRedirect(), HTTPSHandler(context=trusted))
        client.send({"monitor_offline": 1})
        self.assertEqual(requests, [("/alert", "Bearer test-token", b"Process monitoring interrupted (1)")])
        client.url = origin + "/redirect"
        with self.assertRaises(HTTPError) as response:
            client.send({"monitor_restored": 1})
        response.exception.close()
        self.assertEqual([r[0] for r in requests], ["/alert", "/redirect"])
        # The same committed batch must survive a bad certificate and a refused redirect.
        with closing(Ledger(self.root, ["webhook"])) as journal:
            journal.record([{"event": "anomaly", "severity": "high", "image": "/private/canary",
                             "reasons": ["unexpected_shell"]}], now=1)
            batch = journal.next_delivery("webhook", 2)
            hook = {"url": origin + "/webhook", "token": "fixture-token"}
            with self.assertRaises(ssl.SSLError):
                send("webhook", hook, "lab", batch)
            with self.assertRaises(OSError):
                send("webhook", dict(hook, url=origin + "/redirect"), "lab", batch, trusted)
            journal.delivered("webhook", batch, False, 3)
        with closing(Ledger(self.root, ["webhook"])) as journal:
            retry = journal.next_delivery("webhook", 9)
            self.assertEqual(retry, batch)
            send("webhook", hook, "lab", retry, trusted)
            path, auth, payload = requests[-1]
            self.assertEqual((path, auth), ("/webhook", "Bearer fixture-token"))
            self.assertNotIn(b"canary", payload)
            self.assertEqual(json.loads(payload)["messages"], batch)
            self.assertNotIn("/unexpected", [r[0] for r in requests])
            journal.delivered("webhook", retry, True, 10)
            self.assertFalse(journal.next_delivery("webhook", 100))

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
                with closing(Ledger(self.root)) as journal:
                    journal.record([{"event": "anomaly", "image": "/private/canary", "severity": "high"}],
                                   {"health": {"running": True, "progress": 42, "time": int(time.time())}})
                # All paths come from this test. The production remote command accepts only a
                # configured executable and an integer cursor.
                wrapper = self.root / "export-monitor"
                import shlex
                agent = Path(__file__).resolve().parents[1] / "scripts" / "agent.py"
                invocation = shlex.join([sys.executable, "-I", "-B", str(agent), "export",
                                         "--state", str(self.root)])
                wrapper.write_text("#!/bin/sh\nexec " + invocation + "\n")
                os.chmod(wrapper, 0o700)
                export_cmd = command(str(wrapper), "fixture", 1)[:-2] + ["export", "--after", "0"]
                export_cmd[1:1] = ["-F", str(config)]
                with snapshots(export_cmd, 10) as pages:
                    page = next(pages)
                    validate_export(page, 0)
                    self.assertEqual(page["progress"], 42)
                    self.assertNotIn("canary", str(page))
                known.write_text("")
                with snapshots(cmd, 10) as frames, self.assertRaises(EOFError):
                    next(frames)
            finally:
                server.terminate()


if __name__ == "__main__":
    collector = Path(sys.argv.pop(1)).resolve()
    sshd_root = Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
