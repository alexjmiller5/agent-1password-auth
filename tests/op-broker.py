#!/usr/bin/env python3
"""op-broker against a fake op: reads run at once, writes and `op run` wait
for an explicit approval, the unlocked session lives only in the broker, and
the window ends (with a logged reason) at its deadline or when the session dies."""

import base64
import json
import os
import importlib.util
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BROKER = ROOT / "scripts/op-broker.py"

FAKE_OP = "#!" + sys.executable + r""" -B
import os, sys
from pathlib import Path
state = Path(os.environ["FAKE_STATE"])
with open(state / "calls", "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
token = next((v for k, v in os.environ.items() if k.startswith("OP_SESSION_")), "")
if sys.argv[1:2] == ["signout"]:
    sys.exit(0)
if (state / "silent").exists():
    sys.exit(1)
if token != (state / "live").read_text().strip():
    print("[ERROR] You are not currently signed in", file=sys.stderr)
    sys.exit(1)
if os.environ.get("OP_SERVICE_ACCOUNT_TOKEN") or os.environ.get("OP_CONNECT_HOST"):
    print("leaked agent credential", file=sys.stderr)
    sys.exit(9)
if sys.argv[1:2] == ["read"]:
    print("secret-for-" + sys.argv[-1].split("/")[-1], end="")
elif sys.argv[1:3] == ["item", "create"]:
    import stat
    data = sys.stdin.read() if not stat.S_ISCHR(os.fstat(0).st_mode) else ""
    if not stat.S_ISCHR(os.fstat(0).st_mode) and not data:  # real op parses any piped stdin as a template
        print("[ERROR] invalid JSON in piped input", file=sys.stderr)
        sys.exit(1)
    print("created in " + os.getcwd() + " stdin=" + data)
elif sys.argv[1:3] == ["item", "edit"]:
    import time
    with open(state / "order", "a") as f:
        f.write("begin\n")
    time.sleep(0.4)
    with open(state / "order", "a") as f:
        f.write("end\n")
    print("stdin=" + sys.stdin.read())
elif sys.argv[1:2] == ["inject"]:
    print("stdin=" + sys.stdin.read())
else:
    print("ok " + " ".join(sys.argv[1:]))
"""


class BrokerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/tmp", ignore_cleanup_errors=True)  # short path: AF_UNIX limit
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "home/.config/op").mkdir(parents=True)
        (self.root / "home/.config/op/config").write_text(
            json.dumps({"accounts": [{"shorthand": "my"}]}))
        self.op = self.root / "op"
        self.op.write_text(FAKE_OP)
        self.op.chmod(0o700)
        (self.root / "live").write_text(f"tok-1 {self.root}/state/op-broker/op-config")
        exp = self.root / "signin.exp"
        exp.write_text('if {$env(OP_PW) ne "right"} { puts stderr "You are not currently signed in"; exit 1 }\n'
                       'puts "tok-1 $env(OP_CONFIG_DIR)"\n')
        self.env = {
            "PATH": "/usr/bin:/bin", "HOME": str(self.root / "home"),
            "XDG_STATE_HOME": str(self.root / "state"), "FAKE_STATE": str(self.root),
            "OP_BROKER_OP": str(self.op), "OP_BROKER_PING": "0.3",
            "OP_BROKER_WAIT": "1", "OP_BROKER_NOTIFY": f"cat > {self.root}/notified",
            "OP_SERVICE_ACCOUNT_TOKEN": "agent-sa", "OP_BROKER_SIGNIN_EXP": str(exp),
        }
        self.serve()
        sock = self.root / "state/op-broker/broker.sock"
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.05)

    def serve(self):
        self.server = subprocess.Popen([sys.executable, BROKER, "serve"], env=self.env, start_new_session=True)
        self.addCleanup(self.stop)

    def stop(self):
        """Kill the whole group: an op call still running would write into the folder being removed."""
        if self.server.poll() is None:
            os.killpg(self.server.pid, signal.SIGKILL)
            self.server.wait()

    def cli(self, *args, stdin="", cwd=None, extra=None):
        return subprocess.run([sys.executable, BROKER, *args], env={**self.env, **(extra or {})},
                              input=stdin, capture_output=True, text=True, cwd=cwd, timeout=20)

    def unlock(self, hours="1"):
        r = self.cli("signin", hours, stdin="right\n")
        self.assertEqual(r.returncode, 0, r.stderr)

    def calls(self):
        p = self.root / "calls"
        return p.read_text() if p.exists() else ""

    def pending_ids(self):
        return [p["id"] for p in json.loads(self.cli("list", "--json").stdout)]

    def test_locked_until_loaded_and_no_session_file_on_disk(self):
        self.assertIn("locked", self.cli("status").stdout)
        r = self.cli("call", "--", "read", "op://v/i/f")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("op-unlock", r.stderr)
        self.unlock()
        self.assertIn("unlocked", self.cli("status").stdout)
        self.assertNotEqual(self.cli("signin", "1", stdin="wrong\n").returncode, 0)
        self.assertIn("unlocked", self.cli("status").stdout, "a wrong password ended the open window")
        on_disk = subprocess.run(["grep", "-r", "tok-1", str(self.root / "state"), str(self.root / "home")],
                                 capture_output=True)
        self.assertNotEqual(on_disk.returncode, 0, "session token written to disk")

    def test_reads_run_at_once_without_agent_credentials(self):
        self.unlock()
        r = self.cli("call", "--", "read", "op://v/i/pw")
        self.assertEqual((r.returncode, r.stdout), (0, "secret-for-pw"), r.stderr)
        self.assertEqual(self.pending_ids(), [])

    def test_write_waits_then_runs_once_approved_in_callers_cwd(self):
        self.unlock()
        work = self.root / "work"
        work.mkdir()
        r = self.cli("call", "--", "item", "create", "--vault", "v", "password=hunter2",
                     stdin="tmpl", cwd=work)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn("approval", r.stderr)
        self.assertNotIn("item create", self.calls(), "write ran before approval")
        [rid] = self.pending_ids()
        self.assertIn(rid, r.stderr)
        listing = self.cli("list").stdout
        self.assertIn("password=•••", listing)
        self.assertNotIn("hunter2", listing + (self.root / "notified").read_text())
        self.assertEqual(self.cli("approve", "--yes", rid, stdin="right\n").returncode, 0)
        done = self.cli("wait", rid)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), f"created in {work.resolve()} stdin=tmpl")
        self.assertEqual(self.calls().count("item create"), 1)

    def test_writes_approved_together_run_one_at_a_time(self):
        # Two edits in one vault at the same moment make 1Password refuse one with a conflict.
        self.unlock()
        self.cli("call", "--", "item", "edit", "a", "--title", "x")
        self.cli("call", "--", "item", "edit", "b", "--title", "y")
        ids = self.pending_ids()
        self.assertEqual(self.cli("approve", "--yes", *ids, stdin="right\n").returncode, 0)
        for rid in ids:
            self.assertEqual(self.cli("wait", rid).returncode, 0)
        self.assertEqual((self.root / "order").read_text().split(), ["begin", "end", "begin", "end"])

    def test_a_failed_notice_is_sent_again(self):
        self.unlock()
        hook = (f"if [ -e {self.root}/tried ]; then cat > {self.root}/notified; "
                f"else touch {self.root}/tried; exit 1; fi")
        self.cli("call", "--", "item", "delete", "a", extra={"OP_BROKER_NOTIFY": hook})
        [rid] = self.pending_ids()
        self.assertIn(rid, (self.root / "notified").read_text())

    def test_a_notice_that_never_arrives_is_reported(self):
        self.unlock()
        r = self.cli("call", "--", "item", "delete", "a", extra={"OP_BROKER_NOTIFY": "exit 1"})
        self.assertIn("could not be told", r.stderr)

    def test_a_write_without_piped_input_gets_no_empty_pipe(self):
        self.unlock()
        self.cli("call", "--", "item", "create", "--vault", "v")
        [rid] = self.pending_ids()
        self.cli("approve", "--yes", rid, stdin="right\n")
        r = self.cli("wait", rid)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("stdin=", r.stdout)

    def piped(self, *args, sends=None, after=0.0, sock=False, wait="1.5"):
        """Run `call` with stdin held open: `sends` arrives `after` seconds in, or never."""
        if sock:
            ours, theirs = socket.socketpair()
            write, done = ours.sendall, ours.close
        else:
            theirs, ours = os.pipe()
            write, done = (lambda d: os.write(ours, d)), (lambda: os.close(ours))
        p = subprocess.Popen([sys.executable, BROKER, "call", "--", *args], stdin=theirs,
                             env={**self.env, "OP_BROKER_STDIN_WAIT": wait}, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        theirs.close() if sock else os.close(theirs)
        try:
            if sends is not None:
                time.sleep(after)
                write(sends)
                done()
            out, err = p.communicate(timeout=15)
        finally:
            p.kill()
            if sends is None:
                done()
        return p.returncode, out, err

    def test_input_from_a_slow_producer_reaches_the_write(self):
        self.unlock()
        for sock, args in ((False, ("item", "edit", "x", "--tags", "t")), (True, ("item", "create", "-"))):
            code, _, err = self.piped(*args, sends=b'{"a":1}', after=1.5, sock=sock, wait="10")
            self.assertEqual(code, 75, err)
            [rid] = self.pending_ids()
            self.cli("approve", "--yes", rid, stdin="right\n")
            self.assertIn('stdin={"a":1}', self.cli("wait", rid).stdout)

    def test_a_silent_open_pipe_refuses_the_edit_instead_of_dropping_its_input(self):
        self.unlock()
        for sock, args in ((False, ("item", "edit", "x", "--tags", "t")), (True, ("item", "create", "-"))):
            code, _, err = self.piped(*args, sock=sock)
            self.assertEqual(code, 1, err)
            self.assertIn("/dev/null", err)
        self.assertEqual(self.pending_ids(), [])

    def test_an_idle_agent_shell_socket_or_a_command_without_input_still_queues(self):
        self.unlock()
        code, _, err = self.piped("item", "edit", "x", "--tags", "t", sock=True, wait="30")
        self.assertEqual(code, 75, err)
        self.assertIn("without piped input", err)
        code, _, err = self.piped("item", "delete", "x", wait="30")
        self.assertEqual(code, 75, err)
        self.assertEqual(len(self.pending_ids()), 2)

    def test_inject_gets_its_piped_template(self):
        self.unlock()
        code, out, err = self.piped("inject", sends=b"tmpl", after=0.8, wait="10")
        self.assertEqual((code, out), (0, "stdin=tmpl\n"), err)
        for flags in (("-i", "f"), ("--help",)):
            code, out, err = self.piped("inject", *flags, wait="30")
            self.assertEqual((code, out), (0, "stdin=\n"), err)

    def test_interactive_enter_approves_the_whole_listed_batch(self):
        self.unlock()
        self.cli("call", "--", "item", "delete", "a")
        self.cli("call", "--", "vault", "create", "b")
        ids = self.pending_ids()
        self.assertEqual(len(ids), 2)
        r = self.cli("approve", stdin="\nright\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pending_ids(), [])
        for rid in ids:
            self.cli("wait", rid)
        self.assertIn("item delete a", self.calls())
        self.assertIn("vault create b", self.calls())

    def test_denied_write_never_runs(self):
        self.unlock()
        self.cli("call", "--", "item", "delete", "x")
        [rid] = self.pending_ids()
        self.cli("approve", stdin="n\n")
        r = self.cli("wait", rid)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("denied", r.stderr)
        self.assertNotIn("item delete", self.calls())

    def test_op_run_needs_approval_then_injects_secrets_locally(self):
        self.unlock()
        envfile = self.root / ".env.tpl"
        envfile.write_text("# c\nAPI=op://v/i/api\nPLAIN=hello\n")
        cmd = ["run", "--env-file", str(envfile), "--", "/bin/sh", "-c", 'echo "$API $PLAIN $LOCAL"']
        r = self.cli("call", "--", *cmd, extra={"LOCAL": "op://v/i/local"})
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertNotIn("read", self.calls(), "secrets resolved before approval")
        [rid] = self.pending_ids()
        self.assertIn("/bin/sh", self.cli("list").stdout)
        self.cli("approve", "--yes", rid, stdin="right\n")
        out = self.cli("wait", rid, extra={"LOCAL": "op://v/i/local"})
        self.assertEqual(out.stdout.strip(), "secret-for-api hello secret-for-local", out.stderr)

    def test_approval_needs_the_account_password(self):
        self.unlock()
        self.cli("call", "--", "item", "delete", "x")
        [rid] = self.pending_ids()
        for proof in ("", "wrong\n"):  # an agent on this user holds the socket, not the password
            r = self.cli("approve", "--yes", rid, stdin=proof)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("wrong account password", r.stderr)
        self.assertEqual(self.pending_ids(), [rid])
        self.assertNotIn("item delete", self.calls())
        self.assertEqual(self.cli("approve", "--deny", rid).returncode, 0, "denying needs no proof")
        self.assertEqual(self.pending_ids(), [])

    @staticmethod
    def keypair():
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        key = ec.generate_private_key(ec.SECP256R1())
        pub = key.public_key().public_bytes(serialization.Encoding.X962,
                                            serialization.PublicFormat.UncompressedPoint)
        return key, base64.b64encode(pub).decode()

    def keyed_unlock(self, extra=None):
        key, pub = self.keypair()
        r = self.cli("signin", "1", stdin="right\n" + pub + "\n", extra=extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return key

    def sign(self, key, message):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        return base64.b64encode(key.sign(message.encode(), ec.ECDSA(hashes.SHA256()))).decode()

    def show(self, *ids):
        r = self.cli("approve", "--show", *ids)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_the_registered_approver_key_approves_exactly_what_it_signed(self):
        key = self.keyed_unlock()
        self.cli("call", "--", "item", "delete", "x")
        [p] = json.loads(self.cli("list", "--json").stdout)
        message = self.show(p["id"])
        self.assertTrue(message.startswith("op-broker approve\n" + p["id"] + " "), message)
        self.assertTrue(message.endswith(" " + p["summary"] + "\n"), "the popup shows what gets signed")
        lie = self.sign(key, message.replace(p["summary"], "op item get harmless"))  # a doctored popup
        self.assertNotEqual(self.cli("approve", "--signed", p["id"], stdin=lie).returncode, 0)
        from cryptography.hazmat.primitives.asymmetric import ec
        stranger = self.sign(ec.generate_private_key(ec.SECP256R1()), message)
        self.assertNotEqual(self.cli("approve", "--signed", p["id"], stdin=stranger).returncode, 0)
        self.assertNotIn("item delete", self.calls())
        r = self.cli("approve", "--signed", p["id"], stdin=self.sign(key, message))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.cli("wait", p["id"]).returncode, 0)
        self.assertIn("item delete x", self.calls())

    def test_each_signed_line_binds_a_fresh_nonce_and_the_exact_request(self):
        key = self.keyed_unlock()
        self.cli("call", "--", "item", "delete", "x")
        self.cli("call", "--", "item", "delete", "x")
        self.cli("call", "--", "item", "delete", "x", cwd="/")
        a, b, c = self.pending_ids()
        la, lb, lc = (self.show(i).splitlines()[1].split(" ", 3) for i in (a, b, c))
        self.assertNotEqual(la[1], lb[1], "same command, same nonce: a signature could replay")
        self.assertEqual(la[2], lb[2], "the request hash covers the request, not the nonce")
        self.assertNotEqual(la[2], lc[2], "the request hash must cover the cwd")
        self.assertEqual(la[3], lc[3])
        # a signature over one request never approves another with the same summary
        sig = self.sign(key, self.show(a).replace(a, b).replace(la[1], lb[1]).replace(la[2], lc[2]))
        self.assertNotEqual(self.cli("approve", "--signed", c, stdin=sig).returncode, 0)
        self.assertEqual(self.cli("approve", "--signed", a, b, stdin=self.sign(key, self.show(a, b))).returncode, 0)

    def test_a_pinned_approver_key_overrides_the_one_sent_at_signin(self):
        pinned, pub = self.keypair()
        self.stop()
        self.env["OP_BROKER_APPROVER"] = pub
        self.serve()
        time.sleep(0.5)
        planted = self.keyed_unlock()  # a non-biometric key planted on the approving Mac
        self.cli("call", "--", "item", "delete", "x")
        [rid] = self.pending_ids()
        self.assertNotEqual(self.cli("approve", "--signed", rid, stdin=self.sign(planted, self.show(rid))).returncode, 0)
        r = self.cli("approve", "--signed", rid, stdin=self.sign(pinned, self.show(rid)))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_signatures_need_a_key_registered_at_signin(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        self.unlock()  # password-only window, as from a phone
        self.cli("call", "--", "item", "delete", "x")
        [p] = json.loads(self.cli("list", "--json").stdout)
        sig = self.sign(ec.generate_private_key(ec.SECP256R1()), self.show(p["id"]))
        r = self.cli("approve", "--signed", p["id"], stdin=sig)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("signature", r.stderr)
        self.assertEqual(self.cli("approve", "--yes", p["id"], stdin="right\n").returncode, 0)

    def test_repeated_wrong_approval_passwords_close_the_window(self):
        self.unlock()
        self.cli("call", "--", "item", "delete", "x")
        [rid] = self.pending_ids()
        for _ in range(5):
            self.cli("approve", "--yes", rid, stdin="guess\n")
        self.assertIn("locked", self.cli("status").stdout)
        self.assertNotIn("item delete", self.calls())

    def test_approving_while_locked_is_refused_and_keeps_the_request(self):
        self.unlock()
        self.cli("call", "--", "item", "delete", "x")
        self.cli("lock")
        r = self.cli("approve", "--yes", *self.pending_ids(), stdin="right\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("op-unlock", r.stderr)
        self.assertEqual(len(self.pending_ids()), 1)

    def test_window_ends_and_logs_when_the_session_dies(self):
        self.unlock()
        (self.root / "live").write_text("other")
        log = self.root / "state/op-broker/op-broker.log"
        for _ in range(100):
            if "locked" in self.cli("status").stdout and log.exists() and "not currently signed in" in log.read_text():
                break
            time.sleep(0.1)
        self.assertIn("locked", self.cli("status").stdout)
        self.assertIn("not currently signed in", log.read_text())

    def test_window_ends_at_its_deadline(self):
        self.unlock("0.0002")  # under a second
        time.sleep(1.5)
        self.assertIn("locked", self.cli("status").stdout)
        self.assertIn("deadline", (self.root / "state/op-broker/op-broker.log").read_text())

    def test_messages_name_the_configured_owner_and_service_label(self):
        r = self.cli("call", "--", "read", "op://v/i/f", extra={"OP_BROKER_OWNER": "Sam"})
        self.assertIn("the owner", r.stderr, "the broker itself runs with the default owner")
        self.unlock()
        r = self.cli("call", "--", "item", "delete", "x", extra={"OP_BROKER_OWNER": "Sam"})
        self.assertIn("waiting for Sam's approval", r.stderr)
        self.assertIn("the owner's approval", self.cli("call", "--", "item", "delete", "y").stderr)
        self.stop()
        r = self.cli("status", extra={"OP_BROKER_LABEL": "org.example.broker"})
        self.assertIn("gui/$UID/org.example.broker", r.stderr)
        self.assertIn("gui/$UID/org.nix-community.op-broker", self.cli("status").stderr)
        self.assertNotRegex(BROKER.read_text(), "Alex|alexmiller")

    def test_window_ends_when_the_session_check_fails_without_output(self):
        self.unlock()
        (self.root / "silent").write_text("")
        for _ in range(60):
            if self.cli("status").stdout.strip() == "locked":
                break
            time.sleep(0.1)
        self.assertEqual(self.cli("status").stdout.strip(), "locked")
        self.assertIn("session check failed: no output", (self.root / "state/op-broker/op-broker.log").read_text())

    def test_deadline_holds_when_the_keepalive_thread_cannot_read_the_config(self):
        self.unlock("0.0005")  # 1.8 s
        (self.root / "state/op-broker/op-config/config").write_text("not json")
        time.sleep(2.3)
        self.assertEqual(self.cli("status").stdout.strip(), "locked")
        r = self.cli("call", "--", "read", "op://v/i/pw")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("locked", r.stderr)
        self.assertNotIn("secret-for", r.stdout)


class DeadlineWithoutKeepaliveTests(unittest.TestCase):
    """Every request path ends an expired window itself; no keepalive thread runs here."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/tmp", ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        spec = importlib.util.spec_from_file_location("op_broker", BROKER)
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.mod.STATE = self.root
        self.mod.LOG = self.root / "op-broker.log"
        self.mod.OP_CONFIG = self.root / "op-config"
        self.mod.OP_CONFIG.mkdir()
        (self.mod.OP_CONFIG / "config").write_text(json.dumps({"accounts": [{"shorthand": "my"}]}))
        calls = self.root / "calls"
        op = self.root / "op"
        op.write_text(f'#!/bin/sh\necho "$@" >> {calls}\necho ran\n')
        op.chmod(0o700)
        self.mod.ENV = {**os.environ, "OP_BROKER_OP": str(op)}
        self.calls = lambda: calls.read_text() if calls.exists() else ""
        self.broker = self.mod.Broker()
        self.broker.token, self.broker.deadline = "tok", time.time() - 1

    def test_status_reports_locked_and_ends_the_window(self):
        self.assertEqual(self.broker.handle({"op": "status"}), {"unlocked": False, "until": None})
        self.assertIsNone(self.broker.token)
        self.assertIn("signout", self.calls())
        self.assertIn("deadline", self.mod.LOG.read_text())

    def test_read_is_refused(self):
        reply = self.broker.handle({"op": "call", "args": ["read", "op://v/i/f"], "run": None})
        self.assertIn("locked", reply.get("error", ""))
        self.assertNotIn("read", self.calls())

    def test_write_is_not_queued(self):
        reply = self.broker.handle({"op": "call", "args": ["item", "delete", "x"], "run": None})
        self.assertIn("locked", reply.get("error", ""))
        self.assertEqual(self.broker.requests, {})

    def test_approval_is_refused_and_nothing_runs(self):
        self.broker.requests["r1"] = {"id": "r1", "state": "pending", "created": time.time(), "summary": "s",
                                      "req": {"args": ["item", "delete", "x"], "run": None}, "cwd": None}
        reply = self.broker.handle({"op": "decide", "ids": ["r1"], "approve": True, "password": "pw"})
        self.assertIn("locked", reply.get("error", ""))
        self.assertEqual(self.broker.requests["r1"]["state"], "pending")
        time.sleep(0.3)
        self.assertNotIn("item delete", self.calls())

    def test_a_window_inside_its_deadline_still_answers(self):
        self.broker.deadline = time.time() + 60
        self.assertTrue(self.broker.handle({"op": "status"})["unlocked"])


if __name__ == "__main__":
    unittest.main()
