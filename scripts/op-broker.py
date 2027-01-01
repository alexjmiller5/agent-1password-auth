#!/usr/bin/env python3
"""Holds the owner's unlocked 1Password session in memory and runs op for agents.

Reads run at once. Every other command, `op run` included, waits until the
owner approves it (`op-approve`, or the popup fed by OP_BROKER_NOTIFY).
Approving takes a proof agents cannot produce, since they share this user and
its socket: the account password again, or a signature by the approver key
registered with the window's sign-in (op-approve-key: a Secure Enclave key
that signs only after Touch ID), or the key pinned in OP_BROKER_APPROVER,
which overrides it. The signature covers each request's id, a fresh nonce, a
hash of the exact request and its summary, so it approves exactly what the
owner was shown, once. The popup fetches that text with `approve --show`.
The session token never touches disk, and op runs against a private config
directory so its daemon is not shared with (and restarted by) other op clients.

  op-broker serve                      launchd job
  op-broker signin HOURS < password [newline approver public key]
                                       op-unlock: sign in here, inside the broker's own
                                       process tree, so op's session daemon outlives the
                                       ssh session that typed the password
  op-broker status | lock
  op-broker call -- <op args>          op-personal on this machine
  op-broker wait ID                    result of an approved request
  op-broker list [--json]
  op-broker approve [--yes ID.. | --deny ID..]   no IDs: Enter approves every listed request;
                                       approving reads the password from the terminal,
                                       or from the next stdin line when stdin is a pipe
  op-broker approve --show ID..        print the message the approver key signs for these requests
  op-broker approve --signed ID..      the approver key's signature of that message on stdin
"""

import base64
import hashlib
import hmac
import getpass
import json
import os
import re
import secrets
import select
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from op_args import command_args, is_read  # noqa: E402

ENV = os.environ
STATE = Path(ENV.get("XDG_STATE_HOME") or Path(ENV["HOME"]) / ".local/state") / "op-broker"
SOCK = STATE / "broker.sock"
OP_CONFIG = STATE / "op-config"
LOG = STATE / "op-broker.log"
PING = float(ENV.get("OP_BROKER_PING", "600"))  # op sessions die after 30 idle minutes
EXPIRY = float(ENV.get("OP_BROKER_EXPIRY", str(3 * 86400)))
WAIT = float(ENV.get("OP_BROKER_WAIT", "300"))
STDIN_WAIT = float(ENV.get("OP_BROKER_STDIN_WAIT", "60"))  # for the first byte of expected input
PENDING_EXIT = 75
PROOF_TRIES = 5  # wrong approval passwords before the window closes
OWNER = ENV.get("OP_BROKER_OWNER") or "the owner"  # who unlocks and approves, as messages name them
LABEL = ENV.get("OP_BROKER_LABEL") or "org.nix-community.op-broker"  # the launchd job running `serve`
APPROVAL_HINT = (f"writes and `op run` always need {OWNER}'s approval (op-approve on the broker's "
                 "machine, or its notification popup)")


def log(message):
    STATE.mkdir(parents=True, exist_ok=True)
    with open(LOG, "a") as f:
        f.write(time.strftime("%F %T ") + message + "\n")


def display(args):
    """The command as the owner sees it: assignment values are masked."""
    shown = []
    for a in args:
        m = re.match(r"^([^-=][^=]*)=(.+)$", a)
        shown.append(f"{m.group(1)}=•••" if m and not a.startswith("op://") else a)
    return "op " + " ".join(shown)


# ---------------------------------------------------------------- server


class Broker:
    def __init__(self):
        self.lock = threading.Condition()
        self.token = None
        self.deadline = 0.0
        self.generation = 0
        self.requests = {}
        self.proof = None  # (salt, scrypt of the account password), set by signin
        self.wrong = 0
        self.approver = None  # public key registered by signin, if any

    @staticmethod
    def digest(password, salt):
        return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)

    def proven(self, password):
        if not self.proof or not isinstance(password, str):
            return False
        salt, digest = self.proof
        return hmac.compare_digest(self.digest(password, salt), digest)

    def signed(self, ids, signature):
        if not self.approver or not isinstance(signature, str):
            return False
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        message = self.message(ids)
        try:
            self.approver.verify(unb64(signature), message, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False

    def message(self, ids):
        """What the approver key signs: one line per pending request the owner is shown."""
        lines = [f"{r['id']} {r['nonce']} {r['hash']} {r['summary']}\n" for r in
                 (self.requests.get(rid) for rid in ids) if r and r["state"] == "pending"]
        return ("op-broker approve\n" + "".join(lines)).encode()

    def op_env(self, token=None):
        env = {k: v for k, v in ENV.items()
               if k not in ("OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_HOST", "OP_CONNECT_TOKEN")
               and not k.startswith("OP_SESSION")}
        env["OP_CONFIG_DIR"] = str(OP_CONFIG)
        try:
            accounts = json.loads((OP_CONFIG / "config").read_text()).get("accounts", [])
        except (OSError, ValueError, AttributeError):  # no session variable: op answers "not signed in"
            accounts = []
        for a in accounts:
            if a.get("shorthand"):
                env["OP_SESSION_" + a["shorthand"]] = token or self.token or ""
        return env

    def op(self, args, cwd=None, stdin=None):
        if self.expired():
            return {"code": 1, "stdout": "", "stderr": b64(b"op-broker: locked\n")}
        try:
            r = subprocess.run([ENV.get("OP_BROKER_OP", "op"), *args], env=self.op_env(),
                               cwd=cwd if cwd and os.path.isdir(cwd) else None,
                               # no input: /dev/null, since op parses any piped stdin as a JSON template
                               input=stdin or None, stdin=None if stdin else subprocess.DEVNULL,
                               capture_output=True, timeout=300)
            return {"code": r.returncode, "stdout": b64(r.stdout), "stderr": b64(r.stderr)}
        except (OSError, subprocess.TimeoutExpired) as error:
            return {"code": 1, "stdout": "", "stderr": b64(f"op-broker: {error}\n".encode())}

    def end(self, why):
        with self.lock:
            token, self.token = self.token, None
            self.proof, self.wrong, self.approver = None, 0, None
        if not token:
            return
        log(f"window ended: {why}")
        try:
            subprocess.run([ENV.get("OP_BROKER_OP", "op"), "signout"], env=self.op_env(token),
                           capture_output=True, check=False, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as error:  # the window is closed either way
            log(f"signout failed: {error}")

    def expired(self):
        """True when locked. Every request path asks, so the deadline holds without the keepalive thread."""
        if self.token and time.time() >= self.deadline:
            self.end("deadline")
        return not self.token

    def keepalive(self, generation):
        try:
            why = self.watch(generation)
        except Exception as error:  # a crashed watcher must not leave the window open
            why = f"keepalive failed: {error!r}"
        if why and generation == self.generation:
            self.end(why)

    def watch(self, generation):
        """Why this window must end; None once it is closed or replaced."""
        while True:
            time.sleep(min(PING, max(self.deadline - time.time(), 0.05)))
            if generation != self.generation or not self.token:
                return None
            if time.time() >= self.deadline:
                return "deadline"
            for _ in range(5):  # one failed check is usually the network
                r = self.op(["vault", "list"])
                if r["code"] == 0 or generation != self.generation:
                    break
                time.sleep(PING / 10 if PING < 60 else 60)
            else:
                lines = unb64(r["stderr"]).decode(errors="replace").strip().splitlines()
                return "session check failed: " + (lines[-1] if lines else "no output")

    def load(self, token, hours):
        user_config = Path(ENV["HOME"]) / ".config/op/config"
        OP_CONFIG.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not (OP_CONFIG / "config").exists() and user_config.exists():
            shutil.copyfile(user_config, OP_CONFIG / "config")
        with self.lock:
            self.token, self.deadline = token, time.time() + hours * 3600
            self.generation += 1
            generation = self.generation
        threading.Thread(target=self.keepalive, args=(generation,), daemon=True).start()
        log(f"window opened for {hours:g}h")
        return {"ok": True}

    def signin(self, password, hours, approver=None):
        approver = ENV.get("OP_BROKER_APPROVER") or approver  # a pinned key beats one sent over ssh
        if approver:
            from cryptography.hazmat.primitives.asymmetric import ec
            try:
                approver = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64(approver))
            except ValueError:
                return {"error": "sign-in refused: the approver key is not a P-256 public key"}
        user_config = Path(ENV["HOME"]) / ".config/op/config"
        OP_CONFIG.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not (OP_CONFIG / "config").exists() and user_config.exists():
            shutil.copyfile(user_config, OP_CONFIG / "config")
        env = {k: v for k, v in self.op_env().items() if not k.startswith("OP_SESSION")}
        env |= {"OP_BIN": ENV.get("OP_BROKER_OP", "op"), "OP_PW": password}
        try:
            r = subprocess.run(["expect", "-f", ENV["OP_BROKER_SIGNIN_EXP"]], env=env,
                               capture_output=True, text=True, timeout=90)
        except (OSError, KeyError, subprocess.TimeoutExpired) as error:
            return {"error": f"sign-in failed: {error}"}
        finally:
            del env
        token = r.stdout.strip()
        if r.returncode or not token:
            log("sign-in failed: " + (r.stderr.strip().splitlines() or ["no token"])[-1])
            return {"error": "sign-in failed: " + (r.stderr.strip() or "no token")}
        if self.token:  # replacing an open window: end the old session quietly
            self.generation += 1
            old, self.token = self.token, None
            subprocess.run([ENV.get("OP_BROKER_OP", "op"), "signout"], env=self.op_env(old),
                           capture_output=True, check=False)
        salt = os.urandom(16)
        self.proof, self.wrong = (salt, self.digest(password, salt)), 0
        self.approver = approver or None
        return self.load(token, hours)

    def purge(self):
        now = time.time()
        for rid, r in list(self.requests.items()):
            if now - r["created"] > EXPIRY or (r["state"] != "pending" and now - r.get("decided", now) > EXPIRY):
                if r["state"] == "pending":
                    log(f"request {rid} expired: {r['summary']}")
                del self.requests[rid]

    def handle(self, req):
        kind = req.get("op")
        with self.lock:
            self.purge()
        if kind == "signin":
            return self.signin(req["password"], float(req["hours"]), req.get("approver"))
        locked = self.expired()
        if kind == "status":
            return {"unlocked": not locked, "until": None if locked else self.deadline}
        if kind == "lock":
            self.generation += 1
            was = bool(self.token)
            self.end("locked by op-unlock lock")
            return {"was_unlocked": was}
        if kind == "call":
            if locked:
                return {"error": f"locked: ask {OWNER} to run op-unlock (op-unlock request \"<why>\")"}
            args = req["args"]
            if req.get("run") is None and is_read(args):
                return {"result": self.op(args, req.get("cwd"), unb64(req.get("stdin") or ""))}
            summary = display(args) if req.get("run") is None else (
                "op run " + " ".join(req["run"]["command"]) + "  [secrets: " +
                ", ".join(f"{k}={v}" for k, v in sorted(req["run"]["refs"].items())) + "]")
            summary = summary.replace("\n", "\\n")  # one line each, as the approver is shown them
            digest = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).hexdigest()
            with self.lock:
                rid = uuid.uuid4().hex[:6]
                while rid in self.requests:
                    rid = uuid.uuid4().hex[:6]
                self.requests[rid] = {"id": rid, "state": "pending", "created": time.time(),
                                      "nonce": secrets.token_hex(16), "hash": digest,
                                      "summary": summary, "req": req, "cwd": req.get("cwd")}
            log(f"request {rid} waiting: {summary}")
            return {"pending": rid, "summary": summary}
        if kind == "list":
            return {"pending": [{"id": r["id"], "summary": r["summary"], "cwd": r["cwd"],
                                 "created": r["created"]}
                                for r in self.requests.values() if r["state"] == "pending"]}
        if kind == "show":
            return {"message": self.message(req["ids"]).decode()}
        if kind == "decide":
            if req["approve"] and locked:
                return {"error": "locked: run op-unlock first, then approve again"}
            if req["approve"] and not (self.proven(req.get("password"))
                                       or self.signed(req["ids"], req.get("signature"))):
                self.wrong += 1
                what = "signature" if "signature" in req else "password"
                log(f"approval refused: wrong {what} ({self.wrong}/{PROOF_TRIES})")
                if self.wrong >= PROOF_TRIES:
                    self.generation += 1
                    self.end("too many wrong approval proofs")
                return {"error": ("approval refused: bad approver signature (no key registered, or the "
                                  "requests changed)") if what == "signature"
                        else "approval refused: wrong account password"}
            approved = []
            for rid in req["ids"]:
                r = self.requests.get(rid)
                if not r or r["state"] != "pending":
                    continue
                r["state"] = "running" if req["approve"] else "denied"
                r["decided"] = time.time()
                log(f"request {rid} {'approved' if req['approve'] else 'denied'}: {r['summary']}")
                if req["approve"]:
                    approved.append(r)
            # One at a time: 1Password refuses concurrent edits in a vault with a conflict.
            threading.Thread(target=lambda: [self.execute(r) for r in approved], daemon=True).start()
            with self.lock:
                self.lock.notify_all()
            return {"ok": True}
        if kind == "wait":
            end = time.time() + float(req.get("timeout", 600))
            with self.lock:
                while True:
                    r = self.requests.get(req["id"])
                    if not r:
                        return {"error": "unknown or expired request " + req["id"]}
                    if r["state"] in ("done", "denied"):
                        if r["state"] == "done":
                            self.requests.pop(req["id"])  # results, secrets included, leave once
                            return {"result": r["result"]}
                        return {"error": f"request {req['id']} was denied"}
                    if time.time() >= end:
                        return {"pending": req["id"], "summary": r["summary"]}
                    self.lock.wait(min(5, end - time.time()))
        return {"error": f"unknown request {kind!r}"}

    def execute(self, r):
        req = r["req"]
        if req.get("run") is None:
            result = self.op(req["args"], req.get("cwd"), unb64(req.get("stdin") or ""))
        else:
            values, errors = {}, []
            for name, ref in req["run"]["refs"].items():
                got = self.op(["read", "--no-newline", ref])
                if got["code"]:
                    errors.append(f"{name}: " + unb64(got["stderr"]).decode().strip())
                values[name] = unb64(got["stdout"]).decode()
            result = ({"code": 1, "stdout": "", "stderr": b64(("\n".join(errors) + "\n").encode())}
                      if errors else {"code": 0, "env": values, "plain": req["run"]["plain"],
                                      "command": req["run"]["command"], "cwd": req.get("cwd")})
        with self.lock:
            r["state"], r["result"] = "done", result
            self.lock.notify_all()


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    return base64.b64decode(text or "")


def serve():
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(STATE, 0o700)
    if SOCK.exists():
        SOCK.unlink()
    broker = Broker()

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                reply = broker.handle(json.loads(self.rfile.readline()))
            except Exception as error:  # one bad request must not stop the broker
                reply = {"error": f"op-broker: {error}"}
            self.wfile.write(json.dumps(reply).encode() + b"\n")

    old = os.umask(0o077)
    server = socketserver.ThreadingUnixStreamServer(str(SOCK), Handler)
    os.umask(old)
    server.daemon_threads = True
    log("broker started (locked)")
    server.serve_forever()


# ---------------------------------------------------------------- client


def ask(req, timeout=None):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    try:
        s.connect(str(SOCK))
    except OSError:
        raise SystemExit(f"op-broker: the broker is not running (launchctl kickstart gui/$UID/{LABEL})")
    with s, s.makefile("rwb") as f:
        f.write(json.dumps(req).encode() + b"\n")
        f.flush()
        return json.loads(f.readline())


def piped_input(args):
    """What the caller pipes to op. An agent shell's own stdin can stay open and silent for good, so
    a wait always ends; a caller that clearly pipes something is refused then, never run without it."""
    command = command_args(args)
    named = "-" in args or (command[:1] == ["inject"]
                            and not any(a.startswith(("-i", "--in-file", "-h", "--help")) for a in command))
    if sys.stdin.isatty() or (is_read(args) and not named):
        return b""
    template = command[:2] in (["item", "create"], ["item", "edit"])
    # a shell pipeline is a FIFO; an agent shell's idle stdin is a socket
    expected = named or (template and stat.S_ISFIFO(os.fstat(0).st_mode))
    if select.select([sys.stdin], [], [], STDIN_WAIT if expected else 0.5)[0]:
        return sys.stdin.buffer.read()
    if expected:
        raise SystemExit(f"op-broker: nothing arrived on stdin within {STDIN_WAIT:g}s, so nothing was done. "
                         "Pipe the finished input, or add </dev/null if there is none.")
    if template:
        print("op-broker: continuing without piped input (none arrived)", file=sys.stderr)
    return b""


def parse_run(args):
    """`op run` options before `--`: env files and op:// variables become refs, resolved remotely."""
    split = args.index("--") if "--" in args else len(args)
    opts, command = args[1:split], args[split + 1:]
    if not command:
        raise SystemExit("op-broker: op run needs `-- <command>`")
    refs, plain, i = {}, {}, 0
    files = []
    while i < len(opts):
        a = opts[i]
        if a.startswith("--env-file="):
            files.append(a.split("=", 1)[1])
        elif a == "--env-file" and i + 1 < len(opts):
            files.append(opts[i + 1])
            i += 1
        i += 1
    for k, v in ENV.items():
        if v.startswith("op://"):
            refs[k] = v
    for name in files:
        for line in Path(name).read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.removeprefix("export ").split("=", 1)
            v = v.strip().strip("'\"")
            (refs if v.startswith("op://") else plain)[k.strip()] = v
    return {"refs": refs, "command": command, "plain": plain}


def finish(reply):
    if "error" in reply:
        print(f"op-broker: {reply['error']}", file=sys.stderr)
        return 1
    if "pending" in reply:
        print(f"op-broker: request {reply['pending']} is waiting for {OWNER}'s approval: {reply['summary']}\n"
              f"op-broker: {APPROVAL_HINT}. Not done yet: run `op-broker wait {reply['pending']}` as a "
              f"background command; it exits when {OWNER} approves or denies (requests last 3 days).",
              file=sys.stderr)
        return PENDING_EXIT
    result = reply["result"]
    if "env" in result:  # approved op run: the command runs here, with the secrets in its env
        if result.get("cwd") and os.path.isdir(result["cwd"]):
            os.chdir(result["cwd"])
        os.execvpe(result["command"][0], result["command"], {**ENV, **result["plain"], **result["env"]})
    sys.stdout.buffer.write(unb64(result["stdout"]))
    sys.stderr.buffer.write(unb64(result["stderr"]))
    return result["code"]


def notify(reply):
    hook = ENV.get("OP_BROKER_NOTIFY")
    if not hook or "pending" not in reply:
        return
    pending = ask({"op": "list"})["pending"]
    text = " ".join(p["id"] for p in pending) + "\n" + "\n".join(p["summary"] for p in pending) + "\n"
    for _ in range(3):  # a busy or sleeping approver machine often misses the first try
        try:
            if subprocess.run(hook, shell=True, input=text.encode(), timeout=30,
                              capture_output=True).returncode == 0:
                return
        except (OSError, subprocess.TimeoutExpired):
            pass
    print(f"op-broker: {OWNER} could not be told about this request; it stays pending. "
          "Ask them to run op-approve.", file=sys.stderr)


def wait_for(rid, total):
    end = time.time() + total
    while True:
        reply = ask({"op": "wait", "id": rid, "timeout": max(min(600, end - time.time()), 0)})
        if "pending" not in reply or time.time() >= end:
            return reply


def main(argv):
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "serve":
        return serve()
    if cmd == "signin":
        password = sys.stdin.readline().rstrip("\n")
        if not password:
            raise SystemExit("op-broker: no password on stdin")
        approver = sys.stdin.readline().strip()
        r = ask({"op": "signin", "password": password, "hours": rest[0] if rest else "24",
                 "approver": approver or None})
        del password
        if "error" in r:
            print(f"op-broker: {r['error']}", file=sys.stderr)
            return 1
        return 0
    if cmd == "status":
        r = ask({"op": "status"})
        print(f"unlocked until {time.strftime('%F %T', time.localtime(r['until']))}" if r["unlocked"] else "locked")
        return 0
    if cmd == "lock":
        print("locked" if ask({"op": "lock"})["was_unlocked"] else "already locked")
        return 0
    if cmd == "call":
        args = rest[1:] if rest[:1] == ["--"] else rest
        req = {"op": "call", "args": args, "cwd": os.getcwd(), "run": None, "stdin": ""}
        if command_args(args)[:1] == ["run"]:
            req["run"] = parse_run(args)
        else:
            req["stdin"] = b64(piped_input(args))
        reply = ask(req)
        notify(reply)
        if "pending" in reply:
            print(f"op-broker: waiting up to {WAIT:g}s for approval of request {reply['pending']}...",
                  file=sys.stderr)
            reply = wait_for(reply["pending"], WAIT)
        return finish(reply)
    if cmd == "wait":
        return finish(wait_for(rest[0], EXPIRY))
    if cmd == "list":
        pending = ask({"op": "list"})["pending"]
        if rest[:1] == ["--json"]:
            print(json.dumps(pending))
        else:
            for p in pending:
                print(f"{p['id']}  {p['summary']}  (in {p['cwd']})")
            if not pending:
                print("nothing waiting")
        return 0
    if cmd == "approve":
        if rest[:1] == ["--show"]:
            r = ask({"op": "show", "ids": rest[1:]})
            if "error" in r:
                print("op-broker: " + r["error"], file=sys.stderr)
                return 1
            print(r["message"], end="")
            return 0
        if rest[:1] == ["--signed"]:
            r = ask({"op": "decide", "ids": rest[1:], "approve": True, "signature": sys.stdin.read().strip()})
            if "error" in r:
                print(f"op-broker: {r['error']}", file=sys.stderr)
                return 1
            print("approved " + " ".join(rest[1:]))
            return 0
        if rest[:1] in (["--yes"], ["--deny"]):
            ids, approve = rest[1:], rest[0] == "--yes"
        else:
            pending = ask({"op": "list"})["pending"]
            if not pending:
                print("nothing waiting")
                return 0
            for p in pending:
                print(f"  {p['id']}  {p['summary']}\n          in {p['cwd']}")
            answer = input(f"Approve these {len(pending)}? [Enter = approve, n = deny] ").strip().lower()
            ids, approve = [p["id"] for p in pending], answer in ("", "y", "yes")
        req = {"op": "decide", "ids": ids, "approve": approve}
        if approve:
            req["password"] = (getpass.getpass(f"{OWNER}'s 1Password account password: ") if sys.stdin.isatty()
                               else sys.stdin.readline().rstrip("\n"))
        r = ask(req)
        req.pop("password", None)
        if "error" in r:
            print(f"op-broker: {r['error']}", file=sys.stderr)
            return 1
        print(("approved " if approve else "denied ") + " ".join(ids))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
