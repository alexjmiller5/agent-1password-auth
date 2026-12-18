#!/usr/bin/env python3
"""Isolated real Git signing tests. """

from pathlib import Path
import subprocess
import tempfile
import unittest


SIGNER = Path(__file__).resolve().parents[1] / "scripts/op-ssh-sign-auto"


class SigningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sign-test-", dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = {
            "HOME": str(self.root),
            "PATH": f"{self.root / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin",
            "USER": "signing-test",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "OP_SSH_SIGN_KEY_REF": "op://fixture-vault/fixture-item/private key?ssh-format=openssh",
        }
        (self.root / "bin").mkdir()
        (self.root / ".ssh").mkdir()
        config = self.root / ".config/agent-shell"
        config.mkdir(parents=True)
        # Model the initializer's supported seam, including token removal.
        (config / "env.sh").write_text(
            'if [ "${AGENT_OP_AUTH:-}" = desktop ]; then\n'
            '  unset OP_SERVICE_ACCOUNT_TOKEN\n'
            'fi\n'
        )
        self.key = self.root / "fixture-key"
        self.run_cmd("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key))
        pub = self.key.with_suffix(".pub").read_text()
        (self.root / ".ssh/claude-code-signing.pub").write_text(pub)
        self.env["OP_SSH_SIGN_PUBKEY"] = str(self.root / ".ssh/claude-code-signing.pub")
        (self.root / "allowed-signers").write_text("fixture@example.invalid " + pub)
        self.op = self.root / "bin/op"
        self.op.write_text(
            '#!/bin/bash\nset -eu\n'
            'test "$1" = read\n'
            'printf "%s\\n" "$2" > "$HOME/op-ref"\n'
            'printf "%s\\n" "$SSH_AUTH_SOCK" > "$HOME/agent-socket"\n'
            '/bin/cat "$HOME/fixture-key"\n'
            'exit "${TEST_OP_EXIT:-0}"\n'
        )
        self.op.chmod(0o700)
        self.repo = self.root / "repo"
        self.run_cmd("git", "init", "-q", str(self.repo))
        for name, value in {
            "user.name": "Signing Fixture",
            "user.email": "fixture@example.invalid",
            "gpg.format": "ssh",
            "gpg.ssh.program": str(SIGNER),
            "gpg.ssh.allowedSignersFile": str(self.root / "allowed-signers"),
            "user.signingkey": str(self.root / ".ssh/claude-code-signing.pub"),
            "commit.gpgsign": "true",
        }.items():
            self.git("config", name, value)

    def run_cmd(self, *args, check=True):
        result = subprocess.run(args, env=self.env, text=True, capture_output=True, timeout=15)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def git(self, *args, **kwargs):
        return self.run_cmd("git", "-C", str(self.repo), *args, **kwargs)

    def assert_agent_stopped(self):
        socket = (self.root / "agent-socket").read_text().strip()
        self.assertFalse(Path(socket).exists(), "ephemeral signing agent leaked")

    def assert_signed(self):
        self.git("commit", "--allow-empty", "-qm", "Synthetic signing check")
        self.git("verify-commit", "HEAD")
        self.assert_agent_stopped()
        reference = (self.root / "op-ref").read_text()
        self.assertIn("op://fixture-vault/fixture-item/private key", reference)

    def test_desktop_agent_signs_without_forwarded_socket(self):
        self.env.update(AGENT_SHELL="codex", AGENT_OP_AUTH="desktop", OP_SERVICE_ACCOUNT_TOKEN="fixture")
        self.assert_signed()

    def test_agent_without_sa_token_signs(self):
        self.env["AGENT_SHELL"] = "claude"
        self.assert_signed()

    def test_existing_sa_signing_works(self):
        self.env["OP_SERVICE_ACCOUNT_TOKEN"] = "fixture"
        self.assert_signed()

    def test_failed_read_cannot_commit_even_if_key_was_emitted(self):
        self.env.update(AGENT_SHELL="codex", OP_SERVICE_ACCOUNT_TOKEN="fixture", TEST_OP_EXIT="1")
        result = self.git("commit", "--allow-empty", "-qm", "Must fail", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotEqual(self.git("rev-parse", "--verify", "HEAD", check=False).returncode, 0)
        self.assert_agent_stopped()

    def test_verification_never_reads_private_key(self):
        self.env["OP_SERVICE_ACCOUNT_TOKEN"] = "fixture"
        self.assert_signed()
        (self.root / "op-ref").unlink()
        self.env.update(AGENT_OP_AUTH="desktop", AGENT_SHELL="codex", TEST_OP_EXIT="1")
        self.git("verify-commit", "HEAD")
        self.assertFalse((self.root / "op-ref").exists())

    @unittest.skipIf(Path("/Applications/1Password.app/Contents/MacOS/op-ssh-sign").exists(), "headless fallback only")
    def test_human_shell_keeps_ssh_keygen_fallback(self):
        self.git("config", "user.signingkey", str(self.key))
        self.git("commit", "--allow-empty", "-qm", "Human fixture")
        self.git("verify-commit", "HEAD")
        self.assertFalse((self.root / "op-ref").exists())


if __name__ == "__main__":
    unittest.main()
