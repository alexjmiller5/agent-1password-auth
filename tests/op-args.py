#!/usr/bin/env python3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import op_args  # noqa: E402


class OpArgsTests(unittest.TestCase):
    def test_command_args_moves_global_flags_after_the_command(self):
        self.assertEqual(op_args.command_args(["--account", "a", "read", "op://v/i/f"]),
                         ["read", "op://v/i/f", "--account", "a"])
        self.assertEqual(op_args.command_args(["--format=json", "--cache", "item", "get", "x"]),
                         ["item", "get", "x", "--format=json", "--cache"])

    def test_unknown_leading_flag_yields_no_command(self):
        self.assertEqual(op_args.command_args(["--bogus", "read", "x"]), [])
        self.assertFalse(op_args.is_read(["--bogus", "read", "x"]))

    def test_reads_and_writes(self):
        for args in (["read", "op://v/i/f"], ["item", "get", "x"], ["--version"], ["item", "create", "--help"]):
            self.assertTrue(op_args.is_read(args), args)
        for args in (["item", "create"], ["item", "delete", "x"], ["run", "--", "env"],
                     ["run", "--", "tool", "--help"], ["vault", "create", "x"]):
            self.assertFalse(op_args.is_read(args), args)

    def test_option_stops_at_double_dash(self):
        self.assertEqual(op_args.option(["item", "get", "--vault=v"], "--vault"), "v")
        self.assertEqual(op_args.option(["item", "get", "--vault", "v"], "--vault"), "v")
        self.assertIsNone(op_args.option(["run", "--", "x", "--vault", "v"], "--vault"))


if __name__ == "__main__":
    unittest.main()
