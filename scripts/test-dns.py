"""Isolated DNS installer regression tests. Requires Python 3 and PyYAML."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch



class DNS(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        src = (Path(__file__).resolve().parents[1] / "dns.sh").read_text()
        self.ns = ns = {"__name__": "dns_test"}
        import os
        mask = os.umask(0o077)
        try:
            exec(src.split("<<'PY'\n")[1].rsplit("\nPY", 1)[0], ns)
        finally:
            os.umask(mask)
        self.roots = ns["ROOTS"] = {name: Path(tmp.name) / name for name in ns["ROOTS"]}
        self.active = {"vnode"}
        self.starts = []
        self.original = "instances:\n  - health_port: 12345\n  - health_port: 12346\n"
        for root in self.roots.values():
            root.mkdir()
            (root / "config.yml").write_text(self.original)
        ns["time"] = Mock()
        ns["shutil"] = Mock()
        ns["subprocess"] = Mock()
        ns["subprocess"].call.side_effect = self.call
        ns["download"] = Mock(return_value=b"SRS-test")
        self.manager("systemctl")

    def manager(self, program):
        self.ns["shutil"].which.side_effect = lambda name: name == program

    def call(self, cmd, **kwargs):
        if cmd[0] == "curl":
            self.assertEqual(cmd[-1], "http://127.0.0.1:12345/healthz")
            return 0
        name = cmd[-1] if cmd[0] == "systemctl" else cmd[1]
        if "restart" in cmd:
            self.starts.append(cmd)
        return int(name not in self.active)

    def apply(self, *args):
        ns = self.ns
        name = ns["SERVICE"] = ns["detect"](list(args))
        ns["configure"](self.roots[name], list(args))

    def test_both_service_managers_and_paths(self):
        for program in ("systemctl", "rc-service"):
            self.manager(program)
            for name, root in self.roots.items():
                self.active = {name}
                self.apply("google", "192.0.2.1")
                self.apply("openai", "2001:db8::1")
                self.apply("netflix", "192.0.2.2")
                self.apply("google", "off")
                with patch("builtins.print") as out:
                    self.apply("status")
                self.assertIn("2001:db8::1", str(out.call_args_list))
                self.apply("off")
                expected = [program, "restart", name] if program == "systemctl" else [program, name, "restart"]
                self.assertEqual(self.starts, [expected] * 5)
                self.starts.clear()
                self.assertEqual((root / "config.yml").read_text(), self.original)
                self.assertFalse(list(root.glob("*.srs")))

    def test_conflict(self):
        for self.active in (set(), set(self.roots)):
            with self.assertRaises(SystemExit):
                self.apply("google", "192.0.2.1")
        self.assertFalse(self.starts)

    def test_restore(self):
        self.apply("google", "192.0.2.1")
        root = self.roots["vnode"]
        previous = (root / "dns-unlock.json").read_bytes()
        restart = self.ns["restart"] = Mock(side_effect=[False, True])
        with self.assertRaises(RuntimeError):
            self.apply("netflix", "192.0.2.2")
        self.assertEqual(restart.call_count, 2)
        self.assertEqual((root / "dns-unlock.json").read_bytes(), previous)
        self.assertFalse((root / "netflix.srs").exists())

    def test_migrated(self):
        self.active = {"xboard-node"}
        self.apply("gemini", "192.0.2.1")
        old, new = self.roots["xboard-node"], self.roots["vnode"]
        for f in ("dns-unlock.json", "config.yml", "google-gemini.srs"):
            (new / f).write_text((old / f).read_text().replace(str(old), str(new)))
        self.active = {"vnode"}
        self.apply("openai", "192.0.2.2")
        self.assertIn("192.0.2.1", (new / "dns-unlock.json").read_text())
        self.assertNotIn("openai", (old / "dns-unlock.json").read_text())

    def test_custom(self):
        cfg = self.roots["vnode"] / "config.yml"
        raw = self.original + "kernel:\n  custom_config: custom.json\n"
        cfg.write_text(raw)
        with self.assertRaises(SystemExit):
            self.apply("google", "192.0.2.1")
        self.assertEqual(cfg.read_text(), raw)
        self.assertFalse(self.starts)


if __name__ == "__main__":
    unittest.main()
