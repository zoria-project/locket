"""LOCKET's window (window.cpp), the other keyring, the switch and the clipboard, away from the user's own."""
import json, os, subprocess, sys, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from private_bus import BIN, ROOT, Bus

STANDIN = """#!/bin/sh
cat > "$LOCKET_CLIP_OUT"
echo "$*" > "$LOCKET_CLIP_OUT.args"
trap 'rm -f "$LOCKET_CLIP_OUT"; exit 0' TERM INT
while :; do sleep 0.05; done
"""


class Window(unittest.TestCase):
    def setUp(self):
        self.b = Bus()
        self.addCleanup(self.b.close)
        s = self.b.dir / "wl"
        s.write_text(STANDIN)
        s.chmod(0o700)
        self.b.env.update(LOCKET_CLIP=str(s), LOCKET_CLIP_OUT=str(self.b.dir / "clip"), LOCKET_SSH=str(self.b.dir / "home/.ssh"))
        self.addCleanup(subprocess.run, ["pkill", "-f", str(s)])

    def exe(self):
        exe = os.environ.get("LOCKET_WINDOW_TEST")
        if not exe:
            exe = subprocess.run(["sh", ROOT / "build.sh", self.b.dir / "w"], env={**os.environ, "MAIN": "tests/window.cpp", "CXXFLAGS": "-O0"}, capture_output=True, text=True, check=True).stdout.split()[-1]
        if "LOCKET_PICTURES" in os.environ:
            self.b.env["LOCKET_PICTURES"] = os.environ["LOCKET_PICTURES"]
        return exe

    def test_the_keyring_that_is_there(self):
        exe, g = self.exe(), self.b.gnome()
        self.b.run("secret-tool", "store", "--label=Wi-Fi", "ssid", "dom", stdin="hasło")
        self.b.run("secret-tool", "store", "--label=mail", "user", "jan", stdin="tajne")
        with open(self.b.dir / "err", "w") as err:
            p = self.b.start(exe, "keyring", stdout=subprocess.PIPE, stderr=err)
        said = p.stdout.readline()
        while said and not said.endswith("ready\n"):
            said += p.stdout.readline()
        g.terminate()
        said += p.stdout.read()
        self.assertEqual(p.wait(20), 0, said + (self.b.dir / "err").read_text()[-3000:])

    def test_the_window(self):
        exe = self.exe()
        r = self.b.run(exe, timeout=80)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr[-3000:])

    def test_the_clipboard_empties_itself_and_the_next_one_replaces_it(self):
        out = self.b.dir / "clip"
        one = self.b.start(BIN, "clip", "30")
        one.stdin.write("first"); one.stdin.close()
        self.b.until(lambda: out.exists() and out.read_text() == "first")
        self.assertIn("--sensitive", Path(f"{out}.args").read_text())
        time.sleep(0.2)
        two = self.b.start(BIN, "clip", "1")
        two.stdin.write("second"); two.stdin.close()
        self.b.until(lambda: one.poll() is not None)
        self.b.until(lambda: not out.exists(), 4)
        self.assertEqual(two.wait(3), 0)
        self.assertNotIn("second", "".join(p.read_text(errors="ignore") for p in self.b.dir.rglob("*") if p.is_file() and p.name != "clip"))

    def test_one_window_and_the_background(self):
        name = "io.github.zoria_project.locket"
        listed = lambda n: n in self.b.run("busctl", "--user", "list", "--no-pager").stdout
        p = self.b.start(BIN)
        self.b.until(lambda: listed(name))
        self.assertEqual(self.b.run(BIN, "--page", "Oracle", timeout=5).returncode, 0)      # hands over to the first and goes
        self.assertEqual(self.b.run("busctl", "--user", "call", name, "/", name, "Lock").returncode, 0)
        self.assertIsNone(p.poll())
        self.assertEqual(self.b.run(BIN, "--toggle", timeout=5).returncode, 0)               # it was there: it goes, and without programs to serve it ends
        self.b.until(lambda: p.poll() is not None)
        self.assertEqual(self.b.run(BIN, "--hide", timeout=5).returncode, 0)                 # none runs, none is started
        self.assertFalse(listed(name))
        p = self.b.start(BIN, "--toggle")
        self.b.until(lambda: listed(name))
        self.assertFalse(listed("org.freedesktop.secrets"))                                 # not the keyring unless it was told to be
        p.terminate(); p.wait()
        f = Path(self.b.env["XDG_DATA_HOME"]) / "dbus-1/services/org.freedesktop.secrets.service"
        f.parent.mkdir(parents=True)
        f.write_text("# made by LOCKET\n")
        q = self.b.start(BIN, "--background")
        self.b.until(lambda: listed("org.freedesktop.secrets"))
        self.assertEqual(self.b.run("secret-tool", "lookup", "a", "b", timeout=5).stdout, "")
        self.assertIsNone(q.poll())

    def test_files_without_a_window(self):
        f = self.b.dir / "home/a b.txt"
        f.write_text("x" * 1000)
        self.assertIn("no key yet", self.b.run(BIN, "lock", f).stdout)
        self.b.run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", "ZORIA LOCKET", "default", "default", "never")   # the key the shell's LOCKET made still serves
        self.assertEqual(self.b.run(BIN, "lock", f).stdout, f"ok lock {f}.gpg\n")
        self.assertEqual(self.b.run(BIN, "unlock", f"{f}.gpg").stdout, f"ok unlock {self.b.dir}/home/a b (2).txt\n")
        self.assertEqual(self.b.run(BIN, "sign", f).stdout, f"ok sign {f}.sig\n")
        self.assertEqual(json.loads(self.b.run(BIN, "verify", f).stdout)["state"], "good")
        f.write_text("changed")
        r = self.b.run(BIN, "verify", f)
        self.assertEqual((json.loads(r.stdout)["state"], r.returncode), ("bad", 1))
        Path(f"{f}.gpg").write_bytes(b"broken")
        self.assertEqual(self.b.run(BIN, "unlock", f"{f}.gpg").returncode, 1)
        self.assertEqual([p.name for p in f.parent.iterdir() if ".part-" in p.name], [])


if __name__ == "__main__":
    unittest.main()
