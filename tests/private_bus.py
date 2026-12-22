"""A session bus and a home of the test's own: nothing here reaches the user's keyring, bus, keys or clipboard."""
import os, shutil, subprocess, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = os.environ.get("LOCKET_BIN", str(ROOT / "bin/locket"))
CONF = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:path=%s</listen><auth>EXTERNAL</auth><policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>"""


class Bus:
    def __init__(self):
        self.dir = Path(tempfile.mkdtemp(prefix="locket-"))
        self.kids = []
        for d in ("home", "run", "gpg"):
            (self.dir / d).mkdir(mode=0o700)
        sock = self.dir / "run/bus"
        h = self.dir / "home"
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(h), "LANG": "C.UTF-8", "XDG_DATA_HOME": f"{h}/data", "XDG_CONFIG_HOME": f"{h}/config", "XDG_CACHE_HOME": f"{h}/cache",
                    "XDG_STATE_HOME": f"{h}/state", "XDG_RUNTIME_DIR": str(self.dir / "run"), "DBUS_SESSION_BUS_ADDRESS": f"unix:path={sock}", "GNUPGHOME": str(self.dir / "gpg"),
                    "SSH_AUTH_SOCK": str(self.dir / "run/none"), "QT_QPA_PLATFORM": "offscreen", "LOCKET_TEST": "1", "ASAN_OPTIONS": "detect_leaks=0"}
        (self.dir / "bus.conf").write_text(CONF % sock)            # no service files: the bus starts nothing by itself
        self.start("dbus-daemon", f"--config-file={self.dir}/bus.conf", "--nofork", "--nopidfile")
        self.until(sock.exists)

    def start(self, *cmd, **kw):
        p = subprocess.Popen(list(map(str, cmd)), env=self.env, stdin=subprocess.PIPE, stdout=kw.get("stdout", subprocess.DEVNULL), stderr=kw.get("stderr", subprocess.DEVNULL), text=True)
        self.kids.append(p)
        return p

    def until(self, cond, seconds=10):
        t = time.time()
        while time.time() - t < seconds:
            if cond():
                return
            time.sleep(0.03)
        raise RuntimeError("it did not come")

    def run(self, *cmd, stdin="", timeout=30):
        return subprocess.run(list(map(str, cmd)), env=self.env, input=stdin, capture_output=True, text=True, timeout=timeout)

    def gnome(self, password="gnome-test"):
        p = self.start("gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets", f"--control-directory={self.dir}/run/keyring")
        p.stdin.write(password)
        p.stdin.close()
        self.until(lambda: "org.freedesktop.secrets" in self.run("busctl", "--user", "list", "--no-pager").stdout)
        return p

    def close(self):
        subprocess.run(["gpgconf", "--kill", "all"], env=self.env, capture_output=True)
        for p in reversed(self.kids):
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(self.dir, ignore_errors=True)
