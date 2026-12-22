"""The look is the running session's, however the program was started (src/theme.hpp), in a home of its own."""
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAIN = '#include "theme.hpp"\n#include <cstdio>\nint main() { puts(qPrintable(apptheme::load().accent)); }\n'


class Look(unittest.TestCase):
    def test_the_look_is_the_running_sessions(self):
        with tempfile.TemporaryDirectory(prefix="look-") as tmp:
            home, state = Path(tmp), Path(tmp) / ".local/state"
            (home / "look.cpp").write_text(MAIN)
            flags = subprocess.run(["pkg-config", "--cflags", "--libs", "Qt6Widgets"], capture_output=True, text=True, check=True).stdout.split()
            subprocess.run(["g++", "-std=c++20", "-fPIC", f"-I{ROOT / 'src'}", str(home / "look.cpp"), "-o", str(home / "look"), *flags], check=True)
            for where, accent, age in (("zoria", "#33ff33", 900), ("zoria/labwc/zoria", "#f08a24", 600), ("zoria/native/zoria", "#e8ecf0", 5)):
                (state / where).mkdir(parents=True)
                f = state / where / "app-theme.json"
                f.write_text('{"accent": "%s"}' % accent)
                os.utime(f, (time.time() - age, time.time() - age))

            def accent(**more):
                env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "LANG": "C.UTF-8", **more}
                return subprocess.run([str(home / "look")], env=env, capture_output=True, text=True, timeout=30).stdout.strip()
            self.assertEqual(accent(), "#e8ecf0")                                                  # no session named: the look written last
            self.assertEqual(accent(ZORIA_PROFILE_STATE=str(state / "zoria/labwc")), "#f08a24")    # the session names its own
            self.assertEqual(accent(XDG_STATE_HOME=str(state / "zoria/labwc")), "#f08a24")


if __name__ == "__main__":
    unittest.main()
