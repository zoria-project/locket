"""LOCKET's vault: its insides (selfcheck.cpp), and its KeePass files against another implementation, both ways."""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import kdbx_other as other

ROOT = Path(__file__).resolve().parent.parent
BIN = os.environ.get("LOCKET_BIN", str(ROOT / "bin/locket"))
XML = """<KeePassFile><Meta><Generator>Another</Generator><DatabaseName>Theirs</DatabaseName><CustomData><Item><Key>plug</Key><Value>kept</Value></Item></CustomData></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Root</Name><IconID>48</IconID>
<Group><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><Name>Mail</Name><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID><IconID>7</IconID><Tags>a;b</Tags><Times><LastModificationTime>2020-01-02T03:04:05Z</LastModificationTime><Expires>True</Expires><ExpiryTime>2021-01-02T03:04:05Z</ExpiryTime></Times>
<String><Key>Title</Key><Value>Box &amp; żółć</Value></String><String><Key>UserName</Key><Value>jan</Value></String><String><Key>Password</Key><Value Protected="True">p&lt;ą 1 </Value></String>
<String><Key>PIN</Key><Value Protected="True">0457</Value></String><String><Key>otp</Key><Value Protected="True">otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ</Value></String>
<Binary><Key>codes.txt</Key><Value Ref="0"/></Binary><AutoType><Enabled>True</Enabled><DefaultSequence>{TAB}</DefaultSequence></AutoType>
<History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID><String><Key>Password</Key><Value Protected="True">older</Value></String></Entry></History></Entry></Group></Group><DeletedObjects/></Root></KeePassFile>"""


def locket(*args, stdin="", env=None):
    return subprocess.run([BIN, *map(str, args)], input=stdin, capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent", **(env or {})})


class Vault(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix="locket-")
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)

    def test_the_insides(self):
        exe = self.dir / "self"
        flags = subprocess.run(["pkg-config", "--cflags", "--libs", "Qt6Core", "Qt6Xml", "libgcrypt", "zlib"], capture_output=True, text=True).stdout.split()
        subprocess.run(["g++", "-std=c++20", "-O1", "-fPIC", str(ROOT / "tests/selfcheck.cpp"), "-o", exe, *flags], check=True)
        r = subprocess.run([exe, self.dir], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_file_made_elsewhere(self):
        for cipher in (other.AES, other.CHACHA):
            for kdf in ("argon2d", "argon2id", "aes"):
                for gz in (True, False):
                    with self.subTest(cipher=cipher.hex()[:4], kdf=kdf, gz=gz):
                        f = self.dir / "t.kdbx"
                        f.write_bytes(other.write(XML, other.composite("hasło"), cipher, kdf, [b"one\r\ntwo\0"], gz))
                        r = locket("list", f, stdin="hasło\n")
                        self.assertEqual(r.returncode, 0, r.stderr)
                        e = json.loads(r.stdout)
                        self.assertEqual((e["title"], e["user"], e["group"], e["tags"], e["fields"], e["expiry"], e["files"]),
                                         ("Box & żółć", "jan", "Mail", "a;b", {"PIN": None}, 1609556645, [{"name": "codes.txt", "size": 9}]))
                        self.assertNotIn("p<ą", r.stdout)
                        self.assertEqual(locket("get", f, e["id"], stdin="hasło\n").stdout, "p<ą 1 \n")
                        self.assertRegex(locket("code", f, e["id"], stdin="hasło\n").stdout, r"^\d{6}\n$")
                        # changed by LOCKET, everything it has no name for is still there
                        r = locket("set", f, e["id"], stdin='hasło\n{"Password": "nowe ]]> &"}')
                        self.assertEqual(r.returncode, 0, r.stderr)
                        doc, files, _ = other.read(f.read_bytes(), other.composite("hasło"))
                        self.assertEqual(files, [b"one\r\ntwo\0"])
                        s = {x.findtext("Key"): x.findtext("Value") for x in doc.findall("./Root/Group/Group/Entry/String")}
                        self.assertEqual((s["Password"], s["PIN"], s["Title"]), ("nowe ]]> &", "0457", "Box & żółć"))
                        self.assertEqual([x.text for x in doc.findall(".//History/Entry/String[Key='Password']/Value")], ["older", "p<ą 1 "])
                        self.assertEqual(doc.findtext(".//CustomData/Item/Value"), "kept")
                        self.assertEqual(doc.findtext("./Root/Group/Group/Entry/AutoType/DefaultSequence"), "{TAB}")

    def test_how_old_a_password_is(self):
        """The note was changed lately, the password was not; and one changed elsewhere after it was left counts again."""
        def entry(n, now, was, mark=""):
            version = lambda t, p, note: f'<String><Key>Title</Key><Value>{n}</Value></String><String><Key>Password</Key><Value Protected="True">{p}</Value></String><String><Key>Notes</Key><Value>{note}</Value></String><Times><LastModificationTime>{t}T00:00:00Z</LastModificationTime><Expires>False</Expires></Times>'
            uid = f"<UUID>{'A' * 20}{n}w==</UUID>"
            return f'<Entry>{uid}{version("2026-06-01", now, "new")}{mark}<History><Entry>{uid}{version("2016-06-01", was, "")}</Entry></History></Entry>'
        mark = lambda t: f"<CustomData><Item><Key>LOCKET.left</Key><Value>{t} old weak repeated</Value></Item></CustomData>"
        long, longer = "k7#Qz!m2Wp@9xL&amp;vB4t", "Zq8!xNw3@Lr6$Tb1%Yh5"
        xml = "<KeePassFile><Meta/><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Root</Name>" + entry("B", long, long) + entry("C", longer, "other") + \
            entry("D", "Hx!92mmQ,vLp0-fT", "Hx!92mmQ,vLp0-fT", mark(1500000000)) + entry("E", "Password2024", "other", mark(1500000000)) + "</Group></Root></KeePassFile>"
        f = self.dir / "old.kdbx"
        f.write_bytes(other.write(xml, other.composite("hasło")))
        r = locket("audit", f, stdin="hasło\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([(e["title"], e["kind"]) for e in map(json.loads, r.stdout.splitlines())], [("E", "weak"), ("B", "old")])
        self.assertNotIn("Password2024", r.stdout)

    def test_a_newer_minor_version_stays_one(self):
        f = self.dir / "t.kdbx"
        f.write_bytes(other.write(XML, other.composite("a"), minor=1))
        self.assertEqual(locket("set", f, "AAAAAAAAAAAAAAAAAAAAAw==", stdin='a\n{"URL": "https://x"}').returncode, 0)
        self.assertEqual(f.read_bytes()[8:12], b"\1\0\4\0")

    def test_line_ends_of_another_system(self):
        f = self.dir / "t.kdbx"
        xml = XML.replace("jan", "one&#13;\ntwo").replace("0457", "in&#13;\nit")
        f.write_bytes(other.write(xml, other.composite("a")))
        r = locket("set", f, "AAAAAAAAAAAAAAAAAAAAAw==", stdin='a\n{"URL": "https://x"}')
        self.assertEqual(r.returncode, 0, r.stderr)
        s = {x.findtext("Key"): x.findtext("Value") for x in other.read(f.read_bytes(), other.composite("a"))[0].findall("./Root/Group/Group/Entry/String")}
        self.assertEqual((s["UserName"], s["PIN"]), ("one\r\ntwo", "in\r\nit"))

    def test_a_new_one_read_elsewhere_with_a_key_file(self):
        f, key = self.dir / "n.kdbx", self.dir / "key"
        key.write_bytes(bytes(range(32)))
        self.assertEqual(locket("new", f, "--name", "Mine", "--key-file", key, stdin="pw\n").returncode, 0)
        self.assertEqual(f.stat().st_mode & 0o777, 0o600)
        i = locket("set", f, "new", "--group", "A/B", "--key-file", key, stdin='pw\n{"Title": "t", "Password": "x", "otp": "GEZDGNBV"}').stdout.strip()
        doc, _, k = other.read(f.read_bytes(), other.composite("pw", bytes(range(32))))
        self.assertEqual((doc.findtext("./Meta/DatabaseName"), k["M"], k["I"]), ("Mine", 64 << 20, 6))
        self.assertEqual(doc.findtext("./Root/Group/Group/Group/Entry/UUID"), i)
        self.assertEqual(doc.find("./Root/Group/Group/Group/Entry/String[Key='otp']/Value").get("Protected"), "True")
        self.assertIn("wrong password", locket("list", f, stdin="pw\n").stderr)
        self.assertNotEqual(locket("new", f, stdin="pw\n").returncode, 0)

    def test_nothing_is_lost_when_the_folder_cannot_be_written(self):
        f = self.dir / "n.kdbx"
        locket("new", f, stdin="pw\n")
        was = f.read_bytes()
        self.dir.chmod(0o500)
        try:
            r = locket("set", f, "new", stdin='pw\n{"Title": "t"}')
        finally:
            self.dir.chmod(0o700)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((f.read_bytes(), os.listdir(self.dir)), (was, ["n.kdbx"]))


if __name__ == "__main__":
    unittest.main()
