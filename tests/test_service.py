"""LOCKET as the desktop's keyring, asked by the library programs use (libsecret), on a bus of the test's own."""
import json, os, sys, threading, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from private_bus import BIN, Bus

CLIENT = r'''
import gi, sys, json
gi.require_version("Secret", "1")
from gi.repository import Secret, GLib
exec(sys.stdin.read())
'''


class Service(unittest.TestCase):
    def setUp(self):
        self.b = Bus()
        self.addCleanup(self.b.close)
        self.file = self.b.dir / "v.kdbx"
        self.assertEqual(self.b.run(BIN, "new", self.file, stdin="pw\n").returncode, 0)

    def serve(self, first="pw", then=()):
        self.log = open(self.b.dir / "log", "a")
        self.addCleanup(self.log.close)
        import subprocess
        p = self.b.start(BIN, "serve", self.file, "--index", self.b.dir / "index.json", stdout=subprocess.PIPE, stderr=self.log)
        p.stdin.write("\n".join([first, *then]) + "\n")
        p.stdin.flush()
        self.assertEqual(p.stdout.readline().strip(), "serving")
        return p

    def client(self, code):
        r = self.b.run("python3", "-c", CLIENT, stdin=code)
        self.assertEqual(r.returncode, 0, r.stderr + (self.b.dir / "log").read_text())
        return r.stdout

    def entries(self):
        return [json.loads(x) for x in self.b.run(BIN, "list", self.file, stdin="pw\n").stdout.splitlines()]

    def test_secret_tool(self):
        self.serve()
        self.assertEqual(self.b.run("secret-tool", "store", "--label=Wi-Fi żółć", "kind", "wifi", "ssid", "dom", stdin="hasło 🔑").returncode, 0)
        self.assertEqual(self.b.run("secret-tool", "lookup", "ssid", "dom").stdout, "hasło 🔑")
        self.assertEqual(self.b.run("secret-tool", "lookup", "ssid", "other").stdout, "")
        self.b.run("secret-tool", "store", "--label=Wi-Fi 2", "kind", "wifi", "ssid", "dom", stdin="nowe")
        r = self.b.run("secret-tool", "search", "--all", "kind", "wifi")
        self.assertIn("secret = nowe", r.stdout)
        self.assertEqual((r.stdout + r.stderr).count("label ="), 1)          # the same attributes: replaced, not a second one
        e, = self.entries()
        self.assertEqual((e["title"], e["group"], e["fields"]["attribute: ssid"], e["history"]), ("Wi-Fi 2", "Keyring", "dom", 1))
        self.b.run("secret-tool", "clear", "ssid", "dom")
        self.assertEqual(self.b.run("secret-tool", "lookup", "ssid", "dom").stdout, "")
        self.assertTrue(self.entries()[0]["binned"])                          # deleted by a program: in the bin, not gone

    def test_only_the_keyring_group_is_shown(self):
        self.b.run(BIN, "set", self.file, "new", "--group", "Bank", stdin='pw\n{"Title": "mine", "Password": "private"}')
        self.serve()
        out = self.client("""
s = Secret.Service.get_sync(Secret.ServiceFlags.LOAD_COLLECTIONS | Secret.ServiceFlags.OPEN_SESSION, None)
print([c.get_label() for c in s.get_collections()], [i.get_label() for i in s.search_sync(None, {}, Secret.SearchFlags.ALL, None)])""")
        self.assertNotIn("mine", out)
        self.assertIn("Login", out)

    def test_bytes_collections_and_sessions(self):
        self.serve()
        out = self.client("""
S = Secret.Schema.new("org.example.X", Secret.SchemaFlags.NONE, {"a": Secret.SchemaAttributeType.STRING})
import dbus
raw = bytes(range(256))
bus = dbus.SessionBus()
svc = bus.get_object("org.freedesktop.secrets", "/org/freedesktop/secrets")
_, ses = svc.OpenSession("plain", "", dbus_interface="org.freedesktop.Secret.Service")
col = bus.get_object("org.freedesktop.secrets", "/org/freedesktop/secrets/aliases/default")
item, _ = col.CreateItem({"org.freedesktop.Secret.Item.Label": "bytes", "org.freedesktop.Secret.Item.Attributes": dbus.Dictionary({"a": "1"}, signature="ss")},
                         (ses, dbus.ByteArray(b""), dbus.ByteArray(raw), "application/octet-stream"), True, dbus_interface="org.freedesktop.Secret.Collection")
got = bus.get_object("org.freedesktop.secrets", item).GetSecret(ses, dbus_interface="org.freedesktop.Secret.Item")
assert bytes(got[2]) == raw and got[3] == "application/octet-stream", got
assert Secret.password_store_sync(S, {"a": "2"}, Secret.COLLECTION_SESSION, "only now", "gone soon", None)
assert Secret.password_lookup_sync(S, {"a": "2"}, None) == "gone soon"
s = Secret.Service.get_sync(Secret.ServiceFlags.LOAD_COLLECTIONS, None)
c = Secret.Collection.create_sync(s, "Work/żółć", None, Secret.CollectionCreateFlags.NONE, None)
i = Secret.Item.create_sync(c, S, {"a": "3"}, "in work", Secret.Value.new("w", 1, "text/plain"), Secret.ItemCreateFlags.NONE, None)
i.set_label_sync("renamed", None); i.set_attributes_sync(S, {"a": "4"}, None); i.set_secret_sync(Secret.Value.new("w2", 2, "text/plain"), None)
assert Secret.password_lookup_sync(S, {"a": "3"}, None) is None
assert Secret.password_lookup_sync(S, {"a": "4"}, None) == "w2"
print("fine")""")
        self.assertEqual(out, "fine\n")
        self.assertEqual({(e["title"], e["group"]) for e in self.entries()}, {("bytes", "Keyring"), ("renamed", "Keyring/Work-żółć")})

    def test_locked_and_asked_to_unlock(self):
        p = self.serve()
        self.b.run("secret-tool", "store", "--label=mail", "user", "jan", stdin="secret")
        self.assertNotRegex((self.b.dir / "index.json").read_text(), "jan|user|mail")
        self.assertEqual(os.stat(self.b.dir / "index.json").st_mode & 0o777, 0o600)
        p.terminate(); p.wait()
        self.serve(first="", then=["wrong", "pw"])                           # starts locked; the first answer to the question is wrong
        self.assertEqual(self.b.run("secret-tool", "lookup", "user", "nobody").stdout, "")
        self.assertEqual(self.b.run("secret-tool", "lookup", "user", "jan").stdout, "")
        self.assertEqual(self.b.run("secret-tool", "lookup", "user", "jan").stdout, "secret")
        self.assertEqual(self.b.run("secret-tool", "lookup", "user", "jan").stdout, "secret")
        self.assertIn("wrong password", (self.b.dir / "log").read_text())

    def test_storing_while_locked_asks_first(self):
        self.serve(first="", then=["pw"])
        self.assertEqual(self.b.run("secret-tool", "store", "--label=x", "k", "v", stdin="s").returncode, 0)
        self.assertEqual(self.b.run("secret-tool", "lookup", "k", "v").stdout, "s")

    def test_nonsense_does_not_bring_it_down(self):
        p = self.serve()
        call = lambda *a: self.b.run("busctl", "--user", "call", "org.freedesktop.secrets", *a)
        base, face = "/org/freedesktop/secrets", "org.freedesktop.Secret."
        for a in [(base, face + "Service", "OpenSession", "sv", "dh-ietf1024-sha256-aes128-cbc-pkcs7", "ay", "1", "1"), (base, face + "Service", "OpenSession", "sv", "dh-ietf1024-sha256-aes128-cbc-pkcs7", "ay", "0"),
                  (base, face + "Service", "OpenSession", "sv", "rot13", "s", ""), (base, face + "Service", "OpenSession"), (base, face + "Service", "GetSecrets", "aoo", "1", "/x", "/y"),
                  (base, face + "Service", "SearchItems", "s", "x"), (base + "/collection/login/zz", face + "Item", "GetSecret", "o", "/x"), (base + "/collection/none", face + "Collection", "Delete"),
                  (base + "/collection/login", face + "Collection", "Delete"), (base + "/prompt/p9", face + "Prompt", "Prompt", "s", ""), (base + "/session/s1", face + "Session", "Close"),
                  (base + "/collection/login", face + "Collection", "CreateItem", "a{sv}(oayays)b", "0", "/none", "0", "0", "", "false"), (base + "/a/b/c/d/e", "x.y", "Z")]:
            r = call(*a)
            self.assertNotEqual(r.returncode, 0, a)
            self.assertIsNone(p.poll(), a)
        self.assertEqual(self.b.run("busctl", "--user", "introspect", "org.freedesktop.secrets", base + "/collection/login").returncode, 0)
        # another program's session is of no use
        s = call(base, face + "Service", "OpenSession", "sv", "plain", "s", "").stdout.split('"')[-2]
        self.assertIn("no such session", call(base, face + "Service", "GetSecrets", "aoo", "0", s).stderr)

    def test_many_at_once(self):
        self.serve()
        bad = []
        def go(n):
            for i in range(4):
                self.b.run("secret-tool", "store", f"--label={n}.{i}", "n", str(n), "i", str(i), stdin=f"{n}/{i}")
                if self.b.run("secret-tool", "lookup", "n", str(n), "i", str(i)).stdout != f"{n}/{i}":
                    bad.append((n, i))
        t = [threading.Thread(target=go, args=(n,)) for n in range(6)]
        [x.start() for x in t]; [x.join() for x in t]
        self.assertEqual((bad, len(self.entries())), ([], 24))

    def test_it_does_not_push_another_keyring_aside(self):
        self.b.gnome()
        r = self.b.run(BIN, "serve", self.file, stdin="pw\n")
        self.assertIn("another keyring", r.stderr)


if __name__ == "__main__":
    unittest.main()
