# LOCKET

**L**ogins, **O**TP **C**odes, **K**eys: **E**ncrypted, **T**ucked away. A password manager, a keyring and a tool for locked files, in one Qt 6 window.

- **Passwords and codes** in one encrypted file, in KeePass's format (KDBX 4), so other programs and phones open it too. What another program put in the file stays in it. History, attachments, expiry, a generator, a table (CSV) from elsewhere.
- **The desktop's keyring.** LOCKET can answer mail programs, browsers and the network in place of gnome-keyring or KWallet (`org.freedesktop.secrets`). They see the vault's *Keyring* group and nothing else. It is off until you turn it on under Programs, starts at the next login, and turning it off puts the earlier keyring back.
- **Keys and files.** Lock, unlock, sign and check files with GnuPG; see GPG and SSH keys, each with a crystal drawn from its fingerprint. A result is always a new file beside the old one.
- **Oracle.** Physical noise from the processor, its timing or the microphone, with live tests of how even it is. It casts a hexagram, gives a seed, or makes a key.
- **Audit.** Weak, repeated, expired and old passwords, those that share one standing together. How old a password is comes from the history, not from the last change of a note. What is to stay as it is can be left, and is looked at again once its password changes. Nothing is sent anywhere.

## What it does with secrets

The encryption is libgcrypt's and GnuPG's; LOCKET has none of its own. It does have its own reader and writer of the KDBX format, which the tests check against a second implementation. No outside audit has been made: keep a copy of your vault.

A new vault uses Argon2id (64 MiB, 6 passes) and ChaCha20. A password is never on the command line, in a log or in a temporary file; the clipboard empties itself after 20 seconds; the vault locks after 10 idle minutes and when the computer sleeps. While it is open, the vault is in LOCKET's memory in the plain, as with any password manager.

An oracle's key is hashed together with the kernel's randomness, so weak noise cannot make it weak. A **seed** is the noise alone: for art and games, not for secrets.

Any program running as you can ask the keyring for what it holds, as with gnome-keyring. Programs lists who asked.

## Build

    sh build.sh        # needs Qt 6 (base, svg), libgcrypt, zlib, pkg-config, a C++20 compiler
    ./install.sh       # for you alone, without root; --uninstall takes it away

`wl-clipboard` does the copying, `gnupg` the files, `openssh` the SSH keys. `locket help` lists what works without a window.

Tests: `python3 -m unittest discover tests` (needs Python's `cryptography`, `argon2`, `dbus` and `gi`, `secret-tool` and gnome-keyring). They run on a bus, keyring and home of their own.

MPL-2.0.
