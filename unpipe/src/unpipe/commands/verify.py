from __future__ import annotations

import posixpath
import re

from .. import actions as A
from .. import gpgkeys
from ..state import Cmd, Res, State, Stream, flag_val, has_flag, parse_args
from .common import unknown

GPG_VAL = {"--homedir", "-o", "--output", "--keyring", "--keyserver", "--recv-keys", "--recv-key", "--receive-keys",
           "--search-keys", "--refresh-keys", "--trust-model", "--status-fd", "--logger-fd", "--passphrase-fd",
           "-u", "--local-user", "-r", "--recipient", "--default-key", "--keyid-format", "--import-options",
           "--export-options", "--verify-options", "--list-options", "--pinentry-mode", "--keyserver-options",
           "--trustdb-name", "--secret-keyring", "--primary-keyring", "--options"}
GPG_READONLY = {"--list-keys", "--list-public-keys", "--list-sigs", "--fingerprint", "--version", "--help", "-k",
                "--check-signatures", "--check-sigs"}


def h_gpg(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], GPG_VAL)
    names = {f for f, _ in flags}
    if names & GPG_READONLY:
        return Res(None, None)
    if names & {"--recv-keys", "--recv-key", "--receive-keys", "--keyserver", "--search-keys", "--refresh-keys"}:
        return unknown(st, c, "gpg fetches keys from a keyserver (trust-on-first-use over the network)")
    homedir, keyring = flag_val(flags, "--homedir"), flag_val(flags, "--keyring")
    homedir = st.abspath(homedir) if homedir else None
    keyring = st.abspath(keyring) if keyring else None
    srcs = [st.abspath(p) for p in pos if p != "-"] or ([c.stdin.path] if c.stdin else [])

    if "--import" in names or "--fast-import" in names:
        if not srcs:
            return unknown(st, c, "gpg --import reads a key from an unknown stdin")
        for src in srcs:
            fprs = gpgkeys.fingerprints(st.contents[src]) if src in st.contents else []
            st.add(A.GpgImport(path=src, homedir=homedir, keyring=keyring, key_from=st.sources.get(src), fingerprints=fprs))
        return Res("", 0)

    if "--dearmor" in names or "--dearmour" in names:
        if len(srcs) != 1:
            return unknown(st, c, "gpg --dearmor needs exactly one input")
        out = flag_val(flags, "-o", "--output")
        if out is not None:
            dest = st.abspath(out)
            res = Res("", 0)
        elif c.out_mode == "write":
            dest, res = st.abspath(c.out_path or ""), Res("", 0)
        elif c.piped_out and not c.capture:
            dest = st.new_stream()
            res = Res("", 0, Stream(dest, c.stdin.src if c.stdin else None))
        else:
            return Res(None, None)          # binary key printed to the terminal
        st.add(A.Dearmor(src=srcs[0], dest=dest))
        st.produced.add(dest)
        return res

    if "--verify" in names:
        if not pos or "-" in pos and not c.stdin:
            return unknown(st, c, "gpg --verify with unknown input")
        sig = st.abspath(pos[0])
        if len(pos) > 1:
            data = st.abspath(pos[1])
        elif posixpath.splitext(sig)[1] in (".sig", ".asc", ".gpg"):
            data = posixpath.splitext(sig)[0]
        else:
            return unknown(st, c, "gpg --verify: cannot tell which file the signature covers")
        key = next((a for a in reversed(st.plan.actions)
                    if isinstance(a, A.GpgImport) and a.homedir == homedir and a.keyring == keyring), None)
        st.add(A.GpgVerify(sig=sig, path=data, homedir=homedir, keyring=keyring, sig_from=st.sources.get(sig),
                           data_from=st.sources.get(data), key_from=key.key_from if key else None,
                           fingerprints=list(key.fingerprints) if key else []))
        return Res("", 0)       # assumed to pass: the executor aborts the whole run if it doesn't
    return unknown(st, c, "unsupported gpg operation")


def h_aptkey(st: State, c: Cmd) -> Res:
    return unknown(st, c, "apt-key adds a key to the global trusted keyring (deprecated; prefer a dedicated keyring file)")


def _check(st: State, c: Cmd, files: list) -> Res:
    """`sha256sum -c`: checksums come from a file operand or from stdin (`echo "$sum  $file" | sha256sum -c -`)."""
    if files:
        cf = st.abspath(files[0])
        st.add(A.VerifyChecksum(path=st.cwd, checksum_file=cf, path_from=st.sources.get(cf)))
        return Res("", 0)
    if c.stdin_text is None:        # checksum list produced at run time (e.g. grep over a downloaded SHA256SUMS)
        st.add(A.VerifyChecksum(path=st.cwd, checksum_file="<stdin>", conditional=True,
                                expected_from="a checksum list computed at run time (not statically known)"))
        return Res("", 0)
    n = 0
    for line in c.stdin_text.splitlines():
        m = re.match(r"^(\S+)\s+\*?(.+)$", line.strip())
        if m:
            st.verify_checksum(st.abspath(m.group(2)), m.group(1))
            n += 1
    if not n:
        return unknown(st, c, "sha256sum -c: no 'HASH  FILE' lines on stdin")
    return Res("", 0)


def h_sha256(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-a", "--algorithm"})
    algo = flag_val(flags, "-a", "--algorithm")
    if c.argv[0] == "shasum" and algo not in (None, "256"):
        return unknown(st, c, "non-sha256 checksum")
    files = [p for p in pos if p != "-"]
    if has_flag(flags, "-c", "--check"):
        return _check(st, c, files)
    if len(files) == 1 and not c.stdin:
        # the digest is unknowable now, but a later `[ "$actual" = "$expected" ]` is recognised as a verification
        ref = st.hash_ref(st.abspath(files[0]))
        return Res(f"{ref}  {files[0]}\n", 0)
    return Res(None, None)


HANDLERS = {"gpg": h_gpg, "gpg2": h_gpg, "apt-key": h_aptkey, "sha256sum": h_sha256, "shasum": h_sha256}
CONSUMES_REDIRECT = {"gpg", "gpg2"}
