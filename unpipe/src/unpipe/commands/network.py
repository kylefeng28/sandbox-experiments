from __future__ import annotations

import posixpath
from urllib.parse import urlparse

from .. import actions as A
from ..state import UNRES, Cmd, Res, State, Stream, flag_val, has_flag, parse_args
from .common import unknown

CURL_VAL = {"-o", "--output", "-H", "--header", "-A", "--user-agent", "-u", "--user", "-d", "--data",
            "-X", "--request", "-m", "--max-time", "--retry", "--retry-delay", "--retry-max-time",
            "--proto", "--proto-redir", "--connect-timeout", "-w", "--write-out", "-C", "-e", "--referer",
            "-b", "-c", "--cacert", "--tls-max", "-x", "--proxy", "-T", "--upload-file", "-r", "--range",
            "-K", "--config", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form", "--limit-rate"}
WGET_VAL = {"-O", "--output-document", "-P", "--directory-prefix", "-U", "--user-agent", "--header",
            "-t", "--tries", "-T", "--timeout", "-e", "--execute", "--post-data", "--post-file"}


def _emit_download(st: State, c: Cmd, url: str, dest: str | None, insecure: bool) -> Res:
    u = urlparse(url)
    if UNRES in url:
        u = urlparse("https://" + url.split("://", 1)[-1])
        st.dirty = True
    elif u.scheme not in ("http", "https") or not u.netloc:
        st.add(A.Unknown(command=c.raw, reason=f"unsupported URL scheme in {url!r}"))
        return Res(None, None)
    if u.scheme == "http":
        st.warn(f"plain-http download: {url}")
    if insecure:
        st.warn(f"TLS verification disabled for {url}")
    if dest is None:
        if c.piped_out and not c.capture:
            path = st.new_stream()
            st.add(A.Download(url=url, dest=path, insecure=insecure))
            return Res("", 0, Stream(path, url))
        if c.capture:
            st.add(A.Download(url=url, dest="<captured>", insecure=insecure, conditional=True))
            st.last_capture_url = url
            st.warn(f"script uses the live response of {url} as a value; plan cannot be resolved statically")
            return Res(None, None)
        dest = "/dev/null"
    dest = st.abspath(dest)
    st.add(A.Download(url=url, dest=dest, insecure=insecure))
    st.produced.add(dest)
    return Res("", 0)


def h_curl(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], CURL_VAL)
    if has_flag(flags, "--help", "-h", "--version", "-V"):
        return Res(None, None)
    if any(f in ("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form", "-T", "--upload-file")
           for f, _ in flags) or flag_val(flags, "-X", "--request") not in (None, "GET"):
        return unknown(st, c, "curl sends data to a remote host")
    if has_flag(flags, "-K", "--config"):
        return unknown(st, c, "curl reads options from a config file")
    insecure = has_flag(flags, "-k", "--insecure")
    out = flag_val(flags, "-o", "--output")
    remote_name = has_flag(flags, "-O", "--remote-name")
    if c.out_mode in ("write", "append") and out is None:
        out = c.out_path
    res = Res("", 0)
    for url in pos:
        dest = out if out is not None else (posixpath.basename(urlparse(url).path) or "index.html") if remote_name else None
        if dest == "-":
            dest = None
        res = _emit_download(st, c, url, dest, insecure)
    return res


def h_wget(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], WGET_VAL)
    if has_flag(flags, "--help", "-h", "--version", "-V"):
        return Res(None, None)
    if has_flag(flags, "--post-data", "--post-file"):
        return unknown(st, c, "wget sends data to a remote host")
    out = flag_val(flags, "-O", "--output-document")
    prefix = flag_val(flags, "-P", "--directory-prefix")
    insecure = has_flag(flags, "--no-check-certificate")
    res = Res("", 0)
    for url in pos:
        if out == "-":
            dest = None
        elif out is not None:
            dest = out
        else:
            dest = posixpath.join(prefix or "", posixpath.basename(urlparse(url).path) or "index.html")
        res = _emit_download(st, c, url, dest, insecure)
    return res


HANDLERS = {"curl": h_curl, "wget": h_wget}
CONSUMES_REDIRECT = {"curl", "wget"}
