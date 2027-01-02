import base64
import json
import os
from pathlib import Path
import tempfile
import time

from .process import run


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def load(directory, with_signature=False):
    envelope = json.loads((directory / "inventory.json").read_bytes())
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        sig = Path(tmp) / "signature"
        sig.write_bytes(base64.b64decode(envelope["signature"], validate=True))
        run("openssl", "dgst", "-sha256", "-verify", directory / "public.pem",
            "-signature", sig, data=canonical(envelope["payload"]))
    if with_signature:
        return envelope["payload"], envelope["signature"]
    return envelope["payload"]


def save(directory, state):
    state["updated"] = int(time.time())
    public = run("openssl", "pkey", "-in", directory / "private.pem", "-pubout")
    if public != (directory / "public.pem").read_bytes():
        raise ValueError("signing key does not match public key")
    signature = run("openssl", "dgst", "-sha256", "-sign", directory / "private.pem",
                    data=canonical(state))
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
        f.write(canonical(dict(payload=state, signature=base64.b64encode(signature).decode())))
        f.flush()
        os.fsync(f)
    os.replace(f.name, directory / "inventory.json")
