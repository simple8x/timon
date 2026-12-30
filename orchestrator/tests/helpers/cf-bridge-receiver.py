"""TEST ONLY (B31 R1 F3): a fixture AIOS receiver for timon.cf-bridge.v1, in Python, as its own uid.

Independent of Timon's code: its own canonical JSON (= AIOS canonical()), its own Ed25519 key
(written 0600, never readable by Timon or the agent), SO_PEERCRED on every connection (only the
pinned Timon uid is served), one hello per operation, next-ordinal-only send ledger. The socket is
0660 in a directory the test created 0750 R:G. No provider, no network."""
import json, os, secrets, signal, socket, struct, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption

VERSION = "timon.cf-bridge.v1"
EXPLICIT = {"quota-terminal", "paid-only-terminal", "capacity-terminal"}
cfg = json.loads(sys.argv[1])


def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def strict(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


key = Ed25519PrivateKey.generate()
fd = os.open(cfg["key"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex().encode())
os.close(fd)
pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
with open(cfg["pub"], "w") as f:
    f.write(pub)
os.chmod(cfg["pub"], 0o644)

state = {"operations": set(), "sessions": set(), "sends": {}}


def sign(kind, body):
    env = {"signer": cfg["signer"], "kind": kind, "body": body}
    return {**env, "signature": key.sign(canonical({"version": VERSION, **env}).encode()).hex()}


def handle(kind, b):
    if b.get("version") != VERSION:
        return {"ok": False, "reason": "version"}
    rest = {k: v for k, v in b.items() if k not in ("version", "nonce")}
    now = int(time.time() * 1000)
    sends = state["sends"]
    if kind == "cf-bridge-hello":
        if rest["operation"] in state["operations"]:
            return {"ok": False, "reason": "operation already opened once"}
        state["operations"].add(rest["operation"])
        session = secrets.token_hex(32)
        state["sessions"].add(session)
        rest.pop("broker_instance", None)
        return sign(kind + "-ack", {**rest, "nonce": b["nonce"], "session": session, "max_sends": cfg["max_sends"], "not_after_ms": now + cfg["session_ms"]})
    if rest.get("session") not in state["sessions"]:
        return {"ok": False, "reason": "session"}
    if kind == "cf-bridge-admit":
        n = rest["ordinal"]
        if n != len(sends) + 1 or n > cfg["max_sends"] or any(s["state"] != "COMPLETED" for s in sends.values()):
            return {"ok": False, "reason": "ordinal"}
        sends[n] = {"state": "ADMITTED", "sha": rest["request_sha256"]}
        return sign(kind + "-ack", {**rest, "nonce": b["nonce"], "expires_at_ms": now + cfg["ttl_ms"]})
    s = sends.get(rest.get("ordinal"))
    if s is None or s["sha"] != rest.get("request_sha256"):
        return {"ok": False, "reason": "unknown send"}
    if kind == "cf-bridge-outcome":
        st = "STOPPED_NO_SEND" if rest["phase"] == "not-dispatched" else "VALIDATED" if rest["phase"] == "validated" else "TERMINAL_REFUSED" if rest["outcome"] in EXPLICIT else "UNKNOWN"
        s["state"] = st
        return sign(kind + "-ack", {**rest, "nonce": b["nonce"], "state": st})
    if kind == "cf-bridge-delivery":
        if s["state"] != "VALIDATED":
            return {"ok": False, "reason": "not validated"}
        s["state"] = "COMPLETED" if rest["delivered"] is True else "UNKNOWN"
        return sign(kind + "-ack", {**rest, "nonce": b["nonce"], "state": s["state"]})
    return {"ok": False, "reason": "kind"}


def read_exact(c, n):
    data = b""
    while len(data) < n:
        part = c.recv(n - len(data))
        if not part:
            raise ConnectionError("peer closed")
        data += part
    return data


def frame(c, value):
    raw = canonical(value).encode()
    c.sendall(struct.pack("!I", len(raw)) + raw)


srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
old = os.umask(0o117)
srv.bind(cfg["socket"])
os.umask(old)
os.chmod(cfg["socket"], 0o660)
srv.listen(8)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
print("READY " + pub, flush=True)
while True:
    c, _ = srv.accept()
    with c:
        try:
            pid, uid, gid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            n = struct.unpack("!I", read_exact(c, 4))[0]
            if not 0 < n <= 131072:
                continue
            raw = read_exact(c, n)
            if uid != cfg["timon_uid"]:
                # The request is read (bounded) and never acted on.
                print(f"PEER_REFUSED uid={uid}", flush=True)
                frame(c, {"ok": False, "reason": "peer uid is not the pinned Timon daemon"})
                continue
            req = json.loads(raw.decode(), object_pairs_hook=strict)
            frame(c, handle(req["kind"], req["body"]))
        except (ConnectionError, ValueError, KeyError, TypeError):
            continue
