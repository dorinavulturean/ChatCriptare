import base64
import json
import os
import re
from pathlib import Path

from nacl.exceptions import CryptoError
from nacl.public import PrivateKey
from nacl.secret import SecretBox

from common.crypto import pub_to_str

DEFAULT_DIR = Path.home() / ".e2echat"
NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")
MAX_HISTORY_PER_CHAT = 200


def _user_dir(name: str, base_dir: Path | None = None) -> Path:
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ValueError("nume invalid")
    root = Path(base_dir) if base_dir is not None else DEFAULT_DIR
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    return d


def load_or_create(name: str, base_dir: Path | None = None) -> PrivateKey:
    d = _user_dir(name, base_dir)
    key_file = d / "private.key"
    if key_file.exists():
        raw = base64.b64decode(key_file.read_text(encoding="ascii").strip())
        return PrivateKey(raw)
    priv = PrivateKey.generate()
    key_file.write_text(base64.b64encode(bytes(priv)).decode("ascii"), encoding="ascii")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return priv


def check_known(name: str, peer: str, pub_b64: str, base_dir: Path | None = None) -> str:
    d = _user_dir(name, base_dir)
    known_file = d / "known_keys.json"
    known = {}
    if known_file.exists():
        try:
            known = json.loads(known_file.read_text(encoding="utf-8"))
        except ValueError:
            known = {}
    if peer not in known:
        known[peer] = pub_b64
        known_file.write_text(json.dumps(known, indent=2), encoding="utf-8")
        return "new"
    if known[peer] == pub_b64:
        return "same"
    return "changed"


def trust_key(name: str, peer: str, pub_b64: str, base_dir: Path | None = None) -> None:
    d = _user_dir(name, base_dir)
    known_file = d / "known_keys.json"
    known = {}
    if known_file.exists():
        try:
            known = json.loads(known_file.read_text(encoding="utf-8"))
        except ValueError:
            known = {}
    known[peer] = pub_b64
    known_file.write_text(json.dumps(known, indent=2), encoding="utf-8")


def save_history(name: str, private: PrivateKey, conversations: dict, base_dir: Path | None = None) -> None:
    """Salveaza istoricul conversatiilor criptat local cu cheia privata a utilizatorului."""
    d = _user_dir(name, base_dir)
    hist_file = d / "history.enc"
    trimmed = {
        k: msgs[-MAX_HISTORY_PER_CHAT:]
        for k, msgs in conversations.items()
        if k != "__global__" and msgs
    }
    raw = json.dumps(trimmed, ensure_ascii=False).encode("utf-8")
    box = SecretBox(bytes(private))
    encrypted = box.encrypt(raw)
    hist_file.write_bytes(encrypted)


def load_history(name: str, private: PrivateKey, base_dir: Path | None = None) -> dict:
    """Incarca si decripteaza istoricul local al conversatiilor."""
    d = _user_dir(name, base_dir)
    hist_file = d / "history.enc"
    if not hist_file.exists():
        return {}
    try:
        box = SecretBox(bytes(private))
        raw = box.decrypt(hist_file.read_bytes())
        data = json.loads(raw.decode("utf-8"))
        if isinstance(data, dict):
            return {k: [tuple(item) for item in v] for k, v in data.items() if isinstance(v, list)}
    except (CryptoError, ValueError, OSError):
        pass
    return {}