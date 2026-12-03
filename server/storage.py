import hashlib
import hmac
import json
import os
from pathlib import Path

MAX_QUEUE = 100  # mesaje maxime in cutia unui utilizator


class Storage:
    """Chei publice, parole (hash) si mesaje offline. path=None inseamna doar in memorie."""

    def __init__(self, path=None):
        self.path = Path(path) if path else None
        self.keys = {}
        self.passwords = {}
        self.queue = {}
        if self.path is not None and self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                self.keys = data.get("keys", {})
                self.passwords = data.get("passwords", {})
                self.queue = data.get("queue", {})
            except ValueError:
                pass

    def _save(self):
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps({"keys": self.keys, "passwords": self.passwords, "queue": self.queue}),
            encoding="utf-8",
        )
        os.replace(tmp, self.path)

    @staticmethod
    def _hash_password(password: str, salt: bytes) -> str:
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
        return f"{salt.hex()}:{dk.hex()}"

    def user_exists(self, name: str) -> bool:
        return name in self.passwords or name in self.keys

    def register_user(self, name: str, password: str, pubkey: str) -> tuple[bool, str]:
        """Creeaza un cont nou. Intoarce (succes, motiv_eroare)."""
        if self.user_exists(name):
            return False, "utilizatorul exista deja (alege autentificare)"
        if not isinstance(password, str) or not (3 <= len(password) <= 128):
            return False, "parola trebuie sa aiba intre 3 si 128 caractere"
        self.passwords[name] = self._hash_password(password, os.urandom(16))
        self.keys[name] = pubkey
        self._save()
        return True, ""

    def verify_login(self, name: str, password: str) -> tuple[bool, str]:
        """Verifica credentialele unui utilizator existent. Intoarce (succes, motiv_eroare)."""
        if not self.user_exists(name):
            return False, "utilizator inexistent (alege inregistrare)"
        stored = self.passwords.get(name)
        if stored is None:
            # Migrare automata pentru utilizatorii creati inainte de introducerea parolelor
            if not isinstance(password, str) or not (3 <= len(password) <= 128):
                return False, "parola trebuie sa aiba intre 3 si 128 caractere"
            self.passwords[name] = self._hash_password(password, os.urandom(16))
            self._save()
            return True, ""
        if not isinstance(password, str):
            return False, "parola incorecta"
        salt_hex, _ = stored.split(":", 1)
        expected = self._hash_password(password, bytes.fromhex(salt_hex))
        if not hmac.compare_digest(stored, expected):
            return False, "parola incorecta"
        return True, ""

    def set_key(self, name, pubkey):
        self.keys[name] = pubkey
        self._save()

    def get_key(self, name):
        return self.keys.get(name)

    def enqueue(self, to, item):
        box = self.queue.setdefault(to, [])
        if len(box) >= MAX_QUEUE:
            return False
        box.append(item)
        self._save()
        return True

    def pending(self, name):
        return list(self.queue.get(name, []))

    def clear(self, name):
        if self.queue.pop(name, None) is not None:
            self._save()