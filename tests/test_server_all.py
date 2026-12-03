import asyncio
import contextlib

from client.main import connect_and_auth
from common.crypto import pub_to_str
from common.protocol import pack, unpack
from server import main as server_main
from server.limits import RateLimiter
from server.storage import Storage


async def _raw_connect(port, msg_dict):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(pack(msg_dict))
    await writer.drain()
    return reader, writer


async def _close_client(client):
    client.writer.close()
    with contextlib.suppress(ConnectionError):
        await client.writer.wait_closed()


def test_storage_parole_si_coada():
    st = Storage()
    ok, _ = st.register_user("ana", "parola123", "pub_ana")
    assert ok is True

    # Nu permite inregistrare duplicata
    ok2, _ = st.register_user("ana", "alta", "pub_ana")
    assert ok2 is False

    # Verificare login
    assert st.verify_login("ana", "parola123")[0] is True
    assert st.verify_login("ana", "gresita")[0] is False
    assert st.verify_login("inexistent", "parola123")[0] is False

    # Coada offline
    assert st.enqueue("ana", {"from": "bob", "ciphertext": "abc"}) is True
    assert len(st.pending("ana")) == 1
    st.clear("ana")
    assert st.pending("ana") == []


def test_rate_limiter():
    rl = RateLimiter(rate=1.0, burst=2)
    assert rl.allow() is True
    assert rl.allow() is True
    assert rl.allow() is False


def test_server_end_to_end_complet(monkeypatch, tmp_path):
    """Testeaza inregistrarea, login-ul, mesajele E2E, grupul, offline-ul si fallback-ul."""

    async def run():
        monkeypatch.setattr(server_main, "storage", Storage())
        monkeypatch.setattr(server_main, "clients", {})
        monkeypatch.setattr(server_main, "rooms", {})
        monkeypatch.setattr("client.keystore.DEFAULT_DIR", tmp_path)

        server = await asyncio.start_server(server_main.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        try:
            # 1. Inregistrare Ana si Misa
            ana = await connect_and_auth("127.0.0.1", port, "register", "ana", "passAna")
            misa = await connect_and_auth("127.0.0.1", port, "register", "misa", "passMisa")
            ana_task = asyncio.create_task(ana.receive_loop())
            misa_task = asyncio.create_task(misa.receive_loop())

            # 2. Mesaj privat 1-la-1 cu Forward Secrecy
            await ana.send_private("misa", "salut online")
            await asyncio.sleep(0.1)
            assert "misa" in ana.sessions and ana.sessions["misa"].ready()

            # 3. Chat de grup criptat
            await ana.handle_line("/join echipa")
            await misa.handle_line("/join echipa")
            await asyncio.sleep(0.05)
            await ana.send_group("salut in grup")
            await asyncio.sleep(0.1)

            # 4. Misa iese offline -> Ana ii trimite mesaj -> fallback automat offline
            misa_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await misa_task
            await _close_client(misa)
            await asyncio.sleep(0.05)

            await ana.send_private("misa", "mesaj cat esti offline")
            await asyncio.sleep(0.15)
            assert "misa" not in ana.sessions

            # 5. Incercare login cu parola gresita -> respins
            r_bad, w_bad = await _raw_connect(
                port,
                {
                    "type": "LOGIN",
                    "name": "misa",
                    "password": "parola_gresita",
                    "pubkey": pub_to_str(misa.private.public_key),
                },
            )
            reply_bad = await unpack(r_bad)
            assert reply_bad["type"] == "ERROR"
            w_bad.close()

            # 6. Misa se autentifica cu parola corecta si primeste mesajul offline
            misa2 = await connect_and_auth("127.0.0.1", port, "login", "misa", "passMisa")
            primite = []
            orig_show = misa2.show_message

            async def cap(msg):
                primite.append(msg)
                await orig_show(msg)

            misa2.show_message = cap
            misa2_task = asyncio.create_task(misa2.receive_loop())
            await asyncio.sleep(0.15)

            assert len(primite) == 1
            assert primite[0]["from"] == "ana"
            assert primite[0].get("offline") is True

            # Curatare
            for c, t in [(ana, ana_task), (misa2, misa2_task)]:
                t.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await t
                await _close_client(c)
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(run())