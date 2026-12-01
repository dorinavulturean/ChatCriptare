import asyncio
import contextlib

from client.main import Client
from common.crypto import generate_keypair, pub_to_str
from common.protocol import pack, unpack
from server import main as server_main
from server.storage import Storage


async def _connect_client(host, port, name, private):
    reader, writer = await asyncio.open_connection(host, port)
    writer.write(pack({"type": "REGISTER", "name": name, "pubkey": pub_to_str(private.public_key)}))
    await writer.drain()
    reply = await unpack(reader)
    assert reply.get("type") == "OK"
    client = Client(name, private, reader, writer)
    task = asyncio.create_task(client.receive_loop())
    return client, writer, task


async def _close_client(writer, task):
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    writer.close()
    with contextlib.suppress(ConnectionError):
        await writer.wait_closed()


def test_fallback_offline_dupa_sesiune_efemera(monkeypatch, tmp_path):
    """Ana si Misa vorbesc cu forward secrecy; Misa iese offline; Ana ii scrie; Misa primeste mesajul la reconectare."""

    async def run():
        # Izolam starea serverului si directorul de chei al clientilor intr-un folder temporar
        monkeypatch.setattr(server_main, "storage", Storage())
        monkeypatch.setattr(server_main, "clients", {})
        monkeypatch.setattr(server_main, "rooms", {})
        monkeypatch.setattr("client.keystore.DEFAULT_DIR", tmp_path)

        server = await asyncio.start_server(server_main.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        ana_priv, _ = generate_keypair()
        misa_priv, _ = generate_keypair()

        ana, ana_w, ana_t = await _connect_client("127.0.0.1", port, "ana", ana_priv)
        misa, misa_w, misa_t = await _connect_client("127.0.0.1", port, "misa", misa_priv)

        primite_de_misa = []
        orig_show = misa.show_message

        async def capture_misa(msg):
            primite_de_misa.append(msg)
            await orig_show(msg)

        misa.show_message = capture_misa

        try:
            # 1. Ambii sunt online: Ana trimite un mesaj (se creeaza sesiune efemera fs1)
            await ana.send_private("misa", "salut online")
            await asyncio.sleep(0.1)
            assert "misa" in ana.sessions
            assert ana.sessions["misa"].ready()

            # 2. Misa se deconecteaza (devine offline)
            await _close_client(misa_w, misa_t)
            await asyncio.sleep(0.05)

            # 3. Ana ii trimite un mesaj cat timp Misa e offline:
            #    sesiunea efemera veche trebuie stearsa, iar mesajul pus in coada offline
            await ana.send_private("misa", "te astept cand revii")
            await asyncio.sleep(0.15)
            assert "misa" not in ana.sessions

            # 4. Misa se reconecteaza si primeste mesajul offline fara eroare de sesiune pierduta
            misa2, misa2_w, misa2_t = await _connect_client("127.0.0.1", port, "misa", misa_priv)
            primite_dupa_reconectare = []
            orig_show2 = misa2.show_message

            async def capture_misa2(msg):
                primite_dupa_reconectare.append(msg)
                await orig_show2(msg)

            misa2.show_message = capture_misa2
            await asyncio.sleep(0.15)

            assert len(primite_dupa_reconectare) == 1
            msg_offline = primite_dupa_reconectare[0]
            assert msg_offline["from"] == "ana"
            assert msg_offline.get("offline") is True
            assert not msg_offline["ciphertext"].startswith("fs1:")

            await _close_client(misa2_w, misa2_t)
        finally:
            await _close_client(ana_w, ana_t)
            server.close()
            await server.wait_closed()

    asyncio.run(run())