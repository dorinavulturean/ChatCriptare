# Postmortem

## Rezumat

Am construit un chat in terminal cu criptare end-to-end: server care doar retransmite, chei X25519, amprenta si avertisment la schimbarea cheii, chat de grup, mesaje offline, forward secrecy si protectii pentru server, cu Docker, CI si teste. Am inceput in saptamana 8 din 10, deci am avut aproximativ doua saptamani. Produsul e complet pentru nota 10, cu limitarile din `docs/design.md`.

## Ce a mers bine

- **Proiectarea inainte de cod.** Am stabilit de la inceput protocolul (cadre, tipuri de mesaje) si criptarea, deci grupul, mesajele offline si forward secrecy s-au adaugat peste ele fara sa rescriem totul.
- **Fluxul cu Pull Request, review si CI.** `ruff` si `pytest` ne-au prins greseli inainte sa ajunga pe `main` (un import lipsa, importuri duplicate, avertismente de stil).
- **Teste pentru ce conteaza.** Mesajul modificat e respins, un impostor nu poate anunta o cheie, un mesaj vechi nu mai poate fi citit dupa rotiri, iar un client care face flood e deconectat.
- **Biblioteca in loc de criptografie scrisa de noi.** PyNaCl ne-a lasat sa ne concentram pe protocol.
- **Dovada vizuala.** Captura Wireshark si logurile serverului arata ca textul mesajelor nu apare nicaieri.

## Ce am invatat

- `git pull` pe `main` **inainte** de fiecare branch nou, ca doi oameni sa nu creeze acelasi fisier din versiuni diferite.
- Fiecare persoana are propriile fisiere; nu lucram amandoi in acelasi fisier.
- Rulam `ruff check .` si `pytest` local inainte de push, ca sa nu descoperim erorile abia in CI.
- Pentru fisiere mari e mai sigur un fisier complet decat fragmente de lipit.
- Un `.gitignore` corect trebuie sa existe din primul commit, ca sa nu ajunga niciodata pe Git chei sau fisiere locale.
- Criptografia nu e doar alegerea algoritmilor, ci si a modului in care ii compui: autentificarea cheilor (amprenta, TOFU) conteaza la fel de mult ca criptarea.
- Un demo de atac trebuie rulat si verificat in log; primul nostru script de flood nu demonstra nimic.



Detalii in `docs/design.md` (sectiunea Limitari) si `docs/hardening.md`.