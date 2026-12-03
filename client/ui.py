import asyncio
import threading
import tkinter as tk
from tkinter import messagebox, simpledialog

from client.keystore import load_history, save_history
from client.main import PORT, connect_and_auth
from common.crypto import fingerprint

BG_DARK = "#111214"
BG_SIDEBAR = "#1e1f22"
BG_CHAT = "#2b2d31"
BG_HEADER = "#232428"
BG_INPUT = "#383a40"
BG_CARD = "#2b2d31"
BG_HOVER = "#35373c"
ACCENT = "#5865f2"
ACCENT_GREEN = "#23a55a"
DANGER = "#da373c"
TEXT_MAIN = "#f2f3f5"
TEXT_MUTED = "#949ba4"
BUBBLE_ME = "#5865f2"
BUBBLE_PEER = "#383a40"
BUBBLE_SYS = "#1e1f22"


class ModernChatUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("E2E Secure Chat")
        self.root.geometry("960x640")
        self.root.minsize(780, 520)
        self.root.configure(bg=BG_DARK)

        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run_loop, daemon=True)
        self.thread.start()

        self.client = None
        self.active_target = None
        self.active_type = "private"
        self.online_users = []
        self.all_users = []
        self.current_room = None
        self.conversations = {}

        self._build_auth_screen()

    def _run_loop(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def _run_async(self, coro, on_done=None):
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)

        def _callback(f):
            if on_done:
                self.root.after(0, on_done, f)
                return
            try:
                exc = f.exception()
                if exc is not None:
                    self.root.after(0, self._process_event_on_ui, f"[eroare] {exc}")
            except asyncio.CancelledError:
                pass

        fut.add_done_callback(_callback)
        return fut

    # ==================== ECRAN 1: LOGIN / INREGISTRARE ====================

    def _build_auth_screen(self):
        self.auth_container = tk.Frame(self.root, bg=BG_DARK)
        self.auth_container.pack(fill="both", expand=True)

        card = tk.Frame(self.auth_container, bg=BG_CARD, padx=40, pady=35)
        card.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(
            card, text="🔒 E2E Secure Chat", font=("Segoe UI", 22, "bold"), fg=TEXT_MAIN, bg=BG_CARD
        ).pack(pady=(0, 4))
        tk.Label(
            card,
            text="X25519 • Forward Secrecy • Zero-Knowledge Server",
            font=("Segoe UI", 9),
            fg=TEXT_MUTED,
            bg=BG_CARD,
        ).pack(pady=(0, 24))

        self._make_input(card, "SERVER IP", "127.0.0.1", "host_entry")
        self._make_input(card, "UTILIZATOR", "", "user_entry", focus=True)
        self._make_input(card, "PAROLĂ", "", "pass_entry", show="•")

        self.auth_error = tk.Label(card, text="", font=("Segoe UI", 9), fg="#ff6b6b", bg=BG_CARD, wraplength=280)
        self.auth_error.pack(pady=(8, 12))

        btns = tk.Frame(card, bg=BG_CARD)
        btns.pack(fill="x")

        self.btn_login = tk.Button(
            btns,
            text="Autentificare",
            font=("Segoe UI", 10, "bold"),
            bg=ACCENT,
            fg="white",
            activebackground="#4752c4",
            activeforeground="white",
            relief="flat",
            cursor="hand2",
            pady=8,
            command=lambda: self._do_auth("login"),
        )
        self.btn_login.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self.btn_reg = tk.Button(
            btns,
            text="Cont Nou",
            font=("Segoe UI", 10, "bold"),
            bg=ACCENT_GREEN,
            fg="white",
            activebackground="#1a8246",
            activeforeground="white",
            relief="flat",
            cursor="hand2",
            pady=8,
            command=lambda: self._do_auth("register"),
        )
        self.btn_reg.pack(side="left", fill="x", expand=True, padx=(6, 0))

        self.pass_entry.bind("<Return>", lambda _: self._do_auth("login"))

    def _make_input(self, parent, label_text, default_val, attr_name, show=None, focus=False):
        tk.Label(
            parent, text=label_text, font=("Segoe UI", 8, "bold"), fg=TEXT_MUTED, bg=BG_CARD, anchor="w"
        ).pack(fill="x", pady=(6, 2))
        entry = tk.Entry(
            parent,
            font=("Segoe UI", 11),
            bg=BG_DARK,
            fg=TEXT_MAIN,
            insertbackground=TEXT_MAIN,
            relief="flat",
            width=30,
            show=show or "",
        )
        entry.pack(fill="x", ipady=7)
        if default_val:
            entry.insert(0, default_val)
        if focus:
            entry.focus()
        setattr(self, attr_name, entry)

    def _do_auth(self, mode):
        host = self.host_entry.get().strip() or "127.0.0.1"
        user = self.user_entry.get().strip()
        pwd = self.pass_entry.get()
        if not user or not pwd:
            self.auth_error.config(text="Introdu numele de utilizator și parola.", fg="#ff6b6b")
            return

        self.btn_login.config(state="disabled")
        self.btn_reg.config(state="disabled")
        self.auth_error.config(text="Se conectează la server...", fg="#f9e2af")

        self._run_async(
            connect_and_auth(host, PORT, mode, user, pwd),
            on_done=self._on_auth_finished,
        )

    def _on_auth_finished(self, fut):
        self.btn_login.config(state="normal")
        self.btn_reg.config(state="normal")
        try:
            self.client = fut.result()
        except Exception as e:
            self.auth_error.config(text=f"Eroare: {e}", fg="#ff6b6b")
            return

        # Incarcam istoricul criptat salvat local pentru acest utilizator
        self.conversations = load_history(self.client.name, self.client.private)

        self.auth_container.destroy()
        self._build_main_screen()
        self.client.on_event = self._handle_backend_event
        self._run_async(self.client.receive_loop())
        self._refresh_users()
        self._auto_refresh_loop()

    def _auto_refresh_loop(self):
        if self.client and not self.client.writer.is_closing():
            self._refresh_users()
            self.root.after(3000, self._auto_refresh_loop)

    # ==================== ECRAN 2: INTERFATA PRINCIPALA ====================

    def _build_main_screen(self):
        self.main_container = tk.Frame(self.root, bg=BG_CHAT)
        self.main_container.pack(fill="both", expand=True)

        sidebar = tk.Frame(self.main_container, bg=BG_SIDEBAR, width=250)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        me_box = tk.Frame(sidebar, bg=BG_DARK, padx=14, pady=12)
        me_box.pack(fill="x")
        tk.Label(
            me_box, text=f"● {self.client.name}", font=("Segoe UI", 11, "bold"), fg=ACCENT_GREEN, bg=BG_DARK
        ).pack(anchor="w")
        fp_me = fingerprint(self.client.private.public_key)[:19] + "..."
        tk.Label(me_box, text=f"ID: {fp_me}", font=("Consolas", 8), fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w")

        hdr_u = tk.Frame(sidebar, bg=BG_SIDEBAR, padx=12, pady=8)
        hdr_u.pack(fill="x", pady=(8, 0))
        tk.Label(
            hdr_u, text="UTILIZATORI", font=("Segoe UI", 8, "bold"), fg=TEXT_MUTED, bg=BG_SIDEBAR
        ).pack(side="left")
        tk.Button(
            hdr_u,
            text="↻ Refresh",
            font=("Segoe UI", 8, "bold"),
            bg=BG_HOVER,
            fg=TEXT_MAIN,
            relief="flat",
            cursor="hand2",
            padx=6,
            command=self._refresh_users,
        ).pack(side="right")

        self.users_list_frame = tk.Frame(sidebar, bg=BG_SIDEBAR, padx=8)
        self.users_list_frame.pack(fill="x", pady=(0, 12))

        hdr_g = tk.Frame(sidebar, bg=BG_SIDEBAR, padx=12, pady=6)
        hdr_g.pack(fill="x")
        tk.Label(hdr_g, text="CAMERE DE GRUP", font=("Segoe UI", 8, "bold"), fg=TEXT_MUTED, bg=BG_SIDEBAR).pack(
            side="left"
        )
        tk.Button(
            hdr_g,
            text="+ Intră",
            font=("Segoe UI", 8, "bold"),
            bg=ACCENT,
            fg="white",
            relief="flat",
            cursor="hand2",
            padx=8,
            command=self._prompt_join_room,
        ).pack(side="right")

        self.rooms_list_frame = tk.Frame(sidebar, bg=BG_SIDEBAR, padx=8)
        self.rooms_list_frame.pack(fill="x")

        right_area = tk.Frame(self.main_container, bg=BG_CHAT)
        right_area.pack(side="right", fill="both", expand=True)

        self.header = tk.Frame(right_area, bg=BG_HEADER, height=56, padx=16)
        self.header.pack(fill="x")
        self.header.pack_propagate(False)

        self.header_title = tk.Label(
            self.header,
            text="Selectează un utilizator sau o cameră",
            font=("Segoe UI", 12, "bold"),
            fg=TEXT_MAIN,
            bg=BG_HEADER,
        )
        self.header_title.pack(side="left", pady=14)

        sec_bar = tk.Frame(self.header, bg=BG_HEADER)
        sec_bar.pack(side="right", pady=12)

        self._make_top_btn(sec_bar, "🔑 Amprentă", self._action_fingerprint)
        self._make_top_btn(sec_bar, "🔄 Rotire FS", self._action_rotate)
        self._make_top_btn(sec_bar, "ℹ️ Sesiune", self._action_session)
        self._make_top_btn(sec_bar, "✅ Trust Cheie", self._action_trust, bg=ACCENT_GREEN)

        chat_wrapper = tk.Frame(right_area, bg=BG_CHAT)
        chat_wrapper.pack(fill="both", expand=True)

        self.canvas = tk.Canvas(chat_wrapper, bg=BG_CHAT, highlightthickness=0)
        scrollbar = tk.Scrollbar(chat_wrapper, orient="vertical", command=self.canvas.yview)
        self.messages_frame = tk.Frame(self.canvas, bg=BG_CHAT, padx=16, pady=12)

        self.messages_frame.bind(
            "<Configure>", lambda _: self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        )
        self.canvas_window = self.canvas.create_window((0, 0), window=self.messages_frame, anchor="nw")
        self.canvas.bind(
            "<Configure>", lambda e: self.canvas.itemconfig(self.canvas_window, width=e.width)
        )
        self.canvas.configure(yscrollcommand=scrollbar.set)

        self.canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        input_bar = tk.Frame(right_area, bg=BG_CHAT, padx=16, pady=12)
        input_bar.pack(fill="x")

        self.msg_entry = tk.Entry(
            input_bar,
            font=("Segoe UI", 11),
            bg=BG_INPUT,
            fg=TEXT_MAIN,
            insertbackground=TEXT_MAIN,
            relief="flat",
        )
        self.msg_entry.pack(side="left", fill="x", expand=True, ipady=9, padx=(0, 10))
        self.msg_entry.bind("<Return>", lambda _: self._send_current_message())

        tk.Button(
            input_bar,
            text="Trimite ➤",
            font=("Segoe UI", 10, "bold"),
            bg=ACCENT,
            fg="white",
            activebackground="#4752c4",
            activeforeground="white",
            relief="flat",
            cursor="hand2",
            padx=18,
            pady=7,
            command=self._send_current_message,
        ).pack(side="right")

        self._rebuild_sidebar_lists()
        self._render_system_notice("Conectat! Apasă pe orice utilizator din stânga pentru a vedea istoricul și a scrie.")

    def _make_top_btn(self, parent, text, cmd, bg=BG_HOVER):
        tk.Button(
            parent,
            text=text,
            font=("Segoe UI", 8, "bold"),
            bg=bg,
            fg=TEXT_MAIN,
            relief="flat",
            cursor="hand2",
            padx=8,
            pady=4,
            command=cmd,
        ).pack(side="left", padx=3)

    # ==================== ACTIUNI UTILIZATOR & NAVIGARE ====================

    def _refresh_users(self):
        if self.client:
            self._run_async(self.client.handle_line("/list"))

    def _rebuild_sidebar_lists(self):
        for w in self.users_list_frame.winfo_children():
            w.destroy()

        combined = sorted((set(self.all_users) | set(self.online_users)) - {self.client.name})
        combined.sort(key=lambda u: (u not in self.online_users, u.lower()))

        if not combined:
            tk.Label(
                self.users_list_frame,
                text="Niciun alt utilizator înregistrat",
                font=("Segoe UI", 9),
                fg=TEXT_MUTED,
                bg=BG_SIDEBAR,
            ).pack(anchor="w", padx=6, pady=4)
        else:
            for user in combined:
                is_online = user in self.online_users
                is_sel = self.active_type == "private" and self.active_target == user
                status_icon = "🟢" if is_online else "⚪"
                status_txt = "" if is_online else " (offline)"
                btn = tk.Button(
                    self.users_list_frame,
                    text=f"{status_icon}  {user}{status_txt}",
                    font=("Segoe UI", 10, "bold" if is_sel else "normal"),
                    bg=BG_HOVER if is_sel else BG_SIDEBAR,
                    fg=TEXT_MAIN if is_online else TEXT_MUTED,
                    activebackground=BG_HOVER,
                    activeforeground=TEXT_MAIN,
                    relief="flat",
                    anchor="w",
                    padx=10,
                    pady=5,
                    cursor="hand2",
                    command=lambda u=user: self._select_chat("private", u),
                )
                btn.pack(fill="x", pady=1)

        for w in self.rooms_list_frame.winfo_children():
            w.destroy()

        if self.current_room:
            is_sel = self.active_type == "group" and self.active_target == self.current_room
            row = tk.Frame(self.rooms_list_frame, bg=BG_HOVER if is_sel else BG_SIDEBAR)
            row.pack(fill="x", pady=2)
            tk.Button(
                row,
                text=f"# {self.current_room}",
                font=("Segoe UI", 10, "bold"),
                bg=BG_HOVER if is_sel else BG_SIDEBAR,
                fg=TEXT_MAIN,
                relief="flat",
                anchor="w",
                padx=10,
                pady=4,
                cursor="hand2",
                command=lambda r=self.current_room: self._select_chat("group", r),
            ).pack(side="left", fill="x", expand=True)
            tk.Button(
                row,
                text="✕",
                font=("Segoe UI", 9, "bold"),
                bg=DANGER,
                fg="white",
                relief="flat",
                cursor="hand2",
                padx=6,
                command=self._leave_room,
            ).pack(side="right", padx=4)

        self.root.update_idletasks()

    def _select_chat(self, kind, target):
        self.active_type = kind
        self.active_target = target
        if kind == "private":
            state = "Online • FS" if target in self.online_users else "Offline • Mesaje în așteptare"
            self.header_title.config(text=f"💬  {target}  ({state})")
        else:
            self.header_title.config(text=f"#  {target}  (Grup Criptat)")
        self._rebuild_sidebar_lists()
        self._redraw_messages()
        self.msg_entry.focus()

    def _prompt_join_room(self):
        room = simpledialog.askstring("Cameră de grup", "Numele camerei (ex: proiect):", parent=self.root)
        if room and room.strip():
            self._run_async(self.client.handle_line(f"/join {room.strip()}"))

    def _leave_room(self):
        self._run_async(self.client.handle_line("/leave"))

    def _send_current_message(self):
        text = self.msg_entry.get().strip()
        if not text or not self.client:
            return
        if not self.active_target:
            messagebox.showinfo("Selectează destinatar", "Alege mai întâi un utilizator sau o cameră din stânga.")
            return

        self.msg_entry.delete(0, "end")
        if self.active_type == "group":
            self._run_async(self.client.send_group(text))
        else:
            self._run_async(self.client.send_private(self.active_target, text))

    # ==================== BUTOANE SECURITATE ====================

    def _action_fingerprint(self):
        if self.active_type == "private" and self.active_target:
            self._run_async(self.client.handle_line(f"/fingerprint {self.active_target}"))
        else:
            self._run_async(self.client.handle_line("/fingerprint"))

    def _action_rotate(self):
        if self.active_type == "private" and self.active_target:
            self._run_async(self.client.handle_line(f"/rotate {self.active_target}"))
        else:
            self._add_message(self.active_target, "sys", "Sistem", "Selectează o conversație privată pentru rotirea cheii.")

    def _action_session(self):
        if self.active_type == "private" and self.active_target:
            self._run_async(self.client.handle_line(f"/session {self.active_target}"))
        else:
            self._add_message(self.active_target, "sys", "Sistem", "Selectează o conversație privată pentru info sesiune.")

    def _action_trust(self):
        if self.active_type == "private" and self.active_target:
            self._run_async(self.client.handle_line(f"/trust {self.active_target}"))

    # ==================== PROCESARE EVENIMENTE BACKEND ====================

    def _handle_backend_event(self, raw_text: str):
        self.root.after(0, self._process_event_on_ui, raw_text)

    def _process_event_on_ui(self, raw: str):
        if raw.startswith("[sistem] online:"):
            users_str = raw.split(":", 1)[1].strip()
            self.online_users = [u.strip() for u in users_str.split(",") if u.strip()]
            self._rebuild_sidebar_lists()
            if self.active_type == "private" and self.active_target:
                state = "Online • FS" if self.active_target in self.online_users else "Offline • Mesaje în așteptare"
                self.header_title.config(text=f"💬  {self.active_target}  ({state})")
            return

        if raw.startswith("[sistem] all_users:"):
            users_str = raw.split(":", 1)[1].strip()
            self.all_users = [u.strip() for u in users_str.split(",") if u.strip()]
            if not self.active_target:
                peers = [u for u in self.all_users if u != self.client.name]
                if peers:
                    self._select_chat("private", peers[0])
            self._rebuild_sidebar_lists()
            return

        if raw.startswith("[sistem] ai intrat in "):
            room_name = raw.replace("[sistem] ai intrat in ", "").split(",")[0].strip()
            self.current_room = room_name
            self._select_chat("group", room_name)
            self._add_message(room_name, "sys", "Sistem", raw.replace("[sistem] ", ""))
            return

        if raw.startswith("[sistem] ai iesit din"):
            self.current_room = None
            self.active_target = None
            self.header_title.config(text="Selectează un utilizator sau o cameră")
            self._rebuild_sidebar_lists()
            self._redraw_messages()
            return

        if raw.startswith("[tu -> "):
            header, _, body = raw[7:].partition("] ")
            target = header.strip()
            self._add_message(target, "me", "Tu", body)
            return

        if raw.startswith("[") and not raw.startswith(("[sistem]", "[ATENTIE]", "[eroare]")):
            temp = raw
            tags = []
            while temp.startswith("[") and "]" in temp:
                t, _, rest = temp[1:].partition("]")
                tags.append(t)
                temp = rest
            body = temp.lstrip(" ")

            if len(tags) >= 1:
                sender = tags[-1]
                room_tag = next((t for t in tags[:-1] if t not in ("fs", "offline")), None)
                prefix = " (offline)" if "offline" in tags else ""
                if room_tag:
                    self._add_message(room_tag, "peer", f"{sender}{prefix}", body)
                else:
                    if not self.active_target:
                        self._select_chat("private", sender)
                    self._add_message(sender, "peer", f"{sender}{prefix}", body)
                return

        kind = "warn" if ("[ATENTIE]" in raw or "[eroare]" in raw or "respins" in raw) else "sys"
        self._add_message(self.active_target, kind, "Securitate", raw)

    # ==================== DESENARE BULE DE CHAT & PERSISTENTA ====================

    def _add_message(self, conv_key, sender_type, sender_label, text):
        key = conv_key or "__global__"
        self.conversations.setdefault(key, []).append((sender_type, sender_label, text))
        if self.client and key != "__global__" and sender_type in ("me", "peer"):
            save_history(self.client.name, self.client.private, self.conversations)
        if key == (self.active_target or "__global__"):
            self._render_bubble(sender_type, sender_label, text)

    def _redraw_messages(self):
        for w in self.messages_frame.winfo_children():
            w.destroy()
        key = self.active_target or "__global__"
        msgs = self.conversations.get(key, [])
        if not msgs:
            self._render_system_notice("Conversație criptată end-to-end. Scrie primul mesaj mai jos!")
            return
        for stype, slabel, txt in msgs:
            self._render_bubble(stype, slabel, txt)

    def _render_system_notice(self, text):
        if not hasattr(self, "messages_frame"):
            return
        lbl = tk.Label(
            self.messages_frame,
            text=text,
            font=("Segoe UI", 9),
            fg=TEXT_MUTED,
            bg=BUBBLE_SYS,
            padx=12,
            pady=6,
            wraplength=520,
        )
        lbl.pack(pady=6)

    def _render_bubble(self, sender_type, sender_label, text):
        if not hasattr(self, "messages_frame"):
            return
        row = tk.Frame(self.messages_frame, bg=BG_CHAT)
        row.pack(fill="x", pady=4)

        if sender_type in ("sys", "warn"):
            bg = "#4a1c20" if sender_type == "warn" else BUBBLE_SYS
            fg = "#ff8fa3" if sender_type == "warn" else TEXT_MUTED
            box = tk.Label(
                row,
                text=text,
                font=("Segoe UI", 9, "bold" if sender_type == "warn" else "normal"),
                fg=fg,
                bg=bg,
                padx=12,
                pady=6,
                wraplength=540,
                justify="left",
            )
            box.pack(anchor="center")
        elif sender_type == "me":
            bubble = tk.Frame(row, bg=BUBBLE_ME, padx=12, pady=8)
            bubble.pack(anchor="e")
            tk.Label(
                bubble,
                text=text,
                font=("Segoe UI", 10),
                fg="white",
                bg=BUBBLE_ME,
                wraplength=420,
                justify="left",
            ).pack(anchor="w")
        else:
            bubble = tk.Frame(row, bg=BUBBLE_PEER, padx=12, pady=8)
            bubble.pack(anchor="w")
            tk.Label(
                bubble, text=sender_label, font=("Segoe UI", 8, "bold"), fg="#89b4fa", bg=BUBBLE_PEER
            ).pack(anchor="w")
            tk.Label(
                bubble,
                text=text,
                font=("Segoe UI", 10),
                fg=TEXT_MAIN,
                bg=BUBBLE_PEER,
                wraplength=420,
                justify="left",
            ).pack(anchor="w")

        self.root.update_idletasks()
        self.canvas.yview_moveto(1.0)

    def on_close(self):
        if self.client:
            save_history(self.client.name, self.client.private, self.conversations)
            self.client.writer.close()
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.root.destroy()


def main():
    root = tk.Tk()
    app = ModernChatUI(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()


if __name__ == "__main__":
    main()