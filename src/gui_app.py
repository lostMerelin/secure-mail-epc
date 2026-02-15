from __future__ import annotations

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
import threading
import getpass

# email
import smtplib
import imaplib
import email
from email.message import EmailMessage
from email.header import decode_header

BASE_DIR = Path(__file__).resolve().parent      
PROJECT_DIR = BASE_DIR.parent 

from common_crypto import (
    load_private_key,
    load_public_key,
    encrypt_and_sign,
    SecureContainer,
    decrypt_and_verify,
)

# ---------------- Email helpers ----------------
def send_email_smtp_ssl(
    smtp_host: str,
    smtp_port: int,
    email_user: str,
    email_pass: str,
    to_email: str,
    subject: str,
    body: str,
    attachment_name: str,
    attachment_bytes: bytes,
) -> None:
    msg = EmailMessage()
    msg["From"] = email_user
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)

    msg.add_attachment(
        attachment_bytes,
        maintype="application",
        subtype="json",
        filename=attachment_name,
    )

    with smtplib.SMTP_SSL(smtp_host, smtp_port) as server:
        server.login(email_user, email_pass)
        server.send_message(msg)


def _decode_mime_words(s: str) -> str:
    parts = decode_header(s)
    out = []
    for text, enc in parts:
        if isinstance(text, bytes):
            out.append(text.decode(enc or "utf-8", errors="replace"))
        else:
            out.append(text)
    return "".join(out)


def download_latest_attachment_imap_ssl(
    imap_host: str,
    imap_port: int,
    email_user: str,
    email_pass: str,
    subject_contains: str,
) -> tuple[str, bytes]:
    with imaplib.IMAP4_SSL(imap_host, imap_port) as M:
        M.login(email_user, email_pass)
        M.select("INBOX")

        status, data = M.search(None, f'(SUBJECT "{subject_contains}")')
        if status != "OK":
            raise RuntimeError("IMAP search failed")

        ids = data[0].split()
        if not ids:
            raise RuntimeError("Письмо с нужной темой не найдено.")

        latest_id = ids[-1]
        status, msg_data = M.fetch(latest_id, "(RFC822)")
        if status != "OK":
            raise RuntimeError("IMAP fetch failed")

        raw = msg_data[0][1]
        msg = email.message_from_bytes(raw)

        for part in msg.walk():
            disp = (part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                filename = part.get_filename() or "attachment.json"
                filename = _decode_mime_words(filename)
                payload = part.get_payload(decode=True)
                if payload is None:
                    continue
                return filename, payload

        raise RuntimeError("Вложение не найдено.")


# ---------------- GUI ----------------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Secure Mail (Encrypt + Signature) — Tkinter")
        self.geometry("860x620")

        self.file_path: Path | None = None

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=10, pady=10)

        self.tab_send = ttk.Frame(nb)
        self.tab_recv = ttk.Frame(nb)
        nb.add(self.tab_send, text="Отправитель")
        nb.add(self.tab_recv, text="Получатель")

        self._build_send_tab()
        self._build_recv_tab()
        self._build_log()

    def log(self, text: str):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", text + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _build_log(self):
        frm = ttk.LabelFrame(self, text="Лог")
        frm.pack(fill="both", expand=False, padx=10, pady=(0, 10))

        self.log_box = tk.Text(frm, height=10, wrap="word", state="disabled")
        self.log_box.pack(fill="both", expand=True, padx=8, pady=8)

    # --------- Send tab ----------
    def _build_send_tab(self):
        f = self.tab_send

        # File select
        file_frame = ttk.LabelFrame(f, text="Файл")
        file_frame.pack(fill="x", padx=10, pady=10)

        self.file_var = tk.StringVar(value="(не выбран)")
        ttk.Label(file_frame, textvariable=self.file_var).pack(side="left", padx=8, pady=8)
        ttk.Button(file_frame, text="Выбрать файл...", command=self.choose_file).pack(side="right", padx=8, pady=8)

        # SMTP settings
        smtp = ttk.LabelFrame(f, text="SMTP (отправка)")
        smtp.pack(fill="x", padx=10, pady=10)

        self.smtp_host = tk.StringVar(value="smtp.mail.ru")
        self.smtp_port = tk.IntVar(value=465)
        self.smtp_user = tk.StringVar()
        self.smtp_pass = tk.StringVar()
        self.smtp_to = tk.StringVar()

        self._grid_row(smtp, 0, "SMTP host", self.smtp_host)
        self._grid_row(smtp, 1, "SMTP port", self.smtp_port)
        self._grid_row(smtp, 2, "Email (логин)", self.smtp_user)
        self._grid_row(smtp, 3, "Пароль / App password", self.smtp_pass, show="*")
        self._grid_row(smtp, 4, "Email получателя", self.smtp_to)

        # Keys info
        keys = ttk.LabelFrame(f, text="Ключи (из папки keys)")
        keys.pack(fill="x", padx=10, pady=10)

        ttk.Label(keys, text="sender_private.pem + sender_public.pem + recipient_public.pem").pack(anchor="w", padx=8, pady=6)

        ttk.Button(f, text="Отправить (подписать+зашифровать+email)", command=self.run_send).pack(padx=10, pady=10, fill="x")

        presets = ttk.LabelFrame(f, text="Быстрые пресеты")
        presets.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Button(presets, text="Mail.ru", command=self.preset_mailru_send).pack(side="left", padx=8, pady=8)
        ttk.Button(presets, text="Gmail", command=self.preset_gmail_send).pack(side="left", padx=8, pady=8)

    def _grid_row(self, parent, row: int, label: str, var, show: str | None = None):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=8, pady=6)
        ent = ttk.Entry(parent, textvariable=var, show=show) if show else ttk.Entry(parent, textvariable=var)
        ent.grid(row=row, column=1, sticky="ew", padx=8, pady=6)
        parent.columnconfigure(1, weight=1)

    def choose_file(self):
        path = filedialog.askopenfilename()
        if path:
            self.file_path = Path(path)
            self.file_var.set(str(self.file_path))

    def preset_mailru_send(self):
        self.smtp_host.set("smtp.mail.ru")
        self.smtp_port.set(465)
        self.log("Выбран пресет Mail.ru (SMTP smtp.mail.ru:465 SSL)")

    def preset_gmail_send(self):
        self.smtp_host.set("smtp.gmail.com")
        self.smtp_port.set(465)
        self.log("Выбран пресет Gmail (SMTP smtp.gmail.com:465 SSL). Для Gmail обычно нужен App Password.")

    def run_send(self):
        threading.Thread(target=self._send_worker, daemon=True).start()

    def _send_worker(self):
        try:
            self.log(f"PROJECT_DIR = {PROJECT_DIR}")
            self.log(f"Ищу ключи в: {PROJECT_DIR / 'keys'}")
            
            if not self.file_path or not self.file_path.exists():
                messagebox.showerror("Ошибка", "Сначала выбери файл.")
                return

            # Load keys (relative to project root; GUI is meant to run with cwd=src, so keys are ../keys)
            sender_priv = PROJECT_DIR / "keys" / "sender_private.pem"
            sender_pub  = PROJECT_DIR / "keys" / "sender_public.pem"
            recip_pub   = PROJECT_DIR / "keys" / "recipient_public.pem"
            if not (sender_priv.exists() and sender_pub.exists() and recip_pub.exists()):
                messagebox.showerror("Ошибка", "Не найдены ключи. Сгенерируй их (gen_keys.py).")
                return

            # If private key is password-protected: ask via simple dialog
            priv_password = self._ask_optional_password("Пароль приватного ключа отправителя (если нет — пусто):")

            sender_private = load_private_key(sender_priv, password=priv_password or None)
            sender_public = load_public_key(sender_pub)
            recipient_public = load_public_key(recip_pub)

            plaintext = self.file_path.read_bytes()
            self.log("Подписываю и шифрую файл...")

            container = encrypt_and_sign(
                plaintext=plaintext,
                filename=self.file_path.name,
                sender_private_key=sender_private,
                sender_public_key=sender_public,
                recipient_public_key=recipient_public,
            )

            attachment_bytes = container.to_json_bytes()
            attachment_name = f"{self.file_path.stem}.secure.json"

            self.log("Отправляю email...")
            send_email_smtp_ssl(
                smtp_host=self.smtp_host.get().strip(),
                smtp_port=int(self.smtp_port.get()),
                email_user=self.smtp_user.get().strip(),
                email_pass=self.smtp_pass.get(),
                to_email=self.smtp_to.get().strip(),
                subject="Secure file (encrypted + signed)",
                body="Вложение содержит зашифрованный файл и ЭПЦ (учебный проект).",
                attachment_name=attachment_name,
                attachment_bytes=attachment_bytes,
            )

            self.log(f"✅ Отправлено! Вложение: {attachment_name}")
            messagebox.showinfo("Готово", "Отправлено успешно.")
        except Exception as e:
            self.log(f"❌ Ошибка: {e}")
            messagebox.showerror("Ошибка", str(e))

    # --------- Receive tab ----------
    def _build_recv_tab(self):
        f = self.tab_recv

        imap = ttk.LabelFrame(f, text="IMAP (получение)")
        imap.pack(fill="x", padx=10, pady=10)

        self.imap_host = tk.StringVar(value="imap.mail.ru")
        self.imap_port = tk.IntVar(value=993)
        self.imap_user = tk.StringVar()
        self.imap_pass = tk.StringVar()
        self.subject_contains = tk.StringVar(value="Secure file")

        self._grid_row(imap, 0, "IMAP host", self.imap_host)
        self._grid_row(imap, 1, "IMAP port", self.imap_port)
        self._grid_row(imap, 2, "Email (логин)", self.imap_user)
        self._grid_row(imap, 3, "Пароль / App password", self.imap_pass, show="*")
        self._grid_row(imap, 4, "Тема содержит", self.subject_contains)

        keys = ttk.LabelFrame(f, text="Ключи (из папки keys)")
        keys.pack(fill="x", padx=10, pady=10)
        ttk.Label(keys, text="recipient_private.pem (и пароль, если есть)").pack(anchor="w", padx=8, pady=6)

        ttk.Button(f, text="Получить, расшифровать, проверить подпись", command=self.run_recv).pack(padx=10, pady=10, fill="x")

        presets = ttk.LabelFrame(f, text="Быстрые пресеты")
        presets.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Button(presets, text="Mail.ru", command=self.preset_mailru_recv).pack(side="left", padx=8, pady=8)
        ttk.Button(presets, text="Gmail", command=self.preset_gmail_recv).pack(side="left", padx=8, pady=8)

    def preset_mailru_recv(self):
        self.imap_host.set("imap.mail.ru")
        self.imap_port.set(993)
        self.log("Выбран пресет Mail.ru (IMAP imap.mail.ru:993 SSL)")

    def preset_gmail_recv(self):
        self.imap_host.set("imap.gmail.com")
        self.imap_port.set(993)
        self.log("Выбран пресет Gmail (IMAP imap.gmail.com:993 SSL). Для Gmail обычно нужен App Password.")

    def run_recv(self):
        threading.Thread(target=self._recv_worker, daemon=True).start()

    def _recv_worker(self):
        try:
            recipient_priv = PROJECT_DIR / "keys" / "recipient_private.pem"
            if not recipient_priv.exists():
                messagebox.showerror("Ошибка", "Не найден recipient_private.pem. Сгенерируй ключи (gen_keys.py).")
                return

            priv_password = self._ask_optional_password("Пароль приватного ключа получателя (если нет — пусто):")
            recipient_private = load_private_key(recipient_priv, password=priv_password or None)

            self.log("Подключаюсь к IMAP и ищу письмо...")
            filename, attachment = download_latest_attachment_imap_ssl(
                imap_host=self.imap_host.get().strip(),
                imap_port=int(self.imap_port.get()),
                email_user=self.imap_user.get().strip(),
                email_pass=self.imap_pass.get(),
                subject_contains=self.subject_contains.get().strip(),
            )

            container = SecureContainer.from_json_bytes(attachment)
            self.log("Расшифровываю и проверяю подпись...")
            plaintext, sig_ok, meta = decrypt_and_verify(container, recipient_private)

            out_dir = PROJECT_DIR / "out"
            out_dir.mkdir(exist_ok=True)
            out_name = meta.get("filename", "decrypted.bin")
            out_path = out_dir / out_name
            out_path.write_bytes(plaintext)

            self.log(f"✅ Получено вложение: {filename}")
            self.log(f"✅ Файл сохранён: {out_path.resolve()}")
            self.log(f"🔎 Подпись: {'ВЕРНА ✅' if sig_ok else 'НЕВЕРНА ❌'}")

            messagebox.showinfo("Готово", f"Файл сохранён: {out_name}\nПодпись: {'верна' if sig_ok else 'НЕверна'}")
        except Exception as e:
            self.log(f"❌ Ошибка: {e}")
            messagebox.showerror("Ошибка", str(e))

    def _ask_optional_password(self, prompt: str) -> str:
        # простое диалоговое окно
        dlg = tk.Toplevel(self)
        dlg.title("Пароль ключа")
        dlg.geometry("520x140")
        dlg.transient(self)
        dlg.grab_set()

        var = tk.StringVar()

        ttk.Label(dlg, text=prompt).pack(anchor="w", padx=12, pady=10)
        ent = ttk.Entry(dlg, textvariable=var, show="*")
        ent.pack(fill="x", padx=12)
        ent.focus_set()

        res = {"value": ""}

        def ok():
            res["value"] = var.get()
            dlg.destroy()

        ttk.Button(dlg, text="OK", command=ok).pack(pady=12)

        self.wait_window(dlg)
        return res["value"]


if __name__ == "__main__":
    app = App()
    app.mainloop()
