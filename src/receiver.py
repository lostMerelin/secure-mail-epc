from __future__ import annotations

import imaplib
import email
from email.header import decode_header
from pathlib import Path
import getpass

from common_crypto import load_private_key, SecureContainer, decrypt_and_verify


def _decode_mime_words(s: str) -> str:
    parts = decode_header(s)
    out = []
    for text, enc in parts:
        if isinstance(text, bytes):
            out.append(text.decode(enc or "utf-8", errors="replace"))
        else:
            out.append(text)
    return "".join(out)


def download_latest_attachment_imap(
    imap_host: str,
    imap_port: int,
    email_user: str,
    email_pass: str,
    subject_contains: str = "Secure file",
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


def main():
    imap_host = input("IMAP host (например imap.gmail.com): ").strip()
    imap_port = int(input("IMAP port (обычно 993): ").strip())
    email_user = input("Ваш email (логин IMAP): ").strip()
    email_pass = getpass.getpass("Пароль (или app password) от почты: ").strip()

    recipient_priv_path = Path("keys/recipient_private.pem")
    if not recipient_priv_path.exists():
        raise SystemExit("Не найден keys/recipient_private.pem. Сначала: python src\\gen_keys.py")

    priv_password = getpass.getpass("Пароль приватного ключа (если нет — Enter): ").strip() or None
    recipient_private = load_private_key(recipient_priv_path, password=priv_password)

    filename, attachment = download_latest_attachment_imap(
        imap_host=imap_host,
        imap_port=imap_port,
        email_user=email_user,
        email_pass=email_pass,
        subject_contains="Secure file",
    )

    container = SecureContainer.from_json_bytes(attachment)
    plaintext, sig_ok, meta = decrypt_and_verify(container, recipient_private)

    out_dir = Path("out")
    out_dir.mkdir(exist_ok=True)
    out_name = meta.get("filename", "decrypted.bin")
    out_path = out_dir / out_name
    out_path.write_bytes(plaintext)

    print("\n✅ Вложение получено:", filename)
    print("✅ Файл расшифрован и сохранён:", out_path.resolve())
    print("🔎 Проверка ЭПЦ (подписи):", "ВЕРНА ✅" if sig_ok else "НЕВЕРНА ❌")


if __name__ == "__main__":
    main()
