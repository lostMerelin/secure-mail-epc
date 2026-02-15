from __future__ import annotations

import smtplib
from email.message import EmailMessage
from pathlib import Path
import getpass

from common_crypto import (
    load_private_key,
    load_public_key,
    encrypt_and_sign,
)


def send_email_smtp(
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


def main():
    file_path = Path(input("Путь к файлу для отправки: ").strip().strip('"'))
    if not file_path.exists():
        raise SystemExit("Файл не найден.")

    to_email = input("Email получателя: ").strip()
    smtp_host = input("SMTP host (например smtp.gmail.com): ").strip()
    smtp_port = int(input("SMTP port (обычно 465): ").strip())
    email_user = input("Ваш email (логин SMTP): ").strip()
    email_pass = getpass.getpass("Пароль (или app password) от почты: ").strip()

    sender_priv_path = Path("keys/sender_private.pem")
    sender_pub_path = Path("keys/sender_public.pem")
    recipient_pub_path = Path("keys/recipient_public.pem")

    if not (sender_priv_path.exists() and sender_pub_path.exists() and recipient_pub_path.exists()):
        raise SystemExit("Не найдены ключи. Сначала: python src\\gen_keys.py")

    priv_password = getpass.getpass("Пароль приватного ключа (если нет — Enter): ").strip() or None
    sender_private = load_private_key(sender_priv_path, password=priv_password)
    sender_public = load_public_key(sender_pub_path)
    recipient_public = load_public_key(recipient_pub_path)

    plaintext = file_path.read_bytes()
    container = encrypt_and_sign(
        plaintext=plaintext,
        filename=file_path.name,
        sender_private_key=sender_private,
        sender_public_key=sender_public,
        recipient_public_key=recipient_public,
    )

    attachment_bytes = container.to_json_bytes()
    attachment_name = f"{file_path.stem}.secure.json"

    send_email_smtp(
        smtp_host=smtp_host,
        smtp_port=smtp_port,
        email_user=email_user,
        email_pass=email_pass,
        to_email=to_email,
        subject="Secure file (encrypted + signed)",
        body="Вложение содержит зашифрованный файл и ЭПЦ (учебный проект).",
        attachment_name=attachment_name,
        attachment_bytes=attachment_bytes,
    )

    print("\n✅ Отправлено! Вложение:", attachment_name)


if __name__ == "__main__":
    main()
