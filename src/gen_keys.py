from pathlib import Path
import getpass

from common_crypto import generate_rsa_keypair, save_private_key, save_public_key


def main():
    base = Path("keys")
    base.mkdir(exist_ok=True)

    print("Генерация ключей отправителя (sender) и получателя (recipient).")
    use_pass = input("Зашифровать приватные ключи паролем? (y/n): ").strip().lower() == "y"
    password = None
    if use_pass:
        password = getpass.getpass("Введите пароль для приватных ключей: ").strip()

    s_priv, s_pub = generate_rsa_keypair(2048)
    save_private_key(base / "sender_private.pem", s_priv, password=password)
    save_public_key(base / "sender_public.pem", s_pub)

    r_priv, r_pub = generate_rsa_keypair(2048)
    save_private_key(base / "recipient_private.pem", r_priv, password=password)
    save_public_key(base / "recipient_public.pem", r_pub)

    print("\n✅ Готово! Ключи в папке:", base.resolve())


if __name__ == "__main__":
    main()
