import os, hashlib, base64, argparse
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet, InvalidToken

def make_key(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()

def encrypt_file(input_path, output_path, password):
    salt = os.urandom(16)
    key = make_key(password, salt)
    f = Fernet(key)
    with open(input_path, "rb") as fin:
        data = fin.read()
    with open(output_path, "wb") as fout:
        fout.write(salt + f.encrypt(data))
    print(f"Encrypted: {input_path} -> {output_path}")

def decrypt_file(input_path, output_path, password):
    with open(input_path, "rb") as fin:
        content = fin.read()
    salt, encrypted = content[:16], content[16:]
    key = make_key(password, salt)
    f = Fernet(key)
    try:
        data = f.decrypt(encrypted)
    except InvalidToken:
        print("ERROR: Wrong password! Cannot decrypt this file.")
        return False
    with open(output_path, "wb") as fout:
        fout.write(data)
    print(f"Decrypted: {input_path} -> {output_path}")
    return True

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="File Protection Utility")
    parser.add_argument("command", choices=["encrypt", "decrypt"])
    parser.add_argument("input")
    parser.add_argument("output")
    parser.add_argument("--password", required=True)
    args = parser.parse_args()
    if args.command == "encrypt":
        encrypt_file(args.input, args.output, args.password)
    else:
        decrypt_file(args.input, args.output, args.password)
