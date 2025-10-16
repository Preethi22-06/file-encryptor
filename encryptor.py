import os
import getpass
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
import base64

SALT_SIZE = 16
ITERATIONS = 390000

def derive_key(password: str, salt: bytes) -> bytes:
    password_bytes = password.encode('utf-8')
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
        backend=default_backend()
    )
    key = kdf.derive(password_bytes)
    return base64.urlsafe_b64encode(key)

def encrypt_file(input_path, output_path, password):
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    f = Fernet(key)

    with open(input_path, 'rb') as fin:
        data = fin.read()

    token = f.encrypt(data)
    with open(output_path, 'wb') as fout:
        fout.write(salt + token)

    print(f"\n✅ File Encrypted Successfully: {output_path}")

def decrypt_file(input_path, output_path, password):
    with open(input_path, 'rb') as fin:
        header = fin.read()

    salt = header[:SALT_SIZE]
    token = header[SALT_SIZE:]
    key = derive_key(password, salt)
    f = Fernet(key)

    try:
        data = f.decrypt(token)
    except Exception:
        print("\n❌ Wrong password or corrupted file.")
        return

    with open(output_path, 'wb') as fout:
        fout.write(data)

    print(f"\n✅ File Decrypted Successfully: {output_path}")

def main():
    print("\n---- FILE ENCRYPTION TOOL ----")
    choice = input("1. Encrypt a file\n2. Decrypt a file\nChoose (1/2): ")

    if choice == '1':
        file_path = input("Enter path of file to encrypt: ")
        password = getpass.getpass("Enter password: ")
        out_path = file_path + ".encrypted"
        encrypt_file(file_path, out_path, password)

    elif choice == '2':
        file_path = input("Enter path of file to decrypt: ")
        password = getpass.getpass("Enter password: ")
        out_path = file_path.replace(".encrypted", ".decrypted")
        decrypt_file(file_path, out_path, password)

    else:
        print("Invalid choice!")

if __name__ == "__main__":
    main()