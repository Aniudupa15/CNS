"""AES-256-GCM file encrypt/decrypt using cryptography library.

Uses PBKDF2-HMAC-SHA256 to derive a key from a password (with random salt).
Stores header: salt(16) || nonce(12) || tag(16) || ciphertext
"""

import argparse
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend


def derive_key(password: bytes, salt: bytes, iterations=200000) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations, backend=default_backend())
    return kdf.derive(password)


def encrypt_file(infile, outfile, password):
    salt = os.urandom(16)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    with open(infile, 'rb') as f:
        plaintext = f.read()
    ct = aesgcm.encrypt(nonce, plaintext, None)
    # store: salt || nonce || ct
    with open(outfile, 'wb') as f:
        f.write(salt + nonce + ct)
    print('Encrypted ->', outfile)


def decrypt_file(infile, outfile, password):
    with open(infile, 'rb') as f:
        data = f.read()
    salt = data[:16]
    nonce = data[16:28]
    ct = data[28:]
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    try:
        pt = aesgcm.decrypt(nonce, ct, None)
    except Exception as e:
        print('Decryption failed (bad password or corrupted file):', e)
        return
    with open(outfile, 'wb') as f:
        f.write(pt)
    print('Decrypted ->', outfile)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--encrypt', help='File to encrypt')
    parser.add_argument('--decrypt', help='File to decrypt')
    parser.add_argument('--out', help='Output file path')
    parser.add_argument('--password', required=True, help='Password')
    args = parser.parse_args()
    if args.encrypt:
        out = args.out or (args.encrypt + '.enc')
        encrypt_file(args.encrypt, out, args.password.encode())
    elif args.decrypt:
        out = args.out or (args.decrypt + '.dec')
        decrypt_file(args.decrypt, out, args.password.encode())
    else:
        parser.print_help()

if __name__ == '__main__':
    main()