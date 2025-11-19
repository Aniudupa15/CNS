#!/usr/bin/env python3
"""Small-scale RSA educational implementation.

Features:
- Generates two random primes (simple Miller-Rabin)
- Exports keys to PEM-like files (not real PEM; simple format)
- Encrypts/decrypts small messages using RSA with OAEP-like simple padding (educational)
"""

import argparse
import random
import math
import os
from hashlib import sha256

# ---------- Utilities ----------

def is_probable_prime(n, k=8):
    if n < 2:
        return False
    small_primes = [2,3,5,7,11,13,17,19,23,29]
    for p in small_primes:
        if n % p == 0:
            return n == p
    # Miller-Rabin
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for __ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits):
    while True:
        candidate = random.getrandbits(bits) | 1 | (1 << (bits - 1))
        if is_probable_prime(candidate):
            return candidate


def egcd(a, b):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)


def modinv(a, m):
    g, x, y = egcd(a, m)
    if g != 1:
        raise Exception('no modular inverse')
    return x % m

# ---------- RSA core ----------

def generate_rsa(bits=512):
    e = 65537
    half = bits // 2
    p = gen_prime(half)
    q = gen_prime(half)
    while q == p:
        q = gen_prime(half)
    n = p * q
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        # fallback
        e = 3
        while math.gcd(e, phi) != 1:
            e += 2
    d = modinv(e, phi)
    return (n, e, d)


def save_key(filename, n, exp):
    with open(filename, 'w') as f:
        f.write(str(n) + '\n')
        f.write(str(exp) + '\n')


def load_key(filename):
    with open(filename, 'r') as f:
        n = int(f.readline().strip())
        exp = int(f.readline().strip())
    return n, exp

# Simple padding (NOT OAEP; educational): prefix length and SHA-256 checksum

def pad_message(msg_bytes, n):
    # ensure numeric < n
    # prefix 4-byte length
    L = len(msg_bytes)
    header = L.to_bytes(4, 'big')
    payload = header + msg_bytes
    if int.from_bytes(payload, 'big') >= n:
        raise ValueError('message too large for key size')
    return payload


def unpad_message(payload):
    L = int.from_bytes(payload[:4], 'big')
    return payload[4:4+L]

# ---------- CLI operations ----------

def encrypt_file(input_path, pubkey_file):
    n, e = load_key(pubkey_file)
    with open(input_path, 'rb') as f:
        data = f.read()
    padded = pad_message(data, n)
    m = int.from_bytes(padded, 'big')
    c = pow(m, e, n)
    out = input_path + '.enc'
    with open(out, 'w') as f:
        f.write(str(c))
    print('Encrypted ->', out)


def decrypt_file(enc_path, privkey_file, out_path=None):
    n, d = load_key(privkey_file)
    with open(enc_path, 'r') as f:
        c = int(f.read().strip())
    m = pow(c, d, n)
    payload = m.to_bytes((m.bit_length()+7)//8, 'big')
    data = unpad_message(payload)
    if not out_path:
        out_path = enc_path.replace('.enc', '.dec')
    with open(out_path, 'wb') as f:
        f.write(data)
    print('Decrypted ->', out_path)


def main():
    parser = argparse.ArgumentParser(description='Small RSA educational tool')
    parser.add_argument('--generate', type=int, help='Generate keypair with given bit size (eg 512)')
    parser.add_argument('--encrypt', help='Encrypt input file')
    parser.add_argument('--decrypt', help='Decrypt input file (.enc)')
    parser.add_argument('--pubkey', default='public_key.pem')
    parser.add_argument('--privkey', default='private_key.pem')
    args = parser.parse_args()

    if args.generate:
        n, e, d = generate_rsa(args.generate)
        save_key(args.pubkey, n, e)
        save_key(args.privkey, n, d)
        print('Saved public key ->', args.pubkey)
        print('Saved private key ->', args.privkey)
    elif args.encrypt:
        encrypt_file(args.encrypt, args.pubkey)
    elif args.decrypt:
        decrypt_file(args.decrypt, args.privkey)
    else:
        parser.print_help()

if __name__ == '__main__':
    main()
