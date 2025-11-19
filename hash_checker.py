
#!/usr/bin/env python3
import argparse
import hashlib
from pathlib import Path


def hash_file(path, algo='sha256'):
    h = hashlib.new(algo)
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()


def create_checksums(path):
    p = Path(path)
    md5 = hash_file(p, 'md5')
    sha = hash_file(p, 'sha256')
    p_md5 = p.with_suffix(p.suffix + '.md5')
    p_sha = p.with_suffix(p.suffix + '.sha256')
    p_md5.write_text(md5)
    p_sha.write_text(sha)
    print('Created:', p_md5, p_sha)


def verify_checksum(checksum_file):
    p = Path(checksum_file)
    if not p.exists():
        print('Checksum file not found')
        return
    # infer original file name by removing .md5 or .sha256
    orig = None
    if p.suffix == '.md5' or p.suffix == '.sha256':
        # remove last suffix
        orig = Path(str(p)[: -len(p.suffix)])
    else:
        print('Checksum file must end with .md5 or .sha256')
        return
    if not orig.exists():
        print('Original file not found:', orig)
        return
    expected = p.read_text().strip()
    algo = 'md5' if p.suffix == '.md5' else 'sha256'
    actual = hash_file(orig, algo)
    if actual == expected:
        print('OK:', orig, algo, actual)
    else:
        print('MISMATCH:', orig)
        print(' expected:', expected)
        print(' actual:  ', actual)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--hash', help='Print hashes for file')
    parser.add_argument('--create', help='Create checksum files')
    parser.add_argument('--verify', help='Verify checksum file (.md5 or .sha256)')
    args = parser.parse_args()
    if args.hash:
        print('MD5:   ', hash_file(args.hash, 'md5'))
        print('SHA256:', hash_file(args.hash, 'sha256'))
    elif args.create:
        create_checksums(args.create)
    elif args.verify:
        verify_checksum(args.verify)
    else:
        parser.print_help()

if __name__ == '__main__':
    main()
