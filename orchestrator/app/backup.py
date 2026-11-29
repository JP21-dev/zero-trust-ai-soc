"""Encrypted Hub backups (used by tools/backup-hub.ps1; runs in a throwaway container).

  python -m app.backup create  --src DIR --out FILE.socbak --passfile FILE
  python -m app.backup restore --file FILE.socbak --out DIR --passfile FILE
  python -m app.backup verify  --file FILE.socbak --passfile FILE

A backup is a zip of DIR encrypted with AES-256-GCM. The key comes from your
passphrase through scrypt, so the file is useless without the passphrase: keep it
in your password manager, not only on the Hub.

File format: b"SOCBAK1\\n" | 16-byte salt | 12-byte nonce | ciphertext+tag.
"""
from __future__ import annotations

import argparse
import io
import os
import sys
import zipfile
from pathlib import Path, PurePosixPath

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"SOCBAK1\n"
MAX_BYTES = 512 * 2**20


def _key(passphrase: bytes, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase)


def _passphrase(path: str) -> bytes:
    p = Path(path).read_text(encoding="utf-8-sig").strip().encode()
    if len(p) < 16:
        raise SystemExit("the backup passphrase must be at least 16 characters")
    return p


def encrypt(data: bytes, passphrase: bytes) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(_key(passphrase, salt)).encrypt(nonce, data, MAGIC)


def decrypt(blob: bytes, passphrase: bytes) -> bytes:
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 28 + 16:
        raise ValueError("not a SOC backup file")
    salt, nonce = blob[8:24], blob[24:36]
    try:
        return AESGCM(_key(passphrase, salt)).decrypt(nonce, blob[36:], MAGIC)
    except Exception:
        raise ValueError("wrong passphrase, or the file was changed or damaged") from None


def zip_dir(src: Path) -> bytes:
    buf = io.BytesIO()
    total = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(src.rglob("*")):
            if f.is_file() and not f.is_symlink():
                total += f.stat().st_size
                if total > MAX_BYTES:
                    raise SystemExit("backup source is larger than 512 MiB; refusing")
                z.write(f, f.relative_to(src).as_posix())
    return buf.getvalue()


def unzip_to(data: bytes, out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    n = 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            p = PurePosixPath(info.filename)
            if p.is_absolute() or ".." in p.parts or info.is_dir():
                continue   # never write outside the restore folder
            target = out.joinpath(*p.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(info))
            n += 1
    return n


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="python -m app.backup")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--src", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--passfile", required=True)
    r = sub.add_parser("restore")
    r.add_argument("--file", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--passfile", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--file", required=True)
    v.add_argument("--passfile", required=True)
    a = ap.parse_args(argv)
    pw = _passphrase(a.passfile)
    if a.cmd == "create":
        blob = encrypt(zip_dir(Path(a.src)), pw)
        tmp = Path(a.out + ".tmp")
        tmp.write_bytes(blob)
        os.replace(tmp, a.out)
        decrypt(Path(a.out).read_bytes(), pw)   # prove it can be read back
        print(f"backup written and verified: {Path(a.out).name} ({len(blob) // 1024} KiB)")
    else:
        try:
            data = decrypt(Path(a.file).read_bytes(), pw)
        except ValueError as exc:
            sys.exit(str(exc))
        if a.cmd == "verify":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                print(f"backup OK: {len(z.infolist())} files")
        else:
            print(f"restored {unzip_to(data, Path(a.out))} files to {a.out}")


if __name__ == "__main__":
    main()
