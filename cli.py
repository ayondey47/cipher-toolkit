"""Command-line interface for the cipher toolkit.

Usage:
    python cli.py caesar encrypt "Hello" --shift 3
    python cli.py vigenere decrypt "Rijvs" --key key
    python cli.py xor encrypt "secret" --key k
    python cli.py crack "Khoor Zruog"          # frequency-analysis Caesar break
"""

from __future__ import annotations

import argparse

from ciphers import (
    CaesarCipher,
    Rot13Cipher,
    VigenereCipher,
    XorCipher,
    break_caesar,
)


def _make_cipher(name: str, args) -> object:
    if name == "caesar":
        return CaesarCipher(args.shift)
    if name == "rot13":
        return Rot13Cipher()
    if name == "vigenere":
        return VigenereCipher(args.key)
    if name == "xor":
        return XorCipher(args.key)
    raise SystemExit(f"unknown cipher '{name}'")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Classic cipher toolkit.")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("caesar", "rot13", "vigenere", "xor"):
        p = sub.add_parser(name, help=f"{name} cipher")
        p.add_argument("action", choices=["encrypt", "decrypt"])
        p.add_argument("text")
        p.add_argument("--shift", type=int, default=3, help="Caesar shift")
        p.add_argument("--key", default="key", help="Vigenere/XOR key")

    p_crack = sub.add_parser("crack", help="Break a Caesar cipher via frequency analysis")
    p_crack.add_argument("text")

    args = parser.parse_args(argv)

    if args.command == "crack":
        shift, plaintext = break_caesar(args.text)
        print(f"Most likely shift: {shift}")
        print(f"Recovered text:    {plaintext}")
        return 0

    cipher = _make_cipher(args.command, args)
    result = cipher.encrypt(args.text) if args.action == "encrypt" else cipher.decrypt(args.text)
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
