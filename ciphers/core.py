"""Classic cipher implementations and a frequency-analysis Caesar cracker.

Built around a small ``Cipher`` base class with ``encrypt``/``decrypt``, then
specialized through inheritance and polymorphism (Caesar, ROT13, Vigenere, XOR).
The Caesar breaker demonstrates the other half of cryptography — cryptanalysis —
by scoring all 26 shifts against English letter frequencies with a chi-square
statistic and returning the most English-looking decryption.

Educational only: these are historical ciphers, trivially breakable, and must
never be used to protect real secrets.
"""

from __future__ import annotations

from abc import ABC, abstractmethod


# Relative frequency of letters A-Z in typical English text (percentages).
_ENGLISH_FREQ = [
    8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03,
    2.41, 6.75, 7.51, 1.93, 0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15,
    1.97, 0.07,
]


class Cipher(ABC):
    """Abstract base class: every cipher can encrypt and decrypt text."""

    @abstractmethod
    def encrypt(self, text: str) -> str:
        ...

    @abstractmethod
    def decrypt(self, text: str) -> str:
        ...


def _shift_char(ch: str, shift: int) -> str:
    """Shift a single alphabetic character, preserving case; pass others through."""
    if ch.isupper():
        return chr((ord(ch) - 65 + shift) % 26 + 65)
    if ch.islower():
        return chr((ord(ch) - 97 + shift) % 26 + 97)
    return ch


class CaesarCipher(Cipher):
    """Shift each letter by a fixed amount."""

    def __init__(self, shift: int = 3):
        self.shift = shift % 26

    def encrypt(self, text: str) -> str:
        return "".join(_shift_char(c, self.shift) for c in text)

    def decrypt(self, text: str) -> str:
        return "".join(_shift_char(c, -self.shift) for c in text)


class Rot13Cipher(CaesarCipher):
    """Caesar with a fixed shift of 13 (its own inverse)."""

    def __init__(self):
        super().__init__(13)


class VigenereCipher(Cipher):
    """Polyalphabetic cipher: shift letters by a repeating keyword."""

    def __init__(self, key: str):
        if not key or not key.isalpha():
            raise ValueError("key must be a non-empty alphabetic string")
        self.key = key.lower()

    def _crypt(self, text: str, sign: int) -> str:
        out = []
        ki = 0
        for ch in text:
            if ch.isalpha():
                shift = (ord(self.key[ki % len(self.key)]) - 97) * sign
                out.append(_shift_char(ch, shift))
                ki += 1
            else:
                out.append(ch)
        return "".join(out)

    def encrypt(self, text: str) -> str:
        return self._crypt(text, 1)

    def decrypt(self, text: str) -> str:
        return self._crypt(text, -1)


class XorCipher(Cipher):
    """Repeating-key XOR; ciphertext is rendered as hex for printable output."""

    def __init__(self, key: str):
        if not key:
            raise ValueError("key must be non-empty")
        self.key = key.encode()

    def _xor(self, data: bytes) -> bytes:
        return bytes(b ^ self.key[i % len(self.key)] for i, b in enumerate(data))

    def encrypt(self, text: str) -> str:
        return self._xor(text.encode()).hex()

    def decrypt(self, text: str) -> str:
        return self._xor(bytes.fromhex(text)).decode("utf-8", errors="replace")


def _chi_square_english(text: str) -> float:
    """Chi-square distance of ``text``'s letter distribution from English."""
    counts = [0] * 26
    total = 0
    for ch in text.lower():
        if "a" <= ch <= "z":
            counts[ord(ch) - 97] += 1
            total += 1
    if total == 0:
        return float("inf")
    score = 0.0
    for i in range(26):
        expected = _ENGLISH_FREQ[i] / 100 * total
        if expected > 0:
            score += (counts[i] - expected) ** 2 / expected
    return score


def break_caesar(ciphertext: str) -> tuple[int, str]:
    """Recover the most likely Caesar shift and plaintext via frequency analysis.

    Returns ``(shift, plaintext)`` where ``shift`` is the key that was most
    likely used to encrypt (so ``CaesarCipher(shift).decrypt`` reproduces it).
    """
    best_shift, best_score, best_text = 0, float("inf"), ciphertext
    for shift in range(26):
        candidate = CaesarCipher(shift).decrypt(ciphertext)
        score = _chi_square_english(candidate)
        if score < best_score:
            best_shift, best_score, best_text = shift, score, candidate
    return best_shift, best_text
