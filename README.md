# Cipher Toolkit

[![tests](https://github.com/ayondey47/cipher-toolkit/actions/workflows/tests.yml/badge.svg)](https://github.com/ayondey47/cipher-toolkit/actions/workflows/tests.yml)

A dependency-free toolkit of classic ciphers — **Caesar**, **ROT13**,
**Vigenère**, and repeating-key **XOR** — plus a frequency-analysis **Caesar
cracker** that breaks a shift cipher without the key.

It's built around a small `Cipher` base class with `encrypt`/`decrypt`, then
specialized through **inheritance and polymorphism** (e.g. `Rot13Cipher` is a
`CaesarCipher` with a fixed shift). The cracker shows the other side of the
coin — cryptanalysis — by scoring all 26 shifts against English letter
frequencies with a chi-square statistic.

> ⚠️ Educational only. These are historical ciphers, trivially breakable, and
> must never be used to protect real secrets.

## Install

Python 3.10+ standard library only.

```bash
git clone https://github.com/ayondey47/cipher-toolkit.git
cd cipher-toolkit
```

## Usage

```bash
python cli.py caesar encrypt "Hello, World!" --shift 3      # Khoor, Zruog!
python cli.py rot13 encrypt "Polymorphism"                  # Cbylzbecuvfz
python cli.py vigenere encrypt "ATTACKATDAWN" --key LEMON   # LXFOPVEFRNHR
python cli.py xor encrypt "secret" --key k                  # hex output
```

### Breaking a Caesar cipher (no key needed)

```
$ python cli.py crack "esp bftnv mczhy qzi ufxad zgpc esp wlkj ozr ..."
Most likely shift: 11
Recovered text:    the quick brown fox jumps over the lazy dog ...
```

Frequency analysis needs a reasonable amount of text — a few words may not carry
a strong enough letter distribution to pin down the shift.

## Library use (polymorphism)

```python
from ciphers import CaesarCipher, Rot13Cipher, VigenereCipher, XorCipher, break_caesar

# Every cipher shares the same interface.
for cipher in [CaesarCipher(4), Rot13Cipher(), VigenereCipher("key"), XorCipher("k")]:
    token = cipher.encrypt("Interface test")
    assert cipher.decrypt(token) == "Interface test"

shift, plaintext = break_caesar(ciphertext)
```

## Tests

```bash
python -m pytest
```

13 tests cover known vectors (Caesar `Khoor`, Vigenère `LEMON`→`LXFOPVEFRNHR`),
round-trips with punctuation, wrap-around, key validation, the XOR hex output,
the frequency-analysis cracker, and polymorphism across the base type.

## License

MIT — see [LICENSE](LICENSE).
