"""Tests for the cipher toolkit."""

import pytest

from ciphers import (
    CaesarCipher,
    Rot13Cipher,
    VigenereCipher,
    XorCipher,
    break_caesar,
)


def test_caesar_known_vector():
    # Classic: "Hello, World!" shifted by 3 -> "Khoor, Zruog!"
    assert CaesarCipher(3).encrypt("Hello, World!") == "Khoor, Zruog!"


def test_caesar_roundtrip():
    c = CaesarCipher(7)
    assert c.decrypt(c.encrypt("Attack at dawn")) == "Attack at dawn"


def test_caesar_preserves_non_letters():
    assert CaesarCipher(5).encrypt("a1!b") == "f1!g"


def test_caesar_wraps_around():
    assert CaesarCipher(1).encrypt("z") == "a"
    assert CaesarCipher(1).encrypt("Z") == "A"


def test_rot13_is_its_own_inverse():
    r = Rot13Cipher()
    assert r.encrypt(r.encrypt("Polymorphism")) == "Polymorphism"
    assert r.encrypt("Hello") == "Uryyb"


def test_vigenere_known_vector():
    # "ATTACKATDAWN" with key "LEMON" -> "LXFOPVEFRNHR"
    assert VigenereCipher("LEMON").encrypt("ATTACKATDAWN") == "LXFOPVEFRNHR"


def test_vigenere_roundtrip_with_punctuation():
    v = VigenereCipher("secret")
    msg = "Meet me at 5, by the door!"
    assert v.decrypt(v.encrypt(msg)) == msg


def test_vigenere_rejects_bad_key():
    with pytest.raises(ValueError):
        VigenereCipher("123")
    with pytest.raises(ValueError):
        VigenereCipher("")


def test_xor_roundtrip():
    x = XorCipher("k3y")
    assert x.decrypt(x.encrypt("secret message")) == "secret message"


def test_xor_output_is_hex():
    out = XorCipher("a").encrypt("hi")
    assert all(c in "0123456789abcdef" for c in out)


def test_xor_rejects_empty_key():
    with pytest.raises(ValueError):
        XorCipher("")


def test_break_caesar_recovers_plaintext():
    plaintext = ("the quick brown fox jumps over the lazy dog and then "
                 "returns home before the sun sets over the hills")
    cipher = CaesarCipher(11)
    shift, recovered = break_caesar(cipher.encrypt(plaintext))
    assert shift == 11
    assert recovered == plaintext


def test_polymorphism_over_base_type():
    # All ciphers share the Cipher interface (polymorphism).
    ciphers = [CaesarCipher(4), Rot13Cipher(), VigenereCipher("key"), XorCipher("k")]
    for c in ciphers:
        assert c.decrypt(c.encrypt("Interface test")) == "Interface test"
