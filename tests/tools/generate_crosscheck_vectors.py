"""Writes tests/vectors/python-crosscheck/*.json: inputs with the results of other implementations.

Needs Python 3.12 or later with the packages cryptography (46 or later) and bcrypt. The inputs come from a
fixed seed, so a second run writes the same files. See tests/vectors/python-crosscheck/SOURCE.md.
"""

import base64
import hashlib
import json
import pathlib
import random

import bcrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2d, Argon2i, Argon2id

SEED = 20261203
TARGET = pathlib.Path(__file__).resolve().parent.parent / "vectors" / "python-crosscheck"
PASSWORDS = ["", "a", "password", "correct horse battery staple", "pässwörd", "密码\U0001F511",
             "x" * 71, "y" * 72, "0123456789" * 13]


def write(name, cases):
    TARGET.mkdir(parents=True, exist_ok=True)
    with open(TARGET / name, "w", newline="\n") as file:
        json.dump(cases, file, indent=1)
        file.write("\n")
    print(name, len(cases))


def aes_gcm_cases(rng):
    sizes = [0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 127, 128, 129, 191, 192, 193, 255, 256, 257, 1000, 4096,
             70001]
    cases = []
    for key_size in (16, 24, 32):
        for size in sizes:
            for aad_size in (0, 1, 16, 20, 33):
                key = rng.randbytes(key_size)
                nonce = rng.randbytes(12)
                plaintext = rng.randbytes(size)
                aad = rng.randbytes(aad_size)
                sealed = AESGCM(key).encrypt(nonce, plaintext, aad or None)
                case = {"key": key.hex(), "nonce": nonce.hex(), "aad": aad.hex()}
                if size > 5000:
                    case["plaintextSeed"] = rng.randrange(256)
                    plaintext = bytes((case["plaintextSeed"] + 7 * i) % 256 for i in range(size))
                    sealed = AESGCM(key).encrypt(nonce, plaintext, aad or None)
                    case["plaintextSize"] = size
                    case["sealedSha256"] = hashlib.sha256(sealed).hexdigest()
                else:
                    case["plaintext"] = plaintext.hex()
                    case["sealed"] = sealed.hex()
                cases.append(case)
    return cases


def argon2_cases(rng):
    variants = {"argon2d": Argon2d, "argon2i": Argon2i, "argon2id": Argon2id}
    shapes = [(8, 1, 1), (8, 2, 1), (16, 1, 2), (32, 3, 4), (37, 2, 1), (64, 1, 3), (71, 3, 3), (256, 2, 2),
              (1024, 1, 1), (2048, 2, 4), (19456, 2, 1)]
    cases = []
    for name, variant in variants.items():
        for memory, passes, lanes in shapes:
            for length in (4, 16, 32, 64, 65, 100, 200):
                if memory >= 1024 and length not in (32, 65):
                    continue
                password = rng.randbytes(rng.choice([0, 1, 8, 31, 32, 100]))
                salt = rng.randbytes(rng.choice([8, 16, 33]))
                secret = rng.randbytes(rng.choice([0, 0, 8, 32]))
                ad = rng.randbytes(rng.choice([0, 0, 12]))
                kdf = variant(salt=salt, length=length, iterations=passes, lanes=lanes, memory_cost=memory,
                              ad=ad or None, secret=secret or None)
                cases.append({"variant": name, "memoryKiB": memory, "passes": passes, "parallelism": lanes,
                              "password": password.hex(), "salt": salt.hex(), "secret": secret.hex(),
                              "associatedData": ad.hex(), "output": kdf.derive(password).hex()})
    return cases


def argon2_string_cases(rng):
    cases = []
    for password in PASSWORDS:
        for memory, passes, lanes in ((8, 1, 1), (64, 2, 2), (19456, 2, 1)):
            kdf = Argon2id(salt=rng.randbytes(16), length=32, iterations=passes, lanes=lanes, memory_cost=memory)
            cases.append({"password": password, "hash": kdf.derive_phc_encoded(password.encode("utf-8"))})
    return cases


def bcrypt_salt(rng, cost, prefix):
    standard = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    alphabet = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    encoded = base64.b64encode(rng.randbytes(16)).rstrip(b"=").translate(bytes.maketrans(standard, alphabet))
    return b"$" + prefix + b"$%02d$" % cost + encoded


def bcrypt_cases(rng):
    cases = []
    for password in PASSWORDS:
        encoded = password.encode("utf-8")
        if len(encoded) > 72:
            continue
        for cost in (4, 5, 7):
            for prefix in (b"2b", b"2a"):
                salt = bcrypt_salt(rng, cost, prefix)
                cases.append({"password": password, "hash": bcrypt.hashpw(encoded, salt).decode("ascii")})
    return cases


def pbkdf2_cases(rng):
    cases = []
    for password_size in (0, 1, 8, 63, 64, 65, 200):
        for iterations in (1, 2, 3, 1000, 4096):
            for length in (1, 20, 32, 33, 64, 100):
                password = rng.randbytes(password_size)
                salt = rng.randbytes(rng.choice([0, 8, 16, 100]))
                output = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, length)
                cases.append({"password": password.hex(), "salt": salt.hex(), "iterations": iterations,
                              "output": output.hex()})
    password = b"correct horse battery staple"
    salt = bytes(range(16))
    cases.append({"password": password.hex(), "salt": salt.hex(), "iterations": 600000,
                  "output": hashlib.pbkdf2_hmac("sha256", password, salt, 600000, 32).hex()})
    return cases


def blake2b_cases(rng):
    cases = []
    for size in (0, 1, 3, 64, 127, 128, 129, 255, 256, 257, 1000, 4097):
        for digest_size in (1, 16, 20, 32, 48, 63, 64):
            message = rng.randbytes(size)
            cases.append({"message": message.hex(),
                          "digest": hashlib.blake2b(message, digest_size=digest_size).hexdigest()})
    return cases


def main():
    rng = random.Random(SEED)
    write("aes_gcm.json", aes_gcm_cases(rng))
    write("argon2.json", argon2_cases(rng))
    write("argon2id_strings.json", argon2_string_cases(rng))
    write("bcrypt.json", bcrypt_cases(rng))
    write("pbkdf2_hmac_sha256.json", pbkdf2_cases(rng))
    write("blake2b.json", blake2b_cases(rng))


if __name__ == "__main__":
    main()
