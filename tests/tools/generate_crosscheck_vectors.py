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
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2d, Argon2i, Argon2id

SEED = 20261203
PEPPER_SEED = 20261222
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


def argon2_peppered_string_cases(rng):
    cases = []
    for password in ("", "correct horse battery staple", "密码\U0001F511"):
        for secret_size in (16, 32, 64):
            for memory, passes, lanes in ((8, 1, 1), (64, 2, 2), (19456, 2, 1)):
                secret = rng.randbytes(secret_size)
                kdf = Argon2id(salt=rng.randbytes(16), length=32, iterations=passes, lanes=lanes, memory_cost=memory,
                               secret=secret)
                cases.append({"password": password, "secret": secret.hex(),
                              "hash": kdf.derive_phc_encoded(password.encode("utf-8"))})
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


RFC7515_RSA_P = ("4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8c"
                 "Qn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc")
RFC7515_RSA_Q = ("uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t6"
                 "2wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc")
RFC7515_EC_D = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
JWT_CLAIMS = {"iss": "https://issuer.example", "sub": "user-1", "aud": "client-1", "exp": 4102444800,
              "iat": 1700000000}


def base64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def base64url_int(text):
    return int.from_bytes(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)), "big")


def int_bytes(value, size=None):
    return value.to_bytes(size or (value.bit_length() + 7) // 8, "big")


def is_probable_prime(rng, candidate):
    exponent, shifts = candidate - 1, 0
    while exponent % 2 == 0:
        exponent, shifts = exponent // 2, shifts + 1
    for _ in range(40):
        witness = pow(rng.randrange(2, candidate - 1), exponent, candidate)
        if witness in (1, candidate - 1):
            continue
        for _ in range(shifts - 1):
            witness = pow(witness, 2, candidate)
            if witness == candidate - 1:
                break
        else:
            return False
    return True


def prime_of_bits(rng, bits):
    while True:
        candidate = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if (candidate - 1) % 65537 != 0 and is_probable_prime(rng, candidate):
            return candidate


def rsa_key_from_primes(p, q, e=65537):
    d = pow(e, -1, (p - 1) * (q - 1))
    public = rsa.RSAPublicNumbers(e, p * q)
    return rsa.RSAPrivateNumbers(p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
                                 public).private_key()


def rsa_jwk(key, kid, alg):
    numbers = key.public_key().public_numbers()
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": alg, "n": base64url(int_bytes(numbers.n)),
            "e": base64url(int_bytes(numbers.e))}


def ec_jwk(key, kid, use, alg=None):
    numbers = key.public_key().public_numbers()
    jwk = {"kty": "EC", "kid": kid, "use": use, "crv": "P-256", "x": base64url(int_bytes(numbers.x, 32)),
           "y": base64url(int_bytes(numbers.y, 32))}
    if alg:
        jwk["alg"] = alg
    return jwk


def sign_rs256(key, signing_input):
    return key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())


def sign_es256_der(key, signing_input):
    return key.sign(signing_input, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))


def sign_es256(key, signing_input):
    r, s = decode_dss_signature(sign_es256_der(key, signing_input))
    return int_bytes(r, 32) + int_bytes(s, 32)


def sign_hs256(key_bytes, signing_input):
    mac = hmac.HMAC(key_bytes, hashes.SHA256())
    mac.update(signing_input)
    return mac.finalize()


def compact_jws(header_text, payload, sign):
    signing_input = (base64url(header_text.encode("utf-8")) + "." + base64url(payload)).encode("ascii")
    return signing_input.decode("ascii") + "." + base64url(sign(signing_input))


def jose_cases(rng):
    rfc_rsa = rsa_key_from_primes(base64url_int(RFC7515_RSA_P), base64url_int(RFC7515_RSA_Q))
    small_rsa = rsa_key_from_primes(prime_of_bits(rng, 512), prime_of_bits(rng, 512))
    rfc_ec = ec.derive_private_key(base64url_int(RFC7515_EC_D), ec.SECP256R1())
    second_ec = ec.derive_private_key(rng.randrange(1, P256_ORDER), ec.SECP256R1())
    encryption_ec = ec.derive_private_key(rng.randrange(1, P256_ORDER), ec.SECP256R1())
    attacker_rsa = rsa_key_from_primes(prime_of_bits(rng, 1024), prime_of_bits(rng, 1024))
    attacker_jwk = {key: value for key, value in rsa_jwk(attacker_rsa, "rsa-1", "RS256").items() if key != "use"}
    rsa_pem = rfc_rsa.public_key().public_bytes(serialization.Encoding.PEM,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
    keys = [rsa_jwk(rfc_rsa, "rsa-1", "RS256"), ec_jwk(rfc_ec, "ec-1", "sig"),
            ec_jwk(second_ec, "ec-2", "sig", "ES256"), rsa_jwk(small_rsa, "rsa-small", "RS256"),
            ec_jwk(encryption_ec, "ec-enc", "enc"), rsa_jwk(rfc_rsa, "rsa-ps", "PS256")]
    payload = json.dumps(JWT_CLAIMS, separators=(",", ":")).encode("utf-8")
    tokens = [
        ("rs256-kid", '{"alg":"RS256","kid":"rsa-1","typ":"JWT"}', lambda data: sign_rs256(rfc_rsa, data)),
        ("rs256-no-kid", '{"alg":"RS256"}', lambda data: sign_rs256(rfc_rsa, data)),
        ("es256-kid", '{"alg":"ES256","kid":"ec-2"}', lambda data: sign_es256(second_ec, data)),
        ("es256-no-kid", '{"alg":"ES256"}', lambda data: sign_es256(rfc_ec, data)),
        ("es256-kid-of-other-key", '{"alg":"ES256","kid":"ec-1"}', lambda data: sign_es256(second_ec, data)),
        ("es256-der-signature", '{"alg":"ES256","kid":"ec-2"}', lambda data: sign_es256_der(second_ec, data)),
        ("es256-crit", '{"alg":"ES256","kid":"ec-2","crit":["exp"],"exp":1363284000}',
         lambda data: sign_es256(second_ec, data)),
        ("rs256-kid-of-ec-key", '{"alg":"RS256","kid":"ec-1"}', lambda data: sign_rs256(rfc_rsa, data)),
        ("rs256-kid-of-ps256-key", '{"alg":"RS256","kid":"rsa-ps"}', lambda data: sign_rs256(rfc_rsa, data)),
        ("rs256-1024-bit-key", '{"alg":"RS256","kid":"rsa-small"}', lambda data: sign_rs256(small_rsa, data)),
        ("es256-encryption-key", '{"alg":"ES256","kid":"ec-enc"}', lambda data: sign_es256(encryption_ec, data)),
        ("es256-duplicate-alg", '{"alg":"HS256","kid":"ec-2","alg":"ES256"}',
         lambda data: sign_es256(second_ec, data)),
        ("hs256-with-rsa-public-key", '{"alg":"HS256","kid":"rsa-1"}', lambda data: sign_hs256(rsa_pem, data)),
        ("none", '{"alg":"none"}', lambda data: b""),
        ("rs256-embedded-attacker-jwk", json.dumps({"alg": "RS256", "jwk": attacker_jwk}, separators=(",", ":")),
         lambda data: sign_rs256(attacker_rsa, data)),
    ]
    return {"jwks": json.dumps({"keys": keys}, separators=(",", ":")), "payload": payload.decode("utf-8"),
            "tokens": [{"name": name, "token": compact_jws(header, payload, sign)} for name, header, sign in tokens]}


def main():
    rng = random.Random(SEED)
    write("aes_gcm.json", aes_gcm_cases(rng))
    write("argon2.json", argon2_cases(rng))
    write("argon2id_strings.json", argon2_string_cases(rng))
    write("argon2id_peppered_strings.json", argon2_peppered_string_cases(random.Random(PEPPER_SEED)))
    write("bcrypt.json", bcrypt_cases(rng))
    write("pbkdf2_hmac_sha256.json", pbkdf2_cases(rng))
    write("blake2b.json", blake2b_cases(rng))
    write("jose.json", jose_cases(random.Random(SEED)))


if __name__ == "__main__":
    main()
