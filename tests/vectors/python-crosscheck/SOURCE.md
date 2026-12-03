# Cross-check cases from Python

The files in this folder are written by `tests\tools\generate_crosscheck_vectors.py`. The script draws
its inputs from a fixed seed and lets other implementations compute the results. The Crypto4D tests must
reach the same results.

| File | Cases | Results computed by |
|------|-------|---------------------|
| `aes_gcm.json` | 375 | `AESGCM` of the package `cryptography`, which calls OpenSSL |
| `argon2.json` | 186 | `Argon2d`, `Argon2i` and `Argon2id` of `cryptography`, which call OpenSSL |
| `argon2id_strings.json` | 27 | `Argon2id.derive_phc_encoded` of `cryptography` |
| `bcrypt.json` | 48 | `hashpw` of the package `bcrypt`, which is written in Rust |
| `pbkdf2_hmac_sha256.json` | 211 | `hashlib.pbkdf2_hmac` of the Python standard library |
| `blake2b.json` | 84 | `hashlib.blake2b` of the Python standard library |

The files were written with Python 3.12.10, `cryptography` 48.0.0 (linked with OpenSSL 4.0.0) and
`bcrypt` 5.0.0.

Notes:

- `aes_gcm.json` has keys of 16, 24 and 32 bytes, plaintexts from 0 up to 70,001 bytes and associated data
  from 0 up to 33 bytes. `sealed` is the ciphertext followed by the 16 byte tag. A case with
  `plaintextSize` has no `plaintext` and no `sealed`: byte `i` of its plaintext is
  `(plaintextSeed + 7 * i) mod 256`, and `sealedSha256` is the SHA-256 digest of the sealed message.
- `argon2.json` covers memory from 8 KiB up to 19,456 KiB, 1 up to 3 passes, 1 up to 4 lanes and outputs
  from 4 up to 200 bytes, with and without a secret and associated data.
- `argon2id_strings.json` and `bcrypt.json` hold a password as text, to be hashed as UTF-8, and the
  hash string. The bcrypt strings start with `$2b$` or `$2a$` and have a cost of 4, 5 or 7.
- `pbkdf2_hmac_sha256.json` has passwords shorter than, as long as and longer than the 64 byte block of
  SHA-256, and one case with 600,000 iterations.

To make the files again, from the repository root:

```
python tests\tools\generate_crosscheck_vectors.py
```

The same package versions write the same files.
