# Crypto4D

Crypto4D verifies digital signatures and JSON Web Tokens, encrypts data with AES-GCM and hashes passwords,
in pure Delphi. The same source compiles for Win32, Win64 and Linux64 and needs no DLL or shared library next to your program.

For signatures it only verifies: there is no signing and no generation of key pairs, so the library never
handles a private key.

Encryption and password hashing work with secrets. That code is written to run in constant time, but no
measurement backs this; [Secrets and side channels](#secrets-and-side-channels) says what the code does to
protect secrets and what it does not.

**This library has not been audited by an external party.** Read the section on testing below and decide
for yourself whether that is enough for your use.

## Supported algorithms

| Algorithm | Class | Notes |
|-----------|-------|-------|
| ECDSA on P-256 with SHA-256 (ES256) | `TEcdsaP256` | Signature as ASN.1 DER or as raw `r \|\| s` (64 bytes) |
| RSA PKCS#1 v1.5 with SHA-256 (RS256) | `TRsaPkcs1Sha256` | Odd modulus from 2048 up to 8192 bits, odd exponent from 3 up to 2^33 - 1 |
| Ed25519 (RFC 8032) | `TEd25519` | Strict variant, see below |
| X.509 certificates | `TX509CertificateInfo` | Parsing, and checking the signature with a given issuer key |
| AES-256-GCM with a random nonce | `TAes256GcmEncryption` | Authenticated encryption of bytes and strings; picks the nonce for you |
| AES-256-GCM with a password | `TPasswordEncryption` | The key comes from Argon2id; parameters, salt and a key commitment are stored in the message |
| AES-GCM (NIST SP 800-38D) | `TAesGcm` | Keys of 128, 192 and 256 bits, a nonce of 96 bits that you supply, a tag of 128 bits |
| Password hashing | `TPasswordHash` | Argon2id by default, bcrypt and PBKDF2-HMAC-SHA-256 on request; one string per hash; an optional pepper for Argon2id |
| Argon2 (RFC 9106) | `TArgon2` | Argon2id, Argon2i and Argon2d, version 1.3, bytes in and bytes out |
| bcrypt | `TBcrypt` | Cost from 4 up to 31, bytes in and bytes out |
| PBKDF2-HMAC-SHA-256 (RFC 8018) | `TPbkdf2HmacSha256` | Bytes in and bytes out |
| JWS (RFC 7515) with RS256 and ES256 | `TJws` | Compact serialization, the key chosen from a JWK Set by `kid` |
| JWK Set (RFC 7517) | `TJwkSet` | RSA keys and EC keys on P-256; keys of other types are left out |
| JWT claims (RFC 7519) | `TJwtClaims` | `exp`, `nbf`, `iat`, `iss` and `aud`, with a leeway |
| PKCE (RFC 7636) | `TPkce` | Code verifier and S256 challenge |
| Base64url (RFC 4648 section 5) | `TBase64Url` | Without padding, strict when decoding |

Every class lives in the unit of the same name: `TAes256GcmEncryption` in `Crypto4D.Aes256GcmEncryption`,
`TPasswordEncryption` in `Crypto4D.PasswordEncryption`, `TPasswordHash` in `Crypto4D.PasswordHash`,
`TJwtClaims` in `Crypto4D.Jwt.Claims`. The supporting types:

| Type | Unit | What it is |
|------|------|------------|
| `TBigInteger` | `Crypto4D.BigInteger` | Non-negative integers of any size |
| `TDerReader` | `Crypto4D.Der` | A strict DER reader |
| `TCryptoRandom` | `Crypto4D.Random` | Random bytes from the operating system |
| `TBlake2b` | `Crypto4D.Blake2b` | BLAKE2b without a key |
| `TAesBlockCipher` | `Crypto4D.Aes` | The AES block cipher, encryption direction only |
| `TByteArrays` | `Crypto4D.Bytes` | Comparing and wiping byte arrays |
| `TArgon2Variant` | `Crypto4D.Argon2.Variant` | Argon2id, Argon2i or Argon2d |
| `TArgon2Parameters` | `Crypto4D.Argon2.Parameters` | Memory, passes and lanes of Argon2 |
| `TPasswordHashLimits` | `Crypto4D.PasswordHash.Limits` | The cost a stored hash or a message may ask for |
| `TPasswordPeppers` | `Crypto4D.PasswordHash.Peppers` | The peppers of an application, each under a key id |
| `TPasswordVerificationOutcome` | `Crypto4D.PasswordHash.VerificationOutcome` | Why a password does not match |
| `TPasswordDecryptionOutcome` | `Crypto4D.PasswordEncryption.DecryptionOutcome` | Why a message does not decrypt |
| `TJwk` | `Crypto4D.Jwk` | One public key of a JWK Set, with its `kid`, `alg` and `use` |
| `TJwsAlgorithm` | `Crypto4D.Jws.Algorithm` | RS256 or ES256, and `TJwsAlgorithms`, a set of them |
| `TVerifiedJws` | `Crypto4D.Jws` | Algorithm, `kid`, header and payload of a verified JWS |
| `TJwsVerificationOutcome` | `Crypto4D.Jws.VerificationOutcome` | Why a JWS does not verify |
| `TJwtValidationOptions` | `Crypto4D.Jwt.ValidationOptions` | Issuer, audience and leeway that the claims must satisfy |
| `TJwtValidationOutcome` | `Crypto4D.Jwt.ValidationOutcome` | Why the claims do not pass |
| `TJoseJson` | `Crypto4D.Jose.Json` | The strict JSON reader of the JOSE classes |

There is no AES-CBC and no AES-CTR. Both encrypt without authenticating, so an attacker can change a
ciphertext unnoticed: padding oracle attacks on CBC and bit flipping attacks on CTR depend on that. Use
`TAes256GcmEncryption`.

## Requirements

Written for Delphi 11 and later, tested on Delphi 13.

Add the `src` folder to the search path of your project, or build the runtime package `packages\Crypto4D.dproj`.

## Return values and exceptions

A verification function returns `False` when the signature does not verify. That includes every kind of
bad input from outside: a damaged signature, a signature of the wrong length, a public key that is not on
the curve, a certificate that does not parse.

`ECrypto4DArgumentError` is raised only when the caller passes something a function can never work with:

- a P-256 public key whose coordinates are not 32 bytes each
- an Ed25519 public key that is not 32 bytes
- an RSA modulus that is even, under 2048 bits or over 8192 bits
- an RSA public exponent that is even, smaller than 3, or 2^33 or larger
- an AES key that is not 16, 24 or 32 bytes (`TAesGcm`) or not 32 bytes (`TAes256GcmEncryption`), or a
  nonce that is not 12 bytes
- a plaintext of more than 2^36 - 32 bytes
- Argon2, bcrypt or PBKDF2 parameters outside the limits of the algorithm, Argon2 memory that does not fit
  in the address space of the program, and for `HashBcrypt` a password of more than 72 bytes or with the
  character `#0`
- peppers that are `nil`, a pepper secret of fewer than 16 bytes, and a pepper key id that is not 1 up to 8
  printable ASCII characters or is already present
- Argon2id parameters below the minimum for messages when you encrypt with a password (see
  [Limits](#limits))
- an empty set of allowed algorithms for `TJws.TryVerify`; for `TJwtClaims.TryValidate`, options that were
  not made by `TJwtValidationOptions.Create`, a leeway below 0 or above 3600 seconds, or an empty issuer or
  audience whose check is not skipped
- a PKCE verifier length outside 43 up to 128, and a verifier that is not valid for `TPkce.Challenge`

A JWS, a JWK Set and the claims of a JWT also come from outside: `TJws.TryVerify`, `TJwkSet.TryParse`,
`TJwtClaims.TryParse` and `TJwtClaims.TryValidate` return `False` for them, and the overloads with an
outcome say why.

Decrypting and verifying a password follow the same rule as verifying a signature. `TryDecrypt`,
`TryDecryptString`, `TryOpen` and `TPasswordHash.Verify` return `False` for a message that was changed, a
wrong key, a wrong password, a stored hash that is damaged or not supported, a stored hash that names a
pepper you did not pass, and a hash or a message whose cost is outside the limits (see [Limits](#limits)).
The message of an exception never holds a key, a pepper, a password or plaintext.

`ECrypto4DRandomError` is raised when the operating system cannot deliver random bytes for a key, a nonce
or a salt. `ECrypto4DStateError` is raised when an object is used in a state it cannot work in, such as an
AES cipher after `Wipe`.

Argon2 allocates the memory that its parameters ask for, up to 1 GiB within the limits for stored hashes.
When the operating system cannot deliver it, the RTL raises `EOutOfMemory`. That is the one exception that
does not descend from `ECrypto4DError`; the documentation of each routine that runs Argon2 names it.

When the key comes from outside, check it before you construct it:

- RSA: `TRsaPublicKey.IsSupportedModulus` and `TRsaPublicKey.IsSupportedExponent`
- P-256: both coordinates are 32 bytes, or `TEcdsaP256PublicKey.IsUncompressedPoint` for the 65 byte form
- Ed25519: the key is 32 bytes (`TEd25519.PublicKeySize`)
- a key from a certificate or a SubjectPublicKeyInfo: `TryGetEcdsaP256Key`, `TryGetRsaKey` and
  `TryGetEd25519Key` do these checks and return `False`

A P-256 key of the right length that is not a point on the curve does not raise. The verification returns
`False` for it.

`TBigInteger` raises `ECrypto4DArithmeticError` for a division by zero, a subtraction with a negative
result and a modular inverse that does not exist. All exceptions of Crypto4D descend from `ECrypto4DError`.

## Usage

### ECDSA P-256 with SHA-256

```delphi
uses
  Crypto4D.Ecdsa;

function IsSignedByKey(const X, Y, Message, DerSignature: TBytes): Boolean;
begin
  const Key = TEcdsaP256PublicKey.FromCoordinates(X, Y);
  Result := TEcdsaP256.VerifyDer(Key, Message, DerSignature);
end;
```

`TEcdsaP256PublicKey.FromUncompressedPoint` takes the 65 byte form `04 || X || Y`. `TEcdsaP256.VerifyRaw`
takes the signature as 64 bytes `r || s`.

The public key must be a point on the curve, and `r` and `s` must be in the range from 1 up to and
including n - 1. A DER signature must be strict DER: a non-minimal length or integer encoding is rejected.
A signature with a high `s` value is accepted; there is no low-S rule.

### RSA PKCS#1 v1.5 with SHA-256

```delphi
uses
  Crypto4D.Rsa;

function IsSignedByKey(const Modulus, Exponent, Message, Signature: TBytes): Boolean;
begin
  const Key = TRsaPublicKey.Create(Modulus, Exponent);
  Result := TRsaPkcs1Sha256.Verify(Key, Message, Signature);
end;
```

Modulus and exponent are big-endian byte arrays. The signature must be exactly as long as the modulus.
Crypto4D builds the one encoded message that is valid for the given message and compares it byte for byte
with the decrypted signature; it does not parse the padding. A `DigestInfo` without the `NULL` parameter
is therefore rejected.

The modulus and the exponent have an upper limit because the other party picks the key, and the time one verification takes grows
with the size of the modulus and of the exponent.

### Ed25519

```delphi
uses
  Crypto4D.Ed25519;

function IsSignedByKey(const PublicKey, Message, Signature: TBytes): Boolean;
begin
  Result := TEd25519.Verify(PublicKey, Message, Signature);
end;
```

The verification is strict:

- `S` must be smaller than the group order L
- a public key or `R` in a non-canonical encoding is rejected
- a public key of small order is rejected
- the equation `[S]B = R + [k]A` is checked as it stands, without multiplying by the cofactor 8

Strict does not mean that the public key must lie in the prime-order subgroup: a key with a torsion
component that is not of small order (a mixed-order key) is accepted, and its signatures verify when they
satisfy the equation as it stands.

Only the public key is checked for small order. `R` is not: a signature whose `R` is one of the eight points
of small order is accepted when the equation holds. Case 2 of ed25519-speccheck is such a signature.

Other libraries draw the line elsewhere. The README of the
[C2SP CCTV Ed25519 vectors](https://github.com/C2SP/CCTV/tree/main/ed25519) lists their behaviour:

- Go, OpenSSL and `verify` of ed25519-dalek accept a public key of small order and a public key in a
  non-canonical encoding. Crypto4D rejects both.
- `verify_strict` of ed25519-dalek rejects an `R` of small order. Crypto4D accepts it.
- A ZIP 215 verifier accepts non-canonical encodings and multiplies by the cofactor. Crypto4D does neither.

### X.509 certificates

```delphi
uses
  Crypto4D.X509;

function IsIssuedBy(const CertificateDer, IssuerDer: TBytes): Boolean;
begin
  var Certificate: TX509CertificateInfo;
  var Issuer: TX509CertificateInfo;
  const BothParse = TX509CertificateInfo.TryParse(CertificateDer, Certificate) and
                    TX509CertificateInfo.TryParse(IssuerDer, Issuer);
  if not BothParse then
    Exit(False);

  Result := Certificate.IsSignedBy(Issuer.PublicKey);
end;
```

A parsed certificate gives access to the bytes of `tbsCertificate`, the serial number, issuer, validity
and subject as DER, the subject public key with its algorithm, both signature algorithm identifiers, the
signature and the extensions as raw values (`TryFindExtension`). `TX509PublicKeyInfo` converts the public
key to the key types above with `TryGetEcdsaP256Key`, `TryGetRsaKey` and `TryGetEd25519Key`.

`IsSignedBy` supports `ecdsa-with-SHA256` with a P-256 key, `sha256WithRSAEncryption` and `Ed25519`.

The parameters of the signature AlgorithmIdentifier may be absent or an ASN.1 `NULL` for
`ecdsa-with-SHA256` and `sha256WithRSAEncryption`, and must be absent for `Ed25519`. RFC 5758 says they
must be absent for ECDSA, but certificates with a `NULL` are in use, among them attestation root
certificates in the FIDO Metadata Service, and OpenSSL accepts them. The identifier inside
`tbsCertificate` and the one outside it must be equal, parameters included, and any other parameter is
rejected.

`TryParse` reads the structure of a certificate as strict DER. It also rejects a certificate that states version 1 explicitly, has a
serial number that is not in its shortest encoding, holds a unique identifier in version 1 or extensions
below version 3, or names an extension twice.

`TryParse` checks the structure, not the meaning. Issuer, validity and subject only have to be a SEQUENCE
and are kept as DER. The value of an extension is not read. The parameters of an algorithm that Crypto4D
does not know can be any single DER element.

Crypto4D does not validate a certificate chain. It has no trust store and it does not look at validity
dates, key usage, name constraints or revocation. `IsSignedBy` answers one question: was this certificate
signed with that key.

### Encrypting with AES-256-GCM

```delphi
uses
  Crypto4D.Aes256GcmEncryption;

procedure StoreSecretNote(const Key: TBytes; const Note: string);
begin
  const Encrypted = TAes256GcmEncryption.EncryptString(Key, Note);
  SaveToDatabase(Encrypted);
end;

function TryLoadSecretNote(const Key: TBytes; out Note: string): Boolean;
begin
  const Encrypted = LoadFromDatabase;
  Result := TAes256GcmEncryption.TryDecryptString(Key, Encrypted, Note);
end;
```

`TAes256GcmEncryption.GenerateKey` returns a new key of 32 random bytes. Keep the key outside the data it
protects, for example in a key vault or in a file that only the service account can read.

`Encrypt` and `TryDecrypt` do the same for `TBytes`. An encrypted message is the 12 byte nonce, the
ciphertext and the 16 byte tag in one array, 28 bytes longer than the plaintext. `EncryptString` encrypts
the UTF-8 bytes of the text and returns that array as Base64 without line breaks. Other libraries can read
the format: split off the first 12 bytes as nonce and the last 16 bytes as tag.

Every message gets a fresh random nonce, so encrypting the same text twice gives two different results.
`TryDecrypt` returns `False` when even one bit of the message was changed, or when the key is wrong.
`TryDecryptString` also returns `False` for text that is not Base64 exactly as `EncryptString` writes it,
and for a message that does not decrypt to UTF-8.

A password is not a key. To encrypt with a password, use `TPasswordEncryption`, described in the next
section.

The optional last parameter `AssociatedData` binds a message to its context without storing that context
in the message. Pass the id of the record a value belongs to, and a value that is copied to another record
does not decrypt there. Decrypting needs the same bytes.

Limits:

- One key should encrypt no more than 2^32 messages, the bound of NIST SP 800-38D for random nonces. Change
  the key before that.
- A message is encrypted in memory as a whole. There is no streaming interface for large files.
- A message is at most 2^36 - 32 bytes.

### Encrypting with a password

```delphi
uses
  Crypto4D.PasswordEncryption;

const Encrypted = TPasswordEncryption.EncryptString(Password, Note);

var Opened: string;
const IsAuthentic = TPasswordEncryption.TryDecryptString(Password, Encrypted, Opened);
```

`TPasswordEncryption.Encrypt` derives a key from the password with Argon2id under a fresh random salt and
encrypts with AES-256-GCM under a fresh random nonce. The message carries everything that decrypting needs
besides the password: the version of the format, the Argon2id parameters, the salt, a commitment to the key
and the nonce. It is 89 bytes longer than the plaintext (`TPasswordEncryption.Overhead`). `EncryptString`
encrypts the UTF-8 bytes of a text and returns the message as Base64 without line breaks; `TryDecrypt` and
`TryDecryptString` reverse the two. All four take optional associated data as their last parameter.

Without parameters the key comes from `TArgon2Parameters.Recommended` (19 MiB, 2 passes, 1 lane), the same
cost as `TPasswordHash.Hash`. The overloads with a `TArgon2Parameters` take your own, but no less than
19 MiB and 2 passes; lower parameters raise `ECrypto4DArgumentError`. Decrypting checks the parameters
against `TPasswordHashLimits.ForMessages` before Argon2id runs, so a message from outside cannot make your
program spend more memory or time than those limits allow, and cannot ask for a cost so low that guessing
the password is cheap (see [Limits](#limits)). A message made with parameters above these limits needs the
overload with limits of your own.

The overloads with an `out` parameter of type `TPasswordDecryptionOutcome` take limits and tell why a
message does not decrypt:

| Outcome | Meaning |
|---------|---------|
| `Decrypted` | The message is authentic and was decrypted |
| `Failed` | The password is wrong, or the message or its associated data was changed; the two cannot be told apart |
| `OutsideLimits` | The Argon2id parameters are above a maximum or below a minimum of the limits; nothing was computed |
| `UnsupportedVersion` | The first byte names a version of the format that Crypto4D does not read |
| `Malformed` | Too short, not Base64 as `EncryptString` writes it, parameters outside the limits of RFC 9106, or a text that is not UTF-8 |

```delphi
var Opened: string;
var Outcome: TPasswordDecryptionOutcome;
const Limits = TPasswordHashLimits.ForMessages;
if not TPasswordEncryption.TryDecryptString(Password, Encrypted, Limits, Opened, Outcome) then
  ReportUnreadableNote(Outcome);
```

The format, version 1, with all numbers big-endian:

| Offset | Size | Field |
|--------|------|-------|
| 0 | 1 | Version, `01` |
| 1 | 4 | Argon2id memory in KiB (m) |
| 5 | 4 | Argon2id passes (t) |
| 9 | 4 | Argon2id lanes (p) |
| 13 | 16 | Salt |
| 29 | 32 | Key commitment |
| 61 | 12 | Nonce |
| 73 | n | Ciphertext, as long as the plaintext |
| 73 + n | 16 | Tag |

Argon2id version 19 of the UTF-8 bytes of the password and the salt, without a secret value or associated
data of its own, gives 64 bytes. The first 32 are the AES-256 key; the last 32 are the key commitment and
are stored in the message. The associated data of AES-GCM is the header (bytes 0 up to 60) followed by the
associated data of the caller, so a changed header does not decrypt. `TryDecrypt` returns `Malformed` for a
message shorter than 89 bytes and `UnsupportedVersion` for any version other than 1. A later version of the
format can change everything after the first byte. No other tool reads this format; the idea of a work
factor and a salt that travel with the message comes from the scrypt recipient of age.

The key commitment is there because AES-GCM does not commit to its key. An attacker who derives the keys
of many candidate passwords can build one ciphertext whose tag is valid under all of them. A server that tells whether such a message decrypts then answers for all those passwords at
once: the partitioning oracle attack of Len, Grubbs and Ristenpart (USENIX Security 2021). age avoids it in
its scrypt recipient by limiting the length of the wrapped key; a message here has no such limit.
Crypto4D follows the generic fix of Albertini et al. (USENIX Security 2022): one derivation gives both the
encryption key and a commitment, and the commitment travels with the ciphertext. Decrypting compares the
commitment, without stopping at the first difference, before AES-GCM runs, so a message decrypts under one
password only. Storing the commitment itself instead of a hash of it gives nothing away: whoever holds the
message can already test a guessed password against the tag, at the same cost of one Argon2id run.
### AES-GCM with your own nonce

```delphi
uses
  Crypto4D.AesGcm;

const Sealed = TAesGcm.Seal(Key, Nonce, Plaintext, AssociatedData);

var Opened: TBytes;
const IsAuthentic = TAesGcm.TryOpen(Key, Nonce, Sealed, AssociatedData, Opened);
```

`TAesGcm` is for a protocol that prescribes the nonce, or for data from another system. The key is 16, 24
or 32 bytes and the nonce 12 bytes. `Seal` returns the ciphertext followed by the 16 byte tag, the layout
that Go, Java, WebCrypto and the Python package `cryptography` use. Other nonce and tag lengths are not
supported.

A nonce must never be used twice with the same key. Two messages under one key and nonce reveal the XOR of
their plaintexts and let an attacker forge messages.

### Password hashing

```delphi
uses
  Crypto4D.PasswordHash;

procedure Register(const UserName, Password: string);
begin
  const StoredHash = TPasswordHash.Hash(Password);
  SaveUser(UserName, StoredHash);
end;

function Login(const UserName, Password: string): Boolean;
begin
  const StoredHash = LoadHashOfUser(UserName);
  Result := TPasswordHash.Verify(Password, StoredHash);

  if Result and TPasswordHash.NeedsRehash(StoredHash) then
    SaveUser(UserName, TPasswordHash.Hash(Password));
end;
```

`Hash` returns one line of text of 97 characters that names the algorithm, its cost and the random
salt. Store that string; `Verify` needs nothing else.

| Function | Algorithm and default cost | Result |
|----------|----------------------------|--------|
| `Hash` | Argon2id, 19 MiB of memory, 2 passes, 1 lane | `$argon2id$v=19$m=19456,t=2,p=1$salt$hash` |
| `HashArgon2id` | Argon2id with your `TArgon2Parameters` | the same form |
| `HashBcrypt` | bcrypt, cost 12 | `$2b$12$` followed by 53 characters |
| `HashPbkdf2Sha256` | PBKDF2-HMAC-SHA-256, 600,000 iterations | `$pbkdf2-sha256$i=600000,l=32$salt$hash` |

The defaults follow the
[OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html):
Argon2id first, PBKDF2 where a rule such as FIPS 140 asks for it, and bcrypt only for systems that already
use it. Measure `Hash` on your server and raise the cost with `HashArgon2id` when there is room.

`Verify` reads the algorithm from the string. It understands the strings above, Argon2i and Argon2d
strings, and bcrypt strings that start with `$2a$` or `$2y$`, so hashes made by PHP, Python, Node.js, Go
or .NET libraries in these formats can be verified. The computed hash and the stored hash are compared
without stopping at the first difference.

`NeedsRehash` is `True` for a hash that is not Argon2id version 19, or that uses less memory or fewer passes
than `Hash`. Call it after a successful `Verify`, the one moment the password is known, to move old hashes
to Argon2id.

`TryVerify` takes limits and tells why a password does not match. Its `out` parameter is a
`TPasswordVerificationOutcome`: `Match`, `Mismatch`, `Unsupported` (damaged, an unknown format, or
parameters outside the limits of the algorithm), `OutsideLimits` (well formed, but outside the limits;
nothing was computed) or `UnknownPepper` (the hash names a [pepper](#peppers) that was not passed; nothing was
computed). Log `OutsideLimits`, as it points at a hash that does not come from your own code or at limits that
are too low, and `UnknownPepper`, as it points at a fault in the configuration.

```delphi
var Outcome: TPasswordVerificationOutcome;
const Limits = TPasswordHashLimits.ForStoredHashes;
if not TPasswordHash.TryVerify(Password, StoredHash, Limits, Outcome) then
  LogFailedLogin(UserName, Outcome);
```

Details of the stored hashes:

- A password is hashed as its UTF-8 bytes, without Unicode normalisation. Normalise first when users can
  type the same password on keyboards that compose characters differently.
- bcrypt reads at most 72 bytes of a password. `HashBcrypt` raises for a longer password instead of
  cutting it off unnoticed. `Verify` cuts off at 72 bytes, as bcrypt itself does, so that existing hashes
  keep working.
- The stored hash decides how much time and memory `Verify` takes, up to the limits below.
- `Verify` returns `False` for a stored hash of more than 4,096 characters, for an Argon2 or PBKDF2 hash
  with a salt of fewer than 8 bytes or a hash of fewer than 16 bytes, and for a PBKDF2 hash that is not
  32 bytes (`l=32`).
- Salt and hash must be Base64 as `Hash` writes it, without bits set after the last byte. bcrypt salts are
  the exception: other libraries write bits there, and bcrypt ignores them.
- The lanes of Argon2 are computed one after the other. A parallelism above 1 gives the correct hash but
  no speed.
- The PBKDF2 string follows the PHC string format, as the Rust crate `pbkdf2` writes it. It is not the
  format of passlib (`$pbkdf2-sha256$29000$...`) or Django.

### Peppers

A pepper is a secret key that goes into every password hash and is kept outside the database. Someone who has
only a copy of the database cannot test guesses at a password without it.

Before you turn it on:

- **Update every program that reads the table first.** Crypto4D 1.1.0 does not read a hash with a pepper and
  turns the login down. Only then start to hash with a pepper. Once a user has such a hash, going back to an
  older version locks that user out.
- **Make the column wide enough.** A hash with a pepper has up to 115 characters instead of 97, so a column of
  100 characters is too short.
- **Keep a backup of the pepper, apart from the database.** When a pepper is lost, no password hashed with it
  can be verified again.

```delphi
uses
  Crypto4D.Bytes,
  Crypto4D.PasswordHash,
  Crypto4D.PasswordHash.Peppers;

// Once at startup; free Peppers when the program stops.
function CreatePeppers: TPasswordPeppers;
begin
  const Current = LoadSecret('password-pepper-2026-12');
  const Former  = LoadSecret('password-pepper-2025-12');
  try
    Result := TPasswordPeppers.Create('2026-12', Current);
    Result.AddForVerification('2025-12', Former);
  finally
    TByteArrays.Wipe(Current);
    TByteArrays.Wipe(Former);
  end;
end;

procedure Register(const UserName, Password: string);
begin
  const StoredHash = TPasswordHash.Hash(Password, Peppers);
  SaveUser(UserName, StoredHash);
end;

function Login(const UserName, Password: string): Boolean;
begin
  const StoredHash = LoadHashOfUser(UserName);
  Result := TPasswordHash.Verify(Password, StoredHash, Peppers);

  if Result and TPasswordHash.NeedsRehash(StoredHash, Peppers) then
    SaveUser(UserName, TPasswordHash.Hash(Password, Peppers));
end;
```

Make a secret once with `TPasswordPeppers.GenerateSecret`, which returns 32 random bytes, and put it in a
secret store. At least 16 bytes are required. A pass phrase is not a secret.

The pepper is the secret value K of RFC 9106. The hash names it with its key id in unpadded Base64, in the
`keyid` parameter of the [PHC string format](https://github.com/C2SP/C2SP/blob/main/phc-strings.md):
`$argon2id$v=19$m=19456,t=2,p=1,keyid=MjAyNi0xMg$salt$hash`. The key id is 1 up to 8 printable ASCII characters
without spaces. It is public: use a date or a number, nothing derived from the secret, and never use it again
for another secret.

What `Verify` and `TryVerify` do with peppers:

| Stored hash | Outcome |
|-------------|---------|
| No key id: Argon2 without a pepper, bcrypt, PBKDF2 | `Match` or `Mismatch`, checked without a pepper |
| Key id that is in `Peppers` | `Match` or `Mismatch` |
| Key id that is not in `Peppers`, or no peppers passed | `UnknownPepper` |
| Key id that is not well formed | `Unsupported` |

`NeedsRehash` with peppers is `True` for every hash that was not made with the active pepper, so each login
moves one user to it. Without peppers it looks at the cost only. bcrypt and PBKDF2 hashes get no pepper of
their own; they move to Argon2id with the pepper at the next login.

A wrong secret under the right key id looks like a wrong password. To find out at startup, keep a hash of a
fixed text per pepper in the configuration and verify that text.

To replace a pepper when several servers share the database:

1. Add the new pepper to every server with `AddForVerification`; the old one stays active.
2. Make the new pepper the active one on every server and pass the old one to `AddForVerification`.
3. Wait for users to log in. `TPasswordHash.TryGetPepperKeyId` tells which pepper a stored hash names.
4. Remove the old pepper when no hash names it any more, or reset the passwords of the users that are left.

Skip step 1 and a server that is not updated yet gives `UnknownPepper` for the new hashes. After a pepper has
leaked, waiting for logins does not help against copies of the database that are already out: reset the
passwords.

Limits of a pepper:

- Few other libraries read a hash with `keyid`. The Rust crate `argon2` does. libargon2, libsodium, argon2-cffi,
  the Python package `cryptography` and Spring Security turn the string down. `cryptography` verifies it with
  its `secret` argument once `,keyid=...` is taken out; the hash itself does not depend on the key id.
- The key id is not authenticated. Changing or removing it makes the password not match; it never makes a
  wrong password match.
- A pepper protects against reading the database, not against writing to it: whoever can change a row can put
  a hash without a pepper there. To turn such hashes down after everyone has moved, refuse a hash for which
  `TryGetPepperKeyId` is `False`.
- The secret is in the memory of the program as long as the `TPasswordPeppers` object exists. A hardware module
  that never releases its key cannot be used with it.

### Limits

A stored hash and a message encrypted with a password name their own cost. A hash that reaches `Verify`
from outside, a damaged row in a database, or a message from anyone, could ask for gigabytes of memory or
hours of work. A message could also ask for a cost so low that it gives an attacker cheap guesses at the
password. Crypto4D therefore turns down a cost outside the limits before it computes anything.
`TPasswordHashLimits` has two sets of limits:

| | `ForStoredHashes` (`Verify`) | `ForMessages` (`TPasswordEncryption`) |
|-|------------------------------|---------------------------------------|
| Argon2 memory | at most 1 GiB (m = 1,048,576) | from 19 MiB (m = 19,456) up to 256 MiB (m = 262,144) |
| Argon2 passes | at most 10 | from 2 up to 4 |
| Argon2 memory times passes | no limit of its own | at most 512 MiB (m times t = 524,288) |
| Argon2 lanes | at most 16 | at most 16 |
| bcrypt | cost 16 | does not apply |
| PBKDF2 | 10,000,000 iterations | does not apply |

The limits for stored hashes are well above the defaults of this library and of OWASP, and have no minimum,
so that old hashes keep working until `NeedsRehash` moves them. The limits for messages are lower, because
a message can come from anyone: 256 MiB with 2 passes, or 128 MiB with 4, is the most one message can cost.
Their minimum is the cost of `TArgon2Parameters.Recommended`. The lanes of Argon2 are computed one after the
other, so time and memory follow from m and t; the limit of 16 lanes keeps hashes made elsewhere with 4 or
8 lanes working and turns down absurd values.

Start from one of the two and change a field when your hashes are stronger, or to be stricter:

```delphi
var Limits := TPasswordHashLimits.ForStoredHashes;
Limits.MaximumBcryptCost := 13;
var Outcome: TPasswordVerificationOutcome;
const IsMatch = TPasswordHash.TryVerify(Password, StoredHash, Limits, Outcome);
```
### JSON Web Tokens and OpenID Connect

Verifying an ID token from an OpenID Connect provider against the JWK Set it publishes:

```delphi
uses
  Crypto4D.JwkSet,
  Crypto4D.Jws,
  Crypto4D.Jws.Algorithm,
  Crypto4D.Jwt.Claims,
  Crypto4D.Jwt.ValidationOptions;

function TryReadIdToken(const IdToken, JwksJson, ClientId: string; out Claims: TJwtClaims): Boolean;
begin
  var KeySet: TJwkSet;
  if not TJwkSet.TryParse(JwksJson, KeySet) then
    Exit(False);

  var Verified: TVerifiedJws;
  if not TJws.TryVerify(IdToken, KeySet, [TJwsAlgorithm.RS256, TJwsAlgorithm.ES256], Verified) then
    Exit(False);

  if not TJwtClaims.TryParse(Verified, Claims) then
    Exit(False);

  const Options = TJwtValidationOptions.Create('https://login.example.com', ClientId);
  Result := Claims.IsValid(Options);
end;
```

`JwksJson` is the document at the `jwks_uri` of the provider's discovery document. Crypto4D does not fetch
it: it makes no network calls. Keep the set in memory and fetch it again when a token names a `kid` that is
not in it (the outcome `NoMatchingKey`), at most once every few minutes, so that a stream of made-up `kid`
values cannot make your program hammer the provider. After `IsValid`, compare the `nonce` claim (read it
from `Claims.Json`) with the value you sent in the authentication request. `azp`, `at_hash`, `auth_time`
and `acr` are not checked.

The work is split in three steps, as golang-jwt and Microsoft.IdentityModel split it, and each can be used on
its own: `TJwkSet` reads the keys, `TJws` checks the signature, and `TJwtClaims` checks the claims.
`TJws.TryVerify` returns the header and the payload only when the signature is valid; parse the claims
only then.

`TJwkSet.TryParse` reads the members `kty`, `kid`, `alg`, `use` and `key_ops`, `n` and `e` of an RSA key,
and `crv`, `x` and `y` of an EC key. It leaves a key out, instead of failing the whole set, when Crypto4D
cannot or may not use it: another `kty` (`oct`, `OKP`), another curve than `P-256`, a `use` other than
`sig`, a `key_ops` that is not an array of strings with `verify` among them (RFC 7517 section 4.3), an RSA
key outside the limits of `TRsaPublicKey` (fewer than 2048 bits, for one), a coordinate that is not 32
bytes, a value that is not strict base64url, or a `kid`, `alg` or `use` that is not a string.

`TJws.TryVerify` checks, in this order:

1. The token is at most 65,536 characters (`TJws.MaximumTokenLength`) and has exactly three parts, each
   strict base64url: no padding, no character outside the alphabet, no bits set after the last byte.
2. The header is a JSON object as described below, with `alg` as a string and `kid`, when present, as a
   string.
3. `alg` is one of the algorithms the caller allows. There is no default: the caller names them. `none`
   and the HMAC algorithms (`HS256` and so on) are not in `TJwsAlgorithm`, so they are never accepted. That
   closes the attack in which a token signed with HMAC under the public RSA key passes as RS256.
4. The header has no `crit` member. `crit` names extensions that the verifier must understand, and
   Crypto4D understands none, `b64` of RFC 7797 included.
5. Exactly one key of the set fits: its `kid` equals the `kid` of the token, its type fits the algorithm
   (RSA for RS256, EC P-256 for ES256), its `alg` is absent or equal to the `alg` of the token, and its
   `use` is absent or `sig`. A token without `kid` is verified only when exactly one key of the set fits
   the algorithm. Keys in the header (`jwk`, `jku`, `x5c`, `x5u`) are never used.
6. The signature verifies. RS256 goes through `TRsaPkcs1Sha256` with its limits, so a modulus of at
   least 2048 bits. ES256 takes the signature as the 64 bytes `r || s` that RFC 7518 prescribes; the DER
   form and any other length are rejected.

| Outcome | Meaning |
|---------|---------|
| `Verified` | The signature is valid |
| `Malformed` | Too long, not three parts, a part that is not strict base64url, or a header that is not a JSON object as described, or has no `alg` string or a `kid` that is not a string |
| `AlgorithmNotAllowed` | `alg` is not among the allowed algorithms |
| `UnsupportedCriticalHeader` | The header has a `crit` member |
| `NoMatchingKey` | No key of the set fits the `kid` and the algorithm |
| `AmbiguousKey` | More than one key fits |
| `InvalidSignature` | The signature does not verify with the key, or has the wrong length |

The JSON of a header, of the claims and of a JWK Set is read strictly (`TJoseJson`): it must be UTF-8
without a byte order mark, one object, nested at most 32 deep, without a control character below U+0020
written raw inside a string and without an unpaired surrogate such as `"\ud800"` (RFC 8259), and no object
may name a member twice. RFC
7515 lets a parser either reject a header with a duplicate name or take the last value; Crypto4D rejects
it, in every object, so that two parsers cannot read different values from one token. A JWK Set is at
most 1 MiB of text with at most 100 entries in `keys` (`TJwkSet.MaximumLength` and
`TJwkSet.MaximumKeyCount`).

`TJwtClaims.TryParse` takes the `TVerifiedJws`, or only its payload, and reads `iss` and `sub` as strings, `aud` as a string or an array of strings, and
`exp`, `nbf` and `iat` as numbers of seconds since 1970 UTC, from 0 up to the end of the year 9999; a
fraction of a second is cut off. `Json` holds all claims as text for the others. `TryValidate` checks, in
this order:

| Outcome | When |
|---------|------|
| `MissingExpiration` | There is no `exp` and `RequiresExpiration` is `True`, the default |
| `Expired` | The time is at or after `exp` plus the leeway |
| `NotYetValid` | The time is before `nbf` minus the leeway |
| `IssuedInFuture` | The time is before `iat` minus the leeway |
| `WrongIssuer` | `iss` is absent or differs from `Issuer` |
| `WrongAudience` | `aud` is absent or neither is nor contains `Audience` |
| `WrongType` | `ExpectedType` is set and the `typ` header is absent or another type |

`iss` and `aud` are compared exactly, case included. To leave one unchecked, set `SkipIssuerCheck` or
`SkipAudienceCheck`; an empty `Issuer` or `Audience` never skips a check, it raises. Options must come from
`TJwtValidationOptions.Create`: a record made any other way, such as `Default(TJwtValidationOptions)` or a
local variable that was never assigned, raises `ECrypto4DArgumentError` when it is used, instead of
letting every token through. The leeway is 60 seconds (`TJwtValidationOptions.DefaultLeewaySeconds`) and at
most 3600 (`MaximumLeewaySeconds`). golang-jwt has no leeway by default; Microsoft.IdentityModel allows
5 minutes (`ClockSkew`). Set `LeewaySeconds` when your servers and the provider's need more or less.
`TryValidate` without a time uses the clock of the machine in UTC; the overload with a time in Unix seconds
is for tests and for checking a token at another moment.

`ExpectedType` checks the `typ` header, as RFC 8725 section 3.11 recommends so that one kind of token cannot
be passed off as another, for example `at+jwt` for an access token (RFC 9068). It needs the claims parsed
from the `TVerifiedJws`, which keeps the header; claims parsed from the payload alone have no type. The
comparison is case-insensitive and adds `application/` in front of a value without a slash, as RFC 7515
section 4.1.9 asks, so `JWT` and `application/jwt` are the same type (`TVerifiedJws.IsSameMediaType`).

A token string is not unique for its content. ECDSA accepts both `s` and `n - s`, so every ES256 token has a
second valid form, and a signer can sign the same claims again. Do not use the token string, or a hash of
it, to detect replays, to deduplicate or to revoke tokens; use the `jti` claim (read it from `Json`)
together with `iss`.

Not supported: signing tokens, JWE (encrypted tokens), the JSON serialization of JWS, and the algorithms
PS256, ES384, ES512, EdDSA and RS384 and up.

### PKCE

```delphi
uses
  Crypto4D.Pkce;

const Verifier  = TPkce.GenerateVerifier;
const Challenge = TPkce.Challenge(Verifier);
```

The client sends `Challenge` with `code_challenge_method=S256` (`TPkce.ChallengeMethod`) in the
authorization request, keeps `Verifier` and sends it as `code_verifier` in the token request.
`GenerateVerifier` returns 43 characters made from 32 random bytes of the operating system, as RFC 7636
recommends; `GenerateVerifier(Length)` makes any length from 43 up to 128. A server checks the pair with
`TPkce.IsVerifierForChallenge(Verifier, StoredChallenge)`, which returns `False` for a verifier that is not
43 up to 128 unreserved characters and compares the challenges without stopping at the first difference.

`TBase64Url` encodes and decodes the base64url of JOSE and PKCE. `TryDecode` accepts only what `Encode`
writes, so every byte array has one encoding.

### Big integers

```delphi
uses
  Crypto4D.BigInteger;

const Modulus = TBigInteger.FromHex('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
const Value   = TBigInteger.FromBytes(SomeBigEndianBytes);
const Inverse = Value.ModInverse(Modulus);
const Power   = Value.ModPow(TBigInteger.FromUInt64(65537), Modulus);
```

`TBigInteger` holds non-negative values of any size and is immutable.

## Secrets and side channels

Signature verification works with public data only, so `TBigInteger`, the curve arithmetic and the DER
reader make no attempt to run in constant time. Do not reuse them for anything that involves a secret.

The code that handles secrets:

- AES is bitsliced: it has no lookup table and no branch that depends on the key or on the data. It is a
  translation of the constant-time implementation `aes_ct64` of [BearSSL](https://bearssl.org).
- GHASH, the authentication part of GCM, multiplies with masks and without a table that the key indexes.
- The Base64 of salts and hashes in password hash strings is encoded and decoded with masks, without a
  branch or a table index that depends on the data.
- A GCM tag is checked before anything is decrypted. Tags, password hashes and key commitments are compared
  without stopping at the first difference (`TByteArrays.AreEqual`).
- PKCE verifiers come from the random bytes below, which are overwritten with zeros once they are encoded.
- Random bytes come from the operating system: `BCryptGenRandom` on Windows and `getrandom` on Linux. On
  Linux a call waits until the kernel has seeded its generator once after boot, and it repeats a read that
  a signal interrupts or that the kernel cuts short. When the operating system cannot deliver,
  `ECrypto4DRandomError` is raised; there is no fallback. Other platforms do not compile.

The library overwrites with zeros, when it is done with them, the heap buffers it allocates for secrets
and the records and local arrays in which it keeps them:

- AES: the expanded key, the key words of the key schedule, the bitsliced state and the copies that
  MixColumns makes of it, the keystream, the mask of the tag, the computed tag and the GHASH digest. GHASH:
  the hash key, its multiples and the state.
- Argon2: all of its memory, the two blocks of every compression, the input of the first digest (which holds
  the password, the salt, the secret value and the associated data, written into one buffer), that digest,
  the inputs and the chained digests of the variable-length hash, and the last block.
- BLAKE2b: the state, the message block in bytes and in words, the work vector and the digest in bytes.
- bcrypt: the Blowfish subkeys and S-boxes, the key with its terminating zero, the words of the key and the
  salt that the key setup reads, and the encrypted magic text.
- PBKDF2: the key, the digest of a password longer than 64 bytes, both padded keys, the `THashSHA2` records
  of the inner and outer hash after every HMAC, the inner digest, every intermediate value U and every
  output block. `THashSHA2` keeps its buffer and state inside the record, so clearing the record clears
  them.
- `TPasswordHash`: the UTF-8 copy of the password and the hash that `Verify` computes.
- `TPasswordPeppers`: its copies of the secrets, when the object is freed.
- `TAes256GcmEncryption` and `TPasswordEncryption`: the UTF-8 copy of a password or of a text to encrypt,
  the decrypted bytes behind `TryDecryptString`, and the key and the commitment that Argon2id derives from a
  password.

A test replaces the memory manager while Argon2, PBKDF2, `TPasswordHash` and `TPasswordEncryption.TryDecrypt`
run and checks that no heap block they release still holds the password, the pepper, the derived key or an
intermediate chain value.

What it does not do:

- No measurement backs the constant-time claim. It rests on how the source is written, and a compiler is
  free to turn such code into something else.
- bcrypt looks up the Blowfish S-boxes with indexes that depend on the password, and Argon2id reads memory
  at addresses that depend on the password after its first half pass. Both follow from how these algorithms
  are defined.
- A Delphi `string` cannot be wiped reliably. The password or text you pass in, the text that
  `TryDecryptString` returns, and the key you hold in a `TBytes`, stay in memory until you overwrite them or
  the memory is reused. Call `TByteArrays.Wipe` on your own key buffers and on decrypted bytes when you are
  done with them.
- The stack and the registers are not wiped. Single local values, the intermediate values of the bitsliced
  S-box and of the GHASH multiplication, temporary copies that the compiler makes of a record, and the
  message schedule and working variables inside the SHA-256 compression of `System.Hash` can stay on the
  stack until the next call reuses it.
- Memory is not locked, so the operating system can write it to the page file or to a crash dump.
## Testing

The test project is `tests\Crypto4D.Tests.dproj`, a DUnitX console application. The Debug configuration
has overflow and range checking switched on.

The tests were run with Delphi 13, as Debug and as Release build, for Win32, Win64 and Linux64, and on
Win32 and Win64 also as Release build with overflow and range checking switched on. The Linux64
build was made with the SDK of Ubuntu 24.04 and run on Ubuntu 24.04. No other Delphi version
and no other platform was run. [CONTRIBUTING.md](CONTRIBUTING.md) says how to build and run them.

What the tests cover:

- [Wycheproof](https://github.com/C2SP/wycheproof) test vectors for ECDSA P-256 with SHA-256 (DER and
  P1363), Ed25519 and RSA PKCS#1 v1.5 with SHA-256 for 2048, 3072, 4096 and 8192 bit keys. Every `valid`
  vector must verify and every `invalid` vector must be rejected.
- The Ed25519 test vectors of RFC 8032 section 7.1.
- The 914 Ed25519 vectors of [C2SP CCTV](https://github.com/C2SP/CCTV/tree/main/ed25519), which cover the
  edge cases of the public key and of `R`. Crypto4D rejects every vector with the flag `low_order_A`,
  `non_canonical_A`, `non_canonical_R` or `low_order_residue` and accepts the other 86.
- The 12 cases of [ed25519-speccheck](https://github.com/novifinancial/ed25519-speccheck). Crypto4D accepts
  cases 2 and 3 and rejects the other ten; `tests\vectors\ed25519-speccheck\SOURCE.md` gives the reason
  per case.
- The 1,024 signatures of the regression test `sign.input` from ed25519.cr.yp.to. All verify, and none
  verifies after one bit of the signature is flipped.
- NIST CAVP signature verification vectors: 15 for ECDSA with P-256 and SHA-256, and 35 for RSA PKCS#1 v1.5
  with SHA-256 and a 2048 or 3072 bit modulus.
- 52 pairs of a certificate and its issuer certificate from
  [x509-limbo](https://github.com/C2SP/x509-limbo), with the outcome of the Python package `cryptography` as
  expectation. The selection includes signatures that do not match, algorithms and key sizes that Crypto4D
  does not support, and a P-256 key with explicit curve parameters, which Crypto4D rejects.
- A cross-check against OpenSSL: 2,960 cases with keys and signatures made by OpenSSL. About half are
  damaged by flipping one bit in the signature, the message or the public key. OpenSSL decides the
  expected outcome of every case.
- Big integer arithmetic against results computed by an independent arbitrary-precision implementation,
  including divisions that need the rare add-back step of Knuth's algorithm D.
- X.509 certificates made by OpenSSL, compared with what OpenSSL reports about them, plus damaged and
  truncated variants.
- Sizes beyond 2^31: a 4 GiB message, a 2 GiB DER element, an RSA modulus of more than 2^32 bits and an
  AES-GCM message of more than 2^32 bits, checked against OpenSSL.
- AES: the three example vectors of FIPS 197 appendix C.
- AES-GCM: the 2,250 NIST CAVP vectors with a 96 bit nonce and a 128 bit tag, for keys of 128, 192 and 256
  bits. The 1,673 authentic ones must seal to the same bytes and open to the same plaintext, and the 577
  with a wrong tag must be rejected. Also the 197 Wycheproof AES-GCM vectors with those two lengths, and
  375 messages sealed by OpenSSL through the Python package `cryptography`, up to 70,001 bytes long.
- AES-GCM and `TAes256GcmEncryption`: a message with any single bit flipped is rejected.
- BLAKE2b: the vector of RFC 7693 appendix A, the 256 unkeyed known answers of the BLAKE2 reference
  repository and 84 digests of other lengths computed by Python.
- Argon2: the three test vectors of RFC 9106 section 5, the example with a secret of the PHC string format, and
  186 cases computed by OpenSSL for the three variants, from 8 KiB up to 19 MiB of memory, with 1 up to 4
  lanes.
- bcrypt: the 12 entries of the test table of crypt_blowfish that are plain bcrypt, and 48 hash strings
  made by the Python package `bcrypt`.
- PBKDF2-HMAC-SHA-256: the 60 Wycheproof vectors, which include those of RFC 7914, and 211 cases computed
  by Python, one of them with 600,000 iterations.
- Password hash strings: 27 Argon2id strings made by `cryptography` and the bcrypt strings above must
  verify with the right password and must not verify with another one. 39 damaged or unsupported strings,
  and a string of more than 4,096 characters, must be rejected.
- Peppers: 27 Argon2id strings made by `cryptography` with secrets of 16, 32 and 64 bytes must verify, once
  their key id is added, with the right password and secret only. Every outcome of the table under
  [Peppers](#peppers), 18 malformed key ids and parameter lists, a key id that is removed, added or changed,
  replacing a pepper on two servers step by step, and several threads that share one object.
- Limits: for each limit, a hash or a message exactly at the limit is accepted and one step outside it is
  turned down with `OutsideLimits`, also for an Argon2 hash that asks for 2 TiB, which would raise
  `EOutOfMemory` if it were computed.
- Encrypting with a password: the round trip, a wrong password, a changed byte in every field of the
  format, a message whose tag is valid but whose key commitment belongs to another password, unknown
  versions, parameters above the limits and below the minimum, messages that are too short, Base64 that is
  not exact and a plaintext that is not UTF-8, each with the outcome it reports.
- Wiping: the heap check described under [Secrets and side channels](#secrets-and-side-channels).
- Base64 of password hash strings: encoding of all 64 values, decoding of every one of the 65,536 UTF-16
  code units for both alphabets, and rejecting bits after the last byte.
- Base64url: the vectors of RFC 4648 section 10, the two characters that differ from Base64, and rejecting
  padding, `+`, `/`, white space, impossible lengths and bits after the last byte.
- PKCE: the example of RFC 7636 appendix B, every verifier length from 43 up to 128, and the characters a
  verifier may and may not hold.
- JWS: the RS256 and ES256 examples of RFC 7515 appendix A.2 and A.3 with their keys as JWK, also with a
  changed payload and with a flipped signature bit. 15 tokens signed by the Python package `cryptography`
  under their own headers, among them `alg` set to `none`, an HMAC made with the public RSA key as `HS256`,
  a `crit` header, a `kid` of a key of another type, another `alg` or another `use`, an RSA key of 1024
  bits, a DER signature for ES256, a header that names `alg` twice, and a token signed with an attacker's
  RSA key that carries that key as `jwk` in its header (it verifies with that key and not with the set);
  each must give its outcome. Also tokens with two or four parts, padding, characters outside the
  alphabet, headers that are not UTF-8 or not JSON, nested too deep, with raw control characters or unpaired
  surrogates, ES256 signatures of other lengths and a token over the maximum length. The `typ` comparison
  with and without `application/` and in other case.
- JWK Set: the keys of RFC 7515, 25 kinds of unusable keys that must be left out (7 of them about
  `key_ops`), keys whose `key_ops` holds `verify`, sets that are not JSON or have duplicate names, and the
  limits on size, number of keys and nesting.
- JWT claims: each check at the edge of the leeway and one second beyond it, `aud` as string and array,
  `typ` from a verified token, 19 kinds of malformed claims, and options that were not made by `Create`,
  have a leeway outside 0 up to 3600 seconds or an empty issuer or audience without a skip flag.

The vectors are in `tests\vectors`. Every folder there has a `SOURCE.md` that says where the data comes
from.

### Wycheproof vectors with the result "acceptable"

Wycheproof marks a vector `acceptable` when a library may accept or reject it. Crypto4D decides per flag:

| Flag | Vectors | Crypto4D | Reason |
|------|---------|----------|--------|
| `MissingNull` (RSA) | 4 | rejects | The `DigestInfo` has no `NULL` parameter. Wycheproof calls these signatures invalid but tolerated by some legacy libraries. Crypto4D compares against the one correct encoding. |
| `SmallOrderPublicKey` (Ed25519) | 8 | rejects | The public key is one of the eight points of small order. Crypto4D rejects such keys. |
| `MixedOrderPublicKey` (Ed25519) | 21 | accepts all 21 | The public key has a torsion component but is not of small order, so Crypto4D does not reject the key. Each of these signatures also satisfies the equation without the cofactor, which an independent implementation confirmed (see `tests\vectors\wycheproof\SOURCE.md`). |

## License

MIT, see [LICENSE](LICENSE).

`src\Crypto4D.Aes.pas` is a translation of code from BearSSL, copyright (c) 2016 Thomas Pornin, which is
also under the MIT license. The unit starts with its copyright and permission notice.

Test vectors from other projects keep their own license. The vectors in `tests\vectors\wycheproof`,
`tests\vectors\ed25519-speccheck` and `tests\vectors\x509-limbo` are licensed under the Apache License
2.0 and those in `tests\vectors\cctv` under a BSD 3-Clause license; each of these folders has a `LICENSE`
file. `SOURCE.md` in `tests\vectors\ed25519-cr-yp-to`, `tests\vectors\nist-cavp`, `tests\vectors\blake2`,
`tests\vectors\crypt-blowfish` and `tests\vectors\rfc7515` states the terms of those vectors.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and, for reporting a vulnerability, [SECURITY.md](SECURITY.md).
