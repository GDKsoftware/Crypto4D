# Security policy

## Reporting a vulnerability

Report a vulnerability through GitHub private vulnerability reporting: open the Security tab of this
repository and choose "Report a vulnerability". Do not open a public issue for it.

Say which function is affected and include the input that shows the problem: the public key, the message
and the signature, or the certificate. For encryption and password hashing that is the key, the nonce and
the message, or the password and the hash string. For JSON Web Tokens it is the token, the JWK Set, the
allowed algorithms and the validation options, and for PKCE the verifier and the challenge. Make those up
for the report; do not send a key, a password or a token that is in use.

## Not a vulnerability

A JWS token string is not unique: an ES256 signature has a second valid form with `n - s` in place of `s`,
and a signer can sign the same claims again. Crypto4D accepts both forms, as RFC 7518 does. Code that
detects replays or revokes tokens by their string is wrong; it must use the `jti` claim. See the README.

## Supported versions

Only the latest commit on `main` is supported. A fix lands there; older commits are not patched.

## Audit status

This library has not been audited by an external party. The README describes what the tests cover.
