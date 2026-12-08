# RFC 7515 example signatures

`jws.json` holds the two example JWS of RFC 7515 that Crypto4D can verify: appendix A.2 (RS256) and
appendix A.3 (ES256). Each has the compact serialization of the token and the public key as a JWK, copied
from the text of the RFC at https://www.rfc-editor.org/rfc/rfc7515.txt (SHA-256 of the text file:
`ecbf84674118e62526511c1237e1deaa86aada86d25b247623a2a7e04ae62e40`). The line breaks the RFC inserts for
display are removed. `payload` is the decoded payload, which has CR LF line breaks.

The private parts of the keys (`d`, `p`, `q`, `dp`, `dq`, `qi`) are left out, because Crypto4D only
verifies. The Python package `cryptography` 48.0.0 verified both signatures with these keys after the
copy.

The RFC is a work of the IETF Trust; code components in it are licensed under the Simplified BSD License
described in the Trust Legal Provisions.
