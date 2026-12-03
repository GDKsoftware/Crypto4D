# Coding rules

Crypto4D follows the GDK Delphi coding rules. The cryptographic code departs from a few of them on purpose.
This file lists those exceptions; everything else applies as written.

## Exceptions

- **`var` parameters for state that changes in place.** The inner loops of AES (`Crypto4D.Aes`), GHASH
  (`Crypto4D.Ghash`), Argon2, BLAKE2b and bcrypt pass their state, a block or a pair of words as a `var`
  parameter and change it where it is. Returning a copy of up to 1 KiB per call costs too much in these
  loops. `Crypto4D.Pbkdf2` passes a `THashSHA2` record as `var` to overwrite it with zeros. Overrides: never
  use `var` parameters.
- **Names from the specification.** Code that follows a specification or a reference implementation keeps
  its names, so that it can be compared with the source line by line: the sixteen words `A` up to `P` and
  `Mix(A, B, C, D)` of Argon2 and BLAKE2b, the names of BearSSL in the AES translation, and `X0`, `Y14`,
  `T27` and so on in the S-box circuit of Boyar and Peralta. Overrides: descriptive role names.
- **Global `external` declarations.** `BCryptGenRandom` on Windows and `getrandom` on Linux are declared as
  global functions in the implementation section of `Crypto4D.Random`. An external routine cannot be a
  class method. Overrides: no global functions.
- **Signatures set by the RTL.** The memory manager hooks of the test helper `TFreedMemoryScanner` take
  value parameters, because `TMemoryManagerEx` prescribes the signature. Overrides: `const` for all
  parameters.
- **Documentation comments.** Public types and routines have `///` XML documentation, which the IDE shows
  as help, and `src\Crypto4D.Aes.pas` starts with the copyright and permission notice of BearSSL. There are
  no other comments. Overrides: no comments.
- **No Spring4D.** The library depends on the RTL only. Overrides: use Spring4D collections.
