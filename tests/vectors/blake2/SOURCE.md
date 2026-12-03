# BLAKE2b known answers

`blake2b_unkeyed_kat.json` is taken from `testvectors/blake2-kat.json` of the BLAKE2 reference repository,
<https://github.com/BLAKE2/BLAKE2>, at commit `ed1974ea83433eba7b2d95c5dcd9ac33cb847913`. The source file
has the SHA-256 hash `5031ac14800798ae15cee79c04d65e326a575f2c968c7e2846a79bd07a1c0e61`.

The source holds 512 entries for each of six functions. The conversion keeps the 256 entries with
`"hash": "blake2b"` and an empty `key`, in the order of the source, and of each entry only `in` and `out`:
the message and its 64 byte digest in hexadecimal. The keyed entries are left out, because Crypto4D has
BLAKE2b without a key. No value was changed.

## Terms

The README of the repository states that its content is triple-licensed under CC0 1.0, the OpenSSL Licence
or the Apache Public License 2.0, at the choice of the user. This copy is used under
[CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).
