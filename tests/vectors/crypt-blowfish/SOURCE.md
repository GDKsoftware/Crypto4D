# bcrypt test table of crypt_blowfish

`bcrypt.json` is taken from the table `tests` in `wrapper.c` of crypt_blowfish by Solar Designer,
<https://github.com/openwall/crypt_blowfish>, at commit `3354bb81eea489e972b0a7c63231514ab34f73a0`. The
source file has the SHA-256 hash `b790d2d5ac7dbd52bebeb8f2bd9e2b5a4f8d84bb8d23595d2f9f8f88f72c3ad4`.

Every entry of the table is a hash string and the key that it belongs to, as a C string. The conversion
keeps `hash` as it is and writes `key` as the bytes of the C string in hexadecimal, without the closing
zero byte. bcrypt hashes the key followed by one zero byte, cut off at 72 bytes.

The table has 35 entries; 12 are kept:

- every entry whose hash starts with `$2b$` or `$2y$`, 7 in all. Both prefixes stand for bcrypt as it was
  specified, also for keys with bytes of 128 and higher.
- the 5 entries whose hash starts with `$2a$` and whose key holds only bytes below 128. For such keys
  `$2a$` gives the same result as `$2b$`.

Left out:

- the 8 entries with `$2x$`, which reproduces the sign extension bug of old crypt_blowfish versions.
  Crypto4D does not support `$2x$`.
- the 8 entries with `$2a$` and a key with bytes of 128 and higher. crypt_blowfish adds a countermeasure
  to `$2a$` that changes the hash of some of those keys on purpose, so they are not all plain bcrypt.
- the 7 entries that test the error handling of `crypt` with an invalid setting, such as a cost of 3 or
  32 and a prefix of `$2c$`.

No value was changed.

## Terms

`wrapper.c` states:

> Written by Solar Designer <solar at openwall.com> in 2000-2014. No copyright is claimed, and the software
> is hereby placed in the public domain. In case this attempt to disclaim copyright and place the software
> in the public domain is deemed null and void, then the software is Copyright (c) 2000-2014 Solar Designer
> and it is hereby released to the general public under the following terms:
>
> Redistribution and use in source and binary forms, with or without modification, are permitted.
>
> There's ABSOLUTELY NO WARRANTY, express or implied.
