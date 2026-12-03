unit Crypto4D.Argon2.Variant;

interface

type
  {$SCOPEDENUMS ON}
  /// <summary>
  ///   The three variants of Argon2. Argon2id is the one to use for passwords; the other two exist to verify
  ///   hashes made elsewhere.
  /// </summary>
  TArgon2Variant = (Argon2d, Argon2i, Argon2id);
  {$SCOPEDENUMS OFF}

implementation

end.
