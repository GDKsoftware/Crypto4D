unit Crypto4D.Jws.VerificationOutcome;

interface

type
  {$SCOPEDENUMS ON}
  /// <summary>
  ///   The outcome of verifying a JWS in compact serialization.
  /// </summary>
  /// <remarks>
  ///   Verified: the signature is valid. Malformed: the token is too long, does not have exactly three parts,
  ///   a part is not strict base64url, or the header is not a JSON object as TJoseJson reads it, has no "alg"
  ///   string or has a "kid" that is not a string. AlgorithmNotAllowed: the "alg" is not one of the allowed
  ///   algorithms; "none" and the HMAC algorithms never are. UnsupportedCriticalHeader: the header has a "crit"
  ///   member, which names extensions Crypto4D does not understand. NoMatchingKey: no key of the set may
  ///   verify this algorithm under this "kid". AmbiguousKey: more than one key fits. InvalidSignature: the
  ///   signature does not verify with the key, or has the wrong length.
  /// </remarks>
  TJwsVerificationOutcome = (Verified, Malformed, AlgorithmNotAllowed, UnsupportedCriticalHeader, NoMatchingKey,
                             AmbiguousKey, InvalidSignature);
  {$SCOPEDENUMS OFF}

implementation

end.
