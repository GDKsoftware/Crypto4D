unit Crypto4D.Jwt.ValidationOutcome;

interface

type
  {$SCOPEDENUMS ON}
  /// <summary>
  ///   The outcome of checking the claims of a JWT against TJwtValidationOptions.
  /// </summary>
  /// <remarks>
  ///   Valid: every check passed. MissingExpiration: the token has no "exp" and the options require one.
  ///   Expired: the time is at or after "exp" plus the leeway. NotYetValid: the time is before "nbf" minus the
  ///   leeway. IssuedInFuture: "iat" lies further in the future than the leeway. WrongIssuer: "iss" is absent
  ///   or differs from the expected issuer. WrongAudience: "aud" is absent or does not contain the expected
  ///   audience. WrongType: the "typ" header is absent or differs from the expected type.
  /// </remarks>
  TJwtValidationOutcome = (Valid, MissingExpiration, Expired, NotYetValid, IssuedInFuture, WrongIssuer,
                           WrongAudience, WrongType);
  {$SCOPEDENUMS OFF}

implementation

end.
