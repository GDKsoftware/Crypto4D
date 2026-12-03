unit Crypto4D.PasswordHash.Verification;

interface

type
  {$SCOPEDENUMS ON}
  /// <summary>
  ///   The outcome of checking a password against a stored hash.
  /// </summary>
  /// <remarks>
  ///   Match: the password is right. Mismatch: the password is wrong. Unsupported: the stored hash is damaged,
  ///   is not a format that Crypto4D reads, or has parameters outside the limits of its algorithm.
  ///   ExceedsLimits: the stored hash is well formed, but its cost is above the TPasswordHashLimits that were
  ///   passed; nothing was computed.
  /// </remarks>
  TPasswordVerification = (Match, Mismatch, Unsupported, ExceedsLimits);
  {$SCOPEDENUMS OFF}

  TPasswordVerificationHelper = record helper for TPasswordVerification
    /// <summary>
    ///   Match when IsMatch is True, otherwise Mismatch.
    /// </summary>
    class function FromComparison(const IsMatch: Boolean): TPasswordVerification; static;
  end;

implementation

class function TPasswordVerificationHelper.FromComparison(const IsMatch: Boolean): TPasswordVerification;
begin
  if IsMatch then
    Result := TPasswordVerification.Match
  else
    Result := TPasswordVerification.Mismatch;
end;

end.
