unit Crypto4D.PasswordHash.VerificationOutcome;

interface

uses
  System.SysUtils;

type
  {$SCOPEDENUMS ON}
  /// <summary>
  ///   The outcome of checking a password against a stored hash.
  /// </summary>
  /// <remarks>
  ///   Match: the password is right. Mismatch: the password is wrong. Unsupported: the stored hash is damaged,
  ///   is not a format that Crypto4D reads, or has parameters outside the limits of its algorithm.
  ///   OutsideLimits: the stored hash is well formed, but its cost is outside the TPasswordHashLimits that were
  ///   passed; nothing was computed.
  /// </remarks>
  TPasswordVerificationOutcome = (Match, Mismatch, Unsupported, OutsideLimits);
  {$SCOPEDENUMS OFF}

  /// <summary>
  ///   Computes a hash of the UTF-8 bytes of a password, for TPasswordVerificationOutcome.Compare.
  /// </summary>
  TPasswordDerivation = reference to function(const PasswordBytes: TBytes): TBytes;

  TPasswordVerificationOutcomeHelper = record helper for TPasswordVerificationOutcome
    /// <summary>
    ///   Match when IsMatch is True, otherwise Mismatch.
    /// </summary>
    class function FromComparison(const IsMatch: Boolean): TPasswordVerificationOutcome; static;

    /// <summary>
    ///   Derives a hash from the UTF-8 bytes of Password and compares it with Expected without stopping at the
    ///   first difference. The UTF-8 bytes and the derived hash are overwritten with zeros afterwards.
    /// </summary>
    /// <returns>Match or Mismatch.</returns>
    class function Compare(const Password: string;
                           const Expected: TBytes;
                           const Derive: TPasswordDerivation): TPasswordVerificationOutcome; static;
  end;

implementation

uses
  Crypto4D.Bytes;

class function TPasswordVerificationOutcomeHelper.FromComparison(const IsMatch: Boolean): TPasswordVerificationOutcome;
begin
  if IsMatch then
    Result := TPasswordVerificationOutcome.Match
  else
    Result := TPasswordVerificationOutcome.Mismatch;
end;

class function TPasswordVerificationOutcomeHelper.Compare(
  const Password: string;
  const Expected: TBytes;
  const Derive: TPasswordDerivation): TPasswordVerificationOutcome;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  var Actual: TBytes := nil;
  try
    Actual := Derive(PasswordBytes);

    const IsMatch = TByteArrays.AreEqual(Expected, Actual);
    Result := FromComparison(IsMatch);
  finally
    TByteArrays.Wipe(Actual);
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

end.
