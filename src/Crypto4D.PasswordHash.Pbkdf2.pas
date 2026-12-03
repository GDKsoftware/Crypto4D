unit Crypto4D.PasswordHash.Pbkdf2;

interface

uses
  System.SysUtils,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordHash.Verification;

type
  /// <summary>
  ///   PBKDF2-HMAC-SHA-256 password hash strings in the PHC string format:
  ///   "$pbkdf2-sha256$i=600000,l=32$salt$hash". TPasswordHash is the class to use; this one makes, reads and
  ///   verifies the PBKDF2 strings for it.
  /// </summary>
  TPbkdf2PasswordHash = class
  private
    const
      Identifier       = 'pbkdf2-sha256';
      HashFormat       = '$%s$i=%d,l=%d$%s$%s';
      FieldCount       = 5;
      ParameterCount   = 2;
      IterationsPrefix = 'i=';
      LengthPrefix     = 'l=';

    class function TryParse(const Fields: TArray<string>; out Iterations: Integer; out Salt, Expected: TBytes): Boolean; static;
    class function TryParseParameters(const Text: string; out Iterations, HashSize: Integer): Boolean; static;
    class function Compare(const Password: string; const Iterations: Integer; const Salt, Expected: TBytes): TPasswordVerification; static;

  public
    const
      DefaultIterations = 600000;

    /// <summary>
    ///   Hashes a password with PBKDF2-HMAC-SHA-256 under a fresh random salt.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">Iterations is smaller than 1.</exception>
    class function Hash(const Password: string; const Iterations: Integer): string; static;

    /// <summary>
    ///   True for "pbkdf2-sha256".
    /// </summary>
    class function IsIdentifier(const Text: string): Boolean; static;

    /// <summary>
    ///   Checks a password against the fields of a PBKDF2 hash string.
    /// </summary>
    class function Verify(const Password: string;
                          const Fields: TArray<string>;
                          const Limits: TPasswordHashLimits): TPasswordVerification; static;
  end;

implementation

uses
  Crypto4D.Bytes,
  Crypto4D.Random,
  Crypto4D.Pbkdf2,
  Crypto4D.PasswordHash.Fields;

class function TPbkdf2PasswordHash.Hash(const Password: string; const Iterations: Integer): string;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const HashSize = TPasswordHashFields.HashSize;
    const Salt     = TCryptoRandom.Bytes(TPasswordHashFields.SaltSize);
    const Derived  = TPbkdf2HmacSha256.Derive(PasswordBytes, Salt, Iterations, HashSize);
    const SaltText = TPasswordHashFields.Encode(Salt);
    const HashText = TPasswordHashFields.Encode(Derived);

    Result := Format(HashFormat, [Identifier, Iterations, HashSize, SaltText, HashText]);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

class function TPbkdf2PasswordHash.IsIdentifier(const Text: string): Boolean;
begin
  Result := (Text = Identifier);
end;

class function TPbkdf2PasswordHash.Verify(const Password: string;
                                          const Fields: TArray<string>;
                                          const Limits: TPasswordHashLimits): TPasswordVerification;
begin
  var Iterations: Integer;
  var Salt: TBytes;
  var Expected: TBytes;
  const IsWellFormed = TryParse(Fields, Iterations, Salt, Expected);
  if not IsWellFormed then
    Exit(TPasswordVerification.Unsupported);

  const IsWithinLimits = Limits.AllowsPbkdf2(Iterations);
  if not IsWithinLimits then
    Exit(TPasswordVerification.ExceedsLimits);

  Result := Compare(Password, Iterations, Salt, Expected);
end;

class function TPbkdf2PasswordHash.TryParse(const Fields: TArray<string>; out Iterations: Integer; out Salt, Expected: TBytes): Boolean;
begin
  Iterations := 0;
  Salt       := nil;
  Expected   := nil;

  const HasAllFields = (Length(Fields) = FieldCount);
  if not HasAllFields then
    Exit(False);

  var StatedHashSize: Integer;
  const IsWellFormed = (TryParseParameters(Fields[2], Iterations, StatedHashSize) and
                        TPasswordHashFields.TryDecodeSaltAndHash(Fields[3], Fields[4], Salt, Expected));
  if not IsWellFormed then
    Exit(False);

  const HasStatedSize = (StatedHashSize = Length(Expected));
  Result := HasStatedSize and (Iterations >= 1);
end;

class function TPbkdf2PasswordHash.TryParseParameters(const Text: string; out Iterations, HashSize: Integer): Boolean;
begin
  Iterations := 0;
  HashSize   := 0;

  const Parts       = Text.Split([TPasswordHashFields.ParameterSeparator]);
  const HasTwoParts = (Length(Parts) = ParameterCount);
  if not HasTwoParts then
    Exit(False);

  Result := TPasswordHashFields.TryParsePrefixedNumber(Parts[0], IterationsPrefix, Iterations) and
            TPasswordHashFields.TryParsePrefixedNumber(Parts[1], LengthPrefix, HashSize);
end;

class function TPbkdf2PasswordHash.Compare(const Password: string; const Iterations: Integer; const Salt, Expected: TBytes): TPasswordVerification;
begin
  const ExpectedSize  = Length(Expected);
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const Actual  = TPbkdf2HmacSha256.Derive(PasswordBytes, Salt, Iterations, Integer(ExpectedSize));
    const IsMatch = TByteArrays.AreEqual(Expected, Actual);
    Result := TPasswordVerification.FromComparison(IsMatch);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

end.
