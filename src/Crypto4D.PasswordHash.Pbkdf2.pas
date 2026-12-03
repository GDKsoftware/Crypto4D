unit Crypto4D.PasswordHash.Pbkdf2;

interface

uses
  System.SysUtils,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordHash.VerificationOutcome;

type
  /// <summary>
  ///   PBKDF2-HMAC-SHA-256 password hash strings in the PHC string format:
  ///   "$pbkdf2-sha256$i=600000,l=32$salt$hash". TPasswordHash is the class to use; this one makes, reads and
  ///   verifies the PBKDF2 strings for it.
  /// </summary>
  TPbkdf2PasswordHash = class
  private
    const
      Pbkdf2Identifier  = 'pbkdf2-sha256';
      HashFormat        = '$%s$i=%d,l=%d$%s$%s';
      FieldCount        = 5;
      ParametersField   = 2;
      SaltField         = 3;
      HashField         = 4;
      ParameterCount    = 2;
      MinimumIterations = 1;
      IterationsPrefix  = 'i=';
      LengthPrefix      = 'l=';

    class function TryParse(const Fields: TArray<string>;
                            out Iterations: Integer;
                            out Salt, Expected: TBytes): Boolean; static;
    class function TryParseParameters(const Text: string; out Iterations, StatedHashSize: Integer): Boolean; static;
    class function Compare(const Password: string;
                           const Iterations: Integer;
                           const Salt, Expected: TBytes): TPasswordVerificationOutcome; static;

  public
    const
      SaltSize          = 16;
      HashSize          = 32;
      DefaultIterations = 600000;

    /// <summary>
    ///   Hashes a password with PBKDF2-HMAC-SHA-256 under a fresh random salt.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">Iterations is smaller than 1.</exception>
    class function Hash(const Password: string; const Iterations: Integer): string; static;

    /// <summary>
    ///   True for "pbkdf2-sha256".
    /// </summary>
    class function IsIdentifier(const Identifier: string): Boolean; static;

    /// <summary>
    ///   Checks a password against the fields of a PBKDF2 hash string. Only a hash of 32 bytes (l=32) is
    ///   supported, the length that SHA-256 gives in one block.
    /// </summary>
    class function Verify(const Password: string;
                          const Fields: TArray<string>;
                          const Limits: TPasswordHashLimits): TPasswordVerificationOutcome; static;
  end;

implementation

uses
  Crypto4D.Bytes,
  Crypto4D.Random,
  Crypto4D.Pbkdf2,
  Crypto4D.PasswordHash.Fields,
  Crypto4D.PasswordHash.Encoding;

class function TPbkdf2PasswordHash.Hash(const Password: string; const Iterations: Integer): string;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const Salt     = TCryptoRandom.Bytes(SaltSize);
    const Derived  = TPbkdf2HmacSha256.Derive(PasswordBytes, Salt, Iterations, HashSize);
    const SaltText = TPasswordHashEncoding.Encode(Salt);
    const HashText = TPasswordHashEncoding.Encode(Derived);

    Result := Format(HashFormat, [Pbkdf2Identifier, Iterations, HashSize, SaltText, HashText]);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

class function TPbkdf2PasswordHash.IsIdentifier(const Identifier: string): Boolean;
begin
  Result := (Identifier = Pbkdf2Identifier);
end;

class function TPbkdf2PasswordHash.Verify(const Password: string;
                                          const Fields: TArray<string>;
                                          const Limits: TPasswordHashLimits): TPasswordVerificationOutcome;
begin
  var Iterations: Integer;
  var Salt: TBytes;
  var Expected: TBytes;
  const IsWellFormed = TryParse(Fields, Iterations, Salt, Expected);
  if not IsWellFormed then
    Exit(TPasswordVerificationOutcome.Unsupported);

  const IsWithinLimits = Limits.AllowsPbkdf2(Iterations);
  if not IsWithinLimits then
    Exit(TPasswordVerificationOutcome.OutsideLimits);

  Result := Compare(Password, Iterations, Salt, Expected);
end;

class function TPbkdf2PasswordHash.TryParse(const Fields: TArray<string>;
                                            out Iterations: Integer;
                                            out Salt, Expected: TBytes): Boolean;
begin
  Iterations := 0;
  Salt       := nil;
  Expected   := nil;

  const HasAllFields = (Length(Fields) = FieldCount);
  if not HasAllFields then
    Exit(False);

  var StatedHashSize: Integer;
  const IsWellFormed = (TryParseParameters(Fields[ParametersField], Iterations, StatedHashSize) and
                        TPasswordHashEncoding.TryDecodeSaltAndHash(Fields[SaltField],
                                                                   Fields[HashField],
                                                                   Salt,
                                                                   Expected));
  if not IsWellFormed then
    Exit(False);

  const HasSupportedSize = ((StatedHashSize = HashSize) and (Length(Expected) = HashSize));
  Result := HasSupportedSize and (Iterations >= MinimumIterations);
end;

class function TPbkdf2PasswordHash.TryParseParameters(const Text: string;
                                                      out Iterations, StatedHashSize: Integer): Boolean;
begin
  Iterations     := 0;
  StatedHashSize := 0;

  const Parts       = Text.Split([TPasswordHashFields.ParameterSeparator]);
  const HasTwoParts = (Length(Parts) = ParameterCount);
  if not HasTwoParts then
    Exit(False);

  Result := TPasswordHashFields.TryParsePrefixedNumber(Parts[0], IterationsPrefix, Iterations) and
            TPasswordHashFields.TryParsePrefixedNumber(Parts[1], LengthPrefix, StatedHashSize);
end;

class function TPbkdf2PasswordHash.Compare(const Password: string;
                                           const Iterations: Integer;
                                           const Salt, Expected: TBytes): TPasswordVerificationOutcome;
begin
  Result := TPasswordVerificationOutcome.Compare(Password,
                                                 Expected,
                                                 function(const PasswordBytes: TBytes): TBytes
                                                 begin
                                                   Result := TPbkdf2HmacSha256.Derive(PasswordBytes,
                                                                                      Salt,
                                                                                      Iterations,
                                                                                      HashSize);
                                                 end);
end;

end.
