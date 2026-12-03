unit Crypto4D.PasswordHash.Argon2;

interface

uses
  System.SysUtils,
  Crypto4D.Argon2.Variant,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordHash.Verification;

type
  /// <summary>
  ///   Argon2 password hash strings in the PHC string format: "$argon2id$v=19$m=19456,t=2,p=1$salt$hash".
  ///   TPasswordHash is the class to use; this one makes, reads and verifies the Argon2 strings for it.
  /// </summary>
  TArgon2PasswordHash = class
  private
    const
      Identifiers: array [TArgon2Variant] of string = ('argon2d', 'argon2i', 'argon2id');
      Version           = 'v=19';
      HashFormat        = '$%s$%s$m=%d,t=%d,p=%d$%s$%s';
      FieldCount        = 6;
      ParameterCount    = 3;
      MemoryPrefix      = 'm=';
      PassesPrefix      = 't=';
      ParallelismPrefix = 'p=';

    class function TryParse(const Fields: TArray<string>;
                            out Variant: TArgon2Variant;
                            out Parameters: TArgon2Parameters;
                            out Salt, Expected: TBytes): Boolean; static;
    class function TryParseVariant(const Identifier: string; out Variant: TArgon2Variant): Boolean; static;
    class function TryParseParameters(const Text: string; out Parameters: TArgon2Parameters): Boolean; static;
    class function Compare(const Password: string;
                           const Variant: TArgon2Variant;
                           const Parameters: TArgon2Parameters;
                           const Salt, Expected: TBytes): TPasswordVerification; static;

  public
    /// <summary>
    ///   Hashes a password with Argon2id under a fresh random salt.
    /// </summary>
    class function Hash(const Password: string; const Parameters: TArgon2Parameters): string; static;

    /// <summary>
    ///   True for "argon2id", "argon2i" and "argon2d".
    /// </summary>
    class function IsIdentifier(const Identifier: string): Boolean; static;

    /// <summary>
    ///   Checks a password against the fields of an Argon2 hash string.
    /// </summary>
    class function Verify(const Password: string;
                          const Fields: TArray<string>;
                          const Limits: TPasswordHashLimits): TPasswordVerification; static;

    /// <summary>
    ///   True when the fields are not an Argon2id version 19 hash, or use less memory or fewer passes than Wanted.
    /// </summary>
    class function NeedsRehash(const Fields: TArray<string>; const Wanted: TArgon2Parameters): Boolean; static;
  end;

implementation

uses
  Crypto4D.Bytes,
  Crypto4D.Random,
  Crypto4D.Argon2,
  Crypto4D.PasswordHash.Fields;

class function TArgon2PasswordHash.Hash(const Password: string; const Parameters: TArgon2Parameters): string;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const Salt     = TCryptoRandom.Bytes(TPasswordHashFields.SaltSize);
    const Derived  = TArgon2.Derive(TArgon2Variant.Argon2id, PasswordBytes, Salt, Parameters, TPasswordHashFields.HashSize);
    const SaltText = TPasswordHashFields.Encode(Salt);
    const HashText = TPasswordHashFields.Encode(Derived);

    Result := Format(HashFormat,
                     [Identifiers[TArgon2Variant.Argon2id],
                      Version,
                      Parameters.MemoryKiB,
                      Parameters.Passes,
                      Parameters.Parallelism,
                      SaltText,
                      HashText]);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

class function TArgon2PasswordHash.IsIdentifier(const Identifier: string): Boolean;
begin
  var Variant: TArgon2Variant;
  Result := TryParseVariant(Identifier, Variant);
end;

class function TArgon2PasswordHash.Verify(const Password: string;
                                          const Fields: TArray<string>;
                                          const Limits: TPasswordHashLimits): TPasswordVerification;
begin
  var Variant: TArgon2Variant;
  var Parameters: TArgon2Parameters;
  var Salt: TBytes;
  var Expected: TBytes;
  const IsWellFormed = TryParse(Fields, Variant, Parameters, Salt, Expected);
  if not IsWellFormed then
    Exit(TPasswordVerification.Unsupported);

  const IsWithinLimits = Limits.AllowsArgon2(Parameters);
  if not IsWithinLimits then
    Exit(TPasswordVerification.ExceedsLimits);

  Result := Compare(Password, Variant, Parameters, Salt, Expected);
end;

class function TArgon2PasswordHash.NeedsRehash(const Fields: TArray<string>; const Wanted: TArgon2Parameters): Boolean;
begin
  const IsArgon2id19 = ((Length(Fields) = FieldCount) and
                        Fields[0].IsEmpty and
                        (Fields[1] = Identifiers[TArgon2Variant.Argon2id]) and
                        (Fields[2] = Version));
  if not IsArgon2id19 then
    Exit(True);

  var Parameters: TArgon2Parameters;
  if not TryParseParameters(Fields[3], Parameters) then
    Exit(True);

  Result := (Parameters.MemoryKiB < Wanted.MemoryKiB) or (Parameters.Passes < Wanted.Passes);
end;

class function TArgon2PasswordHash.TryParse(const Fields: TArray<string>;
                                            out Variant: TArgon2Variant;
                                            out Parameters: TArgon2Parameters;
                                            out Salt, Expected: TBytes): Boolean;
begin
  Variant    := TArgon2Variant.Argon2id;
  Parameters := Default(TArgon2Parameters);
  Salt       := nil;
  Expected   := nil;

  const HasAllFields = ((Length(Fields) = FieldCount) and (Fields[2] = Version));
  if not HasAllFields then
    Exit(False);

  const IsWellFormed = (TryParseVariant(Fields[1], Variant) and
                        TryParseParameters(Fields[3], Parameters) and
                        TPasswordHashFields.TryDecodeSaltAndHash(Fields[4], Fields[5], Salt, Expected));
  if not IsWellFormed then
    Exit(False);

  const HasSaltSize = (Length(Salt) >= TArgon2.MinimumSaltSize);
  Result := Parameters.IsValid and HasSaltSize;
end;

class function TArgon2PasswordHash.TryParseVariant(const Identifier: string; out Variant: TArgon2Variant): Boolean;
begin
  Variant := TArgon2Variant.Argon2id;
  for var Candidate := Low(TArgon2Variant) to High(TArgon2Variant) do
  begin
    const IsMatch = (Identifiers[Candidate] = Identifier);
    if IsMatch then
    begin
      Variant := Candidate;
      Exit(True);
    end;
  end;

  Result := False;
end;

class function TArgon2PasswordHash.TryParseParameters(const Text: string; out Parameters: TArgon2Parameters): Boolean;
begin
  Parameters := Default(TArgon2Parameters);

  const Parts         = Text.Split([TPasswordHashFields.ParameterSeparator]);
  const HasThreeParts = (Length(Parts) = ParameterCount);
  if not HasThreeParts then
    Exit(False);

  Result := TPasswordHashFields.TryParsePrefixedNumber(Parts[0], MemoryPrefix, Parameters.MemoryKiB) and
            TPasswordHashFields.TryParsePrefixedNumber(Parts[1], PassesPrefix, Parameters.Passes) and
            TPasswordHashFields.TryParsePrefixedNumber(Parts[2], ParallelismPrefix, Parameters.Parallelism);
end;

class function TArgon2PasswordHash.Compare(const Password: string;
                                           const Variant: TArgon2Variant;
                                           const Parameters: TArgon2Parameters;
                                           const Salt, Expected: TBytes): TPasswordVerification;
begin
  const ExpectedSize  = Length(Expected);
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const Actual  = TArgon2.Derive(Variant, PasswordBytes, Salt, Parameters, Integer(ExpectedSize));
    const IsMatch = TByteArrays.AreEqual(Expected, Actual);
    Result := TPasswordVerification.FromComparison(IsMatch);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

end.
