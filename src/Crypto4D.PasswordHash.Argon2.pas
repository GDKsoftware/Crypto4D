unit Crypto4D.PasswordHash.Argon2;

interface

uses
  System.SysUtils,
  Crypto4D.Argon2.Variant,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordHash.VerificationOutcome;

type
  /// <summary>
  ///   Argon2 password hash strings in the PHC string format: "$argon2id$v=19$m=19456,t=2,p=1$salt$hash".
  ///   TPasswordHash is the class to use; this one makes, reads and verifies the Argon2 strings for it.
  /// </summary>
  TArgon2PasswordHash = class
  private
    type
      TArgon2Hash = record
        Variant: TArgon2Variant;
        Parameters: TArgon2Parameters;
        Salt: TBytes;
        Expected: TBytes;
      end;

    const
      Identifiers: array [TArgon2Variant] of string = ('argon2d', 'argon2i', 'argon2id');
      Version           = 'v=19';
      HashFormat        = '$%s$%s$m=%d,t=%d,p=%d$%s$%s';
      FieldCount        = 6;
      VersionField      = 2;
      ParametersField   = 3;
      SaltField         = 4;
      HashField         = 5;
      ParameterCount    = 3;
      MemoryPrefix      = 'm=';
      PassesPrefix      = 't=';
      ParallelismPrefix = 'p=';

    class function TryParse(const Fields: TArray<string>; out Hash: TArgon2Hash): Boolean; static;
    class function TryParseVariant(const Identifier: string; out Variant: TArgon2Variant): Boolean; static;
    class function TryParseParameters(const Text: string; out Parameters: TArgon2Parameters): Boolean; static;
    class function Compare(const Password: string;
                           const Hash: TArgon2Hash): TPasswordVerificationOutcome; static;

  public
    const
      SaltSize = 16;
      HashSize = 32;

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
                          const Limits: TPasswordHashLimits): TPasswordVerificationOutcome; static;

    /// <summary>
    ///   True when the fields are not a well formed Argon2id version 19 hash, or use less memory or fewer
    ///   passes than Wanted.
    /// </summary>
    class function NeedsRehash(const Fields: TArray<string>; const Wanted: TArgon2Parameters): Boolean; static;
  end;

implementation

uses
  Crypto4D.Bytes,
  Crypto4D.Random,
  Crypto4D.Argon2,
  Crypto4D.PasswordHash.Fields,
  Crypto4D.PasswordHash.Encoding;

class function TArgon2PasswordHash.Hash(const Password: string; const Parameters: TArgon2Parameters): string;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const Salt     = TCryptoRandom.Bytes(SaltSize);
    const Derived  = TArgon2.Derive(TArgon2Variant.Argon2id, PasswordBytes, Salt, Parameters, HashSize);
    const SaltText = TPasswordHashEncoding.Encode(Salt);
    const HashText = TPasswordHashEncoding.Encode(Derived);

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
                                          const Limits: TPasswordHashLimits): TPasswordVerificationOutcome;
begin
  var Hash: TArgon2Hash;
  const IsWellFormed = TryParse(Fields, Hash);
  if not IsWellFormed then
    Exit(TPasswordVerificationOutcome.Unsupported);

  const IsWithinLimits = Limits.AllowsArgon2(Hash.Parameters);
  if not IsWithinLimits then
    Exit(TPasswordVerificationOutcome.OutsideLimits);

  Result := Compare(Password, Hash);
end;

class function TArgon2PasswordHash.NeedsRehash(const Fields: TArray<string>; const Wanted: TArgon2Parameters): Boolean;
begin
  var Hash: TArgon2Hash;
  const IsWellFormed = TryParse(Fields, Hash);
  if not IsWellFormed then
    Exit(True);

  const IsArgon2id = (Hash.Variant = TArgon2Variant.Argon2id);
  const IsAsStrong = ((Hash.Parameters.MemoryKiB >= Wanted.MemoryKiB) and
                      (Hash.Parameters.Passes >= Wanted.Passes));
  Result := not (IsArgon2id and IsAsStrong);
end;

class function TArgon2PasswordHash.TryParse(const Fields: TArray<string>; out Hash: TArgon2Hash): Boolean;
begin
  Hash := Default(TArgon2Hash);

  const HasAllFields = ((Length(Fields) = FieldCount) and (Fields[VersionField] = Version));
  if not HasAllFields then
    Exit(False);

  Result := TryParseVariant(Fields[TPasswordHashFields.IdentifierField], Hash.Variant) and
            TryParseParameters(Fields[ParametersField], Hash.Parameters) and
            TPasswordHashEncoding.TryDecodeSaltAndHash(Fields[SaltField], Fields[HashField], Hash.Salt, Hash.Expected);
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

  var MemoryKiB: Integer;
  var Passes: Integer;
  var Parallelism: Integer;
  const IsWellFormed = (TPasswordHashFields.TryParsePrefixedNumber(Parts[0], MemoryPrefix, MemoryKiB) and
                        TPasswordHashFields.TryParsePrefixedNumber(Parts[1], PassesPrefix, Passes) and
                        TPasswordHashFields.TryParsePrefixedNumber(Parts[2], ParallelismPrefix, Parallelism));
  if not IsWellFormed then
    Exit(False);

  Result := TArgon2Parameters.TryCreate(MemoryKiB, Passes, Parallelism, Parameters);
end;

class function TArgon2PasswordHash.Compare(const Password: string;
                                           const Hash: TArgon2Hash): TPasswordVerificationOutcome;
begin
  const Variant    = Hash.Variant;
  const Parameters = Hash.Parameters;
  const Salt       = Hash.Salt;
  const OutputSize = Integer(Length(Hash.Expected));

  Result := TPasswordVerificationOutcome.Compare(Password,
                                                 Hash.Expected,
                                                 function(const PasswordBytes: TBytes): TBytes
                                                 begin
                                                   Result := TArgon2.Derive(Variant,
                                                                            PasswordBytes,
                                                                            Salt,
                                                                            Parameters,
                                                                            OutputSize);
                                                 end);
end;

end.
