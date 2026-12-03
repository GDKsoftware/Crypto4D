unit Crypto4D.PasswordHash.Bcrypt;

interface

uses
  System.SysUtils,
  Crypto4D.Bcrypt,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordHash.VerificationOutcome;

type
  /// <summary>
  ///   bcrypt password hash strings: "$2b$", two digits of cost, "$", 22 characters of salt and 31 of hash.
  ///   TPasswordHash is the class to use; this one makes, reads and verifies the bcrypt strings for it.
  /// </summary>
  TBcryptPasswordHash = class
  private
    const
      Identifier2b     = '2b';
      Identifier2a     = '2a';
      Identifier2y     = '2y';
      HashFormat       = '$%s$%.2d$%s%s';
      FieldCount       = 4;
      CostField        = 2;
      SaltAndHashField = 3;
      CostLength       = 2;
      SaltLength       = 22;
      HashLength       = 31;
      KeyTerminator    = 0;
      ZeroCharacter    = #0;

    class procedure GuardPassword(const Password: string); static;
    class function TryParse(const Fields: TArray<string>;
                            out Cost: Integer;
                            out Salt, Expected: TBytes): Boolean; static;
    class function Compare(const Password: string;
                           const Cost: Integer;
                           const Salt, Expected: TBytes): TPasswordVerificationOutcome; static;
    class function DeriveFromPassword(const PasswordBytes, Salt: TBytes; const Cost: Integer): TBytes; static;
    class function KeyOf(const PasswordBytes: TBytes): TBytes; static;

  public
    const
      DefaultCost         = 12;
      MaximumPasswordSize = TBcrypt.MaximumKeySize;

    /// <summary>
    ///   Hashes a password with bcrypt under a fresh random salt.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The password is longer than 72 bytes or holds #0, or the cost
    ///   is outside its range.</exception>
    class function Hash(const Password: string; const Cost: Integer): string; static;

    /// <summary>
    ///   True for "2b", "2a" and "2y".
    /// </summary>
    class function IsIdentifier(const Identifier: string): Boolean; static;

    /// <summary>
    ///   Checks a password against the fields of a bcrypt hash string. A password of more than 72 bytes is cut
    ///   off at 72 bytes, and a password with the character #0 never matches.
    /// </summary>
    class function Verify(const Password: string;
                          const Fields: TArray<string>;
                          const Limits: TPasswordHashLimits): TPasswordVerificationOutcome; static;
  end;

implementation

uses
  System.StrUtils,
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.Random,
  Crypto4D.UnpaddedBase64,
  Crypto4D.PasswordHash.Fields;

resourcestring
  PasswordTooLong  = 'bcrypt hashes at most %d bytes of a password, but this password is %d bytes as UTF-8';
  PasswordWithZero = 'bcrypt cannot hash a password that holds the character #0';

class function TBcryptPasswordHash.Hash(const Password: string; const Cost: Integer): string;
begin
  GuardPassword(Password);

  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const Salt     = TCryptoRandom.Bytes(TBcrypt.SaltSize);
    const Derived  = DeriveFromPassword(PasswordBytes, Salt, Cost);
    const SaltText = TUnpaddedBase64.Encode(Salt, TUnpaddedBase64.BcryptAlphabet);
    const HashText = TUnpaddedBase64.Encode(Derived, TUnpaddedBase64.BcryptAlphabet);

    Result := Format(HashFormat, [Identifier2b, Cost, SaltText, HashText]);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

class procedure TBcryptPasswordHash.GuardPassword(const Password: string);
begin
  const PasswordSize = TEncoding.UTF8.GetByteCount(Password);
  const IsTooLong    = (PasswordSize > MaximumPasswordSize);
  if IsTooLong then
    raise ECrypto4DArgumentError.CreateFmt(PasswordTooLong, [MaximumPasswordSize, PasswordSize]);

  const HoldsZero = Password.Contains(ZeroCharacter);
  if HoldsZero then
    raise ECrypto4DArgumentError.Create(PasswordWithZero);
end;

class function TBcryptPasswordHash.IsIdentifier(const Identifier: string): Boolean;
begin
  Result := MatchStr(Identifier, [Identifier2b, Identifier2a, Identifier2y]);
end;

class function TBcryptPasswordHash.Verify(const Password: string;
                                          const Fields: TArray<string>;
                                          const Limits: TPasswordHashLimits): TPasswordVerificationOutcome;
begin
  var Cost: Integer;
  var Salt: TBytes;
  var Expected: TBytes;
  const IsWellFormed = TryParse(Fields, Cost, Salt, Expected);
  if not IsWellFormed then
    Exit(TPasswordVerificationOutcome.Unsupported);

  const IsWithinLimits = Limits.AllowsBcrypt(Cost);
  if not IsWithinLimits then
    Exit(TPasswordVerificationOutcome.OutsideLimits);

  const HoldsZero = Password.Contains(ZeroCharacter);
  if HoldsZero then
    Exit(TPasswordVerificationOutcome.Mismatch);

  Result := Compare(Password, Cost, Salt, Expected);
end;

class function TBcryptPasswordHash.TryParse(const Fields: TArray<string>;
                                            out Cost: Integer;
                                            out Salt, Expected: TBytes): Boolean;
begin
  Cost     := 0;
  Salt     := nil;
  Expected := nil;

  const HasAllFields = ((Length(Fields) = FieldCount) and
                        (Length(Fields[CostField]) = CostLength) and
                        (Length(Fields[SaltAndHashField]) = (SaltLength + HashLength)));
  if not HasAllFields then
    Exit(False);

  const Alphabet     = TUnpaddedBase64.BcryptAlphabet;
  const SaltText     = Fields[SaltAndHashField].Substring(0, SaltLength);
  const HashText     = Fields[SaltAndHashField].Substring(SaltLength);
  const IsWellFormed = (TPasswordHashFields.TryParseDigits(Fields[CostField], Cost) and
                        TUnpaddedBase64.TryDecodeIgnoringLeftoverBits(SaltText, Alphabet, Salt) and
                        TUnpaddedBase64.TryDecode(HashText, Alphabet, Expected));
  if not IsWellFormed then
    Exit(False);

  Result := (Cost >= TBcrypt.MinimumCost) and (Cost <= TBcrypt.MaximumCost);
end;

class function TBcryptPasswordHash.Compare(const Password: string;
                                           const Cost: Integer;
                                           const Salt, Expected: TBytes): TPasswordVerificationOutcome;
begin
  Result := TPasswordVerificationOutcome.Compare(Password,
                                                 Expected,
                                                 function(const PasswordBytes: TBytes): TBytes
                                                 begin
                                                   Result := DeriveFromPassword(PasswordBytes, Salt, Cost);
                                                 end);
end;

class function TBcryptPasswordHash.DeriveFromPassword(const PasswordBytes, Salt: TBytes; const Cost: Integer): TBytes;
begin
  const Key = KeyOf(PasswordBytes);
  try
    Result := TBcrypt.Derive(Key, Salt, Cost);
  finally
    TByteArrays.Wipe(Key);
  end;
end;

class function TBcryptPasswordHash.KeyOf(const PasswordBytes: TBytes): TBytes;
begin
  const IsCutOff = (Length(PasswordBytes) >= TBcrypt.MaximumKeySize);
  if IsCutOff then
  begin
    const CutOffBytes = Copy(PasswordBytes, 0, TBcrypt.MaximumKeySize);
    Exit(CutOffBytes);
  end;

  Result := PasswordBytes + [KeyTerminator];
end;

end.
