unit Crypto4D.PasswordHash;

interface

uses
  System.SysUtils,
  Crypto4D.Argon2;

type
  /// <summary>
  ///   Hashes passwords for storage and checks a password against a stored hash. A hash is one line of text
  ///   that names its algorithm, its cost and its salt, so it can be stored as it is and verified later without
  ///   any other data. Hash uses Argon2id; bcrypt and PBKDF2-HMAC-SHA-256 exist for systems that need them.
  ///   A password is hashed as its UTF-8 bytes, without Unicode normalisation.
  /// </summary>
  TPasswordHash = class
  private
    const
      FieldSeparator       = '$';
      ParameterSeparator   = ',';
      Argon2idIdentifier   = 'argon2id';
      Argon2iIdentifier    = 'argon2i';
      Argon2dIdentifier    = 'argon2d';
      Argon2Version        = 'v=19';
      Argon2Format         = '$%s$%s$m=%d,t=%d,p=%d$%s$%s';
      Argon2FieldCount     = 6;
      MemoryPrefix         = 'm=';
      PassesPrefix         = 't=';
      ParallelismPrefix    = 'p=';
      Pbkdf2Identifier     = 'pbkdf2-sha256';
      Pbkdf2Format         = '$%s$i=%d,l=%d$%s$%s';
      Pbkdf2FieldCount     = 5;
      IterationsPrefix     = 'i=';
      LengthPrefix         = 'l=';
      BcryptIdentifier     = '2b';
      BcryptFormat         = '$%s$%.2d$%s%s';
      BcryptFieldCount     = 4;
      BcryptCostLength     = 2;
      BcryptSaltLength     = 22;
      BcryptHashLength     = 31;
      MaximumDecimalDigits = 10;
      KeyTerminator        = 0;
      ZeroCharacter        = #0;
      Argon2Prefix         = 'argon2';
      Bcrypt2aIdentifier   = '2a';
      Bcrypt2yIdentifier   = '2y';

    class function BcryptKey(const Password: string): TBytes; static;
    class function TryParseBcryptCost(const Text: string; out Cost: Integer): Boolean; static;
    class function VerifyArgon2(const Password: string; const Fields: TArray<string>): Boolean; static;
    class function VerifyBcrypt(const Password: string; const Fields: TArray<string>): Boolean; static;
    class function VerifyPbkdf2(const Password: string; const Fields: TArray<string>): Boolean; static;
    class function TryParseArgon2Variant(const Identifier: string; out Variant: TArgon2Variant): Boolean; static;
    class function TryParseArgon2Parameters(const Text: string; out Parameters: TArgon2Parameters): Boolean; static;
    class function TryParsePbkdf2Parameters(const Text: string; out Iterations, HashSize: Integer): Boolean; static;
    class function TryParsePrefixedNumber(const Text, Prefix: string; out Value: Integer): Boolean; static;
    class function TryParseNumber(const Text: string; out Value: Integer): Boolean; static;
    class function TryDecodeSaltAndHash(const SaltText, HashText: string; out Salt, Hash: TBytes): Boolean; static;
    class function IsBcryptIdentifier(const Identifier: string): Boolean; static;

  public
    const
      SaltSize                  = 16;
      HashSize                  = 32;
      MinimumVerifiedHashSize   = 16;
      MaximumVerifiedHashSize   = 1024;
      DefaultBcryptCost         = 12;
      DefaultPbkdf2Iterations   = 600000;
      MaximumBcryptPasswordSize = 72;

    /// <summary>
    ///   Hashes a password with Argon2id and the parameters of TArgon2Parameters.Recommended (19 MiB of memory,
    ///   2 passes, 1 lane) under a fresh random salt.
    /// </summary>
    /// <returns>A string such as "$argon2id$v=19$m=19456,t=2,p=1$salt$hash".</returns>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver a salt.</exception>
    class function Hash(const Password: string): string; static;

    /// <summary>
    ///   Hashes a password with Argon2id and parameters of your choice, under a fresh random salt.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The parameters are outside the limits of RFC 9106.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver a salt.</exception>
    class function HashArgon2id(const Password: string; const Parameters: TArgon2Parameters): string; static;

    /// <summary>
    ///   Hashes a password with bcrypt under a fresh random salt. Use this only when another system needs
    ///   bcrypt hashes.
    /// </summary>
    /// <param name="Password">At most 72 bytes as UTF-8, without the character #0.</param>
    /// <param name="Cost">The work factor, from 4 up to 31; each step up doubles the time.</param>
    /// <returns>A string of 60 characters that starts with "$2b$".</returns>
    /// <exception cref="ECrypto4DArgumentError">The password is longer than 72 bytes or holds #0, or the cost
    ///   is outside its range.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver a salt.</exception>
    class function HashBcrypt(const Password: string; const Cost: Integer = DefaultBcryptCost): string; static;

    /// <summary>
    ///   Hashes a password with PBKDF2-HMAC-SHA-256 under a fresh random salt. Use this only when a rule asks
    ///   for PBKDF2.
    /// </summary>
    /// <returns>A string such as "$pbkdf2-sha256$i=600000,l=32$salt$hash".</returns>
    /// <exception cref="ECrypto4DArgumentError">Iterations is smaller than 1.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver a salt.</exception>
    class function HashPbkdf2Sha256(const Password: string; const Iterations: Integer = DefaultPbkdf2Iterations): string; static;

    /// <summary>
    ///   Checks a password against a stored hash. Understands the strings of Hash, HashArgon2id, HashBcrypt and
    ///   HashPbkdf2Sha256, Argon2i and Argon2d strings, and bcrypt strings that start with "$2a$" or "$2y$".
    ///   The computed hash and the stored one are compared without stopping at the first difference.
    ///   The stored hash decides how much time and memory this takes, so pass only hashes from your own storage.
    /// </summary>
    /// <returns>True when the password matches. False when it does not, and when StoredHash is not a hash this
    ///   class understands, has parameters outside the limits of its algorithm or holds a hash shorter than
    ///   16 bytes or longer than 1024 bytes. For bcrypt, a password of more than 72 bytes is cut off at 72 bytes, as bcrypt itself does,
    ///   and a password with the character #0 never matches.</returns>
    /// <exception cref="EOutOfMemory">The memory that an Argon2 hash asks for could not be allocated.</exception>
    class function Verify(const Password, StoredHash: string): Boolean; static;

    /// <summary>
    ///   True when a stored hash is weaker than what Hash makes now: it is not Argon2id version 19, or it uses
    ///   less memory or fewer passes than TArgon2Parameters.Recommended. After a successful Verify, hash the
    ///   password again with Hash and store the new string.
    /// </summary>
    class function NeedsRehash(const StoredHash: string): Boolean; overload; static;

    /// <summary>
    ///   True when a stored hash is weaker than the Argon2id parameters you hash with now: it is not Argon2id
    ///   version 19, or it uses less memory or fewer passes than Wanted.
    /// </summary>
    class function NeedsRehash(const StoredHash: string; const Wanted: TArgon2Parameters): Boolean; overload; static;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.Random,
  Crypto4D.UnpaddedBase64,
  Crypto4D.Bcrypt,
  Crypto4D.Pbkdf2;

resourcestring
  BcryptPasswordTooLong  = 'bcrypt hashes at most %d bytes of a password, but this password is %d bytes as UTF-8';
  BcryptPasswordWithZero = 'bcrypt cannot hash a password that holds the character #0';

class function TPasswordHash.Hash(const Password: string): string;
begin
  Result := HashArgon2id(Password, TArgon2Parameters.Recommended);
end;

class function TPasswordHash.HashArgon2id(const Password: string; const Parameters: TArgon2Parameters): string;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const Salt     = TCryptoRandom.Bytes(SaltSize);
    const Derived  = TArgon2.Derive(TArgon2Variant.Argon2id, PasswordBytes, Salt, Parameters, HashSize);
    const SaltText = TUnpaddedBase64.Encode(Salt, TUnpaddedBase64.StandardAlphabet);
    const HashText = TUnpaddedBase64.Encode(Derived, TUnpaddedBase64.StandardAlphabet);

    Result := Format(Argon2Format,
                     [Argon2idIdentifier,
                      Argon2Version,
                      Parameters.MemoryKiB,
                      Parameters.Passes,
                      Parameters.Parallelism,
                      SaltText,
                      HashText]);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

class function TPasswordHash.HashBcrypt(const Password: string; const Cost: Integer): string;
begin
  const PasswordSize = TEncoding.UTF8.GetByteCount(Password);
  const IsTooLong    = (PasswordSize > MaximumBcryptPasswordSize);
  if IsTooLong then
    raise ECrypto4DArgumentError.CreateFmt(BcryptPasswordTooLong, [MaximumBcryptPasswordSize, PasswordSize]);

  const HoldsZero = Password.Contains(ZeroCharacter);
  if HoldsZero then
    raise ECrypto4DArgumentError.Create(BcryptPasswordWithZero);

  const Key = BcryptKey(Password);
  try
    const Salt     = TCryptoRandom.Bytes(TBcrypt.SaltSize);
    const Derived  = TBcrypt.Derive(Key, Salt, Cost);
    const SaltText = TUnpaddedBase64.Encode(Salt, TUnpaddedBase64.BcryptAlphabet);
    const HashText = TUnpaddedBase64.Encode(Derived, TUnpaddedBase64.BcryptAlphabet);

    Result := Format(BcryptFormat, [BcryptIdentifier, Cost, SaltText, HashText]);
  finally
    TByteArrays.Wipe(Key);
  end;
end;

class function TPasswordHash.HashPbkdf2Sha256(const Password: string; const Iterations: Integer): string;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const Salt     = TCryptoRandom.Bytes(SaltSize);
    const Derived  = TPbkdf2HmacSha256.Derive(PasswordBytes, Salt, Iterations, HashSize);
    const SaltText = TUnpaddedBase64.Encode(Salt, TUnpaddedBase64.StandardAlphabet);
    const HashText = TUnpaddedBase64.Encode(Derived, TUnpaddedBase64.StandardAlphabet);

    Result := Format(Pbkdf2Format, [Pbkdf2Identifier, Iterations, HashSize, SaltText, HashText]);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

class function TPasswordHash.Verify(const Password, StoredHash: string): Boolean;
begin
  const Fields     = StoredHash.Split([FieldSeparator]);
  const HasFields  = (Length(Fields) >= BcryptFieldCount);
  const StartsWell = (HasFields and Fields[0].IsEmpty);
  if not StartsWell then
    Exit(False);

  const Identifier = Fields[1];
  if Identifier.StartsWith(Argon2Prefix) then
    Exit(VerifyArgon2(Password, Fields));

  const IsPbkdf2 = (Identifier = Pbkdf2Identifier);
  if IsPbkdf2 then
    Exit(VerifyPbkdf2(Password, Fields));

  if IsBcryptIdentifier(Identifier) then
    Exit(VerifyBcrypt(Password, Fields));

  Result := False;
end;

class function TPasswordHash.NeedsRehash(const StoredHash: string): Boolean;
begin
  Result := NeedsRehash(StoredHash, TArgon2Parameters.Recommended);
end;

class function TPasswordHash.NeedsRehash(const StoredHash: string; const Wanted: TArgon2Parameters): Boolean;
begin
  const Fields       = StoredHash.Split([FieldSeparator]);
  const IsArgon2id19 = ((Length(Fields) = Argon2FieldCount) and
                        Fields[0].IsEmpty and
                        (Fields[1] = Argon2idIdentifier) and
                        (Fields[2] = Argon2Version));
  if not IsArgon2id19 then
    Exit(True);

  var Parameters: TArgon2Parameters;
  if not TryParseArgon2Parameters(Fields[3], Parameters) then
    Exit(True);

  Result := (Parameters.MemoryKiB < Wanted.MemoryKiB) or (Parameters.Passes < Wanted.Passes);
end;

class function TPasswordHash.VerifyArgon2(const Password: string; const Fields: TArray<string>): Boolean;
begin
  const HasAllFields = ((Length(Fields) = Argon2FieldCount) and (Fields[2] = Argon2Version));
  if not HasAllFields then
    Exit(False);

  var Variant: TArgon2Variant;
  var Parameters: TArgon2Parameters;
  var Salt: TBytes;
  var Expected: TBytes;
  const IsWellFormed = (TryParseArgon2Variant(Fields[1], Variant) and
                        TryParseArgon2Parameters(Fields[3], Parameters) and
                        TryDecodeSaltAndHash(Fields[4], Fields[5], Salt, Expected));
  if not IsWellFormed then
    Exit(False);

  const IsSupported = (Parameters.IsValid and (Length(Salt) >= TArgon2.MinimumSaltSize));
  if not IsSupported then
    Exit(False);

  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const Actual = TArgon2.Derive(Variant, PasswordBytes, Salt, Parameters, Integer(Length(Expected)));
    Result := TByteArrays.AreEqual(Expected, Actual);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

class function TPasswordHash.VerifyPbkdf2(const Password: string; const Fields: TArray<string>): Boolean;
begin
  const HasAllFields = (Length(Fields) = Pbkdf2FieldCount);
  if not HasAllFields then
    Exit(False);

  var Iterations: Integer;
  var StatedHashSize: Integer;
  var Salt: TBytes;
  var Expected: TBytes;
  const IsWellFormed = (TryParsePbkdf2Parameters(Fields[2], Iterations, StatedHashSize) and
                        TryDecodeSaltAndHash(Fields[3], Fields[4], Salt, Expected));
  if not IsWellFormed then
    Exit(False);

  const HasStatedSize = (StatedHashSize = Length(Expected));
  const IsSupported   = (HasStatedSize and (Iterations >= 1));
  if not IsSupported then
    Exit(False);

  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const Actual = TPbkdf2HmacSha256.Derive(PasswordBytes, Salt, Iterations, Integer(Length(Expected)));
    Result := TByteArrays.AreEqual(Expected, Actual);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

class function TPasswordHash.VerifyBcrypt(const Password: string; const Fields: TArray<string>): Boolean;
begin
  const HasAllFields = ((Length(Fields) = BcryptFieldCount) and
                        (Length(Fields[2]) = BcryptCostLength) and
                        (Length(Fields[3]) = (BcryptSaltLength + BcryptHashLength)));
  if not HasAllFields then
    Exit(False);

  const SaltText = Fields[3].Substring(0, BcryptSaltLength);
  const HashText = Fields[3].Substring(BcryptSaltLength);
  var Cost: Integer;
  var Salt: TBytes;
  var Expected: TBytes;
  const IsWellFormed = (TryParseBcryptCost(Fields[2], Cost) and
                        TUnpaddedBase64.TryDecode(SaltText, TUnpaddedBase64.BcryptAlphabet, Salt) and
                        TUnpaddedBase64.TryDecode(HashText, TUnpaddedBase64.BcryptAlphabet, Expected));
  if not IsWellFormed then
    Exit(False);

  const HasValidCost = ((Cost >= TBcrypt.MinimumCost) and (Cost <= TBcrypt.MaximumCost));
  const IsSupported  = (HasValidCost and not Password.Contains(ZeroCharacter));
  if not IsSupported then
    Exit(False);

  const Key = BcryptKey(Password);
  try
    const Actual = TBcrypt.Derive(Key, Salt, Cost);
    Result := TByteArrays.AreEqual(Expected, Actual);
  finally
    TByteArrays.Wipe(Key);
  end;
end;

class function TPasswordHash.BcryptKey(const Password: string): TBytes;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    const IsCutOff = (Length(PasswordBytes) >= TBcrypt.MaximumKeySize);
    if IsCutOff then
      Exit(Copy(PasswordBytes, 0, TBcrypt.MaximumKeySize));

    Result := PasswordBytes + [KeyTerminator];
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

class function TPasswordHash.TryParseBcryptCost(const Text: string; out Cost: Integer): Boolean;
begin
  Cost := 0;
  for var Digit in Text do
  begin
    const IsDigit = ((Digit >= '0') and (Digit <= '9'));
    if not IsDigit then
      Exit(False);
    Cost := (Cost * 10) + (Ord(Digit) - Ord('0'));
  end;
  Result := True;
end;

class function TPasswordHash.IsBcryptIdentifier(const Identifier: string): Boolean;
begin
  Result := (Identifier = BcryptIdentifier) or (Identifier = Bcrypt2aIdentifier) or (Identifier = Bcrypt2yIdentifier);
end;

class function TPasswordHash.TryParseArgon2Variant(const Identifier: string; out Variant: TArgon2Variant): Boolean;
begin
  Result  := True;
  Variant := TArgon2Variant.Argon2id;

  if Identifier = Argon2idIdentifier then
    Variant := TArgon2Variant.Argon2id
  else if Identifier = Argon2iIdentifier then
    Variant := TArgon2Variant.Argon2i
  else if Identifier = Argon2dIdentifier then
    Variant := TArgon2Variant.Argon2d
  else
    Result := False;
end;

class function TPasswordHash.TryParseArgon2Parameters(const Text: string; out Parameters: TArgon2Parameters): Boolean;
begin
  Parameters := Default(TArgon2Parameters);

  const Parts         = Text.Split([ParameterSeparator]);
  const HasThreeParts = (Length(Parts) = 3);
  if not HasThreeParts then
    Exit(False);

  Result := TryParsePrefixedNumber(Parts[0], MemoryPrefix, Parameters.MemoryKiB) and
            TryParsePrefixedNumber(Parts[1], PassesPrefix, Parameters.Passes) and
            TryParsePrefixedNumber(Parts[2], ParallelismPrefix, Parameters.Parallelism);
end;

class function TPasswordHash.TryParsePbkdf2Parameters(const Text: string; out Iterations, HashSize: Integer): Boolean;
begin
  Iterations := 0;
  HashSize   := 0;

  const Parts       = Text.Split([ParameterSeparator]);
  const HasTwoParts = (Length(Parts) = 2);
  if not HasTwoParts then
    Exit(False);

  Result := TryParsePrefixedNumber(Parts[0], IterationsPrefix, Iterations) and
            TryParsePrefixedNumber(Parts[1], LengthPrefix, HashSize);
end;

class function TPasswordHash.TryParsePrefixedNumber(const Text, Prefix: string; out Value: Integer): Boolean;
begin
  Value := 0;
  if not Text.StartsWith(Prefix) then
    Exit(False);

  const Digits = Text.Substring(Length(Prefix));
  Result := TryParseNumber(Digits, Value);
end;

class function TPasswordHash.TryParseNumber(const Text: string; out Value: Integer): Boolean;
begin
  Value := 0;

  const DigitCount      = Length(Text);
  const HasValidLength  = ((DigitCount >= 1) and (DigitCount <= MaximumDecimalDigits));
  if not HasValidLength then
    Exit(False);

  const HasLeadingZero = ((DigitCount > 1) and (Text[1] = '0'));
  if HasLeadingZero then
    Exit(False);

  var Number: Int64 := 0;
  for var Digit in Text do
  begin
    const IsDigit = ((Digit >= '0') and (Digit <= '9'));
    if not IsDigit then
      Exit(False);
    Number := (Number * 10) + (Ord(Digit) - Ord('0'));
  end;

  const FitsInInteger = (Number <= High(Integer));
  if not FitsInInteger then
    Exit(False);

  Value  := Integer(Number);
  Result := True;
end;

class function TPasswordHash.TryDecodeSaltAndHash(const SaltText, HashText: string; out Salt, Hash: TBytes): Boolean;
begin
  Hash := nil;
  const IsDecoded = (TUnpaddedBase64.TryDecode(SaltText, TUnpaddedBase64.StandardAlphabet, Salt) and
                     TUnpaddedBase64.TryDecode(HashText, TUnpaddedBase64.StandardAlphabet, Hash));

  Result := IsDecoded and (Length(Hash) >= MinimumVerifiedHashSize) and (Length(Hash) <= MaximumVerifiedHashSize);
end;

end.
