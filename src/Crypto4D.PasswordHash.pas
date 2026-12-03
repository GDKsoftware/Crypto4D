unit Crypto4D.PasswordHash;

interface

uses
  System.SysUtils,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordHash.Verification,
  Crypto4D.PasswordHash.Fields,
  Crypto4D.PasswordHash.Bcrypt,
  Crypto4D.PasswordHash.Pbkdf2;

type
  /// <summary>
  ///   Hashes passwords for storage and checks a password against a stored hash. A hash is one line of text
  ///   that names its algorithm, its cost and its salt, so it can be stored as it is and verified later without
  ///   any other data. Hash uses Argon2id; bcrypt and PBKDF2-HMAC-SHA-256 exist for systems that need them.
  ///   A password is hashed as its UTF-8 bytes, without Unicode normalisation.
  /// </summary>
  TPasswordHash = class
  private
    class function VerificationOf(const Password, StoredHash: string; const Limits: TPasswordHashLimits): TPasswordVerification; static;

  public
    const
      SaltSize                  = TPasswordHashFields.SaltSize;
      HashSize                  = TPasswordHashFields.HashSize;
      MinimumVerifiedHashSize   = TPasswordHashFields.MinimumVerifiedHashSize;
      MaximumVerifiedHashSize   = TPasswordHashFields.MaximumVerifiedHashSize;
      DefaultBcryptCost         = TBcryptPasswordHash.DefaultCost;
      DefaultPbkdf2Iterations   = TPbkdf2PasswordHash.DefaultIterations;
      MaximumBcryptPasswordSize = TBcryptPasswordHash.MaximumPasswordSize;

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
    ///   Checks a password against a stored hash, within TPasswordHashLimits.Standard. Understands the strings
    ///   of Hash, HashArgon2id, HashBcrypt and HashPbkdf2Sha256, Argon2i and Argon2d strings, and bcrypt strings
    ///   that start with "$2a$" or "$2y$". The computed hash and the stored one are compared without stopping at
    ///   the first difference.
    /// </summary>
    /// <returns>True when the password matches. False when it does not, and when StoredHash is not a hash this
    ///   class understands, has parameters outside the limits of its algorithm or above the standard limits, or
    ///   holds a hash shorter than 16 bytes or longer than 1024 bytes. For bcrypt, a password of more than
    ///   72 bytes is cut off at 72 bytes, as bcrypt itself does, and a password with the character #0 never
    ///   matches.</returns>
    /// <exception cref="EOutOfMemory">The memory that an Argon2 hash asks for could not be allocated.</exception>
    class function Verify(const Password, StoredHash: string): Boolean; overload; static;

    /// <summary>
    ///   Checks a password against a stored hash, within limits of your choice. A hash whose cost is above
    ///   Limits gives False without being computed.
    /// </summary>
    /// <exception cref="EOutOfMemory">The memory that an Argon2 hash asks for could not be allocated.</exception>
    class function Verify(const Password, StoredHash: string; const Limits: TPasswordHashLimits): Boolean; overload; static;

    /// <summary>
    ///   Checks a password against a stored hash, within TPasswordHashLimits.Standard, and tells why it does
    ///   not match.
    /// </summary>
    /// <param name="Outcome">Match, Mismatch, Unsupported or ExceedsLimits.</param>
    /// <returns>True when Outcome is Match.</returns>
    /// <exception cref="EOutOfMemory">The memory that an Argon2 hash asks for could not be allocated.</exception>
    class function TryVerify(const Password, StoredHash: string; out Outcome: TPasswordVerification): Boolean; overload; static;

    /// <summary>
    ///   Checks a password against a stored hash, within limits of your choice, and tells why it does not match.
    /// </summary>
    /// <param name="Outcome">Match, Mismatch, Unsupported or ExceedsLimits.</param>
    /// <returns>True when Outcome is Match.</returns>
    /// <exception cref="EOutOfMemory">The memory that an Argon2 hash asks for could not be allocated.</exception>
    class function TryVerify(const Password, StoredHash: string;
                             const Limits: TPasswordHashLimits;
                             out Outcome: TPasswordVerification): Boolean; overload; static;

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
  Crypto4D.PasswordHash.Argon2;

class function TPasswordHash.Hash(const Password: string): string;
begin
  const Recommended = TArgon2Parameters.Recommended;
  Result := HashArgon2id(Password, Recommended);
end;

class function TPasswordHash.HashArgon2id(const Password: string; const Parameters: TArgon2Parameters): string;
begin
  Result := TArgon2PasswordHash.Hash(Password, Parameters);
end;

class function TPasswordHash.HashBcrypt(const Password: string; const Cost: Integer): string;
begin
  Result := TBcryptPasswordHash.Hash(Password, Cost);
end;

class function TPasswordHash.HashPbkdf2Sha256(const Password: string; const Iterations: Integer): string;
begin
  Result := TPbkdf2PasswordHash.Hash(Password, Iterations);
end;

class function TPasswordHash.Verify(const Password, StoredHash: string): Boolean;
begin
  const Standard = TPasswordHashLimits.Standard;
  Result := Verify(Password, StoredHash, Standard);
end;

class function TPasswordHash.Verify(const Password, StoredHash: string; const Limits: TPasswordHashLimits): Boolean;
begin
  var Outcome: TPasswordVerification;
  Result := TryVerify(Password, StoredHash, Limits, Outcome);
end;

class function TPasswordHash.TryVerify(const Password, StoredHash: string; out Outcome: TPasswordVerification): Boolean;
begin
  const Standard = TPasswordHashLimits.Standard;
  Result := TryVerify(Password, StoredHash, Standard, Outcome);
end;

class function TPasswordHash.TryVerify(const Password, StoredHash: string;
                                       const Limits: TPasswordHashLimits;
                                       out Outcome: TPasswordVerification): Boolean;
begin
  Outcome := VerificationOf(Password, StoredHash, Limits);
  Result  := (Outcome = TPasswordVerification.Match);
end;

class function TPasswordHash.VerificationOf(const Password, StoredHash: string; const Limits: TPasswordHashLimits): TPasswordVerification;
begin
  var Fields: TArray<string>;
  if not TPasswordHashFields.TrySplit(StoredHash, Fields) then
    Exit(TPasswordVerification.Unsupported);

  const Identifier = Fields[1];
  if TArgon2PasswordHash.IsIdentifier(Identifier) then
    Result := TArgon2PasswordHash.Verify(Password, Fields, Limits)
  else if TPbkdf2PasswordHash.IsIdentifier(Identifier) then
    Result := TPbkdf2PasswordHash.Verify(Password, Fields, Limits)
  else if TBcryptPasswordHash.IsIdentifier(Identifier) then
    Result := TBcryptPasswordHash.Verify(Password, Fields, Limits)
  else
    Result := TPasswordVerification.Unsupported;
end;

class function TPasswordHash.NeedsRehash(const StoredHash: string): Boolean;
begin
  const Recommended = TArgon2Parameters.Recommended;
  Result := NeedsRehash(StoredHash, Recommended);
end;

class function TPasswordHash.NeedsRehash(const StoredHash: string; const Wanted: TArgon2Parameters): Boolean;
begin
  const Fields = StoredHash.Split([TPasswordHashFields.FieldSeparator]);
  Result := TArgon2PasswordHash.NeedsRehash(Fields, Wanted);
end;

end.
