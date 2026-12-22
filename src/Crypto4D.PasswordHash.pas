unit Crypto4D.PasswordHash;

interface

uses
  System.SysUtils,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordHash.Peppers,
  Crypto4D.PasswordHash.VerificationOutcome,
  Crypto4D.PasswordHash.Fields,
  Crypto4D.PasswordHash.Encoding,
  Crypto4D.PasswordHash.Argon2,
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
    class function OutcomeOf(const Password, StoredHash: string;
                             const Limits: TPasswordHashLimits;
                             const Peppers: TPasswordPeppers): TPasswordVerificationOutcome; static;
    class procedure GuardPeppers(const Peppers: TPasswordPeppers); static;

  public
    const
      SaltSize                  = TArgon2PasswordHash.SaltSize;
      HashSize                  = TArgon2PasswordHash.HashSize;
      MinimumVerifiedHashSize   = TPasswordHashEncoding.MinimumVerifiedHashSize;
      MaximumVerifiedHashSize   = TPasswordHashEncoding.MaximumVerifiedHashSize;
      MaximumStoredHashLength   = TPasswordHashFields.MaximumStoredHashLength;
      DefaultBcryptCost         = TBcryptPasswordHash.DefaultCost;
      DefaultPbkdf2Iterations   = TPbkdf2PasswordHash.DefaultIterations;
      MaximumBcryptPasswordSize = TBcryptPasswordHash.MaximumPasswordSize;

    /// <summary>
    ///   Hashes a password with Argon2id and the parameters of TArgon2Parameters.Recommended (19 MiB of memory,
    ///   2 passes, 1 lane) under a fresh random salt.
    /// </summary>
    /// <returns>A string such as "$argon2id$v=19$m=19456,t=2,p=1$salt$hash".</returns>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver a salt.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function Hash(const Password: string): string; overload; static;

    /// <summary>
    ///   Hashes a password as Hash does, with the active pepper as the secret value of Argon2id. The string
    ///   names the pepper by its key id and has at most 115 characters.
    /// </summary>
    /// <returns>A string such as "$argon2id$v=19$m=19456,t=2,p=1,keyid=MjAyNi0xMg$salt$hash".</returns>
    /// <exception cref="ECrypto4DArgumentError">Peppers is nil.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver a salt.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function Hash(const Password: string; const Peppers: TPasswordPeppers): string; overload; static;

    /// <summary>
    ///   Hashes a password with Argon2id and parameters of your choice, under a fresh random salt.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">Parameters is Default(TArgon2Parameters), or the memory it
    ///   asks for does not fit in the address space of the program.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver a salt.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function HashArgon2id(const Password: string; const Parameters: TArgon2Parameters): string; overload; static;

    /// <summary>
    ///   Hashes a password with Argon2id, parameters of your choice and the active pepper, under a fresh random
    ///   salt.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">Peppers is nil, Parameters is Default(TArgon2Parameters), or the
    ///   memory it asks for does not fit in the address space of the program.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver a salt.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function HashArgon2id(const Password: string; const Parameters: TArgon2Parameters; const Peppers: TPasswordPeppers): string; overload; static;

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
    class function HashPbkdf2Sha256(const Password: string;
                                    const Iterations: Integer = DefaultPbkdf2Iterations): string; static;

    /// <summary>
    ///   Checks a password against a stored hash, within TPasswordHashLimits.ForStoredHashes. Understands the
    ///   strings of Hash, HashArgon2id, HashBcrypt and HashPbkdf2Sha256, Argon2i and Argon2d strings, and bcrypt
    ///   strings that start with "$2a$" or "$2y$". The computed hash and the stored one are compared without
    ///   stopping at the first difference.
    /// </summary>
    /// <returns>True when the password matches. False when it does not, and when StoredHash is not a hash this
    ///   class understands, is longer than 4096 characters, has parameters outside the limits of its algorithm
    ///   or outside the limits for stored hashes, or holds a salt shorter than 8 bytes or a hash shorter than
    ///   16 or longer than 1024 bytes. A PBKDF2 hash must be 32 bytes. For bcrypt, a password of more than 72
    ///   bytes is cut off at 72 bytes, as bcrypt itself does, and a password with the character #0 never
    ///   matches. False as well for a hash that names a pepper; the overload with Peppers checks those.</returns>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory that an Argon2 hash
    ///   asks for.</exception>
    class function Verify(const Password, StoredHash: string): Boolean; overload; static;

    /// <summary>
    ///   Checks a password as Verify does. A hash with a key id needs the pepper of that name; a hash without
    ///   one is checked without a pepper, so that hashes from before the pepper keep working.
    /// </summary>
    /// <returns>True when the password matches. False in the cases of Verify, and when the hash names a pepper
    ///   that is not in Peppers.</returns>
    /// <exception cref="ECrypto4DArgumentError">Peppers is nil.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory that an Argon2 hash
    ///   asks for.</exception>
    class function Verify(const Password, StoredHash: string; const Peppers: TPasswordPeppers): Boolean; overload; static;

    /// <summary>
    ///   Checks a password against a stored hash, within limits of your choice, and tells why it does not
    ///   match. A hash whose cost is outside Limits gives OutsideLimits without being computed.
    /// </summary>
    /// <param name="Limits">TPasswordHashLimits.ForStoredHashes, or limits of your own.</param>
    /// <param name="Outcome">Match, Mismatch, Unsupported, OutsideLimits, or UnknownPepper for a hash that names
    ///   a pepper.</param>
    /// <returns>True when Outcome is Match.</returns>
    /// <exception cref="ECrypto4DArgumentError">Limits allow Argon2 memory that does not fit in the address
    ///   space of the program, and the stored hash asks for it.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory that an Argon2 hash
    ///   asks for.</exception>
    class function TryVerify(const Password, StoredHash: string;
                             const Limits: TPasswordHashLimits;
                             out Outcome: TPasswordVerificationOutcome): Boolean; overload; static;

    /// <summary>
    ///   Checks a password against a stored hash, within limits of your choice and with the pepper that the hash
    ///   names, and tells why it does not match. A hash without a key id is checked without a pepper.
    /// </summary>
    /// <param name="Limits">TPasswordHashLimits.ForStoredHashes, or limits of your own.</param>
    /// <param name="Outcome">Match, Mismatch, Unsupported, OutsideLimits, or UnknownPepper when the hash names a
    ///   pepper that is not in Peppers. A wrong secret under the right key id gives Mismatch.</param>
    /// <returns>True when Outcome is Match.</returns>
    /// <exception cref="ECrypto4DArgumentError">Peppers is nil, or Limits allow Argon2 memory that does not fit
    ///   in the address space of the program and the stored hash asks for it.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory that an Argon2 hash
    ///   asks for.</exception>
    class function TryVerify(const Password, StoredHash: string;
                             const Limits: TPasswordHashLimits;
                             const Peppers: TPasswordPeppers;
                             out Outcome: TPasswordVerificationOutcome): Boolean; overload; static;

    /// <summary>
    ///   True when a stored hash is weaker than what Hash makes: it is not a well formed Argon2id version 19
    ///   hash, or it uses less memory or fewer passes than TArgon2Parameters.Recommended. After a successful
    ///   Verify, hash the password again with Hash and store the new string. The pepper that a hash names does
    ///   not count here; with peppers, use the overload that takes them.
    /// </summary>
    class function NeedsRehash(const StoredHash: string): Boolean; overload; static;

    /// <summary>
    ///   True when a stored hash is weaker than the Argon2id parameters you hash with: it is not a well formed
    ///   Argon2id version 19 hash, or it uses less memory or fewer passes than Wanted.
    /// </summary>
    class function NeedsRehash(const StoredHash: string; const Wanted: TArgon2Parameters): Boolean; overload; static;

    /// <summary>
    ///   True when a stored hash is weaker than what Hash makes, or was not made with the active pepper. After a
    ///   successful Verify, hash the password again with the same Peppers and store the new string.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">Peppers is nil.</exception>
    class function NeedsRehash(const StoredHash: string; const Peppers: TPasswordPeppers): Boolean; overload; static;

    /// <summary>
    ///   True when a stored hash is weaker than the Argon2id parameters you hash with, or was not made with the
    ///   active pepper.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">Peppers is nil.</exception>
    class function NeedsRehash(const StoredHash: string; const Wanted: TArgon2Parameters; const Peppers: TPasswordPeppers): Boolean; overload; static;

    /// <summary>
    ///   Reads which pepper a stored hash names, without checking a password.
    /// </summary>
    /// <returns>False when the hash names no pepper or is not a hash this class understands.</returns>
    class function TryGetPepperKeyId(const StoredHash: string; out KeyId: string): Boolean; static;
  end;

implementation

uses
  Crypto4D.Errors;

resourcestring
  PeppersMissing = 'Peppers must not be nil; use the overload without peppers to work without a pepper';

class function TPasswordHash.Hash(const Password: string): string;
begin
  const Recommended = TArgon2Parameters.Recommended;
  Result := HashArgon2id(Password, Recommended);
end;

class function TPasswordHash.Hash(const Password: string; const Peppers: TPasswordPeppers): string;
begin
  const Recommended = TArgon2Parameters.Recommended;
  Result := HashArgon2id(Password, Recommended, Peppers);
end;

class function TPasswordHash.HashArgon2id(const Password: string; const Parameters: TArgon2Parameters): string;
begin
  Result := TArgon2PasswordHash.Hash(Password, Parameters, nil);
end;

class function TPasswordHash.HashArgon2id(const Password: string; const Parameters: TArgon2Parameters; const Peppers: TPasswordPeppers): string;
begin
  GuardPeppers(Peppers);

  Result := TArgon2PasswordHash.Hash(Password, Parameters, Peppers);
end;

class procedure TPasswordHash.GuardPeppers(const Peppers: TPasswordPeppers);
begin
  const IsMissing = (Peppers = nil);
  if IsMissing then
    raise ECrypto4DArgumentError.Create(PeppersMissing);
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
  const Limits = TPasswordHashLimits.ForStoredHashes;
  var Outcome: TPasswordVerificationOutcome;
  Result := TryVerify(Password, StoredHash, Limits, Outcome);
end;

class function TPasswordHash.Verify(const Password, StoredHash: string; const Peppers: TPasswordPeppers): Boolean;
begin
  const Limits = TPasswordHashLimits.ForStoredHashes;
  var Outcome: TPasswordVerificationOutcome;
  Result := TryVerify(Password, StoredHash, Limits, Peppers, Outcome);
end;

class function TPasswordHash.TryVerify(const Password, StoredHash: string;
                                       const Limits: TPasswordHashLimits;
                                       out Outcome: TPasswordVerificationOutcome): Boolean;
begin
  Outcome := OutcomeOf(Password, StoredHash, Limits, nil);
  Result  := (Outcome = TPasswordVerificationOutcome.Match);
end;

class function TPasswordHash.TryVerify(const Password, StoredHash: string;
                                       const Limits: TPasswordHashLimits;
                                       const Peppers: TPasswordPeppers;
                                       out Outcome: TPasswordVerificationOutcome): Boolean;
begin
  GuardPeppers(Peppers);

  Outcome := OutcomeOf(Password, StoredHash, Limits, Peppers);
  Result  := (Outcome = TPasswordVerificationOutcome.Match);
end;

class function TPasswordHash.OutcomeOf(const Password, StoredHash: string;
                                       const Limits: TPasswordHashLimits;
                                       const Peppers: TPasswordPeppers): TPasswordVerificationOutcome;
begin
  var Fields: TArray<string>;
  if not TPasswordHashFields.TrySplit(StoredHash, Fields) then
    Exit(TPasswordVerificationOutcome.Unsupported);

  const Identifier = Fields[TPasswordHashFields.IdentifierField];
  if TArgon2PasswordHash.IsIdentifier(Identifier) then
    Result := TArgon2PasswordHash.Verify(Password, Fields, Limits, Peppers)
  else if TPbkdf2PasswordHash.IsIdentifier(Identifier) then
    Result := TPbkdf2PasswordHash.Verify(Password, Fields, Limits)
  else if TBcryptPasswordHash.IsIdentifier(Identifier) then
    Result := TBcryptPasswordHash.Verify(Password, Fields, Limits)
  else
    Result := TPasswordVerificationOutcome.Unsupported;
end;

class function TPasswordHash.NeedsRehash(const StoredHash: string): Boolean;
begin
  const Recommended = TArgon2Parameters.Recommended;
  Result := NeedsRehash(StoredHash, Recommended);
end;

class function TPasswordHash.NeedsRehash(const StoredHash: string; const Wanted: TArgon2Parameters): Boolean;
begin
  var Fields: TArray<string>;
  if not TPasswordHashFields.TrySplit(StoredHash, Fields) then
    Exit(True);

  Result := TArgon2PasswordHash.NeedsRehash(Fields, Wanted, nil);
end;

class function TPasswordHash.NeedsRehash(const StoredHash: string; const Peppers: TPasswordPeppers): Boolean;
begin
  const Recommended = TArgon2Parameters.Recommended;
  Result := NeedsRehash(StoredHash, Recommended, Peppers);
end;

class function TPasswordHash.NeedsRehash(const StoredHash: string; const Wanted: TArgon2Parameters; const Peppers: TPasswordPeppers): Boolean;
begin
  GuardPeppers(Peppers);

  var Fields: TArray<string>;
  if not TPasswordHashFields.TrySplit(StoredHash, Fields) then
    Exit(True);

  Result := TArgon2PasswordHash.NeedsRehash(Fields, Wanted, Peppers);
end;

class function TPasswordHash.TryGetPepperKeyId(const StoredHash: string; out KeyId: string): Boolean;
begin
  KeyId := '';
  var Fields: TArray<string>;
  if not TPasswordHashFields.TrySplit(StoredHash, Fields) then
    Exit(False);

  Result := TArgon2PasswordHash.TryGetKeyId(Fields, KeyId);
end;

end.
