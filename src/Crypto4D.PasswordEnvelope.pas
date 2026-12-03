unit Crypto4D.PasswordEnvelope;

interface

uses
  System.SysUtils,
  Crypto4D.AesGcm,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordEncryption.DecryptionOutcome;

type
  /// <summary>
  ///   The message format of TPasswordEncryption: AES-256-GCM under a key that Argon2id derives from a
  ///   password, with the Argon2id parameters, the salt and a commitment to the key in a header in front. The
  ///   header is authenticated as associated data, so a changed header does not decrypt.
  /// </summary>
  /// <remarks>
  ///   Version 1, all numbers big-endian:
  ///   offset 0, 1 byte: version, 1;
  ///   offset 1, 4 bytes: Argon2id memory in KiB (m);
  ///   offset 5, 4 bytes: Argon2id passes (t);
  ///   offset 9, 4 bytes: Argon2id lanes (p);
  ///   offset 13, 16 bytes: salt;
  ///   offset 29, 32 bytes: key commitment;
  ///   offset 61, 12 bytes: nonce;
  ///   offset 73: ciphertext, as long as the plaintext, followed by the 16 byte tag.
  ///   Argon2id (version 19) of the UTF-8 bytes of the password and the salt gives 64 bytes: the first 32 are
  ///   the AES-256 key, the last 32 are the key commitment. Decrypting compares the commitment, without
  ///   stopping at the first difference, before AES-GCM runs, so a message decrypts under one password only.
  ///   The associated data of AES-GCM is the header (bytes 0 up to 60) followed by the associated data of the
  ///   caller.
  /// </remarks>
  TPasswordEnvelope = class
  private
    type
      {$SCOPEDENUMS ON}
      THeaderCheck = (Accepted, OutsideLimits, UnsupportedVersion, Malformed);
      {$SCOPEDENUMS OFF}

    const
      Version           = 1;
      VersionSize       = 1;
      NumberSize        = 4;
      KeySize           = 32;
      VersionOffset     = 0;
      MemoryOffset      = VersionOffset + VersionSize;
      PassesOffset      = MemoryOffset + NumberSize;
      ParallelismOffset = PassesOffset + NumberSize;
      SaltOffset        = ParallelismOffset + NumberSize;

    class function BuildHeader(const Parameters: TArgon2Parameters; const Salt, Commitment: TBytes): TBytes; static;
    class function CheckHeader(const Encrypted: TBytes;
                               const Limits: TPasswordHashLimits;
                               out Parameters: TArgon2Parameters): THeaderCheck; static;
    class function CheckParameters(const Encrypted: TBytes;
                                   const Limits: TPasswordHashLimits;
                                   out Parameters: TArgon2Parameters): THeaderCheck; static;
    class function OutcomeOf(const Check: THeaderCheck): TPasswordDecryptionOutcome; static;
    class function Decrypt(const Password: string;
                           const Encrypted, AssociatedData: TBytes;
                           const Parameters: TArgon2Parameters;
                           out Plaintext: TBytes): TPasswordDecryptionOutcome; static;
    class function DeriveKeys(const Password: string;
                              const Salt: TBytes;
                              const Parameters: TArgon2Parameters): TBytes; static;

  public
    const
      SaltSize         = 16;
      CommitmentSize   = 32;
      CommitmentOffset = SaltOffset + SaltSize;
      HeaderSize       = CommitmentOffset + CommitmentSize;
      NonceOffset      = HeaderSize;
      CiphertextOffset = NonceOffset + TAesGcm.NonceSize;
      Overhead         = CiphertextOffset + TAesGcm.TagSize;

    /// <summary>
    ///   Encrypts a message under a password, a fresh random salt and a fresh random nonce.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The parameters are Default(TArgon2Parameters), use less memory
    ///   or fewer passes than TPasswordHashLimits.ForMessages allows, or ask for memory that does not fit in the
    ///   address space of the program.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function Seal(const Password: string;
                        const Plaintext: TBytes;
                        const Parameters: TArgon2Parameters;
                        const AssociatedData: TBytes): TBytes; static;

    /// <summary>
    ///   Decrypts a message made by Seal. The version and the parameters are checked, against Limits as well,
    ///   before Argon2id runs.
    /// </summary>
    /// <param name="Plaintext">The message when the result is Decrypted, otherwise empty.</param>
    /// <returns>Decrypted, or the reason the message was not decrypted.</returns>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function Open(const Password: string;
                        const Encrypted, AssociatedData: TBytes;
                        const Limits: TPasswordHashLimits;
                        out Plaintext: TBytes): TPasswordDecryptionOutcome; static;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.ByteOrder,
  Crypto4D.Random,
  Crypto4D.Argon2,
  Crypto4D.Argon2.Variant;

resourcestring
  ParametersTooWeak = 'A message encrypted with a password needs at least %d KiB of memory and %d passes, ' +
                      'but got m=%d, t=%d';
  UnexpectedCheck   = 'The header check %d has no decryption outcome';

class function TPasswordEnvelope.Seal(const Password: string;
                                      const Plaintext: TBytes;
                                      const Parameters: TArgon2Parameters;
                                      const AssociatedData: TBytes): TBytes;
begin
  const Minimum = TPasswordHashLimits.ForMessages;
  if not Minimum.MeetsArgon2Minimum(Parameters) then
    raise ECrypto4DArgumentError.CreateFmt(ParametersTooWeak,
                                           [Minimum.MinimumArgon2MemoryKiB,
                                            Minimum.MinimumArgon2Passes,
                                            Parameters.MemoryKiB,
                                            Parameters.Passes]);

  const Salt    = TCryptoRandom.Bytes(SaltSize);
  const Derived = DeriveKeys(Password, Salt, Parameters);
  const Key     = Copy(Derived, 0, KeySize);
  try
    const Commitment    = Copy(Derived, KeySize, CommitmentSize);
    const Header        = BuildHeader(Parameters, Salt, Commitment);
    const Nonce         = TCryptoRandom.Bytes(TAesGcm.NonceSize);
    const Authenticated = Header + AssociatedData;
    const Sealed        = TAesGcm.Seal(Key, Nonce, Plaintext, Authenticated);

    Result := Header + Nonce + Sealed;
  finally
    TByteArrays.Wipe(Key);
    TByteArrays.Wipe(Derived);
  end;
end;

class function TPasswordEnvelope.BuildHeader(const Parameters: TArgon2Parameters;
                                             const Salt, Commitment: TBytes): TBytes;
begin
  SetLength(Result, HeaderSize);
  Result[VersionOffset] := Version;
  TByteOrder.StoreBigEndian32(UInt32(Parameters.MemoryKiB), Result, MemoryOffset);
  TByteOrder.StoreBigEndian32(UInt32(Parameters.Passes), Result, PassesOffset);
  TByteOrder.StoreBigEndian32(UInt32(Parameters.Parallelism), Result, ParallelismOffset);
  Move(Salt[0], Result[SaltOffset], SaltSize);
  Move(Commitment[0], Result[CommitmentOffset], CommitmentSize);
end;

class function TPasswordEnvelope.Open(const Password: string;
                                      const Encrypted, AssociatedData: TBytes;
                                      const Limits: TPasswordHashLimits;
                                      out Plaintext: TBytes): TPasswordDecryptionOutcome;
begin
  Plaintext := nil;

  var Parameters: TArgon2Parameters;
  const Check      = CheckHeader(Encrypted, Limits, Parameters);
  const IsAccepted = (Check = THeaderCheck.Accepted);
  if not IsAccepted then
    Exit(OutcomeOf(Check));

  Result := Decrypt(Password, Encrypted, AssociatedData, Parameters, Plaintext);
end;

class function TPasswordEnvelope.CheckHeader(const Encrypted: TBytes;
                                             const Limits: TPasswordHashLimits;
                                             out Parameters: TArgon2Parameters): THeaderCheck;
begin
  Parameters := Default(TArgon2Parameters);

  const IsEmpty = (Length(Encrypted) = 0);
  if IsEmpty then
    Exit(THeaderCheck.Malformed);

  const IsKnownVersion = (Encrypted[VersionOffset] = Version);
  if not IsKnownVersion then
    Exit(THeaderCheck.UnsupportedVersion);

  const IsLongEnough = (Length(Encrypted) >= Overhead);
  if not IsLongEnough then
    Exit(THeaderCheck.Malformed);

  Result := CheckParameters(Encrypted, Limits, Parameters);
end;

class function TPasswordEnvelope.CheckParameters(const Encrypted: TBytes;
                                                 const Limits: TPasswordHashLimits;
                                                 out Parameters: TArgon2Parameters): THeaderCheck;
begin
  Parameters := Default(TArgon2Parameters);

  const Memory        = TByteOrder.LoadBigEndian32(Encrypted, MemoryOffset);
  const Passes        = TByteOrder.LoadBigEndian32(Encrypted, PassesOffset);
  const Parallelism   = TByteOrder.LoadBigEndian32(Encrypted, ParallelismOffset);
  const HighestNumber = UInt32(High(Integer));
  const FitsInInteger = ((Memory <= HighestNumber) and
                         (Passes <= HighestNumber) and
                         (Parallelism <= HighestNumber));
  if not FitsInInteger then
    Exit(THeaderCheck.OutsideLimits);

  const IsSupported = TArgon2Parameters.TryCreate(Integer(Memory),
                                                  Integer(Passes),
                                                  Integer(Parallelism),
                                                  Parameters);
  if not IsSupported then
    Exit(THeaderCheck.Malformed);

  const IsWithinLimits = Limits.AllowsArgon2(Parameters);
  if not IsWithinLimits then
    Exit(THeaderCheck.OutsideLimits);

  Result := THeaderCheck.Accepted;
end;

class function TPasswordEnvelope.OutcomeOf(const Check: THeaderCheck): TPasswordDecryptionOutcome;
begin
  case Check of
    THeaderCheck.OutsideLimits      : Result := TPasswordDecryptionOutcome.OutsideLimits;
    THeaderCheck.UnsupportedVersion : Result := TPasswordDecryptionOutcome.UnsupportedVersion;
    THeaderCheck.Malformed          : Result := TPasswordDecryptionOutcome.Malformed;
  else
    raise ECrypto4DStateError.CreateFmt(UnexpectedCheck, [Ord(Check)]);
  end;
end;

class function TPasswordEnvelope.Decrypt(const Password: string;
                                         const Encrypted, AssociatedData: TBytes;
                                         const Parameters: TArgon2Parameters;
                                         out Plaintext: TBytes): TPasswordDecryptionOutcome;
begin
  const Salt          = Copy(Encrypted, SaltOffset, SaltSize);
  const Stored        = Copy(Encrypted, CommitmentOffset, CommitmentSize);
  const Header        = Copy(Encrypted, 0, HeaderSize);
  const Nonce         = Copy(Encrypted, NonceOffset, TAesGcm.NonceSize);
  const Sealed        = Copy(Encrypted, CiphertextOffset, Length(Encrypted) - CiphertextOffset);
  const Authenticated = Header + AssociatedData;
  const Derived       = DeriveKeys(Password, Salt, Parameters);
  const Key           = Copy(Derived, 0, KeySize);
  const Commitment    = Copy(Derived, KeySize, CommitmentSize);
  try
    const IsCommitted = TByteArrays.AreEqual(Stored, Commitment);
    if not IsCommitted then
      Exit(TPasswordDecryptionOutcome.Failed);

    const IsAuthentic = TAesGcm.TryOpen(Key, Nonce, Sealed, Authenticated, Plaintext);
    if IsAuthentic then
      Result := TPasswordDecryptionOutcome.Decrypted
    else
      Result := TPasswordDecryptionOutcome.Failed;
  finally
    TByteArrays.Wipe(Key);
    TByteArrays.Wipe(Commitment);
    TByteArrays.Wipe(Derived);
  end;
end;

class function TPasswordEnvelope.DeriveKeys(const Password: string;
                                            const Salt: TBytes;
                                            const Parameters: TArgon2Parameters): TBytes;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    Result := TArgon2.Derive(TArgon2Variant.Argon2id, PasswordBytes, Salt, Parameters, KeySize + CommitmentSize);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

end.
