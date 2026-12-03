unit Crypto4D.PasswordEnvelope;

interface

uses
  System.SysUtils,
  Crypto4D.AesGcm,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordDecryption;

type
  /// <summary>
  ///   The message format of TAes256GcmEncryption.EncryptWithPassword: AES-256-GCM under a key that Argon2id
  ///   derives from a password, with the Argon2id parameters and the salt in a header in front. The header is
  ///   authenticated as associated data, so a changed header does not decrypt.
  /// </summary>
  /// <remarks>
  ///   Version 1, all numbers big-endian:
  ///   offset 0, 1 byte: version, 1;
  ///   offset 1, 4 bytes: Argon2id memory in KiB (m);
  ///   offset 5, 4 bytes: Argon2id passes (t);
  ///   offset 9, 4 bytes: Argon2id lanes (p);
  ///   offset 13, 16 bytes: salt;
  ///   offset 29, 12 bytes: nonce;
  ///   offset 41: ciphertext, as long as the plaintext, followed by the 16 byte tag.
  ///   The key is Argon2id (version 19) of the UTF-8 bytes of the password and the salt, 32 bytes. The
  ///   associated data of AES-GCM is the header (bytes 0 up to 28) followed by the associated data of the
  ///   caller.
  /// </remarks>
  TPasswordEnvelope = class
  private
    const
      Version           = 1;
      VersionOffset     = 0;
      MemoryOffset      = 1;
      PassesOffset      = 5;
      ParallelismOffset = 9;
      SaltOffset        = 13;
      KeySize           = 32;

    class function BuildHeader(const Parameters: TArgon2Parameters; const Salt: TBytes): TBytes; static;
    class procedure PutBigEndian32(const Buffer: TBytes; const Offset: Integer; const Value: UInt32); static;
    class function TryReadHeader(const Encrypted: TBytes;
                                 const Limits: TPasswordHashLimits;
                                 out Parameters: TArgon2Parameters;
                                 out Salt: TBytes;
                                 out Rejection: TPasswordDecryption): Boolean; static;
    class function TryReadParameters(const Encrypted: TBytes;
                                     const Limits: TPasswordHashLimits;
                                     out Parameters: TArgon2Parameters;
                                     out Rejection: TPasswordDecryption): Boolean; static;
    class function Decrypt(const Password: string;
                           const Encrypted, AssociatedData: TBytes;
                           const Parameters: TArgon2Parameters;
                           const Salt: TBytes;
                           out Plaintext: TBytes): TPasswordDecryption; static;
    class function BigEndian32At(const Buffer: TBytes; const Offset: Integer): UInt32; static;
    class function DeriveKey(const Password: string; const Salt: TBytes; const Parameters: TArgon2Parameters): TBytes; static;

  public
    const
      SaltSize    = 16;
      HeaderSize  = 29;
      NonceOffset = HeaderSize;
      Overhead    = HeaderSize + TAesGcm.NonceSize + TAesGcm.TagSize;

    /// <summary>
    ///   Encrypts a message under a password, a fresh random salt and a fresh random nonce.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The parameters are outside the limits of RFC 9106.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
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
    class function Open(const Password: string;
                        const Encrypted, AssociatedData: TBytes;
                        const Limits: TPasswordHashLimits;
                        out Plaintext: TBytes): TPasswordDecryption; static;
  end;

implementation

uses
  Crypto4D.Bytes,
  Crypto4D.Random,
  Crypto4D.Argon2,
  Crypto4D.Argon2.Variant;

class function TPasswordEnvelope.Seal(const Password: string;
                                      const Plaintext: TBytes;
                                      const Parameters: TArgon2Parameters;
                                      const AssociatedData: TBytes): TBytes;
begin
  const Salt = TCryptoRandom.Bytes(SaltSize);
  const Key  = DeriveKey(Password, Salt, Parameters);
  try
    const Header        = BuildHeader(Parameters, Salt);
    const Nonce         = TCryptoRandom.Bytes(TAesGcm.NonceSize);
    const Authenticated = Header + AssociatedData;
    const Sealed        = TAesGcm.Seal(Key, Nonce, Plaintext, Authenticated);

    Result := Header + Nonce + Sealed;
  finally
    TByteArrays.Wipe(Key);
  end;
end;

class function TPasswordEnvelope.BuildHeader(const Parameters: TArgon2Parameters; const Salt: TBytes): TBytes;
begin
  SetLength(Result, HeaderSize);
  Result[VersionOffset] := Version;
  PutBigEndian32(Result, MemoryOffset, UInt32(Parameters.MemoryKiB));
  PutBigEndian32(Result, PassesOffset, UInt32(Parameters.Passes));
  PutBigEndian32(Result, ParallelismOffset, UInt32(Parameters.Parallelism));
  Move(Salt[0], Result[SaltOffset], SaltSize);
end;

class procedure TPasswordEnvelope.PutBigEndian32(const Buffer: TBytes; const Offset: Integer; const Value: UInt32);
begin
  Buffer[Offset]     := Byte(Value shr 24);
  Buffer[Offset + 1] := Byte(Value shr 16);
  Buffer[Offset + 2] := Byte(Value shr 8);
  Buffer[Offset + 3] := Byte(Value);
end;

class function TPasswordEnvelope.Open(const Password: string;
                                      const Encrypted, AssociatedData: TBytes;
                                      const Limits: TPasswordHashLimits;
                                      out Plaintext: TBytes): TPasswordDecryption;
begin
  Plaintext := nil;

  var Parameters: TArgon2Parameters;
  var Salt: TBytes;
  var Rejection: TPasswordDecryption;
  const IsReadable = TryReadHeader(Encrypted, Limits, Parameters, Salt, Rejection);
  if not IsReadable then
    Exit(Rejection);

  Result := Decrypt(Password, Encrypted, AssociatedData, Parameters, Salt, Plaintext);
end;

class function TPasswordEnvelope.TryReadHeader(const Encrypted: TBytes;
                                               const Limits: TPasswordHashLimits;
                                               out Parameters: TArgon2Parameters;
                                               out Salt: TBytes;
                                               out Rejection: TPasswordDecryption): Boolean;
begin
  Parameters := Default(TArgon2Parameters);
  Salt       := nil;
  Rejection  := TPasswordDecryption.Malformed;

  const IsEmpty = (Length(Encrypted) = 0);
  if IsEmpty then
    Exit(False);

  const IsKnownVersion = (Encrypted[VersionOffset] = Version);
  if not IsKnownVersion then
  begin
    Rejection := TPasswordDecryption.UnsupportedVersion;
    Exit(False);
  end;

  const IsLongEnough = (Length(Encrypted) >= Overhead);
  if not IsLongEnough then
    Exit(False);

  const HasAcceptableParameters = TryReadParameters(Encrypted, Limits, Parameters, Rejection);
  if not HasAcceptableParameters then
    Exit(False);

  Salt   := Copy(Encrypted, SaltOffset, SaltSize);
  Result := True;
end;

class function TPasswordEnvelope.TryReadParameters(const Encrypted: TBytes;
                                                   const Limits: TPasswordHashLimits;
                                                   out Parameters: TArgon2Parameters;
                                                   out Rejection: TPasswordDecryption): Boolean;
begin
  Parameters := Default(TArgon2Parameters);
  Rejection  := TPasswordDecryption.ExceedsLimits;

  const Memory        = BigEndian32At(Encrypted, MemoryOffset);
  const Passes        = BigEndian32At(Encrypted, PassesOffset);
  const Parallelism   = BigEndian32At(Encrypted, ParallelismOffset);
  const HighestNumber = UInt32(High(Integer));
  const FitsInInteger = ((Memory <= HighestNumber) and (Passes <= HighestNumber) and (Parallelism <= HighestNumber));
  if not FitsInInteger then
    Exit(False);

  Parameters := TArgon2Parameters.Create(Integer(Memory), Integer(Passes), Integer(Parallelism));
  if not Parameters.IsValid then
  begin
    Rejection := TPasswordDecryption.Malformed;
    Exit(False);
  end;

  Result := Limits.AllowsArgon2(Parameters);
end;

class function TPasswordEnvelope.Decrypt(const Password: string;
                                         const Encrypted, AssociatedData: TBytes;
                                         const Parameters: TArgon2Parameters;
                                         const Salt: TBytes;
                                         out Plaintext: TBytes): TPasswordDecryption;
begin
  const SealedSize    = Length(Encrypted) - Overhead + TAesGcm.TagSize;
  const Header        = Copy(Encrypted, 0, HeaderSize);
  const Nonce         = Copy(Encrypted, NonceOffset, TAesGcm.NonceSize);
  const Sealed        = Copy(Encrypted, NonceOffset + TAesGcm.NonceSize, SealedSize);
  const Authenticated = Header + AssociatedData;
  const Key           = DeriveKey(Password, Salt, Parameters);
  try
    const IsAuthentic = TAesGcm.TryOpen(Key, Nonce, Sealed, Authenticated, Plaintext);
    if IsAuthentic then
      Result := TPasswordDecryption.Decrypted
    else
      Result := TPasswordDecryption.Failed;
  finally
    TByteArrays.Wipe(Key);
  end;
end;

class function TPasswordEnvelope.BigEndian32At(const Buffer: TBytes; const Offset: Integer): UInt32;
begin
  Result := (UInt32(Buffer[Offset]) shl 24) or
            (UInt32(Buffer[Offset + 1]) shl 16) or
            (UInt32(Buffer[Offset + 2]) shl 8) or
            UInt32(Buffer[Offset + 3]);
end;

class function TPasswordEnvelope.DeriveKey(const Password: string; const Salt: TBytes; const Parameters: TArgon2Parameters): TBytes;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  try
    Result := TArgon2.Derive(TArgon2Variant.Argon2id, PasswordBytes, Salt, Parameters, KeySize);
  finally
    TByteArrays.Wipe(PasswordBytes);
  end;
end;

end.
