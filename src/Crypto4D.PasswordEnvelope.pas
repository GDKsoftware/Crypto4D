unit Crypto4D.PasswordEnvelope;

interface

uses
  System.SysUtils,
  Crypto4D.AesGcm,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits;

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
    class function TryReadHeader(const Encrypted: TBytes; out Parameters: TArgon2Parameters; out Salt: TBytes): Boolean; static;
    class function TryReadParameters(const Encrypted: TBytes; out Parameters: TArgon2Parameters): Boolean; static;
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
    /// <returns>False when the message is too short, has an unknown version, has parameters outside the limits
    ///   of RFC 9106 or above Limits, was changed, or was encrypted with another password or other associated
    ///   data.</returns>
    class function TryOpen(const Password: string;
                           const Encrypted, AssociatedData: TBytes;
                           const Limits: TPasswordHashLimits;
                           out Plaintext: TBytes): Boolean; static;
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

class function TPasswordEnvelope.TryOpen(const Password: string;
                                         const Encrypted, AssociatedData: TBytes;
                                         const Limits: TPasswordHashLimits;
                                         out Plaintext: TBytes): Boolean;
begin
  Plaintext := nil;

  var Parameters: TArgon2Parameters;
  var Salt: TBytes;
  const IsReadable = TryReadHeader(Encrypted, Parameters, Salt);
  if not IsReadable then
    Exit(False);

  const IsWithinLimits = Limits.AllowsArgon2(Parameters);
  if not IsWithinLimits then
    Exit(False);

  const SealedSize    = Length(Encrypted) - Overhead + TAesGcm.TagSize;
  const Header        = Copy(Encrypted, 0, HeaderSize);
  const Nonce         = Copy(Encrypted, NonceOffset, TAesGcm.NonceSize);
  const Sealed        = Copy(Encrypted, NonceOffset + TAesGcm.NonceSize, SealedSize);
  const Authenticated = Header + AssociatedData;
  const Key           = DeriveKey(Password, Salt, Parameters);
  try
    Result := TAesGcm.TryOpen(Key, Nonce, Sealed, Authenticated, Plaintext);
  finally
    TByteArrays.Wipe(Key);
  end;
end;

class function TPasswordEnvelope.TryReadHeader(const Encrypted: TBytes; out Parameters: TArgon2Parameters; out Salt: TBytes): Boolean;
begin
  Parameters := Default(TArgon2Parameters);
  Salt       := nil;

  const IsLongEnough = (Length(Encrypted) >= Overhead);
  if not IsLongEnough then
    Exit(False);

  const IsKnownVersion = (Encrypted[VersionOffset] = Version);
  if not IsKnownVersion then
    Exit(False);

  const HasValidParameters = TryReadParameters(Encrypted, Parameters);
  if not HasValidParameters then
    Exit(False);

  Salt   := Copy(Encrypted, SaltOffset, SaltSize);
  Result := True;
end;

class function TPasswordEnvelope.TryReadParameters(const Encrypted: TBytes; out Parameters: TArgon2Parameters): Boolean;
begin
  Parameters := Default(TArgon2Parameters);

  const Memory        = BigEndian32At(Encrypted, MemoryOffset);
  const Passes        = BigEndian32At(Encrypted, PassesOffset);
  const Parallelism   = BigEndian32At(Encrypted, ParallelismOffset);
  const HighestNumber = UInt32(High(Integer));
  const FitsInInteger = ((Memory <= HighestNumber) and (Passes <= HighestNumber) and (Parallelism <= HighestNumber));
  if not FitsInInteger then
    Exit(False);

  Parameters := TArgon2Parameters.Create(Integer(Memory), Integer(Passes), Integer(Parallelism));
  Result     := Parameters.IsValid;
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
