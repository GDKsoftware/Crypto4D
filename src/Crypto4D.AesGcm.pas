unit Crypto4D.AesGcm;

interface

uses
  System.SysUtils,
  Crypto4D.Aes;

type
  /// <summary>
  ///   AES in Galois/Counter Mode (NIST SP 800-38D) with a 96 bit nonce and a 128 bit tag: authenticated
  ///   encryption with associated data. The caller picks the nonce, and a nonce must never be used twice with
  ///   the same key: two messages under one key and nonce reveal the XOR of their plaintexts and let an attacker
  ///   forge messages. TAes256GcmEncryption picks the nonce for you.
  /// </summary>
  TAesGcm = class
  private
    const
      BlockSize           = 16;
      QuartetSize         = 64;
      BlocksPerQuartet    = 4;
      FirstMessageCounter = 2;
      TagCounter          = 1;

    class procedure GuardKey(const Key: TBytes); static;
    class procedure GuardNonce(const Nonce: TBytes); static;
    class procedure GuardPlaintextSize(const Size: Int64); static;
    class procedure ApplyKeystream(const Cipher: TAesBlockCipher;
                                   const Nonce, Source: TBytes;
                                   const Count: NativeInt;
                                   const Target: TBytes); static;
    class function CounterBlocks(const Nonce: TBytes; const FirstCounter: UInt64): TAesBlockQuartet; static;
    class function ComputeTag(const Cipher: TAesBlockCipher;
                              const Nonce, AssociatedData, Ciphertext: TBytes;
                              const CiphertextSize: NativeInt): TBytes; static;

  public
    const
      NonceSize            = 12;
      TagSize              = 16;
      MaximumPlaintextSize = Int64(68719476704);

    /// <summary>
    ///   Encrypts and authenticates a message.
    /// </summary>
    /// <param name="Key">16, 24 or 32 bytes, for AES-128, AES-192 or AES-256.</param>
    /// <param name="Nonce">12 bytes that were never used before with this key.</param>
    /// <param name="Plaintext">The message; may be empty.</param>
    /// <param name="AssociatedData">Bytes that are authenticated but not encrypted, such as a header; may be
    ///   empty. Opening needs the same bytes.</param>
    /// <returns>The ciphertext, as long as the plaintext, followed by the 16 byte tag.</returns>
    /// <exception cref="ECrypto4DArgumentError">The key or the nonce has a wrong length, or the plaintext is
    ///   longer than MaximumPlaintextSize.</exception>
    class function Seal(const Key, Nonce, Plaintext, AssociatedData: TBytes): TBytes; static;

    /// <summary>
    ///   Checks the tag and decrypts a message. Nothing is decrypted when the tag does not match.
    /// </summary>
    /// <param name="Key">The key that sealed the message.</param>
    /// <param name="Nonce">The nonce that sealed the message, 12 bytes.</param>
    /// <param name="Sealed">Ciphertext followed by the tag, as Seal returns it.</param>
    /// <param name="AssociatedData">The associated data that was given to Seal; may be empty.</param>
    /// <param name="Plaintext">The message when the result is True, otherwise empty.</param>
    /// <returns>True when the tag matches. False when Sealed is shorter than a tag, or when the key, the nonce,
    ///   the ciphertext, the tag or the associated data differs from what was sealed.</returns>
    /// <exception cref="ECrypto4DArgumentError">The key or the nonce has a wrong length.</exception>
    class function TryOpen(const Key, Nonce, Sealed, AssociatedData: TBytes; out Plaintext: TBytes): Boolean; static;
  end;

implementation

uses
  System.Math,
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.Ghash;

resourcestring
  UnsupportedKeySize   = 'An AES-GCM key must be 16, 24 or 32 bytes, but this one is %d bytes';
  UnsupportedNonceSize = 'An AES-GCM nonce must be %d bytes, but this one is %d bytes';
  PlaintextTooLong     = 'AES-GCM encrypts at most %d bytes under one nonce, but this message is %d bytes';

class function TAesGcm.Seal(const Key, Nonce, Plaintext, AssociatedData: TBytes): TBytes;
begin
  GuardKey(Key);
  GuardNonce(Nonce);
  const PlaintextSize = Length(Plaintext);
  GuardPlaintextSize(PlaintextSize);

  var Cipher := TAesBlockCipher.Create(Key);
  try
    SetLength(Result, PlaintextSize + TagSize);
    ApplyKeystream(Cipher, Nonce, Plaintext, PlaintextSize, Result);

    const Tag = ComputeTag(Cipher, Nonce, AssociatedData, Result, PlaintextSize);
    Move(Tag[0], Result[PlaintextSize], TagSize);
  finally
    Cipher.Wipe;
  end;
end;

class function TAesGcm.TryOpen(const Key, Nonce, Sealed, AssociatedData: TBytes; out Plaintext: TBytes): Boolean;
begin
  Plaintext := nil;
  GuardKey(Key);
  GuardNonce(Nonce);

  const CiphertextSize = Length(Sealed) - TagSize;
  const HasTag         = (CiphertextSize >= 0);
  const HasValidSize   = (HasTag and (CiphertextSize <= MaximumPlaintextSize));
  if not HasValidSize then
    Exit(False);

  var Cipher := TAesBlockCipher.Create(Key);
  try
    const ExpectedTag = ComputeTag(Cipher, Nonce, AssociatedData, Sealed, CiphertextSize);
    const ActualTag   = Copy(Sealed, CiphertextSize, TagSize);
    const TagMatches  = TByteArrays.AreEqual(ExpectedTag, ActualTag);
    if not TagMatches then
      Exit(False);

    SetLength(Plaintext, CiphertextSize);
    ApplyKeystream(Cipher, Nonce, Sealed, CiphertextSize, Plaintext);
    Result := True;
  finally
    Cipher.Wipe;
  end;
end;

class procedure TAesGcm.GuardKey(const Key: TBytes);
begin
  const KeySize = Length(Key);
  if not TAesBlockCipher.IsSupportedKeySize(KeySize) then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedKeySize, [KeySize]);
end;

class procedure TAesGcm.GuardNonce(const Nonce: TBytes);
begin
  const ActualSize   = Length(Nonce);
  const HasValidSize = (ActualSize = NonceSize);
  if not HasValidSize then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedNonceSize, [NonceSize, ActualSize]);
end;

class procedure TAesGcm.GuardPlaintextSize(const Size: Int64);
begin
  const IsTooLong = (Size > MaximumPlaintextSize);
  if IsTooLong then
    raise ECrypto4DArgumentError.CreateFmt(PlaintextTooLong, [MaximumPlaintextSize, Size]);
end;

class procedure TAesGcm.ApplyKeystream(const Cipher: TAesBlockCipher;
                                       const Nonce, Source: TBytes;
                                       const Count: NativeInt;
                                       const Target: TBytes);
begin
  var Counter: UInt64   := FirstMessageCounter;
  var Offset: NativeInt := 0;
  var Keystream         := Default(TAesBlockQuartet);

  while Offset < Count do
  begin
    const Counters  = CounterBlocks(Nonce, Counter);
    const ChunkSize = Integer(Min(Count - Offset, QuartetSize));
    Keystream := Cipher.EncryptQuartet(Counters);
    for var Index := 0 to ChunkSize - 1 do
    begin
      Target[Offset + Index] := Source[Offset + Index] xor Keystream[Index];
    end;

    Inc(Offset, ChunkSize);
    Inc(Counter, BlocksPerQuartet);
  end;

  FillChar(Keystream, SizeOf(Keystream), 0);
end;

class function TAesGcm.CounterBlocks(const Nonce: TBytes; const FirstCounter: UInt64): TAesBlockQuartet;
begin
  for var Block := 0 to BlocksPerQuartet - 1 do
  begin
    const First   = Block * BlockSize;
    const Counter = UInt32(FirstCounter + UInt64(Block));

    Move(Nonce[0], Result[First], NonceSize);
    Result[First + NonceSize]     := Byte(Counter shr 24);
    Result[First + NonceSize + 1] := Byte(Counter shr 16);
    Result[First + NonceSize + 2] := Byte(Counter shr 8);
    Result[First + NonceSize + 3] := Byte(Counter);
  end;
end;

class function TAesGcm.ComputeTag(const Cipher: TAesBlockCipher;
                                  const Nonce, AssociatedData, Ciphertext: TBytes;
                                  const CiphertextSize: NativeInt): TBytes;
begin
  const ZeroBlock = Default(TAesBlock);
  var HashKey     := Cipher.EncryptBlock(ZeroBlock);
  var Hash        := TGhash.Create(HashKey);
  try
    const AssociatedDataSize = Length(AssociatedData);
    Hash.Update(AssociatedData, AssociatedDataSize);
    Hash.Update(Ciphertext, CiphertextSize);
    Hash.UpdateLengths(UInt64(AssociatedDataSize), UInt64(CiphertextSize));
    const Digest = Hash.Digest;

    const Counters = CounterBlocks(Nonce, TagCounter);
    var TagMask    := Cipher.EncryptQuartet(Counters);

    SetLength(Result, TagSize);
    for var Index := 0 to TagSize - 1 do
    begin
      Result[Index] := Digest[Index] xor TagMask[Index];
    end;
    FillChar(TagMask, SizeOf(TagMask), 0);
  finally
    Hash.Wipe;
    FillChar(HashKey, SizeOf(HashKey), 0);
  end;
end;

end.
