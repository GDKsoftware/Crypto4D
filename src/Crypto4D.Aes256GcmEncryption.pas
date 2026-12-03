unit Crypto4D.Aes256GcmEncryption;

interface

uses
  System.SysUtils,
  Crypto4D.AesGcm;

type
  /// <summary>
  ///   Encrypts and authenticates messages with AES-256-GCM and a random nonce per message. An encrypted
  ///   message is the 12 byte nonce, the ciphertext and the 16 byte tag in one array, 28 bytes longer than the
  ///   plaintext. A message that was changed, or that is opened with another key, does not decrypt.
  ///   One key should encrypt no more than 2^32 messages, because the nonces are random.
  ///   TPasswordEncryption encrypts under a password instead of a key.
  /// </summary>
  TAes256GcmEncryption = class
  private
    class procedure GuardKey(const Key: TBytes); static;

  public
    const
      KeySize  = 32;
      Overhead = TAesGcm.NonceSize + TAesGcm.TagSize;

    /// <summary>
    ///   Returns a new random key of 32 bytes.
    /// </summary>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function GenerateKey: TBytes; static;

    /// <summary>
    ///   Encrypts a message under a fresh random nonce.
    /// </summary>
    /// <param name="Key">32 bytes, from GenerateKey or from a key derivation function. A password is not a
    ///   key.</param>
    /// <param name="Plaintext">The message; may be empty.</param>
    /// <param name="AssociatedData">Bytes that are authenticated but not encrypted and not stored in the
    ///   result, such as a record id; may be empty. Decrypting needs the same bytes.</param>
    /// <returns>Nonce, ciphertext and tag in one array.</returns>
    /// <exception cref="ECrypto4DArgumentError">The key is not 32 bytes, or the plaintext is longer than
    ///   TAesGcm.MaximumPlaintextSize.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function Encrypt(const Key, Plaintext: TBytes; const AssociatedData: TBytes = nil): TBytes; static;

    /// <summary>
    ///   Decrypts a message made by Encrypt.
    /// </summary>
    /// <param name="Plaintext">The message when the result is True, otherwise empty.</param>
    /// <param name="AssociatedData">The associated data that was given to Encrypt; nil for none.</param>
    /// <returns>True when the message is authentic. False when it is too short, was changed, or was encrypted
    ///   with another key or with other associated data.</returns>
    /// <exception cref="ECrypto4DArgumentError">The key is not 32 bytes.</exception>
    class function TryDecrypt(const Key, Encrypted: TBytes;
                              out Plaintext: TBytes;
                              const AssociatedData: TBytes = nil): Boolean; static;

    /// <summary>
    ///   Encrypts the UTF-8 bytes of a text and returns the encrypted message as Base64 without line breaks.
    /// </summary>
    /// <param name="AssociatedData">Bytes that are authenticated but not encrypted and not stored in the
    ///   result; may be empty. Decrypting needs the same bytes.</param>
    /// <exception cref="ECrypto4DArgumentError">The key is not 32 bytes.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function EncryptString(const Key: TBytes;
                                 const Text: string;
                                 const AssociatedData: TBytes = nil): string; static;

    /// <summary>
    ///   Decrypts a text made by EncryptString.
    /// </summary>
    /// <param name="Text">The text when the result is True, otherwise empty.</param>
    /// <param name="AssociatedData">The associated data that was given to EncryptString; nil for none.</param>
    /// <returns>True when the message is authentic. False when Encrypted is not Base64 as EncryptString writes
    ///   it, was changed, was encrypted with another key or with other associated data, or does not decrypt to
    ///   UTF-8.</returns>
    /// <exception cref="ECrypto4DArgumentError">The key is not 32 bytes.</exception>
    class function TryDecryptString(const Key: TBytes;
                                    const Encrypted: string;
                                    out Text: string;
                                    const AssociatedData: TBytes = nil): Boolean; static;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.Random,
  Crypto4D.EncryptionText;

resourcestring
  UnsupportedKeySize = 'An AES-256-GCM key must be %d bytes, but this one is %d bytes';

class function TAes256GcmEncryption.GenerateKey: TBytes;
begin
  Result := TCryptoRandom.Bytes(KeySize);
end;

class function TAes256GcmEncryption.Encrypt(const Key, Plaintext: TBytes; const AssociatedData: TBytes): TBytes;
begin
  GuardKey(Key);

  const Nonce  = TCryptoRandom.Bytes(TAesGcm.NonceSize);
  const Sealed = TAesGcm.Seal(Key, Nonce, Plaintext, AssociatedData);

  Result := Nonce + Sealed;
end;

class function TAes256GcmEncryption.TryDecrypt(const Key, Encrypted: TBytes;
                                               out Plaintext: TBytes;
                                               const AssociatedData: TBytes): Boolean;
begin
  Plaintext := nil;
  GuardKey(Key);

  const HasNonceAndTag = (Length(Encrypted) >= Overhead);
  if not HasNonceAndTag then
    Exit(False);

  const Nonce  = Copy(Encrypted, 0, TAesGcm.NonceSize);
  const Sealed = Copy(Encrypted, TAesGcm.NonceSize, Length(Encrypted) - TAesGcm.NonceSize);

  Result := TAesGcm.TryOpen(Key, Nonce, Sealed, AssociatedData, Plaintext);
end;

class function TAes256GcmEncryption.EncryptString(const Key: TBytes;
                                                  const Text: string;
                                                  const AssociatedData: TBytes): string;
begin
  const Plaintext = TEncoding.UTF8.GetBytes(Text);
  try
    const Encrypted = Encrypt(Key, Plaintext, AssociatedData);
    Result := TEncryptionText.EncodeBase64(Encrypted);
  finally
    TByteArrays.Wipe(Plaintext);
  end;
end;

class function TAes256GcmEncryption.TryDecryptString(const Key: TBytes;
                                                     const Encrypted: string;
                                                     out Text: string;
                                                     const AssociatedData: TBytes): Boolean;
begin
  Text := '';

  var Message: TBytes;
  const IsBase64 = TEncryptionText.TryDecodeBase64(Encrypted, Message);

  var Plaintext: TBytes;
  try
    const IsAuthentic = (TryDecrypt(Key, Message, Plaintext, AssociatedData) and IsBase64);
    if not IsAuthentic then
      Exit(False);

    Result := TEncryptionText.TryDecodeUtf8(Plaintext, Text);
  finally
    TByteArrays.Wipe(Plaintext);
  end;
end;

class procedure TAes256GcmEncryption.GuardKey(const Key: TBytes);
begin
  const ActualSize   = Length(Key);
  const HasValidSize = (ActualSize = KeySize);
  if not HasValidSize then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedKeySize, [KeySize, ActualSize]);
end;

end.
