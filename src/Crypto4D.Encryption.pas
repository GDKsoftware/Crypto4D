unit Crypto4D.Encryption;

interface

uses
  System.SysUtils,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordDecryption,
  Crypto4D.PasswordEnvelope;

type
  /// <summary>
  ///   Encrypts and authenticates messages with AES-256-GCM and a random nonce per message. An encrypted
  ///   message is the 12 byte nonce, the ciphertext and the 16 byte tag in one array, 28 bytes longer than the
  ///   plaintext. A message that was changed, or that is opened with another key, does not decrypt.
  ///   One key should encrypt no more than 2^32 messages, because the nonces are random.
  ///   EncryptWithPassword encrypts under a password instead of a key; see TPasswordEnvelope for its format.
  /// </summary>
  TAes256GcmEncryption = class
  private
    class procedure GuardKey(const Key: TBytes); static;
    class function EncodeBase64(const Bytes: TBytes): string; static;
    class function DecodeBase64(const Text: string): TBytes; static;
    class function TryDecodeExactBase64(const Text: string; out Bytes: TBytes): Boolean; static;
    class function DecodeText(const Plaintext: TBytes): string; static;

  public
    const
      KeySize          = 32;
      Overhead         = 28;
      PasswordOverhead = TPasswordEnvelope.Overhead;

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
    /// <exception cref="ECrypto4DArgumentError">The key is not 32 bytes.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function Encrypt(const Key, Plaintext: TBytes; const AssociatedData: TBytes = nil): TBytes; static;

    /// <summary>
    ///   Decrypts a message made by Encrypt without associated data.
    /// </summary>
    /// <param name="Plaintext">The message when the result is True, otherwise empty.</param>
    /// <returns>True when the message is authentic. False when it is too short, was changed or was encrypted
    ///   with another key.</returns>
    /// <exception cref="ECrypto4DArgumentError">The key is not 32 bytes.</exception>
    class function TryDecrypt(const Key, Encrypted: TBytes; out Plaintext: TBytes): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a message made by Encrypt with associated data.
    /// </summary>
    /// <param name="Plaintext">The message when the result is True, otherwise empty.</param>
    /// <returns>True when the message is authentic. False when it is too short, was changed, or was encrypted
    ///   with another key or with other associated data.</returns>
    /// <exception cref="ECrypto4DArgumentError">The key is not 32 bytes.</exception>
    class function TryDecrypt(const Key, Encrypted, AssociatedData: TBytes; out Plaintext: TBytes): Boolean; overload; static;

    /// <summary>
    ///   Encrypts the UTF-8 bytes of a text and returns the encrypted message as Base64 without line breaks.
    /// </summary>
    /// <param name="AssociatedData">Bytes that are authenticated but not encrypted and not stored in the
    ///   result; may be empty. Decrypting needs the same bytes.</param>
    /// <exception cref="ECrypto4DArgumentError">The key is not 32 bytes.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function EncryptString(const Key: TBytes; const Text: string; const AssociatedData: TBytes = nil): string; static;

    /// <summary>
    ///   Decrypts a text made by EncryptString without associated data.
    /// </summary>
    /// <param name="Text">The text when the result is True, otherwise empty.</param>
    /// <returns>True when the message is authentic. False when Encrypted is not such a message, was changed or
    ///   was encrypted with another key.</returns>
    /// <exception cref="ECrypto4DArgumentError">The key is not 32 bytes.</exception>
    class function TryDecryptString(const Key: TBytes; const Encrypted: string; out Text: string): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a text made by EncryptString with associated data.
    /// </summary>
    /// <param name="Text">The text when the result is True, otherwise empty.</param>
    /// <returns>True when the message is authentic. False when Encrypted is not such a message, was changed, or
    ///   was encrypted with another key or with other associated data.</returns>
    /// <exception cref="ECrypto4DArgumentError">The key is not 32 bytes.</exception>
    class function TryDecryptString(const Key: TBytes; const Encrypted: string; const AssociatedData: TBytes; out Text: string): Boolean; overload; static;

    /// <summary>
    ///   Encrypts a message under a password, with a key that Argon2id derives from the password with
    ///   TArgon2Parameters.Recommended. The result holds the parameters, a random salt, a random nonce, the
    ///   ciphertext and the tag, 57 bytes longer than the plaintext.
    /// </summary>
    /// <param name="Password">The password; hashed as its UTF-8 bytes.</param>
    /// <param name="Plaintext">The message; may be empty.</param>
    /// <param name="AssociatedData">Bytes that are authenticated but not encrypted and not stored in the
    ///   result; may be empty. Decrypting needs the same bytes.</param>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function EncryptWithPassword(const Password: string;
                                       const Plaintext: TBytes;
                                       const AssociatedData: TBytes = nil): TBytes; overload; static;

    /// <summary>
    ///   Encrypts a message under a password, with Argon2id parameters of your choice. Decrypting a message
    ///   whose parameters are above TPasswordHashLimits.Standard needs the overload with limits.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The parameters are outside the limits of RFC 9106.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function EncryptWithPassword(const Password: string;
                                       const Plaintext: TBytes;
                                       const Parameters: TArgon2Parameters;
                                       const AssociatedData: TBytes = nil): TBytes; overload; static;

    /// <summary>
    ///   Decrypts a message made by EncryptWithPassword without associated data, within
    ///   TPasswordHashLimits.Standard.
    /// </summary>
    /// <param name="Plaintext">The message when the result is True, otherwise empty.</param>
    /// <returns>False when the message is too short, has an unknown version, asks for more than the limits,
    ///   was changed, or was encrypted with another password.</returns>
    class function TryDecryptWithPassword(const Password: string;
                                          const Encrypted: TBytes;
                                          out Plaintext: TBytes): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a message made by EncryptWithPassword with associated data, within
    ///   TPasswordHashLimits.Standard.
    /// </summary>
    class function TryDecryptWithPassword(const Password: string;
                                          const Encrypted, AssociatedData: TBytes;
                                          out Plaintext: TBytes): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a message made by EncryptWithPassword within limits of your choice. A message whose Argon2id
    ///   parameters are above Limits gives False before Argon2id runs.
    /// </summary>
    class function TryDecryptWithPassword(const Password: string;
                                          const Encrypted, AssociatedData: TBytes;
                                          const Limits: TPasswordHashLimits;
                                          out Plaintext: TBytes): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a message made by EncryptWithPassword within TPasswordHashLimits.Standard, and tells why it
    ///   does not decrypt.
    /// </summary>
    /// <param name="AssociatedData">The associated data given to EncryptWithPassword; nil for none.</param>
    /// <param name="Plaintext">The message when the result is True, otherwise empty.</param>
    /// <param name="Outcome">Decrypted, Failed, ExceedsLimits, UnsupportedVersion or Malformed.</param>
    /// <returns>True when Outcome is Decrypted.</returns>
    class function TryDecryptWithPassword(const Password: string;
                                          const Encrypted, AssociatedData: TBytes;
                                          out Plaintext: TBytes;
                                          out Outcome: TPasswordDecryption): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a message made by EncryptWithPassword within limits of your choice, and tells why it does not
    ///   decrypt.
    /// </summary>
    /// <param name="Outcome">Decrypted, Failed, ExceedsLimits, UnsupportedVersion or Malformed.</param>
    /// <returns>True when Outcome is Decrypted.</returns>
    class function TryDecryptWithPassword(const Password: string;
                                          const Encrypted, AssociatedData: TBytes;
                                          const Limits: TPasswordHashLimits;
                                          out Plaintext: TBytes;
                                          out Outcome: TPasswordDecryption): Boolean; overload; static;

    /// <summary>
    ///   Encrypts the UTF-8 bytes of a text under a password and returns the message of EncryptWithPassword as
    ///   Base64 without line breaks.
    /// </summary>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function EncryptStringWithPassword(const Password, Text: string;
                                             const AssociatedData: TBytes = nil): string; overload; static;

    /// <summary>
    ///   Encrypts the UTF-8 bytes of a text under a password with Argon2id parameters of your choice.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The parameters are outside the limits of RFC 9106.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function EncryptStringWithPassword(const Password, Text: string;
                                             const Parameters: TArgon2Parameters;
                                             const AssociatedData: TBytes = nil): string; overload; static;

    /// <summary>
    ///   Decrypts a text made by EncryptStringWithPassword without associated data, within
    ///   TPasswordHashLimits.Standard.
    /// </summary>
    /// <param name="Text">The text when the result is True, otherwise empty.</param>
    class function TryDecryptStringWithPassword(const Password, Encrypted: string;
                                                out Text: string): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a text made by EncryptStringWithPassword with associated data, within
    ///   TPasswordHashLimits.Standard.
    /// </summary>
    class function TryDecryptStringWithPassword(const Password, Encrypted: string;
                                                const AssociatedData: TBytes;
                                                out Text: string): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a text made by EncryptStringWithPassword within limits of your choice.
    /// </summary>
    class function TryDecryptStringWithPassword(const Password, Encrypted: string;
                                                const AssociatedData: TBytes;
                                                const Limits: TPasswordHashLimits;
                                                out Text: string): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a text made by EncryptStringWithPassword within TPasswordHashLimits.Standard, and tells why it
    ///   does not decrypt. Text that is not Base64 as EncryptStringWithPassword writes it gives Malformed.
    /// </summary>
    /// <param name="AssociatedData">The associated data given to EncryptStringWithPassword; nil for none.</param>
    /// <param name="Text">The text when the result is True, otherwise empty.</param>
    /// <param name="Outcome">Decrypted, Failed, ExceedsLimits, UnsupportedVersion or Malformed.</param>
    /// <returns>True when Outcome is Decrypted.</returns>
    class function TryDecryptStringWithPassword(const Password, Encrypted: string;
                                                const AssociatedData: TBytes;
                                                out Text: string;
                                                out Outcome: TPasswordDecryption): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a text made by EncryptStringWithPassword within limits of your choice, and tells why it does
    ///   not decrypt.
    /// </summary>
    /// <param name="Outcome">Decrypted, Failed, ExceedsLimits, UnsupportedVersion or Malformed.</param>
    /// <returns>True when Outcome is Decrypted.</returns>
    class function TryDecryptStringWithPassword(const Password, Encrypted: string;
                                                const AssociatedData: TBytes;
                                                const Limits: TPasswordHashLimits;
                                                out Text: string;
                                                out Outcome: TPasswordDecryption): Boolean; overload; static;
  end;

implementation

uses
  System.NetEncoding,
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.Random,
  Crypto4D.AesGcm;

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

class function TAes256GcmEncryption.TryDecrypt(const Key, Encrypted: TBytes; out Plaintext: TBytes): Boolean;
begin
  Result := TryDecrypt(Key, Encrypted, nil, Plaintext);
end;

class function TAes256GcmEncryption.TryDecrypt(const Key, Encrypted, AssociatedData: TBytes; out Plaintext: TBytes): Boolean;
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

class function TAes256GcmEncryption.EncryptString(const Key: TBytes; const Text: string; const AssociatedData: TBytes): string;
begin
  const Plaintext = TEncoding.UTF8.GetBytes(Text);
  try
    const Encrypted = Encrypt(Key, Plaintext, AssociatedData);
    Result := EncodeBase64(Encrypted);
  finally
    TByteArrays.Wipe(Plaintext);
  end;
end;

class function TAes256GcmEncryption.TryDecryptString(const Key: TBytes; const Encrypted: string; out Text: string): Boolean;
begin
  Result := TryDecryptString(Key, Encrypted, nil, Text);
end;

class function TAes256GcmEncryption.TryDecryptString(const Key: TBytes; const Encrypted: string; const AssociatedData: TBytes; out Text: string): Boolean;
begin
  Text := '';
  GuardKey(Key);

  const Message = DecodeBase64(Encrypted);
  var Plaintext: TBytes;
  const IsAuthentic = TryDecrypt(Key, Message, AssociatedData, Plaintext);
  if not IsAuthentic then
    Exit(False);

  Text   := DecodeText(Plaintext);
  Result := True;
end;

class function TAes256GcmEncryption.EncryptWithPassword(const Password: string;
                                                        const Plaintext: TBytes;
                                                        const AssociatedData: TBytes): TBytes;
begin
  const Recommended = TArgon2Parameters.Recommended;
  Result := EncryptWithPassword(Password, Plaintext, Recommended, AssociatedData);
end;

class function TAes256GcmEncryption.EncryptWithPassword(const Password: string;
                                                        const Plaintext: TBytes;
                                                        const Parameters: TArgon2Parameters;
                                                        const AssociatedData: TBytes): TBytes;
begin
  Result := TPasswordEnvelope.Seal(Password, Plaintext, Parameters, AssociatedData);
end;

class function TAes256GcmEncryption.TryDecryptWithPassword(const Password: string;
                                                           const Encrypted: TBytes;
                                                           out Plaintext: TBytes): Boolean;
begin
  Result := TryDecryptWithPassword(Password, Encrypted, nil, Plaintext);
end;

class function TAes256GcmEncryption.TryDecryptWithPassword(const Password: string;
                                                           const Encrypted, AssociatedData: TBytes;
                                                           out Plaintext: TBytes): Boolean;
begin
  const Standard = TPasswordHashLimits.Standard;
  Result := TryDecryptWithPassword(Password, Encrypted, AssociatedData, Standard, Plaintext);
end;

class function TAes256GcmEncryption.TryDecryptWithPassword(const Password: string;
                                                           const Encrypted, AssociatedData: TBytes;
                                                           const Limits: TPasswordHashLimits;
                                                           out Plaintext: TBytes): Boolean;
begin
  var Outcome: TPasswordDecryption;
  Result := TryDecryptWithPassword(Password, Encrypted, AssociatedData, Limits, Plaintext, Outcome);
end;

class function TAes256GcmEncryption.TryDecryptWithPassword(const Password: string;
                                                           const Encrypted, AssociatedData: TBytes;
                                                           out Plaintext: TBytes;
                                                           out Outcome: TPasswordDecryption): Boolean;
begin
  const Standard = TPasswordHashLimits.Standard;
  Result := TryDecryptWithPassword(Password, Encrypted, AssociatedData, Standard, Plaintext, Outcome);
end;

class function TAes256GcmEncryption.TryDecryptWithPassword(const Password: string;
                                                           const Encrypted, AssociatedData: TBytes;
                                                           const Limits: TPasswordHashLimits;
                                                           out Plaintext: TBytes;
                                                           out Outcome: TPasswordDecryption): Boolean;
begin
  Outcome := TPasswordEnvelope.Open(Password, Encrypted, AssociatedData, Limits, Plaintext);
  Result  := (Outcome = TPasswordDecryption.Decrypted);
end;

class function TAes256GcmEncryption.EncryptStringWithPassword(const Password, Text: string;
                                                              const AssociatedData: TBytes): string;
begin
  const Recommended = TArgon2Parameters.Recommended;
  Result := EncryptStringWithPassword(Password, Text, Recommended, AssociatedData);
end;

class function TAes256GcmEncryption.EncryptStringWithPassword(const Password, Text: string;
                                                              const Parameters: TArgon2Parameters;
                                                              const AssociatedData: TBytes): string;
begin
  const Plaintext = TEncoding.UTF8.GetBytes(Text);
  try
    const Encrypted = EncryptWithPassword(Password, Plaintext, Parameters, AssociatedData);
    Result := EncodeBase64(Encrypted);
  finally
    TByteArrays.Wipe(Plaintext);
  end;
end;

class function TAes256GcmEncryption.TryDecryptStringWithPassword(const Password, Encrypted: string;
                                                                 out Text: string): Boolean;
begin
  Result := TryDecryptStringWithPassword(Password, Encrypted, nil, Text);
end;

class function TAes256GcmEncryption.TryDecryptStringWithPassword(const Password, Encrypted: string;
                                                                 const AssociatedData: TBytes;
                                                                 out Text: string): Boolean;
begin
  const Standard = TPasswordHashLimits.Standard;
  Result := TryDecryptStringWithPassword(Password, Encrypted, AssociatedData, Standard, Text);
end;

class function TAes256GcmEncryption.TryDecryptStringWithPassword(const Password, Encrypted: string;
                                                                 const AssociatedData: TBytes;
                                                                 const Limits: TPasswordHashLimits;
                                                                 out Text: string): Boolean;
begin
  var Outcome: TPasswordDecryption;
  Result := TryDecryptStringWithPassword(Password, Encrypted, AssociatedData, Limits, Text, Outcome);
end;

class function TAes256GcmEncryption.TryDecryptStringWithPassword(const Password, Encrypted: string;
                                                                 const AssociatedData: TBytes;
                                                                 out Text: string;
                                                                 out Outcome: TPasswordDecryption): Boolean;
begin
  const Standard = TPasswordHashLimits.Standard;
  Result := TryDecryptStringWithPassword(Password, Encrypted, AssociatedData, Standard, Text, Outcome);
end;

class function TAes256GcmEncryption.TryDecryptStringWithPassword(const Password, Encrypted: string;
                                                                 const AssociatedData: TBytes;
                                                                 const Limits: TPasswordHashLimits;
                                                                 out Text: string;
                                                                 out Outcome: TPasswordDecryption): Boolean;
begin
  Text    := '';
  Outcome := TPasswordDecryption.Malformed;

  var Message: TBytes;
  if not TryDecodeExactBase64(Encrypted, Message) then
    Exit(False);

  var Plaintext: TBytes;
  const IsDecrypted = TryDecryptWithPassword(Password, Message, AssociatedData, Limits, Plaintext, Outcome);
  if not IsDecrypted then
    Exit(False);

  Text   := DecodeText(Plaintext);
  Result := True;
end;

class procedure TAes256GcmEncryption.GuardKey(const Key: TBytes);
begin
  const ActualSize   = Length(Key);
  const HasValidSize = (ActualSize = KeySize);
  if not HasValidSize then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedKeySize, [KeySize, ActualSize]);
end;

class function TAes256GcmEncryption.EncodeBase64(const Bytes: TBytes): string;
begin
  const Encoding = TBase64Encoding.Create(0);
  try
    Result := Encoding.EncodeBytesToString(Bytes);
  finally
    Encoding.Free;
  end;
end;

class function TAes256GcmEncryption.DecodeBase64(const Text: string): TBytes;
begin
  const Encoding = TBase64Encoding.Create(0);
  try
    Result := Encoding.DecodeStringToBytes(Text);
  finally
    Encoding.Free;
  end;
end;

class function TAes256GcmEncryption.TryDecodeExactBase64(const Text: string; out Bytes: TBytes): Boolean;
begin
  Bytes := DecodeBase64(Text);

  const Reencoded = EncodeBase64(Bytes);
  Result := (Reencoded = Text);
  if not Result then
    Bytes := nil;
end;

class function TAes256GcmEncryption.DecodeText(const Plaintext: TBytes): string;
begin
  try
    Result := TEncoding.UTF8.GetString(Plaintext);
  finally
    TByteArrays.Wipe(Plaintext);
  end;
end;

end.
