unit Crypto4D.PasswordEncryption;

interface

uses
  System.SysUtils,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordEncryption.DecryptionOutcome,
  Crypto4D.PasswordEnvelope;

type
  /// <summary>
  ///   Encrypts and authenticates messages under a password: Argon2id derives the key, AES-256-GCM encrypts.
  ///   The message carries the Argon2id parameters, a random salt, a commitment to the key and a random nonce;
  ///   TPasswordEnvelope describes the format. A message is 89 bytes longer than its plaintext.
  /// </summary>
  TPasswordEncryption = class
  public
    const
      Overhead = TPasswordEnvelope.Overhead;

    /// <summary>
    ///   Encrypts a message under a password, with a key that Argon2id derives from the password with
    ///   TArgon2Parameters.Recommended.
    /// </summary>
    /// <param name="Password">The password; hashed as its UTF-8 bytes.</param>
    /// <param name="Plaintext">The message; may be empty.</param>
    /// <param name="AssociatedData">Bytes that are authenticated but not encrypted and not stored in the
    ///   result; may be empty. Decrypting needs the same bytes.</param>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function Encrypt(const Password: string;
                           const Plaintext: TBytes;
                           const AssociatedData: TBytes = nil): TBytes; overload; static;

    /// <summary>
    ///   Encrypts a message under a password, with Argon2id parameters of your choice. Decrypting a message
    ///   whose parameters are above TPasswordHashLimits.ForMessages needs limits of your own.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The parameters are Default(TArgon2Parameters), use less memory
    ///   or fewer passes than TPasswordHashLimits.ForMessages allows, or ask for memory that does not fit in
    ///   the address space of the program.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function Encrypt(const Password: string;
                           const Plaintext: TBytes;
                           const Parameters: TArgon2Parameters;
                           const AssociatedData: TBytes = nil): TBytes; overload; static;

    /// <summary>
    ///   Decrypts a message made by Encrypt, within TPasswordHashLimits.ForMessages.
    /// </summary>
    /// <param name="Plaintext">The message when the result is True, otherwise empty.</param>
    /// <param name="AssociatedData">The associated data that was given to Encrypt; nil for none.</param>
    /// <returns>False when the message is too short, has an unknown version, has a cost outside the limits,
    ///   was changed, or was encrypted with another password or other associated data.</returns>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function TryDecrypt(const Password: string;
                              const Encrypted: TBytes;
                              out Plaintext: TBytes;
                              const AssociatedData: TBytes = nil): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a message made by Encrypt within limits of your choice, and tells why it does not decrypt. A
    ///   message whose Argon2id parameters are outside Limits gives OutsideLimits before Argon2id runs.
    /// </summary>
    /// <param name="Limits">TPasswordHashLimits.ForMessages, or limits of your own.</param>
    /// <param name="Plaintext">The message when the result is True, otherwise empty.</param>
    /// <param name="Outcome">Decrypted, Failed, OutsideLimits, UnsupportedVersion or Malformed.</param>
    /// <param name="AssociatedData">The associated data that was given to Encrypt; nil for none.</param>
    /// <returns>True when Outcome is Decrypted.</returns>
    /// <exception cref="ECrypto4DArgumentError">Limits allow memory that does not fit in the address space of
    ///   the program, and the message asks for it.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function TryDecrypt(const Password: string;
                              const Encrypted: TBytes;
                              const Limits: TPasswordHashLimits;
                              out Plaintext: TBytes;
                              out Outcome: TPasswordDecryptionOutcome;
                              const AssociatedData: TBytes = nil): Boolean; overload; static;

    /// <summary>
    ///   Encrypts the UTF-8 bytes of a text under a password and returns the message as Base64 without line
    ///   breaks.
    /// </summary>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function EncryptString(const Password, Text: string;
                                 const AssociatedData: TBytes = nil): string; overload; static;

    /// <summary>
    ///   Encrypts the UTF-8 bytes of a text under a password with Argon2id parameters of your choice.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The parameters are Default(TArgon2Parameters), use less memory
    ///   or fewer passes than TPasswordHashLimits.ForMessages allows, or ask for memory that does not fit in
    ///   the address space of the program.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function EncryptString(const Password, Text: string;
                                 const Parameters: TArgon2Parameters;
                                 const AssociatedData: TBytes = nil): string; overload; static;

    /// <summary>
    ///   Decrypts a text made by EncryptString, within TPasswordHashLimits.ForMessages.
    /// </summary>
    /// <param name="Text">The text when the result is True, otherwise empty.</param>
    /// <param name="AssociatedData">The associated data that was given to EncryptString; nil for none.</param>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function TryDecryptString(const Password, Encrypted: string;
                                    out Text: string;
                                    const AssociatedData: TBytes = nil): Boolean; overload; static;

    /// <summary>
    ///   Decrypts a text made by EncryptString within limits of your choice, and tells why it does not
    ///   decrypt. Text that is not Base64 as EncryptString writes it, or a plaintext that is not UTF-8, gives
    ///   Malformed.
    /// </summary>
    /// <param name="Limits">TPasswordHashLimits.ForMessages, or limits of your own.</param>
    /// <param name="Text">The text when the result is True, otherwise empty.</param>
    /// <param name="Outcome">Decrypted, Failed, OutsideLimits, UnsupportedVersion or Malformed.</param>
    /// <param name="AssociatedData">The associated data that was given to EncryptString; nil for none.</param>
    /// <returns>True when Outcome is Decrypted.</returns>
    /// <exception cref="ECrypto4DArgumentError">Limits allow memory that does not fit in the address space of
    ///   the program, and the message asks for it.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory of Argon2.</exception>
    class function TryDecryptString(const Password, Encrypted: string;
                                    const Limits: TPasswordHashLimits;
                                    out Text: string;
                                    out Outcome: TPasswordDecryptionOutcome;
                                    const AssociatedData: TBytes = nil): Boolean; overload; static;
  end;

implementation

uses
  Crypto4D.Bytes,
  Crypto4D.EncryptionText;

class function TPasswordEncryption.Encrypt(const Password: string;
                                           const Plaintext: TBytes;
                                           const AssociatedData: TBytes): TBytes;
begin
  const Recommended = TArgon2Parameters.Recommended;
  Result := Encrypt(Password, Plaintext, Recommended, AssociatedData);
end;

class function TPasswordEncryption.Encrypt(const Password: string;
                                           const Plaintext: TBytes;
                                           const Parameters: TArgon2Parameters;
                                           const AssociatedData: TBytes): TBytes;
begin
  Result := TPasswordEnvelope.Seal(Password, Plaintext, Parameters, AssociatedData);
end;

class function TPasswordEncryption.TryDecrypt(const Password: string;
                                              const Encrypted: TBytes;
                                              out Plaintext: TBytes;
                                              const AssociatedData: TBytes): Boolean;
begin
  const Limits = TPasswordHashLimits.ForMessages;
  var Outcome: TPasswordDecryptionOutcome;
  Result := TryDecrypt(Password, Encrypted, Limits, Plaintext, Outcome, AssociatedData);
end;

class function TPasswordEncryption.TryDecrypt(const Password: string;
                                              const Encrypted: TBytes;
                                              const Limits: TPasswordHashLimits;
                                              out Plaintext: TBytes;
                                              out Outcome: TPasswordDecryptionOutcome;
                                              const AssociatedData: TBytes): Boolean;
begin
  Outcome := TPasswordEnvelope.Open(Password, Encrypted, AssociatedData, Limits, Plaintext);
  Result  := (Outcome = TPasswordDecryptionOutcome.Decrypted);
end;

class function TPasswordEncryption.EncryptString(const Password, Text: string;
                                                 const AssociatedData: TBytes): string;
begin
  const Recommended = TArgon2Parameters.Recommended;
  Result := EncryptString(Password, Text, Recommended, AssociatedData);
end;

class function TPasswordEncryption.EncryptString(const Password, Text: string;
                                                 const Parameters: TArgon2Parameters;
                                                 const AssociatedData: TBytes): string;
begin
  const Plaintext = TEncoding.UTF8.GetBytes(Text);
  try
    const Encrypted = Encrypt(Password, Plaintext, Parameters, AssociatedData);
    Result := TEncryptionText.EncodeBase64(Encrypted);
  finally
    TByteArrays.Wipe(Plaintext);
  end;
end;

class function TPasswordEncryption.TryDecryptString(const Password, Encrypted: string;
                                                    out Text: string;
                                                    const AssociatedData: TBytes): Boolean;
begin
  const Limits = TPasswordHashLimits.ForMessages;
  var Outcome: TPasswordDecryptionOutcome;
  Result := TryDecryptString(Password, Encrypted, Limits, Text, Outcome, AssociatedData);
end;

class function TPasswordEncryption.TryDecryptString(const Password, Encrypted: string;
                                                    const Limits: TPasswordHashLimits;
                                                    out Text: string;
                                                    out Outcome: TPasswordDecryptionOutcome;
                                                    const AssociatedData: TBytes): Boolean;
begin
  Text    := '';
  Outcome := TPasswordDecryptionOutcome.Malformed;

  var Message: TBytes;
  const IsBase64 = TEncryptionText.TryDecodeBase64(Encrypted, Message);
  if not IsBase64 then
    Exit(False);

  var Plaintext: TBytes;
  try
    const IsDecrypted = TryDecrypt(Password, Message, Limits, Plaintext, Outcome, AssociatedData);
    if not IsDecrypted then
      Exit(False);

    const IsUtf8 = TEncryptionText.TryDecodeUtf8(Plaintext, Text);
    if not IsUtf8 then
      Outcome := TPasswordDecryptionOutcome.Malformed;
    Result := IsUtf8;
  finally
    TByteArrays.Wipe(Plaintext);
  end;
end;

end.
