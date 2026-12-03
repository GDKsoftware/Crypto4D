unit Crypto4D.PasswordEncryption.DecryptionOutcome;

interface

type
  {$SCOPEDENUMS ON}
  /// <summary>
  ///   The outcome of decrypting a message that was encrypted with a password.
  /// </summary>
  /// <remarks>
  ///   Decrypted: the message is authentic and was decrypted. Failed: the password is wrong, or the message
  ///   or its associated data was changed; the two cannot be told apart. OutsideLimits: the Argon2id
  ///   parameters of the message are outside the TPasswordHashLimits that were passed, above a maximum or
  ///   below a minimum; nothing was computed. UnsupportedVersion: the first byte names a version of the format
  ///   that Crypto4D does not read. Malformed: the message is too short, is not Base64 as EncryptString writes
  ///   it, has Argon2id parameters outside the limits of RFC 9106, or decrypts to bytes that are not UTF-8
  ///   where a text was expected.
  /// </remarks>
  TPasswordDecryptionOutcome = (Decrypted, Failed, OutsideLimits, UnsupportedVersion, Malformed);
  {$SCOPEDENUMS OFF}

implementation

end.
