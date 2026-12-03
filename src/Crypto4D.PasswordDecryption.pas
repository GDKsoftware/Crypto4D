unit Crypto4D.PasswordDecryption;

interface

type
  {$SCOPEDENUMS ON}
  /// <summary>
  ///   The outcome of decrypting a message that was encrypted with a password.
  /// </summary>
  /// <remarks>
  ///   Decrypted: the message is authentic and was decrypted. Failed: the password is wrong, or the message
  ///   or its associated data was changed; the two cannot be told apart. ExceedsLimits: the Argon2id
  ///   parameters of the message are above the TPasswordHashLimits that were passed; nothing was computed.
  ///   UnsupportedVersion: the first byte names a version of the format that Crypto4D does not read.
  ///   Malformed: the message is too short, is not valid Base64, or has Argon2id parameters outside the
  ///   limits of RFC 9106.
  /// </remarks>
  TPasswordDecryption = (Decrypted, Failed, ExceedsLimits, UnsupportedVersion, Malformed);
  {$SCOPEDENUMS OFF}

implementation

end.
