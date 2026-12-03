unit Crypto4D.Errors;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   Base class of every exception that Crypto4D raises itself. Beside these, the RTL raises EOutOfMemory when
  ///   the operating system cannot deliver memory; the routines that allocate the memory of Argon2 say so.
  /// </summary>
  ECrypto4DError = class(Exception);

  /// <summary>
  ///   Raised when a caller passes a value that a function can never work with, such as a key of the wrong length.
  ///   Bad signatures and other bad input from outside do not raise; they make a verification return False.
  /// </summary>
  ECrypto4DArgumentError = class(ECrypto4DError);

  /// <summary>
  ///   Raised by TBigInteger for a division by zero, a subtraction with a negative result and a modular inverse
  ///   that does not exist.
  /// </summary>
  ECrypto4DArithmeticError = class(ECrypto4DError);

  /// <summary>
  ///   Raised when the operating system cannot deliver random bytes for a key, a nonce or a salt.
  /// </summary>
  ECrypto4DRandomError = class(ECrypto4DError);

  /// <summary>
  ///   Raised when an object is used in a state it cannot work in, such as an AES cipher that was wiped. This
  ///   points at a fault in the calling code or in Crypto4D, not at bad input.
  /// </summary>
  ECrypto4DStateError = class(ECrypto4DError);

implementation

end.
