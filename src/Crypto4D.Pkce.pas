unit Crypto4D.Pkce;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   Proof Key for Code Exchange (RFC 7636) with the method S256: the client makes a code verifier, sends its
  ///   challenge with the authorization request and the verifier itself with the token request; the server
  ///   checks that the two belong together.
  /// </summary>
  TPkce = class
  private
    const
      DefaultVerifierBytes = 32;
      BitsPerCharacter     = 6;
      BitsPerByte          = 8;
      UnreservedSymbols    = '-._~';

    class function IsUnreserved(const Character: Char): Boolean; static;
    class procedure GuardVerifierLength(const VerifierLength: Integer); static;
    class function RandomVerifier(const ByteCount, VerifierLength: Integer): string; static;

  public
    const
      /// <summary>The value of the parameter code_challenge_method.</summary>
      ChallengeMethod       = 'S256';
      MinimumVerifierLength = 43;
      MaximumVerifierLength = 128;

    /// <summary>
    ///   Makes a code verifier of 43 characters: 32 random bytes from the operating system, as base64url, as
    ///   RFC 7636 section 4.1 recommends.
    /// </summary>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function GenerateVerifier: string; overload; static;

    /// <summary>
    ///   Makes a code verifier of the given length from base64url characters, each carrying six random bits
    ///   from the operating system.
    /// </summary>
    /// <param name="VerifierLength">From 43 up to 128.</param>
    /// <exception cref="ECrypto4DArgumentError">VerifierLength is outside 43 up to 128.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function GenerateVerifier(const VerifierLength: Integer): string; overload; static;

    /// <summary>
    ///   True when Verifier has from 43 up to 128 characters and each is an unreserved character of RFC 3986:
    ///   A-Z, a-z, 0-9, '-', '.', '_' or '~'.
    /// </summary>
    class function IsValidVerifier(const Verifier: string): Boolean; static;

    /// <summary>
    ///   The S256 code challenge of a verifier: BASE64URL(SHA-256(ASCII(Verifier))).
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">IsValidVerifier is False for Verifier.</exception>
    class function Challenge(const Verifier: string): string; static;

    /// <summary>
    ///   Checks, on the server, a verifier from a token request against the S256 challenge stored with the
    ///   authorization request (ExpectedChallenge). The challenges are compared without stopping at the first
    ///   difference.
    /// </summary>
    /// <returns>False when the verifier is not valid or its challenge differs from ExpectedChallenge.</returns>
    class function IsVerifierForChallenge(const Verifier, ExpectedChallenge: string): Boolean; static;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.Hash,
  Crypto4D.Random,
  Crypto4D.Base64Url;

resourcestring
  VerifierLengthOutsideLimits = 'A PKCE code verifier must have from %d up to %d characters, but %d were asked for';
  InvalidVerifier             = 'A PKCE code verifier must have from %d up to %d unreserved characters; this one ' +
                                'has %d characters';

class function TPkce.GenerateVerifier: string;
begin
  Result := RandomVerifier(DefaultVerifierBytes, MinimumVerifierLength);
end;

class function TPkce.GenerateVerifier(const VerifierLength: Integer): string;
begin
  GuardVerifierLength(VerifierLength);

  const ByteCount = (VerifierLength * BitsPerCharacter + BitsPerByte - 1) div BitsPerByte;
  Result := RandomVerifier(ByteCount, VerifierLength);
end;

class procedure TPkce.GuardVerifierLength(const VerifierLength: Integer);
begin
  const IsSupported = (VerifierLength >= MinimumVerifierLength) and (VerifierLength <= MaximumVerifierLength);
  if not IsSupported then
    raise ECrypto4DArgumentError.CreateFmt(VerifierLengthOutsideLimits,
                                           [MinimumVerifierLength, MaximumVerifierLength, VerifierLength]);
end;

class function TPkce.RandomVerifier(const ByteCount, VerifierLength: Integer): string;
begin
  const RandomBytes = TCryptoRandom.Bytes(ByteCount);
  try
    const Encoded = TBase64Url.Encode(RandomBytes);
    Result := Encoded.Substring(0, VerifierLength);
  finally
    TByteArrays.Wipe(RandomBytes);
  end;
end;

class function TPkce.IsValidVerifier(const Verifier: string): Boolean;
begin
  const VerifierLength = Verifier.Length;
  const HasValidLength = (VerifierLength >= MinimumVerifierLength) and (VerifierLength <= MaximumVerifierLength);
  if not HasValidLength then
    Exit(False);

  for var Character in Verifier do
  begin
    if not IsUnreserved(Character) then
      Exit(False);
  end;

  Result := True;
end;

class function TPkce.IsUnreserved(const Character: Char): Boolean;
begin
  const IsLetterOrDigit = CharInSet(Character, ['A' .. 'Z', 'a' .. 'z', '0' .. '9']);
  Result := IsLetterOrDigit or UnreservedSymbols.Contains(Character);
end;

class function TPkce.Challenge(const Verifier: string): string;
begin
  if not IsValidVerifier(Verifier) then
    raise ECrypto4DArgumentError.CreateFmt(InvalidVerifier,
                                           [MinimumVerifierLength, MaximumVerifierLength, Verifier.Length]);

  const VerifierBytes = TEncoding.ASCII.GetBytes(Verifier);
  const Digest        = TCryptoHash.Sha256(VerifierBytes);
  Result := TBase64Url.Encode(Digest);
end;

class function TPkce.IsVerifierForChallenge(const Verifier, ExpectedChallenge: string): Boolean;
begin
  if not IsValidVerifier(Verifier) then
    Exit(False);

  const ComputedChallenge = Challenge(Verifier);
  const ComputedBytes     = TEncoding.UTF8.GetBytes(ComputedChallenge);
  const ExpectedBytes     = TEncoding.UTF8.GetBytes(ExpectedChallenge);
  Result := TByteArrays.AreEqual(ComputedBytes, ExpectedBytes);
end;

end.
