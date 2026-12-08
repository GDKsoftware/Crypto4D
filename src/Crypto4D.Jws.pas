unit Crypto4D.Jws;

interface

uses
  System.SysUtils,
  System.JSON,
  Crypto4D.Jwk,
  Crypto4D.JwkSet,
  Crypto4D.Jws.Algorithm,
  Crypto4D.Jws.VerificationOutcome;

type
  /// <summary>
  ///   A JWS whose signature was verified: its algorithm, its "kid", and its header and payload decoded.
  /// </summary>
  TVerifiedJws = record
  private
    const
      ApplicationPrefix = 'application/';
      TypeSeparator     = '/';

    var
      FAlgorithm: TJwsAlgorithm;
      FKeyId: string;
      FHeader: string;
      FPayload: TBytes;
      FMediaType: string;

    class function FullMediaType(const MediaType: string): string; static;

  public
    /// <summary>
    ///   Compares two "typ" values as RFC 7515 section 4.1.9 asks: case-insensitive, with "application/"
    ///   added in front of a value that has no slash. So 'JWT', 'jwt' and 'application/jwt' are the same type.
    /// </summary>
    /// <returns>False when either value is empty.</returns>
    class function IsSameMediaType(const Actual, Expected: string): Boolean; static;

    /// <summary>
    ///   True when the "typ" header is the same type as Expected, as IsSameMediaType compares them.
    /// </summary>
    function HasMediaType(const Expected: string): Boolean;

    /// <summary>The algorithm of the signature.</summary>
    property Algorithm: TJwsAlgorithm read FAlgorithm;
    /// <summary>The "kid" of the header, or empty.</summary>
    property KeyId: string read FKeyId;
    /// <summary>The protected header as JSON text.</summary>
    property Header: string read FHeader;
    /// <summary>The payload as bytes; for a JWT, the claims as UTF-8 JSON (see TJwtClaims.TryParse).</summary>
    property Payload: TBytes read FPayload;
    /// <summary>The "typ" header, or empty.</summary>
    property MediaType: string read FMediaType;
  end;

  /// <summary>
  ///   Verifies a JSON Web Signature (RFC 7515) in compact serialization with a key from a JWK Set. Only the
  ///   signature is checked; the claims of a JWT are checked by TJwtClaims.
  /// </summary>
  TJws = class
  private
    const
      PartSeparator = '.';
      AlgorithmName = 'alg';
      KeyIdName     = 'kid';
      CriticalName  = 'crit';
      TypeName      = 'typ';

    type
      THeaderFields = record
        Algorithm: TJwsAlgorithm;
        KeyId: string;
        MediaType: string;
      end;

      TParts = record
        Header: string;
        Payload: string;
        Signature: string;
        HeaderBytes: TBytes;
        PayloadBytes: TBytes;
        SignatureBytes: TBytes;
      end;

    class procedure GuardAllowedAlgorithms(const AllowedAlgorithms: TJwsAlgorithms); static;
    class function Verify(const Token: string;
                          const KeySet: TJwkSet;
                          const AllowedAlgorithms: TJwsAlgorithms;
                          out Verified: TVerifiedJws): TJwsVerificationOutcome; static;
    class function TryReadParts(const Token: string; out Parts: TParts): Boolean; static;
    class function TrySplit(const Token: string; out Parts: TParts): Boolean; static;
    class function ReadHeader(const HeaderBytes: TBytes;
                              const AllowedAlgorithms: TJwsAlgorithms;
                              out Fields: THeaderFields): TJwsVerificationOutcome; static;
    class function ReadHeaderMembers(const Header: TJSONObject;
                                     const AllowedAlgorithms: TJwsAlgorithms;
                                     out Fields: THeaderFields): TJwsVerificationOutcome; static;
    class function SelectKey(const KeySet: TJwkSet;
                             const Algorithm: TJwsAlgorithm;
                             const KeyId: string;
                             out Key: TJwk): TJwsVerificationOutcome; static;
    class function IsValidSignature(const Key: TJwk; const Algorithm: TJwsAlgorithm; const Parts: TParts): Boolean;
      static;

  public
    const
      /// <summary>The longest token that is read, in characters.</summary>
      MaximumTokenLength = 65536;

    /// <summary>
    ///   Verifies a compact JWS.
    /// </summary>
    /// <param name="Token">header.payload.signature, each part base64url without padding.</param>
    /// <param name="KeySet">The keys that may have signed it.</param>
    /// <param name="AllowedAlgorithms">The algorithms the caller expects; at least one.</param>
    /// <param name="Verified">Algorithm, "kid", header and payload when the result is True, otherwise
    ///   empty.</param>
    /// <returns>True only when the signature is valid; see the overload with an outcome for the reasons it is
    ///   not.</returns>
    /// <exception cref="ECrypto4DArgumentError">AllowedAlgorithms is empty.</exception>
    class function TryVerify(const Token: string;
                             const KeySet: TJwkSet;
                             const AllowedAlgorithms: TJwsAlgorithms;
                             out Verified: TVerifiedJws): Boolean; overload; static;

    /// <summary>
    ///   Verifies a compact JWS and tells why it does not verify. The key is chosen by "kid": the one key of
    ///   the set with that "kid" that is usable for the algorithm (TJwk.IsUsableFor). A token without "kid"
    ///   is verified only when exactly one key of the set is usable for its algorithm.
    /// </summary>
    /// <param name="Outcome">Verified, or the first reason the token does not verify.</param>
    /// <exception cref="ECrypto4DArgumentError">AllowedAlgorithms is empty.</exception>
    class function TryVerify(const Token: string;
                             const KeySet: TJwkSet;
                             const AllowedAlgorithms: TJwsAlgorithms;
                             out Verified: TVerifiedJws;
                             out Outcome: TJwsVerificationOutcome): Boolean; overload; static;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Rsa,
  Crypto4D.Ecdsa,
  Crypto4D.Base64Url,
  Crypto4D.Jose.Json;

resourcestring
  NoAllowedAlgorithms = 'At least one JWS algorithm must be allowed';
  UnknownAlgorithm    = 'JWS algorithm %d is not known to TJws';

class function TVerifiedJws.IsSameMediaType(const Actual, Expected: string): Boolean;
begin
  const IsEitherEmpty = Actual.IsEmpty or Expected.IsEmpty;
  if IsEitherEmpty then
    Exit(False);

  const FullActual   = FullMediaType(Actual);
  const FullExpected = FullMediaType(Expected);
  Result := SameText(FullActual, FullExpected);
end;

class function TVerifiedJws.FullMediaType(const MediaType: string): string;
begin
  const HasTopLevelType = MediaType.Contains(TypeSeparator);
  if HasTopLevelType then
    Exit(MediaType);

  Result := Format('%s%s', [ApplicationPrefix, MediaType]);
end;

function TVerifiedJws.HasMediaType(const Expected: string): Boolean;
begin
  Result := IsSameMediaType(FMediaType, Expected);
end;

class function TJws.TryVerify(const Token: string;
                              const KeySet: TJwkSet;
                              const AllowedAlgorithms: TJwsAlgorithms;
                              out Verified: TVerifiedJws): Boolean;
begin
  var Outcome: TJwsVerificationOutcome;
  Result := TryVerify(Token, KeySet, AllowedAlgorithms, Verified, Outcome);
end;

class function TJws.TryVerify(const Token: string;
                              const KeySet: TJwkSet;
                              const AllowedAlgorithms: TJwsAlgorithms;
                              out Verified: TVerifiedJws;
                              out Outcome: TJwsVerificationOutcome): Boolean;
begin
  GuardAllowedAlgorithms(AllowedAlgorithms);

  Outcome := Verify(Token, KeySet, AllowedAlgorithms, Verified);
  Result  := (Outcome = TJwsVerificationOutcome.Verified);
end;

class procedure TJws.GuardAllowedAlgorithms(const AllowedAlgorithms: TJwsAlgorithms);
begin
  const HasAllowedAlgorithm = (AllowedAlgorithms <> []);
  if not HasAllowedAlgorithm then
    raise ECrypto4DArgumentError.Create(NoAllowedAlgorithms);
end;

class function TJws.Verify(const Token: string;
                           const KeySet: TJwkSet;
                           const AllowedAlgorithms: TJwsAlgorithms;
                           out Verified: TVerifiedJws): TJwsVerificationOutcome;
begin
  Verified := Default(TVerifiedJws);

  var Parts: TParts;
  if not TryReadParts(Token, Parts) then
    Exit(TJwsVerificationOutcome.Malformed);

  var Fields: THeaderFields;
  Result := ReadHeader(Parts.HeaderBytes, AllowedAlgorithms, Fields);
  const IsHeaderAccepted = (Result = TJwsVerificationOutcome.Verified);
  if not IsHeaderAccepted then
    Exit;

  var Key: TJwk;
  Result := SelectKey(KeySet, Fields.Algorithm, Fields.KeyId, Key);
  const IsKeySelected = (Result = TJwsVerificationOutcome.Verified);
  if not IsKeySelected then
    Exit;

  if not IsValidSignature(Key, Fields.Algorithm, Parts) then
    Exit(TJwsVerificationOutcome.InvalidSignature);

  Verified.FAlgorithm := Fields.Algorithm;
  Verified.FKeyId     := Fields.KeyId;
  Verified.FMediaType := Fields.MediaType;
  Verified.FHeader    := TEncoding.UTF8.GetString(Parts.HeaderBytes);
  Verified.FPayload   := Parts.PayloadBytes;
end;

class function TJws.TryReadParts(const Token: string; out Parts: TParts): Boolean;
begin
  const IsTooLong = (Token.Length > MaximumTokenLength);
  if IsTooLong or not TrySplit(Token, Parts) then
    Exit(False);

  Result := TBase64Url.TryDecode(Parts.Header, Parts.HeaderBytes) and
            TBase64Url.TryDecode(Parts.Payload, Parts.PayloadBytes) and
            TBase64Url.TryDecode(Parts.Signature, Parts.SignatureBytes);
end;

class function TJws.TrySplit(const Token: string; out Parts: TParts): Boolean;
begin
  Parts := Default(TParts);

  const FirstSeparator  = Token.IndexOf(PartSeparator);
  const SecondSeparator = Token.IndexOf(PartSeparator, FirstSeparator + 1);
  const LastSeparator   = Token.LastIndexOf(PartSeparator);
  const HasThreeParts   = (FirstSeparator >= 0) and (SecondSeparator > FirstSeparator) and
                          (LastSeparator = SecondSeparator);
  if not HasThreeParts then
    Exit(False);

  Parts.Header    := Token.Substring(0, FirstSeparator);
  Parts.Payload   := Token.Substring(FirstSeparator + 1, SecondSeparator - FirstSeparator - 1);
  Parts.Signature := Token.Substring(SecondSeparator + 1);
  Result := True;
end;

class function TJws.ReadHeader(const HeaderBytes: TBytes;
                               const AllowedAlgorithms: TJwsAlgorithms;
                               out Fields: THeaderFields): TJwsVerificationOutcome;
begin
  Fields := Default(THeaderFields);

  var Header: TJSONObject;
  if not TJoseJson.TryParseObject(HeaderBytes, Header) then
    Exit(TJwsVerificationOutcome.Malformed);

  try
    Result := ReadHeaderMembers(Header, AllowedAlgorithms, Fields);
  finally
    Header.Free;
  end;
end;

class function TJws.ReadHeaderMembers(const Header: TJSONObject;
                                      const AllowedAlgorithms: TJwsAlgorithms;
                                      out Fields: THeaderFields): TJwsVerificationOutcome;
begin
  Fields := Default(THeaderFields);

  var AlgorithmText: string;
  const HasStringMembers = TJoseJson.TryGetOptionalString(Header, AlgorithmName, AlgorithmText) and
                           TJoseJson.TryGetOptionalString(Header, KeyIdName, Fields.KeyId) and
                           TJoseJson.TryGetOptionalString(Header, TypeName, Fields.MediaType);
  if not HasStringMembers or AlgorithmText.IsEmpty then
    Exit(TJwsVerificationOutcome.Malformed);

  const IsKnownAlgorithm = TJwsAlgorithm.TryFromName(AlgorithmText, Fields.Algorithm);
  const IsAllowed        = IsKnownAlgorithm and (Fields.Algorithm in AllowedAlgorithms);
  if not IsAllowed then
    Exit(TJwsVerificationOutcome.AlgorithmNotAllowed);

  const HasCriticalMember = Assigned(Header.GetValue(CriticalName));
  if HasCriticalMember then
    Exit(TJwsVerificationOutcome.UnsupportedCriticalHeader);

  Result := TJwsVerificationOutcome.Verified;
end;

class function TJws.SelectKey(const KeySet: TJwkSet;
                              const Algorithm: TJwsAlgorithm;
                              const KeyId: string;
                              out Key: TJwk): TJwsVerificationOutcome;
begin
  Key := Default(TJwk);

  var MatchCount := 0;
  for var Candidate in KeySet.Keys do
  begin
    const HasKeyId = KeyId.IsEmpty or (Candidate.KeyId = KeyId);
    const IsMatch  = HasKeyId and Candidate.IsUsableFor(Algorithm);
    if IsMatch then
    begin
      Key := Candidate;
      Inc(MatchCount);
    end;
  end;

  const HasNoMatch = (MatchCount = 0);
  if HasNoMatch then
    Exit(TJwsVerificationOutcome.NoMatchingKey);

  const HasSeveralMatches = (MatchCount > 1);
  if HasSeveralMatches then
  begin
    Key := Default(TJwk);
    Exit(TJwsVerificationOutcome.AmbiguousKey);
  end;

  Result := TJwsVerificationOutcome.Verified;
end;

class function TJws.IsValidSignature(const Key: TJwk; const Algorithm: TJwsAlgorithm; const Parts: TParts): Boolean;
begin
  const SigningText  = string.Join(PartSeparator, [Parts.Header, Parts.Payload]);
  const SigningInput = TEncoding.ASCII.GetBytes(SigningText);

  case Algorithm of
    TJwsAlgorithm.RS256 : Result := TRsaPkcs1Sha256.Verify(Key.RsaKey, SigningInput, Parts.SignatureBytes);
    TJwsAlgorithm.ES256 : Result := TEcdsaP256.VerifyRaw(Key.EcdsaP256Key, SigningInput, Parts.SignatureBytes);
  else
    raise ECrypto4DStateError.CreateFmt(UnknownAlgorithm, [Ord(Algorithm)]);
  end;
end;

end.
