unit Crypto4D.Jwk;

interface

uses
  Crypto4D.Rsa,
  Crypto4D.Ecdsa,
  Crypto4D.Jws.Algorithm;

type
  {$SCOPEDENUMS ON}
  /// <summary>
  ///   The key types of a JWK (RFC 7518 section 6.1) that Crypto4D reads: "RSA", and "EC" on the curve P-256.
  /// </summary>
  TJwkKeyType = (Rsa, EcP256);
  {$SCOPEDENUMS OFF}

  /// <summary>
  ///   A public key from a JSON Web Key (RFC 7517) with the members that decide what it may verify: "kid",
  ///   "kty", "alg" and "use".
  /// </summary>
  TJwk = record
  private
    FKeyId: string;
    FKeyType: TJwkKeyType;
    FAlgorithm: string;
    FUse: string;
    FRsaKey: TRsaPublicKey;
    FEcdsaP256Key: TEcdsaP256PublicKey;

    function HasKeyTypeOf(const Algorithm: TJwsAlgorithm): Boolean;

  public
    const
      /// <summary>The "use" value of a key for signatures.</summary>
      SignatureUse = 'sig';

    /// <summary>
    ///   A JWK with an RSA key.
    /// </summary>
    /// <param name="KeyId">The "kid"; empty when the key has none.</param>
    /// <param name="Algorithm">The "alg"; empty when the key has none.</param>
    /// <param name="Use">The "use"; empty when the key has none.</param>
    class function FromRsaKey(const KeyId, Algorithm, Use: string; const Key: TRsaPublicKey): TJwk; static;

    /// <summary>
    ///   A JWK with a P-256 key. The parameters are those of FromRsaKey.
    /// </summary>
    class function FromEcdsaP256Key(const KeyId, Algorithm, Use: string; const Key: TEcdsaP256PublicKey): TJwk;
      static;

    /// <summary>
    ///   True when this key may verify a signature made with Algorithm: the key type fits (RSA for RS256, EC
    ///   P-256 for ES256), the key has no "alg" or the same one, and the key has no "use" or "sig".
    /// </summary>
    function IsUsableFor(const Algorithm: TJwsAlgorithm): Boolean;

    /// <summary>The "kid", or empty.</summary>
    property KeyId: string read FKeyId;
    /// <summary>The key type, which says whether RsaKey or EcdsaP256Key holds the key.</summary>
    property KeyType: TJwkKeyType read FKeyType;
    /// <summary>The "alg", or empty.</summary>
    property Algorithm: string read FAlgorithm;
    /// <summary>The "use", or empty.</summary>
    property Use: string read FUse;
    /// <summary>The key when KeyType is Rsa.</summary>
    property RsaKey: TRsaPublicKey read FRsaKey;
    /// <summary>The key when KeyType is EcP256.</summary>
    property EcdsaP256Key: TEcdsaP256PublicKey read FEcdsaP256Key;
  end;

implementation

uses
  System.SysUtils,
  Crypto4D.Errors;

resourcestring
  UnknownAlgorithm = 'JWS algorithm %d is not known to TJwk';

class function TJwk.FromRsaKey(const KeyId, Algorithm, Use: string; const Key: TRsaPublicKey): TJwk;
begin
  Result            := Default(TJwk);
  Result.FKeyId     := KeyId;
  Result.FKeyType   := TJwkKeyType.Rsa;
  Result.FAlgorithm := Algorithm;
  Result.FUse       := Use;
  Result.FRsaKey    := Key;
end;

class function TJwk.FromEcdsaP256Key(const KeyId, Algorithm, Use: string; const Key: TEcdsaP256PublicKey): TJwk;
begin
  Result               := Default(TJwk);
  Result.FKeyId        := KeyId;
  Result.FKeyType      := TJwkKeyType.EcP256;
  Result.FAlgorithm    := Algorithm;
  Result.FUse          := Use;
  Result.FEcdsaP256Key := Key;
end;

function TJwk.IsUsableFor(const Algorithm: TJwsAlgorithm): Boolean;
begin
  const HasFittingAlgorithm = FAlgorithm.IsEmpty or (FAlgorithm = Algorithm.Name);
  const HasFittingUse       = FUse.IsEmpty or (FUse = SignatureUse);

  Result := HasKeyTypeOf(Algorithm) and HasFittingAlgorithm and HasFittingUse;
end;

function TJwk.HasKeyTypeOf(const Algorithm: TJwsAlgorithm): Boolean;
begin
  case Algorithm of
    TJwsAlgorithm.RS256 : Result := (FKeyType = TJwkKeyType.Rsa);
    TJwsAlgorithm.ES256 : Result := (FKeyType = TJwkKeyType.EcP256);
  else
    raise ECrypto4DStateError.CreateFmt(UnknownAlgorithm, [Ord(Algorithm)]);
  end;
end;

end.
