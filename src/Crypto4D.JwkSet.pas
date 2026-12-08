unit Crypto4D.JwkSet;

interface

uses
  System.SysUtils,
  System.JSON,
  Crypto4D.Jwk;

type
  /// <summary>
  ///   The usable public keys of a JSON Web Key Set (RFC 7517 section 5), as an identity provider publishes it
  ///   at its jwks_uri.
  /// </summary>
  TJwkSet = record
  private
    FKeys: TArray<TJwk>;

    class function TryReadKeys(const Document: TJSONObject; out Keys: TArray<TJwk>): Boolean; static;
    class function TryReadKey(const Member: TJSONObject; out Key: TJwk): Boolean; static;
    class function HasVerifyOperation(const Member: TJSONObject): Boolean; static;
    class function TryReadRsaKey(const Member: TJSONObject; const KeyId, Algorithm, Use: string;
                                 out Key: TJwk): Boolean; static;
    class function TryReadEcdsaP256Key(const Member: TJSONObject; const KeyId, Algorithm, Use: string;
                                       out Key: TJwk): Boolean; static;
    class function TryReadBytes(const Member: TJSONObject; const Name: string; out Bytes: TBytes): Boolean; static;

  public
    const
      /// <summary>The longest JWK Set text that TryParse reads, in characters.</summary>
      MaximumLength   = 1048576;
      /// <summary>The most entries the "keys" array may have, the keys that are left out included.</summary>
      MaximumKeyCount = 100;

    /// <summary>
    ///   Reads a JWK Set. Keys that Crypto4D cannot use are left out instead of failing the whole set: a "kty"
    ///   other than "RSA" or "EC", a curve other than "P-256", a "use" other than "sig", a "key_ops" that is
    ///   not an array of strings with "verify" among them (RFC 7517 section 4.3), an RSA key outside the
    ///   limits of TRsaPublicKey (under 2048 bits, for one), a coordinate that is not 32 bytes, a value that
    ///   is not strict base64url, or a "kid", "alg" or "use" that is not a string.
    /// </summary>
    /// <param name="Json">The JWK Set as text.</param>
    /// <param name="KeySet">The usable keys when the result is True, in the order of the set.</param>
    /// <returns>False when Json is longer than MaximumLength, is not a JSON object with a "keys" array of
    ///   objects, has more than MaximumKeyCount entries, nests deeper than TJoseJson.MaximumNestingDepth, or
    ///   names a member twice in one object.</returns>
    class function TryParse(const Json: string; out KeySet: TJwkSet): Boolean; static;

    /// <summary>
    ///   A set of keys that the caller already has, for example from configuration.
    /// </summary>
    class function Create(const Keys: TArray<TJwk>): TJwkSet; static;

    /// <summary>The usable keys.</summary>
    property Keys: TArray<TJwk> read FKeys;
  end;

implementation

uses
  Crypto4D.Rsa,
  Crypto4D.Ecdsa,
  Crypto4D.Base64Url,
  Crypto4D.Jose.Json;

const
  KeysName          = 'keys';
  KeyTypeName       = 'kty';
  KeyIdName         = 'kid';
  AlgorithmName     = 'alg';
  UseName           = 'use';
  KeyOperationsName = 'key_ops';
  VerifyOperation   = 'verify';
  CurveName         = 'crv';
  ModulusName       = 'n';
  ExponentName      = 'e';
  XName             = 'x';
  YName             = 'y';
  RsaKeyType        = 'RSA';
  EcKeyType         = 'EC';
  P256Curve         = 'P-256';

class function TJwkSet.TryParse(const Json: string; out KeySet: TJwkSet): Boolean;
begin
  KeySet := Default(TJwkSet);

  const IsTooLong = (Json.Length > MaximumLength);
  if IsTooLong then
    Exit(False);

  var Document: TJSONObject;
  if not TJoseJson.TryParseObject(Json, Document) then
    Exit(False);

  try
    var Keys: TArray<TJwk>;
    if not TryReadKeys(Document, Keys) then
      Exit(False);

    KeySet.FKeys := Keys;
    Result := True;
  finally
    Document.Free;
  end;
end;

class function TJwkSet.Create(const Keys: TArray<TJwk>): TJwkSet;
begin
  Result.FKeys := Copy(Keys);
end;

class function TJwkSet.TryReadKeys(const Document: TJSONObject; out Keys: TArray<TJwk>): Boolean;
begin
  Keys := nil;

  const Entries = Document.GetValue(KeysName);
  const IsArray = (Entries is TJSONArray);
  if not IsArray then
    Exit(False);

  const Members        = TJSONArray(Entries);
  const HasTooManyKeys = (Members.Count > MaximumKeyCount);
  if HasTooManyKeys then
    Exit(False);

  var Usable: TArray<TJwk> := nil;
  for var Entry in Members do
  begin
    const IsObject = (Entry is TJSONObject);
    if not IsObject then
      Exit(False);

    var Key: TJwk;
    if TryReadKey(TJSONObject(Entry), Key) then
      Usable := Usable + [Key];
  end;

  Keys   := Usable;
  Result := True;
end;

class function TJwkSet.TryReadKey(const Member: TJSONObject; out Key: TJwk): Boolean;
begin
  Key := Default(TJwk);

  var KeyType: string;
  var KeyId: string;
  var Algorithm: string;
  var Use: string;
  const HasStringMembers = TJoseJson.TryGetOptionalString(Member, KeyTypeName, KeyType) and
                           TJoseJson.TryGetOptionalString(Member, KeyIdName, KeyId) and
                           TJoseJson.TryGetOptionalString(Member, AlgorithmName, Algorithm) and
                           TJoseJson.TryGetOptionalString(Member, UseName, Use);
  if not HasStringMembers then
    Exit(False);

  const HasSignatureUse = Use.IsEmpty or (Use = TJwk.SignatureUse);
  const IsForSignatures = HasSignatureUse and HasVerifyOperation(Member);
  if not IsForSignatures then
    Exit(False);

  const IsRsa = (KeyType = RsaKeyType);
  if IsRsa then
    Exit(TryReadRsaKey(Member, KeyId, Algorithm, Use, Key));

  const IsEc = (KeyType = EcKeyType);
  if IsEc then
    Exit(TryReadEcdsaP256Key(Member, KeyId, Algorithm, Use, Key));

  Result := False;
end;

class function TJwkSet.HasVerifyOperation(const Member: TJSONObject): Boolean;
begin
  const Operations = Member.GetValue(KeyOperationsName);
  if not Assigned(Operations) then
    Exit(True);

  const IsArray = (Operations is TJSONArray);
  if not IsArray then
    Exit(False);

  var HasVerify := False;
  for var Operation in TJSONArray(Operations) do
  begin
    if not TJoseJson.IsString(Operation) then
      Exit(False);

    const IsVerify = (TJSONString(Operation).Value = VerifyOperation);
    HasVerify := HasVerify or IsVerify;
  end;

  Result := HasVerify;
end;

class function TJwkSet.TryReadRsaKey(const Member: TJSONObject; const KeyId, Algorithm, Use: string;
                                     out Key: TJwk): Boolean;
begin
  Key := Default(TJwk);

  var Modulus: TBytes;
  var Exponent: TBytes;
  const HasValues = TryReadBytes(Member, ModulusName, Modulus) and TryReadBytes(Member, ExponentName, Exponent);
  if not HasValues then
    Exit(False);

  const IsSupported = TRsaPublicKey.IsSupportedModulus(Modulus) and TRsaPublicKey.IsSupportedExponent(Exponent);
  if not IsSupported then
    Exit(False);

  const PublicKey = TRsaPublicKey.Create(Modulus, Exponent);
  Key    := TJwk.FromRsaKey(KeyId, Algorithm, Use, PublicKey);
  Result := True;
end;

class function TJwkSet.TryReadEcdsaP256Key(const Member: TJSONObject; const KeyId, Algorithm, Use: string;
                                           out Key: TJwk): Boolean;
begin
  Key := Default(TJwk);

  var Curve: string;
  if not TJoseJson.TryGetOptionalString(Member, CurveName, Curve) then
    Exit(False);

  const IsP256 = (Curve = P256Curve);
  if not IsP256 then
    Exit(False);

  var X: TBytes;
  var Y: TBytes;
  const HasCoordinates = TryReadBytes(Member, XName, X) and TryReadBytes(Member, YName, Y);
  if not HasCoordinates then
    Exit(False);

  const CoordinateSize     = TEcdsaP256PublicKey.CoordinateSize;
  const HasCoordinateSizes = (Length(X) = CoordinateSize) and (Length(Y) = CoordinateSize);
  if not HasCoordinateSizes then
    Exit(False);

  const PublicKey = TEcdsaP256PublicKey.FromCoordinates(X, Y);
  Key    := TJwk.FromEcdsaP256Key(KeyId, Algorithm, Use, PublicKey);
  Result := True;
end;

class function TJwkSet.TryReadBytes(const Member: TJSONObject; const Name: string; out Bytes: TBytes): Boolean;
begin
  Bytes := nil;

  var Text: string;
  if not TJoseJson.TryGetOptionalString(Member, Name, Text) then
    Exit(False);

  if Text.IsEmpty then
    Exit(False);

  Result := TBase64Url.TryDecode(Text, Bytes);
end;

end.
