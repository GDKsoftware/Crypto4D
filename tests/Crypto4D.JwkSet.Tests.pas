unit Crypto4D.JwkSet.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework,
  Crypto4D.JwkSet;

type
  [TestFixture]
  TJwkSetTests = class
  private
    const
      RsaModulus  = 'ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-' +
                    'pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2Cap' +
                    'Hg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54' +
                    'h4FRWyuXpoQ';
      EcX         = 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU';
      EcY         = 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0';
      RsaKey      = '{"kty":"RSA","kid":"rsa-1","alg":"RS256","use":"sig","n":"%s","e":"AQAB"}';
      EcKey       = '{"kty":"EC","kid":"ec-1","crv":"P-256","x":"%s","y":"%s"}';
      KeySet      = '{"keys":[%s]}';
      UsableKeyId = 'ec-1';
      OctetKey    = '{"kty":"oct"}';

    function RfcRsaKey: string;
    function RfcEcKey: string;
    function KeySetOf(const Keys: array of string): string;
    function UnusableKey(const Index: Integer): string;
    function SmallRsaModulus: string;
    function EvenRsaModulus: string;

  public
    [Test]
    procedure TryParse_Rfc7515Keys_ReadsKeyIdTypeAlgorithmUseAndKey;

    [Test]
    procedure TryParse_EmptyKeysArray_ReturnsEmptySet;

    [Test]
    [TestCase('OctetKey', '0')]
    [TestCase('OkpKey', '1')]
    [TestCase('CurveP384', '2')]
    [TestCase('UseEnc', '3')]
    [TestCase('Rsa1024Bits', '4')]
    [TestCase('RsaEvenModulus', '5')]
    [TestCase('RsaExponentOne', '6')]
    [TestCase('CoordinateOf31Bytes', '7')]
    [TestCase('CoordinateWithPadding', '8')]
    [TestCase('ModulusInStandardBase64', '9')]
    [TestCase('KeyIdNumber', '10')]
    [TestCase('NoKeyType', '11')]
    [TestCase('NoY', '12')]
    [TestCase('AlgorithmNumber', '13')]
    [TestCase('KeyTypeLowerCase', '14')]
    [TestCase('CurveLowerCase', '15')]
    [TestCase('UseNumber', '16')]
    [TestCase('ExponentMissing', '17')]
    [TestCase('KeyOperationsWithoutVerify', '18')]
    [TestCase('KeyOperationsEmpty', '19')]
    [TestCase('KeyOperationsString', '20')]
    [TestCase('KeyOperationsWithNumber', '21')]
    [TestCase('UseSigKeyOperationsSign', '22')]
    [TestCase('UseEncKeyOperationsVerify', '23')]
    [TestCase('KeyOperationsVerifyOtherCase', '24')]
    procedure TryParse_UnusableKey_LeavesOnlyThatKeyOut(const Index: Integer);

    [Test]
    [TestCase('VerifyOnly', '"key_ops":["verify"],', '|')]
    [TestCase('SignAndVerify', '"key_ops":["sign","verify"],', '|')]
    [TestCase('UseSigAndVerify', '"use":"sig","key_ops":["verify"],', '|')]
    procedure TryParse_KeyOperationsWithVerify_KeepsTheKey(const Members: string);

    [Test]
    [TestCase('Empty', '', '|')]
    [TestCase('NotJson', 'keys', '|')]
    [TestCase('Array', '[]', '|')]
    [TestCase('NoKeys', '{}', '|')]
    [TestCase('KeysNotArray', '{"keys":{}}', '|')]
    [TestCase('KeyNotObject', '{"keys":[1]}', '|')]
    [TestCase('TrailingText', '{"keys":[]} x', '|')]
    [TestCase('DuplicateKeys', '{"keys":[],"keys":[]}', '|')]
    [TestCase('DuplicateMemberInKey', '{"keys":[{"kty":"EC","kty":"RSA"}]}', '|')]
    [TestCase('ByteOrderMark', #$FEFF'{"keys":[]}', '|')]
    procedure TryParse_NotAKeySet_ReturnsFalse(const Json: string);

    [Test]
    procedure TryParse_TooManyKeys_ReturnsFalse;

    [Test]
    procedure TryParse_MaximumKeyCount_ReturnsTrue;

    [Test]
    procedure TryParse_LongerThanMaximum_ReturnsFalse;

    [Test]
    procedure TryParse_NestedDeeperThanMaximum_ReturnsFalse;

    [Test]
    procedure Create_GivenKeys_KeepsThem;
  end;

implementation

uses
  Crypto4D.Ecdsa,
  Crypto4D.Jwk,
  Crypto4D.Base64Url,
  Crypto4D.TestSupport;

function TJwkSetTests.RfcRsaKey: string;
begin
  Result := Format(RsaKey, [RsaModulus]);
end;

function TJwkSetTests.RfcEcKey: string;
begin
  Result := Format(EcKey, [EcX, EcY]);
end;

function TJwkSetTests.KeySetOf(const Keys: array of string): string;
begin
  Result := Format(KeySet, [string.Join(',', Keys)]);
end;

function TJwkSetTests.SmallRsaModulus: string;
begin
  const Modulus = TTestSupport.Filled($FF, 128);
  Result := TBase64Url.Encode(Modulus);
end;

function TJwkSetTests.EvenRsaModulus: string;
begin
  var Modulus: TBytes;
  Assert.IsTrue(TBase64Url.TryDecode(RsaModulus, Modulus));
  Modulus[High(Modulus)] := Modulus[High(Modulus)] and $FE;
  Result := TBase64Url.Encode(Modulus);
end;

function TJwkSetTests.UnusableKey(const Index: Integer): string;
begin
  const ShortCoordinate = TBase64Url.Encode(TTestSupport.Filled(1, 31));
  const Keys: TArray<string> = [
    '{"kty":"oct","kid":"bad","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}',
    '{"kty":"OKP","crv":"Ed25519","kid":"bad","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}',
    Format('{"kty":"EC","crv":"P-384","kid":"bad","x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","use":"enc","x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"RSA","kid":"bad","n":"%s","e":"AQAB"}', [SmallRsaModulus]),
    Format('{"kty":"RSA","kid":"bad","n":"%s","e":"AQAB"}', [EvenRsaModulus]),
    Format('{"kty":"RSA","kid":"bad","n":"%s","e":"AQ"}', [RsaModulus]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","x":"%s","y":"%s"}', [ShortCoordinate, EcY]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","x":"%s=","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"RSA","kid":"bad","n":"%s","e":"AQAB"}', [RsaModulus.Replace('-', '+').Replace('_', '/')]),
    Format('{"kty":"EC","crv":"P-256","kid":5,"x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"crv":"P-256","kid":"bad","x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","x":"%s"}', [EcX]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","alg":1,"x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"rsa","kid":"bad","n":"%s","e":"AQAB"}', [RsaModulus]),
    Format('{"kty":"EC","crv":"p-256","kid":"bad","x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","use":["sig"],"x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"RSA","kid":"bad","n":"%s"}', [RsaModulus]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","key_ops":["sign"],"x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","key_ops":[],"x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","key_ops":"verify","x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","key_ops":["verify",1],"x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","use":"sig","key_ops":["sign"],"x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","use":"enc","key_ops":["verify"],"x":"%s","y":"%s"}', [EcX, EcY]),
    Format('{"kty":"EC","crv":"P-256","kid":"bad","key_ops":["Verify"],"x":"%s","y":"%s"}', [EcX, EcY])
  ];
  Result := Keys[Index];
end;

procedure TJwkSetTests.TryParse_Rfc7515Keys_ReadsKeyIdTypeAlgorithmUseAndKey;
begin
  const Json = KeySetOf([RfcRsaKey, RfcEcKey]);

  var Parsed: TJwkSet;
  const IsParsed = TJwkSet.TryParse(Json, Parsed);

  Assert.IsTrue(IsParsed);
  Assert.AreEqual<NativeInt>(2, Length(Parsed.Keys));

  const Rsa = Parsed.Keys[0];
  Assert.AreEqual('rsa-1', Rsa.KeyId);
  Assert.AreEqual<TJwkKeyType>(TJwkKeyType.Rsa, Rsa.KeyType);
  Assert.AreEqual('RS256', Rsa.Algorithm);
  Assert.AreEqual('sig', Rsa.Use);
  Assert.AreEqual(RsaModulus, TBase64Url.Encode(Rsa.RsaKey.Modulus));
  Assert.AreEqual('AQAB', TBase64Url.Encode(Rsa.RsaKey.Exponent));

  const Ec = Parsed.Keys[1];
  Assert.AreEqual('ec-1', Ec.KeyId);
  Assert.AreEqual<TJwkKeyType>(TJwkKeyType.EcP256, Ec.KeyType);
  Assert.AreEqual('', Ec.Algorithm);
  Assert.AreEqual('', Ec.Use);
  Assert.AreEqual(EcX, TBase64Url.Encode(Ec.EcdsaP256Key.X));
  Assert.AreEqual(EcY, TBase64Url.Encode(Ec.EcdsaP256Key.Y));
end;

procedure TJwkSetTests.TryParse_EmptyKeysArray_ReturnsEmptySet;
begin
  var Parsed: TJwkSet;

  const IsParsed = TJwkSet.TryParse('{"keys":[]}', Parsed);

  Assert.IsTrue(IsParsed);
  Assert.AreEqual<NativeInt>(0, Length(Parsed.Keys));
end;

procedure TJwkSetTests.TryParse_UnusableKey_LeavesOnlyThatKeyOut(const Index: Integer);
begin
  const Json = KeySetOf([UnusableKey(Index), RfcEcKey]);

  var Parsed: TJwkSet;
  const IsParsed = TJwkSet.TryParse(Json, Parsed);

  Assert.IsTrue(IsParsed);
  Assert.AreEqual<NativeInt>(1, Length(Parsed.Keys));
  Assert.AreEqual(UsableKeyId, Parsed.Keys[0].KeyId);
end;

procedure TJwkSetTests.TryParse_KeyOperationsWithVerify_KeepsTheKey(const Members: string);
begin
  const Key  = Format('{"kty":"EC","crv":"P-256","kid":"ec-1",%s"x":"%s","y":"%s"}', [Members, EcX, EcY]);
  const Json = KeySetOf([Key]);

  var Parsed: TJwkSet;
  const IsParsed = TJwkSet.TryParse(Json, Parsed);

  Assert.IsTrue(IsParsed);
  Assert.AreEqual<NativeInt>(1, Length(Parsed.Keys));
end;

procedure TJwkSetTests.TryParse_NotAKeySet_ReturnsFalse(const Json: string);
begin
  var Parsed: TJwkSet;

  const IsParsed = TJwkSet.TryParse(Json, Parsed);

  Assert.IsFalse(IsParsed);
  Assert.AreEqual<NativeInt>(0, Length(Parsed.Keys));
end;

procedure TJwkSetTests.TryParse_TooManyKeys_ReturnsFalse;
begin
  var Keys: TArray<string>;
  SetLength(Keys, TJwkSet.MaximumKeyCount + 1);
  for var Index := 0 to High(Keys) do
  begin
    Keys[Index] := OctetKey;
  end;

  var Parsed: TJwkSet;
  const IsParsed = TJwkSet.TryParse(KeySetOf(Keys), Parsed);

  Assert.IsFalse(IsParsed);
end;

procedure TJwkSetTests.TryParse_MaximumKeyCount_ReturnsTrue;
begin
  var Keys: TArray<string>;
  SetLength(Keys, TJwkSet.MaximumKeyCount);
  for var Index := 0 to High(Keys) do
  begin
    Keys[Index] := OctetKey;
  end;
  Keys[High(Keys)] := RfcEcKey;

  var Parsed: TJwkSet;
  const IsParsed = TJwkSet.TryParse(KeySetOf(Keys), Parsed);

  Assert.IsTrue(IsParsed);
  Assert.AreEqual<NativeInt>(1, Length(Parsed.Keys));
end;

procedure TJwkSetTests.TryParse_LongerThanMaximum_ReturnsFalse;
begin
  const Base    = KeySetOf([RfcEcKey]);
  const Padding = StringOfChar(' ', TJwkSet.MaximumLength - Base.Length + 1);

  var Parsed: TJwkSet;
  const IsAtMaximumParsed = TJwkSet.TryParse(Base + Padding.Substring(1), Parsed);
  const IsAboveMaximumParsed = TJwkSet.TryParse(Base + Padding, Parsed);

  Assert.IsTrue(IsAtMaximumParsed);
  Assert.IsFalse(IsAboveMaximumParsed);
end;

procedure TJwkSetTests.TryParse_NestedDeeperThanMaximum_ReturnsFalse;
begin
  const Depth  = 100000;
  const Nested = StringOfChar('[', Depth) + StringOfChar(']', Depth);
  const Json   = Format('{"keys":[%s]}', [Nested]);

  var Parsed: TJwkSet;
  const IsParsed = TJwkSet.TryParse(Json, Parsed);

  Assert.IsFalse(IsParsed);
end;

procedure TJwkSetTests.Create_GivenKeys_KeepsThem;
begin
  var X: TBytes;
  var Y: TBytes;
  Assert.IsTrue(TBase64Url.TryDecode(EcX, X));
  Assert.IsTrue(TBase64Url.TryDecode(EcY, Y));
  const Key = TJwk.FromEcdsaP256Key('ec-1', 'ES256', 'sig', TEcdsaP256PublicKey.FromCoordinates(X, Y));

  const Created = TJwkSet.Create([Key]);

  Assert.AreEqual<NativeInt>(1, Length(Created.Keys));
  Assert.AreEqual('ec-1', Created.Keys[0].KeyId);
  Assert.AreEqual('ES256', Created.Keys[0].Algorithm);
end;

end.
