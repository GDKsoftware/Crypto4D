unit Crypto4D.Jws.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework,
  Crypto4D.JwkSet,
  Crypto4D.Jws.Algorithm,
  Crypto4D.Jws.VerificationOutcome;

type
  [TestFixture]
  TJwsTests = class
  private
    const
      Rfc7515File    = 'rfc7515/jws.json';
      CrossCheckFile = 'python-crosscheck/jose.json';
      RsaCase        = 'rs256';
      EcCase         = 'es256';
      KeySetTemplate = '{"keys":[%s]}';
      NestedHeader   = '{"alg":"RS256","x":%s}';
      PayloadName    = 'payload';
      Separator      = '.';
      BothAlgorithms = [TJwsAlgorithm.RS256, TJwsAlgorithm.ES256];

    type
      TParts = record
        Header: string;
        Payload: string;
        Signature: string;
        function Joined: string;
      end;

    function RfcToken(const CaseName: string): string;
    function RfcKeySet(const CaseName: string): TJwkSet;
    function RfcPayload: string;
    function CrossCheckToken(const Name: string): string;
    function CrossCheckKeySet: TJwkSet;
    function CrossCheckPayload: string;
    function PartsOf(const Token: string): TParts;
    function Encoded(const Text: string): string;
    function Decoded(const Part: string): TBytes;
    function OutcomeOf(const Token: string;
                       const KeySet: TJwkSet;
                       const AllowedAlgorithms: TJwsAlgorithms): TJwsVerificationOutcome;
    function MalformedToken(const Index: Integer): string;

  public
    [Test]
    procedure TryVerify_Rfc7515AppendixA2_VerifiesAndReturnsHeaderAndPayload;

    [Test]
    procedure TryVerify_Rfc7515AppendixA3_VerifiesAndReturnsHeaderAndPayload;

    [Test]
    [TestCase('RS256', 'rs256')]
    [TestCase('ES256', 'es256')]
    procedure TryVerify_Rfc7515TamperedPayload_ReportsInvalidSignature(const CaseName: string);

    [Test]
    [TestCase('RS256', 'rs256')]
    [TestCase('ES256', 'es256')]
    procedure TryVerify_Rfc7515FlippedSignatureBit_ReportsInvalidSignature(const CaseName: string);

    [Test]
    [TestCase('RS256OnlyEs256Allowed', 'rs256,ES256')]
    [TestCase('ES256OnlyRs256Allowed', 'es256,RS256')]
    procedure TryVerify_AlgorithmNotInAllowlist_ReportsAlgorithmNotAllowed(const CaseName: string;
                                                                           const AllowedAlgorithm: TJwsAlgorithm);

    [Test]
    procedure TryVerify_NoAllowedAlgorithms_RaisesArgumentError;

    [Test]
    [TestCase('RsaWithKid', 'rs256-kid,Verified')]
    [TestCase('RsaWithoutKidOneFittingKey', 'rs256-no-kid,Verified')]
    [TestCase('EcWithKid', 'es256-kid,Verified')]
    [TestCase('EcWithoutKidTwoFittingKeys', 'es256-no-kid,AmbiguousKey')]
    [TestCase('KidOfAnotherKey', 'es256-kid-of-other-key,InvalidSignature')]
    [TestCase('EcDerSignature', 'es256-der-signature,InvalidSignature')]
    [TestCase('UnknownCrit', 'es256-crit,UnsupportedCriticalHeader')]
    [TestCase('KidOfKeyOfOtherType', 'rs256-kid-of-ec-key,NoMatchingKey')]
    [TestCase('KidOfKeyWithOtherAlg', 'rs256-kid-of-ps256-key,NoMatchingKey')]
    [TestCase('RsaKeyOf1024Bits', 'rs256-1024-bit-key,NoMatchingKey')]
    [TestCase('KeyForEncryption', 'es256-encryption-key,NoMatchingKey')]
    [TestCase('DuplicateAlg', 'es256-duplicate-alg,Malformed')]
    [TestCase('AlgorithmConfusionHs256', 'hs256-with-rsa-public-key,AlgorithmNotAllowed')]
    [TestCase('AlgorithmNone', 'none,AlgorithmNotAllowed')]
    [TestCase('EmbeddedAttackerJwk', 'rs256-embedded-attacker-jwk,InvalidSignature')]
    procedure TryVerify_CrossCheckToken_ReportsExpected(const Name: string; const Expected: TJwsVerificationOutcome);

    [Test]
    procedure TryVerify_KidSelectsTheKey_ReturnsKidAndPayload;

    [Test]
    procedure TryVerify_EmbeddedAttackerJwk_VerifiesOnlyWithThatKeyInTheSet;

    [Test]
    procedure TryVerify_TypHeader_IsReturnedAsMediaType;

    [Test]
    [TestCase('Same', 'JWT,JWT,True')]
    [TestCase('OtherCase', 'JWT,jwt,True')]
    [TestCase('PrefixOnExpected', 'JWT,application/jwt,True')]
    [TestCase('PrefixOnActual', 'application/JWT,jwt,True')]
    [TestCase('BothPrefixed', 'application/at+jwt,APPLICATION/AT+JWT,True')]
    [TestCase('OtherType', 'at+jwt,JWT,False')]
    [TestCase('OtherTopLevelType', 'text/jwt,jwt,False')]
    [TestCase('Absent', ',JWT,False')]
    [TestCase('SuffixOnly', 'jwt,at+jwt,False')]
    procedure IsSameMediaType_Pair_ReturnsExpected(const Actual, ExpectedType: string; const Expected: Boolean);

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('TwoParts', '1')]
    [TestCase('FourParts', '2')]
    [TestCase('TrailingDot', '3')]
    [TestCase('LeadingDot', '4')]
    [TestCase('PaddedPayload', '5')]
    [TestCase('PaddedSignature', '6')]
    [TestCase('StandardBase64Signature', '7')]
    [TestCase('SpaceInPayload', '8')]
    [TestCase('TrailingLineBreak', '9')]
    [TestCase('LeftoverBitsInSignature', '10')]
    [TestCase('EmptyHeader', '11')]
    procedure TryVerify_MalformedToken_ReportsMalformed(const Index: Integer);

    [Test]
    [TestCase('NotJson', '{"alg":"RS256"|Malformed', '|')]
    [TestCase('Array', '["RS256"]|Malformed', '|')]
    [TestCase('NoAlg', '{}|Malformed', '|')]
    [TestCase('AlgNumber', '{"alg":256}|Malformed', '|')]
    [TestCase('AlgNull', '{"alg":null}|Malformed', '|')]
    [TestCase('AlgOtherCase', '{"ALG":"RS256"}|Malformed', '|')]
    [TestCase('AlgLowerCase', '{"alg":"rs256"}|AlgorithmNotAllowed', '|')]
    [TestCase('AlgHs256', '{"alg":"HS256"}|AlgorithmNotAllowed', '|')]
    [TestCase('AlgNone', '{"alg":"none"}|AlgorithmNotAllowed', '|')]
    [TestCase('AlgPs256', '{"alg":"PS256"}|AlgorithmNotAllowed', '|')]
    [TestCase('KidNumber', '{"alg":"RS256","kid":7}|Malformed', '|')]
    [TestCase('KidUnknown', '{"alg":"RS256","kid":"other"}|NoMatchingKey', '|')]
    [TestCase('CritEmpty', '{"alg":"RS256","crit":[]}|UnsupportedCriticalHeader', '|')]
    [TestCase('CritB64', '{"alg":"RS256","b64":false,"crit":["b64"]}|UnsupportedCriticalHeader', '|')]
    [TestCase('DuplicateAlg', '{"alg":"RS256","alg":"RS256"}|Malformed', '|')]
    [TestCase('DuplicateInNestedObject', '{"alg":"RS256","x":{"a":1,"a":2}}|Malformed', '|')]
    [TestCase('TypNumber', '{"alg":"RS256","typ":1}|Malformed', '|')]
    [TestCase('RawControlCharacter', '{"alg":"RS256","x":"a'#1'b"}|Malformed', '|')]
    [TestCase('RawTab', '{"alg":"RS256","x":"a'#9'b"}|Malformed', '|')]
    [TestCase('EscapedControlCharacter', '{"alg":"RS256","x":"a\u0001b"}|InvalidSignature', '|')]
    [TestCase('LoneHighSurrogate', '{"alg":"RS256","x":"\ud800"}|Malformed', '|')]
    [TestCase('LoneLowSurrogate', '{"alg":"RS256","x":"\udc00x"}|Malformed', '|')]
    [TestCase('SurrogatesSwapped', '{"alg":"RS256","x":"\ude00\ud83d"}|Malformed', '|')]
    [TestCase('SurrogatePair', '{"alg":"RS256","x":"\ud83d\ude00"}|InvalidSignature', '|')]
    [TestCase('LoneSurrogateInName', '{"alg":"RS256","\ud800":1}|Malformed', '|')]
    procedure TryVerify_Header_ReportsExpected(const Header: string; const Expected: TJwsVerificationOutcome);

    [Test]
    [TestCase('InvalidUtf8', 'ff')]
    [TestCase('ByteOrderMark', 'efbbbf7b22616c67223a225253323536227d')]
    [TestCase('Latin1', '7b22616c67223a225253323536222c2278223a22e9227d')]
    procedure TryVerify_HeaderNotUtf8Json_ReportsMalformed(const HeaderHex: string);

    [Test]
    procedure TryVerify_HeaderNestedDeeperThanMaximum_ReportsMalformed;

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('OneByteShort', '63')]
    [TestCase('OneByteLong', '65')]
    [TestCase('Doubled', '128')]
    procedure TryVerify_Es256SignatureOfOtherLength_ReportsInvalidSignature(const Size: Integer);

    [Test]
    procedure TryVerify_TokenAtAndAboveMaximumLength_IsReadOnlyUpToTheMaximum;
  end;

implementation

uses
  System.JSON,
  Crypto4D.Errors,
  Crypto4D.Jws,
  Crypto4D.Base64Url,
  Crypto4D.Jose.Json,
  Crypto4D.TestSupport;

function TJwsTests.TParts.Joined: string;
begin
  Result := string.Join(Separator, [Header, Payload, Signature]);
end;

function TJwsTests.RfcToken(const CaseName: string): string;
begin
  const Document = TTestSupport.LoadJsonObject(Rfc7515File);
  try
    Result := Document.GetValue<string>(CaseName + '.token');
  finally
    Document.Free;
  end;
end;

function TJwsTests.RfcKeySet(const CaseName: string): TJwkSet;
begin
  const Document = TTestSupport.LoadJsonObject(Rfc7515File);
  try
    const Key  = Document.GetValue<TJSONObject>(CaseName + '.jwk');
    const Json = Format(KeySetTemplate, [Key.ToJSON]);
    Assert.IsTrue(TJwkSet.TryParse(Json, Result));
  finally
    Document.Free;
  end;
end;

function TJwsTests.RfcPayload: string;
begin
  const Document = TTestSupport.LoadJsonObject(Rfc7515File);
  try
    Result := Document.GetValue<string>(PayloadName);
  finally
    Document.Free;
  end;
end;

function TJwsTests.CrossCheckToken(const Name: string): string;
begin
  Result := '';
  const Document = TTestSupport.LoadJsonObject(CrossCheckFile);
  try
    const Tokens = TTestSupport.ArrayOf(Document, 'tokens');
    for var Item in Tokens do
    begin
      const IsWanted = (Item.GetValue<string>('name') = Name);
      if IsWanted then
        Result := Item.GetValue<string>('token');
    end;
  finally
    Document.Free;
  end;

  Assert.IsNotEmpty(Result, Name);
end;

function TJwsTests.CrossCheckKeySet: TJwkSet;
begin
  const Document = TTestSupport.LoadJsonObject(CrossCheckFile);
  try
    const Json = Document.GetValue<string>('jwks');
    Assert.IsTrue(TJwkSet.TryParse(Json, Result));
  finally
    Document.Free;
  end;
end;

function TJwsTests.CrossCheckPayload: string;
begin
  const Document = TTestSupport.LoadJsonObject(CrossCheckFile);
  try
    Result := Document.GetValue<string>(PayloadName);
  finally
    Document.Free;
  end;
end;

function TJwsTests.PartsOf(const Token: string): TParts;
begin
  const Split = Token.Split([Separator]);
  Assert.AreEqual<NativeInt>(3, Length(Split));

  Result.Header    := Split[0];
  Result.Payload   := Split[1];
  Result.Signature := Split[2];
end;

function TJwsTests.Encoded(const Text: string): string;
begin
  Result := TBase64Url.Encode(TEncoding.UTF8.GetBytes(Text));
end;

function TJwsTests.Decoded(const Part: string): TBytes;
begin
  Assert.IsTrue(TBase64Url.TryDecode(Part, Result));
end;

function TJwsTests.OutcomeOf(const Token: string;
                             const KeySet: TJwkSet;
                             const AllowedAlgorithms: TJwsAlgorithms): TJwsVerificationOutcome;
begin
  var Verified: TVerifiedJws;
  const IsVerified = TJws.TryVerify(Token, KeySet, AllowedAlgorithms, Verified, Result);

  const IsConsistent = (IsVerified = (Result = TJwsVerificationOutcome.Verified));
  Assert.IsTrue(IsConsistent);
  if not IsVerified then
  begin
    Assert.AreEqual('', Verified.Header);
    Assert.AreEqual<NativeInt>(0, Length(Verified.Payload));
    Assert.AreEqual('', Verified.KeyId);
  end;
end;

function TJwsTests.MalformedToken(const Index: Integer): string;
begin
  const Token = RfcToken(RsaCase);
  const Parts = PartsOf(Token);
  const StandardSignature         = Parts.Signature.Replace('-', '+').Replace('_', '/');
  const LastCharacter             = Parts.Signature[Parts.Signature.Length];
  const SignatureWithLeftoverBits = Parts.Signature.Substring(0, Parts.Signature.Length - 1) +
                                    Char(Ord(LastCharacter) + 1);
  const Tokens: TArray<string> = [
    '',
    Parts.Header + Separator + Parts.Payload,
    Token + Separator + Parts.Signature,
    Token + Separator,
    Separator + Token,
    string.Join(Separator, [Parts.Header, Parts.Payload + '==', Parts.Signature]),
    Token + '==',
    string.Join(Separator, [Parts.Header, Parts.Payload, StandardSignature]),
    string.Join(Separator, [Parts.Header, Parts.Payload.Insert(10, ' '), Parts.Signature]),
    Token + #10,
    string.Join(Separator, [Parts.Header, Parts.Payload, SignatureWithLeftoverBits]),
    string.Join(Separator, ['', Parts.Payload, Parts.Signature])
  ];
  Result := Tokens[Index];
end;

procedure TJwsTests.TryVerify_Rfc7515AppendixA2_VerifiesAndReturnsHeaderAndPayload;
begin
  const Token  = RfcToken(RsaCase);
  const KeySet = RfcKeySet(RsaCase);

  var Verified: TVerifiedJws;
  const IsVerified = TJws.TryVerify(Token, KeySet, [TJwsAlgorithm.RS256], Verified);

  Assert.IsTrue(IsVerified);
  Assert.AreEqual<TJwsAlgorithm>(TJwsAlgorithm.RS256, Verified.Algorithm);
  Assert.AreEqual('', Verified.KeyId);
  Assert.AreEqual('{"alg":"RS256"}', Verified.Header);
  Assert.AreEqual(RfcPayload, TEncoding.UTF8.GetString(Verified.Payload));
end;

procedure TJwsTests.TryVerify_Rfc7515AppendixA3_VerifiesAndReturnsHeaderAndPayload;
begin
  const Token  = RfcToken(EcCase);
  const KeySet = RfcKeySet(EcCase);

  var Verified: TVerifiedJws;
  const IsVerified = TJws.TryVerify(Token, KeySet, [TJwsAlgorithm.ES256], Verified);

  Assert.IsTrue(IsVerified);
  Assert.AreEqual<TJwsAlgorithm>(TJwsAlgorithm.ES256, Verified.Algorithm);
  Assert.AreEqual('{"alg":"ES256"}', Verified.Header);
  Assert.AreEqual(RfcPayload, TEncoding.UTF8.GetString(Verified.Payload));
end;

procedure TJwsTests.TryVerify_Rfc7515TamperedPayload_ReportsInvalidSignature(const CaseName: string);
begin
  var Parts := PartsOf(RfcToken(CaseName));
  Parts.Payload := Encoded(RfcPayload.Replace('joe', 'eve'));

  const Actual = OutcomeOf(Parts.Joined, RfcKeySet(CaseName), BothAlgorithms);

  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.InvalidSignature, Actual);
end;

procedure TJwsTests.TryVerify_Rfc7515FlippedSignatureBit_ReportsInvalidSignature(const CaseName: string);
begin
  var Parts := PartsOf(RfcToken(CaseName));
  const Signature = Decoded(Parts.Signature);
  const LastBit   = Length(Signature) * 8 - 1;
  const BitIndexes: TArray<NativeInt> = [0, 7, 100, LastBit];

  for var BitIndex in BitIndexes do
  begin
    Parts.Signature := TBase64Url.Encode(TTestSupport.FlipBit(Signature, BitIndex));

    const Actual = OutcomeOf(Parts.Joined, RfcKeySet(CaseName), BothAlgorithms);

    Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.InvalidSignature, Actual,
                                             Format('Bit %d', [BitIndex]));
  end;
end;

procedure TJwsTests.TryVerify_AlgorithmNotInAllowlist_ReportsAlgorithmNotAllowed(const CaseName: string;
                                                                                const AllowedAlgorithm: TJwsAlgorithm);
begin
  const Actual = OutcomeOf(RfcToken(CaseName), RfcKeySet(CaseName), [AllowedAlgorithm]);

  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.AlgorithmNotAllowed, Actual);
end;

procedure TJwsTests.TryVerify_NoAllowedAlgorithms_RaisesArgumentError;
begin
  const Token  = RfcToken(RsaCase);
  const KeySet = RfcKeySet(RsaCase);

  Assert.WillRaise(
    procedure
    begin
      var Verified: TVerifiedJws;
      TJws.TryVerify(Token, KeySet, [], Verified);
    end,
    ECrypto4DArgumentError);
end;

procedure TJwsTests.TryVerify_CrossCheckToken_ReportsExpected(const Name: string;
                                                              const Expected: TJwsVerificationOutcome);
begin
  const Token = CrossCheckToken(Name);

  const Actual = OutcomeOf(Token, CrossCheckKeySet, BothAlgorithms);

  Assert.AreEqual<TJwsVerificationOutcome>(Expected, Actual);
end;

procedure TJwsTests.TryVerify_KidSelectsTheKey_ReturnsKidAndPayload;
begin
  const Token = CrossCheckToken('es256-kid');

  var Verified: TVerifiedJws;
  var Outcome: TJwsVerificationOutcome;
  const IsVerified = TJws.TryVerify(Token, CrossCheckKeySet, [TJwsAlgorithm.ES256], Verified, Outcome);

  Assert.IsTrue(IsVerified);
  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.Verified, Outcome);
  Assert.AreEqual('ec-2', Verified.KeyId);
  Assert.AreEqual('{"alg":"ES256","kid":"ec-2"}', Verified.Header);
  Assert.AreEqual(CrossCheckPayload, TEncoding.UTF8.GetString(Verified.Payload));
end;

procedure TJwsTests.TryVerify_EmbeddedAttackerJwk_VerifiesOnlyWithThatKeyInTheSet;
begin
  const Token  = CrossCheckToken('rs256-embedded-attacker-jwk');
  const Parts  = PartsOf(Token);
  const Header = TJSONObject.ParseJSONValue(TEncoding.UTF8.GetString(Decoded(Parts.Header))) as TJSONObject;
  var AttackerKeySet: TJwkSet;
  try
    const AttackerKey = Header.GetValue<TJSONObject>('jwk');
    Assert.IsTrue(TJwkSet.TryParse(Format(KeySetTemplate, [AttackerKey.ToJSON]), AttackerKeySet));
  finally
    Header.Free;
  end;

  const WithAttackerKey = OutcomeOf(Token, AttackerKeySet, BothAlgorithms);
  const WithRealKeys    = OutcomeOf(Token, CrossCheckKeySet, BothAlgorithms);

  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.Verified, WithAttackerKey);
  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.InvalidSignature, WithRealKeys);
end;

procedure TJwsTests.TryVerify_TypHeader_IsReturnedAsMediaType;
begin
  var WithType: TVerifiedJws;
  var WithoutType: TVerifiedJws;

  Assert.IsTrue(TJws.TryVerify(CrossCheckToken('rs256-kid'), CrossCheckKeySet, BothAlgorithms, WithType));
  Assert.IsTrue(TJws.TryVerify(CrossCheckToken('rs256-no-kid'), CrossCheckKeySet, BothAlgorithms, WithoutType));

  Assert.AreEqual('JWT', WithType.MediaType);
  Assert.IsTrue(WithType.HasMediaType('application/jwt'));
  Assert.AreEqual('', WithoutType.MediaType);
  Assert.IsFalse(WithoutType.HasMediaType('JWT'));
end;

procedure TJwsTests.IsSameMediaType_Pair_ReturnsExpected(const Actual, ExpectedType: string; const Expected: Boolean);
begin
  const IsSame = TVerifiedJws.IsSameMediaType(Actual, ExpectedType);

  Assert.AreEqual(Expected, IsSame);
end;

procedure TJwsTests.TryVerify_MalformedToken_ReportsMalformed(const Index: Integer);
begin
  const Token = MalformedToken(Index);

  const Actual = OutcomeOf(Token, RfcKeySet(RsaCase), BothAlgorithms);

  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.Malformed, Actual);
end;

procedure TJwsTests.TryVerify_Header_ReportsExpected(const Header: string; const Expected: TJwsVerificationOutcome);
begin
  var Parts := PartsOf(RfcToken(RsaCase));
  Parts.Header := Encoded(Header);

  const Actual = OutcomeOf(Parts.Joined, RfcKeySet(RsaCase), BothAlgorithms);

  Assert.AreEqual<TJwsVerificationOutcome>(Expected, Actual);
end;

procedure TJwsTests.TryVerify_HeaderNotUtf8Json_ReportsMalformed(const HeaderHex: string);
begin
  var Parts := PartsOf(RfcToken(RsaCase));
  Parts.Header := TBase64Url.Encode(TTestSupport.HexToBytes(HeaderHex));

  const Actual = OutcomeOf(Parts.Joined, RfcKeySet(RsaCase), BothAlgorithms);

  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.Malformed, Actual);
end;

procedure TJwsTests.TryVerify_HeaderNestedDeeperThanMaximum_ReportsMalformed;
begin
  const Depth  = TJoseJson.MaximumNestingDepth;
  const Nested = StringOfChar('[', Depth) + StringOfChar(']', Depth);
  var Parts := PartsOf(RfcToken(RsaCase));

  Parts.Header := Encoded(Format(NestedHeader, [Nested]));
  const Actual = OutcomeOf(Parts.Joined, RfcKeySet(RsaCase), BothAlgorithms);

  const NestedAtMaximum = Nested.Substring(1, Nested.Length - 2);
  Parts.Header := Encoded(Format(NestedHeader, [NestedAtMaximum]));
  const ActualAtMaximum = OutcomeOf(Parts.Joined, RfcKeySet(RsaCase), BothAlgorithms);

  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.Malformed, Actual);
  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.InvalidSignature, ActualAtMaximum);
end;

procedure TJwsTests.TryVerify_Es256SignatureOfOtherLength_ReportsInvalidSignature(const Size: Integer);
begin
  var Parts := PartsOf(RfcToken(EcCase));
  const Signature = Decoded(Parts.Signature);
  const Resized   = Copy(Signature + Signature, 0, Size);
  Parts.Signature := TBase64Url.Encode(Resized);

  const Actual = OutcomeOf(Parts.Joined, RfcKeySet(EcCase), BothAlgorithms);

  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.InvalidSignature, Actual);
end;

procedure TJwsTests.TryVerify_TokenAtAndAboveMaximumLength_IsReadOnlyUpToTheMaximum;
begin
  var Parts := PartsOf(RfcToken(RsaCase));
  const PayloadLength = TJws.MaximumTokenLength - Parts.Header.Length - Parts.Signature.Length - 2;
  Assert.AreEqual(0, PayloadLength mod 4);

  Parts.Payload := StringOfChar('A', PayloadLength);
  const AtMaximum = OutcomeOf(Parts.Joined, RfcKeySet(RsaCase), BothAlgorithms);

  Parts.Payload := StringOfChar('A', PayloadLength + 2);
  const AboveMaximum = OutcomeOf(Parts.Joined, RfcKeySet(RsaCase), BothAlgorithms);

  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.InvalidSignature, AtMaximum);
  Assert.AreEqual<TJwsVerificationOutcome>(TJwsVerificationOutcome.Malformed, AboveMaximum);
end;

end.
