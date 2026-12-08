unit Crypto4D.Jwt.Claims.Tests;

interface

uses
  System.SysUtils,
  System.JSON,
  DUnitX.TestFramework,
  Crypto4D.Jws,
  Crypto4D.Jwt.Claims,
  Crypto4D.Jwt.ValidationOptions,
  Crypto4D.Jwt.ValidationOutcome;

type
  [TestFixture]
  TJwtClaimsTests = class
  private
    const
      Issuer             = 'i';
      Audience           = 'a';
      CrossCheckFile     = 'python-crosscheck/jose.json';
      CrossCheckIssuer   = 'https://issuer.example';
      CrossCheckAudience = 'client-1';
      CrossCheckTime     = 1700000000;

    function Parsed(const Json: string): TJwtClaims;
    function VerifiedCrossCheckToken(const Name: string): TVerifiedJws;
    function OutcomeAt(const Claims: TJwtClaims;
                       const Options: TJwtValidationOptions;
                       const UnixTime: Int64): TJwtValidationOutcome;

  public
    [Test]
    procedure TryParse_RegisteredClaims_ReadsThem;

    [Test]
    procedure TryParse_AudienceArray_ReadsEveryAudience;

    [Test]
    procedure TryParse_NoRegisteredClaims_ReportsThemAbsent;

    [Test]
    [TestCase('Fraction', '1300819380.75,1300819380')]
    [TestCase('Exponent', '1.3E9,1300000000')]
    [TestCase('Zero', '0,0')]
    [TestCase('Maximum', '253402300799,253402300799')]
    procedure TryParse_NumericDate_ReadsWholeSeconds(const Text: string; const Expected: Int64);

    [Test]
    [TestCase('NotJson', '{"exp":1', '|')]
    [TestCase('Array', '[{"exp":1}]', '|')]
    [TestCase('IssuerNumber', '{"iss":1}', '|')]
    [TestCase('SubjectNull', '{"sub":null}', '|')]
    [TestCase('AudienceNumber', '{"aud":1}', '|')]
    [TestCase('AudienceObject', '{"aud":{"a":1}}', '|')]
    [TestCase('AudienceArrayWithNumber', '{"aud":["a",1]}', '|')]
    [TestCase('ExpirationString', '{"exp":"1300819380"}', '|')]
    [TestCase('ExpirationNegative', '{"exp":-1}', '|')]
    [TestCase('ExpirationAboveMaximum', '{"exp":253402300800}', '|')]
    [TestCase('ExpirationHuge', '{"exp":1e400}', '|')]
    [TestCase('ExpirationBoolean', '{"exp":true}', '|')]
    [TestCase('NotBeforeString', '{"nbf":"1"}', '|')]
    [TestCase('IssuedAtArray', '{"iat":[1]}', '|')]
    [TestCase('DuplicateExpiration', '{"exp":1,"exp":4102444800}', '|')]
    [TestCase('DuplicateNestedMember', '{"exp":1,"x":{"y":1,"y":2}}', '|')]
    [TestCase('RawLineBreakInString', '{"sub":"a'#10'b"}', '|')]
    [TestCase('LoneSurrogate', '{"sub":"\udfff"}', '|')]
    [TestCase('ByteOrderMark', #$FEFF'{"sub":"a"}', '|')]
    procedure TryParse_Malformed_ReturnsFalse(const Json: string);

    [Test]
    procedure TryParse_NotUtf8_ReturnsFalse;

    [Test]
    [TestCase('ExpirationInsideLeeway', '{"iss":"i","aud":"a","exp":10000}|10059|Valid', '|')]
    [TestCase('ExpirationAtLeeway', '{"iss":"i","aud":"a","exp":10000}|10060|Expired', '|')]
    [TestCase('ExpirationLongAgo', '{"iss":"i","aud":"a","exp":10000}|20000|Expired', '|')]
    [TestCase('NotBeforeAtLeeway', '{"iss":"i","aud":"a","exp":99999,"nbf":10000}|9940|Valid', '|')]
    [TestCase('NotBeforeBeyondLeeway', '{"iss":"i","aud":"a","exp":99999,"nbf":10000}|9939|NotYetValid', '|')]
    [TestCase('IssuedAtAtLeeway', '{"iss":"i","aud":"a","exp":99999,"iat":10000}|9940|Valid', '|')]
    [TestCase('IssuedAtBeyondLeeway', '{"iss":"i","aud":"a","exp":99999,"iat":10000}|9939|IssuedInFuture', '|')]
    [TestCase('MissingExpiration', '{"iss":"i","aud":"a"}|1|MissingExpiration', '|')]
    [TestCase('WrongIssuer', '{"iss":"j","aud":"a","exp":99999}|1|WrongIssuer', '|')]
    [TestCase('IssuerOtherCase', '{"iss":"I","aud":"a","exp":99999}|1|WrongIssuer', '|')]
    [TestCase('MissingIssuer', '{"aud":"a","exp":99999}|1|WrongIssuer', '|')]
    [TestCase('AudienceInArray', '{"iss":"i","aud":["x","a"],"exp":99999}|1|Valid', '|')]
    [TestCase('AudienceNotInArray', '{"iss":"i","aud":["x","y"],"exp":99999}|1|WrongAudience', '|')]
    [TestCase('AudienceEmptyArray', '{"iss":"i","aud":[],"exp":99999}|1|WrongAudience', '|')]
    [TestCase('OtherAudience', '{"iss":"i","aud":"b","exp":99999}|1|WrongAudience', '|')]
    [TestCase('AudienceWithSuffix', '{"iss":"i","aud":"aa","exp":99999}|1|WrongAudience', '|')]
    [TestCase('MissingAudience', '{"iss":"i","exp":99999}|1|WrongAudience', '|')]
    [TestCase('ExpiredAndWrongIssuer', '{"iss":"j","aud":"a","exp":10}|99999|Expired', '|')]
    procedure TryValidate_DefaultOptions_ReportsExpected(const Json: string;
                                                         const UnixTime: Int64;
                                                         const Expected: TJwtValidationOutcome);

    [Test]
    [TestCase('BeforeExpiration', '9999,Valid')]
    [TestCase('AtExpiration', '10000,Expired')]
    procedure TryValidate_NoLeeway_ExpiresAtExp(const UnixTime: Int64; const Expected: TJwtValidationOutcome);

    [Test]
    procedure TryValidate_ExpirationNotRequired_AcceptsTokenWithoutExp;

    [Test]
    procedure TryValidate_SkipFlags_SkipIssuerAndAudienceChecks;

    [Test]
    [TestCase('EmptyIssuer', 'True,False')]
    [TestCase('EmptyAudience', 'False,True')]
    procedure TryValidate_EmptyValueWithoutSkipFlag_RaisesArgumentError(const IsIssuerEmpty, IsAudienceEmpty: Boolean);

    [Test]
    [TestCase('Negative', '-1')]
    [TestCase('AboveMaximum', '3601')]
    [TestCase('HighestInteger', '2147483647')]
    procedure TryValidate_LeewayOutsideLimits_RaisesArgumentError(const Leeway: Integer);

    [Test]
    procedure TryValidate_MaximumLeeway_IsAccepted;

    [Test]
    procedure TryValidate_OptionsNotMadeByCreate_RaisesArgumentError;

    [Test]
    [TestCase('TypJwt', 'rs256-kid,JWT,Valid')]
    [TestCase('TypWithApplicationPrefix', 'rs256-kid,application/jwt,Valid')]
    [TestCase('OtherType', 'rs256-kid,at+jwt,WrongType')]
    [TestCase('NoTyp', 'rs256-no-kid,JWT,WrongType')]
    [TestCase('TypeNotChecked', 'rs256-no-kid,,Valid')]
    procedure TryValidate_ExpectedType_ReportsExpected(const TokenName, ExpectedType: string;
                                                       const Expected: TJwtValidationOutcome);

    [Test]
    procedure TryValidate_ExpectedTypeWithPayloadOnly_ReportsWrongType;

    [Test]
    [TestCase('EmptyIssuer', ',a')]
    [TestCase('EmptyAudience', 'i,')]
    procedure Create_EmptyIssuerOrAudience_RaisesArgumentError(const ExpectedIssuer, ExpectedAudience: string);

    [Test]
    procedure Create_AnyIssuer_Allows60SecondsAndRequiresExpiration;

    [Test]
    [TestCase('ValidUntil2100', '4102444800,True')]
    [TestCase('ExpiredIn1970', '1,False')]
    procedure IsValid_CurrentTime_ReturnsExpected(const Expiration: Int64; const Expected: Boolean);

    [Test]
    procedure TryValidate_PayloadOfVerifiedCrossCheckToken_IsValid;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.JwkSet,
  Crypto4D.Jws.Algorithm,
  Crypto4D.TestSupport;

function TJwtClaimsTests.Parsed(const Json: string): TJwtClaims;
begin
  const Payload  = TEncoding.UTF8.GetBytes(Json);
  const IsParsed = TJwtClaims.TryParse(Payload, Result);
  Assert.IsTrue(IsParsed, Json);
end;

function TJwtClaimsTests.OutcomeAt(const Claims: TJwtClaims;
                                   const Options: TJwtValidationOptions;
                                   const UnixTime: Int64): TJwtValidationOutcome;
begin
  const IsValid = Claims.TryValidate(Options, UnixTime, Result);

  const IsConsistent = (IsValid = (Result = TJwtValidationOutcome.Valid));
  Assert.IsTrue(IsConsistent);
end;

procedure TJwtClaimsTests.TryParse_RegisteredClaims_ReadsThem;
begin
  const Json = '{"iss":"https://issuer.example","sub":"user-1","aud":"client-1","exp":2000,"nbf":1000,' +
               '"iat":999,"nonce":"n-0S6_WzA2Mj"}';

  const Claims = Parsed(Json);

  Assert.AreEqual('https://issuer.example', Claims.Issuer);
  Assert.AreEqual('user-1', Claims.Subject);
  Assert.AreEqual<NativeInt>(1, Length(Claims.Audiences));
  Assert.AreEqual('client-1', Claims.Audiences[0]);
  Assert.IsTrue(Claims.HasExpiration);
  Assert.AreEqual<Int64>(2000, Claims.Expiration);
  Assert.IsTrue(Claims.HasNotBefore);
  Assert.AreEqual<Int64>(1000, Claims.NotBefore);
  Assert.IsTrue(Claims.HasIssuedAt);
  Assert.AreEqual<Int64>(999, Claims.IssuedAt);
  Assert.AreEqual(Json, Claims.Json);
end;

procedure TJwtClaimsTests.TryParse_AudienceArray_ReadsEveryAudience;
begin
  const Claims = Parsed('{"aud":["first","second"]}');

  Assert.AreEqual<NativeInt>(2, Length(Claims.Audiences));
  Assert.AreEqual('first', Claims.Audiences[0]);
  Assert.AreEqual('second', Claims.Audiences[1]);
end;

procedure TJwtClaimsTests.TryParse_NoRegisteredClaims_ReportsThemAbsent;
begin
  const Claims = Parsed('{"name":"value"}');

  Assert.AreEqual('', Claims.Issuer);
  Assert.AreEqual('', Claims.Subject);
  Assert.AreEqual<NativeInt>(0, Length(Claims.Audiences));
  Assert.IsFalse(Claims.HasExpiration);
  Assert.IsFalse(Claims.HasNotBefore);
  Assert.IsFalse(Claims.HasIssuedAt);
end;

procedure TJwtClaimsTests.TryParse_NumericDate_ReadsWholeSeconds(const Text: string; const Expected: Int64);
begin
  const Claims = Parsed(Format('{"exp":%s}', [Text]));

  Assert.AreEqual<Int64>(Expected, Claims.Expiration);
end;

procedure TJwtClaimsTests.TryParse_Malformed_ReturnsFalse(const Json: string);
begin
  const Payload = TEncoding.UTF8.GetBytes(Json);

  var Claims: TJwtClaims;
  const IsParsed = TJwtClaims.TryParse(Payload, Claims);

  Assert.IsFalse(IsParsed);
  Assert.AreEqual('', Claims.Json);
end;

procedure TJwtClaimsTests.TryParse_NotUtf8_ReturnsFalse;
begin
  const Payload = TTestSupport.HexToBytes('7b22737562223a22e9227d');

  var Claims: TJwtClaims;
  const IsParsed = TJwtClaims.TryParse(Payload, Claims);

  Assert.IsFalse(IsParsed);
end;

procedure TJwtClaimsTests.TryValidate_DefaultOptions_ReportsExpected(const Json: string;
                                                                     const UnixTime: Int64;
                                                                     const Expected: TJwtValidationOutcome);
begin
  const Options = TJwtValidationOptions.Create(Issuer, Audience);

  const Actual = OutcomeAt(Parsed(Json), Options, UnixTime);

  Assert.AreEqual<TJwtValidationOutcome>(Expected, Actual);
end;

procedure TJwtClaimsTests.TryValidate_NoLeeway_ExpiresAtExp(const UnixTime: Int64;
                                                            const Expected: TJwtValidationOutcome);
begin
  var Options := TJwtValidationOptions.Create(Issuer, Audience);
  Options.LeewaySeconds := 0;

  const Actual = OutcomeAt(Parsed('{"iss":"i","aud":"a","exp":10000}'), Options, UnixTime);

  Assert.AreEqual<TJwtValidationOutcome>(Expected, Actual);
end;

procedure TJwtClaimsTests.TryValidate_ExpirationNotRequired_AcceptsTokenWithoutExp;
begin
  var Options := TJwtValidationOptions.Create(Issuer, Audience);
  Options.RequiresExpiration := False;

  const Actual = OutcomeAt(Parsed('{"iss":"i","aud":"a"}'), Options, 1);

  Assert.AreEqual<TJwtValidationOutcome>(TJwtValidationOutcome.Valid, Actual);
end;

procedure TJwtClaimsTests.TryValidate_SkipFlags_SkipIssuerAndAudienceChecks;
begin
  var Options := TJwtValidationOptions.Create(Issuer, Audience);
  Options.SkipIssuerCheck   := True;
  Options.SkipAudienceCheck := True;

  const Actual = OutcomeAt(Parsed('{"iss":"other","exp":99999}'), Options, 1);

  Assert.AreEqual<TJwtValidationOutcome>(TJwtValidationOutcome.Valid, Actual);
end;

procedure TJwtClaimsTests.TryValidate_EmptyValueWithoutSkipFlag_RaisesArgumentError(const IsIssuerEmpty,
                                                                                    IsAudienceEmpty: Boolean);
begin
  var Options := TJwtValidationOptions.Create(Issuer, Audience);
  if IsIssuerEmpty then
    Options.Issuer := '';
  if IsAudienceEmpty then
    Options.Audience := '';
  const Claims = Parsed('{"exp":99999}');

  Assert.WillRaise(
    procedure
    begin
      var Outcome: TJwtValidationOutcome;
      Claims.TryValidate(Options, 1, Outcome);
    end,
    ECrypto4DArgumentError);
end;

procedure TJwtClaimsTests.TryValidate_LeewayOutsideLimits_RaisesArgumentError(const Leeway: Integer);
begin
  var Options := TJwtValidationOptions.Create(Issuer, Audience);
  Options.LeewaySeconds := Leeway;
  const Claims = Parsed('{"iss":"i","aud":"a","exp":10}');

  Assert.WillRaise(
    procedure
    begin
      var Outcome: TJwtValidationOutcome;
      Claims.TryValidate(Options, 99999, Outcome);
    end,
    ECrypto4DArgumentError);
end;

procedure TJwtClaimsTests.TryValidate_MaximumLeeway_IsAccepted;
begin
  var Options := TJwtValidationOptions.Create(Issuer, Audience);
  Options.LeewaySeconds := TJwtValidationOptions.MaximumLeewaySeconds;
  const Claims = Parsed('{"iss":"i","aud":"a","exp":10000}');

  const AtLastSecond = OutcomeAt(Claims, Options, 13599);
  const AfterLeeway  = OutcomeAt(Claims, Options, 13600);

  Assert.AreEqual(3600, TJwtValidationOptions.MaximumLeewaySeconds);
  Assert.AreEqual<TJwtValidationOutcome>(TJwtValidationOutcome.Valid, AtLastSecond);
  Assert.AreEqual<TJwtValidationOutcome>(TJwtValidationOutcome.Expired, AfterLeeway);
end;

procedure TJwtClaimsTests.TryValidate_OptionsNotMadeByCreate_RaisesArgumentError;
begin
  var Options := Default(TJwtValidationOptions);
  Options.Issuer        := Issuer;
  Options.Audience      := Audience;
  Options.LeewaySeconds := TJwtValidationOptions.DefaultLeewaySeconds;
  const Claims = Parsed('{"iss":"i","aud":"a","exp":1}');

  Assert.WillRaise(
    procedure
    begin
      var Outcome: TJwtValidationOutcome;
      Claims.TryValidate(Options, 99999, Outcome);
    end,
    ECrypto4DArgumentError);
end;

procedure TJwtClaimsTests.TryValidate_ExpectedType_ReportsExpected(const TokenName, ExpectedType: string;
                                                                   const Expected: TJwtValidationOutcome);
begin
  const Verified = VerifiedCrossCheckToken(TokenName);
  var Claims: TJwtClaims;
  Assert.IsTrue(TJwtClaims.TryParse(Verified, Claims));
  var Options := TJwtValidationOptions.Create(CrossCheckIssuer, CrossCheckAudience);
  Options.ExpectedType := ExpectedType;

  const Actual = OutcomeAt(Claims, Options, CrossCheckTime);

  Assert.AreEqual<TJwtValidationOutcome>(Expected, Actual);
end;

procedure TJwtClaimsTests.TryValidate_ExpectedTypeWithPayloadOnly_ReportsWrongType;
begin
  var Options := TJwtValidationOptions.Create(Issuer, Audience);
  Options.ExpectedType := 'JWT';

  const Actual = OutcomeAt(Parsed('{"iss":"i","aud":"a","exp":99999}'), Options, 1);

  Assert.AreEqual<TJwtValidationOutcome>(TJwtValidationOutcome.WrongType, Actual);
end;

procedure TJwtClaimsTests.Create_EmptyIssuerOrAudience_RaisesArgumentError(const ExpectedIssuer,
                                                                           ExpectedAudience: string);
begin
  Assert.WillRaise(
    procedure
    begin
      TJwtValidationOptions.Create(ExpectedIssuer, ExpectedAudience);
    end,
    ECrypto4DArgumentError);
end;

procedure TJwtClaimsTests.Create_AnyIssuer_Allows60SecondsAndRequiresExpiration;
begin
  const Options = TJwtValidationOptions.Create(Issuer, Audience);

  Assert.AreEqual(Issuer, Options.Issuer);
  Assert.AreEqual(Audience, Options.Audience);
  Assert.AreEqual(60, Options.LeewaySeconds);
  Assert.IsTrue(Options.RequiresExpiration);
end;

procedure TJwtClaimsTests.IsValid_CurrentTime_ReturnsExpected(const Expiration: Int64; const Expected: Boolean);
begin
  const Options = TJwtValidationOptions.Create(Issuer, Audience);
  const Claims  = Parsed(Format('{"iss":"i","aud":"a","exp":%d,"iat":1700000000}', [Expiration]));

  const Actual = Claims.IsValid(Options);

  Assert.AreEqual(Expected, Actual);
end;

function TJwtClaimsTests.VerifiedCrossCheckToken(const Name: string): TVerifiedJws;
begin
  var Token := '';
  var KeySet: TJwkSet;
  const Document = TTestSupport.LoadJsonObject(CrossCheckFile);
  try
    Assert.IsTrue(TJwkSet.TryParse(Document.GetValue<string>('jwks'), KeySet));
    for var Item in TTestSupport.ArrayOf(Document, 'tokens') do
    begin
      const IsWanted = (Item.GetValue<string>('name') = Name);
      if IsWanted then
        Token := Item.GetValue<string>('token');
    end;
  finally
    Document.Free;
  end;

  Assert.IsTrue(TJws.TryVerify(Token, KeySet, [TJwsAlgorithm.RS256], Result), Name);
end;

procedure TJwtClaimsTests.TryValidate_PayloadOfVerifiedCrossCheckToken_IsValid;
begin
  const Verified = VerifiedCrossCheckToken('rs256-kid');
  var Claims: TJwtClaims;
  Assert.IsTrue(TJwtClaims.TryParse(Verified.Payload, Claims));
  const Options = TJwtValidationOptions.Create(CrossCheckIssuer, CrossCheckAudience);

  const Actual = OutcomeAt(Claims, Options, CrossCheckTime);

  Assert.AreEqual<TJwtValidationOutcome>(TJwtValidationOutcome.Valid, Actual);
  Assert.AreEqual('user-1', Claims.Subject);
end;

end.
