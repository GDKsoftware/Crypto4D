unit Crypto4D.Pbkdf2.Tests;

interface

uses
  System.SysUtils,
  System.JSON,
  DUnitX.TestFramework;

type
  [TestFixture]
  TPbkdf2HmacSha256Tests = class
  private
    const
      WycheproofFile   = 'wycheproof/pbkdf2_hmacsha256_test.json';
      WycheproofTotal  = 60;
      CrossCheckFile   = 'python-crosscheck/pbkdf2_hmac_sha256.json';
      CrossCheckTotal  = 211;
      HexDigitsPerByte = 2;
      PasswordName     = 'password';
      SaltName         = 'salt';

  public
    [Test]
    procedure Derive_WycheproofVectors_MatchAll;

    [Test]
    procedure Derive_PythonHashlibCases_MatchAll;

    [Test]
    [TestCase('Zero', '0')]
    [TestCase('Negative', '-1')]
    procedure Derive_FewerThanOneIteration_RaisesArgumentError(const Iterations: Integer);

    [Test]
    [TestCase('Zero', '0')]
    [TestCase('Negative', '-1')]
    procedure Derive_OutputShorterThanOneByte_RaisesArgumentError(const OutputSize: Integer);
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Pbkdf2,
  Crypto4D.TestSupport;

procedure TPbkdf2HmacSha256Tests.Derive_WycheproofVectors_MatchAll;
begin
  const Document = TTestSupport.LoadJsonObject(WycheproofFile);
  try
    const Groups = TTestSupport.ArrayOf(Document, 'testGroups');
    var Tally := Default(TVerificationTally);
    for var GroupIndex := 0 to Groups.Count - 1 do
    begin
      const Tests = TTestSupport.ArrayOf(TTestSupport.ObjectAt(Groups, GroupIndex), 'tests');
      for var TestIndex := 0 to Tests.Count - 1 do
      begin
        const Test     = TTestSupport.ObjectAt(Tests, TestIndex);
        const Expected = Test.GetValue<string>('dk');
        const IsValid  = (Test.GetValue<string>('result') = 'valid');
        const Actual   = TPbkdf2HmacSha256.Derive(TTestSupport.BytesOf(Test, PasswordName),
                                                  TTestSupport.BytesOf(Test, SaltName),
                                                  Test.GetValue<Integer>('iterationCount'),
                                                  Test.GetValue<Integer>('dkLen'));

        Tally.Add(Format('tcId %d', [Test.GetValue<Integer>('tcId')]), IsValid, TTestSupport.BytesToHex(Actual) = Expected);
      end;
    end;

    const Summary = Tally.Summary(WycheproofFile);
    TTestSupport.Log(Summary);
    Assert.AreEqual(WycheproofTotal, Tally.Total, Summary);
    Assert.AreEqual('', Tally.MismatchList);
    Assert.AreEqual(WycheproofTotal, Tally.Verified, Summary);
  finally
    Document.Free;
  end;
end;

procedure TPbkdf2HmacSha256Tests.Derive_PythonHashlibCases_MatchAll;
begin
  const Cases = TTestSupport.LoadJsonArray(CrossCheckFile);
  try
    var Tally := Default(TVerificationTally);
    for var Index := 0 to Cases.Count - 1 do
    begin
      const Test     = TTestSupport.ObjectAt(Cases, Index);
      const Expected = Test.GetValue<string>('output');
      const Actual   = TPbkdf2HmacSha256.Derive(TTestSupport.BytesOf(Test, PasswordName),
                                                TTestSupport.BytesOf(Test, SaltName),
                                                Test.GetValue<Integer>('iterations'),
                                                Length(Expected) div HexDigitsPerByte);

      Tally.Add(Format('case %d', [Index]), True, TTestSupport.BytesToHex(Actual) = Expected);
    end;

    const Summary = Tally.Summary(CrossCheckFile);
    TTestSupport.Log(Summary);
    Assert.AreEqual(CrossCheckTotal, Tally.Total, Summary);
    Assert.AreEqual('', Tally.MismatchList);
  finally
    Cases.Free;
  end;
end;

procedure TPbkdf2HmacSha256Tests.Derive_FewerThanOneIteration_RaisesArgumentError(const Iterations: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TPbkdf2HmacSha256.Derive(nil, nil, Iterations, 32);
    end,
    ECrypto4DArgumentError);
end;

procedure TPbkdf2HmacSha256Tests.Derive_OutputShorterThanOneByte_RaisesArgumentError(const OutputSize: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TPbkdf2HmacSha256.Derive(nil, nil, 1, OutputSize);
    end,
    ECrypto4DArgumentError);
end;

end.
