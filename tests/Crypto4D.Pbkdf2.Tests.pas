unit Crypto4D.Pbkdf2.Tests;

interface

uses
  System.SysUtils,
  System.JSON,
  System.Hash,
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
      ScannedPassword  = 'a password that only this test uses';
      ScannedSalt      = 'salt of the scan';
      DigestSize       = 32;
      LongPasswordSize = 65;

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

    [Test]
    procedure Derive_SeveralIterations_FreesNoChainValue;

    [Test]
    procedure Derive_PasswordLongerThanABlock_FreesNoCopyOfPasswordOrItsDigest;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Pbkdf2,
  Crypto4D.TestSupport,
  Crypto4D.FreedMemoryScanner;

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

        const CaseName = Format('tcId %d', [Test.GetValue<Integer>('tcId')]);
        Tally.Add(CaseName, IsValid, TTestSupport.BytesToHex(Actual) = Expected);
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

procedure TPbkdf2HmacSha256Tests.Derive_SeveralIterations_FreesNoChainValue;
begin
  const Password  = TEncoding.UTF8.GetBytes(ScannedPassword);
  const Salt      = TEncoding.UTF8.GetBytes(ScannedSalt);
  const FirstLink = TPbkdf2HmacSha256.Derive(Password, Salt, 1, DigestSize);
  var Derived: TBytes;

  const Leaks = TFreedMemoryScanner.CountFreedBlocksHolding(FirstLink,
    procedure
    begin
      Derived := TPbkdf2HmacSha256.Derive(Password, Salt, 3, DigestSize);
    end);

  Assert.AreEqual(0, Leaks);
  Assert.AreEqual<NativeInt>(DigestSize, Length(Derived));
end;

procedure TPbkdf2HmacSha256Tests.Derive_PasswordLongerThanABlock_FreesNoCopyOfPasswordOrItsDigest;
begin
  const LongPassword = StringOfChar('p', LongPasswordSize);
  const Password     = TEncoding.UTF8.GetBytes(LongPassword);
  const Salt         = TEncoding.UTF8.GetBytes(ScannedSalt);
  var Hasher         := THashSHA2.Create;
  Hasher.Update(Password);
  const PasswordDigest = Hasher.HashAsBytes;
  var Derived: TBytes;

  const DerivePassword: TProc =
    procedure
    begin
      Derived := TPbkdf2HmacSha256.Derive(Password, Salt, 2, DigestSize);
    end;
  const PasswordLeaks = TFreedMemoryScanner.CountFreedBlocksHolding(Password, DerivePassword);
  const DigestLeaks   = TFreedMemoryScanner.CountFreedBlocksHolding(PasswordDigest, DerivePassword);

  Assert.AreEqual(0, PasswordLeaks, 'password');
  Assert.AreEqual(0, DigestLeaks, 'digest of the password');
end;

end.
