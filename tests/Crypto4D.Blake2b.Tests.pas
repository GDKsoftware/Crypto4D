unit Crypto4D.Blake2b.Tests;

interface

uses
  System.SysUtils,
  System.JSON,
  DUnitX.TestFramework;

type
  [TestFixture]
  TBlake2bTests = class
  private
    const
      KnownAnswerFile  = 'blake2/blake2b_unkeyed_kat.json';
      KnownAnswerTotal = 256;
      CrossCheckFile   = 'python-crosscheck/blake2b.json';
      CrossCheckTotal  = 84;
      HexDigitsPerByte = 2;
      Rfc7693DigestOfAbc = 'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1' +
                           '7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923';

    procedure CheckFile(const FileName, MessageName, DigestName: string; const ExpectedTotal: Integer);

  public
    [Test]
    procedure Digest_Rfc7693AppendixA_MatchesDigestOfAbc;

    [Test]
    procedure Digest_OfficialKnownAnswers_MatchAll;

    [Test]
    procedure Digest_PythonHashlibCases_MatchAll;

    [Test]
    [TestCase('Zero', '0')]
    [TestCase('Negative', '-1')]
    [TestCase('OneTooLong', '65')]
    procedure Digest_UnsupportedDigestSize_RaisesArgumentError(const DigestSize: Integer);
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Blake2b,
  Crypto4D.TestSupport;

procedure TBlake2bTests.Digest_Rfc7693AppendixA_MatchesDigestOfAbc;
begin
  const Message = TEncoding.ASCII.GetBytes('abc');

  const Actual = TBlake2b.Digest(Message);

  Assert.AreEqual(Rfc7693DigestOfAbc, TTestSupport.BytesToHex(Actual));
end;

procedure TBlake2bTests.Digest_OfficialKnownAnswers_MatchAll;
begin
  CheckFile(KnownAnswerFile, 'in', 'out', KnownAnswerTotal);
end;

procedure TBlake2bTests.Digest_PythonHashlibCases_MatchAll;
begin
  CheckFile(CrossCheckFile, 'message', 'digest', CrossCheckTotal);
end;

procedure TBlake2bTests.CheckFile(const FileName, MessageName, DigestName: string; const ExpectedTotal: Integer);
begin
  const Cases = TTestSupport.LoadJsonArray(FileName);
  try
    var Tally := Default(TVerificationTally);
    for var Index := 0 to Cases.Count - 1 do
    begin
      const Test       = TTestSupport.ObjectAt(Cases, Index);
      const Message    = TTestSupport.BytesOf(Test, MessageName);
      const Expected   = Test.GetValue<string>(DigestName);
      const DigestSize = Length(Expected) div HexDigitsPerByte;
      const Actual     = TBlake2b.Digest(Message, DigestSize);

      Tally.Add(Format('case %d', [Index]), True, TTestSupport.BytesToHex(Actual) = Expected);
    end;

    const Summary = Tally.Summary(FileName);
    TTestSupport.Log(Summary);
    Assert.AreEqual(ExpectedTotal, Tally.Total, Summary);
    Assert.AreEqual('', Tally.MismatchList);
  finally
    Cases.Free;
  end;
end;

procedure TBlake2bTests.Digest_UnsupportedDigestSize_RaisesArgumentError(const DigestSize: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TBlake2b.Digest(nil, DigestSize);
    end,
    ECrypto4DArgumentError);
end;

end.
