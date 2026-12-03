unit Crypto4D.Bcrypt.Tests;

interface

uses
  System.SysUtils,
  System.JSON,
  DUnitX.TestFramework;

type
  [TestFixture]
  TBcryptTests = class
  private
    const
      CryptBlowfishFile  = 'crypt-blowfish/bcrypt.json';
      CryptBlowfishTotal = 12;
      CostOffset         = 4;
      CostLength         = 2;
      SaltOffset         = 7;
      SaltLength         = 22;
      LowestCost         = 4;

    function Filled(const Value: Byte; const Count: Integer): TBytes;

  public
    [Test]
    procedure Derive_CryptBlowfishTestTable_MatchesAll;

    [Test]
    procedure Derive_SameInputTwice_GivesTheSame23Bytes;

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('OneTooLong', '73')]
    procedure Derive_KeySizeOutsideLimits_RaisesArgumentError(const KeySize: Integer);

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('OneShort', '15')]
    [TestCase('OneLong', '17')]
    procedure Derive_SaltNotOf16Bytes_RaisesArgumentError(const SaltSize: Integer);

    [Test]
    [TestCase('Negative', '-1')]
    [TestCase('OneTooLow', '3')]
    [TestCase('OneTooHigh', '32')]
    procedure Derive_CostOutsideLimits_RaisesArgumentError(const Cost: Integer);
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Bcrypt,
  Crypto4D.UnpaddedBase64,
  Crypto4D.TestSupport;

function TBcryptTests.Filled(const Value: Byte; const Count: Integer): TBytes;
begin
  SetLength(Result, Count);
  for var Index := 0 to Count - 1 do
  begin
    Result[Index] := Value;
  end;
end;

procedure TBcryptTests.Derive_CryptBlowfishTestTable_MatchesAll;
begin
  const Cases = TTestSupport.LoadJsonArray(CryptBlowfishFile);
  try
    var Tally := Default(TVerificationTally);
    for var Index := 0 to Cases.Count - 1 do
    begin
      const Test     = TTestSupport.ObjectAt(Cases, Index);
      const Encoded  = Test.GetValue<string>('hash');
      const Cost     = Encoded.Substring(CostOffset, CostLength).ToInteger;
      const SaltText = Encoded.Substring(SaltOffset, SaltLength);
      const HashText = Encoded.Substring(SaltOffset + SaltLength);
      const CString  = TTestSupport.BytesOf(Test, 'key') + [0];
      const Key      = Copy(CString, 0, TBcrypt.MaximumKeySize);

      var Salt: TBytes;
      var Expected: TBytes;
      const IsDecoded = TUnpaddedBase64.TryDecode(SaltText, TUnpaddedBase64.BcryptAlphabet, Salt) and
                        TUnpaddedBase64.TryDecode(HashText, TUnpaddedBase64.BcryptAlphabet, Expected);
      Assert.IsTrue(IsDecoded, Encoded);

      const Actual = TBcrypt.Derive(Key, Salt, Cost);

      Tally.Add(Encoded, True, TTestSupport.BytesToHex(Actual) = TTestSupport.BytesToHex(Expected));
    end;

    const Summary = Tally.Summary(CryptBlowfishFile);
    TTestSupport.Log(Summary);
    Assert.AreEqual(CryptBlowfishTotal, Tally.Total, Summary);
    Assert.AreEqual('', Tally.MismatchList);
  finally
    Cases.Free;
  end;
end;

procedure TBcryptTests.Derive_SameInputTwice_GivesTheSame23Bytes;
begin
  const First  = TBcrypt.Derive(Filled(65, 8), Filled(2, TBcrypt.SaltSize), LowestCost);
  const Second = TBcrypt.Derive(Filled(65, 8), Filled(2, TBcrypt.SaltSize), LowestCost);

  Assert.AreEqual<NativeInt>(TBcrypt.HashSize, Length(First));
  Assert.AreEqual(TTestSupport.BytesToHex(First), TTestSupport.BytesToHex(Second));
end;

procedure TBcryptTests.Derive_KeySizeOutsideLimits_RaisesArgumentError(const KeySize: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TBcrypt.Derive(Filled(65, KeySize), Filled(2, TBcrypt.SaltSize), LowestCost);
    end,
    ECrypto4DArgumentError);
end;

procedure TBcryptTests.Derive_SaltNotOf16Bytes_RaisesArgumentError(const SaltSize: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TBcrypt.Derive(Filled(65, 8), Filled(2, SaltSize), LowestCost);
    end,
    ECrypto4DArgumentError);
end;

procedure TBcryptTests.Derive_CostOutsideLimits_RaisesArgumentError(const Cost: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TBcrypt.Derive(Filled(65, 8), Filled(2, TBcrypt.SaltSize), Cost);
    end,
    ECrypto4DArgumentError);
end;

end.
