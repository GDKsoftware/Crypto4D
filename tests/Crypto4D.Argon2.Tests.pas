unit Crypto4D.Argon2.Tests;

interface

uses
  System.SysUtils,
  System.JSON,
  DUnitX.TestFramework,
  Crypto4D.Argon2.Variant,
  Crypto4D.Argon2.Parameters,
  Crypto4D.Argon2;

type
  [TestFixture]
  TArgon2Tests = class
  private
    const
      CrossCheckFile   = 'python-crosscheck/argon2.json';
      CrossCheckTotal  = 186;
      RfcMemoryKiB     = 32;
      RfcPasses        = 3;
      RfcParallelism   = 4;
      RfcOutputSize    = 32;
      HexDigitsPerByte = 2;
      ScannedPassword  = 'a password that only this test uses';
      LongOutputSize   = 128;
      ChainedPartSize  = 32;

    function Filled(const Value: Byte; const Count: Integer): TBytes;
    function VariantOf(const Name: string): TArgon2Variant;
    function SmallestParameters: TArgon2Parameters;

  public
    [Test]
    [TestCase('Argon2d', 'argon2d,512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb')]
    [TestCase('Argon2i', 'argon2i,c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8')]
    [TestCase('Argon2id', 'argon2id,0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659')]
    procedure Derive_Rfc9106TestVector_MatchesTag(const VariantName, ExpectedTag: string);

    [Test]
    procedure Derive_PythonCryptographyCases_MatchAll;

    [Test]
    procedure Derive_SameInputTwice_GivesTheSameOutput;

    [Test]
    procedure Derive_OtherSalt_GivesAnotherOutput;

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('OneByteShort', '7')]
    procedure Derive_SaltShorterThan8Bytes_RaisesArgumentError(const SaltSize: Integer);

    [Test]
    [TestCase('Zero', '0')]
    [TestCase('OneByteShort', '3')]
    procedure Derive_OutputShorterThan4Bytes_RaisesArgumentError(const OutputSize: Integer);

    [Test]
    [TestCase('NoPasses', '8,0,1')]
    [TestCase('NoLanes', '8,1,0')]
    [TestCase('NegativeLanes', '8,1,-1')]
    [TestCase('TooManyLanes', '2147483647,1,16777216')]
    [TestCase('TooLittleMemory', '7,1,1')]
    [TestCase('TooLittleMemoryForTwoLanes', '15,1,2')]
    [TestCase('NegativeMemory', '-8,1,1')]
    procedure Derive_ParametersOutsideLimits_RaisesArgumentError(const MemoryKiB, Passes, Parallelism: Integer);

    [Test]
    [TestCase('Smallest', '8,1,1,True')]
    [TestCase('TwoLanes', '16,1,2,True')]
    [TestCase('Recommended', '19456,2,1,True')]
    [TestCase('TooLittleMemory', '7,1,1,False')]
    [TestCase('NoPasses', '8,0,1,False')]
    procedure IsValid_PerParameters_ReturnsExpected(const MemoryKiB, Passes, Parallelism: Integer; const Expected: Boolean);

    [Test]
    procedure Recommended_Always_Is19MiBTwoPassesOneLane;

    [Test]
    procedure Derive_UnknownVariant_RaisesArgumentError;

    [Test]
    procedure Derive_AnyPassword_FreesNoCopyOfThePassword;

    [Test]
    procedure Derive_OutputLongerThanOneDigest_FreesNoChainValue;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.TestSupport,
  Crypto4D.FreedMemoryScanner;

function TArgon2Tests.Filled(const Value: Byte; const Count: Integer): TBytes;
begin
  SetLength(Result, Count);
  for var Index := 0 to Count - 1 do
  begin
    Result[Index] := Value;
  end;
end;

function TArgon2Tests.VariantOf(const Name: string): TArgon2Variant;
begin
  if Name = 'argon2d' then
    Exit(TArgon2Variant.Argon2d);
  if Name = 'argon2i' then
    Exit(TArgon2Variant.Argon2i);
  if Name = 'argon2id' then
    Exit(TArgon2Variant.Argon2id);

  raise ETestSupportError.CreateFmt('Unknown Argon2 variant "%s"', [Name]);
end;

function TArgon2Tests.SmallestParameters: TArgon2Parameters;
begin
  Result := TArgon2Parameters.Create(TArgon2Parameters.MinimumMemoryPerLane, 1, 1);
end;

procedure TArgon2Tests.Derive_Rfc9106TestVector_MatchesTag(const VariantName, ExpectedTag: string);
begin
  const Variant        = VariantOf(VariantName);
  const Password       = Filled(1, 32);
  const Salt           = Filled(2, 16);
  const Secret         = Filled(3, 8);
  const AssociatedData = Filled(4, 12);
  const Parameters     = TArgon2Parameters.Create(RfcMemoryKiB, RfcPasses, RfcParallelism);

  const Actual = TArgon2.Derive(Variant, Password, Salt, Parameters, RfcOutputSize, Secret, AssociatedData);

  Assert.AreEqual(ExpectedTag, TTestSupport.BytesToHex(Actual));
end;

procedure TArgon2Tests.Derive_PythonCryptographyCases_MatchAll;
begin
  const Cases = TTestSupport.LoadJsonArray(CrossCheckFile);
  try
    var Tally := Default(TVerificationTally);
    for var Index := 0 to Cases.Count - 1 do
    begin
      const Test       = TTestSupport.ObjectAt(Cases, Index);
      const Variant    = VariantOf(Test.GetValue<string>('variant'));
      const Parameters = TArgon2Parameters.Create(Test.GetValue<Integer>('memoryKiB'),
                                                  Test.GetValue<Integer>('passes'),
                                                  Test.GetValue<Integer>('parallelism'));
      const Expected   = Test.GetValue<string>('output');
      const Actual     = TArgon2.Derive(Variant,
                                        TTestSupport.BytesOf(Test, 'password'),
                                        TTestSupport.BytesOf(Test, 'salt'),
                                        Parameters,
                                        Length(Expected) div HexDigitsPerByte,
                                        TTestSupport.BytesOf(Test, 'secret'),
                                        TTestSupport.BytesOf(Test, 'associatedData'));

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

procedure TArgon2Tests.Derive_SameInputTwice_GivesTheSameOutput;
begin
  const First  = TArgon2.Derive(TArgon2Variant.Argon2id, Filled(1, 10), Filled(2, 16), SmallestParameters, 32);
  const Second = TArgon2.Derive(TArgon2Variant.Argon2id, Filled(1, 10), Filled(2, 16), SmallestParameters, 32);

  Assert.AreEqual(TTestSupport.BytesToHex(First), TTestSupport.BytesToHex(Second));
end;

procedure TArgon2Tests.Derive_OtherSalt_GivesAnotherOutput;
begin
  const First  = TArgon2.Derive(TArgon2Variant.Argon2id, Filled(1, 10), Filled(2, 16), SmallestParameters, 32);
  const Second = TArgon2.Derive(TArgon2Variant.Argon2id, Filled(1, 10), Filled(3, 16), SmallestParameters, 32);

  Assert.AreNotEqual(TTestSupport.BytesToHex(First), TTestSupport.BytesToHex(Second));
end;

procedure TArgon2Tests.Derive_SaltShorterThan8Bytes_RaisesArgumentError(const SaltSize: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TArgon2.Derive(TArgon2Variant.Argon2id, Filled(1, 10), Filled(2, SaltSize), SmallestParameters, 32);
    end,
    ECrypto4DArgumentError);
end;

procedure TArgon2Tests.Derive_OutputShorterThan4Bytes_RaisesArgumentError(const OutputSize: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TArgon2.Derive(TArgon2Variant.Argon2id, Filled(1, 10), Filled(2, 16), SmallestParameters, OutputSize);
    end,
    ECrypto4DArgumentError);
end;

procedure TArgon2Tests.Derive_ParametersOutsideLimits_RaisesArgumentError(const MemoryKiB, Passes, Parallelism: Integer);
begin
  const Parameters = TArgon2Parameters.Create(MemoryKiB, Passes, Parallelism);

  Assert.WillRaise(
    procedure
    begin
      TArgon2.Derive(TArgon2Variant.Argon2id, Filled(1, 10), Filled(2, 16), Parameters, 32);
    end,
    ECrypto4DArgumentError);
end;

procedure TArgon2Tests.IsValid_PerParameters_ReturnsExpected(const MemoryKiB, Passes, Parallelism: Integer; const Expected: Boolean);
begin
  const Parameters = TArgon2Parameters.Create(MemoryKiB, Passes, Parallelism);

  const Actual = Parameters.IsValid;

  Assert.AreEqual(Expected, Actual);
end;

procedure TArgon2Tests.Recommended_Always_Is19MiBTwoPassesOneLane;
begin
  const Parameters = TArgon2Parameters.Recommended;

  Assert.AreEqual(19456, Parameters.MemoryKiB);
  Assert.AreEqual(2, Parameters.Passes);
  Assert.AreEqual(1, Parameters.Parallelism);
end;

procedure TArgon2Tests.Derive_UnknownVariant_RaisesArgumentError;
begin
  const UnknownVariant = TArgon2Variant(3);

  Assert.WillRaise(
    procedure
    begin
      TArgon2.Derive(UnknownVariant, Filled(1, 10), Filled(2, 16), SmallestParameters, 32);
    end,
    ECrypto4DArgumentError);
end;

procedure TArgon2Tests.Derive_AnyPassword_FreesNoCopyOfThePassword;
begin
  const Password   = TEncoding.UTF8.GetBytes(ScannedPassword);
  const Salt       = Filled(2, 16);
  const Parameters = SmallestParameters;
  var Derived: TBytes;

  const Leaks = TFreedMemoryScanner.CountFreedBlocksHolding(Password,
    procedure
    begin
      Derived := TArgon2.Derive(TArgon2Variant.Argon2id, Password, Salt, Parameters, 32);
    end);

  Assert.AreEqual(0, Leaks);
  Assert.AreEqual<NativeInt>(32, Length(Derived));
end;

procedure TArgon2Tests.Derive_OutputLongerThanOneDigest_FreesNoChainValue;
begin
  const Password   = TEncoding.UTF8.GetBytes(ScannedPassword);
  const Salt       = Filled(2, 16);
  const Parameters = SmallestParameters;
  const Expected   = TArgon2.Derive(TArgon2Variant.Argon2id, Password, Salt, Parameters, LongOutputSize);
  const FirstLink  = Copy(Expected, 0, ChainedPartSize);
  var Derived: TBytes;

  const Leaks = TFreedMemoryScanner.CountFreedBlocksHolding(FirstLink,
    procedure
    begin
      Derived := TArgon2.Derive(TArgon2Variant.Argon2id, Password, Salt, Parameters, LongOutputSize);
    end);

  const ExpectedHex = TTestSupport.BytesToHex(Expected);
  const DerivedHex  = TTestSupport.BytesToHex(Derived);
  Assert.AreEqual(0, Leaks);
  Assert.AreEqual(ExpectedHex, DerivedHex);
end;

end.
