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
      RfcPasswordSize  = 32;
      RfcSaltSize      = 16;
      RfcSecretSize    = 8;
      RfcDataSize      = 12;
      RfcPasswordByte  = 1;
      RfcSaltByte      = 2;
      RfcSecretByte    = 3;
      RfcDataByte      = 4;
      PhcMemoryKiB     = 65536;
      PhcPasses        = 2;
      PhcParallelism   = 1;
      PhcPassword      = 'hunter2';
      PhcSecret        = 'pepper';
      PhcSalt          = 'gZiV/M1gPc22ElAH/Jh1Hw';
      PhcHash          = 'CWOrkoo7oJBQ/iyh7uJ0LO2aLEfrHwTWllSAxT0zRno';
      HexDigitsPerByte = 2;
      ScannedPassword  = 'a password that only this test uses';
      LongOutputSize   = 128;
      ChainedPartSize  = 32;
      OutputSize       = 32;
      PasswordSize     = 10;
      SaltSize         = 16;
      PasswordByte     = 1;
      SaltByte         = 2;
      OtherSaltByte    = 3;
      UnknownVariant   = 3;

    function VariantOf(const Name: string): TArgon2Variant;
    function SmallestParameters: TArgon2Parameters;
    function DeriveSmallest(const Salt: TBytes; const Size: Integer): TBytes;

  public
    [Test]
    [TestCase('Argon2d', 'argon2d,512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb')]
    [TestCase('Argon2i', 'argon2i,c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8')]
    [TestCase('Argon2id', 'argon2id,0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659')]
    procedure Derive_Rfc9106TestVector_MatchesTag(const VariantName, ExpectedTag: string);

    [Test]
    procedure Derive_PhcSpecificationExampleWithSecret_MatchesHash;

    [Test]
    procedure Derive_PythonCryptographyCases_MatchAll;

    [Test]
    procedure Derive_SameInputTwice_GivesTheSameOutput;

    [Test]
    procedure Derive_OtherSalt_GivesAnotherOutput;

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('OneByteShort', '7')]
    procedure Derive_SaltShorterThan8Bytes_RaisesArgumentError(const ShortSaltSize: Integer);

    [Test]
    [TestCase('Zero', '0')]
    [TestCase('OneByteShort', '3')]
    procedure Derive_OutputShorterThan4Bytes_RaisesArgumentError(const ShortOutputSize: Integer);

    [Test]
    [TestCase('NoPasses', '8,0,1')]
    [TestCase('NoLanes', '8,1,0')]
    [TestCase('NegativeLanes', '8,1,-1')]
    [TestCase('TooManyLanes', '2147483647,1,16777216')]
    [TestCase('TooLittleMemory', '7,1,1')]
    [TestCase('TooLittleMemoryForTwoLanes', '15,1,2')]
    [TestCase('NegativeMemory', '-8,1,1')]
    procedure CreateParameters_OutsideLimits_RaisesArgumentError(const MemoryKiB, Passes, Parallelism: Integer);

    [Test]
    [TestCase('Smallest', '8,1,1,True')]
    [TestCase('TwoLanes', '16,1,2,True')]
    [TestCase('Recommended', '19456,2,1,True')]
    [TestCase('TooLittleMemory', '7,1,1,False')]
    [TestCase('NoPasses', '8,0,1,False')]
    procedure TryCreateParameters_PerParameters_ReturnsExpected(const MemoryKiB, Passes, Parallelism: Integer;
                                                                const Expected: Boolean);

    [Test]
    procedure Derive_DefaultParameters_RaisesArgumentError;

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
  Crypto4D.UnpaddedBase64,
  Crypto4D.TestSupport,
  Crypto4D.FreedMemoryScanner;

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
  Result := TArgon2Parameters.Create(TArgon2Parameters.MinimumMemoryPerLane,
                                     TArgon2Parameters.MinimumPasses,
                                     TArgon2Parameters.MinimumParallelism);
end;

function TArgon2Tests.DeriveSmallest(const Salt: TBytes; const Size: Integer): TBytes;
begin
  const Password = TTestSupport.Filled(PasswordByte, PasswordSize);
  Result := TArgon2.Derive(TArgon2Variant.Argon2id, Password, Salt, SmallestParameters, Size);
end;

procedure TArgon2Tests.Derive_Rfc9106TestVector_MatchesTag(const VariantName, ExpectedTag: string);
begin
  const Variant        = VariantOf(VariantName);
  const Password       = TTestSupport.Filled(RfcPasswordByte, RfcPasswordSize);
  const Salt           = TTestSupport.Filled(RfcSaltByte, RfcSaltSize);
  const Secret         = TTestSupport.Filled(RfcSecretByte, RfcSecretSize);
  const AssociatedData = TTestSupport.Filled(RfcDataByte, RfcDataSize);
  const Parameters     = TArgon2Parameters.Create(RfcMemoryKiB, RfcPasses, RfcParallelism);

  const Actual = TArgon2.Derive(Variant, Password, Salt, Parameters, RfcOutputSize, Secret, AssociatedData);

  Assert.AreEqual(ExpectedTag, TTestSupport.BytesToHex(Actual));
end;

procedure TArgon2Tests.Derive_PhcSpecificationExampleWithSecret_MatchesHash;
begin
  const Password   = TEncoding.UTF8.GetBytes(PhcPassword);
  const Secret     = TEncoding.UTF8.GetBytes(PhcSecret);
  const Parameters = TArgon2Parameters.Create(PhcMemoryKiB, PhcPasses, PhcParallelism);
  var Salt: TBytes;
  const IsDecoded = TUnpaddedBase64.TryDecode(PhcSalt, TUnpaddedBase64.StandardAlphabet, Salt);

  const Actual = TArgon2.Derive(TArgon2Variant.Argon2id, Password, Salt, Parameters, OutputSize, Secret);

  Assert.IsTrue(IsDecoded);
  Assert.AreEqual(PhcHash, TUnpaddedBase64.Encode(Actual, TUnpaddedBase64.StandardAlphabet));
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
  const Salt = TTestSupport.Filled(SaltByte, SaltSize);

  const First  = DeriveSmallest(Salt, OutputSize);
  const Second = DeriveSmallest(Salt, OutputSize);

  Assert.AreEqual(TTestSupport.BytesToHex(First), TTestSupport.BytesToHex(Second));
end;

procedure TArgon2Tests.Derive_OtherSalt_GivesAnotherOutput;
begin
  const Salt      = TTestSupport.Filled(SaltByte, SaltSize);
  const OtherSalt = TTestSupport.Filled(OtherSaltByte, SaltSize);

  const First  = DeriveSmallest(Salt, OutputSize);
  const Second = DeriveSmallest(OtherSalt, OutputSize);

  Assert.AreNotEqual(TTestSupport.BytesToHex(First), TTestSupport.BytesToHex(Second));
end;

procedure TArgon2Tests.Derive_SaltShorterThan8Bytes_RaisesArgumentError(const ShortSaltSize: Integer);
begin
  const ShortSalt = TTestSupport.Filled(SaltByte, ShortSaltSize);

  Assert.WillRaise(
    procedure
    begin
      DeriveSmallest(ShortSalt, OutputSize);
    end,
    ECrypto4DArgumentError);
end;

procedure TArgon2Tests.Derive_OutputShorterThan4Bytes_RaisesArgumentError(const ShortOutputSize: Integer);
begin
  const Salt = TTestSupport.Filled(SaltByte, SaltSize);

  Assert.WillRaise(
    procedure
    begin
      DeriveSmallest(Salt, ShortOutputSize);
    end,
    ECrypto4DArgumentError);
end;

procedure TArgon2Tests.CreateParameters_OutsideLimits_RaisesArgumentError(const MemoryKiB, Passes,
                                                                          Parallelism: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TArgon2Parameters.Create(MemoryKiB, Passes, Parallelism);
    end,
    ECrypto4DArgumentError);
end;

procedure TArgon2Tests.TryCreateParameters_PerParameters_ReturnsExpected(const MemoryKiB, Passes, Parallelism: Integer;
                                                                         const Expected: Boolean);
begin
  var Parameters: TArgon2Parameters;
  const Actual = TArgon2Parameters.TryCreate(MemoryKiB, Passes, Parallelism, Parameters);

  Assert.AreEqual(Expected, Actual);
  Assert.AreEqual(Expected, Parameters.IsValid);
end;

procedure TArgon2Tests.Derive_DefaultParameters_RaisesArgumentError;
begin
  const Password     = TTestSupport.Filled(PasswordByte, PasswordSize);
  const Salt         = TTestSupport.Filled(SaltByte, SaltSize);
  const NoParameters = Default(TArgon2Parameters);

  Assert.WillRaise(
    procedure
    begin
      TArgon2.Derive(TArgon2Variant.Argon2id, Password, Salt, NoParameters, OutputSize);
    end,
    ECrypto4DArgumentError);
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
  const Variant  = TArgon2Variant(UnknownVariant);
  const Password = TTestSupport.Filled(PasswordByte, PasswordSize);
  const Salt     = TTestSupport.Filled(SaltByte, SaltSize);

  Assert.WillRaise(
    procedure
    begin
      TArgon2.Derive(Variant, Password, Salt, SmallestParameters, OutputSize);
    end,
    ECrypto4DArgumentError);
end;

procedure TArgon2Tests.Derive_AnyPassword_FreesNoCopyOfThePassword;
begin
  const Password   = TEncoding.UTF8.GetBytes(ScannedPassword);
  const Salt       = TTestSupport.Filled(SaltByte, SaltSize);
  const Parameters = SmallestParameters;
  var Derived: TBytes;

  const Leaks = TFreedMemoryScanner.CountFreedBlocksHolding(Password,
    procedure
    begin
      Derived := TArgon2.Derive(TArgon2Variant.Argon2id, Password, Salt, Parameters, OutputSize);
    end);

  Assert.AreEqual(0, Leaks);
  Assert.AreEqual<NativeInt>(OutputSize, Length(Derived));
end;

procedure TArgon2Tests.Derive_OutputLongerThanOneDigest_FreesNoChainValue;
begin
  const Password   = TEncoding.UTF8.GetBytes(ScannedPassword);
  const Salt       = TTestSupport.Filled(SaltByte, SaltSize);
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
