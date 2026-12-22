unit Crypto4D.PasswordHash.Peppered.Tests;

interface

uses
  System.SysUtils,
  System.Classes,
  System.JSON,
  DUnitX.TestFramework,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordHash.Peppers,
  Crypto4D.PasswordHash.VerificationOutcome;

type
  /// <summary>
  ///   Password hashes with a pepper: the string, the choice of the pepper and moving from one pepper to the
  ///   next.
  /// </summary>
  [TestFixture]
  TPepperedPasswordHashTests = class
  private
    type
      THashReference       = reference to function(const Password: string): string;
      TVerifyReference     = reference to function(const Password, StoredHash: string): Boolean;
      TPepperedReference   = reference to function(const Password: string; const Peppers: TPasswordPeppers): string;
      THashPointer         = function(const Password: string): string;
      TVerifyPointer       = function(const Password, StoredHash: string): Boolean;
      THashArgon2idPointer = function(const Password: string; const Parameters: TArgon2Parameters): string;
      TTryVerifyPointer    = function(const Password, StoredHash: string; const Limits: TPasswordHashLimits; out Outcome: TPasswordVerificationOutcome): Boolean;

    const
      Password           = 'correct horse battery staple';
      OtherPassword      = 'correct horse battery stapler';
      PepperedFile       = 'python-crosscheck/argon2id_peppered_strings.json';
      PepperedTotal      = 27;
      ActiveKeyId        = '2026-12';
      FormerKeyId        = '2025-12';
      ActiveParameter    = ',keyid=MjAyNi0xMg';
      FormerParameter    = ',keyid=MjAyNS0xMg';
      UnknownParameter   = ',keyid=MjAyNC0xMg';
      ActiveByte         = $A1;
      FormerByte         = $B2;
      SecretSize         = 32;
      LongestString      = 115;
      SmallMemoryKiB     = 64;
      SmallPasses        = 2;
      SmallParallelism   = 1;
      LowestBcryptCost   = 4;
      FewIterations      = 1000;
      ThreadCount        = 8;
      RoundsPerThread    = 20;
      FieldSeparator     = '$';
      ParametersField    = 3;
      TestCaseSeparator  = ';';
      ParameterSeparator = ',';
      SmallPassword      = 'a';
      SaltAndHash        = 'YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo';
      SmallHash          = '$argon2id$v=19$m=8,t=1,p=1$' + SaltAndHash;
      RecommendedCost    = 'm=19456;t=2;p=1';

    var
      FPeppers: TPasswordPeppers;

    function SmallParameters: TArgon2Parameters;
    function CreatePeppers(const KeyId: string; const SecretByte: Byte): TPasswordPeppers;
    function WithCommas(const Text: string): string;
    function BuildStoredHash(const Parameters: string): string;
    function InsertParameter(const StoredHash, Parameter: string): string;
    function CreateVerifyingThread(const StoredHash: string; const Failures: TArray<Integer>; const Index: Integer): TThread;
    function VerifiesOnlyWithSecret(const RightPassword, StoredHash: string; const Secret: TBytes): Boolean;
    procedure CheckOutcome(const Expected: TPasswordVerificationOutcome; const TriedPassword, StoredHash: string; const Peppers: TPasswordPeppers; const Description: string);
    procedure CheckOutcomeWithoutPeppers(const Expected: TPasswordVerificationOutcome; const TriedPassword, StoredHash: string);
    procedure CheckOutcomeIsReported(const Expected, Actual: TPasswordVerificationOutcome; const IsMatch: Boolean; const Description: string);
    procedure CheckMovesToPepper(const StoredHash: string);

  public
    [Setup]
    procedure Setup;

    [TearDown]
    procedure TearDown;

    [Test]
    procedure Hash_WithPeppers_NamesTheActivePepperAfterTheLanes;

    [Test]
    procedure Hash_KeyIdOfEightCharacters_IsAtMost115CharactersLong;

    [Test]
    procedure HashArgon2id_WithPeppers_VerifiesWithTheSamePeppersOnly;

    [Test]
    procedure Hash_WithoutPeppers_NamesNoPepper;

    [Test]
    procedure Verify_PepperedStringsOfPythonCryptography_AcceptsOnlyTheRightPasswordAndSecret;

    [Test]
    procedure TryVerify_HashWithoutKeyId_ChecksWithoutPepper;

    [Test]
    procedure TryVerify_PepperedHashWithoutPeppers_ReturnsUnknownPepper;

    [Test]
    procedure TryVerify_PepperNotInPeppers_ReturnsUnknownPepper;

    [Test]
    procedure TryVerify_FormerPepper_ReturnsMatchOrMismatch;

    [Test]
    procedure TryVerify_OtherSecretUnderTheSameKeyId_ReturnsMismatch;

    [Test]
    [TestCase('KnownPepper', 'm=2147483647;t=1;p=1;keyid=MjAyNi0xMg')]
    [TestCase('UnknownPepper', 'm=2147483647;t=1;p=1;keyid=MjAyNC0xMg')]
    procedure TryVerify_CostOf2TiBWithAnyKeyId_ReturnsOutsideLimits(const Parameters: string);

    [Test]
    [TestCase('EmptyKeyId', 'm=8;t=1;p=1;keyid=')]
    [TestCase('NoEqualsSign', 'm=8;t=1;p=1;keyid')]
    [TestCase('NineBytes', 'm=8;t=1;p=1;keyid=MTIzNDU2Nzg5')]
    [TestCase('OutsideAlphabet', 'm=8;t=1;p=1;keyid=MjAyNi0x*g')]
    [TestCase('Padding', 'm=8;t=1;p=1;keyid=MQ==')]
    [TestCase('ImpossibleLength', 'm=8;t=1;p=1;keyid=MjAyN')]
    [TestCase('LeftoverBits', 'm=8;t=1;p=1;keyid=MjAyNi0xMh')]
    [TestCase('Space', 'm=8;t=1;p=1;keyid=YSBi')]
    [TestCase('ZeroByte', 'm=8;t=1;p=1;keyid=AA')]
    [TestCase('ByteAboveAscii', 'm=8;t=1;p=1;keyid=sQ')]
    [TestCase('UpperCaseName', 'm=8;t=1;p=1;KEYID=MjAyNi0xMg')]
    [TestCase('KeyIdFirst', 'keyid=MjAyNi0xMg;m=8;t=1;p=1')]
    [TestCase('KeyIdBeforeLanes', 'm=8;t=1;keyid=MjAyNi0xMg;p=1')]
    [TestCase('KeyIdTwice', 'm=8;t=1;p=1;keyid=MjAyNi0xMg;keyid=MjAyNi0xMg')]
    [TestCase('KeyIdInsteadOfLanes', 'm=8;t=1;keyid=MjAyNi0xMg')]
    [TestCase('Data', 'm=8;t=1;p=1;data=MjAyNi0xMg')]
    [TestCase('KeyIdAndData', 'm=8;t=1;p=1;keyid=MjAyNi0xMg;data=MjAyNi0xMg')]
    [TestCase('EmptyParameter', 'm=8;t=1;p=1;')]
    procedure TryVerify_MalformedKeyId_ReturnsUnsupported(const Parameters: string);

    [Test]
    procedure TryVerify_KeyIdRemovedAddedOrChanged_NeverMatches;

    [Test]
    [TestCase('Argon2i', 'argon2i')]
    [TestCase('Argon2d', 'argon2d')]
    procedure TryVerify_KeyIdMovedToOtherVariant_ReturnsMismatch(const Variant: string);

    [Test]
    procedure Verify_AnyPepperedHash_AgreesWithTryVerify;

    [Test]
    procedure Verify_BcryptPbkdf2AndArgon2WithoutPepper_MatchAndNeedRehash;

    [Test]
    procedure Rotation_TwoServersInSteps_ReadEachOthersHashes;

    [Test]
    procedure NeedsRehash_ActivePepperAndSameCost_ReturnsFalse;

    [Test]
    [TestCase('NoPepper', RecommendedCost)]
    [TestCase('FormerPepper', RecommendedCost + ';keyid=MjAyNS0xMg')]
    [TestCase('UnknownPepper', RecommendedCost + ';keyid=MjAyNC0xMg')]
    [TestCase('ActiveWithLessMemory', 'm=19455;t=2;p=1;keyid=MjAyNi0xMg')]
    [TestCase('ActiveWithFewerPasses', 'm=19456;t=1;p=1;keyid=MjAyNi0xMg')]
    [TestCase('FormerWithLessMemory', 'm=19455;t=2;p=1;keyid=MjAyNS0xMg')]
    [TestCase('MalformedKeyId', RecommendedCost + ';keyid=')]
    procedure NeedsRehash_OtherPepperOrLowerCost_ReturnsTrue(const Parameters: string);

    [Test]
    procedure NeedsRehash_OwnParameters_ComparesCostAndPepper;

    [Test]
    procedure NeedsRehash_WithoutPeppers_JudgesTheCostOnly;

    [Test]
    [TestCase('Active', ActiveKeyId)]
    [TestCase('OneCharacter', '1')]
    [TestCase('Punctuation', '$=/+~!')]
    procedure TryGetPepperKeyId_PepperedHash_ReturnsTheKeyId(const KeyId: string);

    [Test]
    [TestCase('NoPepper', SmallHash)]
    [TestCase('Bcrypt', '$2b$12$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW')]
    [TestCase('Garbage', 'not a hash')]
    [TestCase('Empty', '')]
    [TestCase('PepperedWithoutHash', '$argon2id$v=19$m=8;t=1;p=1;keyid=MjAyNi0xMg$')]
    [TestCase('PepperedWithShortSalt', '$argon2id$v=19$m=8;t=1;p=1;keyid=MjAyNi0xMg$YSaCcwc$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    procedure TryGetPepperKeyId_NoPepperOrNoHash_ReturnsFalse(const StoredHash: string);

    [Test]
    procedure AnyOverload_PeppersNil_RaisesArgumentError;

    [Test]
    procedure HashAndVerify_WithPeppers_FreesNoCopyOfTheSecret;

    [Test]
    procedure Verify_FromSeveralThreads_AlwaysMatches;

    [Test]
    procedure MethodReference_ToOverloadWithoutPeppers_StillBinds;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.PasswordHash,
  Crypto4D.TestSupport,
  Crypto4D.FreedMemoryScanner;

procedure TPepperedPasswordHashTests.Setup;
begin
  const FormerSecret = TTestSupport.Filled(FormerByte, SecretSize);

  FPeppers := CreatePeppers(ActiveKeyId, ActiveByte);
  FPeppers.AddForVerification(FormerKeyId, FormerSecret);
end;

procedure TPepperedPasswordHashTests.TearDown;
begin
  FreeAndNil(FPeppers);
end;

function TPepperedPasswordHashTests.SmallParameters: TArgon2Parameters;
begin
  Result := TArgon2Parameters.Create(SmallMemoryKiB, SmallPasses, SmallParallelism);
end;

function TPepperedPasswordHashTests.CreatePeppers(const KeyId: string; const SecretByte: Byte): TPasswordPeppers;
begin
  const Secret = TTestSupport.Filled(SecretByte, SecretSize);
  Result := TPasswordPeppers.Create(KeyId, Secret);
end;

function TPepperedPasswordHashTests.WithCommas(const Text: string): string;
begin
  Result := Text.Replace(TestCaseSeparator, ParameterSeparator);
end;

function TPepperedPasswordHashTests.BuildStoredHash(const Parameters: string): string;
begin
  Result := Format('$argon2id$v=19$%s$%s', [WithCommas(Parameters), SaltAndHash]);
end;

function TPepperedPasswordHashTests.InsertParameter(const StoredHash, Parameter: string): string;
begin
  const Fields = StoredHash.Split([FieldSeparator]);
  Fields[ParametersField] := Fields[ParametersField] + Parameter;
  Result := string.Join(FieldSeparator, Fields);
end;

procedure TPepperedPasswordHashTests.CheckOutcome(const Expected: TPasswordVerificationOutcome; const TriedPassword, StoredHash: string; const Peppers: TPasswordPeppers; const Description: string);
begin
  const Limits = TPasswordHashLimits.ForStoredHashes;

  var Outcome: TPasswordVerificationOutcome;
  const IsMatch = TPasswordHash.TryVerify(TriedPassword, StoredHash, Limits, Peppers, Outcome);

  CheckOutcomeIsReported(Expected, Outcome, IsMatch, Description);
end;

procedure TPepperedPasswordHashTests.CheckOutcomeWithoutPeppers(const Expected: TPasswordVerificationOutcome; const TriedPassword, StoredHash: string);
begin
  const Limits = TPasswordHashLimits.ForStoredHashes;

  var Outcome: TPasswordVerificationOutcome;
  const IsMatch = TPasswordHash.TryVerify(TriedPassword, StoredHash, Limits, Outcome);

  CheckOutcomeIsReported(Expected, Outcome, IsMatch, 'without peppers');
end;

procedure TPepperedPasswordHashTests.CheckOutcomeIsReported(const Expected, Actual: TPasswordVerificationOutcome; const IsMatch: Boolean; const Description: string);
begin
  const ExpectsMatch = (Expected = TPasswordVerificationOutcome.Match);

  Assert.AreEqual<TPasswordVerificationOutcome>(Expected, Actual, Description);
  Assert.AreEqual(ExpectsMatch, IsMatch, Description);
end;

procedure TPepperedPasswordHashTests.Hash_WithPeppers_NamesTheActivePepperAfterTheLanes;
begin
  const StoredHash = TPasswordHash.Hash(Password, FPeppers);

  Assert.StartsWith('$argon2id$v=19$m=19456,t=2,p=1,keyid=MjAyNi0xMg$', StoredHash);
  CheckOutcome(TPasswordVerificationOutcome.Match, Password, StoredHash, FPeppers, 'right password');
  CheckOutcome(TPasswordVerificationOutcome.Mismatch, OtherPassword, StoredHash, FPeppers, 'wrong password');
end;

procedure TPepperedPasswordHashTests.Hash_KeyIdOfEightCharacters_IsAtMost115CharactersLong;
begin
  const Peppers = CreatePeppers('12345678', ActiveByte);
  try
    const StoredHash = TPasswordHash.Hash(Password, Peppers);

    Assert.AreEqual<NativeInt>(LongestString, Length(StoredHash));
  finally
    Peppers.Free;
  end;
end;

procedure TPepperedPasswordHashTests.HashArgon2id_WithPeppers_VerifiesWithTheSamePeppersOnly;
begin
  const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters, FPeppers);

  Assert.StartsWith('$argon2id$v=19$m=64,t=2,p=1,keyid=MjAyNi0xMg$', StoredHash);
  Assert.IsTrue(TPasswordHash.Verify(Password, StoredHash, FPeppers), 'right password');
  Assert.IsFalse(TPasswordHash.Verify(OtherPassword, StoredHash, FPeppers), 'wrong password');
  Assert.IsFalse(TPasswordHash.Verify(Password, StoredHash), 'without peppers');
end;

procedure TPepperedPasswordHashTests.Hash_WithoutPeppers_NamesNoPepper;
begin
  const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters);

  Assert.StartsWith('$argon2id$v=19$m=64,t=2,p=1$', StoredHash);
end;

procedure TPepperedPasswordHashTests.Verify_PepperedStringsOfPythonCryptography_AcceptsOnlyTheRightPasswordAndSecret;
begin
  const Cases = TTestSupport.LoadJsonArray(PepperedFile);
  try
    var Tally := Default(TVerificationTally);
    for var Index := 0 to Cases.Count - 1 do
    begin
      const Test          = TTestSupport.ObjectAt(Cases, Index);
      const StoredHash    = Test.GetValue<string>('hash');
      const RightPassword = Test.GetValue<string>('password');
      const Secret        = TTestSupport.BytesOf(Test, 'secret');
      const Verified      = VerifiesOnlyWithSecret(RightPassword, StoredHash, Secret);

      Tally.Add(StoredHash, True, Verified);
    end;

    const Summary = Tally.Summary(PepperedFile);
    TTestSupport.Log(Summary);
    Assert.AreEqual(PepperedTotal, Tally.Total, Summary);
    Assert.AreEqual('', Tally.MismatchList);
  finally
    Cases.Free;
  end;
end;

function TPepperedPasswordHashTests.VerifiesOnlyWithSecret(const RightPassword, StoredHash: string; const Secret: TBytes): Boolean;
begin
  const WrongPassword = 'x' + RightPassword;
  const ActiveHash    = InsertParameter(StoredHash, ActiveParameter);
  const FormerHash    = InsertParameter(StoredHash, FormerParameter);
  const OtherSecret   = TTestSupport.FlipBit(Secret, 0);

  const Peppers = TPasswordPeppers.Create(ActiveKeyId, Secret);
  try
    Peppers.AddForVerification(FormerKeyId, OtherSecret);

    Result := TPasswordHash.Verify(RightPassword, ActiveHash, Peppers) and
              (not TPasswordHash.Verify(WrongPassword, ActiveHash, Peppers)) and
              (not TPasswordHash.Verify(RightPassword, FormerHash, Peppers)) and
              (not TPasswordHash.Verify(RightPassword, StoredHash, Peppers));
  finally
    Peppers.Free;
  end;
end;

procedure TPepperedPasswordHashTests.TryVerify_HashWithoutKeyId_ChecksWithoutPepper;
begin
  CheckOutcome(TPasswordVerificationOutcome.Match, SmallPassword, SmallHash, FPeppers, 'right password');
  CheckOutcome(TPasswordVerificationOutcome.Mismatch, OtherPassword, SmallHash, FPeppers, 'wrong password');
end;

procedure TPepperedPasswordHashTests.TryVerify_PepperedHashWithoutPeppers_ReturnsUnknownPepper;
begin
  const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters, FPeppers);

  CheckOutcomeWithoutPeppers(TPasswordVerificationOutcome.UnknownPepper, Password, StoredHash);
end;

procedure TPepperedPasswordHashTests.TryVerify_PepperNotInPeppers_ReturnsUnknownPepper;
begin
  const StoredHash = InsertParameter(SmallHash, UnknownParameter);

  CheckOutcome(TPasswordVerificationOutcome.UnknownPepper, SmallPassword, StoredHash, FPeppers, 'other key id');
end;

procedure TPepperedPasswordHashTests.TryVerify_FormerPepper_ReturnsMatchOrMismatch;
begin
  const Former = CreatePeppers(FormerKeyId, FormerByte);
  try
    const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters, Former);

    CheckOutcome(TPasswordVerificationOutcome.Match, Password, StoredHash, FPeppers, 'right password');
    CheckOutcome(TPasswordVerificationOutcome.Mismatch, OtherPassword, StoredHash, FPeppers, 'wrong password');
  finally
    Former.Free;
  end;
end;

procedure TPepperedPasswordHashTests.TryVerify_OtherSecretUnderTheSameKeyId_ReturnsMismatch;
begin
  const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters, FPeppers);

  const Misconfigured = CreatePeppers(ActiveKeyId, FormerByte);
  try
    CheckOutcome(TPasswordVerificationOutcome.Mismatch, Password, StoredHash, Misconfigured, 'other secret');
  finally
    Misconfigured.Free;
  end;
end;

procedure TPepperedPasswordHashTests.TryVerify_CostOf2TiBWithAnyKeyId_ReturnsOutsideLimits(const Parameters: string);
begin
  const StoredHash = BuildStoredHash(Parameters);

  CheckOutcome(TPasswordVerificationOutcome.OutsideLimits, Password, StoredHash, FPeppers, 'with peppers');
  CheckOutcomeWithoutPeppers(TPasswordVerificationOutcome.OutsideLimits, Password, StoredHash);
end;

procedure TPepperedPasswordHashTests.TryVerify_MalformedKeyId_ReturnsUnsupported(const Parameters: string);
begin
  const StoredHash = BuildStoredHash(Parameters);

  var KeyId: string;
  const NamesPepper = TPasswordHash.TryGetPepperKeyId(StoredHash, KeyId);

  CheckOutcome(TPasswordVerificationOutcome.Unsupported, SmallPassword, StoredHash, FPeppers, 'with peppers');
  CheckOutcomeWithoutPeppers(TPasswordVerificationOutcome.Unsupported, SmallPassword, StoredHash);
  Assert.IsFalse(NamesPepper);
  Assert.AreEqual('', KeyId);
end;

procedure TPepperedPasswordHashTests.TryVerify_KeyIdRemovedAddedOrChanged_NeverMatches;
begin
  const Peppered = TPasswordHash.HashArgon2id(Password, SmallParameters, FPeppers);
  const Plain    = TPasswordHash.HashArgon2id(Password, SmallParameters);

  const Removed          = Peppered.Replace(ActiveParameter, '');
  const Added            = InsertParameter(Plain, ActiveParameter);
  const ChangedToFormer  = Peppered.Replace(ActiveParameter, FormerParameter);
  const ChangedToUnknown = Peppered.Replace(ActiveParameter, UnknownParameter);

  CheckOutcome(TPasswordVerificationOutcome.Mismatch, Password, Removed, FPeppers, 'removed');
  CheckOutcome(TPasswordVerificationOutcome.Mismatch, Password, Added, FPeppers, 'added');
  CheckOutcome(TPasswordVerificationOutcome.Mismatch, Password, ChangedToFormer, FPeppers, 'changed to former');
  CheckOutcome(TPasswordVerificationOutcome.UnknownPepper, Password, ChangedToUnknown, FPeppers, 'changed to unknown');
end;

procedure TPepperedPasswordHashTests.TryVerify_KeyIdMovedToOtherVariant_ReturnsMismatch(const Variant: string);
begin
  const Peppered   = TPasswordHash.HashArgon2id(Password, SmallParameters, FPeppers);
  const StoredHash = Peppered.Replace('argon2id', Variant);

  CheckOutcome(TPasswordVerificationOutcome.Mismatch, Password, StoredHash, FPeppers, Variant);
  Assert.IsTrue(TPasswordHash.NeedsRehash(StoredHash, SmallParameters, FPeppers));
end;

procedure TPepperedPasswordHashTests.Verify_AnyPepperedHash_AgreesWithTryVerify;
begin
  const Limits   = TPasswordHashLimits.ForStoredHashes;
  const Peppered = TPasswordHash.HashArgon2id(Password, SmallParameters, FPeppers);
  const Hashes: TArray<string> = [Peppered,
                                  Peppered.Replace(ActiveParameter, UnknownParameter),
                                  Peppered.Replace(ActiveParameter, ',keyid='),
                                  Peppered.Replace('m=64', 'm=2147483647'),
                                  SmallHash];
  for var StoredHash in Hashes do
  begin
    var Outcome: TPasswordVerificationOutcome;
    const Expected = TPasswordHash.TryVerify(Password, StoredHash, Limits, FPeppers, Outcome);
    const Actual   = TPasswordHash.Verify(Password, StoredHash, FPeppers);

    Assert.AreEqual(Expected, Actual, StoredHash);
  end;
end;

procedure TPepperedPasswordHashTests.Verify_BcryptPbkdf2AndArgon2WithoutPepper_MatchAndNeedRehash;
begin
  const BcryptHash = TPasswordHash.HashBcrypt(Password, LowestBcryptCost);
  const Pbkdf2Hash = TPasswordHash.HashPbkdf2Sha256(Password, FewIterations);
  const Argon2Hash = TPasswordHash.Hash(Password);

  CheckMovesToPepper(BcryptHash);
  CheckMovesToPepper(Pbkdf2Hash);
  CheckMovesToPepper(Argon2Hash);
end;

procedure TPepperedPasswordHashTests.CheckMovesToPepper(const StoredHash: string);
begin
  CheckOutcome(TPasswordVerificationOutcome.Match, Password, StoredHash, FPeppers, StoredHash);
  CheckOutcome(TPasswordVerificationOutcome.Mismatch, OtherPassword, StoredHash, FPeppers, StoredHash);
  Assert.IsTrue(TPasswordHash.NeedsRehash(StoredHash, FPeppers), StoredHash);
end;

procedure TPepperedPasswordHashTests.Rotation_TwoServersInSteps_ReadEachOthersHashes;
begin
  const ActiveSecret = TTestSupport.Filled(ActiveByte, SecretSize);

  const Before = CreatePeppers(FormerKeyId, FormerByte);
  try
    const HashBefore = TPasswordHash.HashArgon2id(Password, SmallParameters, Before);

    const Prepared = CreatePeppers(FormerKeyId, FormerByte);
    try
      Prepared.AddForVerification(ActiveKeyId, ActiveSecret);
      const HashPrepared = TPasswordHash.HashArgon2id(Password, SmallParameters, Prepared);
      const HashAfter    = TPasswordHash.HashArgon2id(Password, SmallParameters, FPeppers);

      CheckOutcome(TPasswordVerificationOutcome.Match, Password, HashPrepared, Before, 'prepared hash, server before');
      CheckOutcome(TPasswordVerificationOutcome.Match, Password, HashBefore, Prepared, 'old hash, prepared server');
      CheckOutcome(TPasswordVerificationOutcome.Match, Password, HashAfter, Prepared, 'new hash, prepared server');
      CheckOutcome(TPasswordVerificationOutcome.Match, Password, HashPrepared, FPeppers, 'prepared hash, new server');
      CheckOutcome(TPasswordVerificationOutcome.UnknownPepper, Password, HashAfter, Before, 'new hash, server that skipped a step');

      Assert.IsFalse(TPasswordHash.NeedsRehash(HashPrepared, SmallParameters, Prepared), 'the former pepper is still active');
      Assert.IsTrue(TPasswordHash.NeedsRehash(HashPrepared, SmallParameters, FPeppers), 'the former pepper is no longer active');
      Assert.IsFalse(TPasswordHash.NeedsRehash(HashAfter, SmallParameters, FPeppers), 'the new pepper is active');
    finally
      Prepared.Free;
    end;
  finally
    Before.Free;
  end;
end;

procedure TPepperedPasswordHashTests.NeedsRehash_ActivePepperAndSameCost_ReturnsFalse;
begin
  const StoredHash = TPasswordHash.Hash(Password, FPeppers);

  Assert.IsFalse(TPasswordHash.NeedsRehash(StoredHash, FPeppers));
end;

procedure TPepperedPasswordHashTests.NeedsRehash_OtherPepperOrLowerCost_ReturnsTrue(const Parameters: string);
begin
  const StoredHash = BuildStoredHash(Parameters);

  Assert.IsTrue(TPasswordHash.NeedsRehash(StoredHash, FPeppers));
end;

procedure TPepperedPasswordHashTests.NeedsRehash_OwnParameters_ComparesCostAndPepper;
begin
  const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters, FPeppers);
  const MoreMemory = TArgon2Parameters.Create(SmallMemoryKiB * 2, SmallPasses, SmallParallelism);

  Assert.IsFalse(TPasswordHash.NeedsRehash(StoredHash, SmallParameters, FPeppers), 'same parameters');
  Assert.IsTrue(TPasswordHash.NeedsRehash(StoredHash, MoreMemory, FPeppers), 'more memory wanted');
end;

procedure TPepperedPasswordHashTests.NeedsRehash_WithoutPeppers_JudgesTheCostOnly;
begin
  const StoredHash = TPasswordHash.Hash(Password, FPeppers);
  const Weaker     = TPasswordHash.HashArgon2id(Password, SmallParameters, FPeppers);

  Assert.IsFalse(TPasswordHash.NeedsRehash(StoredHash), 'recommended cost');
  Assert.IsTrue(TPasswordHash.NeedsRehash(Weaker), 'lower cost');
end;

procedure TPepperedPasswordHashTests.TryGetPepperKeyId_PepperedHash_ReturnsTheKeyId(const KeyId: string);
begin
  const Peppers = CreatePeppers(KeyId, ActiveByte);
  try
    const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters, Peppers);

    var Actual: string;
    const NamesPepper = TPasswordHash.TryGetPepperKeyId(StoredHash, Actual);

    Assert.IsTrue(NamesPepper);
    Assert.AreEqual(KeyId, Actual);
  finally
    Peppers.Free;
  end;
end;

procedure TPepperedPasswordHashTests.TryGetPepperKeyId_NoPepperOrNoHash_ReturnsFalse(const StoredHash: string);
begin
  var KeyId: string;
  const NamesPepper = TPasswordHash.TryGetPepperKeyId(WithCommas(StoredHash), KeyId);

  Assert.IsFalse(NamesPepper);
  Assert.AreEqual('', KeyId);
end;

procedure TPepperedPasswordHashTests.AnyOverload_PeppersNil_RaisesArgumentError;
begin
  const NoPeppers: TPasswordPeppers = nil;
  const Calls: TArray<TProc> = [
    procedure
    begin
      TPasswordHash.Hash(Password, NoPeppers);
    end,
    procedure
    begin
      TPasswordHash.HashArgon2id(Password, SmallParameters, NoPeppers);
    end,
    procedure
    begin
      TPasswordHash.Verify(SmallPassword, SmallHash, NoPeppers);
    end,
    procedure
    begin
      CheckOutcome(TPasswordVerificationOutcome.Match, SmallPassword, SmallHash, NoPeppers, 'nil');
    end,
    procedure
    begin
      TPasswordHash.NeedsRehash('not a hash', NoPeppers);
    end,
    procedure
    begin
      TPasswordHash.NeedsRehash(SmallHash, SmallParameters, NoPeppers);
    end];

  for var Index := 0 to High(Calls) do
  begin
    const Call = Calls[Index];
    Assert.WillRaise(
      procedure
      begin
        Call();
      end,
      ECrypto4DArgumentError,
      Format('call %d', [Index]));
  end;
end;

procedure TPepperedPasswordHashTests.HashAndVerify_WithPeppers_FreesNoCopyOfTheSecret;
begin
  const Secret     = TPasswordPeppers.GenerateSecret;
  const NextSecret = TPasswordPeppers.GenerateSecret;
  var StoredHash: string;
  var IsMatch := False;

  const Leaks = TFreedMemoryScanner.CountFreedBlocksHolding(Secret,
    procedure
    begin
      const Peppers = TPasswordPeppers.Create(ActiveKeyId, Secret);
      try
        Peppers.AddForVerification(FormerKeyId, NextSecret);
        StoredHash := TPasswordHash.HashArgon2id(Password, SmallParameters, Peppers);
        IsMatch    := TPasswordHash.Verify(Password, StoredHash, Peppers);
      finally
        Peppers.Free;
      end;
    end);

  Assert.AreEqual(0, Leaks);
  Assert.IsTrue(IsMatch);
end;

procedure TPepperedPasswordHashTests.Verify_FromSeveralThreads_AlwaysMatches;
begin
  const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters, FPeppers);
  var Failures: TArray<Integer>;
  SetLength(Failures, ThreadCount);

  var Threads: TArray<TThread> := nil;
  for var Index := 0 to ThreadCount - 1 do
  begin
    const Thread = CreateVerifyingThread(StoredHash, Failures, Index);
    Threads := Threads + [Thread];
  end;

  for var Thread in Threads do
  begin
    Thread.Start;
  end;
  for var Thread in Threads do
  begin
    Thread.WaitFor;
    Thread.Free;
  end;

  for var FailureCount in Failures do
  begin
    Assert.AreEqual(0, FailureCount);
  end;
end;

function TPepperedPasswordHashTests.CreateVerifyingThread(const StoredHash: string; const Failures: TArray<Integer>; const Index: Integer): TThread;
begin
  Failures[Index] := RoundsPerThread;
  Result := TThread.CreateAnonymousThread(
    procedure
    begin
      for var Round := 1 to RoundsPerThread do
      begin
        if TPasswordHash.Verify(Password, StoredHash, FPeppers) then
          Dec(Failures[Index]);
      end;
    end);
  Result.FreeOnTerminate := False;
end;

procedure TPepperedPasswordHashTests.MethodReference_ToOverloadWithoutPeppers_StillBinds;
begin
  const HashReference: THashReference             = TPasswordHash.Hash;
  const VerifyReference: TVerifyReference         = TPasswordHash.Verify;
  const PepperedReference: TPepperedReference     = TPasswordHash.Hash;
  const HashPointer: THashPointer                 = TPasswordHash.Hash;
  const VerifyPointer: TVerifyPointer             = TPasswordHash.Verify;
  const HashArgon2idPointer: THashArgon2idPointer = TPasswordHash.HashArgon2id;
  const TryVerifyPointer: TTryVerifyPointer       = TPasswordHash.TryVerify;
  const Limits                                    = TPasswordHashLimits.ForStoredHashes;

  const PlainHash    = HashReference(Password);
  const PointerHash  = HashPointer(Password);
  const SmallerHash  = HashArgon2idPointer(Password, SmallParameters);
  const PepperedHash = PepperedReference(Password, FPeppers);
  var Outcome: TPasswordVerificationOutcome;

  Assert.IsTrue(VerifyReference(Password, PlainHash), 'reference');
  Assert.IsTrue(VerifyPointer(Password, PointerHash), 'pointer');
  Assert.IsTrue(TryVerifyPointer(Password, SmallerHash, Limits, Outcome), 'TryVerify');
  Assert.IsTrue(TPasswordHash.Verify(Password, PepperedHash, FPeppers), 'peppered');
end;

end.
