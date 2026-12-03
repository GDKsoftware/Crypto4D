unit Crypto4D.PasswordHash.Tests;

interface

uses
  System.SysUtils,
  System.JSON,
  DUnitX.TestFramework,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordHash.Verification;

type
  [TestFixture]
  TPasswordHashTests = class
  private
    const
      Password              = 'correct horse battery staple';
      OtherPassword         = 'correct horse battery stapler';
      Argon2StringsFile     = 'python-crosscheck/argon2id_strings.json';
      Argon2StringsTotal    = 27;
      BcryptStringsFile     = 'python-crosscheck/bcrypt.json';
      BcryptStringsTotal    = 48;
      CryptBlowfishFile     = 'crypt-blowfish/bcrypt.json';
      CryptBlowfishAscii    = 5;
      LowestBcryptCost      = 4;
      BcryptStringLength    = 60;
      FewIterations         = 1000;
      SmallArgon2Hash       = '$argon2id$v=19$m=8,t=1,p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo';
      SmallArgon2Password   = 'a';
      LongBcryptHash        = '$2a$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui';
      First72Characters     = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
      Argon2CostPrefix      = 'Argon2';
      Argon2MemoryCost      = 'Argon2Memory';
      Argon2PassesCost      = 'Argon2Passes';
      Argon2ParallelismCost = 'Argon2Parallelism';
      BcryptCost            = 'BcryptCost';

    function SmallParameters: TArgon2Parameters;
    function StoredHashFor(const Cost: string): string;
    function LimitsAround(const Cost: string; const Offset: Integer): TPasswordHashLimits;
    function IsAscii(const Bytes: TBytes): Boolean;
    procedure CheckStrings(const FileName: string; const ExpectedTotal: Integer);

  public
    [Test]
    procedure Hash_ThenVerify_AcceptsThePasswordAndRejectsAnother;

    [Test]
    procedure Hash_AnyPassword_IsArgon2idWithTheRecommendedParameters;

    [Test]
    procedure Hash_SamePasswordTwice_GivesDifferentStrings;

    [Test]
    procedure HashArgon2id_OwnParameters_AreInTheStringAndVerify;

    [Test]
    procedure HashArgon2id_ParametersOutsideLimits_RaisesArgumentError;

    [Test]
    procedure HashBcrypt_ThenVerify_AcceptsThePasswordAndRejectsAnother;

    [Test]
    procedure HashBcrypt_AnyPassword_Is60CharactersWithPrefixAndCost;

    [Test]
    procedure HashBcrypt_PasswordOf73Bytes_RaisesArgumentError;

    [Test]
    procedure HashBcrypt_PasswordOf72Bytes_Verifies;

    [Test]
    procedure HashBcrypt_PasswordWithZeroCharacter_RaisesArgumentError;

    [Test]
    [TestCase('OneTooLow', '3')]
    [TestCase('OneTooHigh', '32')]
    procedure HashBcrypt_CostOutsideLimits_RaisesArgumentError(const Cost: Integer);

    [Test]
    procedure HashPbkdf2Sha256_ThenVerify_AcceptsThePasswordAndRejectsAnother;

    [Test]
    procedure HashPbkdf2Sha256_AnyPassword_StatesIterationsAndLength;

    [Test]
    procedure HashPbkdf2Sha256_NoIterations_RaisesArgumentError;

    [Test]
    procedure Verify_Argon2idStringsOfPythonCryptography_AcceptsAll;

    [Test]
    procedure Verify_BcryptStringsOfPythonBcrypt_AcceptsAll;

    [Test]
    procedure Verify_AsciiEntriesOfCryptBlowfishTestTable_AcceptsAll;

    [Test]
    procedure Verify_BcryptPasswordLongerThan72Bytes_ComparesTheFirst72Bytes;

    [Test]
    procedure Verify_BcryptPasswordWithZeroCharacter_ReturnsFalse;

    [Test]
    [TestCase('Empty', '')]
    [TestCase('PlainText', 'correct horse battery staple')]
    [TestCase('OnlySeparator', '$')]
    [TestCase('UnknownAlgorithm', '$5$rounds=5000$saltsalt$hash')]
    [TestCase('NoLeadingSeparator', 'argon2id$v=19$m=8;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2WithoutHash', '$argon2id$v=19$m=8;t=1;p=1$YSaCcwco8fwHwp2By4cCBg')]
    [TestCase('Argon2Version16', '$argon2id$v=16$m=8;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2WithoutVersion', '$argon2id$m=8;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2UnknownVariant', '$argon2x$v=19$m=8;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2LeadingZero', '$argon2id$v=19$m=08;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2OtherOrder', '$argon2id$v=19$t=1;m=8;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2MissingLanes', '$argon2id$v=19$m=8;t=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2TooLittleMemory', '$argon2id$v=19$m=7;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2NoPasses', '$argon2id$v=19$m=8;t=0;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2NumberTooLarge', '$argon2id$v=19$m=8;t=99999999999;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2NegativeNumber', '$argon2id$v=19$m=8;t=-1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2ShortSalt', '$argon2id$v=19$m=8;t=1;p=1$YSaCcwc$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2SaltWithPadding', '$argon2id$v=19$m=8;t=1;p=1$YSaCcwco8fwHwp2By4cCBg==$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2ShortHash', '$argon2id$v=19$m=8;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0v')]
    [TestCase('Argon2EmptyHash', '$argon2id$v=19$m=8;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$')]
    [TestCase('Argon2ExtraField', '$argon2id$v=19$m=8;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo$')]
    [TestCase('BcryptVersion2x', '$2x$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW')]
    [TestCase('BcryptVersion2', '$2$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW')]
    [TestCase('BcryptCostTooLow', '$2a$03$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW')]
    [TestCase('BcryptCostTooHigh', '$2a$32$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW')]
    [TestCase('BcryptCostOfOneDigit', '$2a$5$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW')]
    [TestCase('BcryptCostNotANumber', '$2a$0x$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW')]
    [TestCase('BcryptOneCharacterShort', '$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOe')]
    [TestCase('BcryptOneCharacterLong', '$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeWW')]
    [TestCase('BcryptCharacterOutsideAlphabet', '$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyO+W')]
    [TestCase('Pbkdf2LengthMismatch', '$pbkdf2-sha256$i=1000;l=31$AAECAwQFBgcICQoLDA0ODw$AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8')]
    [TestCase('Pbkdf2WithoutLength', '$pbkdf2-sha256$i=1000$AAECAwQFBgcICQoLDA0ODw$AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8')]
    [TestCase('Pbkdf2NoIterations', '$pbkdf2-sha256$i=0;l=32$AAECAwQFBgcICQoLDA0ODw$AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8')]
    [TestCase('Pbkdf2ShortHash', '$pbkdf2-sha256$i=1000;l=8$AAECAwQFBgcICQoLDA0ODw$AAECAwQFBgc')]
    [TestCase('Pbkdf2OtherHashFunction', '$pbkdf2-sha512$i=1000;l=32$AAECAwQFBgcICQoLDA0ODw$AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8')]
    procedure Verify_MalformedOrUnsupportedHash_ReturnsFalse(const StoredHash: string);

    [Test]
    [TestCase('MorePasses', 't=1,t=2')]
    [TestCase('MoreMemory', 'm=8,m=16')]
    [TestCase('OtherVariant', 'argon2id,argon2i')]
    [TestCase('OtherSalt', 'YSaCcwco8fwHwp2By4cCBg,ZSaCcwco8fwHwp2By4cCBg')]
    [TestCase('OtherHash', 'QRSbvTtC,QRSbvTtD')]
    procedure Verify_Argon2StringWithOneChangedPart_ReturnsFalse(const OldPart, NewPart: string);

    [Test]
    procedure NeedsRehash_HashOfHash_ReturnsFalse;

    [Test]
    [TestCase('Bcrypt', '$2b$12$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW')]
    [TestCase('Pbkdf2', '$pbkdf2-sha256$i=600000;l=32$AAECAwQFBgcICQoLDA0ODw$AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8')]
    [TestCase('Argon2i', '$argon2i$v=19$m=19456;t=2;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('LessMemory', '$argon2id$v=19$m=19455;t=2;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('FewerPasses', '$argon2id$v=19$m=19456;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Garbage', 'not a hash')]
    [TestCase('Empty', '')]
    procedure NeedsRehash_WeakerOrOtherHash_ReturnsTrue(const StoredHash: string);

    [Test]
    [TestCase('Same', '$argon2id$v=19$m=19456;t=2;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Stronger', '$argon2id$v=19$m=65536;t=3;p=4$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    procedure NeedsRehash_Argon2idAtLeastAsStrong_ReturnsFalse(const StoredHash: string);

    [Test]
    procedure NeedsRehash_OwnParameters_ComparesWithThose;

    [Test]
    procedure TryVerify_RightPassword_ReturnsTrueWithMatch;

    [Test]
    procedure TryVerify_WrongPassword_ReturnsFalseWithMismatch;

    [Test]
    procedure TryVerify_MalformedHash_ReturnsFalseWithUnsupported;

    [Test]
    [TestCase('BcryptCost', '$2b$17$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW')]
    [TestCase('Argon2Memory', '$argon2id$v=19$m=1048577;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2MemoryLargest', '$argon2id$v=19$m=2147483647;t=1;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2Passes', '$argon2id$v=19$m=8;t=11;p=1$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Argon2Parallelism', '$argon2id$v=19$m=136;t=1;p=17$YSaCcwco8fwHwp2By4cCBg$QRSbvTtC17hlOJkrPP0vGRAx0jM3FR7QZYwGBUHgzUo')]
    [TestCase('Pbkdf2Iterations', '$pbkdf2-sha256$i=10000001;l=32$AAECAwQFBgcICQoLDA0ODw$AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8')]
    procedure TryVerify_CostAboveStandardLimits_ReturnsExceedsLimits(const StoredHash: string);

    [Test]
    [TestCase('Argon2Memory', 'Argon2Memory')]
    [TestCase('Argon2Passes', 'Argon2Passes')]
    [TestCase('Argon2Parallelism', 'Argon2Parallelism')]
    [TestCase('BcryptCost', 'BcryptCost')]
    [TestCase('Pbkdf2Iterations', 'Pbkdf2Iterations')]
    procedure TryVerify_CostExactlyAtOwnLimit_ReturnsMatch(const Cost: string);

    [Test]
    [TestCase('Argon2Memory', 'Argon2Memory')]
    [TestCase('Argon2Passes', 'Argon2Passes')]
    [TestCase('Argon2Parallelism', 'Argon2Parallelism')]
    [TestCase('BcryptCost', 'BcryptCost')]
    [TestCase('Pbkdf2Iterations', 'Pbkdf2Iterations')]
    procedure TryVerify_CostOneAboveOwnLimit_ReturnsExceedsLimits(const Cost: string);

    [Test]
    procedure Verify_CostAboveOwnLimit_ReturnsFalse;

    [Test]
    [TestCase('Argon2id', 'Argon2Memory')]
    [TestCase('Bcrypt', 'BcryptCost')]
    [TestCase('Pbkdf2', 'Pbkdf2Iterations')]
    procedure HashAndVerify_EachAlgorithm_FreesNoCopyOfThePassword(const Cost: string);
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.PasswordHash,
  Crypto4D.TestSupport,
  Crypto4D.FreedMemoryScanner;

function TPasswordHashTests.SmallParameters: TArgon2Parameters;
begin
  Result := TArgon2Parameters.Create(64, 2, 2);
end;

function TPasswordHashTests.IsAscii(const Bytes: TBytes): Boolean;
begin
  Result := True;
  for var Value in Bytes do
  begin
    if Value >= $80 then
      Exit(False);
  end;
end;

procedure TPasswordHashTests.CheckStrings(const FileName: string; const ExpectedTotal: Integer);
begin
  const Cases = TTestSupport.LoadJsonArray(FileName);
  try
    var Tally := Default(TVerificationTally);
    for var Index := 0 to Cases.Count - 1 do
    begin
      const Test          = TTestSupport.ObjectAt(Cases, Index);
      const StoredHash    = Test.GetValue<string>('hash');
      const RightPassword = Test.GetValue<string>('password');
      const WrongPassword = 'x' + RightPassword;
      const Verified      = TPasswordHash.Verify(RightPassword, StoredHash) and
                            not TPasswordHash.Verify(WrongPassword, StoredHash);

      Tally.Add(StoredHash, True, Verified);
    end;

    const Summary = Tally.Summary(FileName);
    TTestSupport.Log(Summary);
    Assert.AreEqual(ExpectedTotal, Tally.Total, Summary);
    Assert.AreEqual('', Tally.MismatchList);
  finally
    Cases.Free;
  end;
end;

procedure TPasswordHashTests.Hash_ThenVerify_AcceptsThePasswordAndRejectsAnother;
begin
  const StoredHash = TPasswordHash.Hash(Password);

  const AcceptsRight = TPasswordHash.Verify(Password, StoredHash);
  const AcceptsWrong = TPasswordHash.Verify(OtherPassword, StoredHash);

  Assert.IsTrue(AcceptsRight, 'right password');
  Assert.IsFalse(AcceptsWrong, 'wrong password');
end;

procedure TPasswordHashTests.Hash_AnyPassword_IsArgon2idWithTheRecommendedParameters;
begin
  const StoredHash = TPasswordHash.Hash(Password);

  Assert.StartsWith('$argon2id$v=19$m=19456,t=2,p=1$', StoredHash);
  Assert.AreEqual<NativeInt>(97, Length(StoredHash));
end;

procedure TPasswordHashTests.Hash_SamePasswordTwice_GivesDifferentStrings;
begin
  const First  = TPasswordHash.HashArgon2id(Password, SmallParameters);
  const Second = TPasswordHash.HashArgon2id(Password, SmallParameters);

  Assert.AreNotEqual(First, Second);
end;

procedure TPasswordHashTests.HashArgon2id_OwnParameters_AreInTheStringAndVerify;
begin
  const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters);

  const AcceptsRight = TPasswordHash.Verify(Password, StoredHash);
  const AcceptsWrong = TPasswordHash.Verify(OtherPassword, StoredHash);

  Assert.StartsWith('$argon2id$v=19$m=64,t=2,p=2$', StoredHash);
  Assert.IsTrue(AcceptsRight, 'right password');
  Assert.IsFalse(AcceptsWrong, 'wrong password');
end;

procedure TPasswordHashTests.HashArgon2id_ParametersOutsideLimits_RaisesArgumentError;
begin
  const TooLittleMemory = TArgon2Parameters.Create(7, 1, 1);

  Assert.WillRaise(
    procedure
    begin
      TPasswordHash.HashArgon2id(Password, TooLittleMemory);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordHashTests.HashBcrypt_ThenVerify_AcceptsThePasswordAndRejectsAnother;
begin
  const StoredHash = TPasswordHash.HashBcrypt(Password, LowestBcryptCost);

  const AcceptsRight = TPasswordHash.Verify(Password, StoredHash);
  const AcceptsWrong = TPasswordHash.Verify(OtherPassword, StoredHash);

  Assert.IsTrue(AcceptsRight, 'right password');
  Assert.IsFalse(AcceptsWrong, 'wrong password');
end;

procedure TPasswordHashTests.HashBcrypt_AnyPassword_Is60CharactersWithPrefixAndCost;
begin
  const StoredHash = TPasswordHash.HashBcrypt(Password, LowestBcryptCost);

  Assert.StartsWith('$2b$04$', StoredHash);
  Assert.AreEqual<NativeInt>(BcryptStringLength, Length(StoredHash));
end;

procedure TPasswordHashTests.HashBcrypt_PasswordOf73Bytes_RaisesArgumentError;
begin
  const TooLong = StringOfChar('a', 73);

  Assert.WillRaise(
    procedure
    begin
      TPasswordHash.HashBcrypt(TooLong, LowestBcryptCost);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordHashTests.HashBcrypt_PasswordOf72Bytes_Verifies;
begin
  const Longest    = StringOfChar('a', 72);
  const OneShorter = StringOfChar('a', 71);
  const StoredHash = TPasswordHash.HashBcrypt(Longest, LowestBcryptCost);

  const AcceptsRight   = TPasswordHash.Verify(Longest, StoredHash);
  const AcceptsShorter = TPasswordHash.Verify(OneShorter, StoredHash);

  Assert.IsTrue(AcceptsRight, '72 bytes');
  Assert.IsFalse(AcceptsShorter, '71 bytes');
end;

procedure TPasswordHashTests.HashBcrypt_PasswordWithZeroCharacter_RaisesArgumentError;
begin
  const WithZero = 'pass'#0'word';

  Assert.WillRaise(
    procedure
    begin
      TPasswordHash.HashBcrypt(WithZero, LowestBcryptCost);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordHashTests.HashBcrypt_CostOutsideLimits_RaisesArgumentError(const Cost: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TPasswordHash.HashBcrypt(Password, Cost);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordHashTests.HashPbkdf2Sha256_ThenVerify_AcceptsThePasswordAndRejectsAnother;
begin
  const StoredHash = TPasswordHash.HashPbkdf2Sha256(Password, FewIterations);

  const AcceptsRight = TPasswordHash.Verify(Password, StoredHash);
  const AcceptsWrong = TPasswordHash.Verify(OtherPassword, StoredHash);

  Assert.IsTrue(AcceptsRight, 'right password');
  Assert.IsFalse(AcceptsWrong, 'wrong password');
end;

procedure TPasswordHashTests.HashPbkdf2Sha256_AnyPassword_StatesIterationsAndLength;
begin
  const StoredHash = TPasswordHash.HashPbkdf2Sha256(Password, FewIterations);

  Assert.StartsWith('$pbkdf2-sha256$i=1000,l=32$', StoredHash);
end;

procedure TPasswordHashTests.HashPbkdf2Sha256_NoIterations_RaisesArgumentError;
begin
  Assert.WillRaise(
    procedure
    begin
      TPasswordHash.HashPbkdf2Sha256(Password, 0);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordHashTests.Verify_Argon2idStringsOfPythonCryptography_AcceptsAll;
begin
  CheckStrings(Argon2StringsFile, Argon2StringsTotal);
end;

procedure TPasswordHashTests.Verify_BcryptStringsOfPythonBcrypt_AcceptsAll;
begin
  CheckStrings(BcryptStringsFile, BcryptStringsTotal);
end;

procedure TPasswordHashTests.Verify_AsciiEntriesOfCryptBlowfishTestTable_AcceptsAll;
begin
  const Cases = TTestSupport.LoadJsonArray(CryptBlowfishFile);
  try
    var Tally := Default(TVerificationTally);
    for var Index := 0 to Cases.Count - 1 do
    begin
      const Test = TTestSupport.ObjectAt(Cases, Index);
      const Key  = TTestSupport.BytesOf(Test, 'key');
      if not IsAscii(Key) then
        Continue;

      const StoredHash = Test.GetValue<string>('hash');
      const Verified   = TPasswordHash.Verify(TEncoding.ASCII.GetString(Key), StoredHash);
      Tally.Add(StoredHash, True, Verified);
    end;

    const Summary = Tally.Summary(CryptBlowfishFile);
    TTestSupport.Log(Summary);
    Assert.AreEqual(CryptBlowfishAscii, Tally.Total, Summary);
    Assert.AreEqual('', Tally.MismatchList);
  finally
    Cases.Free;
  end;
end;

procedure TPasswordHashTests.Verify_BcryptPasswordLongerThan72Bytes_ComparesTheFirst72Bytes;
begin
  const SameStart  = First72Characters + 'anything after this is not hashed';
  const OtherStart = 'x' + First72Characters;

  const AcceptsExactly72 = TPasswordHash.Verify(First72Characters, LongBcryptHash);
  const AcceptsSameStart = TPasswordHash.Verify(SameStart, LongBcryptHash);
  const AcceptsOtherStart = TPasswordHash.Verify(OtherStart, LongBcryptHash);

  Assert.IsTrue(AcceptsExactly72, 'exactly 72 bytes');
  Assert.IsTrue(AcceptsSameStart, 'same first 72 bytes');
  Assert.IsFalse(AcceptsOtherStart, 'other first 72 bytes');
end;

procedure TPasswordHashTests.Verify_BcryptPasswordWithZeroCharacter_ReturnsFalse;
begin
  const StoredHash = TPasswordHash.HashBcrypt('pass', LowestBcryptCost);

  const AcceptsWithZero = TPasswordHash.Verify('pass'#0'word', StoredHash);

  Assert.IsFalse(AcceptsWithZero);
end;

procedure TPasswordHashTests.Verify_MalformedOrUnsupportedHash_ReturnsFalse(const StoredHash: string);
begin
  const WithCommas = StoredHash.Replace(';', ',');

  const IsAccepted = TPasswordHash.Verify(SmallArgon2Password, WithCommas);

  Assert.IsFalse(IsAccepted);
end;

procedure TPasswordHashTests.Verify_Argon2StringWithOneChangedPart_ReturnsFalse(const OldPart, NewPart: string);
begin
  const Changed = SmallArgon2Hash.Replace(OldPart, NewPart);

  const AcceptsOriginal = TPasswordHash.Verify(SmallArgon2Password, SmallArgon2Hash);
  const AcceptsChanged  = TPasswordHash.Verify(SmallArgon2Password, Changed);

  Assert.AreNotEqual(SmallArgon2Hash, Changed);
  Assert.IsTrue(AcceptsOriginal, 'original');
  Assert.IsFalse(AcceptsChanged, 'changed');
end;

procedure TPasswordHashTests.NeedsRehash_HashOfHash_ReturnsFalse;
begin
  const StoredHash = TPasswordHash.Hash(Password);

  const IsWeaker = TPasswordHash.NeedsRehash(StoredHash);

  Assert.IsFalse(IsWeaker);
end;

procedure TPasswordHashTests.NeedsRehash_WeakerOrOtherHash_ReturnsTrue(const StoredHash: string);
begin
  const WithCommas = StoredHash.Replace(';', ',');

  const IsWeaker = TPasswordHash.NeedsRehash(WithCommas);

  Assert.IsTrue(IsWeaker);
end;

procedure TPasswordHashTests.NeedsRehash_Argon2idAtLeastAsStrong_ReturnsFalse(const StoredHash: string);
begin
  const WithCommas = StoredHash.Replace(';', ',');

  const IsWeaker = TPasswordHash.NeedsRehash(WithCommas);

  Assert.IsFalse(IsWeaker);
end;

procedure TPasswordHashTests.NeedsRehash_OwnParameters_ComparesWithThose;
begin
  const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters);
  const MoreMemory = TArgon2Parameters.Create(128, 2, 2);

  const IsWeakerThanItself     = TPasswordHash.NeedsRehash(StoredHash, SmallParameters);
  const IsWeakerThanMoreMemory = TPasswordHash.NeedsRehash(StoredHash, MoreMemory);

  Assert.IsFalse(IsWeakerThanItself, 'same parameters');
  Assert.IsTrue(IsWeakerThanMoreMemory, 'more memory wanted');
end;

function TPasswordHashTests.StoredHashFor(const Cost: string): string;
begin
  const IsArgon2 = Cost.StartsWith(Argon2CostPrefix);
  const IsBcrypt = (Cost = BcryptCost);
  if IsArgon2 then
    Result := TPasswordHash.HashArgon2id(Password, SmallParameters)
  else if IsBcrypt then
    Result := TPasswordHash.HashBcrypt(Password, LowestBcryptCost)
  else
    Result := TPasswordHash.HashPbkdf2Sha256(Password, FewIterations);
end;

function TPasswordHashTests.LimitsAround(const Cost: string; const Offset: Integer): TPasswordHashLimits;
begin
  Result := TPasswordHashLimits.Standard;

  const Small               = SmallParameters;
  const IsArgon2Memory      = (Cost = Argon2MemoryCost);
  const IsArgon2Passes      = (Cost = Argon2PassesCost);
  const IsArgon2Parallelism = (Cost = Argon2ParallelismCost);
  const IsBcrypt            = (Cost = BcryptCost);
  if IsArgon2Memory then
    Result.MaximumArgon2MemoryKiB := Small.MemoryKiB + Offset
  else if IsArgon2Passes then
    Result.MaximumArgon2Passes := Small.Passes + Offset
  else if IsArgon2Parallelism then
    Result.MaximumArgon2Parallelism := Small.Parallelism + Offset
  else if IsBcrypt then
    Result.MaximumBcryptCost := LowestBcryptCost + Offset
  else
    Result.MaximumPbkdf2Iterations := FewIterations + Offset;
end;

procedure TPasswordHashTests.TryVerify_RightPassword_ReturnsTrueWithMatch;
begin
  const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters);

  var Outcome: TPasswordVerification;
  const IsMatch = TPasswordHash.TryVerify(Password, StoredHash, Outcome);

  Assert.IsTrue(IsMatch);
  Assert.AreEqual<TPasswordVerification>(TPasswordVerification.Match, Outcome);
end;

procedure TPasswordHashTests.TryVerify_WrongPassword_ReturnsFalseWithMismatch;
begin
  const StoredHash = TPasswordHash.HashArgon2id(Password, SmallParameters);

  var Outcome: TPasswordVerification;
  const IsMatch = TPasswordHash.TryVerify(OtherPassword, StoredHash, Outcome);

  Assert.IsFalse(IsMatch);
  Assert.AreEqual<TPasswordVerification>(TPasswordVerification.Mismatch, Outcome);
end;

procedure TPasswordHashTests.TryVerify_MalformedHash_ReturnsFalseWithUnsupported;
begin
  const Damaged = SmallArgon2Hash.Replace('v=19', 'v=16');

  var Outcome: TPasswordVerification;
  const IsMatch = TPasswordHash.TryVerify(SmallArgon2Password, Damaged, Outcome);

  Assert.IsFalse(IsMatch);
  Assert.AreEqual<TPasswordVerification>(TPasswordVerification.Unsupported, Outcome);
end;

procedure TPasswordHashTests.TryVerify_CostAboveStandardLimits_ReturnsExceedsLimits(const StoredHash: string);
begin
  const WithCommas = StoredHash.Replace(';', ',');

  var Outcome: TPasswordVerification;
  const IsMatch = TPasswordHash.TryVerify(SmallArgon2Password, WithCommas, Outcome);

  Assert.IsFalse(IsMatch);
  Assert.AreEqual<TPasswordVerification>(TPasswordVerification.ExceedsLimits, Outcome);
end;

procedure TPasswordHashTests.TryVerify_CostExactlyAtOwnLimit_ReturnsMatch(const Cost: string);
begin
  const StoredHash = StoredHashFor(Cost);
  const Limits     = LimitsAround(Cost, 0);

  var Outcome: TPasswordVerification;
  const IsMatch = TPasswordHash.TryVerify(Password, StoredHash, Limits, Outcome);

  Assert.IsTrue(IsMatch);
  Assert.AreEqual<TPasswordVerification>(TPasswordVerification.Match, Outcome);
end;

procedure TPasswordHashTests.TryVerify_CostOneAboveOwnLimit_ReturnsExceedsLimits(const Cost: string);
begin
  const StoredHash = StoredHashFor(Cost);
  const Limits     = LimitsAround(Cost, -1);

  var Outcome: TPasswordVerification;
  const IsMatch = TPasswordHash.TryVerify(Password, StoredHash, Limits, Outcome);

  Assert.IsFalse(IsMatch);
  Assert.AreEqual<TPasswordVerification>(TPasswordVerification.ExceedsLimits, Outcome);
end;

procedure TPasswordHashTests.Verify_CostAboveOwnLimit_ReturnsFalse;
begin
  const StoredHash = StoredHashFor(BcryptCost);
  const Limits     = LimitsAround(BcryptCost, -1);

  const IsMatch = TPasswordHash.Verify(Password, StoredHash, Limits);

  Assert.IsFalse(IsMatch);
end;

procedure TPasswordHashTests.HashAndVerify_EachAlgorithm_FreesNoCopyOfThePassword(const Cost: string);
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  var StoredHash: string;
  var IsMatch := False;

  const Leaks = TFreedMemoryScanner.CountFreedBlocksHolding(PasswordBytes,
    procedure
    begin
      StoredHash := StoredHashFor(Cost);
      IsMatch    := TPasswordHash.Verify(Password, StoredHash);
    end);

  Assert.AreEqual(0, Leaks);
  Assert.IsTrue(IsMatch);
end;

end.
