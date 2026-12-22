unit Crypto4D.PasswordHash.Peppers.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework,
  Crypto4D.PasswordHash.Peppers;

type
  [TestFixture]
  TPasswordPeppersTests = class
  private
    const
      ActiveKeyId     = '2026-12';
      FormerKeyId     = '2025-12';
      NextKeyId       = '2027-12';
      UnknownKeyId    = '2024-12';
      ActiveByte      = $A1;
      FormerByte      = $B2;
      SecretSize      = 32;
      ShortTextSecret = 'swordfish-swor';

    var
      FPeppers: TPasswordPeppers;

    procedure CheckSecret(const KeyId: string; const ExpectedByte: Byte);

  public
    [Setup]
    procedure Setup;

    [TearDown]
    procedure TearDown;

    [Test]
    procedure Create_ActivePepper_IsActiveAndFound;

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('OneByteShort', '15')]
    procedure Create_SecretTooShort_RaisesArgumentError(const ShortSize: Integer);

    [Test]
    procedure Create_SecretOfMinimumSize_IsAccepted;

    [Test]
    procedure Create_UnsupportedKeyId_RaisesArgumentError;

    [Test]
    procedure Create_ShortSecret_NamesTheLengthAndNotTheSecret;

    [Test]
    procedure AddForVerification_FormerPepper_IsFoundAndNotActive;

    [Test]
    [TestCase('Active', ActiveKeyId)]
    [TestCase('Former', FormerKeyId)]
    procedure AddForVerification_KeyIdAlreadyPresent_RaisesArgumentErrorAndKeepsTheSecret(const KeyId: string);

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('OneByteShort', '15')]
    procedure AddForVerification_SecretTooShort_RaisesArgumentError(const ShortSize: Integer);

    [Test]
    procedure AddForVerification_UnsupportedKeyId_RaisesArgumentError;

    [Test]
    procedure AddForVerification_KeyIdInOtherCase_IsAnotherPepper;

    [Test]
    procedure TryGetSecret_UnknownKeyId_ReturnsFalseAndNil;

    [Test]
    procedure TryGetSecret_CallerWipedItsArray_StillReturnsTheSecret;

    [Test]
    procedure Destroy_AnyPeppers_OverwritesTheSecretsWithZeros;

    [Test]
    procedure GenerateSecret_Twice_GivesDifferentSecretsOf32Bytes;

    [Test]
    [TestCase('OneCharacter', '1,True')]
    [TestCase('EightCharacters', '12345678,True')]
    [TestCase('FirstPrintable', '!,True')]
    [TestCase('LastPrintable', '~,True')]
    [TestCase('Separators', '$=/+,True')]
    [TestCase('Empty', ',False')]
    [TestCase('NineCharacters', '123456789,False')]
    [TestCase('SpaceInside', 'a b,False')]
    [TestCase('Accent', 'caf'#$00E9',False')]
    [TestCase('Delete', #$007F',False')]
    [TestCase('Tab', 'a'#9'b,False')]
    [TestCase('FullWidthDigit', #$FF11',False')]
    procedure IsSupportedKeyId_Various_ReturnsExpected(const KeyId: string; const Expected: Boolean);
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.TestSupport;

procedure TPasswordPeppersTests.Setup;
begin
  const Active = TTestSupport.Filled(ActiveByte, SecretSize);
  const Former = TTestSupport.Filled(FormerByte, SecretSize);

  FPeppers := TPasswordPeppers.Create(ActiveKeyId, Active);
  FPeppers.AddForVerification(FormerKeyId, Former);
end;

procedure TPasswordPeppersTests.TearDown;
begin
  FreeAndNil(FPeppers);
end;

procedure TPasswordPeppersTests.CheckSecret(const KeyId: string; const ExpectedByte: Byte);
begin
  const Expected = TTestSupport.Filled(ExpectedByte, SecretSize);

  var Secret: TBytes;
  const IsFound = FPeppers.TryGetSecret(KeyId, Secret);

  Assert.IsTrue(IsFound, KeyId);
  Assert.AreEqual(Expected, Secret, KeyId);
end;

procedure TPasswordPeppersTests.Create_ActivePepper_IsActiveAndFound;
begin
  Assert.AreEqual(ActiveKeyId, FPeppers.ActiveKeyId);
  CheckSecret(ActiveKeyId, ActiveByte);
end;

procedure TPasswordPeppersTests.Create_SecretTooShort_RaisesArgumentError(const ShortSize: Integer);
begin
  const TooShort = TTestSupport.Filled(ActiveByte, ShortSize);

  Assert.WillRaise(
    procedure
    begin
      TPasswordPeppers.Create(ActiveKeyId, TooShort);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordPeppersTests.Create_SecretOfMinimumSize_IsAccepted;
begin
  const Smallest = TTestSupport.Filled(ActiveByte, TPasswordPeppers.MinimumSecretSize);

  const Peppers = TPasswordPeppers.Create(ActiveKeyId, Smallest);
  try
    var Secret: TBytes;
    const IsFound = Peppers.TryGetSecret(ActiveKeyId, Secret);

    Assert.IsTrue(IsFound);
    Assert.AreEqual<NativeInt>(TPasswordPeppers.MinimumSecretSize, Length(Secret));
  finally
    Peppers.Free;
  end;
end;

procedure TPasswordPeppersTests.Create_UnsupportedKeyId_RaisesArgumentError;
begin
  const Secret = TTestSupport.Filled(ActiveByte, SecretSize);

  Assert.WillRaise(
    procedure
    begin
      TPasswordPeppers.Create('', Secret);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordPeppersTests.Create_ShortSecret_NamesTheLengthAndNotTheSecret;
begin
  const Secret = TEncoding.ASCII.GetBytes(ShortTextSecret);

  var Message := '';
  try
    TPasswordPeppers.Create(ActiveKeyId, Secret);
  except
    on Error: ECrypto4DArgumentError do
      Message := Error.Message;
  end;

  Assert.Contains(Message, '14 bytes');
  Assert.DoesNotContain(Message, ShortTextSecret);
end;

procedure TPasswordPeppersTests.AddForVerification_FormerPepper_IsFoundAndNotActive;
begin
  Assert.AreEqual(ActiveKeyId, FPeppers.ActiveKeyId);
  CheckSecret(FormerKeyId, FormerByte);
end;

procedure TPasswordPeppersTests.AddForVerification_KeyIdAlreadyPresent_RaisesArgumentErrorAndKeepsTheSecret(const KeyId: string);
begin
  const Other = TPasswordPeppers.GenerateSecret;

  Assert.WillRaise(
    procedure
    begin
      FPeppers.AddForVerification(KeyId, Other);
    end,
    ECrypto4DArgumentError);
  CheckSecret(ActiveKeyId, ActiveByte);
  CheckSecret(FormerKeyId, FormerByte);
end;

procedure TPasswordPeppersTests.AddForVerification_SecretTooShort_RaisesArgumentError(const ShortSize: Integer);
begin
  const TooShort = TTestSupport.Filled(ActiveByte, ShortSize);

  Assert.WillRaise(
    procedure
    begin
      FPeppers.AddForVerification(UnknownKeyId, TooShort);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordPeppersTests.AddForVerification_UnsupportedKeyId_RaisesArgumentError;
begin
  const Secret = TTestSupport.Filled(ActiveByte, SecretSize);

  Assert.WillRaise(
    procedure
    begin
      FPeppers.AddForVerification('2024 december', Secret);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordPeppersTests.AddForVerification_KeyIdInOtherCase_IsAnotherPepper;
begin
  const Lower = TTestSupport.Filled(ActiveByte, SecretSize);
  const Upper = TTestSupport.Filled(FormerByte, SecretSize);

  FPeppers.AddForVerification('key', Lower);
  FPeppers.AddForVerification('KEY', Upper);

  CheckSecret('key', ActiveByte);
  CheckSecret('KEY', FormerByte);
end;

procedure TPasswordPeppersTests.TryGetSecret_UnknownKeyId_ReturnsFalseAndNil;
begin
  var Secret := TTestSupport.Filled(ActiveByte, SecretSize);
  const IsFound = FPeppers.TryGetSecret(UnknownKeyId, Secret);

  Assert.IsFalse(IsFound);
  Assert.AreEqual<NativeInt>(0, Length(Secret));
end;

procedure TPasswordPeppersTests.TryGetSecret_CallerWipedItsArray_StillReturnsTheSecret;
begin
  const Next = TTestSupport.Filled(FormerByte, SecretSize);
  FPeppers.AddForVerification(NextKeyId, Next);

  TByteArrays.Wipe(Next);

  CheckSecret(NextKeyId, FormerByte);
end;

procedure TPasswordPeppersTests.Destroy_AnyPeppers_OverwritesTheSecretsWithZeros;
begin
  var Active: TBytes;
  var Former: TBytes;
  const HasActive = FPeppers.TryGetSecret(ActiveKeyId, Active);
  const HasFormer = FPeppers.TryGetSecret(FormerKeyId, Former);

  FreeAndNil(FPeppers);

  const Zeros = TTestSupport.Filled(0, SecretSize);
  Assert.IsTrue(HasActive and HasFormer);
  Assert.AreEqual(Zeros, Active, 'active');
  Assert.AreEqual(Zeros, Former, 'former');
end;

procedure TPasswordPeppersTests.GenerateSecret_Twice_GivesDifferentSecretsOf32Bytes;
begin
  const First  = TPasswordPeppers.GenerateSecret;
  const Second = TPasswordPeppers.GenerateSecret;

  Assert.AreEqual<NativeInt>(TPasswordPeppers.RecommendedSecretSize, Length(First));
  Assert.AreEqual<NativeInt>(TPasswordPeppers.RecommendedSecretSize, Length(Second));
  Assert.AreNotEqual(First, Second);
end;

procedure TPasswordPeppersTests.IsSupportedKeyId_Various_ReturnsExpected(const KeyId: string; const Expected: Boolean);
begin
  const Actual = TPasswordPeppers.IsSupportedKeyId(KeyId);

  Assert.AreEqual(Expected, Actual);
end;

end.
