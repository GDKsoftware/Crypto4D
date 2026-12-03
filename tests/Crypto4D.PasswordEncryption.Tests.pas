unit Crypto4D.PasswordEncryption.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits;

type
  [TestFixture]
  TPasswordEncryptionTests = class
  private
    const
      Password          = 'correct horse battery staple';
      OtherPassword     = 'correct horse battery stapler';
      Message           = 'The quick brown fox jumps over the lazy dog';
      UnicodeMessage    = 'Wachtwoord: p'#$00E4'ssw'#$00F6'rd '#$5BC6#$7801' '#$D83D#$DD11;
      SmallMemoryKiB    = 64;
      SmallPasses       = 2;
      SmallParallelism  = 2;
      Overhead          = 57;
      SaltOffset        = 13;
      SaltSize          = 16;
      KeySize           = 32;
      MemoryCost        = 'Memory';
      PassesCost        = 'Passes';
      LastByte          = -1;
      RecordId          = 'record 42';
      OtherRecordId     = 'record 43';

    function SmallParameters: TArgon2Parameters;
    function MessageBytes: TBytes;
    function LimitsAround(const Cost: string; const Offset: Integer): TPasswordHashLimits;
    function KeyOf(const Encrypted: TBytes): TBytes;

  public
    [Test]
    procedure EncryptWithPassword_ThenTryDecrypt_ReturnsThePlaintext;

    [Test]
    procedure EncryptWithPassword_EmptyPlaintext_DecryptsToEmpty;

    [Test]
    procedure EncryptWithPassword_AnyPlaintext_Is57BytesLonger;

    [Test]
    procedure EncryptWithPassword_DefaultParameters_WritesVersionAndRecommendedParameters;

    [Test]
    procedure EncryptWithPassword_SamePlaintextTwice_GivesDifferentMessages;

    [Test]
    procedure EncryptWithPassword_WithAssociatedData_DecryptsOnlyWithTheSameData;

    [Test]
    procedure EncryptWithPassword_ParametersOutsideLimitsOfArgon2_RaisesArgumentError;

    [Test]
    procedure TryDecryptWithPassword_WrongPassword_ReturnsFalse;

    [Test]
    [TestCase('Version', '0')]
    [TestCase('Memory', '4')]
    [TestCase('Passes', '8')]
    [TestCase('Parallelism', '12')]
    [TestCase('SaltFirst', '13')]
    [TestCase('SaltLast', '28')]
    [TestCase('Nonce', '29')]
    [TestCase('Ciphertext', '41')]
    [TestCase('Tag', '-1')]
    procedure TryDecryptWithPassword_ChangedByteInField_ReturnsFalse(const Offset: Integer);

    [Test]
    [TestCase('Zero', '0')]
    [TestCase('Two', '2')]
    [TestCase('Highest', '255')]
    procedure TryDecryptWithPassword_UnknownVersion_ReturnsFalse(const Version: Byte);

    [Test]
    [TestCase('Memory', '1,127')]
    [TestCase('Passes', '5,127')]
    [TestCase('Parallelism', '9,127')]
    procedure TryDecryptWithPassword_ParameterFarAboveLimits_ReturnsFalseBeforeArgon2(const Offset: Integer; const HighestByte: Byte);

    [Test]
    [TestCase('MemoryAtLimit', 'Memory,0,True')]
    [TestCase('MemoryAboveLimit', 'Memory,-1,False')]
    [TestCase('PassesAtLimit', 'Passes,0,True')]
    [TestCase('PassesAboveLimit', 'Passes,-1,False')]
    [TestCase('ParallelismAtLimit', 'Parallelism,0,True')]
    [TestCase('ParallelismAboveLimit', 'Parallelism,-1,False')]
    procedure TryDecryptWithPassword_OwnLimits_ReturnsExpected(const Cost: string; const Offset: Integer; const Expected: Boolean);

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('VersionOnly', '1')]
    [TestCase('HeaderOnly', '29')]
    [TestCase('OneByteShort', '56')]
    procedure TryDecryptWithPassword_TooShort_ReturnsFalse(const Size: Integer);

    [Test]
    procedure TryDecryptWithPassword_AnyMessage_FreesNoCopyOfKeyOrPassword;

    [Test]
    [TestCase('Empty', '')]
    [TestCase('Ascii', Message)]
    [TestCase('Unicode', UnicodeMessage)]
    procedure EncryptStringWithPassword_ThenTryDecrypt_ReturnsTheText(const Text: string);

    [Test]
    procedure EncryptStringWithPassword_WithAssociatedData_DecryptsOnlyWithTheSameData;

    [Test]
    [TestCase('Empty', '')]
    [TestCase('NotBase64', 'this is not an encrypted message!')]
    [TestCase('TooShort', 'QUJDRA==')]
    procedure TryDecryptStringWithPassword_NotAnEncryptedMessage_ReturnsFalse(const Encrypted: string);
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Argon2,
  Crypto4D.Argon2.Variant,
  Crypto4D.Encryption,
  Crypto4D.TestSupport,
  Crypto4D.FreedMemoryScanner;

function TPasswordEncryptionTests.SmallParameters: TArgon2Parameters;
begin
  Result := TArgon2Parameters.Create(SmallMemoryKiB, SmallPasses, SmallParallelism);
end;

function TPasswordEncryptionTests.MessageBytes: TBytes;
begin
  Result := TEncoding.UTF8.GetBytes(Message);
end;

function TPasswordEncryptionTests.LimitsAround(const Cost: string; const Offset: Integer): TPasswordHashLimits;
begin
  Result := TPasswordHashLimits.Standard;

  const IsMemory = (Cost = MemoryCost);
  const IsPasses = (Cost = PassesCost);
  if IsMemory then
    Result.MaximumArgon2MemoryKiB := SmallMemoryKiB + Offset
  else if IsPasses then
    Result.MaximumArgon2Passes := SmallPasses + Offset
  else
    Result.MaximumArgon2Parallelism := SmallParallelism + Offset;
end;

function TPasswordEncryptionTests.KeyOf(const Encrypted: TBytes): TBytes;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  const Salt          = Copy(Encrypted, SaltOffset, SaltSize);
  const Parameters    = SmallParameters;
  Result := TArgon2.Derive(TArgon2Variant.Argon2id, PasswordBytes, Salt, Parameters, KeySize);
end;

procedure TPasswordEncryptionTests.EncryptWithPassword_ThenTryDecrypt_ReturnsThePlaintext;
begin
  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, SmallParameters);

  var Decrypted: TBytes;
  const IsAuthentic = TAes256GcmEncryption.TryDecryptWithPassword(Password, Encrypted, Decrypted);

  const DecryptedText = TEncoding.UTF8.GetString(Decrypted);
  Assert.IsTrue(IsAuthentic);
  Assert.AreEqual(Message, DecryptedText);
end;

procedure TPasswordEncryptionTests.EncryptWithPassword_EmptyPlaintext_DecryptsToEmpty;
begin
  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, nil, SmallParameters);

  var Decrypted: TBytes;
  const IsAuthentic = TAes256GcmEncryption.TryDecryptWithPassword(Password, Encrypted, Decrypted);

  Assert.IsTrue(IsAuthentic);
  Assert.AreEqual<NativeInt>(0, Length(Decrypted));
end;

procedure TPasswordEncryptionTests.EncryptWithPassword_AnyPlaintext_Is57BytesLonger;
begin
  const Plaintext = MessageBytes;

  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, Plaintext, SmallParameters);

  Assert.AreEqual<NativeInt>(Length(Plaintext) + Overhead, Length(Encrypted));
  Assert.AreEqual<NativeInt>(Overhead, TAes256GcmEncryption.PasswordOverhead);
end;

procedure TPasswordEncryptionTests.EncryptWithPassword_DefaultParameters_WritesVersionAndRecommendedParameters;
begin
  const Expected = '01' + '00004c00' + '00000002' + '00000001';

  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes);

  const Header = Copy(Encrypted, 0, SaltOffset);
  var Decrypted: TBytes;
  const IsAuthentic = TAes256GcmEncryption.TryDecryptWithPassword(Password, Encrypted, Decrypted);

  const HeaderHex = TTestSupport.BytesToHex(Header);
  Assert.AreEqual(Expected, HeaderHex);
  Assert.IsTrue(IsAuthentic);
end;

procedure TPasswordEncryptionTests.EncryptWithPassword_SamePlaintextTwice_GivesDifferentMessages;
begin
  const First  = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, SmallParameters);
  const Second = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, SmallParameters);

  const FirstSalt     = Copy(First, SaltOffset, SaltSize);
  const SecondSalt    = Copy(Second, SaltOffset, SaltSize);
  const FirstHex      = TTestSupport.BytesToHex(First);
  const SecondHex     = TTestSupport.BytesToHex(Second);
  const FirstSaltHex  = TTestSupport.BytesToHex(FirstSalt);
  const SecondSaltHex = TTestSupport.BytesToHex(SecondSalt);
  Assert.AreNotEqual(FirstHex, SecondHex, 'messages');
  Assert.AreNotEqual(FirstSaltHex, SecondSaltHex, 'salts');
end;

procedure TPasswordEncryptionTests.EncryptWithPassword_WithAssociatedData_DecryptsOnlyWithTheSameData;
begin
  const SameId    = TEncoding.UTF8.GetBytes(RecordId);
  const OtherId   = TEncoding.UTF8.GetBytes(OtherRecordId);
  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, SmallParameters, SameId);

  var Decrypted: TBytes;
  const OpensWithSame    = TAes256GcmEncryption.TryDecryptWithPassword(Password, Encrypted, SameId, Decrypted);
  const OpensWithOther   = TAes256GcmEncryption.TryDecryptWithPassword(Password, Encrypted, OtherId, Decrypted);
  const OpensWithoutData = TAes256GcmEncryption.TryDecryptWithPassword(Password, Encrypted, Decrypted);

  Assert.IsTrue(OpensWithSame, 'same associated data');
  Assert.IsFalse(OpensWithOther, 'other associated data');
  Assert.IsFalse(OpensWithoutData, 'no associated data');
end;

procedure TPasswordEncryptionTests.EncryptWithPassword_ParametersOutsideLimitsOfArgon2_RaisesArgumentError;
begin
  const TooLittleMemory = TArgon2Parameters.Create(7, 1, 1);

  Assert.WillRaise(
    procedure
    begin
      TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, TooLittleMemory);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordEncryptionTests.TryDecryptWithPassword_WrongPassword_ReturnsFalse;
begin
  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, SmallParameters);

  var Decrypted: TBytes;
  const IsAuthentic = TAes256GcmEncryption.TryDecryptWithPassword(OtherPassword, Encrypted, Decrypted);

  Assert.IsFalse(IsAuthentic);
  Assert.AreEqual<NativeInt>(0, Length(Decrypted));
end;

procedure TPasswordEncryptionTests.TryDecryptWithPassword_ChangedByteInField_ReturnsFalse(const Offset: Integer);
begin
  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, SmallParameters);

  const IsFromEnd = (Offset = LastByte);
  var Position: NativeInt := Offset;
  if IsFromEnd then
    Position := High(Encrypted);

  var Changed := Copy(Encrypted);
  Changed[Position] := Changed[Position] xor 1;

  var Decrypted: TBytes;
  const OpensOriginal = TAes256GcmEncryption.TryDecryptWithPassword(Password, Encrypted, Decrypted);
  const OpensChanged  = TAes256GcmEncryption.TryDecryptWithPassword(Password, Changed, Decrypted);

  Assert.IsTrue(OpensOriginal, 'original');
  Assert.IsFalse(OpensChanged, 'changed');
end;

procedure TPasswordEncryptionTests.TryDecryptWithPassword_UnknownVersion_ReturnsFalse(const Version: Byte);
begin
  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, SmallParameters);
  var Changed     := Copy(Encrypted);
  Changed[0] := Version;

  var Decrypted: TBytes;
  const IsAuthentic = TAes256GcmEncryption.TryDecryptWithPassword(Password, Changed, Decrypted);

  Assert.IsFalse(IsAuthentic);
end;

procedure TPasswordEncryptionTests.TryDecryptWithPassword_ParameterFarAboveLimits_ReturnsFalseBeforeArgon2(const Offset: Integer; const HighestByte: Byte);
begin
  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, SmallParameters);
  var Changed     := Copy(Encrypted);
  Changed[Offset] := HighestByte;

  var Decrypted: TBytes;
  var IsAuthentic := True;
  Assert.WillNotRaise(
    procedure
    begin
      IsAuthentic := TAes256GcmEncryption.TryDecryptWithPassword(Password, Changed, Decrypted);
    end);

  Assert.IsFalse(IsAuthentic);
end;

procedure TPasswordEncryptionTests.TryDecryptWithPassword_OwnLimits_ReturnsExpected(const Cost: string;
                                                                                   const Offset: Integer;
                                                                                   const Expected: Boolean);
begin
  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, SmallParameters);
  const Limits    = LimitsAround(Cost, Offset);

  var Decrypted: TBytes;
  const IsAuthentic = TAes256GcmEncryption.TryDecryptWithPassword(Password, Encrypted, nil, Limits, Decrypted);

  Assert.AreEqual(Expected, IsAuthentic);
end;

procedure TPasswordEncryptionTests.TryDecryptWithPassword_TooShort_ReturnsFalse(const Size: Integer);
begin
  const Encrypted = TAes256GcmEncryption.EncryptWithPassword(Password, nil, SmallParameters);
  const Truncated = Copy(Encrypted, 0, Size);

  var Decrypted: TBytes;
  const IsAuthentic = TAes256GcmEncryption.TryDecryptWithPassword(Password, Truncated, Decrypted);

  Assert.IsFalse(IsAuthentic);
end;

procedure TPasswordEncryptionTests.TryDecryptWithPassword_AnyMessage_FreesNoCopyOfKeyOrPassword;
begin
  const Encrypted     = TAes256GcmEncryption.EncryptWithPassword(Password, MessageBytes, SmallParameters);
  const Key           = KeyOf(Encrypted);
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  var Decrypted: TBytes;
  var IsAuthentic := False;

  const Decrypt: TProc =
    procedure
    begin
      IsAuthentic := TAes256GcmEncryption.TryDecryptWithPassword(Password, Encrypted, Decrypted);
    end;
  const KeyLeaks      = TFreedMemoryScanner.CountFreedBlocksHolding(Key, Decrypt);
  const PasswordLeaks = TFreedMemoryScanner.CountFreedBlocksHolding(PasswordBytes, Decrypt);

  Assert.IsTrue(IsAuthentic);
  Assert.AreEqual(0, KeyLeaks, 'key');
  Assert.AreEqual(0, PasswordLeaks, 'password');
end;

procedure TPasswordEncryptionTests.EncryptStringWithPassword_ThenTryDecrypt_ReturnsTheText(const Text: string);
begin
  const Encrypted = TAes256GcmEncryption.EncryptStringWithPassword(Password, Text, SmallParameters);

  var Decrypted: string;
  const IsAuthentic = TAes256GcmEncryption.TryDecryptStringWithPassword(Password, Encrypted, Decrypted);

  Assert.IsTrue(IsAuthentic);
  Assert.AreEqual(Text, Decrypted);
end;

procedure TPasswordEncryptionTests.EncryptStringWithPassword_WithAssociatedData_DecryptsOnlyWithTheSameData;
begin
  const SameId    = TEncoding.UTF8.GetBytes(RecordId);
  const OtherId   = TEncoding.UTF8.GetBytes(OtherRecordId);
  const Encrypted = TAes256GcmEncryption.EncryptStringWithPassword(Password, Message, SmallParameters, SameId);

  var Decrypted: string;
  const OpensWithSame    = TAes256GcmEncryption.TryDecryptStringWithPassword(Password, Encrypted, SameId, Decrypted);
  const SameText         = Decrypted;
  const OpensWithOther   = TAes256GcmEncryption.TryDecryptStringWithPassword(Password, Encrypted, OtherId, Decrypted);
  const OpensWithoutData = TAes256GcmEncryption.TryDecryptStringWithPassword(Password, Encrypted, Decrypted);

  Assert.IsTrue(OpensWithSame, 'same associated data');
  Assert.AreEqual(Message, SameText);
  Assert.IsFalse(OpensWithOther, 'other associated data');
  Assert.IsFalse(OpensWithoutData, 'no associated data');
end;

procedure TPasswordEncryptionTests.TryDecryptStringWithPassword_NotAnEncryptedMessage_ReturnsFalse(const Encrypted: string);
begin
  var Decrypted: string;
  const IsAuthentic = TAes256GcmEncryption.TryDecryptStringWithPassword(Password, Encrypted, Decrypted);

  Assert.IsFalse(IsAuthentic);
  Assert.AreEqual('', Decrypted);
end;

end.
