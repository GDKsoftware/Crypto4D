unit Crypto4D.PasswordEncryption.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits,
  Crypto4D.PasswordHash.Limits.TestSupport,
  Crypto4D.PasswordEncryption.DecryptionOutcome;

type
  [TestFixture]
  TPasswordEncryptionTests = class
  private
    const
      Password          = 'correct horse battery staple';
      OtherPassword     = 'correct horse battery stapler';
      Message           = 'The quick brown fox jumps over the lazy dog';
      UnicodeMessage    = 'Wachtwoord: p'#$00E4'ssw'#$00F6'rd '#$5BC6#$7801' '#$D83D#$DD11;
      RecordId          = 'record 42';
      OtherRecordId     = 'record 43';
      Overhead          = 89;
      MemoryOffset      = 1;
      PassesOffset      = 5;
      ParallelismOffset = 9;
      SaltOffset        = 13;
      SaltSize          = 16;
      CommitmentOffset  = 29;
      CommitmentSize    = 32;
      NonceOffset       = 61;
      NonceSize         = 12;
      CiphertextOffset  = 73;
      HeaderSize        = 61;
      KeySize           = 32;
      NumberSize        = 4;
      LastByte          = -1;
      HighestByte       = 255;
      NotUtf8: array [0 .. 1] of Byte = ($FF, $FE);

    function Parameters: TArgon2Parameters;
    function MessageBytes: TBytes;
    function DerivedKeys(const TriedPassword: string; const Encrypted: TBytes): TBytes;
    function WithNumber(const Encrypted: TBytes; const Offset: Integer; const Value: UInt32): TBytes;
    function OutcomeOf(const Encrypted: TBytes; const TriedPassword: string): TPasswordDecryptionOutcome;
    function TestedCost: TTestedCost;

  public
    [Test]
    procedure Encrypt_ThenTryDecrypt_ReturnsThePlaintext;

    [Test]
    procedure Encrypt_EmptyPlaintext_DecryptsToEmpty;

    [Test]
    procedure Encrypt_AnyPlaintext_Is89BytesLonger;

    [Test]
    procedure Encrypt_DefaultParameters_WritesVersionAndRecommendedParameters;

    [Test]
    procedure Encrypt_AnyMessage_CommitsToTheSecondHalfOfTheArgon2idOutput;

    [Test]
    procedure Encrypt_SamePlaintextTwice_GivesDifferentMessages;

    [Test]
    procedure Encrypt_WithAssociatedData_DecryptsOnlyWithTheSameData;

    [Test]
    [TestCase('LessMemory', '19455,2,1')]
    [TestCase('OnePass', '47104,1,1')]
    procedure Encrypt_ParametersBelowMinimumForMessages_RaisesArgumentError(const MemoryKiB, Passes,
                                                                            Parallelism: Integer);

    [Test]
    procedure Encrypt_DefaultParameterRecord_RaisesArgumentError;

    [Test]
    procedure TryDecrypt_WrongPassword_ReportsFailed;

    [Test]
    [TestCase('Version', '0,UnsupportedVersion')]
    [TestCase('Memory', '4,Failed')]
    [TestCase('Passes', '8,Failed')]
    [TestCase('Parallelism', '12,Malformed')]
    [TestCase('SaltFirst', '13,Failed')]
    [TestCase('SaltLast', '28,Failed')]
    [TestCase('CommitmentFirst', '29,Failed')]
    [TestCase('CommitmentLast', '60,Failed')]
    [TestCase('Nonce', '61,Failed')]
    [TestCase('Ciphertext', '73,Failed')]
    [TestCase('Tag', '-1,Failed')]
    procedure TryDecrypt_ChangedByteInField_ReportsExpected(const Offset: Integer;
                                                           const Expected: TPasswordDecryptionOutcome);

    [Test]
    procedure TryDecrypt_AuthenticMessageWithOtherCommitment_ReportsFailed;

    [Test]
    [TestCase('Zero', '0')]
    [TestCase('Two', '2')]
    [TestCase('Highest', '255')]
    procedure TryDecrypt_OtherVersion_ReportsUnsupportedVersion(const Version: Byte);

    [Test]
    [TestCase('MemoryBelowTwoToThe31', '1,127')]
    [TestCase('MemoryFromTwoToThe31', '1,128')]
    [TestCase('Passes', '5,127')]
    procedure TryDecrypt_ParameterFarAboveLimits_ReportsOutsideLimitsBeforeArgon2(const Offset: Integer;
                                                                                 const FirstByte: Byte);

    [Test]
    [TestCase('Memory', '1,19455')]
    [TestCase('Passes', '5,1')]
    procedure TryDecrypt_ParameterBelowMinimum_ReportsOutsideLimits(const Offset: Integer; const Value: UInt32);

    [Test]
    [TestCase('MemoryAtLimit', 'Argon2Memory,0,Decrypted')]
    [TestCase('MemoryAboveLimit', 'Argon2Memory,-1,OutsideLimits')]
    [TestCase('PassesAtLimit', 'Argon2Passes,0,Decrypted')]
    [TestCase('PassesAboveLimit', 'Argon2Passes,-1,OutsideLimits')]
    [TestCase('ParallelismAtLimit', 'Argon2Parallelism,0,Decrypted')]
    [TestCase('ParallelismAboveLimit', 'Argon2Parallelism,-1,OutsideLimits')]
    [TestCase('WorkAtLimit', 'Argon2Work,0,Decrypted')]
    [TestCase('WorkAboveLimit', 'Argon2Work,-1,OutsideLimits')]
    [TestCase('MinimumMemoryAtLimit', 'Argon2MinimumMemory,0,Decrypted')]
    [TestCase('MinimumMemoryBelowLimit', 'Argon2MinimumMemory,-1,OutsideLimits')]
    [TestCase('MinimumPassesAtLimit', 'Argon2MinimumPasses,0,Decrypted')]
    [TestCase('MinimumPassesBelowLimit', 'Argon2MinimumPasses,-1,OutsideLimits')]
    procedure TryDecrypt_OwnLimits_ReportsExpected(const Cost: TLimitedCost;
                                                  const Offset: Integer;
                                                  const Expected: TPasswordDecryptionOutcome);

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('VersionOnly', '1')]
    [TestCase('HeaderOnly', '61')]
    [TestCase('OneByteShort', '88')]
    procedure TryDecrypt_TooShort_ReportsMalformed(const Size: Integer);

    [Test]
    procedure TryDecrypt_NoPasses_ReportsMalformed;

    [Test]
    [TestCase('RightPassword', Password + ',0')]
    [TestCase('WrongPassword', OtherPassword + ',0')]
    [TestCase('Truncated', Password + ',1')]
    procedure TryDecrypt_BooleanVariant_AgreesWithOutcomeVariant(const TriedPassword: string;
                                                                 const RemovedBytes: Integer);

    [Test]
    procedure TryDecrypt_AnyMessage_FreesNoCopyOfKeyOrPassword;

    [Test]
    [TestCase('Empty', '')]
    [TestCase('Ascii', Message)]
    [TestCase('Unicode', UnicodeMessage)]
    procedure EncryptString_ThenTryDecryptString_ReturnsTheText(const Text: string);

    [Test]
    procedure EncryptString_WithAssociatedData_DecryptsOnlyWithTheSameData;

    [Test]
    [TestCase('Empty', '')]
    [TestCase('NotBase64', 'this is not an encrypted message!')]
    [TestCase('WithSpace', 'QUJD RA==')]
    [TestCase('MissingPadding', 'QUJDRA')]
    [TestCase('LeftoverBitsSet', 'QUJDRB==')]
    [TestCase('VersionOneButTooShort', 'AQID')]
    procedure TryDecryptString_NotAMessage_ReportsMalformed(const Encrypted: string);

    [Test]
    procedure TryDecryptString_PlaintextNotUtf8_ReportsMalformed;

    [Test]
    procedure TryDecryptString_WrongPassword_ReportsFailedAndEmptyText;

    [Test]
    procedure TryDecryptString_OwnLimitsBelowParameters_ReportsOutsideLimits;

    [Test]
    [TestCase('RightPassword', Password)]
    [TestCase('WrongPassword', OtherPassword)]
    procedure TryDecryptString_BooleanVariant_AgreesWithOutcomeVariant(const TriedPassword: string);
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Argon2,
  Crypto4D.Argon2.Variant,
  Crypto4D.AesGcm,
  Crypto4D.ByteOrder,
  Crypto4D.EncryptionText,
  Crypto4D.PasswordEncryption,
  Crypto4D.TestSupport,
  Crypto4D.FreedMemoryScanner;

function TPasswordEncryptionTests.Parameters: TArgon2Parameters;
begin
  Result := TArgon2Parameters.Recommended;
end;

function TPasswordEncryptionTests.MessageBytes: TBytes;
begin
  Result := TEncoding.UTF8.GetBytes(Message);
end;

function TPasswordEncryptionTests.DerivedKeys(const TriedPassword: string; const Encrypted: TBytes): TBytes;
begin
  const PasswordBytes = TEncoding.UTF8.GetBytes(TriedPassword);
  const Salt          = Copy(Encrypted, SaltOffset, SaltSize);
  Result := TArgon2.Derive(TArgon2Variant.Argon2id, PasswordBytes, Salt, Parameters, KeySize + CommitmentSize);
end;

function TPasswordEncryptionTests.WithNumber(const Encrypted: TBytes;
                                             const Offset: Integer;
                                             const Value: UInt32): TBytes;
begin
  Result := Copy(Encrypted);
  TByteOrder.StoreBigEndian32(Value, Result, Offset);
end;

function TPasswordEncryptionTests.TestedCost: TTestedCost;
begin
  Result            := Default(TTestedCost);
  Result.Parameters := Parameters;
end;

function TPasswordEncryptionTests.OutcomeOf(const Encrypted: TBytes;
                                            const TriedPassword: string): TPasswordDecryptionOutcome;
begin
  const Limits = TPasswordHashLimits.ForMessages;
  var Decrypted: TBytes;
  TPasswordEncryption.TryDecrypt(TriedPassword, Encrypted, Limits, Decrypted, Result);
end;

procedure TPasswordEncryptionTests.Encrypt_ThenTryDecrypt_ReturnsThePlaintext;
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);

  var Decrypted: TBytes;
  const IsAuthentic = TPasswordEncryption.TryDecrypt(Password, Encrypted, Decrypted);

  const DecryptedText = TEncoding.UTF8.GetString(Decrypted);
  Assert.IsTrue(IsAuthentic);
  Assert.AreEqual(Message, DecryptedText);
end;

procedure TPasswordEncryptionTests.Encrypt_EmptyPlaintext_DecryptsToEmpty;
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, nil);

  var Decrypted: TBytes;
  const IsAuthentic = TPasswordEncryption.TryDecrypt(Password, Encrypted, Decrypted);

  Assert.IsTrue(IsAuthentic);
  Assert.AreEqual<NativeInt>(0, Length(Decrypted));
end;

procedure TPasswordEncryptionTests.Encrypt_AnyPlaintext_Is89BytesLonger;
begin
  const Plaintext = MessageBytes;

  const Encrypted = TPasswordEncryption.Encrypt(Password, Plaintext);

  Assert.AreEqual<NativeInt>(Length(Plaintext) + Overhead, Length(Encrypted));
  Assert.AreEqual<NativeInt>(Overhead, TPasswordEncryption.Overhead);
end;

procedure TPasswordEncryptionTests.Encrypt_DefaultParameters_WritesVersionAndRecommendedParameters;
begin
  const Expected = '01' + '00004c00' + '00000002' + '00000001';

  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);

  const Header    = Copy(Encrypted, 0, SaltOffset);
  const HeaderHex = TTestSupport.BytesToHex(Header);
  Assert.AreEqual(Expected, HeaderHex);
end;

procedure TPasswordEncryptionTests.Encrypt_AnyMessage_CommitsToTheSecondHalfOfTheArgon2idOutput;
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);

  const Derived    = DerivedKeys(Password, Encrypted);
  const Expected   = Copy(Derived, KeySize, CommitmentSize);
  const Commitment = Copy(Encrypted, CommitmentOffset, CommitmentSize);
  Assert.AreEqual(TTestSupport.BytesToHex(Expected), TTestSupport.BytesToHex(Commitment));
end;

procedure TPasswordEncryptionTests.Encrypt_SamePlaintextTwice_GivesDifferentMessages;
begin
  const First  = TPasswordEncryption.Encrypt(Password, MessageBytes);
  const Second = TPasswordEncryption.Encrypt(Password, MessageBytes);

  const FirstSalt     = Copy(First, SaltOffset, SaltSize);
  const SecondSalt    = Copy(Second, SaltOffset, SaltSize);
  const FirstHex      = TTestSupport.BytesToHex(First);
  const SecondHex     = TTestSupport.BytesToHex(Second);
  const FirstSaltHex  = TTestSupport.BytesToHex(FirstSalt);
  const SecondSaltHex = TTestSupport.BytesToHex(SecondSalt);
  Assert.AreNotEqual(FirstHex, SecondHex, 'messages');
  Assert.AreNotEqual(FirstSaltHex, SecondSaltHex, 'salts');
end;

procedure TPasswordEncryptionTests.Encrypt_WithAssociatedData_DecryptsOnlyWithTheSameData;
begin
  const SameId    = TEncoding.UTF8.GetBytes(RecordId);
  const OtherId   = TEncoding.UTF8.GetBytes(OtherRecordId);
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes, SameId);

  var Decrypted: TBytes;
  const OpensWithSame    = TPasswordEncryption.TryDecrypt(Password, Encrypted, Decrypted, SameId);
  const OpensWithOther   = TPasswordEncryption.TryDecrypt(Password, Encrypted, Decrypted, OtherId);
  const OpensWithoutData = TPasswordEncryption.TryDecrypt(Password, Encrypted, Decrypted);

  Assert.IsTrue(OpensWithSame, 'same associated data');
  Assert.IsFalse(OpensWithOther, 'other associated data');
  Assert.IsFalse(OpensWithoutData, 'no associated data');
end;

procedure TPasswordEncryptionTests.Encrypt_ParametersBelowMinimumForMessages_RaisesArgumentError(const MemoryKiB,
                                                                                                 Passes,
                                                                                                 Parallelism: Integer);
begin
  const Weak = TArgon2Parameters.Create(MemoryKiB, Passes, Parallelism);

  Assert.WillRaise(
    procedure
    begin
      TPasswordEncryption.Encrypt(Password, MessageBytes, Weak);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordEncryptionTests.Encrypt_DefaultParameterRecord_RaisesArgumentError;
begin
  const NoParameters = Default(TArgon2Parameters);

  Assert.WillRaise(
    procedure
    begin
      TPasswordEncryption.Encrypt(Password, MessageBytes, NoParameters);
    end,
    ECrypto4DArgumentError);
end;

procedure TPasswordEncryptionTests.TryDecrypt_WrongPassword_ReportsFailed;
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);
  const Limits    = TPasswordHashLimits.ForMessages;

  var Decrypted: TBytes;
  var Outcome: TPasswordDecryptionOutcome;
  const IsDecrypted = TPasswordEncryption.TryDecrypt(OtherPassword, Encrypted, Limits, Decrypted, Outcome);

  Assert.IsFalse(IsDecrypted);
  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.Failed, Outcome);
  Assert.AreEqual<NativeInt>(0, Length(Decrypted));
end;

procedure TPasswordEncryptionTests.TryDecrypt_ChangedByteInField_ReportsExpected(
  const Offset: Integer;
  const Expected: TPasswordDecryptionOutcome);
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);

  const IsFromEnd = (Offset = LastByte);
  var Position: NativeInt := Offset;
  if IsFromEnd then
    Position := High(Encrypted);

  var Changed := Copy(Encrypted);
  Changed[Position] := Changed[Position] xor 1;

  const Original = OutcomeOf(Encrypted, Password);
  const Actual   = OutcomeOf(Changed, Password);

  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.Decrypted, Original, 'original');
  Assert.AreEqual<TPasswordDecryptionOutcome>(Expected, Actual, 'changed');
end;

procedure TPasswordEncryptionTests.TryDecrypt_AuthenticMessageWithOtherCommitment_ReportsFailed;
begin
  const Encrypted    = TPasswordEncryption.Encrypt(Password, MessageBytes);
  const Derived      = DerivedKeys(Password, Encrypted);
  const Key          = Copy(Derived, 0, KeySize);
  const OtherDerived = DerivedKeys(OtherPassword, Encrypted);
  const Nonce        = Copy(Encrypted, NonceOffset, NonceSize);

  var Header := Copy(Encrypted, 0, HeaderSize);
  Move(OtherDerived[KeySize], Header[CommitmentOffset], CommitmentSize);
  const Sealed = TAesGcm.Seal(Key, Nonce, MessageBytes, Header);
  const Forged = Header + Nonce + Sealed;

  const Outcome = OutcomeOf(Forged, Password);

  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.Failed, Outcome);
end;

procedure TPasswordEncryptionTests.TryDecrypt_OtherVersion_ReportsUnsupportedVersion(const Version: Byte);
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);
  var Changed     := Copy(Encrypted);
  Changed[0] := Version;

  const Outcome = OutcomeOf(Changed, Password);

  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.UnsupportedVersion, Outcome);
end;

procedure TPasswordEncryptionTests.TryDecrypt_ParameterFarAboveLimits_ReportsOutsideLimitsBeforeArgon2(
  const Offset: Integer;
  const FirstByte: Byte);
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);
  var Changed     := Copy(Encrypted);
  Changed[Offset] := FirstByte;

  var Outcome := TPasswordDecryptionOutcome.Decrypted;
  Assert.WillNotRaise(
    procedure
    begin
      Outcome := OutcomeOf(Changed, Password);
    end);

  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.OutsideLimits, Outcome);
end;

procedure TPasswordEncryptionTests.TryDecrypt_ParameterBelowMinimum_ReportsOutsideLimits(const Offset: Integer;
                                                                                        const Value: UInt32);
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);
  const Changed   = WithNumber(Encrypted, Offset, Value);

  const Outcome = OutcomeOf(Changed, Password);

  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.OutsideLimits, Outcome);
end;

procedure TPasswordEncryptionTests.TryDecrypt_OwnLimits_ReportsExpected(const Cost: TLimitedCost;
                                                                       const Offset: Integer;
                                                                       const Expected: TPasswordDecryptionOutcome);
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);
  const Base      = TPasswordHashLimits.ForMessages;
  const Limits    = TLimitsTestSupport.Around(Base, Cost, TestedCost, Offset);

  var Decrypted: TBytes;
  var Outcome: TPasswordDecryptionOutcome;
  TPasswordEncryption.TryDecrypt(Password, Encrypted, Limits, Decrypted, Outcome);

  Assert.AreEqual<TPasswordDecryptionOutcome>(Expected, Outcome);
end;

procedure TPasswordEncryptionTests.TryDecrypt_TooShort_ReportsMalformed(const Size: Integer);
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, nil);
  const Truncated = Copy(Encrypted, 0, Size);

  const Outcome = OutcomeOf(Truncated, Password);

  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.Malformed, Outcome);
end;

procedure TPasswordEncryptionTests.TryDecrypt_NoPasses_ReportsMalformed;
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);
  const Changed   = WithNumber(Encrypted, PassesOffset, 0);

  const Outcome = OutcomeOf(Changed, Password);

  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.Malformed, Outcome);
end;

procedure TPasswordEncryptionTests.TryDecrypt_BooleanVariant_AgreesWithOutcomeVariant(const TriedPassword: string;
                                                                                     const RemovedBytes: Integer);
begin
  const Encrypted = TPasswordEncryption.Encrypt(Password, MessageBytes);
  const Tried     = Copy(Encrypted, 0, Length(Encrypted) - RemovedBytes);
  const Limits    = TPasswordHashLimits.ForMessages;

  var Decrypted: TBytes;
  var Outcome: TPasswordDecryptionOutcome;
  const Expected = TPasswordEncryption.TryDecrypt(TriedPassword, Tried, Limits, Decrypted, Outcome);
  const Actual   = TPasswordEncryption.TryDecrypt(TriedPassword, Tried, Decrypted);

  Assert.AreEqual(Expected, Actual);
end;

procedure TPasswordEncryptionTests.TryDecrypt_AnyMessage_FreesNoCopyOfKeyOrPassword;
begin
  const Encrypted     = TPasswordEncryption.Encrypt(Password, MessageBytes);
  const Derived       = DerivedKeys(Password, Encrypted);
  const Key           = Copy(Derived, 0, KeySize);
  const PasswordBytes = TEncoding.UTF8.GetBytes(Password);
  var Decrypted: TBytes;
  var IsAuthentic := False;

  const Decrypt: TProc =
    procedure
    begin
      IsAuthentic := TPasswordEncryption.TryDecrypt(Password, Encrypted, Decrypted);
    end;
  const KeyLeaks      = TFreedMemoryScanner.CountFreedBlocksHolding(Key, Decrypt);
  const PasswordLeaks = TFreedMemoryScanner.CountFreedBlocksHolding(PasswordBytes, Decrypt);

  Assert.IsTrue(IsAuthentic);
  Assert.AreEqual(0, KeyLeaks, 'key');
  Assert.AreEqual(0, PasswordLeaks, 'password');
end;

procedure TPasswordEncryptionTests.EncryptString_ThenTryDecryptString_ReturnsTheText(const Text: string);
begin
  const Encrypted = TPasswordEncryption.EncryptString(Password, Text);

  var Decrypted: string;
  const IsAuthentic = TPasswordEncryption.TryDecryptString(Password, Encrypted, Decrypted);

  Assert.IsTrue(IsAuthentic);
  Assert.AreEqual(Text, Decrypted);
end;

procedure TPasswordEncryptionTests.EncryptString_WithAssociatedData_DecryptsOnlyWithTheSameData;
begin
  const SameId    = TEncoding.UTF8.GetBytes(RecordId);
  const OtherId   = TEncoding.UTF8.GetBytes(OtherRecordId);
  const Encrypted = TPasswordEncryption.EncryptString(Password, Message, SameId);

  var Decrypted: string;
  const OpensWithSame    = TPasswordEncryption.TryDecryptString(Password, Encrypted, Decrypted, SameId);
  const SameText         = Decrypted;
  const OpensWithOther   = TPasswordEncryption.TryDecryptString(Password, Encrypted, Decrypted, OtherId);
  const OpensWithoutData = TPasswordEncryption.TryDecryptString(Password, Encrypted, Decrypted);

  Assert.IsTrue(OpensWithSame, 'same associated data');
  Assert.AreEqual(Message, SameText);
  Assert.IsFalse(OpensWithOther, 'other associated data');
  Assert.IsFalse(OpensWithoutData, 'no associated data');
end;

procedure TPasswordEncryptionTests.TryDecryptString_NotAMessage_ReportsMalformed(const Encrypted: string);
begin
  const Limits = TPasswordHashLimits.ForMessages;

  var Decrypted: string;
  var Outcome: TPasswordDecryptionOutcome;
  const IsDecrypted = TPasswordEncryption.TryDecryptString(Password, Encrypted, Limits, Decrypted, Outcome);

  Assert.IsFalse(IsDecrypted);
  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.Malformed, Outcome);
  Assert.AreEqual('', Decrypted);
end;

procedure TPasswordEncryptionTests.TryDecryptString_PlaintextNotUtf8_ReportsMalformed;
begin
  const Plaintext = TBytes.Create(NotUtf8[0], NotUtf8[1]);
  const Sealed    = TPasswordEncryption.Encrypt(Password, Plaintext);
  const Encrypted = TEncryptionText.EncodeBase64(Sealed);
  const Limits    = TPasswordHashLimits.ForMessages;

  var Decrypted: string;
  var Outcome: TPasswordDecryptionOutcome;
  const IsDecrypted = TPasswordEncryption.TryDecryptString(Password, Encrypted, Limits, Decrypted, Outcome);

  Assert.IsFalse(IsDecrypted);
  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.Malformed, Outcome);
  Assert.AreEqual('', Decrypted);
end;

procedure TPasswordEncryptionTests.TryDecryptString_WrongPassword_ReportsFailedAndEmptyText;
begin
  const Encrypted = TPasswordEncryption.EncryptString(Password, Message);
  const Limits    = TPasswordHashLimits.ForMessages;

  var Decrypted: string;
  var Outcome: TPasswordDecryptionOutcome;
  const IsDecrypted = TPasswordEncryption.TryDecryptString(OtherPassword, Encrypted, Limits, Decrypted, Outcome);

  Assert.IsFalse(IsDecrypted);
  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.Failed, Outcome);
  Assert.AreEqual('', Decrypted);
end;

procedure TPasswordEncryptionTests.TryDecryptString_OwnLimitsBelowParameters_ReportsOutsideLimits;
begin
  const Encrypted = TPasswordEncryption.EncryptString(Password, Message);
  var Limits      := TPasswordHashLimits.ForMessages;
  Limits.MaximumArgon2MemoryKiB := Parameters.MemoryKiB - 1;

  var Decrypted: string;
  var Outcome: TPasswordDecryptionOutcome;
  const IsDecrypted = TPasswordEncryption.TryDecryptString(Password, Encrypted, Limits, Decrypted, Outcome);

  Assert.IsFalse(IsDecrypted);
  Assert.AreEqual<TPasswordDecryptionOutcome>(TPasswordDecryptionOutcome.OutsideLimits, Outcome);
end;

procedure TPasswordEncryptionTests.TryDecryptString_BooleanVariant_AgreesWithOutcomeVariant(
  const TriedPassword: string);
begin
  const Encrypted = TPasswordEncryption.EncryptString(Password, Message);
  const Limits    = TPasswordHashLimits.ForMessages;

  var Decrypted: string;
  var Outcome: TPasswordDecryptionOutcome;
  const Expected = TPasswordEncryption.TryDecryptString(TriedPassword, Encrypted, Limits, Decrypted, Outcome);
  const Actual   = TPasswordEncryption.TryDecryptString(TriedPassword, Encrypted, Decrypted);

  Assert.AreEqual(Expected, Actual);
end;

end.
