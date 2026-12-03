unit Crypto4D.Aes256GcmEncryption.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  TAes256GcmEncryptionTests = class
  private
    const
      Message        = 'The quick brown fox jumps over the lazy dog';
      UnicodeMessage = 'Wachtwoord: p'#$00E4'ssw'#$00F6'rd '#$5BC6#$7801' '#$D83D#$DD11;
      LongTextLength = 5000;
      BitsPerByte    = 8;
      RecordId       = 'record 42';
      OtherRecordId  = 'record 43';
      LineBreakAt    = 4;
      NotUtf8: array [0 .. 1] of Byte = ($FF, $FE);

    var
      FKey: TBytes;

    function MessageBytes: TBytes;

  public
    [Setup]
    procedure Setup;

    [Test]
    procedure GenerateKey_TwoCalls_ReturnDifferentKeysOf32Bytes;

    [Test]
    procedure Encrypt_ThenTryDecrypt_ReturnsThePlaintext;

    [Test]
    procedure Encrypt_EmptyPlaintext_DecryptsToEmpty;

    [Test]
    procedure Encrypt_AnyPlaintext_Is28BytesLonger;

    [Test]
    procedure Encrypt_SamePlaintextTwice_GivesDifferentMessages;

    [Test]
    procedure Encrypt_WithAssociatedData_DecryptsOnlyWithTheSameData;

    [Test]
    procedure TryDecrypt_AnyFlippedBit_ReturnsFalse;

    [Test]
    procedure TryDecrypt_OtherKey_ReturnsFalse;

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('NonceOnly', '12')]
    [TestCase('OneByteShort', '27')]
    procedure TryDecrypt_TooShort_ReturnsFalse(const Size: Integer);

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('Aes128', '16')]
    [TestCase('Aes192', '24')]
    [TestCase('TooLong', '33')]
    procedure Encrypt_KeyNotOf32Bytes_RaisesArgumentError(const KeySize: Integer);

    [Test]
    procedure TryDecrypt_KeyNotOf32Bytes_RaisesArgumentError;

    [Test]
    procedure TryDecryptString_KeyNotOf32BytesAndTextNotBase64_RaisesArgumentError;

    [Test]
    [TestCase('Empty', '')]
    [TestCase('Ascii', Message)]
    [TestCase('Unicode', UnicodeMessage)]
    procedure EncryptString_ThenTryDecryptString_ReturnsTheText(const Text: string);

    [Test]
    procedure EncryptString_LongText_HasNoLineBreaks;

    [Test]
    [TestCase('Empty', '')]
    [TestCase('NotBase64', 'this is not an encrypted message!')]
    [TestCase('TooShort', 'QUJDRA==')]
    [TestCase('ValidBase64OfRandomBytes', 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJw==')]
    procedure TryDecryptString_NotAnEncryptedMessage_ReturnsFalse(const Encrypted: string);

    [Test]
    procedure TryDecryptString_MessageWithLineBreak_ReturnsFalse;

    [Test]
    procedure TryDecryptString_PlaintextNotUtf8_ReturnsFalseAndEmptyText;

    [Test]
    procedure TryDecryptString_OtherKey_ReturnsFalseAndEmptyText;

    [Test]
    procedure EncryptString_WithAssociatedData_DecryptsOnlyWithTheSameData;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Aes,
  Crypto4D.Aes256GcmEncryption,
  Crypto4D.EncryptionText,
  Crypto4D.TestSupport;

procedure TAes256GcmEncryptionTests.Setup;
begin
  FKey := TAes256GcmEncryption.GenerateKey;
end;

function TAes256GcmEncryptionTests.MessageBytes: TBytes;
begin
  Result := TEncoding.UTF8.GetBytes(Message);
end;

procedure TAes256GcmEncryptionTests.GenerateKey_TwoCalls_ReturnDifferentKeysOf32Bytes;
begin
  const First  = TAes256GcmEncryption.GenerateKey;
  const Second = TAes256GcmEncryption.GenerateKey;

  Assert.AreEqual<NativeInt>(TAes256GcmEncryption.KeySize, Length(First));
  Assert.AreEqual<NativeInt>(TAes256GcmEncryption.KeySize, Length(Second));
  Assert.AreNotEqual(TTestSupport.BytesToHex(First), TTestSupport.BytesToHex(Second));
end;

procedure TAes256GcmEncryptionTests.Encrypt_ThenTryDecrypt_ReturnsThePlaintext;
begin
  const Encrypted = TAes256GcmEncryption.Encrypt(FKey, MessageBytes);

  var Decrypted: TBytes;
  const IsDecrypted = TAes256GcmEncryption.TryDecrypt(FKey, Encrypted, Decrypted);

  Assert.IsTrue(IsDecrypted);
  Assert.AreEqual(Message, TEncoding.UTF8.GetString(Decrypted));
end;

procedure TAes256GcmEncryptionTests.Encrypt_EmptyPlaintext_DecryptsToEmpty;
begin
  const Encrypted = TAes256GcmEncryption.Encrypt(FKey, nil);

  var Decrypted: TBytes;
  const IsDecrypted = TAes256GcmEncryption.TryDecrypt(FKey, Encrypted, Decrypted);

  Assert.IsTrue(IsDecrypted);
  Assert.AreEqual<NativeInt>(0, Length(Decrypted));
end;

procedure TAes256GcmEncryptionTests.Encrypt_AnyPlaintext_Is28BytesLonger;
begin
  const Plaintext = MessageBytes;

  const Encrypted = TAes256GcmEncryption.Encrypt(FKey, Plaintext);

  Assert.AreEqual<NativeInt>(Length(Plaintext) + TAes256GcmEncryption.Overhead, Length(Encrypted));
end;

procedure TAes256GcmEncryptionTests.Encrypt_SamePlaintextTwice_GivesDifferentMessages;
begin
  const First  = TAes256GcmEncryption.Encrypt(FKey, MessageBytes);
  const Second = TAes256GcmEncryption.Encrypt(FKey, MessageBytes);

  Assert.AreNotEqual(TTestSupport.BytesToHex(First), TTestSupport.BytesToHex(Second));
end;

procedure TAes256GcmEncryptionTests.Encrypt_WithAssociatedData_DecryptsOnlyWithTheSameData;
begin
  const SameId    = TEncoding.UTF8.GetBytes(RecordId);
  const OtherId   = TEncoding.UTF8.GetBytes(OtherRecordId);
  const Encrypted = TAes256GcmEncryption.Encrypt(FKey, MessageBytes, SameId);
  var Decrypted: TBytes;

  const WithSameData  = TAes256GcmEncryption.TryDecrypt(FKey, Encrypted, Decrypted, SameId);
  const WithOtherData = TAes256GcmEncryption.TryDecrypt(FKey, Encrypted, Decrypted, OtherId);
  const WithoutData   = TAes256GcmEncryption.TryDecrypt(FKey, Encrypted, Decrypted);

  Assert.IsTrue(WithSameData, 'same associated data');
  Assert.IsFalse(WithOtherData, 'other associated data');
  Assert.IsFalse(WithoutData, 'no associated data');
end;

procedure TAes256GcmEncryptionTests.TryDecrypt_AnyFlippedBit_ReturnsFalse;
begin
  const Encrypted = TAes256GcmEncryption.Encrypt(FKey, MessageBytes);

  for var BitIndex := 0 to (Length(Encrypted) * BitsPerByte) - 1 do
  begin
    const Damaged = TTestSupport.FlipBit(Encrypted, BitIndex);
    var Decrypted: TBytes;

    const IsDecrypted = TAes256GcmEncryption.TryDecrypt(FKey, Damaged, Decrypted);

    Assert.IsFalse(IsDecrypted, Format('bit %d', [BitIndex]));
  end;
end;

procedure TAes256GcmEncryptionTests.TryDecrypt_OtherKey_ReturnsFalse;
begin
  const Encrypted = TAes256GcmEncryption.Encrypt(FKey, MessageBytes);
  const OtherKey  = TAes256GcmEncryption.GenerateKey;
  var Decrypted: TBytes;

  const IsDecrypted = TAes256GcmEncryption.TryDecrypt(OtherKey, Encrypted, Decrypted);

  Assert.IsFalse(IsDecrypted);
  Assert.AreEqual<NativeInt>(0, Length(Decrypted));
end;

procedure TAes256GcmEncryptionTests.TryDecrypt_TooShort_ReturnsFalse(const Size: Integer);
begin
  var TooShort: TBytes;
  SetLength(TooShort, Size);
  var Decrypted: TBytes;

  const IsDecrypted = TAes256GcmEncryption.TryDecrypt(FKey, TooShort, Decrypted);

  Assert.IsFalse(IsDecrypted);
end;

procedure TAes256GcmEncryptionTests.Encrypt_KeyNotOf32Bytes_RaisesArgumentError(const KeySize: Integer);
begin
  var WrongKey: TBytes;
  SetLength(WrongKey, KeySize);

  Assert.WillRaise(
    procedure
    begin
      TAes256GcmEncryption.Encrypt(WrongKey, MessageBytes);
    end,
    ECrypto4DArgumentError);
end;

procedure TAes256GcmEncryptionTests.TryDecrypt_KeyNotOf32Bytes_RaisesArgumentError;
begin
  const Encrypted = TAes256GcmEncryption.Encrypt(FKey, MessageBytes);
  const WrongKey  = Copy(FKey, 0, TAesBlockCipher.Aes128KeySize);

  Assert.WillRaise(
    procedure
    begin
      var Decrypted: TBytes;
      TAes256GcmEncryption.TryDecrypt(WrongKey, Encrypted, Decrypted);
    end,
    ECrypto4DArgumentError);
end;

procedure TAes256GcmEncryptionTests.TryDecryptString_KeyNotOf32BytesAndTextNotBase64_RaisesArgumentError;
begin
  const WrongKey = Copy(FKey, 0, TAesBlockCipher.Aes128KeySize);

  Assert.WillRaise(
    procedure
    begin
      var Decrypted: string;
      TAes256GcmEncryption.TryDecryptString(WrongKey, 'not Base64', Decrypted);
    end,
    ECrypto4DArgumentError);
end;

procedure TAes256GcmEncryptionTests.EncryptString_ThenTryDecryptString_ReturnsTheText(const Text: string);
begin
  const Encrypted = TAes256GcmEncryption.EncryptString(FKey, Text);

  var Decrypted: string;
  const IsDecrypted = TAes256GcmEncryption.TryDecryptString(FKey, Encrypted, Decrypted);

  Assert.IsTrue(IsDecrypted);
  Assert.AreEqual(Text, Decrypted);
end;

procedure TAes256GcmEncryptionTests.EncryptString_LongText_HasNoLineBreaks;
begin
  const LongText = StringOfChar('x', LongTextLength);

  const Encrypted = TAes256GcmEncryption.EncryptString(FKey, LongText);

  Assert.IsFalse(Encrypted.Contains(#13), 'carriage return');
  Assert.IsFalse(Encrypted.Contains(#10), 'line feed');
end;

procedure TAes256GcmEncryptionTests.TryDecryptString_NotAnEncryptedMessage_ReturnsFalse(const Encrypted: string);
begin
  var Decrypted: string;

  const IsDecrypted = TAes256GcmEncryption.TryDecryptString(FKey, Encrypted, Decrypted);

  Assert.IsFalse(IsDecrypted);
end;

procedure TAes256GcmEncryptionTests.TryDecryptString_MessageWithLineBreak_ReturnsFalse;
begin
  const Encrypted     = TAes256GcmEncryption.EncryptString(FKey, Message);
  const WithLineBreak = Encrypted.Insert(LineBreakAt, sLineBreak);

  var Decrypted: string;
  const IsDecrypted = TAes256GcmEncryption.TryDecryptString(FKey, WithLineBreak, Decrypted);

  Assert.IsFalse(IsDecrypted);
end;

procedure TAes256GcmEncryptionTests.TryDecryptString_PlaintextNotUtf8_ReturnsFalseAndEmptyText;
begin
  const Plaintext = TBytes.Create(NotUtf8[0], NotUtf8[1]);
  const Sealed    = TAes256GcmEncryption.Encrypt(FKey, Plaintext);
  const Encrypted = TEncryptionText.EncodeBase64(Sealed);

  var Decrypted   := Message;
  var IsDecrypted := True;
  Assert.WillNotRaise(
    procedure
    begin
      IsDecrypted := TAes256GcmEncryption.TryDecryptString(FKey, Encrypted, Decrypted);
    end);

  Assert.IsFalse(IsDecrypted);
  Assert.AreEqual('', Decrypted);
end;

procedure TAes256GcmEncryptionTests.TryDecryptString_OtherKey_ReturnsFalseAndEmptyText;
begin
  const Encrypted = TAes256GcmEncryption.EncryptString(FKey, Message);
  const OtherKey  = TAes256GcmEncryption.GenerateKey;
  var Decrypted   := Message;

  const IsDecrypted = TAes256GcmEncryption.TryDecryptString(OtherKey, Encrypted, Decrypted);

  Assert.IsFalse(IsDecrypted);
  Assert.AreEqual('', Decrypted);
end;

procedure TAes256GcmEncryptionTests.EncryptString_WithAssociatedData_DecryptsOnlyWithTheSameData;
begin
  const SameId    = TEncoding.UTF8.GetBytes(RecordId);
  const OtherId   = TEncoding.UTF8.GetBytes(OtherRecordId);
  const Encrypted = TAes256GcmEncryption.EncryptString(FKey, Message, SameId);

  var Decrypted: string;
  const OpensWithSame    = TAes256GcmEncryption.TryDecryptString(FKey, Encrypted, Decrypted, SameId);
  const SameText         = Decrypted;
  const OpensWithOther   = TAes256GcmEncryption.TryDecryptString(FKey, Encrypted, Decrypted, OtherId);
  const OpensWithoutData = TAes256GcmEncryption.TryDecryptString(FKey, Encrypted, Decrypted);

  Assert.IsTrue(OpensWithSame, 'same associated data');
  Assert.AreEqual(Message, SameText);
  Assert.IsFalse(OpensWithOther, 'other associated data');
  Assert.IsFalse(OpensWithoutData, 'no associated data');
end;

end.
