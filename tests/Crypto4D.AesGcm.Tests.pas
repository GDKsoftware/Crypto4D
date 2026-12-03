unit Crypto4D.AesGcm.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  TAesGcmTests = class
  private
    const
      KeyHex            = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
      NonceHex          = '0102030405060708090a0b0c';
      LongestRoundTrip  = 200;
      BitsPerByte       = 8;

    function Key: TBytes;
    function Nonce: TBytes;
    function Pattern(const Size: Integer): TBytes;

  public
    [Test]
    procedure Seal_ThenTryOpen_ReturnsThePlaintextForEverySize;

    [Test]
    procedure Seal_AnyPlaintext_IsSixteenBytesLonger;

    [Test]
    procedure TryOpen_AnyFlippedBit_ReturnsFalse;

    [Test]
    procedure TryOpen_OtherAssociatedData_ReturnsFalse;

    [Test]
    procedure TryOpen_OtherNonce_ReturnsFalse;

    [Test]
    procedure TryOpen_OtherKey_ReturnsFalse;

    [Test]
    procedure TryOpen_WrongTag_LeavesPlaintextEmpty;

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('OneByteShort', '15')]
    procedure TryOpen_ShorterThanATag_ReturnsFalse(const Size: Integer);

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('Short', '31')]
    [TestCase('Long', '33')]
    procedure Seal_UnsupportedKeySize_RaisesArgumentError(const KeySize: Integer);

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('Short', '11')]
    [TestCase('Long', '13')]
    [TestCase('BlockSize', '16')]
    procedure Seal_UnsupportedNonceSize_RaisesArgumentError(const NonceSize: Integer);

    [Test]
    procedure TryOpen_UnsupportedNonceSize_RaisesArgumentError;

    [Test]
    procedure TryOpen_UnsupportedKeySize_RaisesArgumentError;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.AesGcm,
  Crypto4D.TestSupport;

function TAesGcmTests.Key: TBytes;
begin
  Result := TTestSupport.HexToBytes(KeyHex);
end;

function TAesGcmTests.Nonce: TBytes;
begin
  Result := TTestSupport.HexToBytes(NonceHex);
end;

function TAesGcmTests.Pattern(const Size: Integer): TBytes;
begin
  SetLength(Result, Size);
  for var Index := 0 to Size - 1 do
  begin
    Result[Index] := Byte((Index * 13) + 5);
  end;
end;

procedure TAesGcmTests.Seal_ThenTryOpen_ReturnsThePlaintextForEverySize;
begin
  const AssociatedData = Pattern(7);
  for var Size := 0 to LongestRoundTrip do
  begin
    const Plaintext = Pattern(Size);
    const Sealed    = TAesGcm.Seal(Key, Nonce, Plaintext, AssociatedData);

    var Opened: TBytes;
    const IsOpened = TAesGcm.TryOpen(Key, Nonce, Sealed, AssociatedData, Opened);

    Assert.IsTrue(IsOpened, Format('size %d', [Size]));
    Assert.AreEqual(TTestSupport.BytesToHex(Plaintext), TTestSupport.BytesToHex(Opened), Format('size %d', [Size]));
  end;
end;

procedure TAesGcmTests.Seal_AnyPlaintext_IsSixteenBytesLonger;
begin
  const Plaintext = Pattern(100);

  const Sealed = TAesGcm.Seal(Key, Nonce, Plaintext, nil);

  Assert.AreEqual<NativeInt>(Length(Plaintext) + TAesGcm.TagSize, Length(Sealed));
end;

procedure TAesGcmTests.TryOpen_AnyFlippedBit_ReturnsFalse;
begin
  const AssociatedData = Pattern(5);
  const Sealed         = TAesGcm.Seal(Key, Nonce, Pattern(40), AssociatedData);

  for var BitIndex := 0 to (Length(Sealed) * BitsPerByte) - 1 do
  begin
    const Damaged = TTestSupport.FlipBit(Sealed, BitIndex);
    var Opened: TBytes;

    const IsOpened = TAesGcm.TryOpen(Key, Nonce, Damaged, AssociatedData, Opened);

    Assert.IsFalse(IsOpened, Format('bit %d', [BitIndex]));
  end;
end;

procedure TAesGcmTests.TryOpen_OtherAssociatedData_ReturnsFalse;
begin
  const Sealed = TAesGcm.Seal(Key, Nonce, Pattern(40), Pattern(5));
  var Opened: TBytes;

  const WithOtherData = TAesGcm.TryOpen(Key, Nonce, Sealed, Pattern(6), Opened);
  const WithoutData   = TAesGcm.TryOpen(Key, Nonce, Sealed, nil, Opened);

  Assert.IsFalse(WithOtherData, 'other associated data');
  Assert.IsFalse(WithoutData, 'no associated data');
end;

procedure TAesGcmTests.TryOpen_OtherNonce_ReturnsFalse;
begin
  const Sealed     = TAesGcm.Seal(Key, Nonce, Pattern(40), nil);
  const OtherNonce = TTestSupport.FlipBit(Nonce, 0);
  var Opened: TBytes;

  const IsOpened = TAesGcm.TryOpen(Key, OtherNonce, Sealed, nil, Opened);

  Assert.IsFalse(IsOpened);
end;

procedure TAesGcmTests.TryOpen_OtherKey_ReturnsFalse;
begin
  const Sealed   = TAesGcm.Seal(Key, Nonce, Pattern(40), nil);
  const OtherKey = TTestSupport.FlipBit(Key, 255);
  var Opened: TBytes;

  const IsOpened = TAesGcm.TryOpen(OtherKey, Nonce, Sealed, nil, Opened);

  Assert.IsFalse(IsOpened);
end;

procedure TAesGcmTests.TryOpen_WrongTag_LeavesPlaintextEmpty;
begin
  const Sealed  = TAesGcm.Seal(Key, Nonce, Pattern(40), nil);
  const Damaged = TTestSupport.FlipBit(Sealed, (Length(Sealed) * BitsPerByte) - 1);
  var Opened    := Pattern(3);

  TAesGcm.TryOpen(Key, Nonce, Damaged, nil, Opened);

  Assert.AreEqual<NativeInt>(0, Length(Opened));
end;

procedure TAesGcmTests.TryOpen_ShorterThanATag_ReturnsFalse(const Size: Integer);
begin
  var Opened: TBytes;

  const IsOpened = TAesGcm.TryOpen(Key, Nonce, Pattern(Size), nil, Opened);

  Assert.IsFalse(IsOpened);
end;

procedure TAesGcmTests.Seal_UnsupportedKeySize_RaisesArgumentError(const KeySize: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TAesGcm.Seal(Pattern(KeySize), Nonce, nil, nil);
    end,
    ECrypto4DArgumentError);
end;

procedure TAesGcmTests.Seal_UnsupportedNonceSize_RaisesArgumentError(const NonceSize: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TAesGcm.Seal(Key, Pattern(NonceSize), nil, nil);
    end,
    ECrypto4DArgumentError);
end;

procedure TAesGcmTests.TryOpen_UnsupportedNonceSize_RaisesArgumentError;
begin
  Assert.WillRaise(
    procedure
    begin
      var Opened: TBytes;
      TAesGcm.TryOpen(Key, Pattern(16), Pattern(32), nil, Opened);
    end,
    ECrypto4DArgumentError);
end;

procedure TAesGcmTests.TryOpen_UnsupportedKeySize_RaisesArgumentError;
begin
  Assert.WillRaise(
    procedure
    begin
      var Opened: TBytes;
      TAesGcm.TryOpen(Pattern(20), Nonce, Pattern(32), nil, Opened);
    end,
    ECrypto4DArgumentError);
end;

end.
