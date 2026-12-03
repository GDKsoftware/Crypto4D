unit Crypto4D.UnpaddedBase64.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  TUnpaddedBase64Tests = class
  public
    [Test]
    [TestCase('OneByte', 'f,Zg')]
    [TestCase('TwoBytes', 'fo,Zm8')]
    [TestCase('ThreeBytes', 'foo,Zm9v')]
    [TestCase('FourBytes', 'foob,Zm9vYg')]
    [TestCase('FiveBytes', 'fooba,Zm9vYmE')]
    [TestCase('SixBytes', 'foobar,Zm9vYmFy')]
    procedure Encode_Rfc4648TestVector_MatchesWithoutPadding(const Text, Expected: string);

    [Test]
    [TestCase('OneByte', 'Zg,f')]
    [TestCase('TwoBytes', 'Zm8,fo')]
    [TestCase('ThreeBytes', 'Zm9v,foo')]
    [TestCase('SixBytes', 'Zm9vYmFy,foobar')]
    procedure TryDecode_Rfc4648TestVector_ReturnsTheBytes(const Encoded, Expected: string);

    [Test]
    procedure Encode_EmptyArray_ReturnsEmptyString;

    [Test]
    procedure TryDecode_EmptyString_ReturnsEmptyArray;

    [Test]
    [TestCase('Padding', 'Zg==')]
    [TestCase('ImpossibleLength', 'Zm9vY')]
    [TestCase('Space', 'Zm 9v')]
    [TestCase('UrlAlphabet', 'Zm9-')]
    [TestCase('NonAscii', 'Zm9'#$00E9)]
    [TestCase('LeftoverBitsOfOneByte', 'Zh')]
    [TestCase('LeftoverBitsOfTwoBytes', 'Zm9')]
    procedure TryDecode_InvalidText_ReturnsFalse(const Encoded: string);

    [Test]
    [TestCase('LeftoverBitsOfOneByte', 'Zh,f')]
    [TestCase('LeftoverBitsOfTwoBytes', 'Zm9,fo')]
    [TestCase('NoLeftoverBits', 'Zm8,fo')]
    procedure TryDecodeIgnoringLeftoverBits_AnyLeftoverBits_ReturnsTheBytes(const Encoded, Expected: string);

    [Test]
    procedure TryDecodeIgnoringLeftoverBits_CharacterOutsideAlphabet_ReturnsFalse;

    [Test]
    procedure EncodeAndTryDecode_EveryLengthAndBothAlphabets_RoundTrip;

    [Test]
    procedure Encode_BcryptAlphabet_MapsZeroBitsToDot;

    [Test]
    procedure TryDecode_EveryCharacter_AcceptsExactlyTheAlphabet;

    [Test]
    procedure Encode_EveryValue_GivesTheCharacterAtThatPosition;
  end;

implementation

uses
  Crypto4D.UnpaddedBase64,
  Crypto4D.TestSupport;

procedure TUnpaddedBase64Tests.Encode_Rfc4648TestVector_MatchesWithoutPadding(const Text, Expected: string);
begin
  const Bytes = TEncoding.ASCII.GetBytes(Text);

  const Actual = TUnpaddedBase64.Encode(Bytes, TUnpaddedBase64.StandardAlphabet);

  Assert.AreEqual(Expected, Actual);
end;

procedure TUnpaddedBase64Tests.TryDecode_Rfc4648TestVector_ReturnsTheBytes(const Encoded, Expected: string);
begin
  var Bytes: TBytes;

  const IsDecoded = TUnpaddedBase64.TryDecode(Encoded, TUnpaddedBase64.StandardAlphabet, Bytes);

  Assert.IsTrue(IsDecoded);
  Assert.AreEqual(Expected, TEncoding.ASCII.GetString(Bytes));
end;

procedure TUnpaddedBase64Tests.Encode_EmptyArray_ReturnsEmptyString;
begin
  const Actual = TUnpaddedBase64.Encode(nil, TUnpaddedBase64.StandardAlphabet);

  Assert.AreEqual('', Actual);
end;

procedure TUnpaddedBase64Tests.TryDecode_EmptyString_ReturnsEmptyArray;
begin
  var Bytes: TBytes;

  const IsDecoded = TUnpaddedBase64.TryDecode('', TUnpaddedBase64.StandardAlphabet, Bytes);

  Assert.IsTrue(IsDecoded);
  Assert.AreEqual<NativeInt>(0, Length(Bytes));
end;

procedure TUnpaddedBase64Tests.TryDecode_InvalidText_ReturnsFalse(const Encoded: string);
begin
  var Bytes: TBytes;

  const IsDecoded = TUnpaddedBase64.TryDecode(Encoded, TUnpaddedBase64.StandardAlphabet, Bytes);

  Assert.IsFalse(IsDecoded);
  Assert.AreEqual<NativeInt>(0, Length(Bytes));
end;

procedure TUnpaddedBase64Tests.TryDecodeIgnoringLeftoverBits_AnyLeftoverBits_ReturnsTheBytes(const Encoded,
                                                                                             Expected: string);
begin
  var Bytes: TBytes;

  const IsDecoded = TUnpaddedBase64.TryDecodeIgnoringLeftoverBits(Encoded, TUnpaddedBase64.StandardAlphabet, Bytes);

  Assert.IsTrue(IsDecoded);
  Assert.AreEqual(Expected, TEncoding.ASCII.GetString(Bytes));
end;

procedure TUnpaddedBase64Tests.TryDecodeIgnoringLeftoverBits_CharacterOutsideAlphabet_ReturnsFalse;
begin
  var Bytes: TBytes;

  const IsDecoded = TUnpaddedBase64.TryDecodeIgnoringLeftoverBits('Zm9-', TUnpaddedBase64.StandardAlphabet, Bytes);

  Assert.IsFalse(IsDecoded);
end;

procedure TUnpaddedBase64Tests.EncodeAndTryDecode_EveryLengthAndBothAlphabets_RoundTrip;
begin
  for var Alphabet in [TUnpaddedBase64.StandardAlphabet, TUnpaddedBase64.BcryptAlphabet] do
  begin
    for var Size := 0 to 64 do
    begin
      var Original: TBytes;
      SetLength(Original, Size);
      for var Index := 0 to Size - 1 do
      begin
        Original[Index] := Byte(255 - (Index * 7));
      end;

      const Encoded = TUnpaddedBase64.Encode(Original, Alphabet);
      var Decoded: TBytes;
      const IsDecoded = TUnpaddedBase64.TryDecode(Encoded, Alphabet, Decoded);

      Assert.IsTrue(IsDecoded, Format('size %d', [Size]));
      Assert.AreEqual(TTestSupport.BytesToHex(Original), TTestSupport.BytesToHex(Decoded), Format('size %d', [Size]));
    end;
  end;
end;

procedure TUnpaddedBase64Tests.Encode_BcryptAlphabet_MapsZeroBitsToDot;
begin
  const Zeros = TBytes.Create(0, 0, 0);

  const Actual = TUnpaddedBase64.Encode(Zeros, TUnpaddedBase64.BcryptAlphabet);

  Assert.AreEqual('....', Actual);
end;

procedure TUnpaddedBase64Tests.TryDecode_EveryCharacter_AcceptsExactlyTheAlphabet;
begin
  var Mismatches := 0;
  for var Alphabet in [TUnpaddedBase64.StandardAlphabet, TUnpaddedBase64.BcryptAlphabet] do
  begin
    for var Code := 0 to High(Word) do
    begin
      const Character = Char(Code);
      const Expected  = Alphabet.IndexOf(Character);
      const Encoded   = string(Character) + Alphabet[1];
      var Decoded: TBytes;
      const IsDecoded = TUnpaddedBase64.TryDecode(Encoded, Alphabet, Decoded);

      const ShouldDecode = (Expected >= 0);
      var IsRight        := (IsDecoded = ShouldDecode);
      if IsDecoded and ShouldDecode then
        IsRight := (Decoded[0] shr 2 = Expected);
      if not IsRight then
        Inc(Mismatches);
    end;
  end;

  Assert.AreEqual(0, Mismatches);
end;

procedure TUnpaddedBase64Tests.Encode_EveryValue_GivesTheCharacterAtThatPosition;
begin
  var Mismatches := 0;
  for var Alphabet in [TUnpaddedBase64.StandardAlphabet, TUnpaddedBase64.BcryptAlphabet] do
  begin
    for var Value := 0 to 63 do
    begin
      const Bytes    = TBytes.Create(Byte(Value shl 2));
      const Expected = Alphabet[Value + 1] + Alphabet[1];

      const Encoded = TUnpaddedBase64.Encode(Bytes, Alphabet);

      const IsRight = (Encoded = Expected);
      if not IsRight then
        Inc(Mismatches);
    end;
  end;

  Assert.AreEqual(0, Mismatches);
end;

end.
