unit Crypto4D.Base64Url.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  TBase64UrlTests = class
  private
    const
      SizeMessage = 'Size %d';

  public
    [Test]
    [TestCase('Empty', ',')]
    [TestCase('OneByte', 'f,Zg')]
    [TestCase('TwoBytes', 'fo,Zm8')]
    [TestCase('ThreeBytes', 'foo,Zm9v')]
    [TestCase('FourBytes', 'foob,Zm9vYg')]
    [TestCase('FiveBytes', 'fooba,Zm9vYmE')]
    [TestCase('SixBytes', 'foobar,Zm9vYmFy')]
    procedure EncodeAndTryDecode_Rfc4648TestVector_MatchWithoutPadding(const Text, Encoded: string);

    [Test]
    [TestCase('Values62And63', 'fbff,-_8')]
    [TestCase('AllBitsSet', 'ffffff,____')]
    [TestCase('Rfc7515Header', '7b22616c67223a225253323536227d,eyJhbGciOiJSUzI1NiJ9')]
    procedure EncodeAndTryDecode_UrlSafeCharacters_RoundTrip(const Hex, Encoded: string);

    [Test]
    [TestCase('PaddingOfOneByte', 'Zg==')]
    [TestCase('PaddingOfTwoBytes', 'Zm8=')]
    [TestCase('PaddingAfterGroup', 'Zm9v====')]
    [TestCase('StandardPlus', 'Zm9+')]
    [TestCase('StandardSlash', 'Zm9/')]
    [TestCase('Space', 'Zm 9v')]
    [TestCase('LineBreak', 'Zm9v'#10'YmFy')]
    [TestCase('Dot', 'Zm9v.')]
    [TestCase('NonAscii', 'Zm9'#$00E9)]
    [TestCase('ImpossibleLength', 'Zm9vY')]
    [TestCase('LeftoverBitsOfOneByte', 'Zh')]
    [TestCase('LeftoverBitsOfTwoBytes', 'Zm9')]
    procedure TryDecode_NotStrictBase64Url_ReturnsFalse(const Encoded: string);

    [Test]
    procedure EncodeAndTryDecode_EveryLength_RoundTrip;
  end;

implementation

uses
  Crypto4D.Base64Url,
  Crypto4D.TestSupport;

procedure TBase64UrlTests.EncodeAndTryDecode_Rfc4648TestVector_MatchWithoutPadding(const Text, Encoded: string);
begin
  const Bytes = TEncoding.ASCII.GetBytes(Text);

  const ActualEncoded = TBase64Url.Encode(Bytes);
  var Decoded: TBytes;
  const IsDecoded = TBase64Url.TryDecode(Encoded, Decoded);

  Assert.AreEqual(Encoded, ActualEncoded);
  Assert.IsTrue(IsDecoded);
  Assert.AreEqual(Text, TEncoding.ASCII.GetString(Decoded));
end;

procedure TBase64UrlTests.EncodeAndTryDecode_UrlSafeCharacters_RoundTrip(const Hex, Encoded: string);
begin
  const Bytes = TTestSupport.HexToBytes(Hex);

  const ActualEncoded = TBase64Url.Encode(Bytes);
  var Decoded: TBytes;
  const IsDecoded = TBase64Url.TryDecode(Encoded, Decoded);

  Assert.AreEqual(Encoded, ActualEncoded);
  Assert.IsTrue(IsDecoded);
  Assert.AreEqual(Hex, TTestSupport.BytesToHex(Decoded));
end;

procedure TBase64UrlTests.TryDecode_NotStrictBase64Url_ReturnsFalse(const Encoded: string);
begin
  var Decoded: TBytes;

  const IsDecoded = TBase64Url.TryDecode(Encoded, Decoded);

  Assert.IsFalse(IsDecoded);
  Assert.AreEqual<NativeInt>(0, Length(Decoded));
end;

procedure TBase64UrlTests.EncodeAndTryDecode_EveryLength_RoundTrip;
begin
  for var Size := 0 to 70 do
  begin
    var Original: TBytes;
    SetLength(Original, Size);
    for var Index := 0 to Size - 1 do
    begin
      Original[Index] := Byte(251 - (Index * 13));
    end;

    const Encoded = TBase64Url.Encode(Original);
    var Decoded: TBytes;
    const IsDecoded = TBase64Url.TryDecode(Encoded, Decoded);

    Assert.IsTrue(IsDecoded, Format(SizeMessage, [Size]));
    Assert.AreEqual(TTestSupport.BytesToHex(Original), TTestSupport.BytesToHex(Decoded), Format(SizeMessage, [Size]));
  end;
end;

end.
