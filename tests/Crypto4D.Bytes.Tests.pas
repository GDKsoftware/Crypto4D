unit Crypto4D.Bytes.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  TByteArraysTests = class
  public
    [Test]
    procedure Wipe_FilledArray_HoldsOnlyZerosAndKeepsItsLength;

    [Test]
    procedure Wipe_SecondReferenceToTheArray_SeesTheZeros;

    [Test]
    procedure Wipe_EmptyArray_DoesNotRaise;

    [Test]
    [TestCase('Equal', '010203,010203,True')]
    [TestCase('BothEmpty', ',,True')]
    [TestCase('FirstByteDiffers', '010203,ff0203,False')]
    [TestCase('LastByteDiffers', '010203,0102ff,False')]
    [TestCase('ShorterLeft', '0102,010203,False')]
    [TestCase('EmptyRight', '01,,False')]
    procedure AreEqual_PerPair_ReturnsExpected(const Left, Right: string; const Expected: Boolean);
  end;

implementation

uses
  Crypto4D.Bytes,
  Crypto4D.TestSupport;

procedure TByteArraysTests.Wipe_FilledArray_HoldsOnlyZerosAndKeepsItsLength;
begin
  const Secret = TBytes.Create(1, 2, 3, 255);

  TByteArrays.Wipe(Secret);

  Assert.AreEqual('00000000', TTestSupport.BytesToHex(Secret));
end;

procedure TByteArraysTests.Wipe_SecondReferenceToTheArray_SeesTheZeros;
begin
  const Secret = TBytes.Create(1, 2, 3);
  const Alias  = Secret;

  TByteArrays.Wipe(Secret);

  Assert.AreEqual('000000', TTestSupport.BytesToHex(Alias));
end;

procedure TByteArraysTests.Wipe_EmptyArray_DoesNotRaise;
begin
  Assert.WillNotRaise(
    procedure
    begin
      TByteArrays.Wipe(nil);
    end);
end;

procedure TByteArraysTests.AreEqual_PerPair_ReturnsExpected(const Left, Right: string; const Expected: Boolean);
begin
  const Actual = TByteArrays.AreEqual(TTestSupport.HexToBytes(Left), TTestSupport.HexToBytes(Right));

  Assert.AreEqual(Expected, Actual);
end;

end.
