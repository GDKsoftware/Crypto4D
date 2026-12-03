unit Crypto4D.Random.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  TCryptoRandomTests = class
  private
    const
      ManyBytes       = 100000;
      ByteValues      = 256;
      LowestCount     = 200;
      HighestCount    = 600;
      MoreThanOneCall = 40 * 1024 * 1024;
      TailSize        = 1024;
      KeySize         = 32;

  public
    [Test]
    [TestCase('One', '1')]
    [TestCase('Nonce', '12')]
    [TestCase('Key', '32')]
    [TestCase('Large', '100000')]
    procedure Bytes_AnyCount_ReturnsThatManyBytes(const Count: Integer);

    [Test]
    procedure Bytes_ZeroCount_ReturnsEmptyArray;

    [Test]
    procedure Bytes_NegativeCount_RaisesArgumentError;

    [Test]
    procedure Bytes_TwoCalls_ReturnDifferentBytes;

    [Test]
    procedure Bytes_ManyBytes_UsesEveryByteValueAboutEquallyOften;

    [Test]
    procedure Bytes_MoreThanOneSystemCallDelivers_FillsTheWholeArray;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Random,
  Crypto4D.TestSupport;

procedure TCryptoRandomTests.Bytes_AnyCount_ReturnsThatManyBytes(const Count: Integer);
begin
  const Actual = TCryptoRandom.Bytes(Count);

  Assert.AreEqual<NativeInt>(Count, Length(Actual));
end;

procedure TCryptoRandomTests.Bytes_ZeroCount_ReturnsEmptyArray;
begin
  const Actual = TCryptoRandom.Bytes(0);

  Assert.AreEqual<NativeInt>(0, Length(Actual));
end;

procedure TCryptoRandomTests.Bytes_NegativeCount_RaisesArgumentError;
begin
  Assert.WillRaise(
    procedure
    begin
      TCryptoRandom.Bytes(-1);
    end,
    ECrypto4DArgumentError);
end;

procedure TCryptoRandomTests.Bytes_TwoCalls_ReturnDifferentBytes;
begin
  const First  = TCryptoRandom.Bytes(KeySize);
  const Second = TCryptoRandom.Bytes(KeySize);

  Assert.AreNotEqual(TTestSupport.BytesToHex(First), TTestSupport.BytesToHex(Second));
end;

procedure TCryptoRandomTests.Bytes_ManyBytes_UsesEveryByteValueAboutEquallyOften;
begin
  const Sample = TCryptoRandom.Bytes(ManyBytes);

  var Counts: array [Byte] of Integer;
  FillChar(Counts, SizeOf(Counts), 0);
  for var Value in Sample do
  begin
    Inc(Counts[Value]);
  end;

  for var Value := Low(Byte) to High(Byte) do
  begin
    const IsPlausible = ((Counts[Value] >= LowestCount) and (Counts[Value] <= HighestCount));
    Assert.IsTrue(IsPlausible, Format('byte value %d occurs %d times', [Value, Counts[Value]]));
  end;
end;

procedure TCryptoRandomTests.Bytes_MoreThanOneSystemCallDelivers_FillsTheWholeArray;
begin
  const Bytes = TCryptoRandom.Bytes(MoreThanOneCall);

  const Tail = Copy(Bytes, MoreThanOneCall - TailSize, TailSize);
  var Nonzero := 0;
  for var Value in Tail do
  begin
    const IsNonzero = (Value <> 0);
    if IsNonzero then
      Inc(Nonzero);
  end;

  const IsFilled = (Nonzero > (TailSize div 2));
  const Summary  = Format('%d of the last %d bytes are not zero', [Nonzero, TailSize]);
  Assert.IsTrue(IsFilled, Summary);
end;

end.
