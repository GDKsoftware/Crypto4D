unit Crypto4D.Aes.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework,
  Crypto4D.Aes;

type
  [TestFixture]
  TAesBlockCipherTests = class
  private
    const
      Fips197Plaintext = '00112233445566778899aabbccddeeff';
      Aes256Key        = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';

    function BlockOf(const Hex: string): TAesBlock;
    function HexOf(const Block: TAesBlock): string;

  public
    [Test]
    [TestCase('Aes128', '000102030405060708090a0b0c0d0e0f,69c4e0d86a7b0430d8cdb78070b4c55a')]
    [TestCase('Aes192', '000102030405060708090a0b0c0d0e0f1011121314151617,dda97ca4864cdfe06eaf70a0ec0d7191')]
    [TestCase('Aes256', '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f,8ea2b7ca516745bfeafc49904b496089')]
    procedure EncryptBlock_Fips197AppendixC_MatchesCiphertext(const Key, Expected: string);

    [Test]
    procedure EncryptQuartet_FourDifferentBlocks_MatchesEncryptBlockPerBlock;

    [Test]
    [TestCase('Empty', '0')]
    [TestCase('OneShort', '15')]
    [TestCase('OneLong', '17')]
    [TestCase('BetweenSizes', '20')]
    [TestCase('TooLong', '33')]
    procedure Create_UnsupportedKeySize_RaisesArgumentError(const KeySize: Integer);

    [Test]
    [TestCase('Aes128', '16,True')]
    [TestCase('Aes192', '24,True')]
    [TestCase('Aes256', '32,True')]
    [TestCase('Empty', '0,False')]
    [TestCase('Sha512Size', '64,False')]
    procedure IsSupportedKeySize_PerSize_ReturnsExpected(const KeySize: Integer; const Expected: Boolean);

    [Test]
    procedure EncryptBlock_AfterWipe_RaisesStateError;

    [Test]
    procedure EncryptBlock_CipherNeverCreated_RaisesStateError;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.TestSupport;

function TAesBlockCipherTests.BlockOf(const Hex: string): TAesBlock;
begin
  const Bytes = TTestSupport.HexToBytes(Hex);
  Move(Bytes[0], Result[0], SizeOf(Result));
end;

function TAesBlockCipherTests.HexOf(const Block: TAesBlock): string;
begin
  var Bytes: TBytes;
  SetLength(Bytes, SizeOf(Block));
  Move(Block[0], Bytes[0], SizeOf(Block));

  Result := TTestSupport.BytesToHex(Bytes);
end;

procedure TAesBlockCipherTests.EncryptBlock_Fips197AppendixC_MatchesCiphertext(const Key, Expected: string);
begin
  const Cipher = TAesBlockCipher.Create(TTestSupport.HexToBytes(Key));

  const Actual = Cipher.EncryptBlock(BlockOf(Fips197Plaintext));

  Assert.AreEqual(Expected, HexOf(Actual));
end;

procedure TAesBlockCipherTests.EncryptQuartet_FourDifferentBlocks_MatchesEncryptBlockPerBlock;
begin
  const Cipher = TAesBlockCipher.Create(TTestSupport.HexToBytes(Aes256Key));
  var Blocks: TAesBlockQuartet;
  for var Index := Low(Blocks) to High(Blocks) do
  begin
    Blocks[Index] := Byte((Index * 37) + 11);
  end;

  const Encrypted = Cipher.EncryptQuartet(Blocks);

  for var BlockIndex := 0 to 3 do
  begin
    var Single: TAesBlock;
    var FromQuartet: TAesBlock;
    Move(Blocks[BlockIndex * SizeOf(TAesBlock)], Single[0], SizeOf(Single));
    Move(Encrypted[BlockIndex * SizeOf(TAesBlock)], FromQuartet[0], SizeOf(FromQuartet));
    const Expected = Cipher.EncryptBlock(Single);

    Assert.AreEqual(HexOf(Expected), HexOf(FromQuartet), Format('block %d', [BlockIndex]));
  end;
end;

procedure TAesBlockCipherTests.Create_UnsupportedKeySize_RaisesArgumentError(const KeySize: Integer);
begin
  var Key: TBytes;
  SetLength(Key, KeySize);

  Assert.WillRaise(
    procedure
    begin
      TAesBlockCipher.Create(Key);
    end,
    ECrypto4DArgumentError);
end;

procedure TAesBlockCipherTests.IsSupportedKeySize_PerSize_ReturnsExpected(const KeySize: Integer;
                                                                          const Expected: Boolean);
begin
  const Actual = TAesBlockCipher.IsSupportedKeySize(KeySize);

  Assert.AreEqual(Expected, Actual);
end;

procedure TAesBlockCipherTests.EncryptBlock_AfterWipe_RaisesStateError;
begin
  var Cipher := TAesBlockCipher.Create(TTestSupport.HexToBytes(Aes256Key));
  const Block = BlockOf(Fips197Plaintext);
  Cipher.Wipe;

  Assert.WillRaise(
    procedure
    begin
      Cipher.EncryptBlock(Block);
    end,
    ECrypto4DStateError);
end;

procedure TAesBlockCipherTests.EncryptBlock_CipherNeverCreated_RaisesStateError;
begin
  const Cipher = Default(TAesBlockCipher);
  const Block  = BlockOf(Fips197Plaintext);

  Assert.WillRaise(
    procedure
    begin
      Cipher.EncryptBlock(Block);
    end,
    ECrypto4DStateError);
end;

end.
