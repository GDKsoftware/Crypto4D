unit Crypto4D.Ghash;

interface

uses
  System.SysUtils,
  Crypto4D.Aes;

type
  /// <summary>
  ///   The GHASH function of GCM (NIST SP 800-38D). Every multiplication reads the same memory and runs the
  ///   same instructions, whatever the hash key or the data.
  ///   This is a building block of TAesGcm; GHASH on its own is not a message authentication code.
  /// </summary>
  TGhash = record
  private
    type
      TFieldElement = record
        High: UInt64;
        Low: UInt64;
      end;

    const
      BlockSize      = 16;
      BitsPerElement = 128;
      BitsPerHalf    = 64;
      BytesPerHalf   = 8;
      BitsPerByte    = 8;
      ReductionBits  = UInt64($E100000000000000);

    var
      FKeyMultiples: array [0 .. BitsPerElement - 1] of TFieldElement;
      FState: TFieldElement;

    class function LoadElement(const Block: TAesBlock): TFieldElement; static;
    class function BlockOf(const High, Low: UInt64): TAesBlock; static;
    class function MultiplyByX(const Element: TFieldElement): TFieldElement; static;
    class function MaskOfBit(const Bit: UInt64): UInt64; static; inline;
    procedure AbsorbBlock(const Block: TAesBlock);

  public
    /// <summary>
    ///   Starts a GHASH computation.
    /// </summary>
    /// <param name="HashKey">The hash subkey H: the encryption of a block of zeros.</param>
    class function Create(const HashKey: TAesBlock): TGhash; static;

    /// <summary>
    ///   Absorbs the first Count bytes of Data. A last block that is not full is padded with zeros, so call
    ///   this once for the associated data and once for the ciphertext.
    /// </summary>
    procedure Update(const Data: TBytes; const Count: NativeInt);

    /// <summary>
    ///   Absorbs the closing block with the bit lengths of the associated data and of the ciphertext.
    /// </summary>
    /// <param name="AssociatedDataSize">Size of the associated data in bytes.</param>
    /// <param name="CiphertextSize">Size of the ciphertext in bytes.</param>
    procedure UpdateLengths(const AssociatedDataSize, CiphertextSize: UInt64);

    /// <summary>
    ///   The hash of everything absorbed so far.
    /// </summary>
    function Digest: TAesBlock;

    /// <summary>
    ///   Overwrites the key and the state with zeros.
    /// </summary>
    procedure Wipe;
  end;

implementation

uses
  System.Math,
  Crypto4D.ByteOrder;

class function TGhash.Create(const HashKey: TAesBlock): TGhash;
begin
  Result.FState := Default(TFieldElement);

  var Multiple := LoadElement(HashKey);
  var Next: TFieldElement;
  for var Index := 0 to BitsPerElement - 1 do
  begin
    Result.FKeyMultiples[Index] := Multiple;
    Next     := MultiplyByX(Multiple);
    Multiple := Next;
  end;

  Multiple := Default(TFieldElement);
  Next     := Default(TFieldElement);
end;

procedure TGhash.Update(const Data: TBytes; const Count: NativeInt);
begin
  var Offset: NativeInt := 0;
  while Offset < Count do
  begin
    const ChunkSize = Integer(Min(Count - Offset, BlockSize));
    var Block := Default(TAesBlock);
    Move(Data[Offset], Block[0], ChunkSize);
    AbsorbBlock(Block);

    Inc(Offset, ChunkSize);
  end;
end;

procedure TGhash.UpdateLengths(const AssociatedDataSize, CiphertextSize: UInt64);
begin
  const AssociatedDataBits = AssociatedDataSize * BitsPerByte;
  const CiphertextBits     = CiphertextSize * BitsPerByte;
  const Block              = BlockOf(AssociatedDataBits, CiphertextBits);

  AbsorbBlock(Block);
end;

function TGhash.Digest: TAesBlock;
begin
  Result := BlockOf(FState.High, FState.Low);
end;

procedure TGhash.Wipe;
begin
  FillChar(Self, SizeOf(Self), 0);
end;

procedure TGhash.AbsorbBlock(const Block: TAesBlock);
begin
  const Input    = LoadElement(Block);
  const LeftHigh = FState.High xor Input.High;
  const LeftLow  = FState.Low xor Input.Low;

  var Product := Default(TFieldElement);
  for var Index := 0 to BitsPerHalf - 1 do
  begin
    const Shift    = BitsPerHalf - 1 - Index;
    const HighMask = MaskOfBit((LeftHigh shr Shift) and 1);
    const LowMask  = MaskOfBit((LeftLow shr Shift) and 1);

    Product.High := Product.High xor
                    (HighMask and FKeyMultiples[Index].High) xor
                    (LowMask and FKeyMultiples[Index + BitsPerHalf].High);
    Product.Low  := Product.Low xor
                    (HighMask and FKeyMultiples[Index].Low) xor
                    (LowMask and FKeyMultiples[Index + BitsPerHalf].Low);
  end;

  FState  := Product;
  Product := Default(TFieldElement);
end;

class function TGhash.MaskOfBit(const Bit: UInt64): UInt64;
begin
  Result := UInt64(-Int64(Bit));
end;

class function TGhash.MultiplyByX(const Element: TFieldElement): TFieldElement;
begin
  const CarryMask = MaskOfBit(Element.Low and 1);

  Result.Low  := (Element.Low shr 1) or (Element.High shl (BitsPerHalf - 1));
  Result.High := (Element.High shr 1) xor (CarryMask and ReductionBits);
end;

class function TGhash.LoadElement(const Block: TAesBlock): TFieldElement;
begin
  Result.High := TByteOrder.LoadBigEndian64(Block, 0);
  Result.Low  := TByteOrder.LoadBigEndian64(Block, BytesPerHalf);
end;

class function TGhash.BlockOf(const High, Low: UInt64): TAesBlock;
begin
  TByteOrder.StoreBigEndian64(High, Result, 0);
  TByteOrder.StoreBigEndian64(Low, Result, BytesPerHalf);
end;

end.
