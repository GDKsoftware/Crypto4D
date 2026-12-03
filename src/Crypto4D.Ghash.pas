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
    class function LoadHalf(const Block: TAesBlock; const Offset: Integer): UInt64; static;
    class procedure StoreHalf(const Value: UInt64; const Offset: Integer; var Block: TAesBlock); static;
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
  System.Math;

class function TGhash.Create(const HashKey: TAesBlock): TGhash;
begin
  Result.FState := Default(TFieldElement);

  var Multiple := LoadElement(HashKey);
  for var Index := 0 to BitsPerElement - 1 do
  begin
    Result.FKeyMultiples[Index] := Multiple;
    Multiple := MultiplyByX(Multiple);
  end;

  Multiple := Default(TFieldElement);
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
  var Block: TAesBlock;
  StoreHalf(AssociatedDataSize shl 3, 0, Block);
  StoreHalf(CiphertextSize shl 3, BytesPerHalf, Block);

  AbsorbBlock(Block);
end;

function TGhash.Digest: TAesBlock;
begin
  StoreHalf(FState.High, 0, Result);
  StoreHalf(FState.Low, BytesPerHalf, Result);
end;

procedure TGhash.Wipe;
begin
  FillChar(Self, SizeOf(Self), 0);
end;

procedure TGhash.AbsorbBlock(const Block: TAesBlock);
begin
  const Input     = LoadElement(Block);
  const LeftHigh  = FState.High xor Input.High;
  const LeftLow   = FState.Low xor Input.Low;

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

  FState := Product;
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
  Result.High := LoadHalf(Block, 0);
  Result.Low  := LoadHalf(Block, BytesPerHalf);
end;

class function TGhash.LoadHalf(const Block: TAesBlock; const Offset: Integer): UInt64;
begin
  Result := 0;
  for var Index := 0 to BytesPerHalf - 1 do
  begin
    Result := (Result shl BitsPerByte) or Block[Offset + Index];
  end;
end;

class procedure TGhash.StoreHalf(const Value: UInt64; const Offset: Integer; var Block: TAesBlock);
begin
  for var Index := 0 to BytesPerHalf - 1 do
  begin
    const Shift = BitsPerHalf - BitsPerByte - (Index * BitsPerByte);
    Block[Offset + Index] := Byte(Value shr Shift);
  end;
end;

end.
