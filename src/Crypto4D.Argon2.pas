unit Crypto4D.Argon2;

interface

uses
  System.SysUtils,
  Crypto4D.Bits64,
  Crypto4D.Argon2.Variant,
  Crypto4D.Argon2.Parameters;

type
  /// <summary>
  ///   The memory-hard function Argon2, version 1.3 (RFC 9106). This is the raw function with bytes in and bytes
  ///   out; TPasswordHash builds password hash strings on top of it.
  /// </summary>
  TArgon2 = class
  private
    type
      TBlock = array [0 .. 127] of UInt64;

    const
      WordsPerBlock         = 128;
      BytesPerBlock         = 1024;
      BytesPerWord          = 8;
      SlicesPerPass         = 4;
      VersionNumber         = $13;
      SeedDigestSize        = 64;
      ChainedDigestSize     = 32;
      LaneSeedBlockCount    = 2;
      LaneSeedNumberCount   = 2;
      SeedNumberCount       = 6;
      SeedBytesCount        = 4;
      NumberSize            = 4;
      HalfWordBits          = 32;
      LowHalf               = UInt64($FFFFFFFF);
      RegistersPerRow       = 8;
      WordsPerRegister      = 2;
      WordsPerRow           = RegistersPerRow * WordsPerRegister;
      AddressPassIndex      = 0;
      AddressLaneIndex      = 1;
      AddressSliceIndex     = 2;
      AddressBlocksIndex    = 3;
      AddressPassCountIndex = 4;
      AddressVariantIndex   = 5;
      AddressCounterIndex   = 6;

    var
      FVariant: TArgon2Variant;
      FMemoryKiB: Integer;
      FPassCount: Integer;
      FLaneCount: Integer;
      FLaneLength: Integer;
      FSegmentLength: Integer;
      FBlockCount: Integer;
      FMemory: TArray<UInt64>;

    class procedure GuardArguments(const Variant: TArgon2Variant;
                                   const Salt: TBytes;
                                   const Parameters: TArgon2Parameters;
                                   const OutputSize: Integer); static;
    class function SeedInputSize(const Password, Salt, Secret, AssociatedData: TBytes): NativeInt; static;
    class function PutLengthPrefixed(var Buffer: TBytes;
                                     const Offset: NativeInt;
                                     const Value: TBytes): NativeInt; static;
    class function VariableLengthHash(const Input: TBytes; const OutputSize: Integer): TBytes; static;
    class function ChainedDigests(const Prefixed: TBytes; const OutputSize: Integer): TBytes; static;
    class procedure CompressBlocks(const Left, Right: TBlock; var Target: TBlock); static;
    class procedure PermuteBlock(var Block: TBlock); static;
    class procedure Permute(var A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P: UInt64); static;
    class procedure Mix(var A, B, C, D: UInt64); static; inline;

    constructor Create(const Variant: TArgon2Variant; const Parameters: TArgon2Parameters);
    function SeedDigest(const Password, Salt, Secret, AssociatedData: TBytes; const OutputSize: Integer): TBytes;
    procedure SeedLanes(const Seed: TBytes);
    procedure StoreBlock(const Bytes: TBytes; const BlockIndex: Integer);
    procedure FillMemory;
    procedure FillSegment(const Pass, Slice, Lane: Integer);
    function UsesIndependentAddressing(const Pass, Slice: Integer): Boolean;
    procedure NextAddresses(var Input, Addresses: TBlock);
    function ReferenceIndex(const Pass, Slice, Index: Integer;
                            const Selector: UInt32;
                            const IsSameLane: Boolean): Integer;
    procedure CompressInto(const Previous, Reference, Current: Integer; const KeepsOldContent: Boolean);
    function FinalBlock: TBytes;
    procedure Wipe;

  public
    const
      MinimumSaltSize   = 8;
      MinimumOutputSize = 4;

    /// <summary>
    ///   Computes Argon2.
    /// </summary>
    /// <param name="Variant">Argon2id for passwords.</param>
    /// <param name="Password">The password or other secret input; may be empty.</param>
    /// <param name="Salt">At least 8 bytes; 16 random bytes are recommended.</param>
    /// <param name="Parameters">Memory, passes and lanes.</param>
    /// <param name="OutputSize">Number of bytes to return, at least 4.</param>
    /// <param name="Secret">Optional secret value K of RFC 9106 (a pepper); may be empty.</param>
    /// <param name="AssociatedData">Optional associated data X of RFC 9106; may be empty.</param>
    /// <returns>OutputSize bytes.</returns>
    /// <exception cref="ECrypto4DArgumentError">The variant is unknown, the salt is too short, the parameters are
    ///   outside the limits of RFC 9106, the memory they ask for does not fit in the address space of the
    ///   program, or the output is shorter than 4 bytes.</exception>
    /// <exception cref="EOutOfMemory">The operating system could not deliver the memory that Parameters asks
    ///   for.</exception>
    class function Derive(const Variant: TArgon2Variant;
                          const Password, Salt: TBytes;
                          const Parameters: TArgon2Parameters;
                          const OutputSize: Integer;
                          const Secret: TBytes = nil;
                          const AssociatedData: TBytes = nil): TBytes; static;

    destructor Destroy; override;
  end;

implementation

uses
  System.Math,
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.ByteOrder,
  Crypto4D.Blake2b;

resourcestring
  SaltTooShort       = 'An Argon2 salt must be at least %d bytes, but this one is %d bytes';
  OutputTooShort     = 'An Argon2 output must be at least %d bytes, but %d bytes were asked for';
  UnsupportedVariant = 'Unsupported Argon2 variant: %d';
  MemoryTooLarge     = 'Argon2 with %d KiB of memory does not fit in the address space of this program';

class function TArgon2.Derive(const Variant: TArgon2Variant;
                              const Password, Salt: TBytes;
                              const Parameters: TArgon2Parameters;
                              const OutputSize: Integer;
                              const Secret: TBytes;
                              const AssociatedData: TBytes): TBytes;
begin
  GuardArguments(Variant, Salt, Parameters, OutputSize);

  const Computation = TArgon2.Create(Variant, Parameters);
  try
    const Seed = Computation.SeedDigest(Password, Salt, Secret, AssociatedData, OutputSize);
    Computation.SeedLanes(Seed);
    TByteArrays.Wipe(Seed);

    Computation.FillMemory;

    const LastBlock = Computation.FinalBlock;
    Result := VariableLengthHash(LastBlock, OutputSize);
    TByteArrays.Wipe(LastBlock);
  finally
    Computation.Free;
  end;
end;

class procedure TArgon2.GuardArguments(const Variant: TArgon2Variant;
                                       const Salt: TBytes;
                                       const Parameters: TArgon2Parameters;
                                       const OutputSize: Integer);
begin
  const IsKnownVariant = ((Variant >= Low(TArgon2Variant)) and (Variant <= High(TArgon2Variant)));
  if not IsKnownVariant then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedVariant, [Ord(Variant)]);

  const SaltSize    = Length(Salt);
  const IsSaltShort = (SaltSize < MinimumSaltSize);
  if IsSaltShort then
    raise ECrypto4DArgumentError.CreateFmt(SaltTooShort, [MinimumSaltSize, SaltSize]);

  const IsOutputShort = (OutputSize < MinimumOutputSize);
  if IsOutputShort then
    raise ECrypto4DArgumentError.CreateFmt(OutputTooShort, [MinimumOutputSize, OutputSize]);

  TArgon2Parameters.GuardSupported(Parameters.MemoryKiB, Parameters.Passes, Parameters.Parallelism);
end;

constructor TArgon2.Create(const Variant: TArgon2Variant; const Parameters: TArgon2Parameters);
begin
  inherited Create;

  const BlocksPerSegment = Parameters.MemoryKiB div (SlicesPerPass * Parameters.Parallelism);

  FVariant       := Variant;
  FMemoryKiB     := Parameters.MemoryKiB;
  FPassCount     := Parameters.Passes;
  FLaneCount     := Parameters.Parallelism;
  FSegmentLength := BlocksPerSegment;
  FLaneLength    := BlocksPerSegment * SlicesPerPass;
  FBlockCount    := FLaneLength * FLaneCount;

  const WordCount     = Int64(FBlockCount) * WordsPerBlock;
  const FitsInAnArray = (WordCount <= (High(NativeInt) div BytesPerWord));
  if not FitsInAnArray then
    raise ECrypto4DArgumentError.CreateFmt(MemoryTooLarge, [FMemoryKiB]);

  SetLength(FMemory, NativeInt(WordCount));
end;

destructor TArgon2.Destroy;
begin
  Wipe;
  inherited Destroy;
end;

function TArgon2.SeedDigest(const Password, Salt, Secret, AssociatedData: TBytes; const OutputSize: Integer): TBytes;
begin
  const InputSize = SeedInputSize(Password, Salt, Secret, AssociatedData);
  const Numbers: TArray<UInt32> = [UInt32(FLaneCount),
                                   UInt32(OutputSize),
                                   UInt32(FMemoryKiB),
                                   UInt32(FPassCount),
                                   VersionNumber,
                                   UInt32(Ord(FVariant))];
  var Input: TBytes;
  SetLength(Input, InputSize);
  try
    var Offset: NativeInt := 0;
    for var Number in Numbers do
    begin
      TByteOrder.StoreLittleEndian32(Number, Input, Offset);
      Inc(Offset, NumberSize);
    end;
    Offset := PutLengthPrefixed(Input, Offset, Password);
    Offset := PutLengthPrefixed(Input, Offset, Salt);
    Offset := PutLengthPrefixed(Input, Offset, Secret);
    PutLengthPrefixed(Input, Offset, AssociatedData);

    Result := TBlake2b.Digest(Input, SeedDigestSize);
  finally
    TByteArrays.Wipe(Input);
  end;
end;

class function TArgon2.SeedInputSize(const Password, Salt, Secret, AssociatedData: TBytes): NativeInt;
begin
  const FixedSize    = (SeedNumberCount + SeedBytesCount) * NumberSize;
  const VariableSize = Length(Password) + Length(Salt) + Length(Secret) + Length(AssociatedData);
  Result := FixedSize + VariableSize;
end;

class function TArgon2.PutLengthPrefixed(var Buffer: TBytes; const Offset: NativeInt; const Value: TBytes): NativeInt;
begin
  const ValueSize   = Length(Value);
  const ValueOffset = Offset + NumberSize;
  TByteOrder.StoreLittleEndian32(UInt32(ValueSize), Buffer, Offset);

  const HasContent = (ValueSize > 0);
  if HasContent then
    Move(Value[0], Buffer[ValueOffset], ValueSize);

  Result := ValueOffset + ValueSize;
end;

procedure TArgon2.SeedLanes(const Seed: TBytes);
begin
  const ColumnOffset = SeedDigestSize;
  const LaneOffset   = SeedDigestSize + NumberSize;
  var Input: TBytes;
  SetLength(Input, SeedDigestSize + (LaneSeedNumberCount * NumberSize));
  try
    Move(Seed[0], Input[0], SeedDigestSize);
    for var Lane := 0 to FLaneCount - 1 do
    begin
      for var Column := 0 to LaneSeedBlockCount - 1 do
      begin
        TByteOrder.StoreLittleEndian32(UInt32(Column), Input, ColumnOffset);
        TByteOrder.StoreLittleEndian32(UInt32(Lane), Input, LaneOffset);

        const Block = VariableLengthHash(Input, BytesPerBlock);
        StoreBlock(Block, (Lane * FLaneLength) + Column);
        TByteArrays.Wipe(Block);
      end;
    end;
  finally
    TByteArrays.Wipe(Input);
  end;
end;

class function TArgon2.VariableLengthHash(const Input: TBytes; const OutputSize: Integer): TBytes;
begin
  const InputSize = Length(Input);
  var Prefixed: TBytes;
  SetLength(Prefixed, NumberSize + InputSize);
  try
    TByteOrder.StoreLittleEndian32(UInt32(OutputSize), Prefixed, 0);
    Move(Input[0], Prefixed[NumberSize], InputSize);

    const FitsInOneDigest = (OutputSize <= TBlake2b.MaximumDigestSize);
    if FitsInOneDigest then
      Result := TBlake2b.Digest(Prefixed, OutputSize)
    else
      Result := ChainedDigests(Prefixed, OutputSize);
  finally
    TByteArrays.Wipe(Prefixed);
  end;
end;

class function TArgon2.ChainedDigests(const Prefixed: TBytes; const OutputSize: Integer): TBytes;
begin
  SetLength(Result, OutputSize);
  var Link      := TBlake2b.Digest(Prefixed);
  var Offset    := 0;
  var Remaining := OutputSize;
  while Remaining > TBlake2b.MaximumDigestSize do
  begin
    Move(Link[0], Result[Offset], ChainedDigestSize);
    Inc(Offset, ChainedDigestSize);
    Dec(Remaining, ChainedDigestSize);

    const NextSize = Min(Remaining, TBlake2b.MaximumDigestSize);
    const NextLink = TBlake2b.Digest(Link, NextSize);
    TByteArrays.Wipe(Link);
    Link := NextLink;
  end;

  Move(Link[0], Result[Offset], Remaining);
  TByteArrays.Wipe(Link);
end;

procedure TArgon2.StoreBlock(const Bytes: TBytes; const BlockIndex: Integer);
begin
  const First = NativeInt(BlockIndex) * WordsPerBlock;
  for var WordIndex := 0 to WordsPerBlock - 1 do
  begin
    FMemory[First + WordIndex] := TByteOrder.LoadLittleEndian64(Bytes, WordIndex * BytesPerWord);
  end;
end;

procedure TArgon2.FillMemory;
begin
  for var Pass := 0 to FPassCount - 1 do
  begin
    for var Slice := 0 to SlicesPerPass - 1 do
    begin
      for var Lane := 0 to FLaneCount - 1 do
      begin
        FillSegment(Pass, Slice, Lane);
      end;
    end;
  end;
end;

procedure TArgon2.FillSegment(const Pass, Slice, Lane: Integer);
begin
  const IsFirstSegment  = ((Pass = 0) and (Slice = 0));
  const IsIndependent   = UsesIndependentAddressing(Pass, Slice);
  const KeepsOldContent = (Pass > 0);

  var Input     := Default(TBlock);
  var Addresses := Default(TBlock);
  if IsIndependent then
  begin
    Input[AddressPassIndex]      := UInt64(Pass);
    Input[AddressLaneIndex]      := UInt64(Lane);
    Input[AddressSliceIndex]     := UInt64(Slice);
    Input[AddressBlocksIndex]    := UInt64(FBlockCount);
    Input[AddressPassCountIndex] := UInt64(FPassCount);
    Input[AddressVariantIndex]   := UInt64(Ord(FVariant));
  end;

  var StartIndex := 0;
  if IsFirstSegment then
  begin
    StartIndex := LaneSeedBlockCount;
    if IsIndependent then
      NextAddresses(Input, Addresses);
  end;

  const LaneStart = Lane * FLaneLength;
  for var Index := StartIndex to FSegmentLength - 1 do
  begin
    const PositionInLane = (Slice * FSegmentLength) + Index;
    const Current        = LaneStart + PositionInLane;
    const IsFirstOfLane  = (PositionInLane = 0);
    var Previous         := Current - 1;
    if IsFirstOfLane then
      Previous := LaneStart + FLaneLength - 1;

    var Selector: UInt64;
    if IsIndependent then
    begin
      const PositionInAddresses = Index mod WordsPerBlock;
      const NeedsNewAddresses   = (PositionInAddresses = 0);
      if NeedsNewAddresses then
        NextAddresses(Input, Addresses);
      Selector := Addresses[PositionInAddresses];
    end
    else
    begin
      Selector := FMemory[NativeInt(Previous) * WordsPerBlock];
    end;

    var ReferenceLane := Integer((Selector shr HalfWordBits) mod UInt64(FLaneCount));
    if IsFirstSegment then
      ReferenceLane := Lane;

    const IsSameLane = (ReferenceLane = Lane);
    const Position   = ReferenceIndex(Pass, Slice, Index, UInt32(Selector), IsSameLane);
    const Reference  = (ReferenceLane * FLaneLength) + Position;

    CompressInto(Previous, Reference, Current, KeepsOldContent);
  end;
end;

function TArgon2.UsesIndependentAddressing(const Pass, Slice: Integer): Boolean;
begin
  case FVariant of
    TArgon2Variant.Argon2d  : Result := False;
    TArgon2Variant.Argon2i  : Result := True;
    TArgon2Variant.Argon2id : Result := (Pass = 0) and (Slice < (SlicesPerPass div 2));
  else
    raise ECrypto4DStateError.CreateFmt(UnsupportedVariant, [Ord(FVariant)]);
  end;
end;

procedure TArgon2.NextAddresses(var Input, Addresses: TBlock);
begin
  const ZeroBlock = Default(TBlock);
  var Intermediate: TBlock;

  Inc(Input[AddressCounterIndex]);
  CompressBlocks(ZeroBlock, Input, Intermediate);
  CompressBlocks(ZeroBlock, Intermediate, Addresses);
end;

function TArgon2.ReferenceIndex(const Pass, Slice, Index: Integer;
                                const Selector: UInt32;
                                const IsSameLane: Boolean): Integer;
begin
  const IsFirstPass = (Pass = 0);
  const IsLastSlice = (Slice = (SlicesPerPass - 1));

  var AreaSize: Integer;
  if IsFirstPass then
    AreaSize := Slice * FSegmentLength
  else
    AreaSize := FLaneLength - FSegmentLength;

  const IsFirstOfSegment = (Index = 0);
  if IsSameLane then
    AreaSize := AreaSize + Index - 1
  else if IsFirstOfSegment then
    AreaSize := AreaSize - 1;

  const Squared  = (UInt64(Selector) * UInt64(Selector)) shr HalfWordBits;
  const Distance = (UInt64(AreaSize) * Squared) shr HalfWordBits;
  const Relative = Int64(AreaSize) - 1 - Int64(Distance);

  var Start := 0;
  const StartsAfterCurrentSlice = (not IsFirstPass) and (not IsLastSlice);
  if StartsAfterCurrentSlice then
    Start := (Slice + 1) * FSegmentLength;

  Result := Integer((Int64(Start) + Relative) mod FLaneLength);
end;

procedure TArgon2.CompressInto(const Previous, Reference, Current: Integer; const KeepsOldContent: Boolean);
begin
  const PreviousStart  = NativeInt(Previous) * WordsPerBlock;
  const ReferenceStart = NativeInt(Reference) * WordsPerBlock;
  const CurrentStart   = NativeInt(Current) * WordsPerBlock;

  var Combined: TBlock;
  var Permuted: TBlock;
  for var Index := 0 to WordsPerBlock - 1 do
  begin
    Combined[Index] := FMemory[PreviousStart + Index] xor FMemory[ReferenceStart + Index];
  end;
  Permuted := Combined;
  PermuteBlock(Permuted);

  if KeepsOldContent then
  begin
    for var Index := 0 to WordsPerBlock - 1 do
    begin
      FMemory[CurrentStart + Index] := FMemory[CurrentStart + Index] xor Permuted[Index] xor Combined[Index];
    end;
  end
  else
  begin
    for var Index := 0 to WordsPerBlock - 1 do
    begin
      FMemory[CurrentStart + Index] := Permuted[Index] xor Combined[Index];
    end;
  end;

  FillChar(Combined, SizeOf(Combined), 0);
  FillChar(Permuted, SizeOf(Permuted), 0);
end;

class procedure TArgon2.CompressBlocks(const Left, Right: TBlock; var Target: TBlock);
begin
  var Combined: TBlock;
  for var Index := 0 to WordsPerBlock - 1 do
  begin
    Combined[Index] := Left[Index] xor Right[Index];
  end;

  Target := Combined;
  PermuteBlock(Target);
  for var Index := 0 to WordsPerBlock - 1 do
  begin
    Target[Index] := Target[Index] xor Combined[Index];
  end;
end;

class procedure TArgon2.PermuteBlock(var Block: TBlock);
begin
  for var Row := 0 to RegistersPerRow - 1 do
  begin
    const First = Row * WordsPerRow;
    Permute(Block[First], Block[First + 1], Block[First + 2], Block[First + 3],
            Block[First + 4], Block[First + 5], Block[First + 6], Block[First + 7],
            Block[First + 8], Block[First + 9], Block[First + 10], Block[First + 11],
            Block[First + 12], Block[First + 13], Block[First + 14], Block[First + 15]);
  end;

  for var Column := 0 to RegistersPerRow - 1 do
  begin
    const First = Column * WordsPerRegister;
    Permute(Block[First], Block[First + 1], Block[First + 16], Block[First + 17],
            Block[First + 32], Block[First + 33], Block[First + 48], Block[First + 49],
            Block[First + 64], Block[First + 65], Block[First + 80], Block[First + 81],
            Block[First + 96], Block[First + 97], Block[First + 112], Block[First + 113]);
  end;
end;

{$I Crypto4D.OverflowOff.inc}
class procedure TArgon2.Permute(var A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P: UInt64);
begin
  Mix(A, E, I, M);
  Mix(B, F, J, N);
  Mix(C, G, K, O);
  Mix(D, H, L, P);

  Mix(A, F, K, P);
  Mix(B, G, L, M);
  Mix(C, H, I, N);
  Mix(D, E, J, O);
end;

class procedure TArgon2.Mix(var A, B, C, D: UInt64);
begin
  A := A + B + (((A and LowHalf) * (B and LowHalf)) shl 1);
  D := TBits64.RotateRight(D xor A, 32);
  C := C + D + (((C and LowHalf) * (D and LowHalf)) shl 1);
  B := TBits64.RotateRight(B xor C, 24);
  A := A + B + (((A and LowHalf) * (B and LowHalf)) shl 1);
  D := TBits64.RotateRight(D xor A, 16);
  C := C + D + (((C and LowHalf) * (D and LowHalf)) shl 1);
  B := TBits64.RotateRight(B xor C, 63);
end;
{$I Crypto4D.OverflowRestore.inc}

function TArgon2.FinalBlock: TBytes;
begin
  var Combined := Default(TBlock);
  for var Lane := 0 to FLaneCount - 1 do
  begin
    const LastBlockStart = ((NativeInt(Lane) * FLaneLength) + FLaneLength - 1) * WordsPerBlock;
    for var Index := 0 to WordsPerBlock - 1 do
    begin
      Combined[Index] := Combined[Index] xor FMemory[LastBlockStart + Index];
    end;
  end;

  SetLength(Result, BytesPerBlock);
  for var Index := 0 to WordsPerBlock - 1 do
  begin
    TByteOrder.StoreLittleEndian64(Combined[Index], Result, Index * BytesPerWord);
  end;
  FillChar(Combined, SizeOf(Combined), 0);
end;

procedure TArgon2.Wipe;
begin
  const IsEmpty = (Length(FMemory) = 0);
  if IsEmpty then
    Exit;

  FillChar(FMemory[0], Length(FMemory) * SizeOf(UInt64), 0);
end;

end.
