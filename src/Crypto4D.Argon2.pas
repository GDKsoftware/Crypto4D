unit Crypto4D.Argon2;

interface

uses
  System.SysUtils;

type
  {$SCOPEDENUMS ON}
  /// <summary>
  ///   The three variants of Argon2. Argon2id is the one to use for passwords; the other two exist to verify
  ///   hashes made elsewhere.
  /// </summary>
  TArgon2Variant = (Argon2d, Argon2i, Argon2id);
  {$SCOPEDENUMS OFF}

  /// <summary>
  ///   The cost of an Argon2 computation.
  /// </summary>
  TArgon2Parameters = record
  public
    const
      MinimumMemoryPerLane = 8;
      MaximumParallelism   = 16777215;
      RecommendedMemoryKiB = 19456;
      RecommendedPasses    = 2;

    var
      /// <summary>Memory in KiB (m): at least 8 times Parallelism.</summary>
      MemoryKiB: Integer;
      /// <summary>Number of passes over the memory (t): at least 1.</summary>
      Passes: Integer;
      /// <summary>Number of lanes (p): from 1 up to 16777215. The lanes are computed one after the other, so
      ///   a higher value does not make the computation faster here.</summary>
      Parallelism: Integer;

    /// <summary>
    ///   Returns the given parameters as a record. Nothing is checked here; IsValid and TArgon2.Derive do that.
    /// </summary>
    class function Create(const MemoryKiB, Passes, Parallelism: Integer): TArgon2Parameters; static;

    /// <summary>
    ///   19 MiB of memory, 2 passes and 1 lane: the second Argon2id configuration of the OWASP Password
    ///   Storage Cheat Sheet.
    /// </summary>
    class function Recommended: TArgon2Parameters; static;

    /// <summary>
    ///   True when the three values are within the limits of RFC 9106.
    /// </summary>
    function IsValid: Boolean;
  end;

  /// <summary>
  ///   The memory-hard function Argon2, version 1.3 (RFC 9106). This is the raw function with bytes in and bytes
  ///   out; TPasswordHash builds password hash strings on top of it.
  /// </summary>
  TArgon2 = class
  private
    type
      TBlock = array [0 .. 127] of UInt64;

    const
      WordsPerBlock      = 128;
      BytesPerBlock      = 1024;
      BytesPerWord       = 8;
      BitsPerByte        = 8;
      SlicesPerPass      = 4;
      VersionNumber      = $13;
      SeedDigestSize     = 64;
      ChainedDigestSize  = 32;
      LaneSeedBlockCount = 2;
      LowHalf            = UInt64($FFFFFFFF);

    var
      FVariant: TArgon2Variant;
      FPassCount: Integer;
      FLaneCount: Integer;
      FLaneLength: Integer;
      FSegmentLength: Integer;
      FBlockCount: Integer;
      FMemory: TArray<UInt64>;

    class procedure GuardArguments(const Salt: TBytes; const Parameters: TArgon2Parameters; const OutputSize: Integer); static;
    class function LittleEndian32(const Value: UInt32): TBytes; static;
    class function LengthPrefixed(const Value: TBytes): TBytes; static;
    class function VariableLengthHash(const Input: TBytes; const OutputSize: Integer): TBytes; static;
    class procedure Permute(var A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P: UInt64); static;
    class procedure Mix(var A, B, C, D: UInt64); static; inline;
    class function RotateRight(const Value: UInt64; const Count: Integer): UInt64; static; inline;
    class procedure PermuteBlock(var Block: TBlock); static;
    class procedure CompressBlocks(const Left, Right: TBlock; var Target: TBlock); static;

    constructor Create(const Variant: TArgon2Variant; const Parameters: TArgon2Parameters);
    function SeedDigest(const Password, Salt, Secret, AssociatedData: TBytes; const Parameters: TArgon2Parameters; const OutputSize: Integer): TBytes;
    procedure SeedLanes(const Seed: TBytes);
    procedure StoreBlock(const Bytes: TBytes; const BlockIndex: Integer);
    procedure FillMemory;
    procedure FillSegment(const Pass, Slice, Lane: Integer);
    function UsesIndependentAddressing(const Pass, Slice: Integer): Boolean;
    procedure NextAddresses(var Input, Addresses: TBlock);
    function ReferenceIndex(const Pass, Slice, Index: Integer; const Selector: UInt32; const IsSameLane: Boolean): Integer;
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
    /// <exception cref="ECrypto4DArgumentError">The salt is too short, the parameters are outside the limits of
    ///   RFC 9106 or the output is shorter than 4 bytes.</exception>
    /// <exception cref="EOutOfMemory">The memory that Parameters asks for could not be allocated.</exception>
    class function Derive(const Variant: TArgon2Variant;
                          const Password, Salt: TBytes;
                          const Parameters: TArgon2Parameters;
                          const OutputSize: Integer;
                          const Secret: TBytes = nil;
                          const AssociatedData: TBytes = nil): TBytes; static;
  end;

implementation

uses
  System.Math,
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.Blake2b;

resourcestring
  SaltTooShort      = 'An Argon2 salt must be at least %d bytes, but this one is %d bytes';
  OutputTooShort    = 'An Argon2 output must be at least %d bytes, but %d bytes were asked for';
  UnsupportedVariant = 'Unsupported Argon2 variant: %d';
  InvalidParameters = 'Argon2 needs at least 1 pass, from 1 up to %d lanes and at least %d KiB of memory per lane, ' +
                      'but got m=%d, t=%d, p=%d';

class function TArgon2Parameters.Create(const MemoryKiB, Passes, Parallelism: Integer): TArgon2Parameters;
begin
  Result.MemoryKiB   := MemoryKiB;
  Result.Passes      := Passes;
  Result.Parallelism := Parallelism;
end;

class function TArgon2Parameters.Recommended: TArgon2Parameters;
begin
  Result := Create(RecommendedMemoryKiB, RecommendedPasses, 1);
end;

function TArgon2Parameters.IsValid: Boolean;
begin
  const HasValidLanes = ((Parallelism >= 1) and (Parallelism <= MaximumParallelism));
  if not HasValidLanes then
    Exit(False);

  const MinimumMemoryKiB = Int64(Parallelism) * MinimumMemoryPerLane;
  Result := (Passes >= 1) and (MemoryKiB >= MinimumMemoryKiB);
end;

class function TArgon2.Derive(const Variant: TArgon2Variant;
                              const Password, Salt: TBytes;
                              const Parameters: TArgon2Parameters;
                              const OutputSize: Integer;
                              const Secret: TBytes;
                              const AssociatedData: TBytes): TBytes;
begin
  GuardArguments(Salt, Parameters, OutputSize);

  const Computation = TArgon2.Create(Variant, Parameters);
  try
    const Seed = Computation.SeedDigest(Password, Salt, Secret, AssociatedData, Parameters, OutputSize);
    Computation.SeedLanes(Seed);
    TByteArrays.Wipe(Seed);

    Computation.FillMemory;

    const LastBlock = Computation.FinalBlock;
    Result := VariableLengthHash(LastBlock, OutputSize);
    TByteArrays.Wipe(LastBlock);
  finally
    Computation.Wipe;
    Computation.Free;
  end;
end;

class procedure TArgon2.GuardArguments(const Salt: TBytes; const Parameters: TArgon2Parameters; const OutputSize: Integer);
begin
  const SaltSize    = Length(Salt);
  const IsSaltShort = (SaltSize < MinimumSaltSize);
  if IsSaltShort then
    raise ECrypto4DArgumentError.CreateFmt(SaltTooShort, [MinimumSaltSize, SaltSize]);

  const IsOutputShort = (OutputSize < MinimumOutputSize);
  if IsOutputShort then
    raise ECrypto4DArgumentError.CreateFmt(OutputTooShort, [MinimumOutputSize, OutputSize]);

  if not Parameters.IsValid then
    raise ECrypto4DArgumentError.CreateFmt(InvalidParameters,
                                           [TArgon2Parameters.MaximumParallelism,
                                            TArgon2Parameters.MinimumMemoryPerLane,
                                            Parameters.MemoryKiB,
                                            Parameters.Passes,
                                            Parameters.Parallelism]);
end;

constructor TArgon2.Create(const Variant: TArgon2Variant; const Parameters: TArgon2Parameters);
begin
  inherited Create;

  const BlocksPerSegment = Parameters.MemoryKiB div (SlicesPerPass * Parameters.Parallelism);

  FVariant       := Variant;
  FPassCount     := Parameters.Passes;
  FLaneCount     := Parameters.Parallelism;
  FSegmentLength := BlocksPerSegment;
  FLaneLength    := BlocksPerSegment * SlicesPerPass;
  FBlockCount    := FLaneLength * FLaneCount;

  const WordCount = Int64(FBlockCount) * WordsPerBlock;
  const FitsInAnArray = (WordCount <= (High(NativeInt) div BytesPerWord));
  if not FitsInAnArray then
    OutOfMemoryError;

  SetLength(FMemory, NativeInt(WordCount));
end;

function TArgon2.SeedDigest(const Password, Salt, Secret, AssociatedData: TBytes; const Parameters: TArgon2Parameters; const OutputSize: Integer): TBytes;
begin
  const Input = LittleEndian32(UInt32(Parameters.Parallelism)) +
                LittleEndian32(UInt32(OutputSize)) +
                LittleEndian32(UInt32(Parameters.MemoryKiB)) +
                LittleEndian32(UInt32(Parameters.Passes)) +
                LittleEndian32(VersionNumber) +
                LittleEndian32(UInt32(Ord(FVariant))) +
                LengthPrefixed(Password) +
                LengthPrefixed(Salt) +
                LengthPrefixed(Secret) +
                LengthPrefixed(AssociatedData);

  Result := TBlake2b.Digest(Input, SeedDigestSize);
  TByteArrays.Wipe(Input);
end;

class function TArgon2.LittleEndian32(const Value: UInt32): TBytes;
begin
  Result := TBytes.Create(Byte(Value), Byte(Value shr 8), Byte(Value shr 16), Byte(Value shr 24));
end;

class function TArgon2.LengthPrefixed(const Value: TBytes): TBytes;
begin
  Result := LittleEndian32(UInt32(Length(Value))) + Value;
end;

class function TArgon2.VariableLengthHash(const Input: TBytes; const OutputSize: Integer): TBytes;
begin
  const Prefixed = LittleEndian32(UInt32(OutputSize)) + Input;
  try
    const FitsInOneDigest = (OutputSize <= TBlake2b.MaximumDigestSize);
    if FitsInOneDigest then
      Exit(TBlake2b.Digest(Prefixed, OutputSize));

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
      Link := TBlake2b.Digest(Link, NextSize);
    end;
    Move(Link[0], Result[Offset], Remaining);
  finally
    TByteArrays.Wipe(Prefixed);
  end;
end;

procedure TArgon2.SeedLanes(const Seed: TBytes);
begin
  for var Lane := 0 to FLaneCount - 1 do
  begin
    for var Column := 0 to LaneSeedBlockCount - 1 do
    begin
      const Input = Seed + LittleEndian32(UInt32(Column)) + LittleEndian32(UInt32(Lane));
      const Block = VariableLengthHash(Input, BytesPerBlock);
      StoreBlock(Block, (Lane * FLaneLength) + Column);

      TByteArrays.Wipe(Input);
      TByteArrays.Wipe(Block);
    end;
  end;
end;

procedure TArgon2.StoreBlock(const Bytes: TBytes; const BlockIndex: Integer);
begin
  const First = NativeInt(BlockIndex) * WordsPerBlock;
  for var WordIndex := 0 to WordsPerBlock - 1 do
  begin
    var Word: UInt64 := 0;
    for var ByteIndex := BytesPerWord - 1 downto 0 do
    begin
      Word := (Word shl BitsPerByte) or Bytes[(WordIndex * BytesPerWord) + ByteIndex];
    end;
    FMemory[First + WordIndex] := Word;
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
  const IsFirstSegment = ((Pass = 0) and (Slice = 0));
  const IsIndependent  = UsesIndependentAddressing(Pass, Slice);
  const KeepsOldContent = (Pass > 0);

  var Input     := Default(TBlock);
  var Addresses := Default(TBlock);
  if IsIndependent then
  begin
    Input[0] := UInt64(Pass);
    Input[1] := UInt64(Lane);
    Input[2] := UInt64(Slice);
    Input[3] := UInt64(FBlockCount);
    Input[4] := UInt64(FPassCount);
    Input[5] := UInt64(Ord(FVariant));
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

    var ReferenceLane := Integer((Selector shr 32) mod UInt64(FLaneCount));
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
    raise ENotSupportedException.CreateFmt(UnsupportedVariant, [Ord(FVariant)]);
  end;
end;

procedure TArgon2.NextAddresses(var Input, Addresses: TBlock);
begin
  const ZeroBlock = Default(TBlock);
  var Intermediate: TBlock;

  Inc(Input[6]);
  CompressBlocks(ZeroBlock, Input, Intermediate);
  CompressBlocks(ZeroBlock, Intermediate, Addresses);
end;

function TArgon2.ReferenceIndex(const Pass, Slice, Index: Integer; const Selector: UInt32; const IsSameLane: Boolean): Integer;
begin
  const IsFirstPass = (Pass = 0);
  const IsLastSlice = (Slice = (SlicesPerPass - 1));

  var AreaSize: Integer;
  if IsFirstPass then
    AreaSize := Slice * FSegmentLength
  else
    AreaSize := FLaneLength - FSegmentLength;

  if IsSameLane then
    AreaSize := AreaSize + Index - 1
  else if Index = 0 then
    AreaSize := AreaSize - 1;

  const Squared  = (UInt64(Selector) * UInt64(Selector)) shr 32;
  const Distance = (UInt64(AreaSize) * Squared) shr 32;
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
  for var Row := 0 to 7 do
  begin
    const First = Row * 16;
    Permute(Block[First], Block[First + 1], Block[First + 2], Block[First + 3],
            Block[First + 4], Block[First + 5], Block[First + 6], Block[First + 7],
            Block[First + 8], Block[First + 9], Block[First + 10], Block[First + 11],
            Block[First + 12], Block[First + 13], Block[First + 14], Block[First + 15]);
  end;

  for var Column := 0 to 7 do
  begin
    const First = Column * 2;
    Permute(Block[First], Block[First + 1], Block[First + 16], Block[First + 17],
            Block[First + 32], Block[First + 33], Block[First + 48], Block[First + 49],
            Block[First + 64], Block[First + 65], Block[First + 80], Block[First + 81],
            Block[First + 96], Block[First + 97], Block[First + 112], Block[First + 113]);
  end;
end;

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

{$IFOPT Q+}{$DEFINE CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$OVERFLOWCHECKS OFF}{$ENDIF}
class procedure TArgon2.Mix(var A, B, C, D: UInt64);
begin
  A := A + B + (((A and LowHalf) * (B and LowHalf)) shl 1);
  D := RotateRight(D xor A, 32);
  C := C + D + (((C and LowHalf) * (D and LowHalf)) shl 1);
  B := RotateRight(B xor C, 24);
  A := A + B + (((A and LowHalf) * (B and LowHalf)) shl 1);
  D := RotateRight(D xor A, 16);
  C := C + D + (((C and LowHalf) * (D and LowHalf)) shl 1);
  B := RotateRight(B xor C, 63);
end;
{$IFDEF CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$OVERFLOWCHECKS ON}{$UNDEF CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$ENDIF}

class function TArgon2.RotateRight(const Value: UInt64; const Count: Integer): UInt64;
begin
  Result := (Value shr Count) or (Value shl (64 - Count));
end;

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
  for var Index := 0 to BytesPerBlock - 1 do
  begin
    const Shift = (Index mod BytesPerWord) * BitsPerByte;
    Result[Index] := Byte(Combined[Index div BytesPerWord] shr Shift);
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
