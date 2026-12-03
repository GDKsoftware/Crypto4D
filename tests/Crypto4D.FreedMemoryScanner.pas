unit Crypto4D.FreedMemoryScanner;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   Looks into every heap block that is allocated and freed while an action runs, and counts the blocks that
  ///   still hold a byte pattern when they are freed. A secret that the code under test wipes before it lets go
  ///   of a buffer is not found; a forgotten copy is. Blocks that were allocated before the action are not
  ///   looked at. Not thread-safe: run nothing else while it is active.
  /// </summary>
  TFreedMemoryScanner = class
  private
    type
      TBlock = record
        Address: Pointer;
        Size: NativeInt;
      end;

    const
      Capacity = 65536;

    class var FOriginal: TMemoryManagerEx;
    class var FBlocks: array [0 .. Capacity - 1] of TBlock;
    class var FBlockCount: Integer;
    class var FPattern: TBytes;
    class var FHits: Integer;
    class var FHasOverflowed: Boolean;

    class procedure Install; static;
    class procedure Uninstall; static;
    class function TrackedGetMem(Size: NativeInt): Pointer; static;
    class function TrackedAllocMem(Size: NativeInt): Pointer; static;
    class function TrackedFreeMem(Address: Pointer): Integer; static;
    class function TrackedReallocMem(Address: Pointer; Size: NativeInt): Pointer; static;
    class procedure Track(const Address: Pointer; const Size: NativeInt); static;
    class procedure Release(const Address: Pointer); static;
    class function IndexOf(const Address: Pointer): Integer; static;
    class function Holds(const Address: Pointer; const Size: NativeInt): Boolean; static;

  public
    /// <summary>
    ///   Runs Action and returns the number of blocks it freed that still held Pattern. Keep the results of
    ///   Action in a variable outside it, or they are freed, and scanned, when Action ends.
    /// </summary>
    /// <exception cref="ETestSupportError">More than 65536 blocks were alive at once.</exception>
    class function CountFreedBlocksHolding(const Pattern: TBytes; const Action: TProc): Integer; static;
  end;

implementation

uses
  Crypto4D.TestSupport;

resourcestring
  TooManyBlocks = 'More than %d heap blocks were alive at once; the scan is incomplete';

class function TFreedMemoryScanner.CountFreedBlocksHolding(const Pattern: TBytes; const Action: TProc): Integer;
begin
  FPattern       := Pattern;
  FHits          := 0;
  FBlockCount    := 0;
  FHasOverflowed := False;

  Install;
  try
    Action();
  finally
    Uninstall;
    FPattern := nil;
  end;

  if FHasOverflowed then
    raise ETestSupportError.CreateFmt(TooManyBlocks, [Capacity]);

  Result := FHits;
end;

class procedure TFreedMemoryScanner.Install;
begin
  GetMemoryManager(FOriginal);

  var Tracked := FOriginal;
  Tracked.GetMem     := TrackedGetMem;
  Tracked.AllocMem   := TrackedAllocMem;
  Tracked.FreeMem    := TrackedFreeMem;
  Tracked.ReallocMem := TrackedReallocMem;
  SetMemoryManager(Tracked);
end;

class procedure TFreedMemoryScanner.Uninstall;
begin
  SetMemoryManager(FOriginal);
end;

class function TFreedMemoryScanner.TrackedGetMem(Size: NativeInt): Pointer;
begin
  Result := FOriginal.GetMem(Size);
  Track(Result, Size);
end;

class function TFreedMemoryScanner.TrackedAllocMem(Size: NativeInt): Pointer;
begin
  Result := FOriginal.AllocMem(Size);
  Track(Result, Size);
end;

class function TFreedMemoryScanner.TrackedFreeMem(Address: Pointer): Integer;
begin
  Release(Address);
  Result := FOriginal.FreeMem(Address);
end;

class function TFreedMemoryScanner.TrackedReallocMem(Address: Pointer; Size: NativeInt): Pointer;
begin
  const Index     = IndexOf(Address);
  const IsTracked = (Index >= 0);

  var HeldBefore := False;
  if IsTracked then
    HeldBefore := Holds(Address, FBlocks[Index].Size);

  Result := FOriginal.ReallocMem(Address, Size);

  const HasMoved = (Result <> Address);
  if HasMoved and HeldBefore then
    Inc(FHits);

  if IsTracked then
  begin
    FBlocks[Index].Address := Result;
    FBlocks[Index].Size    := Size;
  end
  else
  begin
    Track(Result, Size);
  end;
end;

class procedure TFreedMemoryScanner.Track(const Address: Pointer; const Size: NativeInt);
begin
  const IsFull = (FBlockCount = Capacity);
  if IsFull then
  begin
    FHasOverflowed := True;
    Exit;
  end;

  FBlocks[FBlockCount].Address := Address;
  FBlocks[FBlockCount].Size    := Size;
  Inc(FBlockCount);
end;

class procedure TFreedMemoryScanner.Release(const Address: Pointer);
begin
  const Index     = IndexOf(Address);
  const IsTracked = (Index >= 0);
  if not IsTracked then
    Exit;

  if Holds(Address, FBlocks[Index].Size) then
    Inc(FHits);

  Dec(FBlockCount);
  FBlocks[Index] := FBlocks[FBlockCount];
end;

class function TFreedMemoryScanner.IndexOf(const Address: Pointer): Integer;
begin
  for var Index := FBlockCount - 1 downto 0 do
  begin
    const IsMatch = (FBlocks[Index].Address = Address);
    if IsMatch then
      Exit(Index);
  end;

  Result := -1;
end;

class function TFreedMemoryScanner.Holds(const Address: Pointer; const Size: NativeInt): Boolean;
begin
  const PatternSize = Length(FPattern);
  const Bytes       = PByte(Address);
  for var Start: NativeInt := 0 to Size - PatternSize do
  begin
    const IsFound = CompareMem(@Bytes[Start], @FPattern[0], PatternSize);
    if IsFound then
      Exit(True);
  end;

  Result := False;
end;

end.
