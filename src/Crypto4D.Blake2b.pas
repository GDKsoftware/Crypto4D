unit Crypto4D.Blake2b;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   The BLAKE2b hash function (RFC 7693) without a key, with a digest of 1 up to 64 bytes.
  /// </summary>
  TBlake2b = class
  private
    type
      TState      = array [0 .. 7] of UInt64;
      TBlock      = array [0 .. 15] of UInt64;
      TWorkVector = array [0 .. 15] of UInt64;

    const
      BlockSize    = 128;
      BytesPerWord = 8;
      BitsPerByte  = 8;
      RoundCount   = 12;
      ParameterBase = UInt64($01010000);
      InitialState: TState = (
        UInt64($6A09E667F3BCC908), UInt64($BB67AE8584CAA73B), UInt64($3C6EF372FE94F82B), UInt64($A54FF53A5F1D36F1),
        UInt64($510E527FADE682D1), UInt64($9B05688C2B3E6C1F), UInt64($1F83D9ABFB41BD6B), UInt64($5BE0CD19137E2179));
      MessageSchedule: array [0 .. 9, 0 .. 15] of Byte = (
        (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
        (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
        (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
        (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
        (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
        (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
        (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
        (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
        (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0));

    class function LoadBlock(const Message: TBytes; const Offset: NativeInt; const Count: Integer): TBlock; static;
    class procedure Compress(const Block: TBlock; const ByteCount: UInt64; const IsLastBlock: Boolean; var State: TState); static;
    class procedure Mix(const First, Second: UInt64; var A, B, C, D: UInt64); static; inline;
    class function RotateRight(const Value: UInt64; const Count: Integer): UInt64; static; inline;

  public
    const
      MaximumDigestSize = 64;

    /// <summary>
    ///   Computes the BLAKE2b digest of a message.
    /// </summary>
    /// <param name="Message">Bytes to hash; may be empty.</param>
    /// <param name="DigestSize">Length of the digest in bytes, from 1 up to 64. The length is part of the
    ///   computation: a shorter digest is not the start of a longer one.</param>
    /// <returns>The digest, DigestSize bytes.</returns>
    /// <exception cref="ECrypto4DArgumentError">DigestSize is outside the range from 1 up to 64.</exception>
    class function Digest(const Message: TBytes; const DigestSize: Integer = MaximumDigestSize): TBytes; static;
  end;

implementation

uses
  Crypto4D.Errors;

resourcestring
  UnsupportedDigestSize = 'A BLAKE2b digest must be from 1 up to %d bytes, but %d bytes were asked for';

class function TBlake2b.Digest(const Message: TBytes; const DigestSize: Integer): TBytes;
begin
  const HasValidSize = ((DigestSize >= 1) and (DigestSize <= MaximumDigestSize));
  if not HasValidSize then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedDigestSize, [MaximumDigestSize, DigestSize]);

  var State := InitialState;
  State[0] := State[0] xor ParameterBase xor UInt64(DigestSize);

  const MessageSize = Length(Message);
  var Offset: NativeInt := 0;
  var Block: TBlock;
  while (MessageSize - Offset) > BlockSize do
  begin
    Block := LoadBlock(Message, Offset, BlockSize);
    Inc(Offset, BlockSize);
    Compress(Block, UInt64(Offset), False, State);
  end;

  const LastBlockSize = Integer(MessageSize - Offset);
  Block := LoadBlock(Message, Offset, LastBlockSize);
  Compress(Block, UInt64(MessageSize), True, State);

  SetLength(Result, DigestSize);
  for var Index := 0 to DigestSize - 1 do
  begin
    const Word  = State[Index div BytesPerWord];
    const Shift = (Index mod BytesPerWord) * BitsPerByte;
    Result[Index] := Byte(Word shr Shift);
  end;

  FillChar(Block, SizeOf(Block), 0);
  FillChar(State, SizeOf(State), 0);
end;

class function TBlake2b.LoadBlock(const Message: TBytes; const Offset: NativeInt; const Count: Integer): TBlock;
begin
  FillChar(Result, SizeOf(Result), 0);
  for var Index := 0 to Count - 1 do
  begin
    const WordIndex = Index div BytesPerWord;
    const Shift     = (Index mod BytesPerWord) * BitsPerByte;
    Result[WordIndex] := Result[WordIndex] or (UInt64(Message[Offset + Index]) shl Shift);
  end;
end;

class procedure TBlake2b.Compress(const Block: TBlock; const ByteCount: UInt64; const IsLastBlock: Boolean; var State: TState);
begin
  var Work: TWorkVector;
  for var Index := Low(State) to High(State) do
  begin
    Work[Index]     := State[Index];
    Work[Index + 8] := InitialState[Index];
  end;
  Work[12] := Work[12] xor ByteCount;
  if IsLastBlock then
    Work[14] := not Work[14];

  for var Round := 0 to RoundCount - 1 do
  begin
    const Schedule = Round mod Length(MessageSchedule);

    Mix(Block[MessageSchedule[Schedule, 0]], Block[MessageSchedule[Schedule, 1]], Work[0], Work[4], Work[8], Work[12]);
    Mix(Block[MessageSchedule[Schedule, 2]], Block[MessageSchedule[Schedule, 3]], Work[1], Work[5], Work[9], Work[13]);
    Mix(Block[MessageSchedule[Schedule, 4]], Block[MessageSchedule[Schedule, 5]], Work[2], Work[6], Work[10], Work[14]);
    Mix(Block[MessageSchedule[Schedule, 6]], Block[MessageSchedule[Schedule, 7]], Work[3], Work[7], Work[11], Work[15]);
    Mix(Block[MessageSchedule[Schedule, 8]], Block[MessageSchedule[Schedule, 9]], Work[0], Work[5], Work[10], Work[15]);
    Mix(Block[MessageSchedule[Schedule, 10]], Block[MessageSchedule[Schedule, 11]], Work[1], Work[6], Work[11], Work[12]);
    Mix(Block[MessageSchedule[Schedule, 12]], Block[MessageSchedule[Schedule, 13]], Work[2], Work[7], Work[8], Work[13]);
    Mix(Block[MessageSchedule[Schedule, 14]], Block[MessageSchedule[Schedule, 15]], Work[3], Work[4], Work[9], Work[14]);
  end;

  for var Index := Low(State) to High(State) do
  begin
    State[Index] := State[Index] xor Work[Index] xor Work[Index + 8];
  end;
  FillChar(Work, SizeOf(Work), 0);
end;

{$IFOPT Q+}{$DEFINE CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$OVERFLOWCHECKS OFF}{$ENDIF}
class procedure TBlake2b.Mix(const First, Second: UInt64; var A, B, C, D: UInt64);
begin
  A := A + B + First;
  D := RotateRight(D xor A, 32);
  C := C + D;
  B := RotateRight(B xor C, 24);
  A := A + B + Second;
  D := RotateRight(D xor A, 16);
  C := C + D;
  B := RotateRight(B xor C, 63);
end;
{$IFDEF CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$OVERFLOWCHECKS ON}{$UNDEF CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$ENDIF}

class function TBlake2b.RotateRight(const Value: UInt64; const Count: Integer): UInt64;
begin
  Result := (Value shr Count) or (Value shl (64 - Count));
end;

end.
