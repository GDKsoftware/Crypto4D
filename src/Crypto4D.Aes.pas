unit Crypto4D.Aes;

// The bitsliced AES encryption in this unit is a translation to Delphi of the constant-time implementation
// "aes_ct64" of BearSSL (https://bearssl.org), which is used under the following license:
//
// Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
// documentation files (the "Software"), to deal in the Software without restriction, including without
// limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
// Software, and to permit persons to whom the Software is furnished to do so, subject to the following
// conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions
// of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
// TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
// THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
// CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   One AES block of 16 bytes.
  /// </summary>
  TAesBlock = array [0 .. 15] of Byte;

  /// <summary>
  ///   Four AES blocks in a row, 64 bytes.
  /// </summary>
  TAesBlockQuartet = array [0 .. 63] of Byte;

  /// <summary>
  ///   The AES block cipher in the encryption direction, for keys of 128, 192 and 256 bits. The implementation
  ///   is bitsliced: it uses no lookup table and no branch that depends on the key or on the data.
  ///   This is a building block. A block cipher on its own does not protect a message; use
  ///   TAes256GcmEncryption or TAesGcm for that.
  /// </summary>
  TAesBlockCipher = record
  private
    type
      TBitslicedState = array [0 .. 7] of UInt64;
      TKeyWords       = array [0 .. 59] of UInt32;

    const
      BlockSize           = 16;
      BlocksPerState      = 4;
      WordsPerBlock       = 4;
      BytesPerWord        = 4;
      MaximumRoundCount   = 14;
      RoundsAboveKeyWords = 6;
      KeyWordsOfAes256    = 8;
      Aes256MidPoint      = KeyWordsOfAes256 div 2;
      PairMask            = UInt64($0000FFFF0000FFFF);
      ByteMask            = UInt64($00FF00FF00FF00FF);
      OddBits             = UInt64($5555555555555555);
      EvenBits            = UInt64($AAAAAAAAAAAAAAAA);
      LowPairs            = UInt64($3333333333333333);
      HighPairs           = UInt64($CCCCCCCCCCCCCCCC);
      LowNibbles          = UInt64($0F0F0F0F0F0F0F0F);
      HighNibbles         = UInt64($F0F0F0F0F0F0F0F0);
      RoundConstants: array [0 .. 9] of Byte = ($01, $02, $04, $08, $10, $20, $40, $80, $1B, $36);

    var
      FRoundCount: Integer;
      FRoundKeys: array [0 .. MaximumRoundCount] of TBitslicedState;

    class function RoundCountFor(const KeySize: NativeInt): Integer; static;
    class function ExpandKeyWords(const Key: TBytes; const RoundCount: Integer): TKeyWords; static;
    class function SubstituteWord(const Value: UInt32): UInt32; static;
    class function BitsliceRoundKey(const KeyWords: TKeyWords; const Round: Integer): TBitslicedState; static;
    class procedure InterleaveIn(const Word0, Word1, Word2, Word3: UInt32; var LowHalf, HighHalf: UInt64); static;
    class procedure InterleaveOut(const LowHalf, HighHalf: UInt64;
                                  const BlockIndex: Integer;
                                  var Blocks: TAesBlockQuartet); static;
    class procedure Orthogonalize(var State: TBitslicedState); static;
    class procedure SwapBits(const LowMask, HighMask: UInt64;
                             const Shift: Integer;
                             var Left, Right: UInt64); static; inline;
    class procedure SubstituteBytes(var State: TBitslicedState); static;
    class procedure ShiftRows(var State: TBitslicedState); static;
    class procedure MixColumns(var State: TBitslicedState); static;
    class function RotateHalf(const Value: UInt64): UInt64; static; inline;
    procedure GuardHasKey;
    procedure AddRoundKey(const Round: Integer; var State: TBitslicedState); inline;

  public
    const
      Aes128KeySize = 16;
      Aes192KeySize = 24;
      Aes256KeySize = 32;

    /// <summary>
    ///   Expands a key.
    /// </summary>
    /// <param name="Key">The key: 16, 24 or 32 bytes.</param>
    /// <exception cref="ECrypto4DArgumentError">The key has another length.</exception>
    class function Create(const Key: TBytes): TAesBlockCipher; static;

    /// <summary>
    ///   True when KeySize is 16, 24 or 32.
    /// </summary>
    class function IsSupportedKeySize(const KeySize: NativeInt): Boolean; static;

    /// <summary>
    ///   Raises when IsSupportedKeySize is False for the length of Key.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The key is not 16, 24 or 32 bytes.</exception>
    class procedure GuardKey(const Key: TBytes); static;

    /// <summary>
    ///   Encrypts one block.
    /// </summary>
    /// <exception cref="ECrypto4DStateError">The cipher was never created or was wiped.</exception>
    function EncryptBlock(const Block: TAesBlock): TAesBlock;

    /// <summary>
    ///   Encrypts four blocks, each on its own. Costs the same as encrypting one block.
    /// </summary>
    /// <exception cref="ECrypto4DStateError">The cipher was never created or was wiped.</exception>
    function EncryptQuartet(const Blocks: TAesBlockQuartet): TAesBlockQuartet;

    /// <summary>
    ///   Overwrites the expanded key with zeros. The cipher cannot be used after this.
    /// </summary>
    procedure Wipe;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.ByteOrder;

resourcestring
  UnsupportedKeySize = 'An AES key must be 16, 24 or 32 bytes, but this one is %d bytes';
  CipherWithoutKey   = 'This AES cipher has no key: it was never created or it was wiped';

class function TAesBlockCipher.Create(const Key: TBytes): TAesBlockCipher;
begin
  GuardKey(Key);

  const RoundCount = RoundCountFor(Length(Key));
  var KeyWords     := ExpandKeyWords(Key, RoundCount);
  var RoundKey: TBitslicedState;

  Result.FRoundCount := RoundCount;
  for var Round := 0 to MaximumRoundCount do
  begin
    RoundKey                 := BitsliceRoundKey(KeyWords, Round);
    Result.FRoundKeys[Round] := RoundKey;
  end;

  FillChar(RoundKey, SizeOf(RoundKey), 0);
  FillChar(KeyWords, SizeOf(KeyWords), 0);
end;

class function TAesBlockCipher.IsSupportedKeySize(const KeySize: NativeInt): Boolean;
begin
  Result := (KeySize = Aes128KeySize) or (KeySize = Aes192KeySize) or (KeySize = Aes256KeySize);
end;

class procedure TAesBlockCipher.GuardKey(const Key: TBytes);
begin
  const KeySize = Length(Key);
  if not IsSupportedKeySize(KeySize) then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedKeySize, [KeySize]);
end;

class function TAesBlockCipher.RoundCountFor(const KeySize: NativeInt): Integer;
begin
  const KeyWordCount = Integer(KeySize div BytesPerWord);
  Result := KeyWordCount + RoundsAboveKeyWords;
end;

class function TAesBlockCipher.ExpandKeyWords(const Key: TBytes; const RoundCount: Integer): TKeyWords;
begin
  const KeyWordCount   = Length(Key) div BytesPerWord;
  const TotalWordCount = (RoundCount + 1) * WordsPerBlock;

  FillChar(Result, SizeOf(Result), 0);
  for var Index := 0 to KeyWordCount - 1 do
  begin
    Result[Index] := TByteOrder.LoadLittleEndian32(Key, Index * BytesPerWord);
  end;

  var Previous := Result[KeyWordCount - 1];
  for var Index := KeyWordCount to TotalWordCount - 1 do
  begin
    const PositionInKey    = Index mod KeyWordCount;
    const StartsNewKey     = (PositionInKey = 0);
    const IsAes256MidPoint = ((KeyWordCount = KeyWordsOfAes256) and (PositionInKey = Aes256MidPoint));

    if StartsNewKey then
    begin
      const Rotated  = (Previous shl 24) or (Previous shr 8);
      const Constant = RoundConstants[(Index div KeyWordCount) - 1];
      Previous := SubstituteWord(Rotated) xor Constant;
    end
    else if IsAes256MidPoint then
    begin
      Previous := SubstituteWord(Previous);
    end;

    Previous      := Previous xor Result[Index - KeyWordCount];
    Result[Index] := Previous;
  end;
end;

class function TAesBlockCipher.SubstituteWord(const Value: UInt32): UInt32;
begin
  var State := Default(TBitslicedState);
  State[0] := Value;

  Orthogonalize(State);
  SubstituteBytes(State);
  Orthogonalize(State);

  Result := UInt32(State[0]);
  FillChar(State, SizeOf(State), 0);
end;

class function TAesBlockCipher.BitsliceRoundKey(const KeyWords: TKeyWords; const Round: Integer): TBitslicedState;
begin
  const First = Round * WordsPerBlock;
  var LowHalf: UInt64  := 0;
  var HighHalf: UInt64 := 0;
  InterleaveIn(KeyWords[First], KeyWords[First + 1], KeyWords[First + 2], KeyWords[First + 3], LowHalf, HighHalf);

  for var Block := 0 to BlocksPerState - 1 do
  begin
    Result[Block]                  := LowHalf;
    Result[Block + BlocksPerState] := HighHalf;
  end;
  Orthogonalize(Result);

  LowHalf  := 0;
  HighHalf := 0;
end;

function TAesBlockCipher.EncryptBlock(const Block: TAesBlock): TAesBlock;
begin
  var Blocks := Default(TAesBlockQuartet);
  Move(Block[0], Blocks[0], BlockSize);

  var Encrypted := EncryptQuartet(Blocks);
  Move(Encrypted[0], Result[0], BlockSize);

  FillChar(Blocks, SizeOf(Blocks), 0);
  FillChar(Encrypted, SizeOf(Encrypted), 0);
end;

function TAesBlockCipher.EncryptQuartet(const Blocks: TAesBlockQuartet): TAesBlockQuartet;
begin
  GuardHasKey;

  var State: TBitslicedState;
  for var Block := 0 to BlocksPerState - 1 do
  begin
    const First = Block * BlockSize;
    const Word0 = TByteOrder.LoadLittleEndian32(Blocks, First);
    const Word1 = TByteOrder.LoadLittleEndian32(Blocks, First + BytesPerWord);
    const Word2 = TByteOrder.LoadLittleEndian32(Blocks, First + (2 * BytesPerWord));
    const Word3 = TByteOrder.LoadLittleEndian32(Blocks, First + (3 * BytesPerWord));
    InterleaveIn(Word0, Word1, Word2, Word3, State[Block], State[Block + BlocksPerState]);
  end;
  Orthogonalize(State);

  AddRoundKey(0, State);
  for var Round := 1 to FRoundCount - 1 do
  begin
    SubstituteBytes(State);
    ShiftRows(State);
    MixColumns(State);
    AddRoundKey(Round, State);
  end;
  SubstituteBytes(State);
  ShiftRows(State);
  AddRoundKey(FRoundCount, State);

  Orthogonalize(State);
  for var Block := 0 to BlocksPerState - 1 do
  begin
    InterleaveOut(State[Block], State[Block + BlocksPerState], Block, Result);
  end;

  FillChar(State, SizeOf(State), 0);
end;

procedure TAesBlockCipher.GuardHasKey;
begin
  const HasKey = (FRoundCount > 0);
  if not HasKey then
    raise ECrypto4DStateError.Create(CipherWithoutKey);
end;

procedure TAesBlockCipher.Wipe;
begin
  FillChar(Self, SizeOf(Self), 0);
end;

class procedure TAesBlockCipher.InterleaveIn(const Word0, Word1, Word2, Word3: UInt32; var LowHalf, HighHalf: UInt64);
begin
  var Spread0: UInt64 := Word0;
  var Spread1: UInt64 := Word1;
  var Spread2: UInt64 := Word2;
  var Spread3: UInt64 := Word3;

  Spread0 := (Spread0 or (Spread0 shl 16)) and PairMask;
  Spread1 := (Spread1 or (Spread1 shl 16)) and PairMask;
  Spread2 := (Spread2 or (Spread2 shl 16)) and PairMask;
  Spread3 := (Spread3 or (Spread3 shl 16)) and PairMask;

  Spread0 := (Spread0 or (Spread0 shl 8)) and ByteMask;
  Spread1 := (Spread1 or (Spread1 shl 8)) and ByteMask;
  Spread2 := (Spread2 or (Spread2 shl 8)) and ByteMask;
  Spread3 := (Spread3 or (Spread3 shl 8)) and ByteMask;

  LowHalf  := Spread0 or (Spread2 shl 8);
  HighHalf := Spread1 or (Spread3 shl 8);
end;

class procedure TAesBlockCipher.InterleaveOut(const LowHalf, HighHalf: UInt64;
                                              const BlockIndex: Integer;
                                              var Blocks: TAesBlockQuartet);
begin
  var Packed0 := LowHalf and ByteMask;
  var Packed1 := HighHalf and ByteMask;
  var Packed2 := (LowHalf shr 8) and ByteMask;
  var Packed3 := (HighHalf shr 8) and ByteMask;

  Packed0 := (Packed0 or (Packed0 shr 8)) and PairMask;
  Packed1 := (Packed1 or (Packed1 shr 8)) and PairMask;
  Packed2 := (Packed2 or (Packed2 shr 8)) and PairMask;
  Packed3 := (Packed3 or (Packed3 shr 8)) and PairMask;

  const First = BlockIndex * BlockSize;
  TByteOrder.StoreLittleEndian32(UInt32(Packed0) or UInt32(Packed0 shr 16), Blocks, First);
  TByteOrder.StoreLittleEndian32(UInt32(Packed1) or UInt32(Packed1 shr 16), Blocks, First + BytesPerWord);
  TByteOrder.StoreLittleEndian32(UInt32(Packed2) or UInt32(Packed2 shr 16), Blocks, First + (2 * BytesPerWord));
  TByteOrder.StoreLittleEndian32(UInt32(Packed3) or UInt32(Packed3 shr 16), Blocks, First + (3 * BytesPerWord));
end;

class procedure TAesBlockCipher.Orthogonalize(var State: TBitslicedState);
begin
  SwapBits(OddBits, EvenBits, 1, State[0], State[1]);
  SwapBits(OddBits, EvenBits, 1, State[2], State[3]);
  SwapBits(OddBits, EvenBits, 1, State[4], State[5]);
  SwapBits(OddBits, EvenBits, 1, State[6], State[7]);

  SwapBits(LowPairs, HighPairs, 2, State[0], State[2]);
  SwapBits(LowPairs, HighPairs, 2, State[1], State[3]);
  SwapBits(LowPairs, HighPairs, 2, State[4], State[6]);
  SwapBits(LowPairs, HighPairs, 2, State[5], State[7]);

  SwapBits(LowNibbles, HighNibbles, 4, State[0], State[4]);
  SwapBits(LowNibbles, HighNibbles, 4, State[1], State[5]);
  SwapBits(LowNibbles, HighNibbles, 4, State[2], State[6]);
  SwapBits(LowNibbles, HighNibbles, 4, State[3], State[7]);
end;

class procedure TAesBlockCipher.SwapBits(const LowMask, HighMask: UInt64;
                                         const Shift: Integer;
                                         var Left, Right: UInt64);
begin
  const OldLeft  = Left;
  const OldRight = Right;

  Left  := (OldLeft and LowMask) or ((OldRight and LowMask) shl Shift);
  Right := ((OldLeft and HighMask) shr Shift) or (OldRight and HighMask);
end;

procedure TAesBlockCipher.AddRoundKey(const Round: Integer; var State: TBitslicedState);
begin
  for var Index := Low(State) to High(State) do
  begin
    State[Index] := State[Index] xor FRoundKeys[Round][Index];
  end;
end;

class procedure TAesBlockCipher.ShiftRows(var State: TBitslicedState);
begin
  for var Index := Low(State) to High(State) do
  begin
    const Value = State[Index];
    State[Index] := (Value and UInt64($000000000000FFFF)) or
                    ((Value and UInt64($00000000FFF00000)) shr 4) or
                    ((Value and UInt64($00000000000F0000)) shl 12) or
                    ((Value and UInt64($0000FF0000000000)) shr 8) or
                    ((Value and UInt64($000000FF00000000)) shl 8) or
                    ((Value and UInt64($F000000000000000)) shr 12) or
                    ((Value and UInt64($0FFF000000000000)) shl 4);
  end;
end;

class procedure TAesBlockCipher.MixColumns(var State: TBitslicedState);
begin
  var Q := State;
  var R: TBitslicedState;
  for var Index := Low(Q) to High(Q) do
  begin
    R[Index] := (Q[Index] shr 16) or (Q[Index] shl 48);
  end;

  State[0] := Q[7] xor R[7] xor R[0] xor RotateHalf(Q[0] xor R[0]);
  State[1] := Q[0] xor R[0] xor Q[7] xor R[7] xor R[1] xor RotateHalf(Q[1] xor R[1]);
  State[2] := Q[1] xor R[1] xor R[2] xor RotateHalf(Q[2] xor R[2]);
  State[3] := Q[2] xor R[2] xor Q[7] xor R[7] xor R[3] xor RotateHalf(Q[3] xor R[3]);
  State[4] := Q[3] xor R[3] xor Q[7] xor R[7] xor R[4] xor RotateHalf(Q[4] xor R[4]);
  State[5] := Q[4] xor R[4] xor R[5] xor RotateHalf(Q[5] xor R[5]);
  State[6] := Q[5] xor R[5] xor R[6] xor RotateHalf(Q[6] xor R[6]);
  State[7] := Q[6] xor R[6] xor R[7] xor RotateHalf(Q[7] xor R[7]);

  FillChar(Q, SizeOf(Q), 0);
  FillChar(R, SizeOf(R), 0);
end;

class function TAesBlockCipher.RotateHalf(const Value: UInt64): UInt64;
begin
  Result := (Value shl 32) or (Value shr 32);
end;

class procedure TAesBlockCipher.SubstituteBytes(var State: TBitslicedState);
begin
  const X0  = State[7];
  const X1  = State[6];
  const X2  = State[5];
  const X3  = State[4];
  const X4  = State[3];
  const X5  = State[2];
  const X6  = State[1];
  const X7  = State[0];
  const Y14 = X3 xor X5;
  const Y13 = X0 xor X6;
  const Y9  = X0 xor X3;
  const Y8  = X0 xor X5;
  const T0  = X1 xor X2;
  const Y1  = T0 xor X7;
  const Y4  = Y1 xor X3;
  const Y12 = Y13 xor Y14;
  const Y2  = Y1 xor X0;
  const Y5  = Y1 xor X6;
  const Y3  = Y5 xor Y8;
  const T1  = X4 xor Y12;
  const Y15 = T1 xor X5;
  const Y20 = T1 xor X1;
  const Y6  = Y15 xor X7;
  const Y10 = Y15 xor T0;
  const Y11 = Y20 xor Y9;
  const Y7  = X7 xor Y11;
  const Y17 = Y10 xor Y11;
  const Y19 = Y10 xor Y8;
  const Y16 = T0 xor Y11;
  const Y21 = Y13 xor Y16;
  const Y18 = X0 xor Y16;
  const T2  = Y12 and Y15;
  const T3  = Y3 and Y6;
  const T4  = T3 xor T2;
  const T5  = Y4 and X7;
  const T6  = T5 xor T2;
  const T7  = Y13 and Y16;
  const T8  = Y5 and Y1;
  const T9  = T8 xor T7;
  const T10 = Y2 and Y7;
  const T11 = T10 xor T7;
  const T12 = Y9 and Y11;
  const T13 = Y14 and Y17;
  const T14 = T13 xor T12;
  const T15 = Y8 and Y10;
  const T16 = T15 xor T12;
  const T17 = T4 xor T14;
  const T18 = T6 xor T16;
  const T19 = T9 xor T14;
  const T20 = T11 xor T16;
  const T21 = T17 xor Y20;
  const T22 = T18 xor Y19;
  const T23 = T19 xor Y21;
  const T24 = T20 xor Y18;
  const T25 = T21 xor T22;
  const T26 = T21 and T23;
  const T27 = T24 xor T26;
  const T28 = T25 and T27;
  const T29 = T28 xor T22;
  const T30 = T23 xor T24;
  const T31 = T22 xor T26;
  const T32 = T31 and T30;
  const T33 = T32 xor T24;
  const T34 = T23 xor T33;
  const T35 = T27 xor T33;
  const T36 = T24 and T35;
  const T37 = T36 xor T34;
  const T38 = T27 xor T36;
  const T39 = T29 and T38;
  const T40 = T25 xor T39;
  const T41 = T40 xor T37;
  const T42 = T29 xor T33;
  const T43 = T29 xor T40;
  const T44 = T33 xor T37;
  const T45 = T42 xor T41;
  const Z0  = T44 and Y15;
  const Z1  = T37 and Y6;
  const Z2  = T33 and X7;
  const Z3  = T43 and Y16;
  const Z4  = T40 and Y1;
  const Z5  = T29 and Y7;
  const Z6  = T42 and Y11;
  const Z7  = T45 and Y17;
  const Z8  = T41 and Y10;
  const Z9  = T44 and Y12;
  const Z10 = T37 and Y3;
  const Z11 = T33 and Y4;
  const Z12 = T43 and Y13;
  const Z13 = T40 and Y5;
  const Z14 = T29 and Y2;
  const Z15 = T42 and Y9;
  const Z16 = T45 and Y14;
  const Z17 = T41 and Y8;
  const T46 = Z15 xor Z16;
  const T47 = Z10 xor Z11;
  const T48 = Z5 xor Z13;
  const T49 = Z9 xor Z10;
  const T50 = Z2 xor Z12;
  const T51 = Z2 xor Z5;
  const T52 = Z7 xor Z8;
  const T53 = Z0 xor Z3;
  const T54 = Z6 xor Z7;
  const T55 = Z16 xor Z17;
  const T56 = Z12 xor T48;
  const T57 = T50 xor T53;
  const T58 = Z4 xor T46;
  const T59 = Z3 xor T54;
  const T60 = T46 xor T57;
  const T61 = Z14 xor T57;
  const T62 = T52 xor T58;
  const T63 = T49 xor T58;
  const T64 = Z4 xor T59;
  const T65 = T61 xor T62;
  const T66 = Z1 xor T63;
  const S0  = T59 xor T63;
  const S6  = T56 xor not T62;
  const S7  = T48 xor not T60;
  const T67 = T64 xor T65;
  const S3  = T53 xor T66;
  const S4  = T51 xor T66;
  const S5  = T47 xor T65;
  const S1  = T64 xor not S3;
  const S2  = T55 xor not T67;

  State[7] := S0;
  State[6] := S1;
  State[5] := S2;
  State[4] := S3;
  State[3] := S4;
  State[2] := S5;
  State[1] := S6;
  State[0] := S7;
end;

end.
