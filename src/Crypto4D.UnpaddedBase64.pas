unit Crypto4D.UnpaddedBase64;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   Base64 without padding and without line breaks, as password hash strings use it, for an alphabet of
  ///   choice.
  /// </summary>
  TUnpaddedBase64 = class
  private
    const
      BitsPerCharacter = 6;
      BitsPerByte      = 8;
      CharacterMask    = $3F;
      NotFoundFlag     = $100;

    class function CharacterOf(const Value: UInt32; const Alphabet: string): Char; static;
    class function ValueOf(const Character: Char; const Alphabet: string): UInt32; static;
    class function EqualMask(const Left, Right: UInt32): UInt32; static;

  public
    const
      /// <summary>The alphabet of RFC 4648, used by Argon2 and PBKDF2 hash strings.</summary>
      StandardAlphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      /// <summary>The alphabet of bcrypt hash strings.</summary>
      BcryptAlphabet   = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

    /// <summary>
    ///   Encodes bytes.
    /// </summary>
    /// <param name="Bytes">Bytes to encode; may be empty.</param>
    /// <param name="Alphabet">The 64 characters that stand for the values 0 up to 63.</param>
    /// <remarks>Each value is compared with every position of the alphabet, with masks and without a branch
    ///   or an index that depends on the bytes, so the time depends on the number of bytes only.</remarks>
    class function Encode(const Bytes: TBytes; const Alphabet: string): string; static;

    /// <summary>
    ///   Decodes text. Bits left over after the last whole byte are ignored.
    /// </summary>
    /// <param name="Text">Text to decode; may be empty.</param>
    /// <param name="Alphabet">The 64 characters that stand for the values 0 up to 63.</param>
    /// <param name="Bytes">The decoded bytes when the result is True, otherwise empty.</param>
    /// <returns>False when Text holds a character outside the alphabet, padding included, or has a length
    ///   that no number of bytes encodes to.</returns>
    /// <remarks>Each character is compared with every character of the alphabet, with masks and without a
    ///   branch, so the time does not depend on the value of the text, only on its length.</remarks>
    class function TryDecode(const Text, Alphabet: string; out Bytes: TBytes): Boolean; static;
  end;

implementation

class function TUnpaddedBase64.Encode(const Bytes: TBytes; const Alphabet: string): string;
begin
  const Builder = TStringBuilder.Create;
  try
    var Buffer: UInt32 := 0;
    var BitCount := 0;
    for var Value in Bytes do
    begin
      Buffer := ((Buffer shl BitsPerByte) or Value) and $FFFF;
      Inc(BitCount, BitsPerByte);
      while BitCount >= BitsPerCharacter do
      begin
        Dec(BitCount, BitsPerCharacter);
        const Character = CharacterOf((Buffer shr BitCount) and CharacterMask, Alphabet);
        Builder.Append(Character);
      end;
    end;

    const HasLeftover = (BitCount > 0);
    if HasLeftover then
    begin
      const LastCharacter = CharacterOf((Buffer shl (BitsPerCharacter - BitCount)) and CharacterMask, Alphabet);
      Builder.Append(LastCharacter);
    end;

    Result := Builder.ToString;
  finally
    Builder.Free;
  end;
end;

class function TUnpaddedBase64.CharacterOf(const Value: UInt32; const Alphabet: string): Char;
begin
  var Code: UInt32 := 0;
  for var Index := 1 to Length(Alphabet) do
  begin
    const Position  = UInt32(Index - 1);
    const Mask      = EqualMask(Position, Value);
    const Candidate = UInt32(Ord(Alphabet[Index]));
    Code := Code or (Mask and Candidate);
  end;

  Result := Char(Code);
end;

class function TUnpaddedBase64.TryDecode(const Text, Alphabet: string; out Bytes: TBytes): Boolean;
begin
  Bytes := nil;

  const TextLength        = Length(Text);
  const HasPossibleLength = ((TextLength mod 4) <> 1);
  if not HasPossibleLength then
    Exit(False);

  var Decoded: TBytes;
  SetLength(Decoded, (TextLength * BitsPerCharacter) div BitsPerByte);

  var Buffer: UInt32   := 0;
  var Missing: UInt32  := 0;
  var BitCount         := 0;
  var Position         := 0;
  for var Character in Text do
  begin
    const Value = ValueOf(Character, Alphabet);
    Missing := Missing or (Value and NotFoundFlag);
    Buffer  := ((Buffer shl BitsPerCharacter) or (Value and CharacterMask)) and $FFFF;
    Inc(BitCount, BitsPerCharacter);

    const HasWholeByte = (BitCount >= BitsPerByte);
    if HasWholeByte then
    begin
      Dec(BitCount, BitsPerByte);
      Decoded[Position] := Byte(Buffer shr BitCount);
      Inc(Position);
    end;
  end;

  const IsInAlphabet = (Missing = 0);
  if not IsInAlphabet then
    Exit(False);

  Bytes  := Decoded;
  Result := True;
end;

class function TUnpaddedBase64.ValueOf(const Character: Char; const Alphabet: string): UInt32;
begin
  var Value: UInt32 := 0;
  var Found: UInt32 := 0;
  const CharacterCode = UInt32(Ord(Character));
  for var Index := 1 to Length(Alphabet) do
  begin
    const Candidate = UInt32(Ord(Alphabet[Index]));
    const Mask      = EqualMask(Candidate, CharacterCode);
    Value := Value or (Mask and UInt32(Index - 1));
    Found := Found or Mask;
  end;

  Result := Value or ((not Found) and NotFoundFlag);
end;

{$IFOPT Q+}{$DEFINE CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$OVERFLOWCHECKS OFF}{$ENDIF}
class function TUnpaddedBase64.EqualMask(const Left, Right: UInt32): UInt32;
begin
  const Difference = Left xor Right;
  const IsEqualBit = (Difference - UInt32(1)) shr 31;
  Result := UInt32(0) - IsEqualBit;
end;
{$IFDEF CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$OVERFLOWCHECKS ON}{$UNDEF CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$ENDIF}

end.
