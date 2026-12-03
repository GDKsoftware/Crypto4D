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
      BitsPerCharacter   = 6;
      BitsPerByte        = 8;
      CharactersPerGroup = 4;
      ImpossibleLength   = 1;
      CharacterMask      = $3F;
      BufferMask         = $FFFF;
      NotFoundFlag       = $100;
      SignBit            = 31;

    class function TryDecodeText(const Text, Alphabet: string;
                                 const AcceptsLeftoverBits: Boolean;
                                 out Bytes: TBytes): Boolean; static;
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
    ///   Encodes bytes. Bits of the last character that follow the last byte are zero.
    /// </summary>
    /// <param name="Bytes">Bytes to encode; may be empty.</param>
    /// <param name="Alphabet">The 64 characters that stand for the values 0 up to 63.</param>
    /// <remarks>Each value is compared with every position of the alphabet, with masks and without a branch
    ///   or an index that depends on the bytes, so the time depends on the number of bytes only.</remarks>
    class function Encode(const Bytes: TBytes; const Alphabet: string): string; static;

    /// <summary>
    ///   Decodes text as Encode writes it.
    /// </summary>
    /// <param name="Text">Text to decode; may be empty.</param>
    /// <param name="Alphabet">The 64 characters that stand for the values 0 up to 63.</param>
    /// <param name="Bytes">The decoded bytes when the result is True, otherwise empty.</param>
    /// <returns>False when Text holds a character outside the alphabet, padding included, has a length that
    ///   no number of bytes encodes to, or has a bit set after the last whole byte.</returns>
    /// <remarks>Each character is compared with every character of the alphabet, with masks and without a
    ///   branch, so the time does not depend on the value of the text, only on its length.</remarks>
    class function TryDecode(const Text, Alphabet: string; out Bytes: TBytes): Boolean; static;

    /// <summary>
    ///   Decodes text as TryDecode does, but ignores the bits after the last whole byte. bcrypt salts made by
    ///   other libraries carry such bits, and bcrypt itself ignores them.
    /// </summary>
    class function TryDecodeIgnoringLeftoverBits(const Text, Alphabet: string; out Bytes: TBytes): Boolean; static;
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
      Buffer := ((Buffer shl BitsPerByte) or Value) and BufferMask;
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
  Result := TryDecodeText(Text, Alphabet, False, Bytes);
end;

class function TUnpaddedBase64.TryDecodeIgnoringLeftoverBits(const Text, Alphabet: string; out Bytes: TBytes): Boolean;
begin
  Result := TryDecodeText(Text, Alphabet, True, Bytes);
end;

class function TUnpaddedBase64.TryDecodeText(const Text, Alphabet: string;
                                             const AcceptsLeftoverBits: Boolean;
                                             out Bytes: TBytes): Boolean;
begin
  Bytes := nil;

  const TextLength        = Length(Text);
  const HasPossibleLength = ((TextLength mod CharactersPerGroup) <> ImpossibleLength);
  if not HasPossibleLength then
    Exit(False);

  const DecodedSize = (Int64(TextLength) * BitsPerCharacter) div BitsPerByte;
  var Decoded: TBytes;
  SetLength(Decoded, NativeInt(DecodedSize));

  var Buffer: UInt32   := 0;
  var Missing: UInt32  := 0;
  var BitCount         := 0;
  var Position         := 0;
  for var Character in Text do
  begin
    const Value = ValueOf(Character, Alphabet);
    Missing := Missing or (Value and NotFoundFlag);
    Buffer  := ((Buffer shl BitsPerCharacter) or (Value and CharacterMask)) and BufferMask;
    Inc(BitCount, BitsPerCharacter);

    const HasWholeByte = (BitCount >= BitsPerByte);
    if HasWholeByte then
    begin
      Dec(BitCount, BitsPerByte);
      Decoded[Position] := Byte(Buffer shr BitCount);
      Inc(Position);
    end;
  end;

  if not AcceptsLeftoverBits then
  begin
    const LeftoverMask = (UInt32(1) shl BitCount) - 1;
    const LeftoverZero = EqualMask(Buffer and LeftoverMask, 0);
    Missing := Missing or ((not LeftoverZero) and NotFoundFlag);
  end;

  const IsValid = (Missing = 0);
  if not IsValid then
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

{$I Crypto4D.OverflowOff.inc}
class function TUnpaddedBase64.EqualMask(const Left, Right: UInt32): UInt32;
begin
  const Difference = Left xor Right;
  const IsEqualBit = (Difference - UInt32(1)) shr SignBit;
  Result := UInt32(0) - IsEqualBit;
end;
{$I Crypto4D.OverflowRestore.inc}

end.
