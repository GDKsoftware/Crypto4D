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
      NotFound         = -1;

    class function ValueOf(const Character: Char; const Alphabet: string): Integer; static;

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
    class function Encode(const Bytes: TBytes; const Alphabet: string): string; static;

    /// <summary>
    ///   Decodes text. Bits left over after the last whole byte are ignored.
    /// </summary>
    /// <param name="Text">Text to decode; may be empty.</param>
    /// <param name="Alphabet">The 64 characters that stand for the values 0 up to 63.</param>
    /// <param name="Bytes">The decoded bytes when the result is True, otherwise empty.</param>
    /// <returns>False when Text holds a character outside the alphabet, padding included, or has a length
    ///   that no number of bytes encodes to.</returns>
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
        Builder.Append(Alphabet[((Buffer shr BitCount) and CharacterMask) + 1]);
      end;
    end;

    const HasLeftover = (BitCount > 0);
    if HasLeftover then
      Builder.Append(Alphabet[((Buffer shl (BitsPerCharacter - BitCount)) and CharacterMask) + 1]);

    Result := Builder.ToString;
  finally
    Builder.Free;
  end;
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

  var Buffer: UInt32 := 0;
  var BitCount := 0;
  var Position := 0;
  for var Character in Text do
  begin
    const Value      = ValueOf(Character, Alphabet);
    const IsInAlphabet = (Value <> NotFound);
    if not IsInAlphabet then
      Exit(False);

    Buffer := ((Buffer shl BitsPerCharacter) or UInt32(Value)) and $FFFF;
    Inc(BitCount, BitsPerCharacter);
    const HasWholeByte = (BitCount >= BitsPerByte);
    if HasWholeByte then
    begin
      Dec(BitCount, BitsPerByte);
      Decoded[Position] := Byte(Buffer shr BitCount);
      Inc(Position);
    end;
  end;

  Bytes  := Decoded;
  Result := True;
end;

class function TUnpaddedBase64.ValueOf(const Character: Char; const Alphabet: string): Integer;
begin
  Result := NotFound;
  for var Index := 1 to Length(Alphabet) do
  begin
    const IsMatch = (Alphabet[Index] = Character);
    if IsMatch then
      Exit(Index - 1);
  end;
end;

end.
