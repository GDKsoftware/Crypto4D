unit Crypto4D.Bcrypt;

interface

uses
  System.SysUtils,
  Crypto4D.BlowfishTables;

type
  /// <summary>
  ///   The bcrypt function of Provos and Mazieres: Blowfish with an expensive key setup. This is the raw
  ///   function with bytes in and bytes out; TPasswordHash builds the "$2b$" strings on top of it.
  ///   Blowfish looks up its S-boxes with indexes that depend on the key, as every bcrypt does.
  /// </summary>
  TBcrypt = class
  private
    const
      BytesPerWord    = 4;
      BitsPerByte     = 8;
      EncryptionCount = 64;
      FeistelRounds   = 16;
      MagicText: array [0 .. 5] of UInt32 = ($4F727068, $65616E42, $65686F6C, $64657253, $63727944, $6F756274);

    var
      FSubkeys: array [0 .. TBlowfishTables.SubkeyCount - 1] of UInt32;
      FSBoxes: array [0 .. TBlowfishTables.SBoxCount - 1, 0 .. TBlowfishTables.SBoxSize - 1] of UInt32;

    class procedure GuardArguments(const Key, Salt: TBytes; const Cost: Integer); static;
    class function NextWord(const Source: TBytes; var Position: Integer): UInt32; static;

    constructor Create;
    procedure ExpandKey(const Key, Salt: TBytes);
    procedure Encipher(var Left, Right: UInt32);
    function Feistel(const Value: UInt32): UInt32; inline;
    function EncryptMagicText: TBytes;
    procedure Wipe;

  public
    const
      SaltSize       = 16;
      HashSize       = 23;
      MinimumCost    = 4;
      MaximumCost    = 31;
      MaximumKeySize = 72;

    /// <summary>
    ///   Computes bcrypt.
    /// </summary>
    /// <param name="Key">The Blowfish key, from 1 up to 72 bytes. For a password hash this is the password as
    ///   UTF-8 followed by one zero byte.</param>
    /// <param name="Salt">16 bytes.</param>
    /// <param name="Cost">The work factor, from 4 up to 31. The key setup runs 2^Cost times.</param>
    /// <returns>23 bytes.</returns>
    /// <exception cref="ECrypto4DArgumentError">The key, the salt or the cost is outside these
    ///   limits.</exception>
    class function Derive(const Key, Salt: TBytes; const Cost: Integer): TBytes; static;
  end;

implementation

uses
  Crypto4D.Errors;

resourcestring
  UnsupportedKeySize  = 'A bcrypt key must be from 1 up to %d bytes, but this one is %d bytes';
  UnsupportedSaltSize = 'A bcrypt salt must be %d bytes, but this one is %d bytes';
  UnsupportedCost     = 'A bcrypt cost must be from %d up to %d, but it is %d';

class function TBcrypt.Derive(const Key, Salt: TBytes; const Cost: Integer): TBytes;
begin
  GuardArguments(Key, Salt, Cost);

  const State = TBcrypt.Create;
  try
    State.ExpandKey(Key, Salt);

    const RoundCount = UInt64(1) shl Cost;
    var Round: UInt64 := 0;
    while Round < RoundCount do
    begin
      State.ExpandKey(Key, nil);
      State.ExpandKey(Salt, nil);
      Inc(Round);
    end;

    Result := State.EncryptMagicText;
  finally
    State.Wipe;
    State.Free;
  end;
end;

class procedure TBcrypt.GuardArguments(const Key, Salt: TBytes; const Cost: Integer);
begin
  const KeySize         = Length(Key);
  const HasValidKeySize = ((KeySize >= 1) and (KeySize <= MaximumKeySize));
  if not HasValidKeySize then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedKeySize, [MaximumKeySize, KeySize]);

  const ActualSaltSize   = Length(Salt);
  const HasValidSaltSize = (ActualSaltSize = SaltSize);
  if not HasValidSaltSize then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedSaltSize, [SaltSize, ActualSaltSize]);

  const HasValidCost = ((Cost >= MinimumCost) and (Cost <= MaximumCost));
  if not HasValidCost then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedCost, [MinimumCost, MaximumCost, Cost]);
end;

constructor TBcrypt.Create;
begin
  inherited Create;

  for var Index := Low(FSubkeys) to High(FSubkeys) do
  begin
    FSubkeys[Index] := TBlowfishTables.InitialSubkeys[Index];
  end;

  for var Box := Low(FSBoxes) to High(FSBoxes) do
  begin
    for var Index := 0 to TBlowfishTables.SBoxSize - 1 do
    begin
      FSBoxes[Box, Index] := TBlowfishTables.InitialSBoxes[Box, Index];
    end;
  end;
end;

procedure TBcrypt.ExpandKey(const Key, Salt: TBytes);
begin
  var KeyPosition := 0;
  for var Index := Low(FSubkeys) to High(FSubkeys) do
  begin
    FSubkeys[Index] := FSubkeys[Index] xor NextWord(Key, KeyPosition);
  end;

  var SaltPosition  := 0;
  var Left: UInt32  := 0;
  var Right: UInt32 := 0;
  for var Pair := 0 to (TBlowfishTables.SubkeyCount div 2) - 1 do
  begin
    Left  := Left xor NextWord(Salt, SaltPosition);
    Right := Right xor NextWord(Salt, SaltPosition);
    Encipher(Left, Right);
    FSubkeys[Pair * 2]       := Left;
    FSubkeys[(Pair * 2) + 1] := Right;
  end;

  for var Box := Low(FSBoxes) to High(FSBoxes) do
  begin
    for var Pair := 0 to (TBlowfishTables.SBoxSize div 2) - 1 do
    begin
      Left  := Left xor NextWord(Salt, SaltPosition);
      Right := Right xor NextWord(Salt, SaltPosition);
      Encipher(Left, Right);
      FSBoxes[Box, Pair * 2]       := Left;
      FSBoxes[Box, (Pair * 2) + 1] := Right;
    end;
  end;
end;

class function TBcrypt.NextWord(const Source: TBytes; var Position: Integer): UInt32;
begin
  Result := 0;
  const SourceSize = Length(Source);
  const IsEmpty    = (SourceSize = 0);
  if IsEmpty then
    Exit;

  for var Index := 1 to BytesPerWord do
  begin
    Result := (Result shl BitsPerByte) or Source[Position];
    Inc(Position);
    const IsPastTheEnd = (Position = SourceSize);
    if IsPastTheEnd then
      Position := 0;
  end;
end;

procedure TBcrypt.Encipher(var Left, Right: UInt32);
begin
  var Upper := Left xor FSubkeys[0];
  var Lower := Right;

  var Round := 1;
  while Round <= FeistelRounds do
  begin
    Lower := Lower xor Feistel(Upper) xor FSubkeys[Round];
    Upper := Upper xor Feistel(Lower) xor FSubkeys[Round + 1];
    Inc(Round, 2);
  end;

  Left  := Lower xor FSubkeys[FeistelRounds + 1];
  Right := Upper;
end;

{$IFOPT Q+}{$DEFINE CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$OVERFLOWCHECKS OFF}{$ENDIF}
function TBcrypt.Feistel(const Value: UInt32): UInt32;
begin
  const Sum = FSBoxes[0, Value shr 24] + FSBoxes[1, (Value shr 16) and $FF];
  Result := (Sum xor FSBoxes[2, (Value shr 8) and $FF]) + FSBoxes[3, Value and $FF];
end;
{$IFDEF CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$OVERFLOWCHECKS ON}{$UNDEF CRYPTO4D_RESTORE_OVERFLOWCHECKS}{$ENDIF}

function TBcrypt.EncryptMagicText: TBytes;
begin
  var Words: array [0 .. High(MagicText)] of UInt32;
  for var Index := Low(Words) to High(Words) do
  begin
    Words[Index] := MagicText[Index];
  end;

  for var Repetition := 1 to EncryptionCount do
  begin
    Encipher(Words[0], Words[1]);
    Encipher(Words[2], Words[3]);
    Encipher(Words[4], Words[5]);
  end;

  SetLength(Result, HashSize);
  for var Index := 0 to HashSize - 1 do
  begin
    const Shift = (BytesPerWord - 1 - (Index mod BytesPerWord)) * BitsPerByte;
    Result[Index] := Byte(Words[Index div BytesPerWord] shr Shift);
  end;
  FillChar(Words, SizeOf(Words), 0);
end;

procedure TBcrypt.Wipe;
begin
  FillChar(FSubkeys, SizeOf(FSubkeys), 0);
  FillChar(FSBoxes, SizeOf(FSBoxes), 0);
end;

end.
