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
      SaltWordCount   = 4;
      MagicWordCount  = 6;
      EncryptionCount = 64;
      FeistelRounds   = 16;
      ByteMask        = $FF;

    type
      TKeyWords   = TBlowfishTables.TSubkeys;
      TSaltWords  = array [0 .. SaltWordCount - 1] of UInt32;
      TMagicWords = array [0 .. MagicWordCount - 1] of UInt32;
      TMagicBytes = array [0 .. (MagicWordCount * BytesPerWord) - 1] of Byte;

    const
      MagicText: TMagicWords = ($4F727068, $65616E42, $65686F6C, $64657253, $63727944, $6F756274);

    var
      FSubkeys: TBlowfishTables.TSubkeys;
      FSBoxes: TBlowfishTables.TSBoxes;

    class procedure GuardArguments(const Key, Salt: TBytes; const Cost: Integer); static;
    class function CyclicKeyWords(const Source: TBytes): TKeyWords; static;
    class function SaltWordsOf(const Salt: TBytes): TSaltWords; static;

    constructor Create;
    procedure ExpandKey(const KeyWords: TKeyWords; const SaltWords: TSaltWords);
    function EncryptMagicText: TBytes;
    procedure Encipher(var Left, Right: UInt32);
    function Feistel(const Value: UInt32): UInt32; inline;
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

    destructor Destroy; override;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.ByteOrder;

resourcestring
  UnsupportedKeySize  = 'A bcrypt key must be from 1 up to %d bytes, but this one is %d bytes';
  UnsupportedSaltSize = 'A bcrypt salt must be %d bytes, but this one is %d bytes';
  UnsupportedCost     = 'A bcrypt cost must be from %d up to %d, but it is %d';

class function TBcrypt.Derive(const Key, Salt: TBytes; const Cost: Integer): TBytes;
begin
  GuardArguments(Key, Salt, Cost);

  const NoSalt  = Default(TSaltWords);
  var KeyWords  := CyclicKeyWords(Key);
  var SaltAsKey := CyclicKeyWords(Salt);
  var SaltWords := SaltWordsOf(Salt);
  const State   = TBcrypt.Create;
  try
    State.ExpandKey(KeyWords, SaltWords);

    const RoundCount = UInt64(1) shl Cost;
    var Round: UInt64 := 0;
    while Round < RoundCount do
    begin
      State.ExpandKey(KeyWords, NoSalt);
      State.ExpandKey(SaltAsKey, NoSalt);
      Inc(Round);
    end;

    Result := State.EncryptMagicText;
  finally
    State.Free;
    FillChar(KeyWords, SizeOf(KeyWords), 0);
    FillChar(SaltAsKey, SizeOf(SaltAsKey), 0);
    FillChar(SaltWords, SizeOf(SaltWords), 0);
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

class function TBcrypt.CyclicKeyWords(const Source: TBytes): TKeyWords;
begin
  const SourceSize = Length(Source);
  for var WordIndex := Low(Result) to High(Result) do
  begin
    var Word: UInt32 := 0;
    for var ByteIndex := 0 to BytesPerWord - 1 do
    begin
      const Position = ((WordIndex * BytesPerWord) + ByteIndex) mod SourceSize;
      Word := (Word shl BitsPerByte) or Source[Position];
    end;
    Result[WordIndex] := Word;
  end;
end;

class function TBcrypt.SaltWordsOf(const Salt: TBytes): TSaltWords;
begin
  for var Index := Low(Result) to High(Result) do
  begin
    Result[Index] := TByteOrder.LoadBigEndian32(Salt, Index * BytesPerWord);
  end;
end;

constructor TBcrypt.Create;
begin
  inherited Create;

  FSubkeys := TBlowfishTables.InitialSubkeys;
  FSBoxes  := TBlowfishTables.InitialSBoxes;
end;

destructor TBcrypt.Destroy;
begin
  Wipe;
  inherited Destroy;
end;

procedure TBcrypt.ExpandKey(const KeyWords: TKeyWords; const SaltWords: TSaltWords);
begin
  for var Index := Low(FSubkeys) to High(FSubkeys) do
  begin
    FSubkeys[Index] := FSubkeys[Index] xor KeyWords[Index];
  end;

  var SaltIndex     := 0;
  var Left: UInt32  := 0;
  var Right: UInt32 := 0;
  for var Pair := 0 to (TBlowfishTables.SubkeyCount div 2) - 1 do
  begin
    Left  := Left xor SaltWords[SaltIndex mod SaltWordCount];
    Right := Right xor SaltWords[(SaltIndex + 1) mod SaltWordCount];
    Inc(SaltIndex, 2);
    Encipher(Left, Right);
    FSubkeys[Pair * 2]       := Left;
    FSubkeys[(Pair * 2) + 1] := Right;
  end;

  for var Box := Low(FSBoxes) to High(FSBoxes) do
  begin
    for var Pair := 0 to (TBlowfishTables.SBoxSize div 2) - 1 do
    begin
      Left  := Left xor SaltWords[SaltIndex mod SaltWordCount];
      Right := Right xor SaltWords[(SaltIndex + 1) mod SaltWordCount];
      Inc(SaltIndex, 2);
      Encipher(Left, Right);
      FSBoxes[Box, Pair * 2]       := Left;
      FSBoxes[Box, (Pair * 2) + 1] := Right;
    end;
  end;

  Left  := 0;
  Right := 0;
end;

function TBcrypt.EncryptMagicText: TBytes;
begin
  var Words := MagicText;
  for var Repetition := 1 to EncryptionCount do
  begin
    Encipher(Words[0], Words[1]);
    Encipher(Words[2], Words[3]);
    Encipher(Words[4], Words[5]);
  end;

  var Bytes: TMagicBytes;
  for var Index := Low(Words) to High(Words) do
  begin
    TByteOrder.StoreBigEndian32(Words[Index], Bytes, Index * BytesPerWord);
  end;

  SetLength(Result, HashSize);
  Move(Bytes[0], Result[0], HashSize);

  FillChar(Words, SizeOf(Words), 0);
  FillChar(Bytes, SizeOf(Bytes), 0);
end;

{$I Crypto4D.OverflowOff.inc}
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

function TBcrypt.Feistel(const Value: UInt32): UInt32;
begin
  const Sum = FSBoxes[0, Value shr 24] + FSBoxes[1, (Value shr 16) and ByteMask];
  Result := (Sum xor FSBoxes[2, (Value shr 8) and ByteMask]) + FSBoxes[3, Value and ByteMask];
end;
{$I Crypto4D.OverflowRestore.inc}

procedure TBcrypt.Wipe;
begin
  FillChar(FSubkeys, SizeOf(FSubkeys), 0);
  FillChar(FSBoxes, SizeOf(FSBoxes), 0);
end;

end.
