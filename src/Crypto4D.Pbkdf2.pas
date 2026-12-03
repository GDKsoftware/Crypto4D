unit Crypto4D.Pbkdf2;

interface

uses
  System.SysUtils,
  System.Hash;

type
  /// <summary>
  ///   PBKDF2 (RFC 8018) with HMAC-SHA-256. This is the raw function with bytes in and bytes out;
  ///   TPasswordHash builds password hash strings on top of it.
  /// </summary>
  TPbkdf2HmacSha256 = class
  private
    const
      HashBlockSize = 64;
      DigestSize    = 32;
      InnerPadByte  = $36;
      OuterPadByte  = $5C;

    var
      FInnerStart: THashSHA2;
      FOuterStart: THashSHA2;

    class procedure GuardArguments(const Iterations, OutputSize: Integer); static;
    class function BlockKey(const Password: TBytes): TBytes; static;
    class function PaddedKey(const Key: TBytes; const PadByte: Byte): TBytes; static;
    class function BigEndian32(const Value: UInt32): TBytes; static;
    class procedure WipeState(var State: THashSHA2); static;

    constructor Create(const Password: TBytes);
    function Mac(const First, Second: TBytes): TBytes;
    function DeriveBlock(const Salt: TBytes; const BlockNumber: UInt32; const Iterations: Integer): TBytes;
    procedure Wipe;

  public
    /// <summary>
    ///   Computes PBKDF2-HMAC-SHA-256.
    /// </summary>
    /// <param name="Password">The password; may be empty.</param>
    /// <param name="Salt">The salt; 16 random bytes are recommended.</param>
    /// <param name="Iterations">At least 1. The OWASP Password Storage Cheat Sheet asks for 600,000 when
    ///   this function stores passwords.</param>
    /// <param name="OutputSize">Number of bytes to return, at least 1.</param>
    /// <returns>OutputSize bytes.</returns>
    /// <exception cref="ECrypto4DArgumentError">Iterations or OutputSize is smaller than 1.</exception>
    class function Derive(const Password, Salt: TBytes; const Iterations, OutputSize: Integer): TBytes; static;
  end;

implementation

uses
  System.Math,
  Crypto4D.Errors,
  Crypto4D.Bytes;

resourcestring
  TooFewIterations = 'PBKDF2 needs at least 1 iteration, but got %d';
  OutputTooShort   = 'A PBKDF2 output must be at least 1 byte, but %d bytes were asked for';

class function TPbkdf2HmacSha256.Derive(const Password, Salt: TBytes; const Iterations, OutputSize: Integer): TBytes;
begin
  GuardArguments(Iterations, OutputSize);

  const Computation = TPbkdf2HmacSha256.Create(Password);
  try
    SetLength(Result, OutputSize);
    var Offset := 0;
    var BlockNumber: UInt32 := 1;
    while Offset < OutputSize do
    begin
      const Block     = Computation.DeriveBlock(Salt, BlockNumber, Iterations);
      const ChunkSize = Min(OutputSize - Offset, DigestSize);
      Move(Block[0], Result[Offset], ChunkSize);
      TByteArrays.Wipe(Block);

      Inc(Offset, ChunkSize);
      Inc(BlockNumber);
    end;
  finally
    Computation.Wipe;
    Computation.Free;
  end;
end;

class procedure TPbkdf2HmacSha256.GuardArguments(const Iterations, OutputSize: Integer);
begin
  const HasIterations = (Iterations >= 1);
  if not HasIterations then
    raise ECrypto4DArgumentError.CreateFmt(TooFewIterations, [Iterations]);

  const HasOutput = (OutputSize >= 1);
  if not HasOutput then
    raise ECrypto4DArgumentError.CreateFmt(OutputTooShort, [OutputSize]);
end;

constructor TPbkdf2HmacSha256.Create(const Password: TBytes);
begin
  inherited Create;

  const Key      = BlockKey(Password);
  const InnerPad = PaddedKey(Key, InnerPadByte);
  const OuterPad = PaddedKey(Key, OuterPadByte);

  FInnerStart := THashSHA2.Create;
  FInnerStart.Update(InnerPad);
  FOuterStart := THashSHA2.Create;
  FOuterStart.Update(OuterPad);

  TByteArrays.Wipe(Key);
  TByteArrays.Wipe(InnerPad);
  TByteArrays.Wipe(OuterPad);
end;

class function TPbkdf2HmacSha256.BlockKey(const Password: TBytes): TBytes;
begin
  const FitsInBlock = (Length(Password) <= HashBlockSize);
  if FitsInBlock then
  begin
    const PasswordCopy = Copy(Password);
    Exit(PasswordCopy);
  end;

  var Hasher := THashSHA2.Create;
  Hasher.Update(Password);
  Result := Hasher.HashAsBytes;
  WipeState(Hasher);
end;

class function TPbkdf2HmacSha256.PaddedKey(const Key: TBytes; const PadByte: Byte): TBytes;
begin
  SetLength(Result, HashBlockSize);
  for var Index := 0 to HashBlockSize - 1 do
  begin
    Result[Index] := PadByte;
  end;

  for var Index := 0 to High(Key) do
  begin
    Result[Index] := Key[Index] xor PadByte;
  end;
end;

function TPbkdf2HmacSha256.DeriveBlock(const Salt: TBytes; const BlockNumber: UInt32; const Iterations: Integer): TBytes;
begin
  const Counter = BigEndian32(BlockNumber);
  var Link      := Mac(Salt, Counter);
  Result := Copy(Link);

  for var Iteration := 2 to Iterations do
  begin
    const NextLink = Mac(Link, nil);
    TByteArrays.Wipe(Link);
    Link := NextLink;
    for var Index := 0 to DigestSize - 1 do
    begin
      Result[Index] := Result[Index] xor Link[Index];
    end;
  end;
  TByteArrays.Wipe(Link);
end;

function TPbkdf2HmacSha256.Mac(const First, Second: TBytes): TBytes;
begin
  var Inner := FInnerStart;
  Inner.Update(First);
  Inner.Update(Second);
  const InnerDigest = Inner.HashAsBytes;

  var Outer := FOuterStart;
  Outer.Update(InnerDigest);
  Result := Outer.HashAsBytes;

  TByteArrays.Wipe(InnerDigest);
  WipeState(Inner);
  WipeState(Outer);
end;

class function TPbkdf2HmacSha256.BigEndian32(const Value: UInt32): TBytes;
begin
  Result := TBytes.Create(Byte(Value shr 24), Byte(Value shr 16), Byte(Value shr 8), Byte(Value));
end;

class procedure TPbkdf2HmacSha256.WipeState(var State: THashSHA2);
begin
  FillChar(State, SizeOf(State), 0);
end;

procedure TPbkdf2HmacSha256.Wipe;
begin
  WipeState(FInnerStart);
  WipeState(FOuterStart);
end;

end.
