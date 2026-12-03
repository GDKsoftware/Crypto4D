unit Crypto4D.Random;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   Random bytes from the generator of the operating system: BCryptGenRandom on Windows and getrandom on
  ///   Linux. Suitable for keys, nonces and salts. On Linux a call waits until the kernel has seeded its
  ///   generator once after boot; it never returns bytes from an unseeded generator.
  /// </summary>
  TCryptoRandom = class
  private
    const
      {$IFDEF MSWINDOWS}
      UseSystemPreferredGenerator = $00000002;
      {$ELSE}
      WaitForSeededGenerator = 0;
      {$ENDIF}

    class procedure Fill(const Buffer: TBytes); static;
    {$IFNDEF MSWINDOWS}
    class procedure RaiseUnlessInterrupted; static;
    {$ENDIF}

  public
    /// <summary>
    ///   Returns random bytes.
    /// </summary>
    /// <param name="Count">Number of bytes; zero gives an empty array.</param>
    /// <exception cref="ECrypto4DArgumentError">Count is negative.</exception>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver the bytes.</exception>
    class function Bytes(const Count: Integer): TBytes; static;
  end;

implementation

uses
  {$IFDEF MSWINDOWS}
  Winapi.Windows,
  {$ELSE}
  Posix.Base,
  Posix.Errno,
  {$ENDIF}
  Crypto4D.Errors;

resourcestring
  NegativeCount = 'The number of random bytes must not be negative, but it is %d';
  {$IFDEF MSWINDOWS}
  GeneratorFailed = 'BCryptGenRandom failed with status 0x%.8x';
  {$ELSE}
  GeneratorFailed = 'getrandom failed with error %d: %s';
  {$ENDIF}

{$IFDEF MSWINDOWS}
function BCryptGenRandom(Algorithm: THandle; Buffer: PByte; BufferSize: ULONG; Flags: ULONG): LONG; stdcall;
  external 'bcrypt.dll' name 'BCryptGenRandom';
{$ELSE}
function getrandom(Buffer: Pointer; Count: NativeUInt; Flags: Cardinal): NativeInt; cdecl;
  external libc name 'getrandom';
{$ENDIF}

class function TCryptoRandom.Bytes(const Count: Integer): TBytes;
begin
  const IsNegative = (Count < 0);
  if IsNegative then
    raise ECrypto4DArgumentError.CreateFmt(NegativeCount, [Count]);

  SetLength(Result, Count);
  const IsEmpty = (Count = 0);
  if IsEmpty then
    Exit;

  Fill(Result);
end;

{$IFDEF MSWINDOWS}
class procedure TCryptoRandom.Fill(const Buffer: TBytes);
begin
  const Status    = BCryptGenRandom(0, PByte(Buffer), ULONG(Length(Buffer)), UseSystemPreferredGenerator);
  const HasFailed = (Status <> 0);
  if HasFailed then
    raise ECrypto4DRandomError.CreateFmt(GeneratorFailed, [Status]);
end;
{$ELSE}
class procedure TCryptoRandom.Fill(const Buffer: TBytes);
begin
  const Total = Length(Buffer);
  var Offset: NativeInt := 0;
  while Offset < Total do
  begin
    const Remaining = NativeUInt(Total - Offset);
    const Received  = getrandom(@Buffer[Offset], Remaining, WaitForSeededGenerator);
    const HasFailed = (Received < 0);
    if HasFailed then
      RaiseUnlessInterrupted
    else
      Inc(Offset, Received);
  end;
end;

class procedure TCryptoRandom.RaiseUnlessInterrupted;
begin
  const ErrorCode     = errno;
  const IsInterrupted = (ErrorCode = EINTR);
  if IsInterrupted then
    Exit;

  const ErrorNumber = Cardinal(ErrorCode);
  const Reason      = SysErrorMessage(ErrorNumber);
  raise ECrypto4DRandomError.CreateFmt(GeneratorFailed, [ErrorCode, Reason]);
end;
{$ENDIF}

end.
