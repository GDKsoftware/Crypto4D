unit Crypto4D.Random;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   Random bytes from the generator of the operating system: BCryptGenRandom on Windows and /dev/urandom on
  ///   Linux. Suitable for keys, nonces and salts.
  /// </summary>
  TCryptoRandom = class
  private
    const
      {$IFDEF MSWINDOWS}
      UseSystemPreferredGenerator = $00000002;
      {$ELSE}
      RandomDevice = '/dev/urandom';
      {$ENDIF}

    class procedure Fill(const Buffer: TBytes); static;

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
  System.Classes,
  {$ENDIF}
  Crypto4D.Errors;

resourcestring
  NegativeCount = 'The number of random bytes must not be negative, but it is %d';
  {$IFDEF MSWINDOWS}
  GeneratorFailed = 'BCryptGenRandom failed with status 0x%.8x';
  {$ELSE}
  GeneratorFailed = 'Reading %s failed: %s';
  {$ENDIF}

{$IFDEF MSWINDOWS}
function BCryptGenRandom(Algorithm: THandle; Buffer: PByte; BufferSize: ULONG; Flags: ULONG): LONG; stdcall;
  external 'bcrypt.dll' name 'BCryptGenRandom';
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
  try
    const Device = TFileStream.Create(RandomDevice, fmOpenRead or fmShareDenyNone);
    try
      Device.ReadBuffer(Buffer[0], Length(Buffer));
    finally
      Device.Free;
    end;
  except
    on Error: EStreamError do
      raise ECrypto4DRandomError.CreateFmt(GeneratorFailed, [RandomDevice, Error.Message]);
  end;
end;
{$ENDIF}

end.
