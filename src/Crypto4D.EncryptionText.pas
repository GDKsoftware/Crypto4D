unit Crypto4D.EncryptionText;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   The conversions between text and bytes that the string variants of TAes256GcmEncryption and
  ///   TPasswordEncryption share: an encrypted message as Base64 without line breaks, and a plaintext as UTF-8.
  /// </summary>
  TEncryptionText = class
  private
    const
      NoLineBreaks = 0;

    class function DecodeBase64(const Text: string): TBytes; static;

  public
    /// <summary>
    ///   Encodes an encrypted message as Base64 without line breaks.
    /// </summary>
    class function EncodeBase64(const Encrypted: TBytes): string; static;

    /// <summary>
    ///   Decodes Base64 as EncodeBase64 writes it.
    /// </summary>
    /// <returns>False, with Encrypted empty, for text that EncodeBase64 does not write: a character outside
    ///   the alphabet, a line break, missing or extra padding, or bits set after the last byte.</returns>
    class function TryDecodeBase64(const Text: string; out Encrypted: TBytes): Boolean; static;

    /// <summary>
    ///   Decodes UTF-8 bytes to text.
    /// </summary>
    /// <returns>False, with Text empty, when Plaintext is not valid UTF-8.</returns>
    class function TryDecodeUtf8(const Plaintext: TBytes; out Text: string): Boolean; static;
  end;

implementation

uses
  System.NetEncoding;

class function TEncryptionText.EncodeBase64(const Encrypted: TBytes): string;
begin
  const Encoding = TBase64Encoding.Create(NoLineBreaks);
  try
    Result := Encoding.EncodeBytesToString(Encrypted);
  finally
    Encoding.Free;
  end;
end;

class function TEncryptionText.TryDecodeBase64(const Text: string; out Encrypted: TBytes): Boolean;
begin
  Encrypted := DecodeBase64(Text);

  const Reencoded = EncodeBase64(Encrypted);
  Result := (Reencoded = Text);
  if not Result then
    Encrypted := nil;
end;

class function TEncryptionText.DecodeBase64(const Text: string): TBytes;
begin
  const Encoding = TBase64Encoding.Create(NoLineBreaks);
  try
    Result := Encoding.DecodeStringToBytes(Text);
  finally
    Encoding.Free;
  end;
end;

class function TEncryptionText.TryDecodeUtf8(const Plaintext: TBytes; out Text: string): Boolean;
begin
  Text := '';

  const IsUtf8 = TEncoding.UTF8.IsBufferValid(Plaintext);
  if not IsUtf8 then
    Exit(False);

  Text   := TEncoding.UTF8.GetString(Plaintext);
  Result := True;
end;

end.
