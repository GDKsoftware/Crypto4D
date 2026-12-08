unit Crypto4D.Base64Url;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   Base64url without padding (RFC 4648 section 5), as JOSE (JWS, JWK, JWT) and PKCE use it.
  /// </summary>
  TBase64Url = class
  public
    const
      /// <summary>The URL and filename safe alphabet of RFC 4648 section 5.</summary>
      Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

    /// <summary>
    ///   Encodes bytes without padding and without line breaks.
    /// </summary>
    /// <param name="Bytes">Bytes to encode; may be empty.</param>
    class function Encode(const Bytes: TBytes): string; static;

    /// <summary>
    ///   Decodes text as Encode writes it, and nothing else.
    /// </summary>
    /// <param name="Text">Text to decode; may be empty.</param>
    /// <param name="Bytes">The decoded bytes when the result is True, otherwise empty.</param>
    /// <returns>False when Text holds padding (=), a character outside the alphabet (+, / and white space
    ///   included), has a length that no number of bytes encodes to, or has a bit set after the last whole
    ///   byte, so that every byte array has exactly one encoding that decodes.</returns>
    class function TryDecode(const Text: string; out Bytes: TBytes): Boolean; static;
  end;

implementation

uses
  Crypto4D.UnpaddedBase64;

class function TBase64Url.Encode(const Bytes: TBytes): string;
begin
  Result := TUnpaddedBase64.Encode(Bytes, Alphabet);
end;

class function TBase64Url.TryDecode(const Text: string; out Bytes: TBytes): Boolean;
begin
  Result := TUnpaddedBase64.TryDecode(Text, Alphabet, Bytes);
end;

end.
