unit Crypto4D.PasswordHash.Encoding;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   Salt and hash in the Argon2 and PBKDF2 strings of the PHC string format: unpadded Base64 in the
  ///   alphabet of RFC 4648, on top of TUnpaddedBase64.
  /// </summary>
  TPasswordHashEncoding = class
  public
    const
      MinimumSaltSize         = 8;
      MinimumVerifiedHashSize = 16;
      MaximumVerifiedHashSize = 1024;

    /// <summary>
    ///   Encodes bytes in unpadded Base64 with the standard alphabet.
    /// </summary>
    class function Encode(const Bytes: TBytes): string; static;

    /// <summary>
    ///   Decodes salt and hash in the standard alphabet.
    /// </summary>
    /// <returns>False when either does not decode as TUnpaddedBase64.TryDecode reads it, the salt is shorter
    ///   than MinimumSaltSize, or the hash is shorter than MinimumVerifiedHashSize or longer than
    ///   MaximumVerifiedHashSize bytes.</returns>
    class function TryDecodeSaltAndHash(const SaltText, HashText: string; out Salt, Hash: TBytes): Boolean; static;
  end;

implementation

uses
  Crypto4D.UnpaddedBase64;

class function TPasswordHashEncoding.Encode(const Bytes: TBytes): string;
begin
  Result := TUnpaddedBase64.Encode(Bytes, TUnpaddedBase64.StandardAlphabet);
end;

class function TPasswordHashEncoding.TryDecodeSaltAndHash(const SaltText, HashText: string;
                                                          out Salt, Hash: TBytes): Boolean;
begin
  Hash := nil;
  const IsDecoded = (TUnpaddedBase64.TryDecode(SaltText, TUnpaddedBase64.StandardAlphabet, Salt) and
                     TUnpaddedBase64.TryDecode(HashText, TUnpaddedBase64.StandardAlphabet, Hash));
  if not IsDecoded then
    Exit(False);

  const HashSizeFound = Length(Hash);
  const HasSaltSize   = (Length(Salt) >= MinimumSaltSize);
  const HasHashSize   = ((HashSizeFound >= MinimumVerifiedHashSize) and (HashSizeFound <= MaximumVerifiedHashSize));
  Result := HasSaltSize and HasHashSize;
end;

end.
