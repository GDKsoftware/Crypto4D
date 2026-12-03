unit Crypto4D.Bits64;

interface

type
  /// <summary>
  ///   Bit operations on 64 bit words that BLAKE2b and Argon2 share.
  /// </summary>
  TBits64 = class
  private
    const
      BitsPerWord = 64;

  public
    /// <summary>
    ///   Rotates a word to the right.
    /// </summary>
    /// <param name="Value">The word to rotate.</param>
    /// <param name="Count">Number of bit positions, from 1 up to 63.</param>
    class function RotateRight(const Value: UInt64; const Count: Integer): UInt64; static; inline;
  end;

implementation

class function TBits64.RotateRight(const Value: UInt64; const Count: Integer): UInt64;
begin
  Result := (Value shr Count) or (Value shl (BitsPerWord - Count));
end;

end.
