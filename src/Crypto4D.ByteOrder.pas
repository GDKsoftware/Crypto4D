unit Crypto4D.ByteOrder;

interface

type
  /// <summary>
  ///   Reads and writes 32 and 64 bit words in a byte array, in little-endian or big-endian order.
  /// </summary>
  TByteOrder = class
  private
    const
      BitsPerByte  = 8;
      BytesPerWord = 4;
      BytesPerLong = 8;

  public
    /// <summary>
    ///   The 4 bytes from Offset on as a little-endian word.
    /// </summary>
    class function LoadLittleEndian32(const Bytes: array of Byte; const Offset: NativeInt): UInt32; static;

    /// <summary>
    ///   The 8 bytes from Offset on as a little-endian word.
    /// </summary>
    class function LoadLittleEndian64(const Bytes: array of Byte; const Offset: NativeInt): UInt64; static;

    /// <summary>
    ///   The 4 bytes from Offset on as a big-endian word.
    /// </summary>
    class function LoadBigEndian32(const Bytes: array of Byte; const Offset: NativeInt): UInt32; static;

    /// <summary>
    ///   The 8 bytes from Offset on as a big-endian word.
    /// </summary>
    class function LoadBigEndian64(const Bytes: array of Byte; const Offset: NativeInt): UInt64; static;

    /// <summary>
    ///   Writes a word as 4 little-endian bytes from Offset on.
    /// </summary>
    class procedure StoreLittleEndian32(const Value: UInt32; var Bytes: array of Byte; const Offset: NativeInt); static;

    /// <summary>
    ///   Writes a word as 8 little-endian bytes from Offset on.
    /// </summary>
    class procedure StoreLittleEndian64(const Value: UInt64; var Bytes: array of Byte; const Offset: NativeInt); static;

    /// <summary>
    ///   Writes a word as 4 big-endian bytes from Offset on.
    /// </summary>
    class procedure StoreBigEndian32(const Value: UInt32; var Bytes: array of Byte; const Offset: NativeInt); static;

    /// <summary>
    ///   Writes a word as 8 big-endian bytes from Offset on.
    /// </summary>
    class procedure StoreBigEndian64(const Value: UInt64; var Bytes: array of Byte; const Offset: NativeInt); static;
  end;

implementation

class function TByteOrder.LoadLittleEndian32(const Bytes: array of Byte; const Offset: NativeInt): UInt32;
begin
  Result := 0;
  for var Index := BytesPerWord - 1 downto 0 do
  begin
    Result := (Result shl BitsPerByte) or Bytes[Offset + Index];
  end;
end;

class function TByteOrder.LoadLittleEndian64(const Bytes: array of Byte; const Offset: NativeInt): UInt64;
begin
  Result := 0;
  for var Index := BytesPerLong - 1 downto 0 do
  begin
    Result := (Result shl BitsPerByte) or Bytes[Offset + Index];
  end;
end;

class function TByteOrder.LoadBigEndian32(const Bytes: array of Byte; const Offset: NativeInt): UInt32;
begin
  Result := 0;
  for var Index := 0 to BytesPerWord - 1 do
  begin
    Result := (Result shl BitsPerByte) or Bytes[Offset + Index];
  end;
end;

class function TByteOrder.LoadBigEndian64(const Bytes: array of Byte; const Offset: NativeInt): UInt64;
begin
  Result := 0;
  for var Index := 0 to BytesPerLong - 1 do
  begin
    Result := (Result shl BitsPerByte) or Bytes[Offset + Index];
  end;
end;

class procedure TByteOrder.StoreLittleEndian32(const Value: UInt32; var Bytes: array of Byte; const Offset: NativeInt);
begin
  for var Index := 0 to BytesPerWord - 1 do
  begin
    Bytes[Offset + Index] := Byte(Value shr (Index * BitsPerByte));
  end;
end;

class procedure TByteOrder.StoreLittleEndian64(const Value: UInt64; var Bytes: array of Byte; const Offset: NativeInt);
begin
  for var Index := 0 to BytesPerLong - 1 do
  begin
    Bytes[Offset + Index] := Byte(Value shr (Index * BitsPerByte));
  end;
end;

class procedure TByteOrder.StoreBigEndian32(const Value: UInt32; var Bytes: array of Byte; const Offset: NativeInt);
begin
  for var Index := 0 to BytesPerWord - 1 do
  begin
    const Shift = (BytesPerWord - 1 - Index) * BitsPerByte;
    Bytes[Offset + Index] := Byte(Value shr Shift);
  end;
end;

class procedure TByteOrder.StoreBigEndian64(const Value: UInt64; var Bytes: array of Byte; const Offset: NativeInt);
begin
  for var Index := 0 to BytesPerLong - 1 do
  begin
    const Shift = (BytesPerLong - 1 - Index) * BitsPerByte;
    Bytes[Offset + Index] := Byte(Value shr Shift);
  end;
end;

end.
