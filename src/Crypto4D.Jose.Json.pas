unit Crypto4D.Jose.Json;

interface

uses
  System.SysUtils,
  System.JSON;

type
  /// <summary>
  ///   Reads the JSON of JOSE objects (JWS headers, JWT claims, JWK Sets) strictly: UTF-8 only, no byte order
  ///   mark, one object at the top, limited nesting, no control character written raw inside a string and no
  ///   unpaired surrogate (RFC 8259), and no member name twice in any object (RFC 7515 section 5.2 allows a
  ///   parser to reject those, and Crypto4D does).
  /// </summary>
  TJoseJson = class
  private
    class function TryDecodeUtf8(const Utf8: TBytes; out Text: string): Boolean; static;
    class function HasAcceptableText(const Text: string): Boolean; static;
    class function HasRejectedContent(const Value: TJSONValue): Boolean; static;
    class function HasRejectedMembers(const Json: TJSONObject): Boolean; static;
    class function HasRejectedElements(const Items: TJSONArray): Boolean; static;
    class function HasUnpairedSurrogate(const Text: string): Boolean; static;

  public
    const
      /// <summary>The deepest nesting of objects and arrays that is read, so that a document cannot exhaust
      ///   the stack of the parser.</summary>
      MaximumNestingDepth = 32;

    /// <summary>
    ///   Parses UTF-8 bytes as a JSON object.
    /// </summary>
    /// <param name="Utf8">The document; a byte order mark is not accepted.</param>
    /// <param name="Json">The object when the result is True, otherwise nil. The caller frees it.</param>
    /// <returns>False when the bytes are not UTF-8, start with a byte order mark, are not one JSON object, nest
    ///   deeper than MaximumNestingDepth, hold a control character below U+0020 written raw inside a string or
    ///   an unpaired surrogate, or hold an object with a member name twice.</returns>
    class function TryParseObject(const Utf8: TBytes; out Json: TJSONObject): Boolean; overload; static;

    /// <summary>
    ///   Parses text as a JSON object, with the same rules as the overload for bytes.
    /// </summary>
    class function TryParseObject(const Text: string; out Json: TJSONObject): Boolean; overload; static;

    /// <summary>
    ///   Reads an optional member of type string.
    /// </summary>
    /// <param name="Value">The string, or empty when the member is absent.</param>
    /// <returns>False when the member is present and is not a string.</returns>
    class function TryGetOptionalString(const Json: TJSONObject; const Name: string; out Value: string): Boolean;
      static;

    /// <summary>
    ///   True when Value is a JSON string. TJSONNumber descends from TJSONString in System.JSON, so a test with
    ///   "is TJSONString" alone also accepts numbers.
    /// </summary>
    class function IsString(const Value: TJSONValue): Boolean; static;
  end;

implementation

uses
  System.Generics.Collections;

const
  ObjectStart    = '{';
  ObjectEnd      = '}';
  ArrayStart     = '[';
  ArrayEnd       = ']';
  Quote          = '"';
  EscapePrefix   = '\';
  ByteOrderMark  = #$FEFF;
  FirstPrintable = #$0020;
  HighSurrogates = [$D8 .. $DB];
  LowSurrogates  = [$DC .. $DF];

class function TJoseJson.TryParseObject(const Utf8: TBytes; out Json: TJSONObject): Boolean;
begin
  Json := nil;

  var Text: string;
  if not TryDecodeUtf8(Utf8, Text) then
    Exit(False);

  Result := TryParseObject(Text, Json);
end;

class function TJoseJson.TryDecodeUtf8(const Utf8: TBytes; out Text: string): Boolean;
begin
  Text := '';

  const IsUtf8 = TEncoding.UTF8.IsBufferValid(Utf8);
  if not IsUtf8 then
    Exit(False);

  Text   := TEncoding.UTF8.GetString(Utf8);
  Result := True;
end;

class function TJoseJson.TryParseObject(const Text: string; out Json: TJSONObject): Boolean;
begin
  Json := nil;

  const HasByteOrderMark = Text.StartsWith(ByteOrderMark);
  if HasByteOrderMark or not HasAcceptableText(Text) then
    Exit(False);

  const Value      = TJSONValue.ParseJSONValue(Text, False, False);
  const IsObject   = (Value is TJSONObject);
  const IsAccepted = IsObject and not HasRejectedContent(Value);
  if not IsAccepted then
  begin
    Value.Free;
    Exit(False);
  end;

  Json   := TJSONObject(Value);
  Result := True;
end;

class function TJoseJson.HasAcceptableText(const Text: string): Boolean;
begin
  var Depth      := 0;
  var IsInString := False;
  var IsEscaped  := False;
  for var Character in Text do
  begin
    if IsInString then
    begin
      const IsRawControlCharacter = (Character < FirstPrintable);
      if IsRawControlCharacter then
        Exit(False);

      const IsEscapeCharacter = not IsEscaped and (Character = EscapePrefix);
      const IsClosingQuote    = not IsEscaped and (Character = Quote);
      IsEscaped := IsEscapeCharacter;
      if IsClosingQuote then
        IsInString := False;
    end
    else
    begin
      case Character of
        Quote                  : IsInString := True;
        ObjectStart, ArrayStart: Inc(Depth);
        ObjectEnd, ArrayEnd    : Dec(Depth);
      end;

      const IsTooDeep = (Depth > MaximumNestingDepth);
      if IsTooDeep then
        Exit(False);
    end;
  end;

  Result := True;
end;

class function TJoseJson.HasRejectedContent(const Value: TJSONValue): Boolean;
begin
  const IsObject = (Value is TJSONObject);
  if IsObject then
    Exit(HasRejectedMembers(TJSONObject(Value)));

  const IsArray = (Value is TJSONArray);
  if IsArray then
    Exit(HasRejectedElements(TJSONArray(Value)));

  if IsString(Value) then
    Exit(HasUnpairedSurrogate(TJSONString(Value).Value));

  Result := False;
end;

class function TJoseJson.HasRejectedMembers(const Json: TJSONObject): Boolean;
begin
  var Names: TArray<string>;
  SetLength(Names, Json.Count);
  for var Index := 0 to Json.Count - 1 do
  begin
    const Member = Json.Pairs[Index];
    const Name   = Member.JsonString.Value;
    const IsRejected = HasUnpairedSurrogate(Name) or HasRejectedContent(Member.JsonValue);
    if IsRejected then
      Exit(True);

    Names[Index] := Name;
  end;

  TArray.Sort<string>(Names);
  for var Index := 1 to High(Names) do
  begin
    const IsDuplicate = (Names[Index] = Names[Index - 1]);
    if IsDuplicate then
      Exit(True);
  end;

  Result := False;
end;

class function TJoseJson.HasRejectedElements(const Items: TJSONArray): Boolean;
begin
  for var Item in Items do
  begin
    if HasRejectedContent(Item) then
      Exit(True);
  end;

  Result := False;
end;

class function TJoseJson.HasUnpairedSurrogate(const Text: string): Boolean;
begin
  var IsHighPending := False;
  for var Character in Text do
  begin
    const UnitHighByte = Byte(Ord(Character) shr 8);
    const IsHigh       = (UnitHighByte in HighSurrogates);
    const IsLow        = (UnitHighByte in LowSurrogates);
    const IsUnpaired   = (IsHighPending <> IsLow);
    if IsUnpaired then
      Exit(True);

    IsHighPending := IsHigh;
  end;

  Result := IsHighPending;
end;

class function TJoseJson.TryGetOptionalString(const Json: TJSONObject; const Name: string; out Value: string): Boolean;
begin
  Value := '';

  const Member = Json.GetValue(Name);
  if not Assigned(Member) then
    Exit(True);

  if not IsString(Member) then
    Exit(False);

  Value  := TJSONString(Member).Value;
  Result := True;
end;

class function TJoseJson.IsString(const Value: TJSONValue): Boolean;
begin
  Result := (Value is TJSONString) and not (Value is TJSONNumber);
end;

end.
