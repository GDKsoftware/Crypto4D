unit Crypto4D.PasswordHash.Fields;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   Reading the structure that the formats of password hash strings share: the fields between "$" signs and
  ///   decimal numbers.
  /// </summary>
  TPasswordHashFields = class
  private
    const
      FirstDigit           = '0';
      LastDigit            = '9';
      Radix                = 10;
      MaximumDecimalDigits = 10;
      MinimumFieldCount    = 2;

    class function IsDigit(const Character: Char): Boolean; static;

  public
    const
      FieldSeparator          = '$';
      ParameterSeparator      = ',';
      IdentifierField         = 1;
      MaximumStoredHashLength = 4096;

    /// <summary>
    ///   Splits a stored hash at its "$" signs. False when it is longer than MaximumStoredHashLength characters,
    ///   or does not start with "$" followed by an identifier.
    /// </summary>
    class function TrySplit(const StoredHash: string; out Fields: TArray<string>): Boolean; static;

    /// <summary>
    ///   Reads a number that follows a prefix such as "m=".
    /// </summary>
    class function TryParsePrefixedNumber(const Text, Prefix: string; out Value: Integer): Boolean; static;

    /// <summary>
    ///   Reads a decimal number without a leading zero, as the PHC string format writes it.
    /// </summary>
    class function TryParseNumber(const Text: string; out Value: Integer): Boolean; static;

    /// <summary>
    ///   Reads 1 up to 10 decimal digits, leading zeros included, into a value up to High(Integer).
    /// </summary>
    class function TryParseDigits(const Text: string; out Value: Integer): Boolean; static;
  end;

implementation

class function TPasswordHashFields.TrySplit(const StoredHash: string; out Fields: TArray<string>): Boolean;
begin
  Fields := nil;

  const IsTooLong = (Length(StoredHash) > MaximumStoredHashLength);
  if IsTooLong then
    Exit(False);

  Fields := StoredHash.Split([FieldSeparator]);

  const HasIdentifier = (Length(Fields) >= MinimumFieldCount);
  Result := HasIdentifier and Fields[0].IsEmpty;
end;

class function TPasswordHashFields.TryParsePrefixedNumber(const Text, Prefix: string; out Value: Integer): Boolean;
begin
  Value := 0;
  if not Text.StartsWith(Prefix) then
    Exit(False);

  const Digits = Text.Substring(Length(Prefix));
  Result := TryParseNumber(Digits, Value);
end;

class function TPasswordHashFields.TryParseNumber(const Text: string; out Value: Integer): Boolean;
begin
  Value := 0;

  const HasLeadingZero = ((Length(Text) > 1) and (Text[1] = FirstDigit));
  if HasLeadingZero then
    Exit(False);

  Result := TryParseDigits(Text, Value);
end;

class function TPasswordHashFields.TryParseDigits(const Text: string; out Value: Integer): Boolean;
begin
  Value := 0;

  const DigitCount     = Length(Text);
  const HasValidLength = ((DigitCount >= 1) and (DigitCount <= MaximumDecimalDigits));
  if not HasValidLength then
    Exit(False);

  var Number: Int64 := 0;
  for var Character in Text do
  begin
    if not IsDigit(Character) then
      Exit(False);

    const DigitValue = Ord(Character) - Ord(FirstDigit);
    Number := (Number * Radix) + DigitValue;
  end;

  const FitsInInteger = (Number <= High(Integer));
  if not FitsInInteger then
    Exit(False);

  Value  := Integer(Number);
  Result := True;
end;

class function TPasswordHashFields.IsDigit(const Character: Char): Boolean;
begin
  Result := (Character >= FirstDigit) and (Character <= LastDigit);
end;

end.
