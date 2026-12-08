unit Crypto4D.Jwt.Claims;

interface

uses
  System.SysUtils,
  System.JSON,
  Crypto4D.Jws,
  Crypto4D.Jwt.ValidationOptions,
  Crypto4D.Jwt.ValidationOutcome;

type
  /// <summary>
  ///   The registered claims of a JWT (RFC 7519 section 4.1) that TryValidate checks, and the claims as JSON
  ///   text for the others. Parse the payload only after TJws.TryVerify returned True for the token.
  /// </summary>
  TJwtClaims = record
  private
    const
      IssuerName     = 'iss';
      SubjectName    = 'sub';
      AudienceName   = 'aud';
      ExpirationName = 'exp';
      NotBeforeName  = 'nbf';
      IssuedAtName   = 'iat';

    var
      FIssuer: string;
      FSubject: string;
      FAudiences: TArray<string>;
      FExpiration: Int64;
      FNotBefore: Int64;
      FIssuedAt: Int64;
      FHasExpiration: Boolean;
      FHasNotBefore: Boolean;
      FHasIssuedAt: Boolean;
      FJson: string;
      FMediaType: string;

    class function TryReadClaims(const Json: TJSONObject; out Claims: TJwtClaims): Boolean; static;
    class function TryReadAudiences(const Json: TJSONObject; out Audiences: TArray<string>): Boolean; static;
    class function TryReadNumericDate(const Json: TJSONObject;
                                      const Name: string;
                                      out Value: Int64;
                                      out IsPresent: Boolean): Boolean; static;
    class function CurrentUnixTime: Int64; static;
    function CheckTimes(const Options: TJwtValidationOptions; const UnixTime: Int64): TJwtValidationOutcome;
    function CheckIssuerAndAudience(const Options: TJwtValidationOptions): TJwtValidationOutcome;
    function CheckMediaType(const Options: TJwtValidationOptions): TJwtValidationOutcome;
    function HasAudience(const Audience: string): Boolean;

  public
    const
      /// <summary>The latest NumericDate that is read: 9999-12-31 23:59:59 UTC.</summary>
      MaximumNumericDate = 253402300799;

    /// <summary>
    ///   Reads the claims from the payload of a verified JWS.
    /// </summary>
    /// <param name="Payload">The claims as UTF-8 JSON.</param>
    /// <param name="Claims">The claims when the result is True, otherwise empty.</param>
    /// <returns>False when the payload is not a JSON object as TJoseJson reads it, "iss" or "sub" is not a
    ///   string, "aud" is not a string or an array of strings, or "exp", "nbf" or "iat" is not a number from 0
    ///   up to MaximumNumericDate. A fraction of a second is cut off.</returns>
    class function TryParse(const Payload: TBytes; out Claims: TJwtClaims): Boolean; overload; static;

    /// <summary>
    ///   Reads the claims from a verified JWS, as the overload for the payload does, and keeps its "typ" header
    ///   for TJwtValidationOptions.ExpectedType.
    /// </summary>
    class function TryParse(const Verified: TVerifiedJws; out Claims: TJwtClaims): Boolean; overload; static;

    /// <summary>
    ///   Checks the claims at the current time.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">TJwtValidationOptions.Guard raises for Options.</exception>
    function IsValid(const Options: TJwtValidationOptions): Boolean;

    /// <summary>
    ///   Checks the claims at the current time and tells why they do not pass.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">TJwtValidationOptions.Guard raises for Options.</exception>
    function TryValidate(const Options: TJwtValidationOptions; out Outcome: TJwtValidationOutcome): Boolean; overload;

    /// <summary>
    ///   Checks the claims at a given time: the time must lie before "exp" plus the leeway, and at or after
    ///   "nbf" minus the leeway and "iat" minus the leeway; "iss" must equal Options.Issuer and "aud" must be or
    ///   contain Options.Audience, unless SkipIssuerCheck or SkipAudienceCheck says otherwise; and when
    ///   Options.ExpectedType is set, the "typ" header kept by TryParse of a TVerifiedJws must be that type.
    ///   "iss" and "aud" are compared exactly, case included.
    /// </summary>
    /// <param name="UnixTime">The time as seconds since 1970-01-01 00:00:00 UTC.</param>
    /// <param name="Outcome">Valid, or the first check that failed, in the order of TJwtValidationOutcome.</param>
    /// <exception cref="ECrypto4DArgumentError">TJwtValidationOptions.Guard raises for Options.</exception>
    function TryValidate(const Options: TJwtValidationOptions;
                         const UnixTime: Int64;
                         out Outcome: TJwtValidationOutcome): Boolean; overload;

    /// <summary>The "iss", or empty.</summary>
    property Issuer: string read FIssuer;
    /// <summary>The "sub", or empty.</summary>
    property Subject: string read FSubject;
    /// <summary>The "aud" as an array; a single string gives one element, an absent "aud" none.</summary>
    property Audiences: TArray<string> read FAudiences;
    /// <summary>The "exp" in seconds since 1970 UTC, when HasExpiration is True.</summary>
    property Expiration: Int64 read FExpiration;
    property HasExpiration: Boolean read FHasExpiration;
    /// <summary>The "nbf" in seconds since 1970 UTC, when HasNotBefore is True.</summary>
    property NotBefore: Int64 read FNotBefore;
    property HasNotBefore: Boolean read FHasNotBefore;
    /// <summary>The "iat" in seconds since 1970 UTC, when HasIssuedAt is True.</summary>
    property IssuedAt: Int64 read FIssuedAt;
    property HasIssuedAt: Boolean read FHasIssuedAt;
    /// <summary>All claims as JSON text, for the claims this record does not hold, such as "nonce".</summary>
    property Json: string read FJson;
  end;

implementation

uses
  System.DateUtils,
  Crypto4D.Jose.Json;

class function TJwtClaims.TryParse(const Payload: TBytes; out Claims: TJwtClaims): Boolean;
begin
  Claims := Default(TJwtClaims);

  var Json: TJSONObject;
  if not TJoseJson.TryParseObject(Payload, Json) then
    Exit(False);

  try
    var Parsed: TJwtClaims;
    if not TryReadClaims(Json, Parsed) then
      Exit(False);

    Parsed.FJson := TEncoding.UTF8.GetString(Payload);
    Claims       := Parsed;
    Result       := True;
  finally
    Json.Free;
  end;
end;

class function TJwtClaims.TryParse(const Verified: TVerifiedJws; out Claims: TJwtClaims): Boolean;
begin
  Result := TryParse(Verified.Payload, Claims);
  if Result then
    Claims.FMediaType := Verified.MediaType;
end;

class function TJwtClaims.TryReadClaims(const Json: TJSONObject; out Claims: TJwtClaims): Boolean;
begin
  Claims := Default(TJwtClaims);

  Result := TJoseJson.TryGetOptionalString(Json, IssuerName, Claims.FIssuer) and
            TJoseJson.TryGetOptionalString(Json, SubjectName, Claims.FSubject) and
            TryReadAudiences(Json, Claims.FAudiences) and
            TryReadNumericDate(Json, ExpirationName, Claims.FExpiration, Claims.FHasExpiration) and
            TryReadNumericDate(Json, NotBeforeName, Claims.FNotBefore, Claims.FHasNotBefore) and
            TryReadNumericDate(Json, IssuedAtName, Claims.FIssuedAt, Claims.FHasIssuedAt);
end;

class function TJwtClaims.TryReadAudiences(const Json: TJSONObject; out Audiences: TArray<string>): Boolean;
begin
  Audiences := nil;

  const Member = Json.GetValue(AudienceName);
  if not Assigned(Member) then
    Exit(True);

  if TJoseJson.IsString(Member) then
  begin
    Audiences := [TJSONString(Member).Value];
    Exit(True);
  end;

  const IsArray = (Member is TJSONArray);
  if not IsArray then
    Exit(False);

  var Values: TArray<string> := nil;
  for var Item in TJSONArray(Member) do
  begin
    if not TJoseJson.IsString(Item) then
      Exit(False);

    Values := Values + [TJSONString(Item).Value];
  end;

  Audiences := Values;
  Result    := True;
end;

class function TJwtClaims.TryReadNumericDate(const Json: TJSONObject;
                                             const Name: string;
                                             out Value: Int64;
                                             out IsPresent: Boolean): Boolean;
begin
  Value     := 0;
  IsPresent := False;

  const Member = Json.GetValue(Name);
  if not Assigned(Member) then
    Exit(True);

  const IsNumber = (Member is TJSONNumber);
  if not IsNumber then
    Exit(False);

  var Seconds: Double;
  if not TryJsonToFloat(Member.Value, Seconds) then
    Exit(False);

  const IsInRange = (Seconds >= 0) and (Seconds <= MaximumNumericDate);
  if not IsInRange then
    Exit(False);

  Value     := Trunc(Seconds);
  IsPresent := True;
  Result    := True;
end;

class function TJwtClaims.CurrentUnixTime: Int64;
begin
  const UniversalNow = TDateTime.NowUTC;
  Result := DateTimeToUnix(UniversalNow);
end;

function TJwtClaims.IsValid(const Options: TJwtValidationOptions): Boolean;
begin
  var Outcome: TJwtValidationOutcome;
  Result := TryValidate(Options, Outcome);
end;

function TJwtClaims.TryValidate(const Options: TJwtValidationOptions; out Outcome: TJwtValidationOutcome): Boolean;
begin
  Result := TryValidate(Options, CurrentUnixTime, Outcome);
end;

function TJwtClaims.TryValidate(const Options: TJwtValidationOptions;
                                const UnixTime: Int64;
                                out Outcome: TJwtValidationOutcome): Boolean;
begin
  Options.Guard;

  Outcome := CheckTimes(Options, UnixTime);
  const AreTimesValid = (Outcome = TJwtValidationOutcome.Valid);
  if AreTimesValid then
    Outcome := CheckIssuerAndAudience(Options);

  const IsIssuerAndAudienceValid = (Outcome = TJwtValidationOutcome.Valid);
  if IsIssuerAndAudienceValid then
    Outcome := CheckMediaType(Options);

  Result := (Outcome = TJwtValidationOutcome.Valid);
end;

function TJwtClaims.CheckTimes(const Options: TJwtValidationOptions; const UnixTime: Int64): TJwtValidationOutcome;
begin
  const Leeway = Int64(Options.LeewaySeconds);

  const IsMissingExpiration = Options.RequiresExpiration and not FHasExpiration;
  if IsMissingExpiration then
    Exit(TJwtValidationOutcome.MissingExpiration);

  const IsExpired = FHasExpiration and (UnixTime >= FExpiration + Leeway);
  if IsExpired then
    Exit(TJwtValidationOutcome.Expired);

  const IsNotYetValid = FHasNotBefore and (UnixTime + Leeway < FNotBefore);
  if IsNotYetValid then
    Exit(TJwtValidationOutcome.NotYetValid);

  const IsIssuedInFuture = FHasIssuedAt and (UnixTime + Leeway < FIssuedAt);
  if IsIssuedInFuture then
    Exit(TJwtValidationOutcome.IssuedInFuture);

  Result := TJwtValidationOutcome.Valid;
end;

function TJwtClaims.CheckIssuerAndAudience(const Options: TJwtValidationOptions): TJwtValidationOutcome;
begin
  const ChecksIssuer  = not Options.SkipIssuerCheck;
  const IsWrongIssuer = ChecksIssuer and (FIssuer <> Options.Issuer);
  if IsWrongIssuer then
    Exit(TJwtValidationOutcome.WrongIssuer);

  const ChecksAudience  = not Options.SkipAudienceCheck;
  const IsWrongAudience = ChecksAudience and not HasAudience(Options.Audience);
  if IsWrongAudience then
    Exit(TJwtValidationOutcome.WrongAudience);

  Result := TJwtValidationOutcome.Valid;
end;

function TJwtClaims.CheckMediaType(const Options: TJwtValidationOptions): TJwtValidationOutcome;
begin
  const ChecksMediaType = not Options.ExpectedType.IsEmpty;
  const IsWrongType     = ChecksMediaType and not TVerifiedJws.IsSameMediaType(FMediaType, Options.ExpectedType);
  if IsWrongType then
    Exit(TJwtValidationOutcome.WrongType);

  Result := TJwtValidationOutcome.Valid;
end;

function TJwtClaims.HasAudience(const Audience: string): Boolean;
begin
  for var Candidate in FAudiences do
  begin
    const IsMatch = (Candidate = Audience);
    if IsMatch then
      Exit(True);
  end;

  Result := False;
end;

end.
