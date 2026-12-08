unit Crypto4D.Jwt.ValidationOptions;

interface

type
  /// <summary>
  ///   What the claims of a JWT must satisfy. Start from Create and change a field when needed; options that
  ///   were not made by Create are turned down when they are used.
  /// </summary>
  TJwtValidationOptions = record
  private
    const
      CreatedMarker = 'TJwtValidationOptions.Create';

    var
      FCreatedMarker: string;

    procedure GuardCreated;
    procedure GuardLeeway;
    procedure GuardIssuer;
    procedure GuardAudience;

  public
    const
      /// <summary>The leeway that Create sets. golang-jwt has none by default; Microsoft.IdentityModel uses
      ///   5 minutes (TokenValidationParameters.ClockSkew).</summary>
      DefaultLeewaySeconds = 60;
      /// <summary>The largest leeway that is accepted: one hour.</summary>
      MaximumLeewaySeconds = 3600;

    var
      /// <summary>The exact value "iss" must have. Must not be empty unless SkipIssuerCheck is True.</summary>
      Issuer: string;
      /// <summary>The value "aud" must be or contain. Must not be empty unless SkipAudienceCheck is
      ///   True.</summary>
      Audience: string;
      /// <summary>Seconds by which the clocks of issuer and verifier may differ, applied to "exp", "nbf" and
      ///   "iat". From 0 up to MaximumLeewaySeconds.</summary>
      LeewaySeconds: Integer;
      /// <summary>Whether a token without "exp" is turned down. Create sets it to True.</summary>
      RequiresExpiration: Boolean;
      /// <summary>Whether "iss" is left unchecked. Create sets it to False.</summary>
      SkipIssuerCheck: Boolean;
      /// <summary>Whether "aud" is left unchecked. Create sets it to False.</summary>
      SkipAudienceCheck: Boolean;
      /// <summary>The "typ" header the token must have, compared as TVerifiedJws.IsSameMediaType does, for
      ///   example 'at+jwt' for an access token (RFC 9068). Empty, as Create sets it, skips the check.</summary>
      ExpectedType: string;

    /// <summary>
    ///   Options that require "exp", check "iss" and "aud", do not check "typ", and allow 60 seconds of leeway.
    /// </summary>
    /// <param name="Issuer">The expected issuer, for OpenID Connect the issuer of the provider.</param>
    /// <param name="Audience">The expected audience, for an OpenID Connect ID token the client id.</param>
    /// <exception cref="ECrypto4DArgumentError">Issuer or Audience is empty.</exception>
    class function Create(const Issuer, Audience: string): TJwtValidationOptions; static;

    /// <summary>
    ///   Raises when the options cannot be used: not made by Create, a leeway outside 0 up to
    ///   MaximumLeewaySeconds, or an empty Issuer or Audience whose check is not skipped.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The options cannot be used.</exception>
    procedure Guard;
  end;

implementation

uses
  System.SysUtils,
  Crypto4D.Errors;

resourcestring
  MissingIssuer      = 'The expected issuer of a JWT must not be empty unless SkipIssuerCheck is True';
  MissingAudience    = 'The expected audience of a JWT must not be empty unless SkipAudienceCheck is True';
  LeewayOutsideLimit = 'The leeway for JWT times must be from 0 up to %d seconds, but it is %d seconds';
  NotCreated         = 'TJwtValidationOptions must be made with TJwtValidationOptions.Create';

class function TJwtValidationOptions.Create(const Issuer, Audience: string): TJwtValidationOptions;
begin
  Result                    := Default(TJwtValidationOptions);
  Result.FCreatedMarker     := CreatedMarker;
  Result.Issuer             := Issuer;
  Result.Audience           := Audience;
  Result.LeewaySeconds      := DefaultLeewaySeconds;
  Result.RequiresExpiration := True;

  Result.GuardIssuer;
  Result.GuardAudience;
end;

procedure TJwtValidationOptions.Guard;
begin
  GuardCreated;
  GuardLeeway;
  GuardIssuer;
  GuardAudience;
end;

procedure TJwtValidationOptions.GuardCreated;
begin
  const IsCreated = (FCreatedMarker = CreatedMarker);
  if not IsCreated then
    raise ECrypto4DArgumentError.Create(NotCreated);
end;

procedure TJwtValidationOptions.GuardLeeway;
begin
  const IsWithinLimits = (LeewaySeconds >= 0) and (LeewaySeconds <= MaximumLeewaySeconds);
  if not IsWithinLimits then
    raise ECrypto4DArgumentError.CreateFmt(LeewayOutsideLimit, [MaximumLeewaySeconds, LeewaySeconds]);
end;

procedure TJwtValidationOptions.GuardIssuer;
begin
  const IsMissing = Issuer.IsEmpty and not SkipIssuerCheck;
  if IsMissing then
    raise ECrypto4DArgumentError.Create(MissingIssuer);
end;

procedure TJwtValidationOptions.GuardAudience;
begin
  const IsMissing = Audience.IsEmpty and not SkipAudienceCheck;
  if IsMissing then
    raise ECrypto4DArgumentError.Create(MissingAudience);
end;

end.
