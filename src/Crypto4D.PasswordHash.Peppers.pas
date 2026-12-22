unit Crypto4D.PasswordHash.Peppers;

interface

uses
  System.SysUtils;

type
  /// <summary>
  ///   The peppers of an application: secret keys that go into an Argon2id password hash and are kept outside
  ///   the database. One pepper is active and makes new hashes; the others only verify. A stored hash names its
  ///   pepper by key id. Create it once at startup and share it: reading from several threads is safe after the
  ///   last AddForVerification.
  /// </summary>
  TPasswordPeppers = class
  private
    type
      TPepper = record
        KeyId: string;
        Secret: TBytes;
      end;

    const
      FirstKeyIdCharacter = '!';
      LastKeyIdCharacter  = '~';

    var
      FActiveKeyId: string;
      FPeppers: TArray<TPepper>;

    class procedure GuardKeyId(const KeyId: string); static;
    class procedure GuardSecret(const Secret: TBytes); static;

    procedure Add(const KeyId: string; const Secret: TBytes);
    procedure GuardIsNew(const KeyId: string);

  public
    const
      MinimumSecretSize     = 16;
      RecommendedSecretSize = 32;
      MaximumKeyIdLength    = 8;

    /// <summary>
    ///   Returns a new random secret of 32 bytes, to keep in a secret store.
    /// </summary>
    /// <exception cref="ECrypto4DRandomError">The operating system could not deliver random bytes.</exception>
    class function GenerateSecret: TBytes; static;

    /// <summary>
    ///   True for 1 up to 8 printable ASCII characters without spaces.
    /// </summary>
    class function IsSupportedKeyId(const KeyId: string): Boolean; static;

    /// <summary>
    ///   Starts with the active pepper. The secret is copied; wipe your own array afterwards.
    /// </summary>
    /// <param name="ActiveKeyId">Public name of the pepper, readable in every stored hash. Do not derive it
    ///   from the secret, and never use it again for another secret.</param>
    /// <param name="ActiveSecret">At least 16 random bytes; 32 are recommended. A pass phrase is not a
    ///   secret.</param>
    /// <exception cref="ECrypto4DArgumentError">The key id is not supported, or the secret is shorter than 16
    ///   bytes.</exception>
    constructor Create(const ActiveKeyId: string; const ActiveSecret: TBytes);

    /// <summary>
    ///   Overwrites the copies of the secrets with zeros.
    /// </summary>
    destructor Destroy; override;

    /// <summary>
    ///   Adds a pepper that verifies stored hashes and makes no new ones: a former pepper, or the next one while
    ///   other servers do not have it yet.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">The key id is not supported or already present, or the secret is
    ///   shorter than 16 bytes.</exception>
    procedure AddForVerification(const KeyId: string; const Secret: TBytes);

    /// <summary>
    ///   Finds the secret of a key id, for TPasswordHash. The array is the one this object keeps: do not change
    ///   it, and do not use it after the object is freed.
    /// </summary>
    function TryGetSecret(const KeyId: string; out Secret: TBytes): Boolean;

    /// <summary>The key id of the pepper that makes new hashes.</summary>
    property ActiveKeyId: string read FActiveKeyId;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Bytes,
  Crypto4D.Random;

resourcestring
  UnsupportedKeyId = 'The key id of a pepper must be 1 up to %d printable ASCII characters without spaces';
  DuplicateKeyId   = 'There is already a pepper with the key id "%s"';
  SecretTooShort   = 'The secret of a pepper must be at least %d bytes, but this one is %d bytes';

class function TPasswordPeppers.GenerateSecret: TBytes;
begin
  Result := TCryptoRandom.Bytes(RecommendedSecretSize);
end;

class function TPasswordPeppers.IsSupportedKeyId(const KeyId: string): Boolean;
begin
  const HasSupportedLength = ((not KeyId.IsEmpty) and (Length(KeyId) <= MaximumKeyIdLength));
  if not HasSupportedLength then
    Exit(False);

  for var Character in KeyId do
  begin
    const IsSupported = ((Character >= FirstKeyIdCharacter) and (Character <= LastKeyIdCharacter));
    if not IsSupported then
      Exit(False);
  end;

  Result := True;
end;

class procedure TPasswordPeppers.GuardKeyId(const KeyId: string);
begin
  const IsSupported = IsSupportedKeyId(KeyId);
  if not IsSupported then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedKeyId, [MaximumKeyIdLength]);
end;

class procedure TPasswordPeppers.GuardSecret(const Secret: TBytes);
begin
  const SecretSize = Length(Secret);
  const IsTooShort = (SecretSize < MinimumSecretSize);
  if IsTooShort then
    raise ECrypto4DArgumentError.CreateFmt(SecretTooShort, [MinimumSecretSize, SecretSize]);
end;

constructor TPasswordPeppers.Create(const ActiveKeyId: string; const ActiveSecret: TBytes);
begin
  inherited Create;

  Add(ActiveKeyId, ActiveSecret);
  FActiveKeyId := ActiveKeyId;
end;

destructor TPasswordPeppers.Destroy;
begin
  for var Pepper in FPeppers do
  begin
    TByteArrays.Wipe(Pepper.Secret);
  end;

  inherited Destroy;
end;

procedure TPasswordPeppers.AddForVerification(const KeyId: string; const Secret: TBytes);
begin
  Add(KeyId, Secret);
end;

procedure TPasswordPeppers.Add(const KeyId: string; const Secret: TBytes);
begin
  GuardKeyId(KeyId);
  GuardSecret(Secret);
  GuardIsNew(KeyId);

  var Pepper: TPepper;
  Pepper.KeyId  := KeyId;
  Pepper.Secret := Copy(Secret);
  FPeppers := FPeppers + [Pepper];
end;

procedure TPasswordPeppers.GuardIsNew(const KeyId: string);
begin
  var Secret: TBytes;
  const IsPresent = TryGetSecret(KeyId, Secret);
  if IsPresent then
    raise ECrypto4DArgumentError.CreateFmt(DuplicateKeyId, [KeyId]);
end;

function TPasswordPeppers.TryGetSecret(const KeyId: string; out Secret: TBytes): Boolean;
begin
  Secret := nil;
  for var Pepper in FPeppers do
  begin
    const IsMatch = (Pepper.KeyId = KeyId);
    if IsMatch then
    begin
      Secret := Pepper.Secret;
      Exit(True);
    end;
  end;

  Result := False;
end;

end.
