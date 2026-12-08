unit Crypto4D.Pkce.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  TPkceTests = class
  private
    const
      Rfc7636Verifier     = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
      Rfc7636Challenge    = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
      Base64UrlCharacters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
      Filler              = 'a';

    function Repeated(const Character: Char; const Count: Integer): string;

  public
    [Test]
    procedure Challenge_Rfc7636AppendixB_MatchesTheRfc;

    [Test]
    procedure IsVerifierForChallenge_Rfc7636AppendixB_ReturnsTrue;

    [Test]
    [TestCase('OtherChallenge', 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk,E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN')]
    [TestCase('OtherVerifier', 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl,E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')]
    [TestCase('ChallengeWithPadding', 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk,E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM=')]
    [TestCase('PlainMethod', 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk,dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')]
    [TestCase('VerifierTooShort', 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX,E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')]
    [TestCase('EmptyChallenge', 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk,')]
    procedure IsVerifierForChallenge_NotMatching_ReturnsFalse(const Verifier, Challenge: string);

    [Test]
    procedure GenerateVerifier_Default_Gives43Base64UrlCharacters;

    [Test]
    procedure GenerateVerifier_Default_GivesADifferentVerifierEachTime;

    [Test]
    procedure GenerateVerifier_EveryAllowedLength_GivesAValidVerifierOfThatLength;

    [Test]
    [TestCase('BelowMinimum', '42')]
    [TestCase('AboveMaximum', '129')]
    [TestCase('Zero', '0')]
    [TestCase('Negative', '-1')]
    procedure GenerateVerifier_LengthOutsideLimits_RaisesArgumentError(const VerifierLength: Integer);

    [Test]
    [TestCase('Minimum', '43,True')]
    [TestCase('Maximum', '128,True')]
    [TestCase('BelowMinimum', '42,False')]
    [TestCase('AboveMaximum', '129,False')]
    procedure IsValidVerifier_Length_ReturnsExpected(const VerifierLength: Integer; const Expected: Boolean);

    [Test]
    [TestCase('Hyphen', '-,True')]
    [TestCase('Dot', '.,True')]
    [TestCase('Underscore', '_,True')]
    [TestCase('Tilde', '~,True')]
    [TestCase('Plus', '+,False')]
    [TestCase('Slash', '/,False')]
    [TestCase('Equals', '=,False')]
    [TestCase('Percent', '%,False')]
    [TestCase('Tab', #9',False')]
    [TestCase('NonAsciiLetter', #$00E9',False')]
    [TestCase('FullwidthDigit', #$FF11',False')]
    procedure IsValidVerifier_LastCharacter_ReturnsExpected(const Character: string; const Expected: Boolean);

    [Test]
    procedure Challenge_InvalidVerifier_RaisesArgumentErrorWithoutTheVerifier;
  end;

implementation

uses
  Crypto4D.Errors,
  Crypto4D.Pkce;

function TPkceTests.Repeated(const Character: Char; const Count: Integer): string;
begin
  Result := StringOfChar(Character, Count);
end;

procedure TPkceTests.Challenge_Rfc7636AppendixB_MatchesTheRfc;
begin
  const Actual = TPkce.Challenge(Rfc7636Verifier);

  Assert.AreEqual(Rfc7636Challenge, Actual);
end;

procedure TPkceTests.IsVerifierForChallenge_Rfc7636AppendixB_ReturnsTrue;
begin
  const IsMatch = TPkce.IsVerifierForChallenge(Rfc7636Verifier, Rfc7636Challenge);

  Assert.IsTrue(IsMatch);
end;

procedure TPkceTests.IsVerifierForChallenge_NotMatching_ReturnsFalse(const Verifier, Challenge: string);
begin
  const IsMatch = TPkce.IsVerifierForChallenge(Verifier, Challenge);

  Assert.IsFalse(IsMatch);
end;

procedure TPkceTests.GenerateVerifier_Default_Gives43Base64UrlCharacters;
begin
  const Verifier = TPkce.GenerateVerifier;

  Assert.AreEqual(43, Verifier.Length);
  for var Character in Verifier do
  begin
    Assert.IsTrue(Base64UrlCharacters.Contains(Character), Character);
  end;
  Assert.IsTrue(TPkce.IsValidVerifier(Verifier));
end;

procedure TPkceTests.GenerateVerifier_Default_GivesADifferentVerifierEachTime;
begin
  const First  = TPkce.GenerateVerifier;
  const Second = TPkce.GenerateVerifier;

  Assert.AreNotEqual(First, Second);
end;

procedure TPkceTests.GenerateVerifier_EveryAllowedLength_GivesAValidVerifierOfThatLength;
begin
  for var VerifierLength: Integer := TPkce.MinimumVerifierLength to TPkce.MaximumVerifierLength do
  begin
    const Verifier = TPkce.GenerateVerifier(VerifierLength);

    Assert.AreEqual<Integer>(VerifierLength, Verifier.Length);
    Assert.IsTrue(TPkce.IsValidVerifier(Verifier), Verifier);
    Assert.IsTrue(TPkce.IsVerifierForChallenge(Verifier, TPkce.Challenge(Verifier)));
  end;
end;

procedure TPkceTests.GenerateVerifier_LengthOutsideLimits_RaisesArgumentError(const VerifierLength: Integer);
begin
  Assert.WillRaise(
    procedure
    begin
      TPkce.GenerateVerifier(VerifierLength);
    end,
    ECrypto4DArgumentError);
end;

procedure TPkceTests.IsValidVerifier_Length_ReturnsExpected(const VerifierLength: Integer; const Expected: Boolean);
begin
  const Verifier = Repeated(Filler, VerifierLength);

  const Actual = TPkce.IsValidVerifier(Verifier);

  Assert.AreEqual(Expected, Actual);
end;

procedure TPkceTests.IsValidVerifier_LastCharacter_ReturnsExpected(const Character: string; const Expected: Boolean);
begin
  const Verifier = Repeated(Filler, TPkce.MinimumVerifierLength - 1) + Character;
  Assert.AreEqual(TPkce.MinimumVerifierLength, Verifier.Length);

  const Actual = TPkce.IsValidVerifier(Verifier);

  Assert.AreEqual(Expected, Actual);
end;

procedure TPkceTests.Challenge_InvalidVerifier_RaisesArgumentErrorWithoutTheVerifier;
begin
  const Verifier = 'secret' + Repeated('+', TPkce.MinimumVerifierLength);

  var Message := '';
  try
    TPkce.Challenge(Verifier);
  except
    on Error: ECrypto4DArgumentError do
      Message := Error.Message;
  end;

  Assert.IsNotEmpty(Message);
  Assert.IsFalse(Message.Contains('secret'), Message);
end;

end.
