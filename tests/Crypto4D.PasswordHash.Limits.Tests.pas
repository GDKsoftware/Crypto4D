unit Crypto4D.PasswordHash.Limits.Tests;

interface

uses
  DUnitX.TestFramework;

type
  [TestFixture]
  TPasswordHashLimitsTests = class
  public
    [Test]
    procedure Standard_Always_HasTheDocumentedValues;

    [Test]
    [TestCase('MemoryAtLimit', '1048576,10,16,True')]
    [TestCase('MemoryAboveLimit', '1048577,10,16,False')]
    [TestCase('PassesAboveLimit', '1048576,11,16,False')]
    [TestCase('ParallelismAboveLimit', '1048576,10,17,False')]
    [TestCase('Recommended', '19456,2,1,True')]
    procedure AllowsArgon2_StandardLimits_ReturnsExpected(const MemoryKiB, Passes, Parallelism: Integer; const Expected: Boolean);

    [Test]
    [TestCase('AtLimit', '16,True')]
    [TestCase('AboveLimit', '17,False')]
    [TestCase('Default', '12,True')]
    procedure AllowsBcrypt_StandardLimits_ReturnsExpected(const Cost: Integer; const Expected: Boolean);

    [Test]
    [TestCase('AtLimit', '10000000,True')]
    [TestCase('AboveLimit', '10000001,False')]
    [TestCase('Default', '600000,True')]
    procedure AllowsPbkdf2_StandardLimits_ReturnsExpected(const Iterations: Integer; const Expected: Boolean);
  end;

implementation

uses
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits;

procedure TPasswordHashLimitsTests.Standard_Always_HasTheDocumentedValues;
begin
  const Limits = TPasswordHashLimits.Standard;

  Assert.AreEqual(16, Limits.MaximumBcryptCost, 'bcrypt cost');
  Assert.AreEqual(1048576, Limits.MaximumArgon2MemoryKiB, 'Argon2 memory');
  Assert.AreEqual(10, Limits.MaximumArgon2Passes, 'Argon2 passes');
  Assert.AreEqual(16, Limits.MaximumArgon2Parallelism, 'Argon2 lanes');
  Assert.AreEqual(10000000, Limits.MaximumPbkdf2Iterations, 'PBKDF2 iterations');
end;

procedure TPasswordHashLimitsTests.AllowsArgon2_StandardLimits_ReturnsExpected(const MemoryKiB, Passes, Parallelism: Integer;
                                                                              const Expected: Boolean);
begin
  const Limits     = TPasswordHashLimits.Standard;
  const Parameters = TArgon2Parameters.Create(MemoryKiB, Passes, Parallelism);

  const Actual = Limits.AllowsArgon2(Parameters);

  Assert.AreEqual(Expected, Actual);
end;

procedure TPasswordHashLimitsTests.AllowsBcrypt_StandardLimits_ReturnsExpected(const Cost: Integer; const Expected: Boolean);
begin
  const Limits = TPasswordHashLimits.Standard;

  const Actual = Limits.AllowsBcrypt(Cost);

  Assert.AreEqual(Expected, Actual);
end;

procedure TPasswordHashLimitsTests.AllowsPbkdf2_StandardLimits_ReturnsExpected(const Iterations: Integer; const Expected: Boolean);
begin
  const Limits = TPasswordHashLimits.Standard;

  const Actual = Limits.AllowsPbkdf2(Iterations);

  Assert.AreEqual(Expected, Actual);
end;

end.
