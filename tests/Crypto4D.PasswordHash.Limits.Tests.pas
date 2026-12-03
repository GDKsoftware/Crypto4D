unit Crypto4D.PasswordHash.Limits.Tests;

interface

uses
  DUnitX.TestFramework;

type
  [TestFixture]
  TPasswordHashLimitsTests = class
  public
    [Test]
    procedure ForStoredHashes_Always_HasTheDocumentedValues;

    [Test]
    procedure ForMessages_Always_HasTheDocumentedValues;

    [Test]
    [TestCase('MemoryAtLimit', '1048576,10,16,True')]
    [TestCase('MemoryAboveLimit', '1048577,10,16,False')]
    [TestCase('PassesAboveLimit', '1048576,11,16,False')]
    [TestCase('ParallelismAboveLimit', '1048576,10,17,False')]
    [TestCase('Recommended', '19456,2,1,True')]
    [TestCase('Smallest', '8,1,1,True')]
    procedure AllowsArgon2_LimitsForStoredHashes_ReturnsExpected(const MemoryKiB, Passes, Parallelism: Integer;
                                                                 const Expected: Boolean);

    [Test]
    [TestCase('Recommended', '19456,2,1,True')]
    [TestCase('MostMemory', '262144,2,1,True')]
    [TestCase('MostMemoryThreePasses', '262144,3,1,False')]
    [TestCase('MostPasses', '131072,4,1,True')]
    [TestCase('MostPassesMoreMemory', '131073,4,1,False')]
    [TestCase('MemoryAboveLimit', '262145,1,1,False')]
    [TestCase('PassesAboveLimit', '19456,5,1,False')]
    [TestCase('ParallelismAboveLimit', '19456,2,17,False')]
    [TestCase('MemoryBelowMinimum', '19455,2,1,False')]
    [TestCase('PassesBelowMinimum', '47104,1,1,False')]
    procedure AllowsArgon2_LimitsForMessages_ReturnsExpected(const MemoryKiB, Passes, Parallelism: Integer;
                                                             const Expected: Boolean);

    [Test]
    [TestCase('AtLimit', '16,True')]
    [TestCase('AboveLimit', '17,False')]
    [TestCase('Default', '12,True')]
    procedure AllowsBcrypt_LimitsForStoredHashes_ReturnsExpected(const Cost: Integer; const Expected: Boolean);

    [Test]
    [TestCase('AtLimit', '10000000,True')]
    [TestCase('AboveLimit', '10000001,False')]
    [TestCase('Default', '600000,True')]
    procedure AllowsPbkdf2_LimitsForStoredHashes_ReturnsExpected(const Iterations: Integer; const Expected: Boolean);
  end;

implementation

uses
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits;

procedure TPasswordHashLimitsTests.ForStoredHashes_Always_HasTheDocumentedValues;
begin
  const Limits = TPasswordHashLimits.ForStoredHashes;

  Assert.AreEqual(16, Limits.MaximumBcryptCost, 'bcrypt cost');
  Assert.AreEqual(1048576, Limits.MaximumArgon2MemoryKiB, 'Argon2 memory');
  Assert.AreEqual(10, Limits.MaximumArgon2Passes, 'Argon2 passes');
  Assert.AreEqual(16, Limits.MaximumArgon2Parallelism, 'Argon2 lanes');
  Assert.AreEqual<Int64>(10485760, Limits.MaximumArgon2Work, 'Argon2 work');
  Assert.AreEqual(8, Limits.MinimumArgon2MemoryKiB, 'Argon2 minimum memory');
  Assert.AreEqual(1, Limits.MinimumArgon2Passes, 'Argon2 minimum passes');
  Assert.AreEqual(10000000, Limits.MaximumPbkdf2Iterations, 'PBKDF2 iterations');
end;

procedure TPasswordHashLimitsTests.ForMessages_Always_HasTheDocumentedValues;
begin
  const Limits = TPasswordHashLimits.ForMessages;

  Assert.AreEqual(262144, Limits.MaximumArgon2MemoryKiB, 'Argon2 memory');
  Assert.AreEqual(4, Limits.MaximumArgon2Passes, 'Argon2 passes');
  Assert.AreEqual(16, Limits.MaximumArgon2Parallelism, 'Argon2 lanes');
  Assert.AreEqual<Int64>(524288, Limits.MaximumArgon2Work, 'Argon2 work');
  Assert.AreEqual(19456, Limits.MinimumArgon2MemoryKiB, 'Argon2 minimum memory');
  Assert.AreEqual(2, Limits.MinimumArgon2Passes, 'Argon2 minimum passes');
end;

procedure TPasswordHashLimitsTests.AllowsArgon2_LimitsForStoredHashes_ReturnsExpected(const MemoryKiB, Passes,
                                                                                     Parallelism: Integer;
                                                                                     const Expected: Boolean);
begin
  const Limits     = TPasswordHashLimits.ForStoredHashes;
  const Parameters = TArgon2Parameters.Create(MemoryKiB, Passes, Parallelism);

  const Actual = Limits.AllowsArgon2(Parameters);

  Assert.AreEqual(Expected, Actual);
end;

procedure TPasswordHashLimitsTests.AllowsArgon2_LimitsForMessages_ReturnsExpected(const MemoryKiB, Passes,
                                                                                 Parallelism: Integer;
                                                                                 const Expected: Boolean);
begin
  const Limits     = TPasswordHashLimits.ForMessages;
  const Parameters = TArgon2Parameters.Create(MemoryKiB, Passes, Parallelism);

  const Actual = Limits.AllowsArgon2(Parameters);

  Assert.AreEqual(Expected, Actual);
end;

procedure TPasswordHashLimitsTests.AllowsBcrypt_LimitsForStoredHashes_ReturnsExpected(const Cost: Integer;
                                                                                     const Expected: Boolean);
begin
  const Limits = TPasswordHashLimits.ForStoredHashes;

  const Actual = Limits.AllowsBcrypt(Cost);

  Assert.AreEqual(Expected, Actual);
end;

procedure TPasswordHashLimitsTests.AllowsPbkdf2_LimitsForStoredHashes_ReturnsExpected(const Iterations: Integer;
                                                                                     const Expected: Boolean);
begin
  const Limits = TPasswordHashLimits.ForStoredHashes;

  const Actual = Limits.AllowsPbkdf2(Iterations);

  Assert.AreEqual(Expected, Actual);
end;

end.
