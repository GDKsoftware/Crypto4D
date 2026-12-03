unit Crypto4D.PasswordHashBenchmark.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  [Category('Benchmark')]
  TPasswordHashBenchmarkTests = class
  private
    const
      Password      = 'correct horse battery staple';
      Argon2idLabel = 'Argon2id m=%d, t=%d, p=%d';
      BcryptLabel   = 'bcrypt cost %d';
      Pbkdf2Label   = 'PBKDF2-HMAC-SHA-256 with %d iterations';
      TimingFormat  = '%s: %.1f ms';

    procedure LogDuration(const Name: string; const Milliseconds: Double);

  public
    [Test]
    procedure Hash_Argon2idDefaults_ReportsTime;

    [Test]
    procedure HashBcrypt_DefaultCost_ReportsTime;

    [Test]
    procedure HashPbkdf2Sha256_DefaultIterations_ReportsTime;
  end;

implementation

uses
  System.Diagnostics,
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash,
  Crypto4D.TestSupport;

procedure TPasswordHashBenchmarkTests.LogDuration(const Name: string; const Milliseconds: Double);
begin
  const Timing = Format(TimingFormat, [Name, Milliseconds], TFormatSettings.Invariant);
  TTestSupport.Log(Timing);
end;

procedure TPasswordHashBenchmarkTests.Hash_Argon2idDefaults_ReportsTime;
begin
  const Watch      = TStopwatch.StartNew;
  const StoredHash = TPasswordHash.Hash(Password);
  Watch.Stop;

  const Elapsed     = Watch.Elapsed;
  const Recommended = TArgon2Parameters.Recommended;
  const Name        = Format(Argon2idLabel, [Recommended.MemoryKiB, Recommended.Passes, Recommended.Parallelism]);
  LogDuration(Name, Elapsed.TotalMilliseconds);
  Assert.IsTrue(TPasswordHash.Verify(Password, StoredHash));
end;

procedure TPasswordHashBenchmarkTests.HashBcrypt_DefaultCost_ReportsTime;
begin
  const Watch      = TStopwatch.StartNew;
  const StoredHash = TPasswordHash.HashBcrypt(Password);
  Watch.Stop;

  const Elapsed = Watch.Elapsed;
  const Name    = Format(BcryptLabel, [TPasswordHash.DefaultBcryptCost]);
  LogDuration(Name, Elapsed.TotalMilliseconds);
  Assert.IsTrue(TPasswordHash.Verify(Password, StoredHash));
end;

procedure TPasswordHashBenchmarkTests.HashPbkdf2Sha256_DefaultIterations_ReportsTime;
begin
  const Watch      = TStopwatch.StartNew;
  const StoredHash = TPasswordHash.HashPbkdf2Sha256(Password);
  Watch.Stop;

  const Elapsed = Watch.Elapsed;
  const Name    = Format(Pbkdf2Label, [TPasswordHash.DefaultPbkdf2Iterations]);
  LogDuration(Name, Elapsed.TotalMilliseconds);
  Assert.IsTrue(TPasswordHash.Verify(Password, StoredHash));
end;

end.
