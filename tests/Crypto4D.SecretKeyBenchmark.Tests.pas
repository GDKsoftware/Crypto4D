unit Crypto4D.SecretKeyBenchmark.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  [Category('Benchmark')]
  TSecretKeyBenchmarkTests = class
  private
    const
      Password              = 'correct horse battery staple';
      MessageSize           = 4 * 1024 * 1024;
      BytesPerMebibyte      = 1024 * 1024;
      MillisecondsPerSecond = 1000;

    procedure LogDuration(const Name: string; const Milliseconds: Double);

  public
    [Test]
    procedure Aes256Gcm_SealAndOpenFourMebibytes_ReportsThroughput;

    [Test]
    procedure PasswordHash_HashWithArgon2idDefaults_ReportsTime;

    [Test]
    procedure PasswordHash_HashWithBcryptDefaultCost_ReportsTime;

    [Test]
    procedure PasswordHash_HashWithPbkdf2DefaultIterations_ReportsTime;
  end;

implementation

uses
  System.Diagnostics,
  Crypto4D.AesGcm,
  Crypto4D.Encryption,
  Crypto4D.PasswordHash,
  Crypto4D.TestSupport;

procedure TSecretKeyBenchmarkTests.LogDuration(const Name: string; const Milliseconds: Double);
begin
  const Timing = Format('%s: %.1f ms', [Name, Milliseconds], TFormatSettings.Invariant);
  TTestSupport.Log(Timing);
end;

procedure TSecretKeyBenchmarkTests.Aes256Gcm_SealAndOpenFourMebibytes_ReportsThroughput;
begin
  const Key = TAes256GcmEncryption.GenerateKey;
  var Nonce: TBytes;
  var Plaintext: TBytes;
  SetLength(Nonce, TAesGcm.NonceSize);
  SetLength(Plaintext, MessageSize);

  const Watch  = TStopwatch.StartNew;
  const Sealed = TAesGcm.Seal(Key, Nonce, Plaintext, nil);
  var Opened: TBytes;
  const IsOpened = TAesGcm.TryOpen(Key, Nonce, Sealed, nil, Opened);
  Watch.Stop;

  const Elapsed            = Watch.Elapsed;
  const ProcessedMebibytes = (2 * MessageSize) / BytesPerMebibyte;
  const Throughput         = ProcessedMebibytes / (Elapsed.TotalMilliseconds / MillisecondsPerSecond);
  const Timing             = Format('AES-256-GCM: %.1f MiB per second', [Throughput], TFormatSettings.Invariant);
  TTestSupport.Log(Timing);
  Assert.IsTrue(IsOpened);
end;

procedure TSecretKeyBenchmarkTests.PasswordHash_HashWithArgon2idDefaults_ReportsTime;
begin
  const Watch      = TStopwatch.StartNew;
  const StoredHash = TPasswordHash.Hash(Password);
  Watch.Stop;

  const Elapsed = Watch.Elapsed;
  LogDuration('Argon2id m=19456, t=2, p=1', Elapsed.TotalMilliseconds);
  Assert.IsTrue(TPasswordHash.Verify(Password, StoredHash));
end;

procedure TSecretKeyBenchmarkTests.PasswordHash_HashWithBcryptDefaultCost_ReportsTime;
begin
  const Watch      = TStopwatch.StartNew;
  const StoredHash = TPasswordHash.HashBcrypt(Password);
  Watch.Stop;

  const Elapsed = Watch.Elapsed;
  LogDuration('bcrypt cost 12', Elapsed.TotalMilliseconds);
  Assert.IsTrue(TPasswordHash.Verify(Password, StoredHash));
end;

procedure TSecretKeyBenchmarkTests.PasswordHash_HashWithPbkdf2DefaultIterations_ReportsTime;
begin
  const Watch      = TStopwatch.StartNew;
  const StoredHash = TPasswordHash.HashPbkdf2Sha256(Password);
  Watch.Stop;

  const Elapsed = Watch.Elapsed;
  LogDuration('PBKDF2-HMAC-SHA-256 with 600000 iterations', Elapsed.TotalMilliseconds);
  Assert.IsTrue(TPasswordHash.Verify(Password, StoredHash));
end;

end.
