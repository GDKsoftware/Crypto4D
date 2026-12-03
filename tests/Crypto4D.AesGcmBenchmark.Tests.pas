unit Crypto4D.AesGcmBenchmark.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  [Category('Benchmark')]
  TAesGcmBenchmarkTests = class
  private
    const
      MessageSize           = 4 * 1024 * 1024;
      BytesPerMebibyte      = 1024 * 1024;
      MillisecondsPerSecond = 1000;
      PassesOverMessage     = 2;
      ThroughputFormat      = 'AES-256-GCM: %.1f MiB per second';

  public
    [Test]
    procedure SealAndTryOpen_FourMebibytes_ReportsThroughput;
  end;

implementation

uses
  System.Diagnostics,
  Crypto4D.AesGcm,
  Crypto4D.Aes256GcmEncryption,
  Crypto4D.TestSupport;

procedure TAesGcmBenchmarkTests.SealAndTryOpen_FourMebibytes_ReportsThroughput;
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
  const ProcessedMebibytes = (PassesOverMessage * MessageSize) / BytesPerMebibyte;
  const Throughput         = ProcessedMebibytes / (Elapsed.TotalMilliseconds / MillisecondsPerSecond);
  const Timing             = Format(ThroughputFormat, [Throughput], TFormatSettings.Invariant);
  TTestSupport.Log(Timing);
  Assert.IsTrue(IsOpened);
end;

end.
