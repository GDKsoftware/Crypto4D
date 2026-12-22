program Crypto4D.Tests;

{$APPTYPE CONSOLE}
{$STRONGLINKTYPES ON}

{$R *.res}

uses
  System.SysUtils,
  DUnitX.TestFramework,
  DUnitX.Loggers.Console,
  DUnitX.Loggers.Xml.NUnit,
  Crypto4D.Errors in '..\src\Crypto4D.Errors.pas',
  Crypto4D.Bytes in '..\src\Crypto4D.Bytes.pas',
  Crypto4D.BigInteger in '..\src\Crypto4D.BigInteger.pas',
  Crypto4D.PrimeField in '..\src\Crypto4D.PrimeField.pas',
  Crypto4D.Hash in '..\src\Crypto4D.Hash.pas',
  Crypto4D.Der in '..\src\Crypto4D.Der.pas',
  Crypto4D.P256 in '..\src\Crypto4D.P256.pas',
  Crypto4D.Ecdsa in '..\src\Crypto4D.Ecdsa.pas',
  Crypto4D.Rsa in '..\src\Crypto4D.Rsa.pas',
  Crypto4D.Edwards25519 in '..\src\Crypto4D.Edwards25519.pas',
  Crypto4D.Ed25519 in '..\src\Crypto4D.Ed25519.pas',
  Crypto4D.X509 in '..\src\Crypto4D.X509.pas',
  Crypto4D.Random in '..\src\Crypto4D.Random.pas',
  Crypto4D.ByteOrder in '..\src\Crypto4D.ByteOrder.pas',
  Crypto4D.Aes in '..\src\Crypto4D.Aes.pas',
  Crypto4D.Ghash in '..\src\Crypto4D.Ghash.pas',
  Crypto4D.AesGcm in '..\src\Crypto4D.AesGcm.pas',
  Crypto4D.EncryptionText in '..\src\Crypto4D.EncryptionText.pas',
  Crypto4D.Aes256GcmEncryption in '..\src\Crypto4D.Aes256GcmEncryption.pas',
  Crypto4D.Blake2b in '..\src\Crypto4D.Blake2b.pas',
  Crypto4D.Argon2 in '..\src\Crypto4D.Argon2.pas',
  Crypto4D.BlowfishTables in '..\src\Crypto4D.BlowfishTables.pas',
  Crypto4D.Bcrypt in '..\src\Crypto4D.Bcrypt.pas',
  Crypto4D.Pbkdf2 in '..\src\Crypto4D.Pbkdf2.pas',
  Crypto4D.UnpaddedBase64 in '..\src\Crypto4D.UnpaddedBase64.pas',
  Crypto4D.PasswordHash in '..\src\Crypto4D.PasswordHash.pas',
  Crypto4D.Bits64 in '..\src\Crypto4D.Bits64.pas',
  Crypto4D.Argon2.Variant in '..\src\Crypto4D.Argon2.Variant.pas',
  Crypto4D.Argon2.Parameters in '..\src\Crypto4D.Argon2.Parameters.pas',
  Crypto4D.PasswordHash.Limits in '..\src\Crypto4D.PasswordHash.Limits.pas',
  Crypto4D.PasswordHash.Peppers in '..\src\Crypto4D.PasswordHash.Peppers.pas',
  Crypto4D.PasswordHash.VerificationOutcome in '..\src\Crypto4D.PasswordHash.VerificationOutcome.pas',
  Crypto4D.PasswordHash.Fields in '..\src\Crypto4D.PasswordHash.Fields.pas',
  Crypto4D.PasswordHash.Encoding in '..\src\Crypto4D.PasswordHash.Encoding.pas',
  Crypto4D.PasswordHash.Argon2 in '..\src\Crypto4D.PasswordHash.Argon2.pas',
  Crypto4D.PasswordHash.Bcrypt in '..\src\Crypto4D.PasswordHash.Bcrypt.pas',
  Crypto4D.PasswordHash.Pbkdf2 in '..\src\Crypto4D.PasswordHash.Pbkdf2.pas',
  Crypto4D.PasswordEncryption.DecryptionOutcome in '..\src\Crypto4D.PasswordEncryption.DecryptionOutcome.pas',
  Crypto4D.PasswordEnvelope in '..\src\Crypto4D.PasswordEnvelope.pas',
  Crypto4D.PasswordEncryption in '..\src\Crypto4D.PasswordEncryption.pas',
  Crypto4D.Base64Url in '..\src\Crypto4D.Base64Url.pas',
  Crypto4D.Pkce in '..\src\Crypto4D.Pkce.pas',
  Crypto4D.Jose.Json in '..\src\Crypto4D.Jose.Json.pas',
  Crypto4D.Jws.Algorithm in '..\src\Crypto4D.Jws.Algorithm.pas',
  Crypto4D.Jwk in '..\src\Crypto4D.Jwk.pas',
  Crypto4D.JwkSet in '..\src\Crypto4D.JwkSet.pas',
  Crypto4D.Jws.VerificationOutcome in '..\src\Crypto4D.Jws.VerificationOutcome.pas',
  Crypto4D.Jws in '..\src\Crypto4D.Jws.pas',
  Crypto4D.Jwt.ValidationOutcome in '..\src\Crypto4D.Jwt.ValidationOutcome.pas',
  Crypto4D.Jwt.ValidationOptions in '..\src\Crypto4D.Jwt.ValidationOptions.pas',
  Crypto4D.Jwt.Claims in '..\src\Crypto4D.Jwt.Claims.pas',
  Crypto4D.TestSupport in 'Crypto4D.TestSupport.pas',
  Crypto4D.FreedMemoryScanner in 'Crypto4D.FreedMemoryScanner.pas',
  Crypto4D.PasswordHash.Limits.TestSupport in 'Crypto4D.PasswordHash.Limits.TestSupport.pas',
  Crypto4D.BigInteger.Tests in 'Crypto4D.BigInteger.Tests.pas',
  Crypto4D.Der.Tests in 'Crypto4D.Der.Tests.pas',
  Crypto4D.Ecdsa.Tests in 'Crypto4D.Ecdsa.Tests.pas',
  Crypto4D.Rsa.Tests in 'Crypto4D.Rsa.Tests.pas',
  Crypto4D.Ed25519.Tests in 'Crypto4D.Ed25519.Tests.pas',
  Crypto4D.X509.Tests in 'Crypto4D.X509.Tests.pas',
  Crypto4D.Wycheproof.Tests in 'Crypto4D.Wycheproof.Tests.pas',
  Crypto4D.Ed25519Vectors.Tests in 'Crypto4D.Ed25519Vectors.Tests.pas',
  Crypto4D.NistCavp.Tests in 'Crypto4D.NistCavp.Tests.pas',
  Crypto4D.X509Limbo.Tests in 'Crypto4D.X509Limbo.Tests.pas',
  Crypto4D.OpenSsl.Tests in 'Crypto4D.OpenSsl.Tests.pas',
  Crypto4D.Aes256GcmEncryption.Tests in 'Crypto4D.Aes256GcmEncryption.Tests.pas',
  Crypto4D.Blake2b.Tests in 'Crypto4D.Blake2b.Tests.pas',
  Crypto4D.Argon2.Tests in 'Crypto4D.Argon2.Tests.pas',
  Crypto4D.Bcrypt.Tests in 'Crypto4D.Bcrypt.Tests.pas',
  Crypto4D.Pbkdf2.Tests in 'Crypto4D.Pbkdf2.Tests.pas',
  Crypto4D.PasswordHash.Tests in 'Crypto4D.PasswordHash.Tests.pas',
  Crypto4D.PasswordHash.Peppers.Tests in 'Crypto4D.PasswordHash.Peppers.Tests.pas',
  Crypto4D.PasswordHash.Peppered.Tests in 'Crypto4D.PasswordHash.Peppered.Tests.pas',
  Crypto4D.PasswordHash.Limits.Tests in 'Crypto4D.PasswordHash.Limits.Tests.pas',
  Crypto4D.PasswordEncryption.Tests in 'Crypto4D.PasswordEncryption.Tests.pas',
  Crypto4D.Random.Tests in 'Crypto4D.Random.Tests.pas',
  Crypto4D.UnpaddedBase64.Tests in 'Crypto4D.UnpaddedBase64.Tests.pas',
  Crypto4D.Base64Url.Tests in 'Crypto4D.Base64Url.Tests.pas',
  Crypto4D.Pkce.Tests in 'Crypto4D.Pkce.Tests.pas',
  Crypto4D.JwkSet.Tests in 'Crypto4D.JwkSet.Tests.pas',
  Crypto4D.Jws.Tests in 'Crypto4D.Jws.Tests.pas',
  Crypto4D.Jwt.Claims.Tests in 'Crypto4D.Jwt.Claims.Tests.pas',
  Crypto4D.Bytes.Tests in 'Crypto4D.Bytes.Tests.pas',
  Crypto4D.PasswordHashBenchmark.Tests in 'Crypto4D.PasswordHashBenchmark.Tests.pas',
  Crypto4D.AesGcmBenchmark.Tests in 'Crypto4D.AesGcmBenchmark.Tests.pas',
  Crypto4D.Aes.Tests in 'Crypto4D.Aes.Tests.pas',
  Crypto4D.AesGcm.Tests in 'Crypto4D.AesGcm.Tests.pas',
  Crypto4D.AesGcmVectors.Tests in 'Crypto4D.AesGcmVectors.Tests.pas',
  Crypto4D.Benchmark.Tests in 'Crypto4D.Benchmark.Tests.pas',
  Crypto4D.LargeInput.Tests in 'Crypto4D.LargeInput.Tests.pas';

begin
  try
    TDUnitX.CheckCommandLine;

    const Runner = TDUnitX.CreateRunner;
    Runner.UseRTTI          := True;
    Runner.FailsOnNoAsserts := True;

    const QuietConsole                 = (TDUnitX.Options.ConsoleMode = TDunitXConsoleMode.Quiet);
    const ConsoleLogger: ITestLogger   = TDUnitXConsoleLogger.Create(QuietConsole);
    const XmlLogger: ITestLogger       = TDUnitXXMLNUnitFileLogger.Create(TDUnitX.Options.XMLOutputFile);
    Runner.AddLogger(ConsoleLogger);
    Runner.AddLogger(XmlLogger);

    const Results = Runner.Execute;
    System.ExitCode := Ord(not Results.AllPassed);
  except
    on Error: Exception do
    begin
      System.Writeln(Format('%s: %s', [Error.ClassName, Error.Message]));
      System.ExitCode := 2;
    end;
  end;
end.
