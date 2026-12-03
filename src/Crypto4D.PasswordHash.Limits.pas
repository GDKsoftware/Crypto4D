unit Crypto4D.PasswordHash.Limits;

interface

uses
  Crypto4D.Argon2.Parameters;

type
  /// <summary>
  ///   The highest cost that verifying a password hash, or decrypting a message encrypted with a password, may
  ///   take. A stored hash or a message names its own cost; anything above these limits is turned down before
  ///   the expensive work starts, so that a hash or a message from outside cannot make a server spend gigabytes
  ///   or minutes. Standard gives the values that are used when you pass no limits.
  /// </summary>
  TPasswordHashLimits = record
  public
    const
      StandardBcryptCost        = 16;
      StandardArgon2MemoryKiB   = 1048576;
      StandardArgon2Passes      = 10;
      StandardArgon2Parallelism = 16;
      StandardPbkdf2Iterations  = 10000000;

    var
      /// <summary>Highest bcrypt cost; each step up doubles the time.</summary>
      MaximumBcryptCost: Integer;
      /// <summary>Highest Argon2 memory (m) in KiB.</summary>
      MaximumArgon2MemoryKiB: Integer;
      /// <summary>Highest number of Argon2 passes (t).</summary>
      MaximumArgon2Passes: Integer;
      /// <summary>Highest number of Argon2 lanes (p).</summary>
      MaximumArgon2Parallelism: Integer;
      /// <summary>Highest number of PBKDF2 iterations.</summary>
      MaximumPbkdf2Iterations: Integer;

    /// <summary>
    ///   bcrypt cost 16, Argon2 with 1 GiB of memory, 10 passes and 16 lanes, and 10,000,000 PBKDF2 iterations.
    ///   That is well above the defaults of this library and of the OWASP Password Storage Cheat Sheet, and
    ///   below what lets one request keep a server busy for minutes.
    /// </summary>
    class function Standard: TPasswordHashLimits; static;

    /// <summary>
    ///   True when memory, passes and lanes are each at or below their limit.
    /// </summary>
    function AllowsArgon2(const Parameters: TArgon2Parameters): Boolean;

    /// <summary>
    ///   True when the bcrypt cost is at or below its limit.
    /// </summary>
    function AllowsBcrypt(const Cost: Integer): Boolean;

    /// <summary>
    ///   True when the number of PBKDF2 iterations is at or below its limit.
    /// </summary>
    function AllowsPbkdf2(const Iterations: Integer): Boolean;
  end;

implementation

class function TPasswordHashLimits.Standard: TPasswordHashLimits;
begin
  Result.MaximumBcryptCost        := StandardBcryptCost;
  Result.MaximumArgon2MemoryKiB   := StandardArgon2MemoryKiB;
  Result.MaximumArgon2Passes      := StandardArgon2Passes;
  Result.MaximumArgon2Parallelism := StandardArgon2Parallelism;
  Result.MaximumPbkdf2Iterations  := StandardPbkdf2Iterations;
end;

function TPasswordHashLimits.AllowsArgon2(const Parameters: TArgon2Parameters): Boolean;
begin
  Result := (Parameters.MemoryKiB <= MaximumArgon2MemoryKiB) and
            (Parameters.Passes <= MaximumArgon2Passes) and
            (Parameters.Parallelism <= MaximumArgon2Parallelism);
end;

function TPasswordHashLimits.AllowsBcrypt(const Cost: Integer): Boolean;
begin
  Result := (Cost <= MaximumBcryptCost);
end;

function TPasswordHashLimits.AllowsPbkdf2(const Iterations: Integer): Boolean;
begin
  Result := (Iterations <= MaximumPbkdf2Iterations);
end;

end.
