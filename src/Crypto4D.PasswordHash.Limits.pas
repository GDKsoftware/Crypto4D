unit Crypto4D.PasswordHash.Limits;

interface

uses
  Crypto4D.Argon2.Parameters;

type
  /// <summary>
  ///   The cost that verifying a password hash, or decrypting a message encrypted with a password, may take. A
  ///   stored hash or a message names its own cost; a cost outside these limits is turned down before the
  ///   expensive work starts, so that a hash or a message from outside cannot make a server spend gigabytes or
  ///   minutes, and a message cannot ask for a cost so low that guessing its password is cheap.
  /// </summary>
  /// <remarks>
  ///   ForStoredHashes gives the limits that TPasswordHash.Verify uses, ForMessages those that
  ///   TPasswordEncryption.TryDecrypt uses. Start from one of the two and change a field to make your own.
  /// </remarks>
  TPasswordHashLimits = record
  public
    const
      StoredHashBcryptCost        = 16;
      StoredHashArgon2MemoryKiB   = 1048576;
      StoredHashArgon2Passes      = 10;
      StoredHashArgon2Parallelism = 16;
      StoredHashPbkdf2Iterations  = 10000000;
      MessageArgon2MemoryKiB      = 262144;
      MessageArgon2Passes         = 4;
      MessageArgon2Parallelism    = 16;
      MessagePassesAtMostMemory   = 2;
      MessageArgon2Work           = Int64(MessageArgon2MemoryKiB) * MessagePassesAtMostMemory;
      MessageMinimumMemoryKiB     = TArgon2Parameters.RecommendedMemoryKiB;
      MessageMinimumPasses        = TArgon2Parameters.RecommendedPasses;

    var
      /// <summary>Highest bcrypt cost; each step up doubles the time.</summary>
      MaximumBcryptCost: Integer;
      /// <summary>Highest Argon2 memory (m) in KiB.</summary>
      MaximumArgon2MemoryKiB: Integer;
      /// <summary>Highest number of Argon2 passes (t).</summary>
      MaximumArgon2Passes: Integer;
      /// <summary>Highest number of Argon2 lanes (p).</summary>
      MaximumArgon2Parallelism: Integer;
      /// <summary>Highest product of Argon2 memory in KiB and passes (m times t), which the time of Argon2
      ///   follows.</summary>
      MaximumArgon2Work: Int64;
      /// <summary>Lowest Argon2 memory (m) in KiB.</summary>
      MinimumArgon2MemoryKiB: Integer;
      /// <summary>Lowest number of Argon2 passes (t).</summary>
      MinimumArgon2Passes: Integer;
      /// <summary>Highest number of PBKDF2 iterations.</summary>
      MaximumPbkdf2Iterations: Integer;

    /// <summary>
    ///   The limits for verifying a stored password hash: bcrypt cost 16, Argon2 with at most 1 GiB of memory,
    ///   10 passes and 16 lanes, and 10,000,000 PBKDF2 iterations. That is well above the defaults of this
    ///   library and of the OWASP Password Storage Cheat Sheet, and below what lets one request keep a server
    ///   busy for minutes. There is no minimum, so old and weak hashes still verify; NeedsRehash finds them.
    /// </summary>
    class function ForStoredHashes: TPasswordHashLimits; static;

    /// <summary>
    ///   The limits for decrypting a message encrypted with a password, which may come from anyone: Argon2 with
    ///   at most 256 MiB of memory, 4 passes and 16 lanes, and memory times passes at most 512 MiB (256 MiB with
    ///   2 passes, or 128 MiB with 4). At least 19 MiB of memory and 2 passes, the cost of
    ///   TArgon2Parameters.Recommended. bcrypt and PBKDF2 do not apply to messages and keep the values of
    ///   ForStoredHashes.
    /// </summary>
    class function ForMessages: TPasswordHashLimits; static;

    /// <summary>
    ///   True when memory, passes and lanes are each within their limits, and memory times passes is at or
    ///   below MaximumArgon2Work.
    /// </summary>
    function AllowsArgon2(const Parameters: TArgon2Parameters): Boolean;

    /// <summary>
    ///   True when memory and passes are each at or above their minimum.
    /// </summary>
    function MeetsArgon2Minimum(const Parameters: TArgon2Parameters): Boolean;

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

class function TPasswordHashLimits.ForStoredHashes: TPasswordHashLimits;
begin
  Result.MaximumBcryptCost        := StoredHashBcryptCost;
  Result.MaximumArgon2MemoryKiB   := StoredHashArgon2MemoryKiB;
  Result.MaximumArgon2Passes      := StoredHashArgon2Passes;
  Result.MaximumArgon2Parallelism := StoredHashArgon2Parallelism;
  Result.MaximumArgon2Work        := Int64(StoredHashArgon2MemoryKiB) * StoredHashArgon2Passes;
  Result.MinimumArgon2MemoryKiB   := TArgon2Parameters.MinimumMemoryPerLane;
  Result.MinimumArgon2Passes      := TArgon2Parameters.MinimumPasses;
  Result.MaximumPbkdf2Iterations  := StoredHashPbkdf2Iterations;
end;

class function TPasswordHashLimits.ForMessages: TPasswordHashLimits;
begin
  Result := ForStoredHashes;

  Result.MaximumArgon2MemoryKiB   := MessageArgon2MemoryKiB;
  Result.MaximumArgon2Passes      := MessageArgon2Passes;
  Result.MaximumArgon2Parallelism := MessageArgon2Parallelism;
  Result.MaximumArgon2Work        := MessageArgon2Work;
  Result.MinimumArgon2MemoryKiB   := MessageMinimumMemoryKiB;
  Result.MinimumArgon2Passes      := MessageMinimumPasses;
end;

function TPasswordHashLimits.AllowsArgon2(const Parameters: TArgon2Parameters): Boolean;
begin
  const Work = Int64(Parameters.MemoryKiB) * Parameters.Passes;
  Result := (Parameters.MemoryKiB <= MaximumArgon2MemoryKiB) and
            (Parameters.Passes <= MaximumArgon2Passes) and
            (Parameters.Parallelism <= MaximumArgon2Parallelism) and
            (Work <= MaximumArgon2Work) and
            MeetsArgon2Minimum(Parameters);
end;

function TPasswordHashLimits.MeetsArgon2Minimum(const Parameters: TArgon2Parameters): Boolean;
begin
  Result := (Parameters.MemoryKiB >= MinimumArgon2MemoryKiB) and (Parameters.Passes >= MinimumArgon2Passes);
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
