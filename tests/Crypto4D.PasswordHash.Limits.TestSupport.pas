unit Crypto4D.PasswordHash.Limits.TestSupport;

interface

uses
  Crypto4D.Argon2.Parameters,
  Crypto4D.PasswordHash.Limits;

type
  {$SCOPEDENUMS ON}
  TLimitedCost = (Argon2Memory, Argon2Passes, Argon2Parallelism, Argon2Work, Argon2MinimumMemory,
                  Argon2MinimumPasses, BcryptCost, Pbkdf2Iterations);
  {$SCOPEDENUMS OFF}

  /// <summary>
  ///   The cost of the hash or the message that a test checks against limits.
  /// </summary>
  TTestedCost = record
    Parameters: TArgon2Parameters;
    BcryptCost: Integer;
    Pbkdf2Iterations: Integer;
  end;

  TLimitsTestSupport = class
  public
    const
      AtLimit     = 0;
      OneStepOver = -1;

    /// <summary>
    ///   Base with one limit moved to the tested cost: with Offset AtLimit the cost is exactly at the limit, with
    ///   OneStepOver it is one step outside, above a maximum or below a minimum.
    /// </summary>
    class function Around(const Base: TPasswordHashLimits;
                          const Cost: TLimitedCost;
                          const Tested: TTestedCost;
                          const Offset: Integer): TPasswordHashLimits; static;
  end;

implementation

uses
  System.SysUtils;

class function TLimitsTestSupport.Around(const Base: TPasswordHashLimits;
                                         const Cost: TLimitedCost;
                                         const Tested: TTestedCost;
                                         const Offset: Integer): TPasswordHashLimits;
begin
  Result := Base;

  const Parameters = Tested.Parameters;
  const Work       = Int64(Parameters.MemoryKiB) * Parameters.Passes;
  case Cost of
    TLimitedCost.Argon2Memory        : Result.MaximumArgon2MemoryKiB := Parameters.MemoryKiB + Offset;
    TLimitedCost.Argon2Passes        : Result.MaximumArgon2Passes := Parameters.Passes + Offset;
    TLimitedCost.Argon2Parallelism   : Result.MaximumArgon2Parallelism := Parameters.Parallelism + Offset;
    TLimitedCost.Argon2Work          : Result.MaximumArgon2Work := Work + Offset;
    TLimitedCost.Argon2MinimumMemory : Result.MinimumArgon2MemoryKiB := Parameters.MemoryKiB - Offset;
    TLimitedCost.Argon2MinimumPasses : Result.MinimumArgon2Passes := Parameters.Passes - Offset;
    TLimitedCost.BcryptCost          : Result.MaximumBcryptCost := Tested.BcryptCost + Offset;
    TLimitedCost.Pbkdf2Iterations    : Result.MaximumPbkdf2Iterations := Tested.Pbkdf2Iterations + Offset;
  else
    raise ENotSupportedException.CreateFmt('Unsupported cost: %d', [Ord(Cost)]);
  end;
end;

end.
