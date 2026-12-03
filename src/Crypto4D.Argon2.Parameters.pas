unit Crypto4D.Argon2.Parameters;

interface

type
  /// <summary>
  ///   The cost of an Argon2 computation: memory, passes and lanes within the limits of RFC 9106. Create checks
  ///   them; a value made with Default(TArgon2Parameters) is not valid.
  /// </summary>
  TArgon2Parameters = record
  private
    FMemoryKiB: Integer;
    FPasses: Integer;
    FParallelism: Integer;

  public
    const
      MinimumPasses        = 1;
      MinimumParallelism   = 1;
      MinimumMemoryPerLane = 8;
      MaximumParallelism   = 16777215;
      RecommendedMemoryKiB = 19456;
      RecommendedPasses    = 2;
      RecommendedLanes     = 1;

    /// <summary>
    ///   Creates parameters and checks them. For values from an untrusted source, call TryCreate.
    /// </summary>
    /// <param name="MemoryKiB">Memory in KiB (m): at least 8 times Parallelism.</param>
    /// <param name="Passes">Number of passes over the memory (t): at least 1.</param>
    /// <param name="Parallelism">Number of lanes (p): from 1 up to 16777215. The lanes are computed one after
    ///   the other, so a higher value does not make the computation faster here.</param>
    /// <exception cref="ECrypto4DArgumentError">A value is outside the limits of RFC 9106.</exception>
    class function Create(const MemoryKiB, Passes, Parallelism: Integer): TArgon2Parameters; static;

    /// <summary>
    ///   Creates parameters when IsSupported is True for the three values.
    /// </summary>
    /// <returns>False, with Parameters empty, when a value is outside the limits of RFC 9106.</returns>
    class function TryCreate(const MemoryKiB, Passes, Parallelism: Integer;
                             out Parameters: TArgon2Parameters): Boolean; static;

    /// <summary>
    ///   19 MiB of memory, 2 passes and 1 lane: the second Argon2id configuration of the OWASP Password
    ///   Storage Cheat Sheet.
    /// </summary>
    class function Recommended: TArgon2Parameters; static;

    /// <summary>
    ///   True when the three values are within the limits of RFC 9106.
    /// </summary>
    class function IsSupported(const MemoryKiB, Passes, Parallelism: Integer): Boolean; static;

    /// <summary>
    ///   Raises when IsSupported is False.
    /// </summary>
    /// <exception cref="ECrypto4DArgumentError">A value is outside the limits of RFC 9106.</exception>
    class procedure GuardSupported(const MemoryKiB, Passes, Parallelism: Integer); static;

    /// <summary>
    ///   True when the record holds parameters within the limits of RFC 9106; False for
    ///   Default(TArgon2Parameters).
    /// </summary>
    function IsValid: Boolean;

    /// <summary>Memory in KiB (m).</summary>
    property MemoryKiB: Integer read FMemoryKiB;

    /// <summary>Number of passes over the memory (t).</summary>
    property Passes: Integer read FPasses;

    /// <summary>Number of lanes (p).</summary>
    property Parallelism: Integer read FParallelism;
  end;

implementation

uses
  Crypto4D.Errors;

resourcestring
  UnsupportedParameters = 'Argon2 needs at least 1 pass, from 1 up to %d lanes and at least %d KiB of memory ' +
                          'per lane, but got m=%d, t=%d, p=%d';

class function TArgon2Parameters.Create(const MemoryKiB, Passes, Parallelism: Integer): TArgon2Parameters;
begin
  GuardSupported(MemoryKiB, Passes, Parallelism);

  Result.FMemoryKiB   := MemoryKiB;
  Result.FPasses      := Passes;
  Result.FParallelism := Parallelism;
end;

class function TArgon2Parameters.TryCreate(const MemoryKiB, Passes, Parallelism: Integer;
                                           out Parameters: TArgon2Parameters): Boolean;
begin
  Parameters := Default(TArgon2Parameters);
  if not IsSupported(MemoryKiB, Passes, Parallelism) then
    Exit(False);

  Parameters := Create(MemoryKiB, Passes, Parallelism);
  Result     := True;
end;

class function TArgon2Parameters.Recommended: TArgon2Parameters;
begin
  Result := Create(RecommendedMemoryKiB, RecommendedPasses, RecommendedLanes);
end;

class function TArgon2Parameters.IsSupported(const MemoryKiB, Passes, Parallelism: Integer): Boolean;
begin
  const HasValidLanes = ((Parallelism >= MinimumParallelism) and (Parallelism <= MaximumParallelism));
  if not HasValidLanes then
    Exit(False);

  const MinimumMemoryKiB = Int64(Parallelism) * MinimumMemoryPerLane;
  Result := (Passes >= MinimumPasses) and (MemoryKiB >= MinimumMemoryKiB);
end;

class procedure TArgon2Parameters.GuardSupported(const MemoryKiB, Passes, Parallelism: Integer);
begin
  if not IsSupported(MemoryKiB, Passes, Parallelism) then
    raise ECrypto4DArgumentError.CreateFmt(UnsupportedParameters,
                                           [MaximumParallelism,
                                            MinimumMemoryPerLane,
                                            MemoryKiB,
                                            Passes,
                                            Parallelism]);
end;

function TArgon2Parameters.IsValid: Boolean;
begin
  Result := IsSupported(FMemoryKiB, FPasses, FParallelism);
end;

end.
