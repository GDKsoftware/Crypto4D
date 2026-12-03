unit Crypto4D.Argon2.Parameters;

interface

type
  /// <summary>
  ///   The cost of an Argon2 computation.
  /// </summary>
  TArgon2Parameters = record
  public
    const
      MinimumMemoryPerLane = 8;
      MaximumParallelism   = 16777215;
      RecommendedMemoryKiB = 19456;
      RecommendedPasses    = 2;

    var
      /// <summary>Memory in KiB (m): at least 8 times Parallelism.</summary>
      MemoryKiB: Integer;
      /// <summary>Number of passes over the memory (t): at least 1.</summary>
      Passes: Integer;
      /// <summary>Number of lanes (p): from 1 up to 16777215. The lanes are computed one after the other, so
      ///   a higher value does not make the computation faster here.</summary>
      Parallelism: Integer;

    /// <summary>
    ///   Returns the given parameters as a record. Nothing is checked here; IsValid and TArgon2.Derive do that.
    /// </summary>
    class function Create(const MemoryKiB, Passes, Parallelism: Integer): TArgon2Parameters; static;

    /// <summary>
    ///   19 MiB of memory, 2 passes and 1 lane: the second Argon2id configuration of the OWASP Password
    ///   Storage Cheat Sheet.
    /// </summary>
    class function Recommended: TArgon2Parameters; static;

    /// <summary>
    ///   True when the three values are within the limits of RFC 9106.
    /// </summary>
    function IsValid: Boolean;
  end;

implementation

class function TArgon2Parameters.Create(const MemoryKiB, Passes, Parallelism: Integer): TArgon2Parameters;
begin
  Result.MemoryKiB   := MemoryKiB;
  Result.Passes      := Passes;
  Result.Parallelism := Parallelism;
end;

class function TArgon2Parameters.Recommended: TArgon2Parameters;
begin
  Result := Create(RecommendedMemoryKiB, RecommendedPasses, 1);
end;

function TArgon2Parameters.IsValid: Boolean;
begin
  const HasValidLanes = ((Parallelism >= 1) and (Parallelism <= MaximumParallelism));
  if not HasValidLanes then
    Exit(False);

  const MinimumMemoryKiB = Int64(Parallelism) * MinimumMemoryPerLane;
  Result := (Passes >= 1) and (MemoryKiB >= MinimumMemoryKiB);
end;

end.
