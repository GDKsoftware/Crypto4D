unit Crypto4D.Jws.Algorithm;

interface

type
  {$SCOPEDENUMS ON}
  /// <summary>
  ///   The JWS algorithms (RFC 7518 section 3.1) that Crypto4D verifies. "none" and the HMAC algorithms HS256,
  ///   HS384 and HS512 are deliberately not part of it, so they cannot be allowed by mistake.
  /// </summary>
  /// <remarks>
  ///   RS256: RSASSA-PKCS1-v1_5 with SHA-256. ES256: ECDSA on P-256 with SHA-256.
  /// </remarks>
  TJwsAlgorithm = (RS256, ES256);
  {$SCOPEDENUMS OFF}

  /// <summary>
  ///   The algorithms a caller accepts for a token. There is no default: the caller names them.
  /// </summary>
  TJwsAlgorithms = set of TJwsAlgorithm;

  TJwsAlgorithmHelper = record helper for TJwsAlgorithm
    /// <summary>
    ///   Finds the algorithm with the given "alg" value. The comparison is case-sensitive, as RFC 7515 asks.
    /// </summary>
    /// <returns>False for every other value, "none" and "HS256" included.</returns>
    class function TryFromName(const Name: string; out Algorithm: TJwsAlgorithm): Boolean; static;

    /// <summary>
    ///   The "alg" value: 'RS256' or 'ES256'.
    /// </summary>
    function Name: string;
  end;

implementation

const
  AlgorithmNames: array [TJwsAlgorithm] of string = ('RS256', 'ES256');

class function TJwsAlgorithmHelper.TryFromName(const Name: string; out Algorithm: TJwsAlgorithm): Boolean;
begin
  Algorithm := Low(TJwsAlgorithm);
  for var Candidate := Low(TJwsAlgorithm) to High(TJwsAlgorithm) do
  begin
    const IsMatch = (AlgorithmNames[Candidate] = Name);
    if IsMatch then
    begin
      Algorithm := Candidate;
      Exit(True);
    end;
  end;

  Result := False;
end;

function TJwsAlgorithmHelper.Name: string;
begin
  Result := AlgorithmNames[Self];
end;

end.
