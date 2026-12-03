unit Crypto4D.AesGcmVectors.Tests;

interface

uses
  System.SysUtils,
  System.JSON,
  DUnitX.TestFramework;

type
  [TestFixture]
  TAesGcmVectorTests = class
  private
    const
      NistFile              = 'nist-cavp/aes_gcm_iv96_tag128.json';
      NistTotal             = 2250;
      NistAuthentic         = 1673;
      WycheproofFile        = 'wycheproof/aes_gcm_test.json';
      WycheproofTotal       = 316;
      WycheproofSupported   = 197;
      WycheproofValid       = 116;
      CrossCheckFile        = 'python-crosscheck/aes_gcm.json';
      CrossCheckTotal       = 375;
      SupportedNonceBits    = 96;
      SupportedTagBits      = 128;
      ValidResult           = 'valid';
      PassResult            = 'P';
      KeyName               = 'key';
      AadName               = 'aad';
      TagName               = 'tag';
      SealedName            = 'sealed';
      PlaintextSizeName     = 'plaintextSize';

    function OpensToExpectedPlaintext(const Key, Nonce, Sealed, AssociatedData, ExpectedPlaintext: TBytes): Boolean;
    function SealsToExpectedCiphertext(const Key, Nonce, Plaintext, AssociatedData, ExpectedSealed: TBytes): Boolean;
    function SeededPlaintext(const Seed, Size: Integer): TBytes;

  public
    [Test]
    procedure NistCavp_NonceOf96BitsAndTagOf128Bits_MatchesResults;

    [Test]
    procedure Wycheproof_NonceOf96BitsAndTagOf128Bits_MatchesResults;

    [Test]
    procedure PythonCryptography_SealedMessages_AreEqual;
  end;

implementation

uses
  Crypto4D.Bytes,
  Crypto4D.Hash,
  Crypto4D.AesGcm,
  Crypto4D.TestSupport;

function TAesGcmVectorTests.OpensToExpectedPlaintext(const Key, Nonce, Sealed, AssociatedData, ExpectedPlaintext: TBytes): Boolean;
begin
  var Opened: TBytes;
  const IsOpened = TAesGcm.TryOpen(Key, Nonce, Sealed, AssociatedData, Opened);

  Result := IsOpened and TByteArrays.AreEqual(ExpectedPlaintext, Opened);
end;

function TAesGcmVectorTests.SealsToExpectedCiphertext(const Key, Nonce, Plaintext, AssociatedData, ExpectedSealed: TBytes): Boolean;
begin
  const Sealed = TAesGcm.Seal(Key, Nonce, Plaintext, AssociatedData);

  Result := TByteArrays.AreEqual(ExpectedSealed, Sealed);
end;

function TAesGcmVectorTests.SeededPlaintext(const Seed, Size: Integer): TBytes;
begin
  SetLength(Result, Size);
  for var Index := 0 to Size - 1 do
  begin
    Result[Index] := Byte((Seed + (7 * Int64(Index))) mod 256);
  end;
end;

procedure TAesGcmVectorTests.NistCavp_NonceOf96BitsAndTagOf128Bits_MatchesResults;
begin
  const Document = TTestSupport.LoadJsonObject(NistFile);
  try
    const Tests = TTestSupport.ArrayOf(Document, 'tests');
    var Tally := Default(TVerificationTally);
    for var Index := 0 to Tests.Count - 1 do
    begin
      const Test           = TTestSupport.ObjectAt(Tests, Index);
      const Outcome        = Test.GetValue<string>('result');
      const Description    = Format('%s count %d', [Test.GetValue<string>('file'), Test.GetValue<Integer>('count')]);
      const Expected       = (Outcome = PassResult);
      const Key            = TTestSupport.BytesOf(Test, KeyName);
      const Nonce          = TTestSupport.BytesOf(Test, 'iv');
      const AssociatedData = TTestSupport.BytesOf(Test, AadName);
      const Sealed         = TTestSupport.BytesOf(Test, 'ct') + TTestSupport.BytesOf(Test, TagName);

      var Plaintext: TBytes := nil;
      if Expected then
        Plaintext := TTestSupport.BytesOf(Test, 'pt');

      var Verified := OpensToExpectedPlaintext(Key, Nonce, Sealed, AssociatedData, Plaintext);
      if Expected then
        Verified := Verified and SealsToExpectedCiphertext(Key, Nonce, Plaintext, AssociatedData, Sealed);

      Tally.Add(Description, Expected, Verified);
    end;

    const Summary = Tally.Summary(NistFile);
    TTestSupport.Log(Summary);
    Assert.AreEqual(NistTotal, Tally.Total, Summary);
    Assert.AreEqual('', Tally.MismatchList);
    Assert.AreEqual(NistAuthentic, Tally.Verified, Summary);
  finally
    Document.Free;
  end;
end;

procedure TAesGcmVectorTests.Wycheproof_NonceOf96BitsAndTagOf128Bits_MatchesResults;
begin
  const Document = TTestSupport.LoadJsonObject(WycheproofFile);
  try
    const Groups = TTestSupport.ArrayOf(Document, 'testGroups');
    var Tally := Default(TVerificationTally);
    var Total := 0;
    for var GroupIndex := 0 to Groups.Count - 1 do
    begin
      const Group       = TTestSupport.ObjectAt(Groups, GroupIndex);
      const Tests       = TTestSupport.ArrayOf(Group, 'tests');
      const IsSupported = ((Group.GetValue<Integer>('ivSize') = SupportedNonceBits) and
                           (Group.GetValue<Integer>('tagSize') = SupportedTagBits));
      Inc(Total, Tests.Count);
      if not IsSupported then
        Continue;

      for var TestIndex := 0 to Tests.Count - 1 do
      begin
        const Test           = TTestSupport.ObjectAt(Tests, TestIndex);
        const Description    = Format('tcId %d', [Test.GetValue<Integer>('tcId')]);
        const Expected       = (Test.GetValue<string>('result') = ValidResult);
        const Key            = TTestSupport.BytesOf(Test, KeyName);
        const Nonce          = TTestSupport.BytesOf(Test, 'iv');
        const AssociatedData = TTestSupport.BytesOf(Test, AadName);
        const Plaintext      = TTestSupport.BytesOf(Test, 'msg');
        const Sealed         = TTestSupport.BytesOf(Test, 'ct') + TTestSupport.BytesOf(Test, TagName);

        var Verified := OpensToExpectedPlaintext(Key, Nonce, Sealed, AssociatedData, Plaintext);
        if Expected then
          Verified := Verified and SealsToExpectedCiphertext(Key, Nonce, Plaintext, AssociatedData, Sealed);

        Tally.Add(Description, Expected, Verified);
      end;
    end;

    const Summary = Tally.Summary(WycheproofFile);
    TTestSupport.Log(Summary);
    Assert.AreEqual(WycheproofTotal, Total, Summary);
    Assert.AreEqual(WycheproofSupported, Tally.Total, Summary);
    Assert.AreEqual('', Tally.MismatchList);
    Assert.AreEqual(WycheproofValid, Tally.Verified, Summary);
  finally
    Document.Free;
  end;
end;

procedure TAesGcmVectorTests.PythonCryptography_SealedMessages_AreEqual;
begin
  const Cases = TTestSupport.LoadJsonArray(CrossCheckFile);
  try
    var Tally := Default(TVerificationTally);
    for var Index := 0 to Cases.Count - 1 do
    begin
      const Test           = TTestSupport.ObjectAt(Cases, Index);
      const Description    = Format('case %d', [Index]);
      const Key            = TTestSupport.BytesOf(Test, KeyName);
      const Nonce          = TTestSupport.BytesOf(Test, 'nonce');
      const AssociatedData = TTestSupport.BytesOf(Test, AadName);
      const IsLarge        = Assigned(Test.FindValue(PlaintextSizeName));

      var Verified: Boolean;
      if IsLarge then
      begin
        const Plaintext = SeededPlaintext(Test.GetValue<Integer>('plaintextSeed'), Test.GetValue<Integer>(PlaintextSizeName));
        const Sealed    = TAesGcm.Seal(Key, Nonce, Plaintext, AssociatedData);
        const Digest    = TTestSupport.BytesToHex(TCryptoHash.Sha256(Sealed));
        Verified := (Digest = Test.GetValue<string>('sealedSha256')) and
                    OpensToExpectedPlaintext(Key, Nonce, Sealed, AssociatedData, Plaintext);
      end
      else
      begin
        const Plaintext = TTestSupport.BytesOf(Test, 'plaintext');
        const Sealed    = TTestSupport.BytesOf(Test, SealedName);
        Verified := SealsToExpectedCiphertext(Key, Nonce, Plaintext, AssociatedData, Sealed) and
                    OpensToExpectedPlaintext(Key, Nonce, Sealed, AssociatedData, Plaintext);
      end;

      Tally.Add(Description, True, Verified);
    end;

    const Summary = Tally.Summary(CrossCheckFile);
    TTestSupport.Log(Summary);
    Assert.AreEqual(CrossCheckTotal, Tally.Total, Summary);
    Assert.AreEqual('', Tally.MismatchList);
  finally
    Cases.Free;
  end;
end;

end.
