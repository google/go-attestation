// Copyright 2019 Google Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not
// use this file except in compliance with the License. You may obtain a copy of
// the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
// License for the specific language governing permissions and limitations under
// the License.

package attest

import (
	"bytes"
	"crypto"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"math/rand"
	"strings"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

func decodeBase10(base10 string, t *testing.T) *big.Int {
	i, ok := new(big.Int).SetString(base10, 10)
	if !ok {
		t.Fatalf("failed decode of base10: %q", base10)
	}
	return i
}

func decodeBase64(in string, t *testing.T) []byte {
	out, err := base64.StdEncoding.DecodeString(in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func ekCertSigner(t *testing.T) *rsa.PrivateKey {
	return &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: decodeBase10("14314132931241006650998084889274020608918049032671858325988396851334124245188214251956198731333464217832226406088020736932173064754214329009979944037640912127943488972644697423190955557435910767690712778463524983667852819010259499695177313115447116110358524558307947613422897787329221478860907963827160223559690523660574329011927531289655711860504630573766609239332569210831325633840174683944553667352219670930408593321661375473885147973879086994006440025257225431977751512374815915392249179976902953721486040787792801849818254465486633791826766873076617116727073077821584676715609985777563958286637185868165868520557", t),
			E: 3,
		},
		D: decodeBase10("9542755287494004433998723259516013739278699355114572217325597900889416163458809501304132487555642811888150937392013824621448709836142886006653296025093941418628992648429798282127303704957273845127141852309016655778568546006839666463451542076964744073572349705538631742281931858219480985907271975884773482372966847639853897890615456605598071088189838676728836833012254065983259638538107719766738032720239892094196108713378822882383694456030043492571063441943847195939549773271694647657549658603365629458610273821292232646334717612674519997533901052790334279661754176490593041941863932308687197618671528035670452762731", t),
		Primes: []*big.Int{
			decodeBase10("130903255182996722426771613606077755295583329135067340152947172868415809027537376306193179624298874215608270802054347609836776473930072411958753044562214537013874103802006369634761074377213995983876788718033850153719421695468704276694983032644416930879093914927146648402139231293035971427838068945045019075433", t),
			decodeBase10("109348945610485453577574767652527472924289229538286649661240938988020367005475727988253438647560958573506159449538793540472829815903949343191091817779240101054552748665267574271163617694640513549693841337820602726596756351006149518830932261246698766355347898158548465400674856021497190430791824869615170301029", t),
		},
	}
}

func TestActivation(t *testing.T) {
	priv := ekCertSigner(t)
	rand := rand.New(rand.NewSource(123456))

	// These parameters represent an AK generated on a real-world, infineon TPM.
	params := ActivationParameters{
		AK: AttestationParameters{
			Public:            decodeBase64("AAEACwAFBHIAIJ3/y/NsODrmmfuYaNxty4nXFTiEvigDkiwSQVi/rSKuABAAFAAECAAAAAAAAQC/08gj/04z4xGMIVTmr02lzhI5epufXgU831xEpf2qpXfvtNGUfqTcgWF2EUux2HDPqgcj59dtXRobQdlr4uCGNzfZIGAej4JusLa4MjpG6W2DtJPot6F1Mry63talzJ36U47niy9Iesd34CO2p9Xk3+86ZmBnQ6PQ2roUNK3l7bKz6cFLM9drOLwCqU0AUl6pHvzYPPz+xXsPl3iaA2cM97oneUiJNmJM7wtR9OcaKyIA4wVlX5TndB9NwWq5Iuj8q2Sp40Dg0noXXGSPliAtVD8flkXtAcuI9UHkQbzu9cGPRdSJPMn743GONg3bYalFtcgh2VpACXkPbXB32J7B", t),
			CreateData:        decodeBase64("AAAAAAAg47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFUBAAsAIgALWI9hwDRB3zYSkannqM5z0J1coQNA1Jz/oCRxJQwTaNwAIgALmyFYBhHeIU3FUKIAPgXFD3NXyasP3siQviDEyH7avu4AAA==", t),
			CreateAttestation: decodeBase64("/1RDR4AaACIAC41+jhmEOue1MZhJjIk79ENar6i15rBvamXLpQnGTBCOAAAAAAAAD3GRNfU4syzJ1jQGATDCDteFC5C4ACIAC3ToMYGy9GXxcf8A0HvOuLOHbU7HPEppM47C7CMcU8TtACBDmJFUFO1f5+BYevaYdd3VtfMCsxIuHhoTZJczzLP2BA==", t),
			CreateSignature:   decodeBase64("ABQABAEALVzJSnKRJU39gHjETaI89/sM1L6HwBPGNekw6NojSW8bwD5/W1cLRDakCsYKUQu68mmbjs8xaIVBRvVM2YWP10tbTWNB0iJc9b8rERhkk3QIIFm/XsiVZsb0mysTxfeh8zygaAKQ/50sYyzp+raD0Ho0mYIRKJOEdQ6chsBflM3eB8mCXGTugUfrET80q3iu0gncaKWbfxQaQUb9ZTPSJrTN64HQ9tlOfnGT+8++WA3hV0NqKMnoAqiI9GZnI5MPXs6XxEncu/GJLJpAYZakBiS74Jvlr34Pur32B4xjm1M25AUGHEIgb6r49S0sV+hzaKu45858lQRMXj01GcyBhw==", t),
		},
		EK: &rsa.PublicKey{
			E: priv.E,
			N: priv.N,
		},
		Rand: rand,
	}

	secret, _, err := params.Generate()
	if err != nil {
		t.Fatalf("Generate() returned err: %v", err)
	}
	if got, want := secret, decodeBase64("0vhS7HtORX9uf/iyQ8Sf9WkpJuoJ1olCfTjSZuyNNxY=", t); !bytes.Equal(got, want) {
		t.Fatalf("secret = %v, want %v", got, want)
	}
}

// TestECCActivationRejectsInsecureCurve verifies that CheckAKParameters
// rejects an ECC AK whose CurveID is not in the secureCurves allow-list,
// preventing forged AKs from short-circuiting signature verification via
// an unsupported curve.
func TestECCActivationRejectsInsecureCurve(t *testing.T) {
	priv := ekCertSigner(t)
	rnd := rand.New(rand.NewSource(123456))

	// Start from the known-good ECC P256 fixture, then re-encode the AK
	// public area with an insecure CurveID (NIST P-224 is not in
	// secureCurves), keeping every other field intact.
	pub, err := tpm2.DecodePublic(decodeBase64("ACMACwAFBHIAIJ3/y/NsODrmmfuYaNxty4nXFTiEvigDkiwSQVi/rSKuABAAGAAEAAMAEAAgydcfFWW6O7PjW9vnOE4IDx3545TxylD1iVHP8MIFI78AIJuD/QM9EbqM+3SEl7PgiXlWV1NhmvnmE2AHiEfI/hUn", t))
	if err != nil {
		t.Fatalf("DecodePublic() returned err: %v", err)
	}
	pub.ECCParameters.CurveID = tpm2.CurveNISTP224
	insecurePublic, err := pub.Encode()
	if err != nil {
		t.Fatalf("Encode() returned err: %v", err)
	}

	params := ActivationParameters{
		AK: AttestationParameters{
			Public:            insecurePublic,
			CreateData:        decodeBase64("AAAAAAAg47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFUBAAsAIgALLEyPGewwEIKqPNw9Lx7QXsfp0MsOZFt4EzHFT4tSXekAIgALf7O+OxqTNzTuIhi1YGQoulPZoyxsNKHpBgT4dHqT3+UAAA==", t),
			CreateAttestation: decodeBase64("/1RDR4AaACIAC8Uqr5OAkfcyLJ2gLU2oSvIoPi8XdoLHGdpS5h/JJz8aAAAAAAAEXezQqarG49k44bBnAUna81DZr1xhACIAC3AoqIzDrusUtdH3uAwqbqUrybtu35H1XPQDyLBHVGF+ACCKEKpwL1LFbw/IG+vtJ6CtXHIYBhVWyrkAqYLkHleYMw==", t),
			CreateSignature:   decodeBase64("ABgABAAgbTEBcZvjb9uEEYZCiSqPh/XO0BZQS+egnJ8WKtpSbmkAIDNgvF9iyiOCvd5480hOCzjRj7GP3YZ3XqjEVvN3Q3Ca", t),
		},
		EK: &rsa.PublicKey{
			E: priv.E,
			N: priv.N,
		},
		Rand: rnd,
	}

	if _, _, err := params.Generate(); err == nil {
		t.Fatalf("Generate() succeeded for AK with insecure CurveID; want error")
	} else if !strings.Contains(err.Error(), "insecure curve") {
		t.Errorf("Generate() returned err = %v; want error containing %q", err, "insecure curve")
	}
}

func TestECCActivation(t *testing.T) {
	priv := ekCertSigner(t)
	rand := rand.New(rand.NewSource(123456))

	// These parameters represent an ECC P256 AK generated on a real-world,
	// Google vTPM.
	params := ActivationParameters{
		AK: AttestationParameters{
			Public:            decodeBase64("ACMACwAFBHIAIJ3/y/NsODrmmfuYaNxty4nXFTiEvigDkiwSQVi/rSKuABAAGAAEAAMAEAAgydcfFWW6O7PjW9vnOE4IDx3545TxylD1iVHP8MIFI78AIJuD/QM9EbqM+3SEl7PgiXlWV1NhmvnmE2AHiEfI/hUn", t),
			CreateData:        decodeBase64("AAAAAAAg47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFUBAAsAIgALLEyPGewwEIKqPNw9Lx7QXsfp0MsOZFt4EzHFT4tSXekAIgALf7O+OxqTNzTuIhi1YGQoulPZoyxsNKHpBgT4dHqT3+UAAA==", t),
			CreateAttestation: decodeBase64("/1RDR4AaACIAC8Uqr5OAkfcyLJ2gLU2oSvIoPi8XdoLHGdpS5h/JJz8aAAAAAAAEXezQqarG49k44bBnAUna81DZr1xhACIAC3AoqIzDrusUtdH3uAwqbqUrybtu35H1XPQDyLBHVGF+ACCKEKpwL1LFbw/IG+vtJ6CtXHIYBhVWyrkAqYLkHleYMw==", t),
			CreateSignature:   decodeBase64("ABgABAAgbTEBcZvjb9uEEYZCiSqPh/XO0BZQS+egnJ8WKtpSbmkAIDNgvF9iyiOCvd5480hOCzjRj7GP3YZ3XqjEVvN3Q3Ca", t),
		},
		EK: &rsa.PublicKey{
			E: priv.E,
			N: priv.N,
		},
		Rand: rand,
	}

	secret, _, err := params.Generate()
	if err != nil {
		t.Fatalf("Generate() returned err: %v", err)
	}
	if got, want := secret, decodeBase64("0vhS7HtORX9uf/iyQ8Sf9WkpJuoJ1olCfTjSZuyNNxY=", t); !bytes.Equal(got, want) {
		t.Fatalf("secret = %v, want %v", got, want)
	}
}

// TestActivationRejectsSignatureAlgorithmMismatch verifies that activation
// rejects mismatched signature algorithms. tpm2.DecodeSignature populates
// sig.RSA xor sig.ECC based on an attacker-controlled algorithm byte in the
// TPMT_SIGNATURE blob. Pre-fix, verifyRSASignature/verifyECDSASignature
// dereferenced the wrong (nil) field, panicking the verifier and enabling
// unauthenticated remote DoS. Post-fix, the verifier returns an error for
// the mismatched algorithm.
func TestActivationRejectsSignatureAlgorithmMismatch(t *testing.T) {
	priv := ekCertSigner(t)

	rsaAK := AttestationParameters{
		Public:            decodeBase64("AAEACwAFBHIAIJ3/y/NsODrmmfuYaNxty4nXFTiEvigDkiwSQVi/rSKuABAAFAAECAAAAAAAAQC/08gj/04z4xGMIVTmr02lzhI5epufXgU831xEpf2qpXfvtNGUfqTcgWF2EUux2HDPqgcj59dtXRobQdlr4uCGNzfZIGAej4JusLa4MjpG6W2DtJPot6F1Mry63talzJ36U47niy9Iesd34CO2p9Xk3+86ZmBnQ6PQ2roUNK3l7bKz6cFLM9drOLwCqU0AUl6pHvzYPPz+xXsPl3iaA2cM97oneUiJNmJM7wtR9OcaKyIA4wVlX5TndB9NwWq5Iuj8q2Sp40Dg0noXXGSPliAtVD8flkXtAcuI9UHkQbzu9cGPRdSJPMn743GONg3bYalFtcgh2VpACXkPbXB32J7B", t),
		CreateData:        decodeBase64("AAAAAAAg47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFUBAAsAIgALWI9hwDRB3zYSkannqM5z0J1coQNA1Jz/oCRxJQwTaNwAIgALmyFYBhHeIU3FUKIAPgXFD3NXyasP3siQviDEyH7avu4AAA==", t),
		CreateAttestation: decodeBase64("/1RDR4AaACIAC41+jhmEOue1MZhJjIk79ENar6i15rBvamXLpQnGTBCOAAAAAAAAD3GRNfU4syzJ1jQGATDCDteFC5C4ACIAC3ToMYGy9GXxcf8A0HvOuLOHbU7HPEppM47C7CMcU8TtACBDmJFUFO1f5+BYevaYdd3VtfMCsxIuHhoTZJczzLP2BA==", t),
		// Original (RSA) signature is replaced below.
	}
	eccAK := AttestationParameters{
		Public:            decodeBase64("ACMACwAFBHIAIJ3/y/NsODrmmfuYaNxty4nXFTiEvigDkiwSQVi/rSKuABAAGAAEAAMAEAAgydcfFWW6O7PjW9vnOE4IDx3545TxylD1iVHP8MIFI78AIJuD/QM9EbqM+3SEl7PgiXlWV1NhmvnmE2AHiEfI/hUn", t),
		CreateData:        decodeBase64("AAAAAAAg47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFUBAAsAIgALLEyPGewwEIKqPNw9Lx7QXsfp0MsOZFt4EzHFT4tSXekAIgALf7O+OxqTNzTuIhi1YGQoulPZoyxsNKHpBgT4dHqT3+UAAA==", t),
		CreateAttestation: decodeBase64("/1RDR4AaACIAC8Uqr5OAkfcyLJ2gLU2oSvIoPi8XdoLHGdpS5h/JJz8aAAAAAAAEXezQqarG49k44bBnAUna81DZr1xhACIAC3AoqIzDrusUtdH3uAwqbqUrybtu35H1XPQDyLBHVGF+ACCKEKpwL1LFbw/IG+vtJ6CtXHIYBhVWyrkAqYLkHleYMw==", t),
		// Original (ECC) signature is replaced below.
	}
	rsaSig := decodeBase64("ABQABAEALVzJSnKRJU39gHjETaI89/sM1L6HwBPGNekw6NojSW8bwD5/W1cLRDakCsYKUQu68mmbjs8xaIVBRvVM2YWP10tbTWNB0iJc9b8rERhkk3QIIFm/XsiVZsb0mysTxfeh8zygaAKQ/50sYyzp+raD0Ho0mYIRKJOEdQ6chsBflM3eB8mCXGTugUfrET80q3iu0gncaKWbfxQaQUb9ZTPSJrTN64HQ9tlOfnGT+8++WA3hV0NqKMnoAqiI9GZnI5MPXs6XxEncu/GJLJpAYZakBiS74Jvlr34Pur32B4xjm1M25AUGHEIgb6r49S0sV+hzaKu45858lQRMXj01GcyBhw==", t)
	eccSig := decodeBase64("ABgABAAgbTEBcZvjb9uEEYZCiSqPh/XO0BZQS+egnJ8WKtpSbmkAIDNgvF9iyiOCvd5480hOCzjRj7GP3YZ3XqjEVvN3Q3Ca", t)

	rsaAK.CreateSignature = eccSig
	eccAK.CreateSignature = rsaSig

	cases := []struct {
		name string
		ak   AttestationParameters
	}{
		{"rsa_public_with_ecc_signature", rsaAK},
		{"ecc_public_with_rsa_signature", eccAK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params := ActivationParameters{
				AK:   tc.ak,
				EK:   &rsa.PublicKey{E: priv.E, N: priv.N},
				Rand: rand.New(rand.NewSource(123456)),
			}
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("verifier panicked on mismatched signature algorithm: %v", r)
				}
			}()
			if _, _, err := params.Generate(); err == nil {
				t.Errorf("Generate() returned nil error; want error rejecting mismatched signature algorithm")
			}
		})
	}
}

func TestCheckAKParametersRejectsECCPublicKeyParseFailures(t *testing.T) {
	t.Parallel()

	pub := testECCAKPublic(t, tpm2.CurveBNP256)
	params := testActivationParameters(t, pub, testGarbageSignatureBytes())

	if err := params.CheckAKParameters(); err == nil {
		t.Fatal("CheckAKParameters() unexpectedly accepted an ECC AK when pub.Key() failed")
	}
}

func TestCheckAKParametersRejectsInvalidECDSASignature(t *testing.T) {
	t.Parallel()

	pub := testECCAKPublic(t, tpm2.CurveNISTP256)
	params := testActivationParameters(t, pub, testInvalidECDSASignature(t))

	if err := params.CheckAKParameters(); err == nil {
		t.Fatal("CheckAKParameters() unexpectedly accepted an invalid ECDSA signature")
	}
}

// TestCheckAKParametersRSAPublicArea uses correctly signed parameters, so that
// the contents of the public area are the only reason for a rejection.
func TestCheckAKParametersRSAPublicArea(t *testing.T) {
	t.Parallel()

	for _, tc := range rsaPublicAreaTests {
		t.Run(tc.name, func(t *testing.T) {
			priv, err := rsa.GenerateKey(cryptorand.Reader, tc.modulusBits)
			if err != nil {
				t.Fatalf("GenerateKey(): %v", err)
			}
			pub := testRSAPublic(priv, tc.nameAlg, tpm2.FlagSignerDefault)
			params := testActivationParameters(t, pub, nil)
			params.AK.CreateSignature = testRSASignature(t, priv, params.AK.CreateAttestation)

			checkErrorContains(t, params.CheckAKParameters(), tc.wantErr)
		})
	}
}

// rsaPublicAreaTests are public areas which declare a 2048 bit RSA key. They
// apply to both AKs and certified keys.
var rsaPublicAreaTests = []struct {
	name        string
	modulusBits int
	nameAlg     tpm2.Algorithm
	wantErr     string
}{
	{
		name:        "OK",
		modulusBits: 2048,
		nameAlg:     tpm2.AlgSHA256,
	},
	{
		name:        "modulus shorter than KeyBits",
		modulusBits: 1024,
		nameAlg:     tpm2.AlgSHA256,
		wantErr:     "RSA modulus is 1024 bits",
	},
	{
		name:        "SHA-1 name",
		modulusBits: 2048,
		nameAlg:     tpm2.AlgSHA1,
		wantErr:     "name algorithm 0x4",
	},
}

// checkErrorContains checks that err contains want, or is nil if want is empty.
func checkErrorContains(t *testing.T, err error, want string) {
	t.Helper()

	if want == "" {
		if err != nil {
			t.Fatalf("got error %v, want nil", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got error %v, want error containing %q", err, want)
	}
}

// testModulus returns a number of exactly the given size, for tests which do
// not use the key.
func testModulus(bits uint16) []byte {
	return new(big.Int).SetBit(big.NewInt(1), int(bits)-1, 1).Bytes()
}

// testRSAPublic returns a public area which declares a 2048 bit RSA key,
// whatever the size of priv.
func testRSAPublic(priv *rsa.PrivateKey, nameAlg tpm2.Algorithm, attrs tpm2.KeyProp) tpm2.Public {
	return tpm2.Public{
		Type:       tpm2.AlgRSA,
		NameAlg:    nameAlg,
		Attributes: attrs,
		RSAParameters: &tpm2.RSAParams{
			Sign: &tpm2.SigScheme{
				Alg:  tpm2.AlgRSASSA,
				Hash: tpm2.AlgSHA256,
			},
			KeyBits:     2048,
			ExponentRaw: uint32(priv.E),
			ModulusRaw:  priv.N.Bytes(),
		},
	}
}

func testRSASignature(t *testing.T, priv *rsa.PrivateKey, attestation []byte) []byte {
	t.Helper()

	digest := sha256.Sum256(attestation)
	sig, err := rsa.SignPKCS1v15(nil, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("SignPKCS1v15(): %v", err)
	}
	signature, err := (tpm2.Signature{
		Alg: tpm2.AlgRSASSA,
		RSA: &tpm2.SignatureRSA{
			HashAlg:   tpm2.AlgSHA256,
			Signature: sig,
		},
	}).Encode()
	if err != nil {
		t.Fatalf("Signature.Encode(): %v", err)
	}
	return signature
}

func testActivationParameters(t *testing.T, pub tpm2.Public, createSignature []byte) *ActivationParameters {
	t.Helper()

	publicBlob, err := pub.Encode()
	if err != nil {
		t.Fatalf("pub.Encode(): %v", err)
	}

	createData := testCreationData(t)
	createAttestation := testCreationAttestation(t, pub, createData)

	return &ActivationParameters{
		AK: AttestationParameters{
			Public:            publicBlob,
			CreateData:        createData,
			CreateAttestation: createAttestation,
			CreateSignature:   createSignature,
		},
	}
}

func testECCAKPublic(t *testing.T, curveID tpm2.EllipticCurve) tpm2.Public {
	t.Helper()

	xy := make([]byte, 32)
	xy[len(xy)-1] = 1

	return tpm2.Public{
		Type:       tpm2.AlgECC,
		NameAlg:    tpm2.AlgSHA256,
		Attributes: tpm2.FlagSignerDefault,
		ECCParameters: &tpm2.ECCParams{
			Sign: &tpm2.SigScheme{
				Alg:  tpm2.AlgECDSA,
				Hash: tpm2.AlgSHA256,
			},
			CurveID: curveID,
			Point: tpm2.ECPoint{
				XRaw: tpmutil.U16Bytes(xy),
				YRaw: tpmutil.U16Bytes(xy),
			},
		},
	}
}

func testCreationData(t *testing.T) []byte {
	t.Helper()

	createData := tpm2.CreationData{
		PCRSelection: tpm2.PCRSelection{
			Hash: tpm2.AlgSHA256,
			PCRs: nil,
		},
		PCRDigest:           nil,
		Locality:            0,
		ParentNameAlg:       tpm2.AlgSHA256,
		ParentName:          tpm2.Name{},
		ParentQualifiedName: tpm2.Name{},
		OutsideInfo:         nil,
	}
	encoded, err := createData.EncodeCreationData()
	if err != nil {
		t.Fatalf("EncodeCreationData(): %v", err)
	}
	return encoded
}

func testCreationAttestation(t *testing.T, pub tpm2.Public, createData []byte) []byte {
	t.Helper()

	name, err := pub.Name()
	if err != nil {
		t.Fatalf("pub.Name(): %v", err)
	}

	nameHash, err := pub.NameAlg.Hash()
	if err != nil {
		t.Fatalf("NameAlg.Hash(): %v", err)
	}
	h := nameHash.New()
	h.Write(createData)
	attestation, err := (tpm2.AttestationData{
		Magic:           0xff544347,
		Type:            tpm2.TagAttestCreation,
		QualifiedSigner: tpm2.Name{},
		ExtraData:       nil,
		ClockInfo:       tpm2.ClockInfo{},
		FirmwareVersion: 0,
		AttestedCreationInfo: &tpm2.CreationInfo{
			Name:         name,
			OpaqueDigest: h.Sum(nil),
		},
	}).Encode()
	if err != nil {
		t.Fatalf("AttestationData.Encode(): %v", err)
	}
	return attestation
}

func testGarbageSignatureBytes() []byte {
	return []byte{0, 0, 0, 0, 0, 0, 0, 0}
}

func testInvalidECDSASignature(t *testing.T) []byte {
	t.Helper()

	signature, err := (tpm2.Signature{
		Alg: tpm2.AlgECDSA,
		ECC: &tpm2.SignatureECC{
			HashAlg: tpm2.AlgSHA256,
			R:       big.NewInt(1),
			S:       big.NewInt(1),
		},
	}).Encode()
	if err != nil {
		t.Fatalf("Signature.Encode(): %v", err)
	}
	if len(signature) < 8 {
		t.Fatalf("unexpected signature size: %d", len(signature))
	}
	return signature
}

func TestCheckAKPublic(t *testing.T) {
	rsaAK := func(bits uint16, attrs tpm2.KeyProp) tpm2.Public {
		return tpm2.Public{
			Type:       tpm2.AlgRSA,
			NameAlg:    tpm2.AlgSHA256,
			Attributes: attrs,
			RSAParameters: &tpm2.RSAParams{
				Sign: &tpm2.SigScheme{
					Alg:  tpm2.AlgRSASSA,
					Hash: tpm2.AlgSHA256,
				},
				KeyBits:    bits,
				ModulusRaw: testModulus(bits),
			},
		}
	}
	withModulus := func(pub tpm2.Public, modulus []byte) tpm2.Public {
		pub.RSAParameters.ModulusRaw = modulus
		return pub
	}
	withNameAlg := func(pub tpm2.Public, alg tpm2.Algorithm) tpm2.Public {
		pub.NameAlg = alg
		return pub
	}
	eccAK := func(curveID tpm2.EllipticCurve, attrs tpm2.KeyProp) tpm2.Public {
		pub := testECCAKPublic(t, curveID)
		pub.Attributes = attrs
		return pub
	}

	for _, tc := range []struct {
		name    string
		pub     tpm2.Public
		wantErr string
	}{
		{
			name: "RSA AK",
			pub:  rsaAK(2048, tpm2.FlagSignerDefault),
		},
		{
			name: "ECC AK",
			pub:  eccAK(tpm2.CurveNISTP256, tpm2.FlagSignerDefault),
		},
		{
			name:    "RSA key too small",
			pub:     rsaAK(1024, tpm2.FlagSignerDefault),
			wantErr: "attestation key too small",
		},
		{
			name:    "RSA modulus shorter than KeyBits",
			pub:     withModulus(rsaAK(2048, tpm2.FlagSignerDefault), testModulus(1024)),
			wantErr: "RSA modulus is 1024 bits but the public area declares 2048 bits",
		},
		{
			name:    "RSA modulus longer than KeyBits",
			pub:     withModulus(rsaAK(2048, tpm2.FlagSignerDefault), testModulus(3072)),
			wantErr: "RSA modulus is 3072 bits but the public area declares 2048 bits",
		},
		{
			name:    "RSA modulus missing",
			pub:     withModulus(rsaAK(2048, tpm2.FlagSignerDefault), nil),
			wantErr: "RSA modulus is 0 bits but the public area declares 2048 bits",
		},
		{
			name: "RSA SHA-384 name",
			pub:  withNameAlg(rsaAK(2048, tpm2.FlagSignerDefault), tpm2.AlgSHA384),
		},
		{
			name:    "RSA SHA-1 name",
			pub:     withNameAlg(rsaAK(2048, tpm2.FlagSignerDefault), tpm2.AlgSHA1),
			wantErr: "name algorithm 0x4",
		},
		{
			name:    "ECC SHA-1 name",
			pub:     withNameAlg(eccAK(tpm2.CurveNISTP256, tpm2.FlagSignerDefault), tpm2.AlgSHA1),
			wantErr: "name algorithm 0x4",
		},
		{
			name:    "ECC insecure curve",
			pub:     eccAK(tpm2.CurveNISTP224, tpm2.FlagSignerDefault),
			wantErr: "insecure curve",
		},
		{
			name: "unsupported key type",
			pub: tpm2.Public{
				Type:       tpm2.AlgKeyedHash,
				NameAlg:    tpm2.AlgSHA256,
				Attributes: tpm2.FlagSignerDefault,
			},
			wantErr: "not supported",
		},
		{
			name:    "not FixedTPM",
			pub:     rsaAK(2048, tpm2.FlagSignerDefault&^tpm2.FlagFixedTPM),
			wantErr: "AK is exportable",
		},
		{
			name:    "not Restricted",
			pub:     rsaAK(2048, tpm2.FlagSignerDefault&^tpm2.FlagRestricted),
			wantErr: "not limited to attestation",
		},
		{
			name:    "not Sign",
			pub:     rsaAK(2048, tpm2.FlagSignerDefault&^tpm2.FlagSign),
			wantErr: "not limited to attestation",
		},
		{
			name:    "not FixedParent",
			pub:     rsaAK(2048, tpm2.FlagSignerDefault&^tpm2.FlagFixedParent),
			wantErr: "not limited to attestation",
		},
		{
			name:    "not SensitiveDataOrigin",
			pub:     rsaAK(2048, tpm2.FlagSignerDefault&^tpm2.FlagSensitiveDataOrigin),
			wantErr: "not limited to attestation",
		},
		{
			name:    "restricted decryption key",
			pub:     rsaAK(2048, tpm2.FlagStorageDefault),
			wantErr: "not limited to attestation",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkAKPublic(tc.pub)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("checkAKPublic() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("checkAKPublic() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestCheckAKPublicAreaRejectsMalformedInput(t *testing.T) {
	if err := checkAKPublicArea([]byte{0x00, 0x01}); err == nil {
		t.Fatal("checkAKPublicArea() unexpectedly accepted a truncated public area")
	}
}
