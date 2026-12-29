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

//go:build !localtest && cgo && !gofuzz && !windows
// +build !localtest,cgo,!gofuzz,!windows

// NOTE: simulator requires cgo, hence the build tag. The simulator does not
// build on Windows.

package attest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/google/go-attestation/tcg"
	"github.com/google/go-attestation/tpmsim"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

func setupSimulatedTPM(t *testing.T, opts ...tpmsim.Option) (*tpmsim.Simulator, *TPM) {
	t.Helper()
	sim := tpmsim.NewT(t, opts...)
	attestTPM, err := OpenTPM(&OpenConfig{CommandChannel: &fakeCmdChannel{sim.TPM()}})
	if err != nil {
		t.Fatalf("OpenTPM() failed: %v", err)
	}
	return sim, attestTPM
}

func TestSimEK(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	eks, err := tpm.EKs()
	if err != nil {
		t.Errorf("EKs() failed: %v", err)
	}
	if len(eks) == 0 || (eks[0].Public == nil) {
		t.Errorf("EKs() = %v, want at least 1 EK with populated fields", eks)
	}
}

func TestSimWrappedtpmEKCertificatesInternal(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t, tpmsim.WithoutEK())
	defer sim.Close()

	eks, err := tpm.EKCertificates()
	if err != nil {
		t.Errorf("EKCertfificates() failed: %v", err)
	}
	if len(eks) != 0 {
		t.Errorf("simlator returned an ekCertificate this should not happen")
	}
	// Since the tpmsimulator does not have ek certificates we will
	// test some of the internal logic here, in particular search
	// and injection of missing 2k rsa key.
	// Because of this, the test dependent on internal apis which
	// is not optimal.

	// Use a wrappedTPM with the simulator as the tpm
	wtpm := &wrappedTPM20{
		interf: TPMInterfaceCommandChannel,
		rwc:    &fakeCmdChannel{sim.TPM()},
	}
	eks, err = wtpm.ekCertificates()
	if err != nil {
		t.Errorf("wtpm  ekCertificates failed")
	}
	if len(eks) != 0 {
		t.Fatalf("should have returned with no EKs")
	}
	// Now we inject a single key and search for it
	_, handleFoundMap, err := wtpm.getKeyHandleKeyMap()
	if err != nil {
		t.Fatal(err)
	}
	if len(handleFoundMap) != 0 {
		t.Fatal("the simulator should be empty at this time")
	}
	injected2khandle, err := wtpm.create2048RSAEKInAvailableSlot(handleFoundMap)
	if err != nil {
		t.Fatal(err)
	}
	if injected2khandle != tcg.EKKeyRSA2048Handle {
		t.Errorf("injected cert at not default handle when empty")
	}
	_, handleFoundMap, err = wtpm.getKeyHandleKeyMap()
	if err != nil {
		t.Fatal(err)
	}
	_, ok := handleFoundMap[tcg.EKKeyRSA2048Handle]
	if !ok {
		t.Fatalf("injected key notfound")
	}
}

// TestSimEKsAndEKCertificates uses the tpmsim package to provision a simulated
// TPM with different EK configurations and verifies that the public attest APIs
// EKs() and EKCertificates() report the expected keys and certificates.
func TestSimEKsAndEKCertificates(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []tpmsim.Option
		// wantCertAlgs are the public-key algorithms expected from EKCertificates(),
		// one entry per returned EK certificate.
		wantCertAlgs []x509.PublicKeyAlgorithm
		// wantEKsHasCert indicates whether EKs()[0].Certificate should be populated.
		// EKs() only inspects the RSA cert NVRAM index, so an ECC-only TPM yields a
		// freshly-created RSA EK without a certificate.
		wantEKsHasCert bool
	}{
		{
			name:           "RSA_2048",
			opts:           []tpmsim.Option{tpmsim.WithEK(tpmsim.WithRSAKey(2048))},
			wantCertAlgs:   []x509.PublicKeyAlgorithm{x509.RSA},
			wantEKsHasCert: true,
		},
		{
			name:           "ECC_P256",
			opts:           []tpmsim.Option{tpmsim.WithEK(tpmsim.WithECKey(elliptic.P256()))},
			wantCertAlgs:   []x509.PublicKeyAlgorithm{x509.ECDSA},
			wantEKsHasCert: false,
		},
		{
			name:           "ECC_P384",
			opts:           []tpmsim.Option{tpmsim.WithEK(tpmsim.WithECKey(elliptic.P384()))},
			wantCertAlgs:   []x509.PublicKeyAlgorithm{x509.ECDSA},
			wantEKsHasCert: false,
		},
		{
			name:           "ECC_P521",
			opts:           []tpmsim.Option{tpmsim.WithEK(tpmsim.WithECKey(elliptic.P521()))},
			wantCertAlgs:   []x509.PublicKeyAlgorithm{x509.ECDSA},
			wantEKsHasCert: false,
		},
		{
			name: "RSA_and_ECC_P256",
			opts: []tpmsim.Option{
				tpmsim.WithEK(tpmsim.WithRSAKey(2048)),
				tpmsim.WithEK(tpmsim.WithECKey(elliptic.P256())),
			},
			wantCertAlgs:   []x509.PublicKeyAlgorithm{x509.RSA, x509.ECDSA},
			wantEKsHasCert: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := tpmsim.NewT(t, tc.opts...)
			defer sim.Close()

			tpm, err := OpenTPM(&OpenConfig{CommandChannel: &fakeCmdChannel{sim.TPM()}})
			if err != nil {
				t.Fatalf("OpenTPM() failed: %v", err)
			}

			// --- EKCertificates() ---
			certEKs, err := tpm.EKCertificates()
			if err != nil {
				t.Fatalf("EKCertificates() failed: %v", err)
			}
			var gotAlgs []x509.PublicKeyAlgorithm
			for _, ek := range certEKs {
				if ek.Certificate == nil {
					t.Errorf("EKCertificates() returned an EK with nil Certificate")
					continue
				}
				if ek.Public == nil {
					t.Errorf("EKCertificates() returned an EK with nil Public")
				}
				gotAlgs = append(gotAlgs, ek.Certificate.PublicKeyAlgorithm)
			}
			slices.Sort(gotAlgs)
			wantAlgs := slices.Clone(tc.wantCertAlgs)
			slices.Sort(wantAlgs)
			if !cmp.Equal(gotAlgs, wantAlgs) {
				t.Errorf("EKCertificates() public-key algorithms = %v, want %v", gotAlgs, wantAlgs)
			}

			// --- EKs() ---
			eks, err := tpm.EKs()
			if err != nil {
				t.Fatalf("EKs() failed: %v", err)
			}
			if len(eks) == 0 || eks[0].Public == nil {
				t.Fatalf("EKs() = %v, want at least 1 EK with a populated Public key", eks)
			}
			if tc.wantEKsHasCert && eks[0].Certificate == nil {
				t.Errorf("EKs()[0].Certificate = nil, want a populated certificate")
			}
		})
	}
}

func TestSimInfo(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	if _, err := tpm.Info(); err != nil {
		t.Errorf("tpm.Info() failed: %v", err)
	}
}

func TestSimAKCreateAndLoad(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()
	for _, test := range []struct {
		name string
		opts *AKConfig
	}{
		{
			name: "NoConfig",
			opts: nil,
		},
		{
			name: "EmptyConfig",
			opts: &AKConfig{},
		},
		{
			name: "RSA",
			opts: &AKConfig{Algorithm: RSA},
		},
		{
			name: "ECDSA",
			opts: &AKConfig{Algorithm: ECDSA},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ak, err := tpm.NewAK(test.opts)
			if err != nil {
				t.Fatalf("NewAK() failed: %v", err)
			}

			enc, err := ak.Marshal()
			if err != nil {
				ak.Close(tpm)
				t.Fatalf("ak.Marshal() failed: %v", err)
			}
			if err := ak.Close(tpm); err != nil {
				t.Fatalf("ak.Close() failed: %v", err)
			}

			loaded, err := tpm.LoadAK(enc)
			if err != nil {
				t.Fatalf("LoadAK() failed: %v", err)
			}
			defer loaded.Close(tpm)

			k1, k2 := ak.ak.(*wrappedKey20), loaded.ak.(*wrappedKey20)

			if !bytes.Equal(k1.public, k2.public) {
				t.Error("Original & loaded AK public blobs did not match.")
				t.Logf("Original = %v", k1.public)
				t.Logf("Loaded   = %v", k2.public)
			}
		})
	}
}

// keySizeImplemented reports whether the TPM implements keys of the given size.
func keySizeImplemented(t *testing.T, tpm io.ReadWriter, bits int) bool {
	t.Helper()
	const cmdTestParms tpmutil.Command = 0x0000018A
	parms := []any{tpm2.AlgRSA, tpm2.AlgNull, tpm2.AlgRSASSA, tpm2.AlgSHA256, uint16(bits), uint32(0)}
	curves := map[int]tpm2.EllipticCurve{256: tpm2.CurveNISTP256, 384: tpm2.CurveNISTP384, 521: tpm2.CurveNISTP521}
	if curve, ok := curves[bits]; ok {
		parms = []any{tpm2.AlgECC, tpm2.AlgNull, tpm2.AlgECDSA, tpm2.AlgSHA256, curve, tpm2.AlgNull}
	}
	_, rc, err := tpmutil.RunCommand(tpm, tpm2.TagNoSessions, cmdTestParms, parms...)
	if err != nil {
		t.Fatalf("TPM2_TestParms failed: %v", err)
	}
	return rc == tpmutil.RCSuccess
}

func TestSimAKSize(t *testing.T) {
	for _, test := range []struct {
		name     string
		opts     *AKConfig
		wantBits int
	}{
		{"Default", nil, 2048},
		{"ECDSA_default", &AKConfig{Algorithm: ECDSA}, 256},
		{"ECDSA_P384", &AKConfig{Algorithm: ECDSA, Size: 384}, 384},
		{"ECDSA_P521", &AKConfig{Algorithm: ECDSA, Size: 521}, 521},
		{"RSA_3072", &AKConfig{Algorithm: RSA, Size: 3072}, 3072},
		{"RSA_4096", &AKConfig{Algorithm: RSA, Size: 4096}, 4096},
	} {
		t.Run(test.name, func(t *testing.T) {
			sim, tpm := setupSimulatedTPM(t,
				tpmsim.WithEK(tpmsim.WithRSAKey(2048)),
				tpmsim.WithEK(tpmsim.WithEC256Key()))
			defer sim.Close()
			if !keySizeImplemented(t, sim.TPM(), test.wantBits) {
				t.Skipf("simulator does not implement %d-bit keys", test.wantBits)
			}

			ak, err := tpm.NewAK(test.opts)
			if err != nil {
				t.Fatalf("NewAK() failed: %v", err)
			}
			defer ak.Close(tpm)

			var gotBits int
			switch pub := ak.Public().(type) {
			case *rsa.PublicKey:
				gotBits = pub.N.BitLen()
			case *ecdsa.PublicKey:
				gotBits = pub.Curve.Params().BitSize
			}
			if gotBits != test.wantBits {
				t.Fatalf("NewAK() created a %d-bit %T, want %d bits", gotBits, ak.Public(), test.wantBits)
			}

			params := ak.AttestationParameters()
			if err := (&ActivationParameters{AK: params}).CheckAKParameters(); err != nil {
				t.Fatalf("CheckAKParameters() failed: %v", err)
			}
			eks, err := tpm.EKCertificates()
			if err != nil {
				t.Fatalf("EKCertificates() failed: %v", err)
			}
			if len(eks) != 2 {
				t.Fatalf("EKCertificates() returned %d EKs, want an RSA and an ECC EK", len(eks))
			}
			for _, ek := range eks {
				ap := ActivationParameters{AK: params, EK: ek.Public}
				secret, challenge, err := ap.Generate()
				if err != nil {
					t.Fatalf("Generate() for %T failed: %v", ek.Public, err)
				}
				got, err := ak.ActivateCredentialWithEK(tpm, *challenge, ek)
				if err != nil {
					t.Fatalf("ActivateCredentialWithEK() for %T failed: %v", ek.Public, err)
				}
				if !bytes.Equal(got, secret) {
					t.Errorf("ActivateCredentialWithEK() for %T = %x, want %x", ek.Public, got, secret)
				}
			}

			pub, err := ParseAKPublic(params.Public)
			if err != nil {
				t.Fatalf("ParseAKPublic() failed: %v", err)
			}
			if pub.Hash != crypto.SHA256 {
				t.Errorf("AK signing hash = %v, want SHA-256", pub.Hash)
			}
			nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			quote, err := ak.Quote(tpm, nonce, HashSHA256)
			if err != nil {
				t.Fatalf("ak.Quote() failed: %v", err)
			}
			pcrs, err := tpm.PCRs(HashSHA256)
			if err != nil {
				t.Fatalf("tpm.PCRs() failed: %v", err)
			}
			if err := pub.Verify(*quote, pcrs, nonce); err != nil {
				t.Errorf("quote verification failed: %v", err)
			}

			key, err := tpm.NewKey(ak, nil)
			if err != nil {
				t.Fatalf("NewKey() failed: %v", err)
			}
			defer key.Close()
		})
	}
}

func TestSimAKSizeUnsupported(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	configs := []*AKConfig{
		{Size: 1024},
		{Algorithm: ECDSA, Size: 224},
	}
	for _, size := range []int{3072, 4096} {
		if !keySizeImplemented(t, sim.TPM(), size) {
			configs = append(configs, &AKConfig{Size: size})
		}
	}
	for _, opts := range configs {
		if ak, err := tpm.NewAK(opts); err == nil {
			ak.Close(tpm)
			t.Errorf("NewAK(%+v) succeeded, want error", *opts)
		}
	}
}

func TestSimActivateCredential(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []tpmsim.Option
		// withoutEK indicates whether to also test the ActivateCredential() API.
		// If false, the test will only test the ActivateCredentialWithEK() API.
		// ActivateCredential() only supports RSA EKs.
		withoutEK bool
	}{
		{
			name:      "RSA_2048",
			opts:      []tpmsim.Option{tpmsim.WithEK(tpmsim.WithRSAKey(2048))},
			withoutEK: true,
		},
		{
			name: "ECC_P256",
			opts: []tpmsim.Option{tpmsim.WithEK(tpmsim.WithECKey(elliptic.P256()))},
		},
		{
			name: "ECC_P384",
			opts: []tpmsim.Option{tpmsim.WithEK(tpmsim.WithECKey(elliptic.P384()))},
		},
		{
			name: "ECC_P521",
			opts: []tpmsim.Option{tpmsim.WithEK(tpmsim.WithECKey(elliptic.P521()))},
		},
		{
			name: "RSA_and_ECC_P256",
			opts: []tpmsim.Option{
				tpmsim.WithEK(tpmsim.WithRSAKey(2048)),
				tpmsim.WithEK(tpmsim.WithECKey(elliptic.P256())),
			},
			withoutEK: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("WithEK", func(t *testing.T) {
				testActivateCredential(t, true, tc.opts...)
			})
			if tc.withoutEK {
				t.Run("WithoutEK", func(t *testing.T) {
					testActivateCredential(t, false, tc.opts...)
				})
			}
		})
	}
}

func testActivateCredential(t *testing.T, useEK bool, opts ...tpmsim.Option) {
	sim, tpm := setupSimulatedTPM(t, opts...)
	defer sim.Close()

	EKs, err := tpm.EKs()
	if err != nil {
		t.Fatalf("EKs() failed: %v", err)
	}
	if len(EKs) == 0 {
		t.Fatalf("No suitable EK found")
	}
	ek := EKs[0]

	ak, err := tpm.NewAK(nil)
	if err != nil {
		t.Fatalf("NewAK() failed: %v", err)
	}
	defer ak.Close(tpm)

	ap := ActivationParameters{
		AK: ak.AttestationParameters(),
		EK: ek.Public,
	}
	secret, challenge, err := ap.Generate()
	if err != nil {
		t.Fatalf("Generate() failed: %v", err)
	}

	var decryptedSecret []byte
	if useEK {
		decryptedSecret, err = ak.ActivateCredentialWithEK(tpm, *challenge, ek)
	} else {
		decryptedSecret, err = ak.ActivateCredential(tpm, *challenge)
	}
	if err != nil {
		t.Errorf("ak.ActivateCredential() failed: %v", err)
	}
	if !bytes.Equal(secret, decryptedSecret) {
		t.Error("secret does not match decrypted secret")
		t.Logf("Secret = %v", secret)
		t.Logf("Decrypted secret = %v", decryptedSecret)
	}
}

func TestParseAKPublic(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	ak, err := tpm.NewAK(nil)
	if err != nil {
		t.Fatalf("NewAK() failed: %v", err)
	}
	defer ak.Close(tpm)
	params := ak.AttestationParameters()
	if _, err := ParseAKPublic(params.Public); err != nil {
		t.Errorf("parsing AK public blob: %v", err)
	}
}

func TestSimQuoteAndVerifyAll(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()
	for _, test := range []struct {
		name string
		opts *AKConfig
	}{
		{
			name: "RSA",
			opts: &AKConfig{Algorithm: RSA},
		},
		{
			name: "ECDSA",
			opts: &AKConfig{Algorithm: ECDSA},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ak, err := tpm.NewAK(test.opts)
			if err != nil {
				t.Fatalf("NewAK() failed: %v", err)
			}
			defer ak.Close(tpm)

			nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			algos := []HashAlg{HashSHA1, HashSHA256, HashSHA384, HashSHA512}
			var quotes []Quote
			for _, algo := range algos {
				quote, err := ak.Quote(tpm, nonce, algo)
				if err != nil {
					t.Fatalf("ak.Quote(%v) failed: %v", algo, err)
				}
				quotes = append(quotes, *quote)
			}

			// Providing both PCR banks to AKPublic.Verify() ensures we can handle
			// the case where extra PCRs of a different digest algorithm are provided.
			var pcrs []PCR
			for _, alg := range algos {
				p, err := tpm.PCRs(alg)
				if err != nil {
					t.Fatalf("tpm.PCRs(%v) failed: %v", alg, err)
				}
				pcrs = append(pcrs, p...)
			}

			pub, err := ParseAKPublic(ak.AttestationParameters().Public)
			if err != nil {
				t.Fatalf("ParseAKPublic() failed: %v", err)
			}

			// Ensure VerifyAll fails if a quote is missing and hence not all PCR
			// banks are covered.
			if err := pub.VerifyAll(quotes[:1], pcrs, nonce); err == nil {
				t.Error("VerifyAll().err returned nil, expected failure")
			}

			if err := pub.VerifyAll(quotes, pcrs, nonce); err != nil {
				t.Errorf("quote verification failed: %v", err)
			}
		})
	}
}

func TestSimVerifyRejectsDuplicatePCRs(t *testing.T) {
	// PCR 16 is the debug PCR, so it can be extended freely in the simulator.
	const testPCRIndex = 16

	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	ak, err := tpm.NewAK(nil)
	if err != nil {
		t.Fatalf("NewAK() failed: %v", err)
	}
	defer ak.Close(tpm)

	for _, s := range []string{"genuine-bootloader", "genuine-kernel"} {
		d := sha256.Sum256([]byte(s))
		if err := tpm2.PCRExtend(sim.TPM(), tpmutil.Handle(testPCRIndex), tpm2.AlgSHA256, d[:], ""); err != nil {
			t.Fatalf("PCRExtend() failed: %v", err)
		}
	}

	realPCRs, err := tpm.PCRs(HashSHA256)
	if err != nil {
		t.Fatalf("tpm.PCRs() failed: %v", err)
	}

	var realPCR PCR
	for _, p := range realPCRs {
		if p.Index == testPCRIndex {
			realPCR = p
		}
	}

	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	quote, err := ak.QuotePCRs(tpm, nonce, HashSHA256, []int{testPCRIndex})
	if err != nil {
		t.Fatalf("ak.QuotePCRs() failed: %v", err)
	}

	pub, err := ParseAKPublic(ak.AttestationParameters().Public)
	if err != nil {
		t.Fatalf("ParseAKPublic() failed: %v", err)
	}

	// Sanity check: the genuine PCR alone verifies against the quote, so any
	// failure below is due to the duplicate entries.
	if err := pub.VerifyAll([]Quote{*quote}, []PCR{realPCR}, nonce); err != nil {
		t.Fatalf("VerifyAll() with genuine PCR failed: %v", err)
	}

	// A forged single-event log for the test PCR, and the PCR value it replays to.
	forgedEvt := sha256.Sum256([]byte("forged-bootloader"))
	h := sha256.New()
	h.Write(make([]byte, sha256.Size))
	h.Write(forgedEvt[:])
	forgedPCR := PCR{Index: testPCRIndex, DigestAlg: crypto.SHA256, Digest: h.Sum(nil)}
	forgedLog := &EventLog{
		Algs: []HashAlg{HashSHA256},
		rawEvents: []rawEvent{{
			sequence: 1,
			index:    testPCRIndex,
			typ:      EventType(0x80000003), // EV_EFI_BOOT_SERVICES_APPLICATION
			data:     []byte("forged-bootloader"),
			digests:  []digest{{hash: crypto.SHA256, data: forgedEvt[:]}},
		}},
	}

	for _, test := range []struct {
		name string
		pcrs []PCR
	}{
		{"forged first", []PCR{forgedPCR, realPCR}},
		{"forged last", []PCR{realPCR, forgedPCR}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := pub.VerifyAll([]Quote{*quote}, test.pcrs, nonce); err == nil {
				t.Error("VerifyAll() returned nil, want error for duplicate PCR entries")
			}
			if err := pub.Verify(*quote, test.pcrs, nonce); err == nil {
				t.Error("Verify() returned nil, want error for duplicate PCR entries")
			}
			for _, p := range test.pcrs {
				if p.QuoteVerified() {
					t.Errorf("PCR %d (digest %x) marked quote-verified", p.Index, p.Digest)
				}
			}
			if _, err := forgedLog.Verify(test.pcrs); err == nil {
				t.Error("EventLog.Verify() returned nil, want error for duplicate PCR entries")
			}
		})
	}
}

func TestSimVerifyRejectsWrongSizePCRDigests(t *testing.T) {
	// PCRs 16 and 23 can be extended freely in the simulator.
	testPCRIndexes := []int{16, 23}

	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	ak, err := tpm.NewAK(nil)
	if err != nil {
		t.Fatalf("NewAK() failed: %v", err)
	}
	defer ak.Close(tpm)

	for _, index := range testPCRIndexes {
		d := sha256.Sum256([]byte{byte(index)})
		if err := tpm2.PCRExtend(sim.TPM(), tpmutil.Handle(index), tpm2.AlgSHA256, d[:], ""); err != nil {
			t.Fatalf("PCRExtend() failed: %v", err)
		}
	}

	allPCRs, err := tpm.PCRs(HashSHA256)
	if err != nil {
		t.Fatalf("tpm.PCRs() failed: %v", err)
	}

	var realPCRs []PCR
	for _, index := range testPCRIndexes {
		for _, p := range allPCRs {
			if p.Index == index {
				realPCRs = append(realPCRs, p)
			}
		}
	}

	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	quote, err := ak.QuotePCRs(tpm, nonce, HashSHA256, testPCRIndexes)
	if err != nil {
		t.Fatalf("ak.QuotePCRs() failed: %v", err)
	}

	pub, err := ParseAKPublic(ak.AttestationParameters().Public)
	if err != nil {
		t.Fatalf("ParseAKPublic() failed: %v", err)
	}

	// Sanity check: the genuine PCRs verify against the quote, so any failure
	// below is due to the digest sizes.
	if err := pub.VerifyAll([]Quote{*quote}, realPCRs, nonce); err != nil {
		t.Fatalf("VerifyAll() with genuine PCRs failed: %v", err)
	}

	// The quote covers the concatenation of the selected PCR values, so moving
	// the boundary between two of them leaves the quoted digest unchanged.
	first, second := realPCRs[0], realPCRs[1]
	pcrs := []PCR{
		{Index: first.Index, DigestAlg: crypto.SHA256, Digest: append(append([]byte{}, first.Digest...), second.Digest[0])},
		{Index: second.Index, DigestAlg: crypto.SHA256, Digest: second.Digest[1:]},
	}

	if err := pub.VerifyAll([]Quote{*quote}, pcrs, nonce); err == nil {
		t.Error("VerifyAll() returned nil, want error for wrong size PCR digests")
	}
	if err := pub.Verify(*quote, pcrs, nonce); err == nil {
		t.Error("Verify() returned nil, want error for wrong size PCR digests")
	}
	for _, p := range pcrs {
		if p.QuoteVerified() {
			t.Errorf("PCR %d (digest %x) marked quote-verified", p.Index, p.Digest)
		}
	}
}

func TestSimEventLogIgnoresUnquotedPCRs(t *testing.T) {
	// PCR 16 can be extended freely in the simulator.
	const testPCRIndex = 16

	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	ak, err := tpm.NewAK(nil)
	if err != nil {
		t.Fatalf("NewAK() failed: %v", err)
	}
	defer ak.Close(tpm)

	event := func(data string) rawEvent {
		s1, s256 := sha1.Sum([]byte(data)), sha256.Sum256([]byte(data))
		return rawEvent{
			sequence: 1,
			index:    testPCRIndex,
			typ:      EventType(0x80000003), // EV_EFI_BOOT_SERVICES_APPLICATION
			data:     []byte(data),
			digests:  []digest{{hash: crypto.SHA1, data: s1[:]}, {hash: crypto.SHA256, data: s256[:]}},
		}
	}
	genuineEvent, forgedEvent := event("genuine-bootloader"), event("forged-bootloader")
	for i, alg := range []tpm2.Algorithm{tpm2.AlgSHA1, tpm2.AlgSHA256} {
		if err := tpm2.PCRExtend(sim.TPM(), tpmutil.Handle(testPCRIndex), alg, genuineEvent.digests[i].data, ""); err != nil {
			t.Fatalf("PCRExtend() failed: %v", err)
		}
	}
	readPCR := func(alg HashAlg) PCR {
		t.Helper()
		pcrs, err := tpm.PCRs(alg)
		if err != nil {
			t.Fatalf("tpm.PCRs(%v) failed: %v", alg, err)
		}
		for _, p := range pcrs {
			if p.Index == testPCRIndex {
				return p
			}
		}
		t.Fatalf("PCR %d not found", testPCRIndex)
		return PCR{}
	}
	genuineSHA1, genuineSHA256 := readPCR(HashSHA1), readPCR(HashSHA256)
	// forged returns the value which the forged event replays to.
	forged := func(h crypto.Hash, d []byte) PCR {
		hsh := h.New()
		hsh.Write(make([]byte, h.Size()))
		hsh.Write(d)
		return PCR{Index: testPCRIndex, DigestAlg: h, Digest: hsh.Sum(nil)}
	}
	forgedSHA1 := forged(crypto.SHA1, forgedEvent.digests[0].data)
	forgedSHA256 := forged(crypto.SHA256, forgedEvent.digests[1].data)

	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	quote := func(alg HashAlg, indices ...int) Quote {
		t.Helper()
		q, err := ak.QuotePCRs(tpm, nonce, alg, indices)
		if err != nil {
			t.Fatalf("ak.QuotePCRs(%v, %v) failed: %v", alg, indices, err)
		}
		return *q
	}
	pub, err := ParseAKPublic(ak.AttestationParameters().Public)
	if err != nil {
		t.Fatalf("ParseAKPublic() failed: %v", err)
	}

	algs := []HashAlg{HashSHA1, HashSHA256}
	genuineLog := &EventLog{Algs: algs, rawEvents: []rawEvent{genuineEvent}}
	forgedLog := &EventLog{Algs: algs, rawEvents: []rawEvent{forgedEvent}}

	for _, test := range []struct {
		name    string
		quotes  []Quote
		pcrs    []PCR
		log     *EventLog
		wantErr bool
	}{
		{"both banks quoted", []Quote{quote(HashSHA1, testPCRIndex), quote(HashSHA256, testPCRIndex)}, []PCR{genuineSHA1, genuineSHA256}, genuineLog, false},
		{"one bank quoted", []Quote{quote(HashSHA256, testPCRIndex)}, []PCR{genuineSHA1, genuineSHA256}, genuineLog, false},
		{"no quote checked", nil, []PCR{genuineSHA1, genuineSHA256}, genuineLog, false},
		{"forged PCR in unquoted bank", []Quote{quote(HashSHA256, testPCRIndex)}, []PCR{genuineSHA256, forgedSHA1}, forgedLog, true},
		{"forged PCRs with quote over no PCRs", []Quote{quote(HashSHA1)}, []PCR{forgedSHA256}, forgedLog, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			for i, q := range test.quotes {
				if err := pub.Verify(q, test.pcrs, nonce); err != nil {
					t.Fatalf("Verify() of quote %d failed: %v", i, err)
				}
			}
			if _, err := test.log.Verify(test.pcrs); (err != nil) != test.wantErr {
				t.Errorf("EventLog.Verify() = %v, want error: %v", err, test.wantErr)
			}
			if _, err := test.log.VerifyAll(test.pcrs); (err != nil) != test.wantErr {
				t.Errorf("EventLog.VerifyAll() = %v, want error: %v", err, test.wantErr)
			}
		})
	}
}

func TestSimAttestPlatform(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	ak, err := tpm.NewAK(nil)
	if err != nil {
		t.Fatalf("NewAK() failed: %v", err)
	}
	defer ak.Close(tpm)

	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	attestation, err := tpm.attestPlatform(ak, nonce, nil)
	if err != nil {
		t.Fatalf("AttestPlatform() failed: %v", err)
	}

	pub, err := ParseAKPublic(attestation.Public)
	if err != nil {
		t.Fatalf("ParseAKPublic() failed: %v", err)
	}
	if err := pub.VerifyAll(attestation.Quotes, attestation.PCRs, nonce); err != nil {
		t.Errorf("quote verification failed: %v", err)
	}
}

func testEventLogHelper(t *testing.T, tpm *TPM, wantAlgs []HashAlg) {
	ml, err := tpm.MeasurementLog()
	if err != nil {
		t.Fatalf("MeasurementLog() failed: %v", err)
	}
	if len(ml) == 0 {
		t.Fatalf("Event log is empty")
	}
	el, err := ParseEventLog(ml)
	if err != nil {
		t.Errorf("Failed to parse event log: %v", err)
	}
	if diff := cmp.Diff(wantAlgs, el.Algs); diff != "" {
		t.Errorf("Event log has unexpected algorithms (-want +got):\n%s", diff)
	}
}

func TestSimEventLog(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	wantAlgs := []HashAlg{HashSHA1, HashSHA256, HashSHA384, HashSHA512}
	testEventLogHelper(t, tpm, wantAlgs)
}

func fetchPCRBanksOrDie(t *testing.T, tpm io.ReadWriter) []tpm2.PCRSelection {
	vals, _, err := tpm2.GetCapability(tpm, tpm2.CapabilityPCRs, 1024, 0)
	if err != nil {
		t.Fatalf("failed to get TPM available PCR banks: %v", err)
	}

	var pcrs []tpm2.PCRSelection

	for i, v := range vals {
		pcrb, ok := v.(tpm2.PCRSelection)
		if !ok {
			t.Fatalf("failed to convert value %d to tpm2.PCRSelection: %v", i, v)
			continue
		}

		pcrs = append(pcrs, pcrb)
	}
	if len(pcrs) < 4 {
		t.Fatalf("Expecting at least 4 PCR banks, got %d: %+v", len(pcrs), pcrs)
	}
	return pcrs
}

func updatePCRBanksOrDie(t *testing.T, tpm *simulator.Simulator, pcrs []tpm2.PCRSelection) {
	// Allocate the new PCR banks on the TPM
	auth := tpm2.AuthCommand{Session: tpm2.HandlePasswordSession, Attributes: tpm2.AttrContinueSession}
	err := tpm2.PCRAllocate(tpm, tpm2.HandlePlatform, auth, pcrs)
	if err != nil {
		t.Fatalf("failed to allocate PCR bank: %v", err)
	}

	// Reset is needed after sending TPM2_PCR_Allocate.
	err = tpm.Reset()
	if err != nil {
		t.Fatalf("failed to reset TPM: %v", err)
	}
}

func TestSimEventLogPCRBanks(t *testing.T) {
	// Fetch all PCR banks from the TPM.
	// Close the TPM simulator after fetching the PCR banks, so that each test can start with a clean TPM.
	pcrs := func() []tpm2.PCRSelection {
		sim, _ := setupSimulatedTPM(t)
		defer sim.Close()
		// Fetch all PCR banks from the TPM.
		return fetchPCRBanksOrDie(t, sim.TPM())
	}()

	for _, pcr := range pcrs {
		t.Run(fmt.Sprintf("Disable %s", pcr.Hash.String()), func(t *testing.T) {
			sim, tpm := setupSimulatedTPM(t)
			defer sim.Close()

			// Generate a new list of PCR banks with the PCR bank pcr.Hash disabled.
			var newPCRs []tpm2.PCRSelection
			var wantAlgs []HashAlg
			for _, p := range pcrs {
				if p.Hash == pcr.Hash {
					disabled := tpm2.PCRSelection{Hash: p.Hash, PCRs: []int{}}
					newPCRs = append(newPCRs, disabled)
					continue
				}
				newPCRs = append(newPCRs, p)
				alg, err := FromTPMAlg(p.Hash)
				if err != nil {
					t.Fatalf("PCR bank %s has no corresponding HashAlg: %v", p.Hash.String(), err)
				}
				wantAlgs = append(wantAlgs, alg)
			}
			updatePCRBanksOrDie(t, sim.SimulatorTPM(), newPCRs)

			testEventLogHelper(t, tpm, wantAlgs)
		})
	}
}

func TestSimPCRs(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	for _, algo := range []HashAlg{HashSHA1, HashSHA256, HashSHA384, HashSHA512} {
		cryptoHash, err := algo.cryptoHash()
		if err != nil {
			t.Fatalf("Failed to get crypto.Hash for %v: %v", algo, err)
		}
		t.Run(cryptoHash.String(), func(t *testing.T) {
			PCRs, err := tpm.PCRs(algo)
			if err != nil {
				t.Fatalf("PCRs() failed: %v", err)
			}
			if len(PCRs) != 24 {
				t.Errorf("len(PCRs) = %d, want %d", len(PCRs), 24)
			}

			for i, pcr := range PCRs {
				if len(pcr.Digest) != pcr.DigestAlg.Size() {
					t.Errorf("PCR %d len(digest) = %d, expected match with digest algorithm size (%d)", pcr.Index, len(pcr.Digest), pcr.DigestAlg.Size())
				}
				if pcr.Index != i {
					t.Errorf("PCR index %d does not match map index %d", pcr.Index, i)
				}
				if pcr.DigestAlg != cryptoHash {
					t.Errorf("pcr.DigestAlg = %v, expected %v", pcr.DigestAlg, cryptoHash)
				}
			}
		})
	}
}

func TestSimPersistenceSRK(t *testing.T) {
	testPersistenceSRK(t, defaultParentConfig)
}

func TestSimPersistenceECCSRK(t *testing.T) {
	parentConfig := ParentKeyConfig{
		Algorithm: ECDSA,
		Handle:    0x81000002,
	}
	testPersistenceSRK(t, parentConfig)
}

func testPersistenceSRK(t *testing.T, parentConfig ParentKeyConfig) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	// Setting an Endorsement hierarchy password must not affect SRK creation,
	// which uses the Owner (Storage) hierarchy.
	auth := tpm2.AuthCommand{Session: tpm2.HandlePasswordSession, Attributes: tpm2.AttrContinueSession}
	if err := tpm2.HierarchyChangeAuth(sim.TPM(), tpm2.HandleEndorsement, auth, "endorsement-secret"); err != nil {
		t.Fatalf("tpm2.HierarchyChangeAuth(HandleEndorsement) failed: %v", err)
	}

	srkHnd, _, err := tpm.tpm.(*wrappedTPM20).getStorageRootKeyHandle(parentConfig)
	if err != nil {
		t.Fatalf("getStorageRootKeyHandle() failed: %v", err)
	}
	if srkHnd != parentConfig.Handle {
		t.Fatalf("bad SRK-equivalent handle: got 0x%x, wanted 0x%x", srkHnd, parentConfig.Handle)
	}

	// Verify the persisted SRK matches the primary key derived under tpm2.HandleOwner.
	var srkTemplate tpm2.Public
	switch parentConfig.Algorithm {
	case RSA:
		srkTemplate = tcg.DefaultRSASRKTemplate
	case ECDSA:
		srkTemplate = tcg.DefaultECCSRKTemplate
	default:
		t.Fatalf("unsupported algorithm: %v", parentConfig.Algorithm)
	}
	wantHnd, _, err := tpm2.CreatePrimary(sim.TPM(), tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", srkTemplate)
	if err != nil {
		t.Fatalf("tpm2.CreatePrimary(HandleOwner) failed: %v", err)
	}
	defer tpm2.FlushContext(sim.TPM(), wantHnd)

	gotPub, _, _, err := tpm2.ReadPublic(sim.TPM(), srkHnd)
	if err != nil {
		t.Fatalf("tpm2.ReadPublic(srkHnd) failed: %v", err)
	}
	wantPub, _, _, err := tpm2.ReadPublic(sim.TPM(), wantHnd)
	if err != nil {
		t.Fatalf("tpm2.ReadPublic(wantHnd) failed: %v", err)
	}
	gotKey, err := gotPub.Key()
	if err != nil {
		t.Fatalf("gotPub.Key() failed: %v", err)
	}
	wantKey, err := wantPub.Key()
	if err != nil {
		t.Fatalf("wantPub.Key() failed: %v", err)
	}
	if !cmp.Equal(gotKey, wantKey) {
		t.Errorf("SRK public key at 0x%x does not match primary key created under tpm2.HandleOwner", srkHnd)
	}

	srkHnd, p, err := tpm.tpm.(*wrappedTPM20).getStorageRootKeyHandle(parentConfig)
	if err != nil {
		t.Fatalf("second getStorageRootKeyHandle() failed: %v", err)
	}
	if srkHnd != parentConfig.Handle {
		t.Fatalf("bad SRK-equivalent handle: got 0x%x, wanted 0x%x", srkHnd, parentConfig.Handle)
	}
	if p {
		t.Fatalf("generated a new key the second time; that shouldn't happen")
	}
}

func TestSimPersistenceEK(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	eks, err := tpm.EKs()
	if err != nil {
		t.Errorf("EKs() failed: %v", err)
	}
	if len(eks) == 0 || (eks[0].Public == nil) {
		t.Errorf("EKs() = %v, want at least 1 EK with populated fields", eks)
	}

	ek := eks[0]
	ekHnd, _, err := tpm.tpm.(*wrappedTPM20).getEndorsementKeyHandle(&ek)
	if err != nil {
		t.Fatalf("getStorageRootKeyHandle() failed: %v", err)
	}
	if ekHnd != ek.handle {
		t.Fatalf("bad EK-equivalent handle: got 0x%x, wanted 0x%x", ekHnd, ek.handle)
	}

	ekHnd, p, err := tpm.tpm.(*wrappedTPM20).getEndorsementKeyHandle(&ek)
	if err != nil {
		t.Fatalf("second getEndorsementKeyHandle() failed: %v", err)
	}
	if ekHnd != ek.handle {
		t.Fatalf("bad EK-equivalent handle: got 0x%x, wanted 0x%x", ekHnd, ek.handle)
	}
	if p {
		t.Fatalf("generated a new key the second time; that shouldn't happen")
	}
}

// TestSimEKTemplateMatchesEKCertificate checks that the template used to
// recreate a missing EK yields the key in the EK certificate. tpmsim creates
// its EKs from the TCG default templates L-1 and L-2.
func TestSimEKTemplateMatchesEKCertificate(t *testing.T) {
	for _, tc := range []struct {
		name string
		opt  tpmsim.EKOption
	}{
		{"RSA_2048", tpmsim.WithRSAKey(2048)},
		{"ECC_P256", tpmsim.WithEC256Key()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := tpmsim.NewT(t, tpmsim.WithEK(tc.opt, tpmsim.WithoutPersistentKey()))
			defer sim.Close()

			cert, err := x509.ParseCertificate(sim.EKCert())
			if err != nil {
				t.Fatalf("parsing EK certificate: %v", err)
			}
			tmpl, err := ekTemplateForPublic(sim.TPM(), cert.PublicKey)
			if err != nil {
				t.Fatalf("ekTemplateForPublic() failed: %v", err)
			}
			hnd, pub, err := tpm2.CreatePrimary(sim.TPM(), tpm2.HandleEndorsement, tpm2.PCRSelection{}, "", "", tmpl)
			if err != nil {
				t.Fatalf("CreatePrimary() failed: %v", err)
			}
			defer tpm2.FlushContext(sim.TPM(), hnd)

			got, err := x509.MarshalPKIXPublicKey(pub)
			if err != nil {
				t.Fatalf("marshaling created EK: %v", err)
			}
			want, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
			if err != nil {
				t.Fatalf("marshaling certified EK: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("EK created from template does not match the EK certificate")
			}
		})
	}
}

// TestSimEKTemplateNonce checks that an EK nonce from NVRAM is placed in the
// template's unique field without changing the package-level default template.
func TestSimEKTemplateNonce(t *testing.T) {
	for _, tc := range []struct {
		name     string
		index    tpmutil.Handle
		template func(io.ReadWriter) tpm2.Public
		unique   func(tpm2.Public) []byte
		def      *tpm2.Public
	}{
		{
			name:     "RSA_2048",
			index:    tcg.EKNonceRSA2048Index,
			template: rsaEkTemplate,
			unique:   func(p tpm2.Public) []byte { return p.RSAParameters.ModulusRaw },
			def:      &tcg.DefaultRSA2048EKTemplate,
		},
		{
			name:     "ECC_P256",
			index:    tcg.EKNonceECCP256Index,
			template: eccEkTemplate,
			unique:   func(p tpm2.Public) []byte { return p.ECCParameters.Point.XRaw },
			def:      &tcg.DefaultECCP256EKTemplate,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := tpmsim.NewT(t, tpmsim.WithoutEK())
			defer sim.Close()

			nonce := bytes.Repeat([]byte{0xa5}, 16)
			attr := tpm2.AttrOwnerWrite | tpm2.AttrOwnerRead
			if err := tpm2.NVDefineSpace(sim.TPM(), tpm2.HandleOwner, tc.index, "", "", nil, attr, uint16(len(nonce))); err != nil {
				t.Fatalf("NVDefineSpace() failed: %v", err)
			}
			if err := tpm2.NVWrite(sim.TPM(), tpm2.HandleOwner, tc.index, "", nonce, 0); err != nil {
				t.Fatalf("NVWrite() failed: %v", err)
			}
			wantDefault := slices.Clone(tc.unique(*tc.def))

			got := tc.unique(tc.template(sim.TPM()))
			if !bytes.HasPrefix(got, nonce) {
				t.Errorf("template unique = %x, want it to start with nonce %x", got, nonce)
			}
			if len(got) != len(wantDefault) {
				t.Errorf("template unique has %d bytes, want %d", len(got), len(wantDefault))
			}
			if d := tc.unique(*tc.def); !bytes.Equal(d, wantDefault) {
				t.Errorf("default template unique changed to %x", d)
			}
		})
	}
}

func TestTPMHash(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	sizes := []int{
		tpm2BMaxBufferSize / 2,
		tpm2BMaxBufferSize - 1,
		tpm2BMaxBufferSize,
		tpm2BMaxBufferSize + 1,
		tpm2BMaxBufferSize * 1.5,
		tpm2BMaxBufferSize*2 - 1,
		tpm2BMaxBufferSize * 2,
		tpm2BMaxBufferSize*2 + 1,
	}

	for _, size := range sizes {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			msg := make([]byte, size)
			rand.Read(msg)

			digest, validation, err := tpmHash(tpm.tpm.(*wrappedTPM20).rwc, msg, crypto.SHA256)
			if err != nil {
				t.Fatalf("Hash() failed: %v", err)
			}

			trueDigest := sha256.Sum256(msg)
			if !bytes.Equal(digest, trueDigest[:]) {
				t.Errorf("Hash() = %v, want %v", digest, trueDigest[:])
			}

			if validation.Hierarchy == tpm2.HandleNull {
				t.Errorf("Hash() validation.Hierarchy = tpm2.HandleNull")
			}
		})
	}
}

func TestTPMHashMsgTooShort(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	// TPM will refuse to hash a message that is too short.
	sizes := []int{0, 1, 2}

	for _, size := range sizes {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			msg := make([]byte, size)
			_, _, err := tpmHash(tpm.tpm.(*wrappedTPM20).rwc, msg, crypto.SHA256)
			if err == nil {
				t.Errorf("Hash() succeeded, want error")
			}
		})
	}
}

func TestSignMsg(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	ak, err := tpm.NewAK(nil)
	if err != nil {
		t.Fatalf("NewAK() failed: %v", err)
	}

	msg := []byte("hello world")
	hashed := sha256.Sum256(msg)

	sig, err := ak.SignMsg(tpm, msg, crypto.SHA256)
	if err != nil {
		t.Fatalf("SignMsg() failed: %v", err)
	}

	if err := rsa.VerifyPKCS1v15(ak.Public().(*rsa.PublicKey), crypto.SHA256, hashed[:], sig); err != nil {
		t.Errorf("rsa.VerifyPKCS1v15() failed: %v", err)
	}
}

func TestSignMessage(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	msg := []byte("hello world")
	hashed := sha256.Sum256(msg)

	for _, tc := range []struct {
		name string
		cfg  *AKConfig
	}{
		{
			name: "RSA",
			cfg:  nil,
		},
		{
			name: "ECDSA",
			cfg:  &AKConfig{Algorithm: ECDSA},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ak, err := tpm.NewAK(tc.cfg)
			if err != nil {
				t.Fatalf("NewAK() failed: %v", err)
			}
			defer ak.Close(tpm)

			if _, err := ak.Sign(rand.Reader, hashed[:], crypto.SHA256); err == nil {
				t.Errorf("Sign() = nil, want error")
			}
			if _, err := ak.SignMessage(rand.Reader, msg, nil); err == nil {
				t.Errorf("SignMessage(nil opts) = nil, want error")
			}

			sig, err := ak.SignMessage(rand.Reader, msg, crypto.SHA256)
			if err != nil {
				t.Fatalf("SignMessage() failed: %v", err)
			}

			switch pub := ak.Public().(type) {
			case *rsa.PublicKey:
				if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, hashed[:], sig); err != nil {
					t.Errorf("rsa.VerifyPKCS1v15() failed: %v", err)
				}
			case *ecdsa.PublicKey:
				if !ecdsa.VerifyASN1(pub, hashed[:], sig) {
					t.Errorf("ecdsa.VerifyASN1() = false, want true")
				}
			default:
				t.Fatalf("unexpected public key type %T", pub)
			}

			blob, err := ak.Marshal()
			if err != nil {
				t.Fatalf("Marshal() failed: %v", err)
			}
			loadedAK, err := tpm.LoadAK(blob)
			if err != nil {
				t.Fatalf("LoadAK() failed: %v", err)
			}
			defer loadedAK.Close(tpm)

			loadedSig, err := loadedAK.SignMessage(rand.Reader, msg, crypto.SHA256)
			if err != nil {
				t.Fatalf("loadedAK.SignMessage() failed: %v", err)
			}
			switch pub := loadedAK.Public().(type) {
			case *rsa.PublicKey:
				if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, hashed[:], loadedSig); err != nil {
					t.Errorf("rsa.VerifyPKCS1v15() on loaded AK failed: %v", err)
				}
			case *ecdsa.PublicKey:
				if !ecdsa.VerifyASN1(pub, hashed[:], loadedSig) {
					t.Errorf("ecdsa.VerifyASN1() on loaded AK = false, want true")
				}
			default:
				t.Fatalf("unexpected loaded public key type %T", pub)
			}
		})
	}
}

func TestSimCertifyWithDecryptionEk(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []tpmsim.Option
	}{
		{
			name: "RSA",
			opts: []tpmsim.Option{tpmsim.WithEK(tpmsim.WithRSAKey(2048))},
		},
		{
			name: "ECC_P256",
			opts: []tpmsim.Option{tpmsim.WithEK(tpmsim.WithECKey(elliptic.P256()))},
		},
		{
			name: "ECC_P384",
			opts: []tpmsim.Option{tpmsim.WithEK(tpmsim.WithECKey(elliptic.P384()))},
		},
		{
			name: "ECC_P521",
			opts: []tpmsim.Option{tpmsim.WithEK(tpmsim.WithECKey(elliptic.P521()))},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := tpmsim.NewT(t, tc.opts...)
			defer sim.Close()

			tpm, err := OpenTPM(&OpenConfig{CommandChannel: &fakeCmdChannel{sim.TPM()}})
			if err != nil {
				t.Fatalf("OpenTPM() failed: %v", err)
			}

			EKs, err := tpm.EKCertificates()
			if err != nil {
				t.Fatalf("EKCertificates() failed: %v", err)
			}
			if len(EKs) == 0 {
				t.Fatalf("No EK certificates found")
			}
			ek := &EKs[0]

			ak, err := tpm.NewAK(nil)
			if err != nil {
				t.Fatalf("NewAK() failed: %v", err)
			}
			defer ak.Close(tpm)

			challenge, hmacKey, err := GenerateEkChallenge(ek.Public)
			if err != nil {
				t.Fatalf("GenerateEkChallenge() failed: %v", err)
			}

			certParams, err := ak.CertifyWithDecryptionEk(tpm, ek, *challenge)
			if err != nil {
				t.Fatalf("CertifyWithDecryptionEk() failed: %v", err)
			}

			if err := VerifySolvedDecryptionEkChallenge(ak.AttestationParameters().Public, certParams, *hmacKey); err != nil {
				t.Fatalf("VerifySolvedDecryptionEkChallenge() failed: %v", err)
			}
		})
	}
}

func TestSimVerifySolvedDecryptionEkChallengeRejectsNonAKs(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()

	wt, ok := tpm.tpm.(*wrappedTPM20)
	if !ok {
		t.Fatalf("tpm.tpm is %T, want *wrappedTPM20", tpm.tpm)
	}
	srk, _, err := wt.getStorageRootKeyHandle(defaultParentConfig)
	if err != nil {
		t.Fatalf("getStorageRootKeyHandle() failed: %v", err)
	}
	eks, err := tpm.EKs()
	if err != nil {
		t.Fatalf("EKs() failed: %v", err)
	}
	if len(eks) == 0 {
		t.Fatal("EKs() returned no EKs")
	}
	ek := eks[0]
	ekHnd, _, err := getEndorsementKeyHandle(wt.rwc, &ek)
	if err != nil {
		t.Fatalf("getEndorsementKeyHandle() failed: %v", err)
	}

	rsaSignScheme := &tpm2.SigScheme{Alg: tpm2.AlgRSASSA, Hash: tpm2.AlgSHA256}
	for _, tc := range []struct {
		name     string
		template tpm2.Public
		wantErr  bool
	}{
		{
			name: "restricted signing key",
			template: tpm2.Public{
				Type:          tpm2.AlgRSA,
				NameAlg:       tpm2.AlgSHA256,
				Attributes:    tpm2.FlagSignerDefault,
				RSAParameters: &tpm2.RSAParams{Sign: rsaSignScheme, KeyBits: 2048},
			},
		},
		{
			name: "unrestricted signing key",
			template: tpm2.Public{
				Type:          tpm2.AlgRSA,
				NameAlg:       tpm2.AlgSHA256,
				Attributes:    tpm2.FlagSignerDefault &^ tpm2.FlagRestricted,
				RSAParameters: &tpm2.RSAParams{Sign: rsaSignScheme, KeyBits: 2048},
			},
			wantErr: true,
		},
		{
			name: "restricted decryption key",
			template: tpm2.Public{
				Type:       tpm2.AlgRSA,
				NameAlg:    tpm2.AlgSHA256,
				Attributes: tpm2.FlagStorageDefault,
				RSAParameters: &tpm2.RSAParams{
					Symmetric: &tpm2.SymScheme{Alg: tpm2.AlgAES, KeyBits: 128, Mode: tpm2.AlgCFB},
					KeyBits:   2048,
				},
			},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blob, pub, _, _, _, err := tpm2.CreateKey(wt.rwc, srk, tpm2.PCRSelection{}, "", "", tc.template)
			if err != nil {
				t.Fatalf("CreateKey() failed: %v", err)
			}
			hnd, _, err := tpm2.Load(wt.rwc, srk, "", pub, blob)
			if err != nil {
				t.Fatalf("Load() failed: %v", err)
			}
			defer tpm2.FlushContext(wt.rwc, hnd)

			challenge, hmacKey, err := GenerateEkChallenge(ek.Public)
			if err != nil {
				t.Fatalf("GenerateEkChallenge() failed: %v", err)
			}
			certParams, err := certifyAKWithDecryptionEk(wt.rwc, ekHnd, hnd, pub, *challenge)
			if err != nil {
				t.Fatalf("certifyAKWithDecryptionEk() failed: %v", err)
			}

			err = VerifySolvedDecryptionEkChallenge(pub, certParams, *hmacKey)
			if tc.wantErr && err == nil {
				t.Error("VerifySolvedDecryptionEkChallenge() returned nil, want error")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("VerifySolvedDecryptionEkChallenge() failed: %v", err)
			}
		})
	}
}
