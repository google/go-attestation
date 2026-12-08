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
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
)

// Created by downloading the base64-url encoded PEM data from
// https://ekop.intel.com/ekcertservice/WVEG2rRwkQ7m3RpXlUphgo6Y2HLxl18h6ZZkkOAdnBE%3D,
// extracting its public key, and formatting it to PEM using
//
//	openssl x509 -in ekcert.pem  -pubkey
//
// This is the public key from the EK cert that's used for testing tpm2-tools:
// https://github.com/tpm2-software/tpm2-tools/blob/master/test/integration/tests/getekcertificate.sh
var testIntelRSAKey = mustParseRSAKey(`-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwyDi8kSoYBqs8+AdJsZl
JJk1Vi3h2hl+nn8HbEaWE8+2U+mOwsOG/B0TPyyMbMM4tzLwsgi9g4qHej5bvD4d
QIToNcfIkGocBbTS0w/b68HbrZUPprFlvUtqhkYDFGFkwMT1nUiQEe8fko3upukA
YfPTdeVkYnMVHvYiJSCYvhpKsB3AoSInxgn9rOsRWvQI1Gk6b0mRl3RpWwwSvBih
/3EgpzN7L7XxlR2Lt/CU1bVUwRyVI7MHKf5keH0KE7nmMEiNq039hmNKUnDscvzF
pE3GeajzKTjdgZfina6Dn1tMoPXeJ8lSLCPFThws5XhZUlEYvURwsYGA7veK5CZ7
zQIDAQAB
-----END PUBLIC KEY-----`)

// Created by downloading the binary PEM data from
// https://ftpm.amd.com/pki/aia/D027B3CE6A9B6B56846D2B9935884A88
// extracting its public key, and formatting it to PEM using
//
//	openssl x509 -in ekcert.crt -pubkey
//
// This public key is from the EK cert from a real AMD fTPM platform
var testAMDRSAKey = mustParseRSAKey(`-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAo8ID3MRLZQWgq2WIK1qT
e2HQxzZgiDWn6Tzw6uQOoXI1iyO9pxIailRxll2NeK1lRVP/dEKCV+mGwv75T+y2
MmzpFhUY/O5RtEG8TiocDw6WkHRAJ9A9h1OMP+vD3mPClNoA9/ssB36/0ScmVtYR
0gRkL+cZkAT6qro7xz4eRKLt8KfX6OG/Y9kCfJsKDCtYbc4OavHSf11VgbBLtxm7
jSVE+pnO+x/om6qwACjZbU4qrq4PUbAxD1S9dJ2cZzKaYSsCA8wMIho0umYa3jGv
eptunXDcE993BlsUGjLNbXC4aWVEtgo9yu98gKqhYGFEx7Mtk5NYOvWoNvcUBe2L
2QIDAQAB
-----END PUBLIC KEY-----`)

func mustParseRSAKey(data string) *rsa.PublicKey {
	pub, err := parseRSAKey(data)
	if err != nil {
		panic(err)
	}
	return pub
}

func parseRSAKey(data string) (*rsa.PublicKey, error) {
	b, _ := pem.Decode([]byte(data))
	if b == nil {
		return nil, fmt.Errorf("failed to parse PEM key")
	}
	pub, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing public key: %v", err)
	}
	if rsaPub, ok := pub.(*rsa.PublicKey); ok {
		return rsaPub, nil
	}
	return nil, fmt.Errorf("expected *rsa.PublicKey, got %T", pub)
}

func TestIntelEKURL(t *testing.T) {
	want := "https://ekop.intel.com/ekcertservice/WVEG2rRwkQ7m3RpXlUphgo6Y2HLxl18h6ZZkkOAdnBE%3D"
	got := intelEKURL(testIntelRSAKey)
	if got != want {
		t.Fatalf("intelEKURL(), got=%q, want=%q", got, want)
	}
}

func TestAMDEKURL(t *testing.T) {
	want := "https://ftpm.amd.com/pki/aia/D027B3CE6A9B6B56846D2B9935884A88"
	got := amdEKURL(testAMDRSAKey)
	if got != want {
		t.Fatalf("amdEKURL(), got=%q, want=%q", got, want)
	}
}

func TestEKCertURL(t *testing.T) {
	tests := []struct {
		name         string
		manufacturer string
		pub          *rsa.PublicKey
		want         string
	}{
		{
			name:         "Intel",
			manufacturer: manufacturerIntel,
			pub:          testIntelRSAKey,
			want:         "https://ekop.intel.com/ekcertservice/WVEG2rRwkQ7m3RpXlUphgo6Y2HLxl18h6ZZkkOAdnBE%3D",
		},
		{
			name:         "AMD",
			manufacturer: manufacturerAMD,
			pub:          testAMDRSAKey,
			want:         "https://ftpm.amd.com/pki/aia/D027B3CE6A9B6B56846D2B9935884A88",
		},
		{
			name:         "None",
			manufacturer: "None",
			pub:          testIntelRSAKey,
			want:         "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ekCertURL(tc.pub, tc.manufacturer)
			if got != tc.want {
				t.Fatalf("ekCertURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAKTemplateFromConfig(t *testing.T) {
	for _, test := range []struct {
		opts      *AKConfig
		wantBits  uint16
		wantCurve tpm2.EllipticCurve
		wantErr   bool
	}{
		{opts: nil, wantBits: 2048},
		{opts: &AKConfig{Size: 2048}, wantBits: 2048},
		{opts: &AKConfig{Size: 3072}, wantBits: 3072},
		{opts: &AKConfig{Algorithm: RSA, Size: 4096}, wantBits: 4096},
		{opts: &AKConfig{Algorithm: ECDSA}, wantCurve: tpm2.CurveNISTP256},
		{opts: &AKConfig{Algorithm: ECDSA, Size: 384}, wantCurve: tpm2.CurveNISTP384},
		{opts: &AKConfig{Algorithm: ECDSA, Size: 521}, wantCurve: tpm2.CurveNISTP521},
		{opts: &AKConfig{Algorithm: P256}, wantCurve: tpm2.CurveNISTP256},
		{opts: &AKConfig{Algorithm: P384}, wantCurve: tpm2.CurveNISTP384},
		{opts: &AKConfig{Algorithm: P384, Size: 384}, wantCurve: tpm2.CurveNISTP384},
		{opts: &AKConfig{Algorithm: P521}, wantCurve: tpm2.CurveNISTP521},
		{opts: &AKConfig{Size: 1024}, wantErr: true},
		{opts: &AKConfig{Size: 384}, wantErr: true},
		{opts: &AKConfig{Algorithm: ECDSA, Size: 224}, wantErr: true},
		{opts: &AKConfig{Algorithm: ECDSA, Size: 3072}, wantErr: true},
		{opts: &AKConfig{Algorithm: P384, Size: 256}, wantErr: true},
		{opts: &AKConfig{Algorithm: "EC"}, wantErr: true},
	} {
		tmpl, sig, err := akTemplateFromConfig(test.opts)
		if test.wantErr {
			if err == nil {
				t.Errorf("akTemplateFromConfig(%+v) succeeded, want error", test.opts)
			}
			continue
		}
		if err != nil {
			t.Errorf("akTemplateFromConfig(%+v) failed: %v", test.opts, err)
			continue
		}
		if tmpl.NameAlg != tpm2.AlgSHA256 || sig.Hash != tpm2.AlgSHA256 {
			t.Errorf("akTemplateFromConfig(%+v): Name algorithm %v, signing hash %v, want SHA-256 for both", test.opts, tmpl.NameAlg, sig.Hash)
		}
		switch tmpl.Type {
		case tpm2.AlgRSA:
			if got := tmpl.RSAParameters.KeyBits; got != test.wantBits {
				t.Errorf("akTemplateFromConfig(%+v): RSA key bits = %d, want %d", test.opts, got, test.wantBits)
			}
		case tpm2.AlgECC:
			if got := tmpl.ECCParameters.CurveID; got != test.wantCurve {
				t.Errorf("akTemplateFromConfig(%+v): curve = %v, want %v", test.opts, got, test.wantCurve)
			}
		}
	}

	// akTemplateFromConfig must not modify the package-level templates.
	if akTemplateRSA.RSAParameters.KeyBits != 2048 {
		t.Errorf("akTemplateFromConfig() modified akTemplateRSA")
	}
	if akTemplateECC.ECCParameters.CurveID != tpm2.CurveNISTP256 {
		t.Errorf("akTemplateFromConfig() modified akTemplateECC")
	}
}
