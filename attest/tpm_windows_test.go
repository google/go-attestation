// Copyright 2026 Google LLC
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

//go:build windows
// +build windows

package attest

import (
	"strings"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
)

func TestWindowsTPMLoadKeyErrors(t *testing.T) {
	serializeKey := func(t *testing.T, k serializedKey) []byte {
		t.Helper()
		b, err := k.Serialize()
		if err != nil {
			t.Fatalf("serializedKey.Serialize() failed: %v", err)
		}
		return b
	}

	unsupportedPub, err := tpm2.Public{
		Type:    tpm2.AlgKeyedHash,
		NameAlg: tpm2.AlgSHA256,
	}.Encode()
	if err != nil {
		t.Fatalf("tpm2.Public.Encode() failed: %v", err)
	}

	tests := []struct {
		name    string
		blob    []byte
		wantErr string
	}{
		{
			name:    "malformed JSON",
			blob:    []byte("{invalid"),
			wantErr: "deserializeKey() failed",
		},
		{
			name: "wrong TPM version",
			blob: serializeKey(t, serializedKey{
				Encoding:   keyEncodingOSManaged,
				TPMVersion: 1,
			}),
			wantErr: "deserializeKey() failed",
		},
		{
			name: "unsupported key encoding",
			blob: serializeKey(t, serializedKey{
				Encoding:   keyEncodingEncrypted,
				TPMVersion: 2,
			}),
			wantErr: "unsupported key encoding",
		},
		{
			name: "empty public key",
			blob: serializeKey(t, serializedKey{
				Encoding:   keyEncodingOSManaged,
				TPMVersion: 2,
				Name:       "test-key",
			}),
			wantErr: "decode public key",
		},
		{
			name: "corrupt public key",
			blob: serializeKey(t, serializedKey{
				Encoding:   keyEncodingOSManaged,
				TPMVersion: 2,
				Name:       "test-key",
				Public:     []byte{0x00, 0x01},
			}),
			wantErr: "decode public key",
		},
		{
			name: "unsupported public key type",
			blob: serializeKey(t, serializedKey{
				Encoding:   keyEncodingOSManaged,
				TPMVersion: 2,
				Name:       "test-key",
				Public:     unsupportedPub,
			}),
			wantErr: "access public key",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// A nil pcp guarantees LoadKeyByName is never invoked before public key
			// decoding and validation succeed (calling LoadKeyByName would panic).
			got, err := (&windowsTPM{}).loadKey(tc.blob)
			if err == nil {
				t.Fatalf("loadKey() = %+v, nil; want error containing %q", got, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("loadKey() error = %q; want error containing %q", err, tc.wantErr)
			}
			if got != nil {
				t.Errorf("loadKey() = %+v; want nil key on error", got)
			}
		})
	}
}
