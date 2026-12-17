// Copyright 2020 Google Inc.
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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"runtime"

	"github.com/google/go-attestation/tcg"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

// The size of TPM2B_MAX_BUFFER is TPM-dependent. The value here is what all
// TPMs support. See TPM 2.0 spec, part 2, section 10.4.8 TPM2B_MAX_BUFFER.
const tpm2BMaxBufferSize = 1024

// wrappedTPM20 interfaces with a TPM 2.0 command channel.
type wrappedTPM20 struct {
	interf           TPMInterface
	rwc              CommandChannelTPM20
	tpmRSAEkTemplate *tpm2.Public
	tpmECCEkTemplate *tpm2.Public
}

// certifyingKey contains details of a TPM key that could certify other keys.
type certifyingKey struct {
	handle tpmutil.Handle
	alg    Algorithm
}

func rsaEkTemplate(rwc io.ReadWriter) tpm2.Public {
	if rwc == nil {
		return tcg.DefaultRSA2048EKTemplate
	}
	nonce, err := tpm2.NVReadEx(rwc, tcg.EKNonceRSA2048Index, tpm2.HandleOwner, "", 0)
	if err != nil {
		return tcg.DefaultRSA2048EKTemplate
	}
	template := tcg.DefaultRSA2048EKTemplate
	// The template contains pointers; copy them so the package-level
	// template is never modified.
	rsaParams := *template.RSAParameters
	rsaParams.ModulusRaw = make([]byte, len(template.RSAParameters.ModulusRaw))
	copy(rsaParams.ModulusRaw, nonce)
	template.RSAParameters = &rsaParams
	return template
}

func (t *wrappedTPM20) rsaEkTemplate() tpm2.Public {
	if t == nil || t.rwc == nil {
		return tcg.DefaultRSA2048EKTemplate
	}
	if t.tpmRSAEkTemplate != nil {
		return *t.tpmRSAEkTemplate
	}

	template := rsaEkTemplate(t.rwc)
	t.tpmRSAEkTemplate = &template
	return *t.tpmRSAEkTemplate
}

func eccEkTemplate(rwc io.ReadWriter) tpm2.Public {
	if rwc == nil {
		return tcg.DefaultECCP256EKTemplate
	}
	nonce, err := tpm2.NVReadEx(rwc, tcg.EKNonceECCP256Index, tpm2.HandleOwner, "", 0)
	if err != nil {
		return tcg.DefaultECCP256EKTemplate
	}
	template := tcg.DefaultECCP256EKTemplate
	// The template contains pointers; copy them so the package-level
	// template is never modified.
	eccParams := *template.ECCParameters
	eccParams.Point.XRaw = make([]byte, len(template.ECCParameters.Point.XRaw))
	copy(eccParams.Point.XRaw, nonce)
	template.ECCParameters = &eccParams
	return template
}

func (t *wrappedTPM20) eccEkTemplate() tpm2.Public {
	if t == nil || t.rwc == nil {
		return tcg.DefaultECCP256EKTemplate
	}
	if t.tpmECCEkTemplate != nil {
		return *t.tpmECCEkTemplate
	}

	template := eccEkTemplate(t.rwc)
	t.tpmECCEkTemplate = &template
	return *t.tpmECCEkTemplate
}

func (t *wrappedTPM20) close() error {
	return t.rwc.Close()
}

// Info returns information about the TPM.
func (t *wrappedTPM20) info() (*TPMInfo, error) {
	var (
		tInfo = TPMInfo{
			Interface: t.interf,
		}
		t2Info tpmInfo
		err    error
	)

	if t2Info, err = readVendorAttributes(t.rwc); err != nil {
		return nil, err
	}
	tInfo.Manufacturer = t2Info.manufacturer
	tInfo.VendorInfo = t2Info.vendor
	tInfo.FirmwareVersionMajor = t2Info.fwMajor
	tInfo.FirmwareVersionMinor = t2Info.fwMinor
	return &tInfo, nil
}

// createEK creates a persistent EK given an ek template and a handle location
func (t *wrappedTPM20) createEK(ekTemplate tpm2.Public, targetEKHandle tpmutil.Handle, rerr error) error {
	return createEK(t.rwc, ekTemplate, targetEKHandle, rerr)
}

func createEK(rwc io.ReadWriter, ekTemplate tpm2.Public, targetEKHandle tpmutil.Handle, rerr error) error {
	keyHnd, _, err := tpm2.CreatePrimary(rwc, tpm2.HandleEndorsement, tpm2.PCRSelection{}, "", "", ekTemplate)
	if err != nil {
		return fmt.Errorf("ReadPublic failed (%v), and then CreatePrimary failed: %v", rerr, err)
	}
	defer tpm2.FlushContext(rwc, keyHnd)

	err = tpm2.EvictControl(rwc, "", tpm2.HandleOwner, keyHnd, targetEKHandle)
	if err != nil {
		return fmt.Errorf("EvictControl failed: %v", err)
	}
	return nil
}

// createSRK creates a persistent Storage Root Key under the Owner hierarchy.
func (t *wrappedTPM20) createSRK(srkTemplate tpm2.Public, targetSRKHandle tpmutil.Handle, rerr error) error {
	return createSRK(t.rwc, srkTemplate, targetSRKHandle, rerr)
}

func createSRK(rwc io.ReadWriter, srkTemplate tpm2.Public, targetSRKHandle tpmutil.Handle, rerr error) error {
	keyHnd, _, err := tpm2.CreatePrimary(rwc, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", srkTemplate)
	if err != nil {
		return fmt.Errorf("ReadPublic failed (%v), and then Create Primary failed: %v", rerr, err)
	}
	defer tpm2.FlushContext(rwc, keyHnd)

	err = tpm2.EvictControl(rwc, "", tpm2.HandleOwner, keyHnd, targetSRKHandle)
	if err != nil {
		return fmt.Errorf("EvictControl failed: %v", err)
	}
	return nil
}

func ekTemplateForPublic(rwc io.ReadWriter, pub crypto.PublicKey) (tpm2.Public, error) {
	if pub == nil {
		return rsaEkTemplate(rwc), nil
	}
	switch p := pub.(type) {
	case *rsa.PublicKey:
		return rsaEkTemplate(rwc), nil
	case *ecdsa.PublicKey:
		return eccEkTemplate(rwc), nil
	default:
		return tpm2.Public{}, fmt.Errorf("unsupported public key type %T", p)
	}
}

// Return value: handle, whether we generated a new one, error.
func getEndorsementKeyHandle(rwc io.ReadWriter, ek *EK) (tpmutil.Handle, bool, error) {
	var ekHandle tpmutil.Handle
	var ekTemplate tpm2.Public

	if ek == nil {
		// The default is RSA for backward compatibility.
		ekHandle = tcg.EKKeyRSA2048Handle
		ekTemplate = rsaEkTemplate(rwc)
	} else {
		ekHandle = ek.handle
		if ekHandle == 0 {
			// Assume RSA EK handle if it was not provided.
			ekHandle = tcg.EKKeyRSA2048Handle
		}
		var err error
		ekTemplate, err = ekTemplateForPublic(rwc, ek.Public)
		if err != nil {
			return 0, false, err
		}
	}

	_, _, _, err := tpm2.ReadPublic(rwc, ekHandle)
	if err == nil {
		// Found the persistent handle, assume it's the key we want.
		return ekHandle, false, nil
	}
	rerr := err // Preserve this failure for later logging, if needed

	err = createEK(rwc, ekTemplate, ekHandle, rerr)
	if err != nil {
		return 0, false, err
	}

	return ekHandle, true, nil
}

func (t *wrappedTPM20) getEndorsementKeyHandle(ek *EK) (tpmutil.Handle, bool, error) {
	return getEndorsementKeyHandle(t.rwc, ek)
}

// Return value: handle, whether we generated a new one, error
func (t *wrappedTPM20) getStorageRootKeyHandle(parent ParentKeyConfig) (tpmutil.Handle, bool, error) {
	srkHandle := parent.Handle
	_, _, _, err := tpm2.ReadPublic(t.rwc, srkHandle)
	if err == nil {
		// Found the persistent handle, assume it's the key we want.
		return srkHandle, false, nil
	}
	rerr := err // Preserve this failure for later logging, if needed

	var srkTemplate tpm2.Public
	switch parent.Algorithm {
	case RSA:
		srkTemplate = tcg.DefaultRSASRKTemplate
	case ECDSA:
		srkTemplate = tcg.DefaultECCSRKTemplate
	default:
		return 0, false, fmt.Errorf("unsupported SRK algorithm: %v", parent.Algorithm)
	}
	err = t.createSRK(srkTemplate, srkHandle, rerr)
	if err != nil {
		return 0, false, err
	}
	return srkHandle, true, nil
}

// returns the base64 encoding of the der encoding of a public key
func serializePublicKey(pub crypto.PublicKey) (string, error) {
	derKey, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(derKey), nil
}

// getKeyHandleKeyMap creates a map of a base64 pkcs8 encoding of public keys to handles
// Unfortunately some TPMs have a non rsa2048 key in the tcg.EKKeyRSA2048Handle
// handle location, so we need to check all the handles.
func (t *wrappedTPM20) getKeyHandleKeyMap() (map[string]tpmutil.Handle, map[tpmutil.Handle]struct{}, error) {
	return getKeyHandleKeyMap(t.rwc)
}

func getKeyHandleKeyMap(rwc io.ReadWriter) (map[string]tpmutil.Handle, map[tpmutil.Handle]struct{}, error) {
	key2Handle := make(map[string]tpmutil.Handle)
	handleFound := make(map[tpmutil.Handle]struct{})
	knownHandlesToSearch := []tpmutil.Handle{
		tcg.EKKeyRSA2048Handle,    // 0x81010001 (RSA 2048)
		tcg.EKKeyECCP256Handle,    // 0x81010002 (ECC P-256)
		tcg.EKKeyAltRSA2048Handle, // 0x81010003 (Alt RSA 2048)
		tcg.EKKeyAltECCP256Handle, // 0x81010004 (Alt ECC P-256)
		tcg.EKKeyECCP384Handle,    // 0x81010005 (ECC P-384)
		tcg.EKKeyECCP521Handle,    // 0x81010006 (ECC P-521)
		tcg.EKKeySM2P256Handle,    // 0x81010007 (ECC SM2 P-256)
		tcg.EKKeyRSA3072Handle,    // 0x81010008 (RSA 3072)
		tcg.EKKeyRSA4096Handle,    // 0x81010009 (RSA 4096)
	}
	for _, keyHandle := range knownHandlesToSearch {
		pub, _, _, err := tpm2.ReadPublic(rwc, keyHandle)
		if err != nil {
			continue
		}
		if pub.RSAParameters != nil || pub.ECCParameters != nil {
			key, err := pub.Key()
			if err != nil {
				return nil, nil, fmt.Errorf("failed to obtain public key for handle %x: %w", keyHandle, err)
			}
			serializedKey, err := serializePublicKey(key)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to serialize public key for handle %x: %w", keyHandle, err)
			}
			key2Handle[serializedKey] = keyHandle
			handleFound[keyHandle] = struct{}{}
		}
	}
	return key2Handle, handleFound, nil
}

func (t *wrappedTPM20) create2048RSAEKInAvailableSlot(handleFoundMap map[tpmutil.Handle]struct{}) (tpmutil.Handle, error) {
	rsakeyHandles := []tpmutil.Handle{
		tcg.EKKeyRSA2048Handle,
		tcg.EKKeyAltRSA2048Handle,
	}
	for _, targetHandle := range rsakeyHandles {
		_, handleInUse := handleFoundMap[targetHandle]
		if handleInUse {
			continue
		}
		ekTemplate := t.rsaEkTemplate()
		err := t.createEK(ekTemplate, targetHandle, fmt.Errorf(""))
		if err != nil {
			return tpmutil.Handle(0), err
		}
		return targetHandle, nil
	}
	return tpmutil.Handle(0), fmt.Errorf("no available handles to create RSA 2048 key in persistent handle")
}

func (t *wrappedTPM20) ekCertificates() ([]EK, error) {
	var res []EK
	certIndexes := []tpmutil.Handle{
		tcg.EKCertRSA2048Index,    // 0x1c00002 (RSA 2048)
		tcg.EKCertECCP256Index,    // 0x1c0000a (ECC P-256)
		tcg.EKCertAltRSA2048Index, // RSA 2048 EK Certificate (Template H-1)
		tcg.EKCertAltECCP256Index, // ECC NIST P256 EK Certificate (Template H-2)
		tcg.EKCertECCP384Index,    // ECC NIST P384 EK Certificate (Template H-3)
		tcg.EKCertECCP521Index,    // ECC NIST P521 EK Certificate (Template H-4)
		tcg.EKCertSM2P256Index,    // ECC SM2_P256 EK Certificate (Template H-5)
		tcg.EKCertRSA3072Index,    // RSA 3072 EK Certificate (Template H-6)
		tcg.EKCertRSA4096Index,    // RSA 4096 EK Certificate (Template H-7)
	}
	keyHandleMap, handleFoundMap, err := t.getKeyHandleKeyMap()
	if err != nil {
		return nil, err
	}
	for _, certIndex := range certIndexes {
		if cert, err := readEKCertFromNVRAM20(t.rwc, certIndex); err == nil {
			serializedKey, err := serializePublicKey(cert.PublicKey)
			if err != nil {
				return nil, err
			}

			handleToUse, keyfound := keyHandleMap[serializedKey]
			if !keyfound && certIndex == tcg.EKCertRSA2048Index {
				handleToUse, err = t.create2048RSAEKInAvailableSlot(handleFoundMap)
				if err != nil {
					return nil, err
				}
				keyfound = true
			}
			if !keyfound {
				continue
			}
			res = append(res, EK{Public: crypto.PublicKey(cert.PublicKey), Certificate: cert, handle: handleToUse, certHandle: certIndex})
		}
	}
	return res, nil
}

func (t *wrappedTPM20) eks() ([]EK, error) {
	if cert, err := readEKCertFromNVRAM20(t.rwc, tcg.EKCertRSA2048Index); err == nil {
		return []EK{
			{Public: crypto.PublicKey(cert.PublicKey), Certificate: cert, handle: tcg.EKKeyRSA2048Handle, certHandle: tcg.EKCertRSA2048Index},
		}, nil
	}

	// Attempt to create an EK.
	ekHnd, _, err := tpm2.CreatePrimary(t.rwc, tpm2.HandleEndorsement, tpm2.PCRSelection{}, "", "", t.rsaEkTemplate())
	if err != nil {
		return nil, fmt.Errorf("EK CreatePrimary failed: %v", err)
	}
	defer tpm2.FlushContext(t.rwc, ekHnd)

	pub, _, _, err := tpm2.ReadPublic(t.rwc, ekHnd)
	if err != nil {
		return nil, fmt.Errorf("EK ReadPublic failed: %v", err)
	}
	if pub.RSAParameters == nil {
		return nil, errors.New("ECC EK not yet supported")
	}

	i, err := t.info()
	if err != nil {
		return nil, fmt.Errorf("retrieving TPM info failed: %v", err)
	}
	ekPub := &rsa.PublicKey{
		E: int(pub.RSAParameters.Exponent()),
		N: pub.RSAParameters.Modulus(),
	}
	certificateURL := ekCertURL(ekPub, i.Manufacturer.String())
	return []EK{
		{
			Public:         ekPub,
			CertificateURL: certificateURL,
			handle:         tcg.EKKeyRSA2048Handle,
		},
	}, nil
}

// akTemplateFromConfig returns the AK template and signing scheme for opts.
// The Name algorithm stays SHA-256 at every size, or activation fails.
func akTemplateFromConfig(opts *AKConfig) (tpm2.Public, *tpm2.SigScheme, error) {
	var alg Algorithm
	var size int
	if opts != nil {
		alg, size = opts.Algorithm, opts.Size
	}
	switch alg {
	case "", RSA:
		// The default is RSA.
		tmpl := akTemplateRSA
		rsaParams := *akTemplateRSA.RSAParameters
		tmpl.RSAParameters = &rsaParams
		switch size {
		case 0:
			size = 2048
		case 2048, 3072, 4096:
		default:
			return tpm2.Public{}, nil, fmt.Errorf("unsupported RSA key size: %d", size)
		}
		rsaParams.KeyBits = uint16(size)
		return tmpl, rsaParams.Sign, nil
	case ECDSA:
	case P256, P384, P521:
		if size != 0 && size != alg.Size() {
			return tpm2.Public{}, nil, fmt.Errorf("requested size %d does not match curve size %d", size, alg.Size())
		}
		size = alg.Size()
	default:
		return tpm2.Public{}, nil, fmt.Errorf("unsupported algorithm type: %q", alg)
	}

	tmpl := akTemplateECC
	eccParams := *akTemplateECC.ECCParameters
	tmpl.ECCParameters = &eccParams
	switch size {
	case 0, 256:
		size, eccParams.CurveID = 256, tpm2.CurveNISTP256
	case 384:
		eccParams.CurveID = tpm2.CurveNISTP384
	case 521:
		eccParams.CurveID = tpm2.CurveNISTP521
	default:
		return tpm2.Public{}, nil, fmt.Errorf("unsupported ECDSA key size: %d", size)
	}
	coordLen := (size + 7) / 8
	eccParams.Point = tpm2.ECPoint{XRaw: make([]byte, coordLen), YRaw: make([]byte, coordLen)}
	return tmpl, eccParams.Sign, nil
}

func (t *wrappedTPM20) newAK(opts *AKConfig) (*AK, error) {
	akTemplate, sigScheme, err := akTemplateFromConfig(opts)
	if err != nil {
		return nil, fmt.Errorf("incorrect AK options: %v", err)
	}

	var parent ParentKeyConfig
	if opts != nil && opts.Parent != nil {
		parent = *opts.Parent
	} else {
		parent = defaultParentConfig
	}
	srk, _, err := t.getStorageRootKeyHandle(parent)
	if err != nil {
		return nil, fmt.Errorf("failed to get SRK handle: %v", err)
	}

	blob, pub, creationData, creationHash, tix, err := tpm2.CreateKey(t.rwc, srk, tpm2.PCRSelection{}, "", "", akTemplate)
	if err != nil {
		return nil, fmt.Errorf("CreateKeyEx() failed: %v", err)
	}
	keyHandle, _, err := tpm2.Load(t.rwc, srk, "", pub, blob)
	if err != nil {
		return nil, fmt.Errorf("Load() failed: %v", err)
	}
	// If any errors occur, free the AK's handle.
	defer func() {
		if err != nil {
			tpm2.FlushContext(t.rwc, keyHandle)
		}
	}()

	// We can only certify the creation immediately afterwards, so we cache the result.
	attestation, sig, err := tpm2.CertifyCreation(t.rwc, "", keyHandle, keyHandle, nil, creationHash, *sigScheme, tix)
	if err != nil {
		return nil, fmt.Errorf("CertifyCreation failed: %v", err)
	}

	tpmPub, err := tpm2.DecodePublic(pub)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %v", err)
	}
	pubKey, err := tpmPub.Key()
	if err != nil {
		return nil, fmt.Errorf("access public key: %v", err)
	}

	return &AK{
		ak:  newWrappedAK20(keyHandle, blob, pub, creationData, attestation, sig),
		pub: pubKey,
		tpm: t,
	}, nil
}

func (t *wrappedTPM20) newKey(ak *AK, opts *KeyConfig) (*Key, error) {
	k, ok := ak.ak.(*wrappedKey20)
	if !ok {
		return nil, fmt.Errorf("expected *wrappedKey20, got: %T", ak.ak)
	}

	kAlg, err := k.algorithm()
	if err != nil {
		return nil, fmt.Errorf("get algorithm: %v", err)
	}
	ck := certifyingKey{handle: k.hnd, alg: kAlg}
	return t.newKeyCertifiedByKey(ck, opts)
}

func (t *wrappedTPM20) newKeyCertifiedByKey(ck certifyingKey, opts *KeyConfig) (*Key, error) {
	parent, blob, pub, creationData, err := createKey(t, opts)
	if err != nil {
		return nil, fmt.Errorf("cannot create key: %v", err)
	}

	keyHandle, _, err := tpm2.Load(t.rwc, parent, "", pub, blob)
	if err != nil {
		return nil, fmt.Errorf("Load() failed: %v", err)
	}
	// If any errors occur, free the handle.
	defer func() {
		if err != nil {
			tpm2.FlushContext(t.rwc, keyHandle)
		}
	}()

	// Certify application key by AK
	certifyOpts := CertifyOpts{QualifyingData: opts.QualifyingData}
	cp, err := certifyByKey(t, keyHandle, ck, certifyOpts)
	if err != nil {
		return nil, fmt.Errorf("certifyByKey() failed: %v", err)
	}
	if !bytes.Equal(pub, cp.Public) {
		return nil, fmt.Errorf("certified incorrect key, expected: %x, certified: %x", pub, cp.Public)
	}

	// Pack the raw structure into a TPMU_SIGNATURE.
	tpmPub, err := tpm2.DecodePublic(pub)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %v", err)
	}
	pubKey, err := tpmPub.Key()
	if err != nil {
		return nil, fmt.Errorf("access public key: %v", err)
	}
	return &Key{key: newWrappedKey20(keyHandle, blob, pub, creationData, cp.CreateAttestation, cp.CreateSignature), pub: pubKey, tpm: t}, nil
}

func createKey(t *wrappedTPM20, opts *KeyConfig) (tpmutil.Handle, []byte, []byte, []byte, error) {
	var parent ParentKeyConfig
	if opts != nil && opts.Parent != nil {
		parent = *opts.Parent
	} else {
		parent = defaultParentConfig
	}
	srk, _, err := t.getStorageRootKeyHandle(parent)
	if err != nil {
		return 0, nil, nil, nil, fmt.Errorf("failed to get SRK handle: %v", err)
	}

	tmpl, err := templateFromConfig(opts)
	if err != nil {
		return 0, nil, nil, nil, fmt.Errorf("incorrect key options: %v", err)
	}

	blob, pub, creationData, _, _, err := tpm2.CreateKey(t.rwc, srk, tpm2.PCRSelection{}, "", "", tmpl)
	if err != nil {
		return 0, nil, nil, nil, fmt.Errorf("CreateKey() failed: %v", err)
	}

	return srk, blob, pub, creationData, err
}

func templateFromConfig(opts *KeyConfig) (tpm2.Public, error) {
	var tmpl tpm2.Public
	switch opts.Algorithm {
	case RSA:
		tmpl = rsaKeyTemplate
		// The template contains pointers; copy them so the package-level
		// template is never modified.
		rsaParams := *rsaKeyTemplate.RSAParameters
		tmpl.RSAParameters = &rsaParams
		if opts.Size < 0 || opts.Size > 65535 { // basic sanity check
			return tmpl, fmt.Errorf("incorrect size parameter")
		}
		tmpl.RSAParameters.KeyBits = uint16(opts.Size)

	case ECDSA:
		tmpl = ecdsaKeyTemplate
		// The template contains pointers; copy them so the package-level
		// template is never modified.
		eccParams := *ecdsaKeyTemplate.ECCParameters
		sign := *ecdsaKeyTemplate.ECCParameters.Sign
		eccParams.Sign = &sign
		tmpl.ECCParameters = &eccParams
		switch opts.Size {
		case 256:
			tmpl.NameAlg = tpm2.AlgSHA256
			tmpl.ECCParameters.Sign.Hash = tpm2.AlgSHA256
			tmpl.ECCParameters.CurveID = tpm2.CurveNISTP256
		case 384:
			tmpl.NameAlg = tpm2.AlgSHA384
			tmpl.ECCParameters.Sign.Hash = tpm2.AlgSHA384
			tmpl.ECCParameters.CurveID = tpm2.CurveNISTP384
		case 521:
			tmpl.NameAlg = tpm2.AlgSHA512
			tmpl.ECCParameters.Sign.Hash = tpm2.AlgSHA512
			tmpl.ECCParameters.CurveID = tpm2.CurveNISTP521
		default:
			return tmpl, fmt.Errorf("unsupported key size: %v", opts.Size)
		}
	default:
		return tmpl, fmt.Errorf("unsupported algorithm type: %q", opts.Algorithm)
	}

	return tmpl, nil
}

func (t *wrappedTPM20) deserializeAndLoad(opaqueBlob []byte, parent ParentKeyConfig) (tpmutil.Handle, *serializedKey, error) {
	sKey, err := deserializeKey(opaqueBlob)
	if err != nil {
		return 0, nil, fmt.Errorf("deserializeKey() failed: %v", err)
	}
	if sKey.Encoding != keyEncodingEncrypted {
		return 0, nil, fmt.Errorf("unsupported key encoding: %x", sKey.Encoding)
	}

	srk, _, err := t.getStorageRootKeyHandle(parent)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to get SRK handle: %v", err)
	}
	var hnd tpmutil.Handle
	if hnd, _, err = tpm2.Load(t.rwc, srk, "", sKey.Public, sKey.Blob); err != nil {
		return 0, nil, fmt.Errorf("Load() failed: %v", err)
	}
	return hnd, sKey, nil
}

func (t *wrappedTPM20) loadAK(opaqueBlob []byte) (*AK, error) {
	return t.loadAKWithParent(opaqueBlob, defaultParentConfig)
}

func (t *wrappedTPM20) loadAKWithParent(opaqueBlob []byte, parent ParentKeyConfig) (*AK, error) {
	hnd, sKey, err := t.deserializeAndLoad(opaqueBlob, parent)
	if err != nil {
		return nil, fmt.Errorf("cannot load attestation key: %v", err)
	}
	tpmPub, err := tpm2.DecodePublic(sKey.Public)
	if err != nil {
		tpm2.FlushContext(t.rwc, hnd)
		return nil, fmt.Errorf("decode public key: %v", err)
	}
	pub, err := tpmPub.Key()
	if err != nil {
		tpm2.FlushContext(t.rwc, hnd)
		return nil, fmt.Errorf("access public key: %v", err)
	}
	return &AK{ak: newWrappedAK20(hnd, sKey.Blob, sKey.Public, sKey.CreateData, sKey.CreateAttestation, sKey.CreateSignature), pub: pub, tpm: t}, nil
}

func (t *wrappedTPM20) loadKey(opaqueBlob []byte) (*Key, error) {
	return t.loadKeyWithParent(opaqueBlob, defaultParentConfig)
}

func (t *wrappedTPM20) loadKeyWithParent(opaqueBlob []byte, parent ParentKeyConfig) (*Key, error) {
	hnd, sKey, err := t.deserializeAndLoad(opaqueBlob, parent)
	if err != nil {
		return nil, fmt.Errorf("cannot load signing key: %v", err)
	}
	tpmPub, err := tpm2.DecodePublic(sKey.Public)
	if err != nil {
		return nil, fmt.Errorf("decode public blob: %v", err)
	}
	pub, err := tpmPub.Key()
	if err != nil {
		return nil, fmt.Errorf("access public key: %v", err)
	}
	return &Key{key: newWrappedKey20(hnd, sKey.Blob, sKey.Public, sKey.CreateData, sKey.CreateAttestation, sKey.CreateSignature), pub: pub, tpm: t}, nil
}

func (t *wrappedTPM20) pcrbanks() ([]HashAlg, error) {
	return pcrbanks(t.rwc)
}

func (t *wrappedTPM20) pcrs(alg HashAlg) ([]PCR, error) {
	PCRs, err := readAllPCRs(t.rwc, alg.goTPMAlg())
	if err != nil {
		return nil, fmt.Errorf("failed to read PCRs: %v", err)
	}

	out := make([]PCR, len(PCRs))
	for index, digest := range PCRs {
		digestAlg, err := alg.cryptoHash()
		if err != nil {
			return nil, fmt.Errorf("unknown algorithm ID %x: %v", alg, err)
		}
		out[int(index)] = PCR{
			Index:     int(index),
			Digest:    digest,
			DigestAlg: digestAlg,
		}
	}

	return out, nil
}

func (t *wrappedTPM20) measurementLog() ([]byte, error) {
	return t.rwc.MeasurementLog()
}

func tpmHash(rwc CommandChannelTPM20, msg []byte, h crypto.Hash) ([]byte, *tpm2.Ticket, error) {
	alg, err := tpm2.HashToAlgorithm(h)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to convert hash algorithm: %v", err)
	}

	hnd, err := tpm2.HashSequenceStart(rwc, "", alg)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to start hash sequence: %v", err)
	}
	flushHandle := true
	defer func() {
		if flushHandle {
			tpm2.FlushContext(rwc, hnd)
		}
	}()

	i := 0
	// Handle all but the last chunk.
	for {
		end := i + tpm2BMaxBufferSize
		if end >= len(msg) {
			break
		}
		if err := tpm2.SequenceUpdate(rwc, "", hnd, msg[i:end]); err != nil {
			return nil, nil, fmt.Errorf("failed to update hash sequence: %v", err)
		}
		i = end
	}

	// Handle the last chunk.
	//
	// Hardcoding tpm2.HandleOwner here should be fine --- "The hierarchy
	// parameter is not related to the signing key hierarchy". See TPM 2.0
	// spec, Part 3, Section 17.6 TPM2_SequenceComplete.
	digest, validation, err := tpm2.SequenceComplete(rwc, "", hnd, tpm2.HandleOwner, msg[i:])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to complete hash sequence: %v", err)
	}
	// "If this command completes successfully, the sequenceHandle object will
	// be flushed." --- we don't need to flush it ourselves.
	flushHandle = false

	if validation.Hierarchy == tpm2.HandleNull {
		return nil, nil, fmt.Errorf("validation ticket has a null hierarchy. msg might be too short or starts with TPM_GENERATED_VALUE")
	}

	return digest, validation, nil
}

// wrappedKey20 represents a key manipulated through a *wrappedTPM20.
type wrappedKey20 struct {
	hnd tpmutil.Handle

	blob              []byte
	public            []byte // used by both TPM1.2 and 2.0
	createData        []byte
	createAttestation []byte
	createSignature   []byte
}

func newWrappedAK20(hnd tpmutil.Handle, blob, public, createData, createAttestation, createSig []byte) ak {
	return &wrappedKey20{
		hnd:               hnd,
		blob:              blob,
		public:            public,
		createData:        createData,
		createAttestation: createAttestation,
		createSignature:   createSig,
	}
}

func newWrappedKey20(hnd tpmutil.Handle, blob, public, createData, createAttestation, createSig []byte) key {
	return &wrappedKey20{
		hnd:               hnd,
		blob:              blob,
		public:            public,
		createData:        createData,
		createAttestation: createAttestation,
		createSignature:   createSig,
	}
}

func (k *wrappedKey20) marshal() ([]byte, error) {
	return (&serializedKey{
		Encoding:   keyEncodingEncrypted,
		TPMVersion: 2,

		Blob:              k.blob,
		Public:            k.public,
		CreateData:        k.createData,
		CreateAttestation: k.createAttestation,
		CreateSignature:   k.createSignature,
	}).Serialize()
}

func (k *wrappedKey20) close(t tpmBase) error {
	tpm, ok := t.(*wrappedTPM20)
	if !ok {
		return fmt.Errorf("expected *wrappedTPM20, got %T", t)
	}
	return tpm2.FlushContext(tpm.rwc, k.hnd)
}

func (k *wrappedKey20) activateCredential(tb tpmBase, in EncryptedCredential, ek *EK) ([]byte, error) {
	t, ok := tb.(*wrappedTPM20)
	if !ok {
		return nil, fmt.Errorf("expected *wrappedTPM20, got %T", tb)
	}

	if len(in.Credential) < 2 {
		return nil, fmt.Errorf("malformed credential blob")
	}
	credential := in.Credential[2:]
	if len(in.Secret) < 2 {
		return nil, fmt.Errorf("malformed encrypted secret")
	}
	secret := in.Secret[2:]

	ekHnd, _, err := t.getEndorsementKeyHandle(ek)
	if err != nil {
		return nil, err
	}

	sessHandle, auth, err := ekAuthSession(t.rwc)
	if err != nil {
		return nil, fmt.Errorf("creating session: %v", err)
	}
	defer tpm2.FlushContext(t.rwc, sessHandle)

	return tpm2.ActivateCredentialUsingAuth(t.rwc, []tpm2.AuthCommand{
		{Session: tpm2.HandlePasswordSession, Attributes: tpm2.AttrContinueSession},
		auth,
	}, k.hnd, ekHnd, credential, secret)
}

func sigSchemeFromAlgorithm(alg Algorithm) (tpm2.SigScheme, error) {
	switch alg {
	case RSA:
		return tpm2.SigScheme{
			Alg:  tpm2.AlgRSASSA,
			Hash: tpm2.AlgSHA256,
		}, nil
	case ECDSA:
		return tpm2.SigScheme{
			Alg:  tpm2.AlgECDSA,
			Hash: tpm2.AlgSHA256,
		}, nil
	default:
		return tpm2.SigScheme{}, fmt.Errorf("algorithm %v not supported", alg)
	}
}

func (k *wrappedKey20) certify(tb tpmBase, handle any, opts CertifyOpts) (*CertificationParameters, error) {
	kAlg, err := k.algorithm()
	if err != nil {
		return nil, fmt.Errorf("unknown algorithm: %v", err)
	}
	ck := certifyingKey{
		handle: k.hnd,
		alg:    kAlg,
	}
	return certifyByKey(tb, handle, ck, opts)
}

// challenge should be generated by GenerateEkChallenge.
func (k *wrappedKey20) certifyWithDecryptionEk(tb tpmBase, ek *EK, challenge DecryptionEkChallenge) (*CertificationParameters, error) {
	t, ok := tb.(*wrappedTPM20)
	if !ok {
		return nil, fmt.Errorf("expected *wrappedTPM20, got %T", tb)
	}

	if ek == nil {
		return nil, fmt.Errorf("ek is nil")
	}
	ekHnd, _, err := t.getEndorsementKeyHandle(ek)
	if err != nil {
		return nil, fmt.Errorf("failed to get EK handle: %v", err)
	}

	return certifyAKWithDecryptionEk(t.rwc, ekHnd, k.hnd, k.public, challenge)
}

func certifyAKWithDecryptionEk(rwc io.ReadWriter, ekHnd, akHnd tpmutil.Handle, akPublic []byte, challenge DecryptionEkChallenge) (*CertificationParameters, error) {
	// Start policy session to authorize EK use (for Import)
	importSessHandle, importAuth, err := ekAuthSession(rwc)
	if err != nil {
		return nil, err
	}

	// Import the restricted HMAC key under the EK
	importedPriv, err := tpm2.Import(rwc, ekHnd, importAuth, challenge.ObjectPublic, challenge.Duplicate, challenge.InSymSeed, nil, nil)
	tpm2.FlushContext(rwc, importSessHandle)
	if err != nil {
		return nil, fmt.Errorf("failed to import HMAC key: %v", err)
	}

	// Start a NEW policy session to authorize EK use (for Load)
	loadSessHandle, loadAuth, err := ekAuthSession(rwc)
	if err != nil {
		return nil, err
	}
	defer tpm2.FlushContext(rwc, loadSessHandle)

	// Load the imported HMAC key
	hmacKeyHnd, _, err := tpm2.LoadUsingAuth(rwc, ekHnd, loadAuth, challenge.ObjectPublic, importedPriv)
	if err != nil {
		return nil, fmt.Errorf("failed to load HMAC key: %v", err)
	}
	defer tpm2.FlushContext(rwc, hmacKeyHnd)

	scheme := tpm2.SigScheme{
		Alg:  tpm2.AlgHMAC,
		Hash: tpm2.AlgSHA256,
	}

	// Certify the AK using the loaded HMAC key
	// Both keys use empty password auth
	attestation, signature, err := tpm2.CertifyEx(rwc, "", "", akHnd, hmacKeyHnd, nil, scheme)
	if err != nil {
		return nil, fmt.Errorf("failed to certify AK: %v", err)
	}

	return &CertificationParameters{
		Public:            akPublic,
		CreateAttestation: attestation,
		CreateSignature:   signature,
	}, nil
}

func certifyByKey(tb tpmBase, handle any, ck certifyingKey, opts CertifyOpts) (*CertificationParameters, error) {
	t, ok := tb.(*wrappedTPM20)
	if !ok {
		return nil, fmt.Errorf("expected *wrappedTPM20, got %T", tb)
	}
	hnd, ok := handle.(tpmutil.Handle)
	if !ok {
		return nil, fmt.Errorf("expected tpmutil.Handle, got %T", handle)
	}
	scheme, err := sigSchemeFromAlgorithm(ck.alg)
	if err != nil {
		return nil, fmt.Errorf("get signature scheme: %v", err)
	}
	return certify(t.rwc, hnd, ck.handle, opts.QualifyingData, scheme)
}

func (k *wrappedKey20) quote(tb tpmBase, nonce []byte, alg HashAlg, selectedPCRs []int) (*Quote, error) {
	t, ok := tb.(*wrappedTPM20)
	if !ok {
		return nil, fmt.Errorf("expected *wrappedTPM20, got %T", tb)
	}
	return quote20(t.rwc, k.hnd, tpm2.Algorithm(alg), nonce, selectedPCRs)
}

func (k *wrappedKey20) attestationParameters() AttestationParameters {
	return AttestationParameters{
		Public:            k.public,
		CreateData:        k.createData,
		CreateAttestation: k.createAttestation,
		CreateSignature:   k.createSignature,
	}
}

func (k *wrappedKey20) certificationParameters() CertificationParameters {
	return CertificationParameters{
		Public:            k.public,
		CreateAttestation: k.createAttestation,
		CreateSignature:   k.createSignature,
	}
}

func (k *wrappedKey20) signMsg(tb tpmBase, msg []byte, pub crypto.PublicKey, opts crypto.SignerOpts) ([]byte, error) {
	t, ok := tb.(*wrappedTPM20)
	if !ok {
		return nil, fmt.Errorf("expected *wrappedTPM20, got %T", tb)
	}
	if opts == nil {
		return nil, errors.New("opts cannot be nil")
	}
	digest, validation, err := tpmHash(t.rwc, msg, opts.HashFunc())
	if err != nil {
		return nil, fmt.Errorf("failed to hash message: %v", err)
	}

	return k.signWithValidation(tb, digest, pub, opts, validation)
}

func (k *wrappedKey20) sign(tb tpmBase, digest []byte, pub crypto.PublicKey, opts crypto.SignerOpts) ([]byte, error) {
	return k.signWithValidation(tb, digest, pub, opts, nil)
}

func (k *wrappedKey20) signWithValidation(tb tpmBase, digest []byte, pub crypto.PublicKey, opts crypto.SignerOpts, validation *tpm2.Ticket) ([]byte, error) {
	t, ok := tb.(*wrappedTPM20)
	if !ok {
		return nil, fmt.Errorf("expected *wrappedTPM20, got %T", tb)
	}
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		return signECDSA(t.rwc, k.hnd, digest, p.Curve, opts, validation)
	case *rsa.PublicKey:
		return signRSA(t.rwc, k.hnd, digest, opts, validation)
	}
	return nil, fmt.Errorf("unsupported signing key type: %T", pub)
}

func signECDSA(rw io.ReadWriter, key tpmutil.Handle, digest []byte, curve elliptic.Curve, opts crypto.SignerOpts, validation *tpm2.Ticket) ([]byte, error) {
	if _, ok := opts.(*rsa.PSSOptions); ok {
		return nil, fmt.Errorf("cannot use rsa.PSSOptions with ECDSA key")
	}

	var scheme *tpm2.SigScheme
	switch {
	case opts == nil && runtime.GOOS == "windows":
		// On Windows, if no scheme (nil) is specified, error code 0x12
		// "unsupported or incompatible scheme" will be returned.
		// This is prevented by selecting an appropriate signature
		// scheme based on the curve.
		var h tpm2.Algorithm
		switch curve {
		case elliptic.P224():
			return nil, errors.New("curve P-224 is not supported")
		case elliptic.P256():
			h = tpm2.AlgSHA256
		case elliptic.P384():
			h = tpm2.AlgSHA384
		case elliptic.P521():
			h = tpm2.AlgSHA512
		default:
			return nil, fmt.Errorf("unsupported curve %s", curve)
		}
		scheme = &tpm2.SigScheme{
			Alg:  tpm2.AlgECDSA,
			Hash: h,
		}
	case opts != nil:
		h, err := tpm2.HashToAlgorithm(opts.HashFunc())
		if err != nil {
			return nil, fmt.Errorf("incorrect hash algorithm: %v", err)
		}
		scheme = &tpm2.SigScheme{
			Alg:  tpm2.AlgECDSA,
			Hash: h,
		}
	}

	// https://cs.opensource.google/go/go/+/refs/tags/go1.19.2:src/crypto/ecdsa/ecdsa.go;l=181
	orderBits := curve.Params().N.BitLen()
	orderBytes := (orderBits + 7) / 8
	if len(digest) > orderBytes {
		digest = digest[:orderBytes]
	}
	ret := new(big.Int).SetBytes(digest)
	excess := len(digest)*8 - orderBits
	if excess > 0 {
		ret.Rsh(ret, uint(excess))
	}
	// call ret.FillBytes() here instead of ret.Bytes() to preserve leading zeroes
	// that may have been dropped when converting the digest to an integer
	digest = ret.FillBytes(digest)

	sig, err := tpm2.Sign(rw, key, "", digest, validation, scheme)
	if err != nil {
		return nil, fmt.Errorf("cannot sign: %v", err)
	}
	if sig.ECC == nil {
		return nil, fmt.Errorf("expected ECDSA signature, got: %v", sig.Alg)
	}
	return asn1.Marshal(struct {
		R *big.Int
		S *big.Int
	}{sig.ECC.R, sig.ECC.S})
}

func signRSA(rw io.ReadWriter, key tpmutil.Handle, digest []byte, opts crypto.SignerOpts, validation *tpm2.Ticket) ([]byte, error) {
	h, err := tpm2.HashToAlgorithm(opts.HashFunc())
	if err != nil {
		return nil, fmt.Errorf("incorrect hash algorithm: %v", err)
	}

	scheme := &tpm2.SigScheme{
		Alg:  tpm2.AlgRSASSA,
		Hash: h,
	}

	if pss, ok := opts.(*rsa.PSSOptions); ok {
		if pss.SaltLength != rsa.PSSSaltLengthAuto && pss.SaltLength != rsa.PSSSaltLengthEqualsHash && pss.SaltLength != len(digest) {
			return nil, fmt.Errorf("PSS salt length %d is incorrect, expected rsa.PSSSaltLengthAuto, rsa.PSSSaltLengthEqualsHash or %d", pss.SaltLength, len(digest))
		}
		scheme.Alg = tpm2.AlgRSAPSS
	}

	sig, err := tpm2.Sign(rw, key, "", digest, validation, scheme)
	if err != nil {
		return nil, fmt.Errorf("cannot sign: %v", err)
	}
	if sig.RSA == nil {
		return nil, fmt.Errorf("expected RSA signature, got: %v", sig.Alg)
	}
	return sig.RSA.Signature, nil
}

func (k *wrappedKey20) decrypt(tb tpmBase, ctxt []byte) ([]byte, error) {
	return nil, fmt.Errorf("not implemented")
}

func (k *wrappedKey20) blobs() ([]byte, []byte, error) {
	return k.public, k.blob, nil
}

func (k *wrappedKey20) algorithm() (Algorithm, error) {
	return algorithmFromPublicKeyBytes(k.public)
}

func algorithmFromPublicKeyBytes(public []byte) (Algorithm, error) {
	tpmPub, err := tpm2.DecodePublic(public)
	if err != nil {
		return "", fmt.Errorf("decode public key: %v", err)
	}
	switch tpmPub.Type {
	case tpm2.AlgRSA:
		return RSA, nil
	case tpm2.AlgECC:
		return ECDSA, nil
	default:
		return "", fmt.Errorf("unsupported key type: %v", tpmPub.Type)
	}
}

func ekAuthSession(rwc io.ReadWriter) (tpmutil.Handle, tpm2.AuthCommand, error) {
	sessHandle, _, err := tpm2.StartAuthSession(
		rwc,
		tpm2.HandleNull,  /*tpmKey*/
		tpm2.HandleNull,  /*bindKey*/
		make([]byte, 16), /*nonceCaller*/
		nil,              /*secret*/
		tpm2.SessionPolicy,
		tpm2.AlgNull,
		tpm2.AlgSHA256)
	if err != nil {
		return 0, tpm2.AuthCommand{}, fmt.Errorf("creating session: %v", err)
	}

	if _, _, err := tpm2.PolicySecret(rwc, tpm2.HandleEndorsement, tpm2.AuthCommand{Session: tpm2.HandlePasswordSession, Attributes: tpm2.AttrContinueSession}, sessHandle, nil, nil, nil, 0); err != nil {
		tpm2.FlushContext(rwc, sessHandle)
		return 0, tpm2.AuthCommand{}, fmt.Errorf("tpm2.PolicySecret() failed: %v", err)
	}

	auth := tpm2.AuthCommand{Session: sessHandle, Attributes: tpm2.AttrContinueSession}
	return sessHandle, auth, nil
}
