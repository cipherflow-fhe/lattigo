package main

/*
#include <stdint.h>

#ifndef GO_SDK_ERROR_STATUS_DEFINED
#define GO_SDK_ERROR_STATUS_DEFINED
typedef struct ErrorStatus {
    int code;
    char* message;
} ErrorStatus;
#endif
*/
import "C"

import (
	"crypto/sha256"
	"fmt"
	"math"
	"unsafe"

	"github.com/cipherflow-fhe/lattigo/core/rlwe"
	"github.com/cipherflow-fhe/lattigo/multiparty"
	"github.com/cipherflow-fhe/lattigo/ring"
	"github.com/cipherflow-fhe/lattigo/utils/sampling"
)

//export CreateZeroSecretKey
func CreateZeroSecretKey(parameterHandle uint64, secretKeyHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	secretKey := rlwe.NewSecretKey(getObjectAs[rlwe.ParameterProvider](parameterHandle))
	*secretKeyHandle = C.uint64_t(insertObject(secretKey))
	return okStatus()
}

//export CreatePublicKeyProtocol
func CreatePublicKeyProtocol(parameterHandle uint64, protocolHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	params := getObjectAs[rlwe.ParameterProvider](parameterHandle)
	protocol := multiparty.NewPublicKeyGenProtocol(params)
	*protocolHandle = C.uint64_t(insertObject(&protocol))
	return okStatus()
}

//export SamplePublicKeyGenCRP
func SamplePublicKeyGenCRP(protocolHandle uint64, seed *byte, crpHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.PublicKeyGenProtocol](protocolHandle)
	key := unsafe.Slice(seed, 32)
	derived := sha256.Sum256(append([]byte("lattisense/ckg-crp/v1"), key...))
	crs, err := sampling.NewKeyedPRNG(derived[:])
	if err != nil {
		return errorStatus(err)
	}
	crp := protocol.SampleCRP(crs)
	*crpHandle = C.uint64_t(insertObject(&crp))
	return okStatus()
}

//export AllocatePublicKeyGenShare
func AllocatePublicKeyGenShare(protocolHandle uint64, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	share := getObject[multiparty.PublicKeyGenProtocol](protocolHandle).AllocateShare()
	*shareHandle = C.uint64_t(insertObject(&share))
	return okStatus()
}

//export GenPublicKeyGenShare
func GenPublicKeyGenShare(protocolHandle, secretKeyHandle, crpHandle, shareHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	getObject[multiparty.PublicKeyGenProtocol](protocolHandle).GenShare(
		getObject[rlwe.SecretKey](secretKeyHandle),
		*getObject[multiparty.PublicKeyGenCRP](crpHandle),
		getObject[multiparty.PublicKeyGenShare](shareHandle),
	)
	return okStatus()
}

//export AggregatePublicKeyGenShares
func AggregatePublicKeyGenShares(protocolHandle, share1Handle, share2Handle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	getObject[multiparty.PublicKeyGenProtocol](protocolHandle).AggregateShares(
		*getObject[multiparty.PublicKeyGenShare](share1Handle),
		*getObject[multiparty.PublicKeyGenShare](share2Handle),
		getObject[multiparty.PublicKeyGenShare](shareOutHandle),
	)
	return okStatus()
}

//export GenCollectivePublicKey
func GenCollectivePublicKey(protocolHandle, parameterHandle, shareHandle, crpHandle uint64, publicKeyHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	pk := rlwe.NewPublicKey(getObjectAs[rlwe.ParameterProvider](parameterHandle))
	getObject[multiparty.PublicKeyGenProtocol](protocolHandle).GenPublicKey(
		*getObject[multiparty.PublicKeyGenShare](shareHandle),
		*getObject[multiparty.PublicKeyGenCRP](crpHandle), pk,
	)
	*publicKeyHandle = C.uint64_t(insertObject(pk))
	return okStatus()
}

//export SerializePublicKeyGenShare
func SerializePublicKeyGenShare(shareHandle uint64, rawData **byte, length, dataHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	data, err := getObject[multiparty.PublicKeyGenShare](shareHandle).MarshalBinary()
	if err != nil {
		return errorStatus(err)
	}
	*rawData = unsafe.SliceData(data)
	*length = C.uint64_t(len(data))
	*dataHandle = C.uint64_t(insertObject(data))
	return okStatus()
}

//export DeserializePublicKeyGenShare
func DeserializePublicKeyGenShare(rawData *byte, length C.uint64_t, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	status = okStatus()
	defer recoverStatus(&status)

	if rawData == nil && length != 0 {
		return errorStatus(fmt.Errorf("public key generation share data is nil"))
	}

	var data []byte
	if length != 0 {
		data = unsafe.Slice(rawData, int(length))
	}

	share := new(multiparty.PublicKeyGenShare)
	if err := share.UnmarshalBinary(data); err != nil {
		return errorStatus(err)
	}
	*shareHandle = C.uint64_t(insertObject(share))
	return status
}

//export CreateKeySwitchProtocol
func CreateKeySwitchProtocol(parameterHandle uint64, sigma float64, protocolHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	params := getObjectAs[rlwe.ParameterProvider](parameterHandle)
	protocol, err := multiparty.NewKeySwitchProtocol(params, ring.DiscreteGaussian{Sigma: sigma})
	if err != nil {
		return errorStatus(err)
	}
	*protocolHandle = C.uint64_t(insertObject(&protocol))
	return okStatus()
}

//export AllocateKeySwitchShare
func AllocateKeySwitchShare(protocolHandle uint64, level int, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	share := getObject[multiparty.KeySwitchProtocol](protocolHandle).AllocateShare(level)
	*shareHandle = C.uint64_t(insertObject(&share))
	return okStatus()
}

//export GenKeySwitchShare
func GenKeySwitchShare(protocolHandle, secretKeyInHandle, secretKeyOutHandle, ciphertextHandle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.KeySwitchProtocol](protocolHandle)
	skIn := getObject[rlwe.SecretKey](secretKeyInHandle)
	skOut := getObject[rlwe.SecretKey](secretKeyOutHandle)
	ct := getObject[rlwe.Ciphertext](ciphertextHandle)
	share := getObject[multiparty.KeySwitchShare](shareOutHandle)
	if ct.MetaData == nil || ct.Degree() != 1 || ct.IsMontgomery || ct.IsRingT {
		return errorStatus(fmt.Errorf("key switch requires a degree-one non-Montgomery RingQ ciphertext"))
	}
	protocol.GenShare(skIn, skOut, ct, share)
	return okStatus()
}

//export AggregateKeySwitchShares
func AggregateKeySwitchShares(protocolHandle, share1Handle, share2Handle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.KeySwitchProtocol](protocolHandle)
	share1 := getObject[multiparty.KeySwitchShare](share1Handle)
	share2 := getObject[multiparty.KeySwitchShare](share2Handle)
	shareOut := getObject[multiparty.KeySwitchShare](shareOutHandle)
	if err := protocol.AggregateShares(*share1, *share2, shareOut); err != nil {
		return errorStatus(err)
	}
	return okStatus()
}

//export FinalizeKeySwitch
func FinalizeKeySwitch(protocolHandle, ciphertextInHandle, aggregateHandle, ciphertextOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.KeySwitchProtocol](protocolHandle)
	ct := getObject[rlwe.Ciphertext](ciphertextInHandle)
	aggregate := getObject[multiparty.KeySwitchShare](aggregateHandle)
	out := getObject[rlwe.Ciphertext](ciphertextOutHandle)
	protocol.KeySwitch(ct, *aggregate, out)
	return okStatus()
}

//export CreatePublicKeySwitchProtocol
func CreatePublicKeySwitchProtocol(parameterHandle uint64, sigma float64, protocolHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	params := getObjectAs[rlwe.ParameterProvider](parameterHandle).GetRLWEParameters()
	if !(sigma > 0) || math.IsInf(sigma, 0) {
		return errorStatus(fmt.Errorf("collective output noise sigma must be positive and finite"))
	}
	protocol, err := multiparty.NewPublicKeySwitchProtocol(params, ring.DiscreteGaussian{Sigma: sigma, Bound: 6 * sigma})
	if err != nil {
		return errorStatus(err)
	}
	*protocolHandle = C.uint64_t(insertObject(&protocol))
	return okStatus()
}

//export AllocatePublicKeySwitchShare
func AllocatePublicKeySwitchShare(protocolHandle uint64, level int, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	share := getObject[multiparty.PublicKeySwitchProtocol](protocolHandle).AllocateShare(level)
	*shareHandle = C.uint64_t(insertObject(&share))
	return okStatus()
}

//export GenPublicKeySwitchShare
func GenPublicKeySwitchShare(protocolHandle, secretKeyHandle, recipientKeyHandle, ciphertextHandle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.PublicKeySwitchProtocol](protocolHandle)
	sk := getObject[rlwe.SecretKey](secretKeyHandle)
	pk := getObject[rlwe.PublicKey](recipientKeyHandle)
	ct := getObject[rlwe.Ciphertext](ciphertextHandle)
	share := getObject[multiparty.PublicKeySwitchShare](shareOutHandle)
	if ct.MetaData == nil || ct.Degree() != 1 || ct.IsMontgomery || ct.IsRingT {
		return errorStatus(fmt.Errorf("public key switch requires a degree-one non-Montgomery RingQ ciphertext"))
	}
	protocol.GenShare(sk, pk, ct, share)
	return okStatus()
}

//export AggregatePublicKeySwitchShares
func AggregatePublicKeySwitchShares(protocolHandle, share1Handle, share2Handle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.PublicKeySwitchProtocol](protocolHandle)
	share1 := getObject[multiparty.PublicKeySwitchShare](share1Handle)
	share2 := getObject[multiparty.PublicKeySwitchShare](share2Handle)
	shareOut := getObject[multiparty.PublicKeySwitchShare](shareOutHandle)
	if err := protocol.AggregateShares(*share1, *share2, shareOut); err != nil {
		return errorStatus(err)
	}
	return okStatus()
}

//export FinalizePublicKeySwitch
func FinalizePublicKeySwitch(protocolHandle, ciphertextInHandle, aggregateHandle, ciphertextOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.PublicKeySwitchProtocol](protocolHandle)
	ct := getObject[rlwe.Ciphertext](ciphertextInHandle)
	aggregate := getObject[multiparty.PublicKeySwitchShare](aggregateHandle)
	out := getObject[rlwe.Ciphertext](ciphertextOutHandle)
	protocol.KeySwitch(ct, *aggregate, out)
	return okStatus()
}

//export SerializeKeySwitchShare
func SerializeKeySwitchShare(shareHandle uint64, rawData **byte, length, dataHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	data, err := getObject[multiparty.KeySwitchShare](shareHandle).MarshalBinary()
	if err != nil {
		return errorStatus(err)
	}
	*rawData = unsafe.SliceData(data)
	*length = C.uint64_t(len(data))
	*dataHandle = C.uint64_t(insertObject(data))
	return okStatus()
}

//export DeserializeKeySwitchShare
func DeserializeKeySwitchShare(rawData *byte, length C.uint64_t, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	status = okStatus()
	defer recoverStatus(&status)

	if rawData == nil && length != 0 {
		return errorStatus(fmt.Errorf("key switch share data is nil"))
	}

	var data []byte
	if length != 0 {
		data = unsafe.Slice(rawData, int(length))
	}

	share := new(multiparty.KeySwitchShare)
	if err := share.UnmarshalBinary(data); err != nil {
		return errorStatus(err)
	}
	*shareHandle = C.uint64_t(insertObject(share))
	return status
}

//export SerializePublicKeySwitchShare
func SerializePublicKeySwitchShare(shareHandle uint64, rawData **byte, length, dataHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	data, err := getObject[multiparty.PublicKeySwitchShare](shareHandle).MarshalBinary()
	if err != nil {
		return errorStatus(err)
	}
	*rawData = unsafe.SliceData(data)
	*length = C.uint64_t(len(data))
	*dataHandle = C.uint64_t(insertObject(data))
	return okStatus()
}

//export DeserializePublicKeySwitchShare
func DeserializePublicKeySwitchShare(rawData *byte, length C.uint64_t, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	status = okStatus()
	defer recoverStatus(&status)

	if rawData == nil && length != 0 {
		return errorStatus(fmt.Errorf("public key switch share data is nil"))
	}

	var data []byte
	if length != 0 {
		data = unsafe.Slice(rawData, int(length))
	}

	share := new(multiparty.PublicKeySwitchShare)
	if err := share.UnmarshalBinary(data); err != nil {
		return errorStatus(err)
	}
	*shareHandle = C.uint64_t(insertObject(share))
	return status
}

//export SerializeRefreshShare
func SerializeRefreshShare(shareHandle uint64, rawData **byte, length, dataHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	data, err := getObject[multiparty.RefreshShare](shareHandle).MarshalBinary()
	if err != nil {
		return errorStatus(err)
	}
	*rawData = unsafe.SliceData(data)
	*length = C.uint64_t(len(data))
	*dataHandle = C.uint64_t(insertObject(data))
	return okStatus()
}

//export DeserializeRefreshShare
func DeserializeRefreshShare(rawData *byte, length C.uint64_t, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	if rawData == nil && length != 0 {
		return errorStatus(fmt.Errorf("refresh share data is nil"))
	}
	share := new(multiparty.RefreshShare)
	if err := share.UnmarshalBinary(unsafe.Slice(rawData, int(length))); err != nil {
		return errorStatus(err)
	}
	*shareHandle = C.uint64_t(insertObject(share))
	return okStatus()
}

//export CreateRelinKeyProtocol
func CreateRelinKeyProtocol(parameterHandle uint64, protocolHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := multiparty.NewRelinearizationKeyGenProtocol(getObjectAs[rlwe.ParameterProvider](parameterHandle))
	*protocolHandle = C.uint64_t(insertObject(&protocol))
	return okStatus()
}

//export SampleRelinKeyGenCRP
func SampleRelinKeyGenCRP(protocolHandle uint64, seed *byte, crpHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	key := unsafe.Slice(seed, 32)
	derived := sha256.Sum256(append([]byte("lattisense/rkg-crp/v1"), key...))
	crs, err := sampling.NewKeyedPRNG(derived[:])
	if err != nil {
		return errorStatus(err)
	}
	protocol := getObject[multiparty.RelinearizationKeyGenProtocol](protocolHandle)
	crp := protocol.SampleCRP(crs)
	*crpHandle = C.uint64_t(insertObject(&crp))
	return okStatus()
}

//export AllocateRelinKeyGenShares
func AllocateRelinKeyGenShares(protocolHandle uint64, ephemeralHandle, roundOneHandle, roundTwoHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.RelinearizationKeyGenProtocol](protocolHandle)
	ephemeral, roundOne, roundTwo := protocol.AllocateShare()
	// Store a consumable key slot, not a serializable SecretKey handle.
	*ephemeralHandle = C.uint64_t(insertObject(&ephemeral))
	*roundOneHandle = C.uint64_t(insertObject(&roundOne))
	*roundTwoHandle = C.uint64_t(insertObject(&roundTwo))
	return okStatus()
}

//export GenRelinKeyGenShareRoundOne
func GenRelinKeyGenShareRoundOne(protocolHandle, secretKeyHandle, crpHandle, ephemeralHandle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.RelinearizationKeyGenProtocol](protocolHandle)
	sk := getObject[rlwe.SecretKey](secretKeyHandle)
	crp := getObject[multiparty.RelinearizationKeyGenCRP](crpHandle)
	ephemeral := getObject[*rlwe.SecretKey](ephemeralHandle)
	out := getObject[multiparty.RelinearizationKeyGenShare](shareOutHandle)
	if *ephemeral == nil || out.Degree() != 1 {
		return errorStatus(fmt.Errorf("invalid relinearization key generation round-one state"))
	}
	protocol.GenShareRoundOne(sk, *crp, *ephemeral, out)
	return okStatus()
}

//export GenRelinKeyGenShareRoundTwo
func GenRelinKeyGenShareRoundTwo(protocolHandle, secretKeyHandle, ephemeralHandle, roundOneHandle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.RelinearizationKeyGenProtocol](protocolHandle)
	sk := getObject[rlwe.SecretKey](secretKeyHandle)
	ephemeral := getObject[*rlwe.SecretKey](ephemeralHandle)
	roundOne := getObject[multiparty.RelinearizationKeyGenShare](roundOneHandle)
	out := getObject[multiparty.RelinearizationKeyGenShare](shareOutHandle)
	if *ephemeral == nil || roundOne.Degree() != 1 || out.Degree() != 0 {
		return errorStatus(fmt.Errorf("invalid relinearization key generation round-two state"))
	}
	key := *ephemeral
	*ephemeral = nil
	protocol.GenShareRoundTwo(key, sk, *roundOne, out)
	return okStatus()
}

//export AggregateRelinKeyGenShares
func AggregateRelinKeyGenShares(protocolHandle, share1Handle, share2Handle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	getObject[multiparty.RelinearizationKeyGenProtocol](protocolHandle).AggregateShares(
		*getObject[multiparty.RelinearizationKeyGenShare](share1Handle),
		*getObject[multiparty.RelinearizationKeyGenShare](share2Handle),
		getObject[multiparty.RelinearizationKeyGenShare](shareOutHandle),
	)
	return okStatus()
}

//export GenCollectiveRelinKey
func GenCollectiveRelinKey(protocolHandle, parameterHandle, roundOneHandle, roundTwoHandle uint64, relinKeyHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.RelinearizationKeyGenProtocol](protocolHandle)
	roundOne := getObject[multiparty.RelinearizationKeyGenShare](roundOneHandle)
	roundTwo := getObject[multiparty.RelinearizationKeyGenShare](roundTwoHandle)
	if roundOne.Degree() != 1 || roundTwo.Degree() != 0 {
		return errorStatus(fmt.Errorf("invalid relinearization key generation aggregates"))
	}
	// The Lattigo defaults match SampleCRP and AllocateShare and produce an uncompressed key.
	key := rlwe.NewRelinearizationKey(getObjectAs[rlwe.ParameterProvider](parameterHandle))
	protocol.GenRelinearizationKey(*roundOne, *roundTwo, key)
	*relinKeyHandle = C.uint64_t(insertObject(key))
	return okStatus()
}

//export SerializeRelinKeyGenShare
func SerializeRelinKeyGenShare(shareHandle uint64, rawData **byte, length, dataHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	data, err := getObject[multiparty.RelinearizationKeyGenShare](shareHandle).MarshalBinary()
	if err != nil {
		return errorStatus(err)
	}
	*rawData = unsafe.SliceData(data)
	*length = C.uint64_t(len(data))
	*dataHandle = C.uint64_t(insertObject(data))
	return okStatus()
}

//export DeserializeRelinKeyGenShare
func DeserializeRelinKeyGenShare(rawData *byte, length C.uint64_t, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	if rawData == nil && length != 0 {
		return errorStatus(fmt.Errorf("relinearization key generation share data is nil"))
	}
	share := new(multiparty.RelinearizationKeyGenShare)
	if err := share.UnmarshalBinary(unsafe.Slice(rawData, int(length))); err != nil {
		return errorStatus(err)
	}
	*shareHandle = C.uint64_t(insertObject(share))
	return okStatus()
}

//export CreateGaloisKeyProtocol
func CreateGaloisKeyProtocol(parameterHandle uint64, protocolHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	params := getObjectAs[rlwe.ParameterProvider](parameterHandle)
	protocol := multiparty.NewGaloisKeyGenProtocol(params)
	*protocolHandle = C.uint64_t(insertObject(&protocol))
	return okStatus()
}

//export SampleGaloisKeyGenCRP
func SampleGaloisKeyGenCRP(protocolHandle uint64, seed *byte, crpHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.GaloisKeyGenProtocol](protocolHandle)
	key := unsafe.Slice(seed, 32)
	derived := sha256.Sum256(append([]byte("lattisense/gkg-crp/v1"), key...))
	crs, err := sampling.NewKeyedPRNG(derived[:])
	if err != nil {
		return errorStatus(err)
	}
	crp := protocol.SampleCRP(crs)
	*crpHandle = C.uint64_t(insertObject(&crp))
	return okStatus()
}

//export AllocateGaloisKeyGenShare
func AllocateGaloisKeyGenShare(protocolHandle uint64, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	share := getObject[multiparty.GaloisKeyGenProtocol](protocolHandle).AllocateShare()
	*shareHandle = C.uint64_t(insertObject(&share))
	return okStatus()
}

//export GenGaloisKeyGenShare
func GenGaloisKeyGenShare(protocolHandle, secretKeyHandle, galoisElement, crpHandle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.GaloisKeyGenProtocol](protocolHandle)
	sk := getObject[rlwe.SecretKey](secretKeyHandle)
	crp := getObject[multiparty.GaloisKeyGenCRP](crpHandle)
	out := getObject[multiparty.GaloisKeyGenShare](shareOutHandle)
	if err := protocol.GenShare(sk, galoisElement, *crp, out); err != nil {
		return errorStatus(err)
	}
	return okStatus()
}

//export AggregateGaloisKeyGenShares
func AggregateGaloisKeyGenShares(protocolHandle, share1Handle, share2Handle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.GaloisKeyGenProtocol](protocolHandle)
	share1 := getObject[multiparty.GaloisKeyGenShare](share1Handle)
	share2 := getObject[multiparty.GaloisKeyGenShare](share2Handle)
	out := getObject[multiparty.GaloisKeyGenShare](shareOutHandle)
	if err := protocol.AggregateShares(*share1, *share2, out); err != nil {
		return errorStatus(err)
	}
	return okStatus()
}

//export GenCollectiveGaloisKey
func GenCollectiveGaloisKey(protocolHandle, parameterHandle, shareHandle, crpHandle uint64, galoisKeyHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[multiparty.GaloisKeyGenProtocol](protocolHandle)
	key := rlwe.NewGaloisKey(getObjectAs[rlwe.ParameterProvider](parameterHandle))
	share := getObject[multiparty.GaloisKeyGenShare](shareHandle)
	crp := getObject[multiparty.GaloisKeyGenCRP](crpHandle)
	if err := protocol.GenGaloisKey(*share, *crp, key); err != nil {
		return errorStatus(err)
	}
	*galoisKeyHandle = C.uint64_t(insertObject(key))
	return okStatus()
}

//export SerializeGaloisKeyGenShare
func SerializeGaloisKeyGenShare(shareHandle uint64, rawData **byte, length, dataHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	data, err := getObject[multiparty.GaloisKeyGenShare](shareHandle).MarshalBinary()
	if err != nil {
		return errorStatus(err)
	}
	*rawData = unsafe.SliceData(data)
	*length = C.uint64_t(len(data))
	*dataHandle = C.uint64_t(insertObject(data))
	return okStatus()
}

//export DeserializeGaloisKeyGenShare
func DeserializeGaloisKeyGenShare(rawData *byte, length C.uint64_t, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	if rawData == nil && length != 0 {
		return errorStatus(fmt.Errorf("Galois key generation share data is nil"))
	}
	share := new(multiparty.GaloisKeyGenShare)
	if err := share.UnmarshalBinary(unsafe.Slice(rawData, int(length))); err != nil {
		return errorStatus(err)
	}
	*shareHandle = C.uint64_t(insertObject(share))
	return okStatus()
}

//export GetGaloisElementsForRotations
func GetGaloisElementsForRotations(parameterHandle uint64, rotations *C.int32_t, rotationCount int, includeConjugation bool, galoisElements *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	params := getObjectAs[rlwe.ParameterProvider](parameterHandle).GetRLWEParameters()
	steps := unsafe.Slice(rotations, rotationCount)
	count := rotationCount
	if includeConjugation {
		count++
	}
	elements := unsafe.Slice(galoisElements, count)
	for i, step := range steps {
		elements[i] = C.uint64_t(params.GaloisElement(int(step)))
	}
	if includeConjugation {
		elements[rotationCount] = C.uint64_t(params.GaloisElementOrderTwoOrthogonalSubgroup())
	}
	return okStatus()
}
