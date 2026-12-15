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
	"encoding/binary"
	"fmt"
	"math"
	"unsafe"

	"github.com/cipherflow-fhe/lattigo/core/rlwe"
	"github.com/cipherflow-fhe/lattigo/multiparty"
	"github.com/cipherflow-fhe/lattigo/multiparty/mpbgv"
	"github.com/cipherflow-fhe/lattigo/ring"
	"github.com/cipherflow-fhe/lattigo/schemes/bgv"
	"github.com/cipherflow-fhe/lattigo/utils/sampling"
)

//export CreateBfvRefreshProtocol
func CreateBfvRefreshProtocol(parameterHandle uint64, noiseSigma float64, protocolHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	if !(noiseSigma > 0) || math.IsInf(noiseSigma, 0) || math.IsInf(noiseSigma*noiseSigma, 0) {
		return errorStatus(fmt.Errorf("invalid BFV refresh noise sigma"))
	}
	params := getObject[bgv.Parameters](parameterHandle)
	protocol, err := mpbgv.NewRefreshProtocol(*params, ring.DiscreteGaussian{Sigma: noiseSigma, Bound: 6 * noiseSigma})
	if err != nil {
		return errorStatus(err)
	}
	*protocolHandle = C.uint64_t(insertObject(&protocol))
	return okStatus()
}

//export SampleBfvRefreshCRP
func SampleBfvRefreshCRP(protocolHandle, parameterHandle uint64, seed *byte, sequence uint64, crpHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	input := append([]byte("lattisense/bfv-refresh-crp/v1"), unsafe.Slice(seed, 32)...)
	key := sha256.Sum256(binary.BigEndian.AppendUint64(input, sequence))
	crs, err := sampling.NewKeyedPRNG(key[:])
	if err != nil {
		return errorStatus(err)
	}
	params := getObject[bgv.Parameters](parameterHandle)
	crp := getObject[mpbgv.RefreshProtocol](protocolHandle).SampleCRP(params.MaxLevel(), crs)
	*crpHandle = C.uint64_t(insertObject(&crp))
	return okStatus()
}

//export AllocateBfvRefreshShare
func AllocateBfvRefreshShare(protocolHandle uint64, inputLevel, outputLevel int, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	share := getObject[mpbgv.RefreshProtocol](protocolHandle).AllocateShare(inputLevel, outputLevel)
	*shareHandle = C.uint64_t(insertObject(&share))
	return okStatus()
}

//export GenBfvRefreshShare
func GenBfvRefreshShare(protocolHandle, secretKeyHandle, ciphertextHandle, crpHandle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[mpbgv.RefreshProtocol](protocolHandle)
	sk := getObject[rlwe.SecretKey](secretKeyHandle)
	ct := getObject[rlwe.Ciphertext](ciphertextHandle)
	crp := getObject[multiparty.KeySwitchCRP](crpHandle)
	share := getObject[multiparty.RefreshShare](shareOutHandle)
	if err := protocol.GenShare(sk, ct, *crp, share); err != nil {
		return errorStatus(err)
	}
	return okStatus()
}

//export AggregateBfvRefreshShares
func AggregateBfvRefreshShares(protocolHandle, share1Handle, share2Handle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[mpbgv.RefreshProtocol](protocolHandle)
	share1 := getObject[multiparty.RefreshShare](share1Handle)
	share2 := getObject[multiparty.RefreshShare](share2Handle)
	shareOut := getObject[multiparty.RefreshShare](shareOutHandle)
	if err := protocol.AggregateShares(*share1, *share2, shareOut); err != nil {
		return errorStatus(err)
	}
	return okStatus()
}

//export FinalizeBfvRefresh
func FinalizeBfvRefresh(protocolHandle, parameterHandle, ciphertextHandle, crpHandle, aggregateHandle uint64, outputHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[mpbgv.RefreshProtocol](protocolHandle)
	params := getObject[bgv.Parameters](parameterHandle)
	ct := getObject[rlwe.Ciphertext](ciphertextHandle)
	crp := getObject[multiparty.KeySwitchCRP](crpHandle)
	aggregate := getObject[multiparty.RefreshShare](aggregateHandle)
	out := rlwe.NewCiphertext(params, 1, params.MaxLevel())
	// The BGV refresh backend leaves the output metadata unchanged.
	*out.MetaData = *ct.MetaData
	if err := protocol.Finalize(ct, *crp, *aggregate, out); err != nil {
		return errorStatus(err)
	}
	*outputHandle = C.uint64_t(insertObject(out))
	return okStatus()
}
