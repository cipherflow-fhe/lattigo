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
	"github.com/cipherflow-fhe/lattigo/multiparty/mpckks"
	"github.com/cipherflow-fhe/lattigo/ring"
	"github.com/cipherflow-fhe/lattigo/schemes/ckks"
	"github.com/cipherflow-fhe/lattigo/utils/sampling"
)

//export GetCkksMinimumLevelForRefresh
func GetCkksMinimumLevelForRefresh(parameterHandle uint64, scale float64, count int, minLevel *C.int, logBound *uint) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	if !(scale >= 1) || math.IsInf(scale, 0) {
		return errorStatus(fmt.Errorf("CKKS refresh scale must be finite and at least one"))
	}
	if count < 2 {
		return errorStatus(fmt.Errorf("CKKS refresh requires at least two parties"))
	}
	params := getObject[ckks.Parameters](parameterHandle)
	level, bound, ok := mpckks.GetMinimumLevelForRefresh(128, rlwe.NewScale(scale), count, params.Q())
	if !ok {
		return errorStatus(fmt.Errorf("CKKS modulus chain is too short for refresh at this scale and party count"))
	}
	*minLevel = C.int(level)
	*logBound = bound
	return okStatus()
}

//export CreateCkksRefreshProtocol
func CreateCkksRefreshProtocol(parameterHandle uint64, noiseSigma float64, protocolHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	if !(noiseSigma > 0) || math.IsInf(noiseSigma, 0) || math.IsInf(noiseSigma*noiseSigma, 0) {
		return errorStatus(fmt.Errorf("invalid CKKS refresh noise sigma"))
	}
	params := getObject[ckks.Parameters](parameterHandle)
	noise := ring.DiscreteGaussian{Sigma: noiseSigma, Bound: 6 * noiseSigma}
	// Plain refresh has no FFT transform; only the default output scale must fit this precision.
	protocol, err := mpckks.NewRefreshProtocol(*params, rlwe.ScalePrecision, noise)
	if err != nil {
		return errorStatus(err)
	}
	*protocolHandle = C.uint64_t(insertObject(&protocol))
	return okStatus()
}

//export SampleCkksRefreshCRP
func SampleCkksRefreshCRP(protocolHandle, parameterHandle uint64, seed *byte, sequence uint64, crpHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	input := append([]byte("lattisense/ckks-refresh-crp/v1"), unsafe.Slice(seed, 32)...)
	key := sha256.Sum256(binary.BigEndian.AppendUint64(input, sequence))
	crs, err := sampling.NewKeyedPRNG(key[:])
	if err != nil {
		return errorStatus(err)
	}
	params := getObject[ckks.Parameters](parameterHandle)
	crp := getObject[mpckks.RefreshProtocol](protocolHandle).SampleCRP(params.MaxLevel(), crs)
	*crpHandle = C.uint64_t(insertObject(&crp))
	return okStatus()
}

//export AllocateCkksRefreshShare
func AllocateCkksRefreshShare(protocolHandle uint64, inputLevel, outputLevel int, shareHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	share := getObject[mpckks.RefreshProtocol](protocolHandle).AllocateShare(inputLevel, outputLevel)
	*shareHandle = C.uint64_t(insertObject(&share))
	return okStatus()
}

//export GenCkksRefreshShare
func GenCkksRefreshShare(protocolHandle, secretKeyHandle, ciphertextHandle, crpHandle, shareOutHandle uint64, logBound uint) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[mpckks.RefreshProtocol](protocolHandle)
	sk := getObject[rlwe.SecretKey](secretKeyHandle)
	ct := getObject[rlwe.Ciphertext](ciphertextHandle)
	crp := getObject[multiparty.KeySwitchCRP](crpHandle)
	share := getObject[multiparty.RefreshShare](shareOutHandle)
	if err := protocol.GenShare(sk, logBound, ct, *crp, share); err != nil {
		return errorStatus(err)
	}
	return okStatus()
}

//export AggregateCkksRefreshShares
func AggregateCkksRefreshShares(protocolHandle, share1Handle, share2Handle, shareOutHandle uint64) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[mpckks.RefreshProtocol](protocolHandle)
	share1 := getObject[multiparty.RefreshShare](share1Handle)
	share2 := getObject[multiparty.RefreshShare](share2Handle)
	shareOut := getObject[multiparty.RefreshShare](shareOutHandle)
	if err := protocol.AggregateShares(share1, share2, shareOut); err != nil {
		return errorStatus(err)
	}
	return okStatus()
}

//export FinalizeCkksRefresh
func FinalizeCkksRefresh(protocolHandle, parameterHandle, ciphertextHandle, crpHandle, aggregateHandle uint64, outputHandle *C.uint64_t) (status C.ErrorStatus) {
	defer recoverStatus(&status)
	protocol := getObject[mpckks.RefreshProtocol](protocolHandle)
	params := getObject[ckks.Parameters](parameterHandle)
	ct := getObject[rlwe.Ciphertext](ciphertextHandle)
	crp := getObject[multiparty.KeySwitchCRP](crpHandle)
	aggregate := getObject[multiparty.RefreshShare](aggregateHandle)
	out := rlwe.NewCiphertext(params, 1, params.MaxLevel())
	if err := protocol.Finalize(ct, *crp, *aggregate, out); err != nil {
		return errorStatus(err)
	}
	*outputHandle = C.uint64_t(insertObject(out))
	return okStatus()
}
