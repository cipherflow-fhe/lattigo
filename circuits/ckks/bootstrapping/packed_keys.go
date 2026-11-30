package bootstrapping

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/cipherflow-fhe/lattigo/core/rlwe"
	"github.com/cipherflow-fhe/lattigo/schemes/ckks"
)

const PackedKeysMagic = "BTPPK001"

// GenPackedEvaluationKeysTo retains one compressed key at a time and writes
// full-width residues using a seed plus lossless modulus-width packing.
// GaloisKeyWriter receives the single shared bootstrapping secret. It must
// append the complete, ordered packed Galois-key bodies without a new header.
type GaloisKeyWriter func(ckks.Parameters, *rlwe.SecretKey, []uint64, io.Writer) error

// PackedKeyWriters can pre-start bounded key generation under the same skN2.
// Relinearization writes one packed RLK body; Galois writes the ordered GLKs.
type PackedKeyWriters struct {
	Galois          GaloisKeyWriter
	Prepare         func(ckks.Parameters, *rlwe.SecretKey, []uint64) error
	Relinearization func(ckks.Parameters, *rlwe.SecretKey, io.Writer) error
	Observe         func(string, time.Duration)
}

func (p Parameters) GenPackedEvaluationKeysTo(sk *rlwe.SecretKey, dst io.Writer) error {
	return p.GenPackedEvaluationKeysToWithGalois(sk, dst, nil)
}

func (p Parameters) GenPackedEvaluationKeysToWithGalois(sk *rlwe.SecretKey, dst io.Writer, external GaloisKeyWriter) error {
	return p.GenPackedEvaluationKeysToWithWriters(sk, dst, PackedKeyWriters{Galois: external})
}

func (p Parameters) GenPackedEvaluationKeysToWithWriters(sk *rlwe.SecretKey, dst io.Writer, writers PackedKeyWriters) error {
	w := bufio.NewWriterSize(dst, 64*1024)
	params := p.BootstrappingParameters.Parameters
	if err := rlwe.WritePackedParameters(w, PackedKeysMagic, params); err != nil {
		return err
	}
	var generate func(*rlwe.SecretKey) error
	if writers.Galois != nil {
		generate = func(shared *rlwe.SecretKey) error {
			if err := w.Flush(); err != nil {
				return err
			}
			return writers.Galois(p.BootstrappingParameters, shared, p.evaluationGaloisElements(), w)
		}
	}
	var prepare, relinearization func(*rlwe.SecretKey) error
	if writers.Prepare != nil {
		prepare = func(shared *rlwe.SecretKey) error {
			return writers.Prepare(p.BootstrappingParameters, shared, p.evaluationGaloisElements())
		}
	}
	if writers.Relinearization != nil {
		relinearization = func(shared *rlwe.SecretKey) error {
			if err := w.Flush(); err != nil {
				return err
			}
			if err := writers.Relinearization(p.BootstrappingParameters, shared, w); err != nil {
				return err
			}
			return binary.Write(w, binary.LittleEndian, uint32(len(p.evaluationGaloisElements())))
		}
	}
	_, err := p.genEvaluationKeysPrepared(sk, func(slot int, object io.WriterTo) error {
		if slot < 6 {
			if object == nil {
				return w.WriteByte(0)
			}
			if err := w.WriteByte(1); err != nil {
				return err
			}
			return rlwe.WritePackedEvaluationKey(w, params, object.(*rlwe.EvaluationKey))
		}
		if slot == 6 {
			if err := rlwe.WritePackedEvaluationKey(w, params, &object.(*rlwe.RelinearizationKey).EvaluationKey); err != nil {
				return err
			}
			return binary.Write(w, binary.LittleEndian, uint32(len(p.evaluationGaloisElements())))
		}
		if err := rlwe.WritePackedGaloisKey(w, params, object.(*rlwe.GaloisKey)); err != nil {
			return err
		}
		return w.Flush()
	}, generate, writers.Observe, prepare, relinearization, rlwe.EvaluationKeyParameters{Compressed: true})
	if err != nil {
		return err
	}
	return w.Flush()
}

func UnmarshalPackedEvaluationKeys(data []byte) (*EvaluationKeys, error) {
	r := bytes.NewReader(data)
	params, err := rlwe.ReadPackedParameters(r, PackedKeysMagic)
	if err != nil {
		return nil, err
	}
	keys := new(EvaluationKeys)
	for _, target := range []**rlwe.EvaluationKey{&keys.EvkN1ToN2, &keys.EvkN2ToN1, &keys.EvkRealToCmplx, &keys.EvkCmplxToReal, &keys.EvkDenseToSparse, &keys.EvkSparseToDense} {
		flag, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if flag > 1 {
			return nil, fmt.Errorf("invalid packed bootstrap key flag")
		}
		if flag == 1 {
			if *target, err = rlwe.ReadPackedEvaluationKey(r, params); err != nil {
				return nil, err
			}
		}
	}
	keys.MemEvaluationKeySet, err = rlwe.ReadPackedKeySetBody(r, params)
	if err == nil && r.Len() != 0 {
		return nil, fmt.Errorf("packed bootstrap keys have trailing bytes")
	}
	return keys, err
}
