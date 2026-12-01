package bootstrapping

import (
	"fmt"

	"github.com/cipherflow-fhe/lattigo/core/rlwe"
	"github.com/cipherflow-fhe/lattigo/ring"
	"github.com/cipherflow-fhe/lattigo/schemes/ckks"
)

// xPow2PlusInvStage holds the Montgomery NTT values of F_k = X^k + X^-k at Q0
// and the Montgomery inverses of 2*F_k at the first point of each NTT pair.
type xPow2PlusInvStage struct {
	factor  ring.Poly
	inverse [][]uint64
}

// genXPow2PlusInvNTT generates the CI factors and inverse butterfly multipliers.
func genXPow2PlusInvNTT(ringQ *ring.Ring, stages int) []xPow2PlusInvStage {
	packing := make([]xPow2PlusInvStage, stages)
	poly, factor := ringQ.NewPoly(), ringQ.NewPoly()
	for stage := range packing {
		// A coefficient of one at k in the CI basis represents F_k.
		k := 1 << stage
		for _, coeffs := range poly.Coeffs {
			coeffs[k] = 1
		}
		ringQ.NTT(poly, factor)
		for _, coeffs := range poly.Coeffs {
			coeffs[k] = 0
		}

		entry := &packing[stage]
		entry.factor = ringQ.AtLevel(0).NewPoly()
		ringQ.SubRings[0].MForm(factor.Coeffs[0], entry.factor.Coeffs[0])
		entry.inverse = make([][]uint64, len(factor.Coeffs))
		stride := 2 << stage
		for limb, coeffs := range factor.Coeffs {
			s := ringQ.SubRings[limb]
			q := s.Modulus
			inv := make([]uint64, ringQ.N()/stride)
			// Invert every 2*F_k with one exponentiation by accumulating prefix products.
			product := uint64(1)
			for j := range inv {
				inv[j] = product
				z := coeffs[j*stride]
				product = ring.BRed(product, ring.CRed(z+z, q), q, s.BRedConstant)
			}
			product = ring.ModExp(product, q-2, q)
			for j := len(inv) - 1; j >= 0; j-- {
				inv[j] = ring.MForm(ring.BRed(product, inv[j], q, s.BRedConstant), q, s.BRedConstant)
				z := coeffs[j*stride]
				product = ring.BRed(product, ring.CRed(z+z, q), q, s.BRedConstant)
			}
			entry.inverse[limb] = inv
		}
	}
	return packing
}

func (eval Evaluator) crossRingCIGroupSize(cts []rlwe.Ciphertext) int {
	first := &cts[0]
	if !canPackCI(first) {
		return 1
	}

	capacity := eval.BootstrappingParameters.N() / eval.ResidualParameters.N()
	size := 1
	for size < min(capacity, len(cts)) && canPackCI(&cts[size]) && first.MetaData.Equal(cts[size].MetaData) {
		size++
	}
	return size
}

func canPackCI(ct *rlwe.Ciphertext) bool {
	return ct.Degree() == 1 && ct.Level() == 0 && ct.IsNTT && ct.IsBatched
}

func (eval Evaluator) switchAndPackCIN1ToN2(cts []rlwe.Ciphertext) *rlwe.Ciphertext {
	paramsN2 := eval.BootstrappingParameters
	if len(cts) == 1 {
		ct := eval.switchRingDegreeN1ToN2New(&cts[0])
		ct.LogDimensions = paramsN2.LogMaxDimensions()
		return ct
	}

	group := make([]rlwe.Ciphertext, len(cts))
	for i := range cts {
		group[i] = *eval.switchRingDegreeN1ToN2New(&cts[i])
	}
	packCI(paramsN2.RingQ().AtLevel(0), eval.xPow2PlusInvN2, group)
	group[0].LogDimensions = paramsN2.LogMaxDimensions()
	return &group[0]
}

func (eval Evaluator) switchAndUnpackCIN2ToN1(booted *rlwe.Ciphertext, cts []rlwe.Ciphertext) error {
	dims := cts[0].LogDimensions
	if len(cts) == 1 {
		cts[0] = *eval.switchRingDegreeN2ToN1New(booted)
		cts[0].LogDimensions = dims
		return nil
	}

	paramsN2 := eval.BootstrappingParameters
	paramsN1 := eval.ResidualParameters
	level := booted.Level()
	if level > paramsN1.MaxLevel() {
		return fmt.Errorf("native CI output level %d exceeds the residual maximum %d", level, paramsN1.MaxLevel())
	}

	// Switch to the embedded N1 key before projecting either component.
	switched := ckks.NewCiphertext(paramsN2, 1, level)
	if err := eval.Evaluator.ApplyEvaluationKey(booted, eval.EvkN2ToN1, switched); err != nil {
		return err
	}
	for i := range cts {
		cts[i] = *ckks.NewCiphertext(paramsN1, 1, level)
		*cts[i].MetaData = *switched.MetaData
		cts[i].LogDimensions = dims
	}
	unpackCI(paramsN2.RingQ().AtLevel(level), eval.xPow2PlusInvN2, switched, cts)
	return nil
}

func packCI(ringQ *ring.Ring, packing []xPow2PlusInvStage, cts []rlwe.Ciphertext) {
	// Merge from the smallest extension outward. Missing right subtrees are zero.
	for stage, stride := len(packing)-1, 1; stride < len(cts); stage, stride = stage-1, stride*2 {
		for i := 0; i+stride < len(cts); i += 2 * stride {
			for component := range cts[i].Value {
				ringQ.MulCoeffsMontgomeryThenAdd(cts[i+stride].Value[component], packing[stage].factor, cts[i].Value[component])
			}
		}
	}
}

func unpackCI(ringQ *ring.Ring, packing []xPow2PlusInvStage, ct *rlwe.Ciphertext, cts []rlwe.Ciphertext) {
	n := ringQ.N()
	lastStage := len(packing) - 1
	var scratch []uint64
	if lastStage > 0 {
		scratch = make([]uint64, n)
	}
	for component := range ct.Value {
		for limb, coeffs := range ct.Value[component].Coeffs {
			s := ringQ.SubRings[limb]
			input, output := coeffs, scratch
			for stage, entry := range packing {
				inv := entry.inverse[limb]
				half := len(inv)
				for block, offset := 0, 0; offset < n; block, offset = block+1, offset+2*half {
					var left, right []uint64
					if stage == lastStage {
						if 2*block >= len(cts) {
							break
						}
						left = cts[2*block].Value[component].Coeffs[limb]
						if 2*block+1 < len(cts) {
							right = cts[2*block+1].Value[component].Coeffs[limb]
						}
					} else {
						left = output[offset : offset+half]
						right = output[offset+half : offset+2*half]
					}
					for j := range left {
						// The paired evaluations are A + F_k*B and A - F_k*B.
						even, odd := input[offset+2*j], input[offset+2*j+1]
						sum := ring.CRed(even+odd, s.Modulus)
						left[j] = (sum + (sum&1)*s.Modulus) >> 1
						if right != nil {
							diff := ring.CRed(even+s.Modulus-odd, s.Modulus)
							right[j] = ring.MRed(diff, inv[j], s.Modulus, s.MRedConstant)
						}
					}
				}
				input, output = output, input
			}
		}
	}
}
