package bootstrapping

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cipherflow-fhe/lattigo/core/rlwe"
	"github.com/cipherflow-fhe/lattigo/ring"
)

func TestCIPackingRoundTrip(t *testing.T) {
	const n1 = 32
	for _, stages := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("Stages%d", stages), func(t *testing.T) {
			n2 := n1 << stages
			moduli := []uint64{12289, 65537}
			r1, err := ring.NewRingConjugateInvariant(n1, moduli)
			require.NoError(t, err)
			r2, err := ring.NewRingConjugateInvariant(n2, moduli)
			require.NoError(t, err)
			packing := genXPow2PlusInvNTT(r2, stages)
			for count := 1; count <= n2/n1; count++ {
				want := make([]rlwe.Ciphertext, count)
				got := make([]rlwe.Ciphertext, count)
				for i := range want {
					want[i] = *newCITestCiphertext(t, r1)
					got[i] = *newCITestCiphertext(t, r1)
					for component, poly := range want[i].Value {
						for limb, row := range poly.Coeffs {
							for j := range row {
								row[j] = uint64((i+1)*(j*j+19*j) + 101*limb + 91*component + 1)
								row[j] %= moduli[limb]
							}
						}
						r1.NTT(poly, poly)
					}
				}

				packed := newCITestCiphertext(t, r2)
				// Exercise Q0 packing independently over each prime, then test the
				// inverse on a ciphertext containing both limbs.
				for limb, q := range moduli {
					single, err := ring.NewRingConjugateInvariant(n2, []uint64{q})
					require.NoError(t, err)
					group := make([]rlwe.Ciphertext, count)
					for i := range group {
						group[i] = *newCITestCiphertext(t, single)
						for component, poly := range want[i].Value {
							small := ring.Poly{Coeffs: poly.Coeffs[limb : limb+1]}
							ring.MapSmallDimensionToLargerDimensionNTT(small, group[i].Value[component])
						}
					}
					packCI(single, genXPow2PlusInvNTT(single, stages), group)
					for component, poly := range group[0].Value {
						copy(packed.Value[component].Coeffs[limb], poly.Coeffs[0])
					}
				}
				unpackCI(r2, packing, packed, got)
				for i := range want {
					require.Equal(t, want[i].Value, got[i].Value, "group size %d, ciphertext %d", count, i)
				}
			}
		})
	}
}

func newCITestCiphertext(t *testing.T, r *ring.Ring) *rlwe.Ciphertext {
	t.Helper()
	ct, err := rlwe.NewCiphertextAtLevelFromPoly(r.Level(), []ring.Poly{r.NewPoly(), r.NewPoly()})
	require.NoError(t, err)
	return ct
}
