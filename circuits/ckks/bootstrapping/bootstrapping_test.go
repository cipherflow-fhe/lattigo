package bootstrapping

import (
	"flag"
	"math"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cipherflow-fhe/lattigo/core/rlwe"
	"github.com/cipherflow-fhe/lattigo/ring"
	"github.com/cipherflow-fhe/lattigo/schemes/ckks"
	"github.com/cipherflow-fhe/lattigo/utils"
	"github.com/cipherflow-fhe/lattigo/utils/sampling"
)

var flagLongTest = flag.Bool("long", false, "run the long test suite (all parameters + secure bootstrapping). Overrides -short and requires -timeout=0.")
var flagTestAllParams = flag.Bool("allparams", false, "test the bootstrapping with all default parameters. Can be combined with -long.")
var printPrecisionStats = flag.Bool("print-precision", false, "print precision stats")

var testPrec45 = ckks.ParametersLiteral{
	LogN:            10,
	LogQ:            []int{60, 40},
	LogP:            []int{61},
	LogDefaultScale: 40,
}

func TestAllParameters(t *testing.T) {
	if !*flagTestAllParams {
		t.Skip("this test is ran only with -allparams flag")
	}

	for _, paramSet := range slices.Concat(DefaultParametersDense, DefaultParametersSparse) {

		residualParams := paramSet.SchemeParams
		btpParamsLit := paramSet.BootstrappingParams

		if !*flagLongTest {
			residualParams.LogN = 12
			btpParamsLit.LogN = utils.Pointy(residualParams.LogN)
		}

		params, err := ckks.NewParametersFromLiteral(residualParams)
		require.Nil(t, err)

		btpParams, err := NewParametersFromLiteral(params, btpParamsLit)
		require.Nil(t, err)

		sk := rlwe.NewKeyGenerator(btpParams.BootstrappingParameters).GenSecretKeyNew()

		btpKeys, _, err := btpParams.GenEvaluationKeys(sk)
		require.NoError(t, err)

		evaluator, err := NewEvaluator(btpParams, btpKeys)
		require.NoError(t, err)

		ecd := ckks.NewEncoder(params)
		enc := rlwe.NewEncryptor(params, sk)
		dec := rlwe.NewDecryptor(params, sk)

		values := make([]complex128, params.MaxSlots())
		for i := range values {
			values[i] = sampling.RandComplex128(-1, 1)
		}

		values[0] = complex(0.9238795325112867, 0.3826834323650898)
		values[1] = complex(0.9238795325112867, 0.3826834323650898)
		if len(values) > 2 {
			values[2] = complex(0.9238795325112867, 0.3826834323650898)
			values[3] = complex(0.9238795325112867, 0.3826834323650898)
		}

		plaintext := ckks.NewPlaintext(params, 0)
		ecd.Encode(values, plaintext)

		ctQ0, err := enc.EncryptNew(plaintext)
		require.NoError(t, err)

		// Checks that the input ciphertext is at the level 0
		require.True(t, ctQ0.Level() == 0)

		// Bootstrapps the ciphertext
		ctQL, err := evaluator.Bootstrap(ctQ0)
		require.NoError(t, err)

		// Checks that the output ciphertext is at the max level of paramsN1
		require.True(t, ctQL.Level() == params.MaxLevel())
		require.True(t, ctQL.Scale.Equal(params.DefaultScale()))

		verifyTestVectorsBootstrapping(params, ecd, dec, values, ctQL, t)
	}
}

func TestBootstrapping(t *testing.T) {

	t.Run("BootstrappingWithoutRingDegreeSwitch", func(t *testing.T) {

		for _, useDefaultRotationKeys := range []bool{false, true} { // @company CipherFlow

			name := "ExactRotationKeys"
			if useDefaultRotationKeys {
				name = "DefaultRotationKeys"
			}

			t.Run(name, func(t *testing.T) {

				schemeParamsLit := testPrec45
				btpParamsLit := ParametersLiteral{UseDefaultRotationKeys: useDefaultRotationKeys} // @company CipherFlow

				if *flagLongTest {
					schemeParamsLit.LogN = 16
				}

				params, err := ckks.NewParametersFromLiteral(schemeParamsLit)
				require.Nil(t, err)

				btpParamsLit.LogN = utils.Pointy(params.LogN())

				btpParams, err := NewParametersFromLiteral(params, btpParamsLit)
				require.Nil(t, err)

				// Insecure params for fast testing only
				if !*flagLongTest {
					btpParams.SlotsToCoeffsParameters.LogSlots = btpParams.BootstrappingParameters.LogN() - 1
					btpParams.CoeffsToSlotsParameters.LogSlots = btpParams.BootstrappingParameters.LogN() - 1

					// Corrects the message ratio to take into account the smaller number of slots and keep the same precision
					btpParams.Mod1ParametersLiteral.LogMessageRatio += 16 - params.LogN()
				}

				if useDefaultRotationKeys { // @company CipherFlow
					require.Equal(t, 2*btpParams.BootstrappingParameters.LogN()-2, len(btpParams.GaloisElements(btpParams.BootstrappingParameters)))
				}

				t.Logf("ParamsN2: LogN=%d/LogSlots=%d/LogQP=%f", params.LogN(), params.LogMaxSlots(), params.LogQP())

				sk := rlwe.NewKeyGenerator(btpParams.BootstrappingParameters).GenSecretKeyNew()

				t.Log("Generating Bootstrapping Keys")
				btpKeys, _, err := btpParams.GenEvaluationKeys(sk)
				require.NoError(t, err)

				evaluator, err := NewEvaluator(btpParams, btpKeys)
				require.NoError(t, err)

				ecd := ckks.NewEncoder(params)
				enc := rlwe.NewEncryptor(params, sk)
				dec := rlwe.NewDecryptor(params, sk)

				values := make([]complex128, params.MaxSlots())
				for i := range values {
					values[i] = sampling.RandComplex128(-1, 1)
				}

				values[0] = complex(0.9238795325112867, 0.3826834323650898)
				values[1] = complex(0.9238795325112867, 0.3826834323650898)
				if len(values) > 2 {
					values[2] = complex(0.9238795325112867, 0.3826834323650898)
					values[3] = complex(0.9238795325112867, 0.3826834323650898)
				}

				t.Run("Bootstrapping", func(t *testing.T) {

					plaintext := ckks.NewPlaintext(params, 0)
					ecd.Encode(values, plaintext)

					ctQ0, err := enc.EncryptNew(plaintext)
					require.NoError(t, err)

					// Checks that the input ciphertext is at the level 0
					require.True(t, ctQ0.Level() == 0)

					// Bootstrapps the ciphertext
					ctQL, err := evaluator.Bootstrap(ctQ0)
					require.NoError(t, err)

					// Checks that the output ciphertext is at the max level of paramsN1
					require.True(t, ctQL.Level() == params.MaxLevel())
					require.True(t, ctQL.Scale.Equal(params.DefaultScale()))

					verifyTestVectorsBootstrapping(params, ecd, dec, values, ctQL, t)
				})
			})
		}
	})

	t.Run("BootstrappingWithRingDegreeSwitch", func(t *testing.T) {

		for _, useDefaultRotationKeys := range []bool{false, true} { // @company CipherFlow

			name := "ExactRotationKeys"
			if useDefaultRotationKeys {
				name = "DefaultRotationKeys"
			}

			t.Run(name, func(t *testing.T) {

				schemeParamsLit := testPrec45
				btpParamsLit := ParametersLiteral{UseDefaultRotationKeys: useDefaultRotationKeys} // @company CipherFlow

				if *flagLongTest {
					schemeParamsLit.LogN = 16
				}

				schemeParamsLit.LogNthRoot = schemeParamsLit.LogN + 1
				schemeParamsLit.LogN--

				params, err := ckks.NewParametersFromLiteral(schemeParamsLit)
				require.Nil(t, err)

				btpParamsLit.LogN = utils.Pointy(params.LogN() + 1)

				btpParams, err := NewParametersFromLiteral(params, btpParamsLit)
				require.Nil(t, err)

				// Insecure params for fast testing only
				if !*flagLongTest {
					btpParams.SlotsToCoeffsParameters.LogSlots = btpParams.BootstrappingParameters.LogN() - 1
					btpParams.CoeffsToSlotsParameters.LogSlots = btpParams.BootstrappingParameters.LogN() - 1

					// Corrects the message ratio to take into account the smaller number of slots and keep the same precision
					btpParams.Mod1ParametersLiteral.LogMessageRatio += 16 - params.LogN()
				}

				if useDefaultRotationKeys { // @company CipherFlow
					require.Equal(t, 2*btpParams.BootstrappingParameters.LogN()-2, len(btpParams.GaloisElements(btpParams.BootstrappingParameters)))
				}

				t.Logf("Params: LogN=%d/LogSlots=%d/LogQP=%f", btpParams.ResidualParameters.LogN(), btpParams.ResidualParameters.LogMaxSlots(), btpParams.ResidualParameters.LogQP())
				t.Logf("BTPParams: LogN=%d/LogSlots=%d/LogQP=%f", btpParams.BootstrappingParameters.LogN(), btpParams.BootstrappingParameters.LogMaxSlots(), btpParams.BootstrappingParameters.LogQP())

				sk := rlwe.NewKeyGenerator(params).GenSecretKeyNew()

				t.Log("Generating Bootstrapping Keys")
				btpKeys, _, err := btpParams.GenEvaluationKeys(sk)
				require.Nil(t, err)

				evaluator, err := NewEvaluator(btpParams, btpKeys)
				require.Nil(t, err)

				ecd := ckks.NewEncoder(params)
				enc := rlwe.NewEncryptor(params, sk)
				dec := rlwe.NewDecryptor(params, sk)

				values := make([]complex128, params.MaxSlots())
				for i := range values {
					values[i] = sampling.RandComplex128(-1, 1)
				}

				values[0] = complex(0.9238795325112867, 0.3826834323650898)
				values[1] = complex(0.9238795325112867, 0.3826834323650898)
				if len(values) > 2 {
					values[2] = complex(0.9238795325112867, 0.3826834323650898)
					values[3] = complex(0.9238795325112867, 0.3826834323650898)
				}

				t.Run("N1ToN2->Bootstrapping->N2ToN1", func(t *testing.T) {

					plaintext := ckks.NewPlaintext(params, 0)
					ecd.Encode(values, plaintext)

					ctQ0, err := enc.EncryptNew(plaintext)
					require.NoError(t, err)

					// Checks that the input ciphertext is at the level 0
					require.True(t, ctQ0.Level() == 0)

					// Bootstrapps the ciphertext
					ctQL, err := evaluator.Bootstrap(ctQ0)

					if err != nil {
						t.Fatal(err)
					}

					// Checks that the output ciphertext is at the max level of params
					require.True(t, ctQL.Level() == params.MaxLevel())
					require.True(t, ctQL.Scale.Equal(params.DefaultScale()))

					verifyTestVectorsBootstrapping(params, ecd, dec, values, ctQL, t)

				})
			})
		}
	})

	t.Run("BootstrappingPackedWithoutRingDegreeSwitch", func(t *testing.T) {

		schemeParamsLit := testPrec45
		btpParamsLit := ParametersLiteral{}

		if *flagLongTest {
			schemeParamsLit.LogN = 16
		}

		btpParamsLit.LogN = utils.Pointy(schemeParamsLit.LogN)

		params, err := ckks.NewParametersFromLiteral(schemeParamsLit)
		require.Nil(t, err)

		// Insecure params for fast testing only
		if !*flagLongTest {
			// Corrects the message ratio to take into account the smaller number of slots and keep the same precision
			btpParamsLit.LogMessageRatio = utils.Pointy(DefaultLogMessageRatio + (16 - params.LogN()))
		}

		sk := rlwe.NewKeyGenerator(params).GenSecretKeyNew()

		ecd := ckks.NewEncoder(params)
		enc := rlwe.NewEncryptor(params, sk)
		dec := rlwe.NewDecryptor(params, sk)

		for _, sparsity := range []int{0, 1, 2} {
			btpParamsLit.LogSlots = utils.Pointy(*btpParamsLit.LogN - 1 - sparsity)
			btpParams, err := NewParametersFromLiteral(params, btpParamsLit)
			require.Nil(t, err)

			t.Logf("Params: LogN=%d/LogSlots=%d/LogQP=%f", btpParams.ResidualParameters.LogN(), btpParams.ResidualParameters.LogMaxSlots(), btpParams.ResidualParameters.LogQP())
			t.Logf("BTPParams: LogN=%d/LogSlots=%d/LogQP=%f", btpParams.BootstrappingParameters.LogN(), btpParams.BootstrappingParameters.LogMaxSlots(), btpParams.BootstrappingParameters.LogQP())

			t.Log("Generating Bootstrapping Keys for LogSlots")
			btpKeys, _, err := btpParams.GenEvaluationKeys(sk)
			require.Nil(t, err)

			evaluator, err := NewEvaluator(btpParams, btpKeys)
			require.Nil(t, err)

			for _, slotOffset := range []int{0, 1, 2, 3} {
				logMaxSlots := params.LogMaxSlots() - slotOffset
				logMaxSlots = utils.Min(logMaxSlots, btpParams.LogMaxSlots())
				values := make([]complex128, 1<<logMaxSlots)
				for i := range values {
					values[i] = sampling.RandComplex128(-1, 1)
				}

				values[0] = complex(0.9238795325112867, 0.3826834323650898)
				values[1] = complex(0.9238795325112867, 0.3826834323650898)
				if len(values) > 2 {
					values[2] = complex(0.9238795325112867, 0.3826834323650898)
					values[3] = complex(0.9238795325112867, 0.3826834323650898)
				}

				pt := ckks.NewPlaintext(params, 0)
				pt.LogDimensions = ring.Dimensions{Rows: 0, Cols: logMaxSlots}

				cts := make([]rlwe.Ciphertext, 11)
				for i := range cts {

					require.NoError(t, ecd.Encode(utils.RotateSlice(values, i), pt))

					ct, err := enc.EncryptNew(pt)
					require.NoError(t, err)

					cts[i] = *ct
				}

				if cts, err = evaluator.BootstrapMany(cts); err != nil {
					t.Fatal(err)
				}

				for i := range cts {
					// Checks that the output ciphertext is at the max level of paramsN1
					require.True(t, cts[i].Level() == params.MaxLevel())
					require.True(t, cts[i].Scale.Equal(params.DefaultScale()))

					verifyTestVectorsBootstrapping(params, ecd, dec, utils.RotateSlice(values, i), &cts[i], t)
				}
			}
		}
	})

	t.Run("BootstrappingPackedWithRingDegreeSwitch", func(t *testing.T) {

		schemeParamsLit := testPrec45
		btpParamsLit := ParametersLiteral{}

		if *flagLongTest {
			schemeParamsLit.LogN = 16
		}

		btpParamsLit.LogN = utils.Pointy(schemeParamsLit.LogN)
		schemeParamsLit.LogNthRoot = schemeParamsLit.LogN + 1
		schemeParamsLit.LogN -= 3

		params, err := ckks.NewParametersFromLiteral(schemeParamsLit)
		require.Nil(t, err)

		// Insecure params for fast testing only
		if !*flagLongTest {
			// Corrects the message ratio to take into account the smaller number of slots and keep the same precision
			btpParamsLit.LogMessageRatio = utils.Pointy(DefaultLogMessageRatio + (16 - params.LogN()))
		}

		sk := rlwe.NewKeyGenerator(params).GenSecretKeyNew()

		ecd := ckks.NewEncoder(params)
		enc := rlwe.NewEncryptor(params, sk)
		dec := rlwe.NewDecryptor(params, sk)

		for _, sparsity := range []int{0, 1, 2} {
			btpParamsLit.LogSlots = utils.Pointy(*btpParamsLit.LogN - 1 - sparsity)
			btpParams, err := NewParametersFromLiteral(params, btpParamsLit)
			require.Nil(t, err)

			t.Logf("Params: LogN=%d/LogSlots=%d/LogQP=%f", btpParams.ResidualParameters.LogN(), btpParams.ResidualParameters.LogMaxSlots(), btpParams.ResidualParameters.LogQP())
			t.Logf("BTPParams: LogN=%d/LogSlots=%d/LogQP=%f", btpParams.BootstrappingParameters.LogN(), btpParams.BootstrappingParameters.LogMaxSlots(), btpParams.BootstrappingParameters.LogQP())

			t.Log("Generating Bootstrapping Keys for LogSlots")
			btpKeys, _, err := btpParams.GenEvaluationKeys(sk)
			require.Nil(t, err)

			evaluator, err := NewEvaluator(btpParams, btpKeys)
			require.Nil(t, err)

			for _, slotOffset := range []int{0, 1, 2, 3} {
				logMaxSlots := params.LogMaxSlots() - slotOffset
				logMaxSlots = utils.Min(logMaxSlots, btpParams.LogMaxSlots())
				values := make([]complex128, 1<<logMaxSlots)
				for i := range values {
					values[i] = sampling.RandComplex128(-1, 1)
				}

				values[0] = complex(0.9238795325112867, 0.3826834323650898)
				values[1] = complex(0.9238795325112867, 0.3826834323650898)
				if len(values) > 2 {
					values[2] = complex(0.9238795325112867, 0.3826834323650898)
					values[3] = complex(0.9238795325112867, 0.3826834323650898)
				}

				pt := ckks.NewPlaintext(params, 0)
				pt.LogDimensions = ring.Dimensions{Rows: 0, Cols: logMaxSlots}

				cts := make([]rlwe.Ciphertext, 11)
				for i := range cts {

					require.NoError(t, ecd.Encode(utils.RotateSlice(values, i), pt))

					ct, err := enc.EncryptNew(pt)
					require.NoError(t, err)

					cts[i] = *ct
				}

				if cts, err = evaluator.BootstrapMany(cts); err != nil {
					t.Fatal(err)
				}

				for i := range cts {
					// Checks that the output ciphertext is at the max level of paramsN1
					require.True(t, cts[i].Level() == params.MaxLevel())
					require.True(t, cts[i].Scale.Equal(params.DefaultScale()))

					verifyTestVectorsBootstrapping(params, ecd, dec, utils.RotateSlice(values, i), &cts[i], t)
				}
			}
		}
	})

	t.Run("BootstrappingWithRingTypeSwitch", func(t *testing.T) {

		schemeParamsLit := testPrec45
		schemeParamsLit.RingType = ring.ConjugateInvariant
		btpParamsLit := ParametersLiteral{}

		if *flagLongTest {
			schemeParamsLit.LogN = 16
		}

		btpParamsLit.LogN = utils.Pointy(schemeParamsLit.LogN)
		schemeParamsLit.LogNthRoot = schemeParamsLit.LogN + 1
		schemeParamsLit.LogN--

		params, err := ckks.NewParametersFromLiteral(schemeParamsLit)
		require.Nil(t, err)

		btpParams, err := NewParametersFromLiteral(params, btpParamsLit)
		require.Nil(t, err)

		// Insecure params for fast testing only
		if !*flagLongTest {
			// Corrects the message ratio to take into account the smaller number of slots and keep the same precision
			btpParams.Mod1ParametersLiteral.LogMessageRatio += 16 - params.LogN()
		}

		t.Logf("Params: LogN=%d/LogSlots=%d/LogQP=%f", btpParams.ResidualParameters.LogN(), btpParams.ResidualParameters.LogMaxSlots(), btpParams.ResidualParameters.LogQP())
		t.Logf("BTPParams: LogN=%d/LogSlots=%d/LogQP=%f", btpParams.BootstrappingParameters.LogN(), btpParams.BootstrappingParameters.LogMaxSlots(), btpParams.BootstrappingParameters.LogQP())

		sk := rlwe.NewKeyGenerator(params).GenSecretKeyNew()

		t.Log("Generating Bootstrapping Keys")
		btpKeys, _, err := btpParams.GenEvaluationKeys(sk)
		require.Nil(t, err)

		evaluator, err := NewEvaluator(btpParams, btpKeys)
		require.Nil(t, err)

		ecd := ckks.NewEncoder(params)
		enc := rlwe.NewEncryptor(params, sk)
		dec := rlwe.NewDecryptor(params, sk)

		values := make([]float64, params.MaxSlots())
		for i := range values {
			values[i] = sampling.RandFloat64(-1, 1)
		}

		values[0] = 0.9238795325112867
		values[1] = 0.9238795325112867
		if len(values) > 2 {
			values[2] = 0.9238795325112867
			values[3] = 0.9238795325112867
		}

		t.Run("ConjugateInvariant->Standard->Bootstrapping->Standard->ConjugateInvariant", func(t *testing.T) {

			plaintext := ckks.NewPlaintext(params, 0)
			require.NoError(t, ecd.Encode(values, plaintext))

			ctLeftQ0, err := enc.EncryptNew(plaintext)
			require.NoError(t, err)
			ctRightQ0, err := enc.EncryptNew(plaintext)
			require.NoError(t, err)

			// Checks that the input ciphertext is at the level 0
			require.True(t, ctLeftQ0.Level() == 0)
			require.True(t, ctRightQ0.Level() == 0)

			// Bootstraps the ciphertext
			ctLeftQL, ctRightQL, err := evaluator.EvaluateConjugateInvariant(ctLeftQ0, ctRightQ0)

			require.NoError(t, err)

			// Checks that the output ciphertext is at the max level of paramsN1
			require.True(t, ctLeftQL.Level() == params.MaxLevel())
			require.True(t, ctLeftQL.Scale.Equal(params.DefaultScale()))

			verifyTestVectorsBootstrapping(params, ecd, dec, values, ctLeftQL, t)

			require.True(t, ctRightQL.Level() == params.MaxLevel())
			require.True(t, ctRightQL.Scale.Equal(params.DefaultScale()))
			verifyTestVectorsBootstrapping(params, ecd, dec, values, ctRightQL, t)
		})
	})
}

// @company CipherFlow
// TestNativeConjugateInvariantBootstrapping exercises the native conjugate-invariant
// bootstrapping path, which evaluates the circuit directly in the
// conjugate-invariant ring using the factorized real DFT (no domain switch).
func TestNativeConjugateInvariantBootstrapping(t *testing.T) {

	for _, useDefaultRotationKeys := range []bool{false, true} {

		name := "ExactRotationKeys"
		if useDefaultRotationKeys {
			name = "DefaultRotationKeys"
		}

		t.Run(name, func(t *testing.T) {

			// The native path keeps the residual and bootstrapping rings at the same
			// conjugate-invariant degree (no ring switch), so the bootstrapping LogN is
			// the residual LogN.
			schemeParamsLit := testPrec45
			schemeParamsLit.RingType = ring.ConjugateInvariant

			if *flagLongTest {
				schemeParamsLit.LogN = 16
			}

			params, err := ckks.NewParametersFromLiteral(schemeParamsLit)
			require.NoError(t, err)

			sk := rlwe.NewKeyGenerator(params).GenSecretKeyNew()
			ecd := ckks.NewEncoder(params)
			enc := rlwe.NewEncryptor(params, sk)
			dec := rlwe.NewDecryptor(params, sk)

			// The bootstrapping circuit always runs at full packing; the sparse encoding
			// is a property of the residual (input) ciphertext.
			btpParamsLit := ParametersLiteral{
				LogN:                   utils.Pointy(params.LogN()),
				UseDefaultRotationKeys: useDefaultRotationKeys,
				// Evaluate the circuit directly in the conjugate-invariant ring.
				NativeCI: true,
			}

			btpParams, err := NewParametersFromLiteral(params, btpParamsLit)
			require.NoError(t, err)

			// The circuit must take the native conjugate-invariant path.
			require.True(t, btpParams.isNativeCI())
			require.Equal(t, ring.ConjugateInvariant, btpParams.BootstrappingParameters.RingType())
			require.Equal(t, params.LogN(), btpParams.BootstrappingParameters.LogN())

			// Corrects the message ratio to take into account the smaller number of slots.
			btpParams.Mod1ParametersLiteral.LogMessageRatio += 16 - params.LogN()

			btpKeys, _, err := btpParams.GenEvaluationKeys(sk)
			require.NoError(t, err)

			evaluator, err := NewEvaluator(btpParams, btpKeys)
			require.NoError(t, err)

			t.Run("FullPacking", func(t *testing.T) {

				values := make([]float64, params.MaxSlots())
				for i := range values {
					values[i] = sampling.RandFloat64(-1, 1)
				}

				values[0] = 0.9238795325112867
				values[1] = 0.9238795325112867
				if len(values) > 2 {
					values[2] = 0.9238795325112867
					values[3] = 0.9238795325112867
				}

				plaintext := ckks.NewPlaintext(params, 0)
				require.NoError(t, ecd.Encode(values, plaintext))

				ctQ0, err := enc.EncryptNew(plaintext)
				require.NoError(t, err)
				require.True(t, ctQ0.Level() == 0)

				ctQL, err := evaluator.Bootstrap(ctQ0)
				require.NoError(t, err)

				require.True(t, ctQL.Level() == params.MaxLevel())
				require.True(t, ctQL.Scale.Equal(params.DefaultScale()))

				verifyTestVectorsBootstrapping(params, ecd, dec, values, ctQL, t)
			})

			t.Run("SparseEncoding", func(t *testing.T) {

				logSlots := params.LogN() - 1
				values := make([]float64, 1<<logSlots)
				for i := range values {
					values[i] = sampling.RandFloat64(-1, 1)
				}

				values[0] = 0.9238795325112867
				values[1] = 0.9238795325112867
				if len(values) > 2 {
					values[2] = 0.9238795325112867
					values[3] = 0.9238795325112867
				}

				plaintext := ckks.NewPlaintext(params, 0)
				plaintext.LogDimensions = ring.Dimensions{Rows: 0, Cols: logSlots}
				require.NoError(t, ecd.Encode(values, plaintext))

				ctQ0, err := enc.EncryptNew(plaintext)
				require.NoError(t, err)
				require.True(t, ctQ0.Level() == 0)

				ctQL, err := evaluator.Bootstrap(ctQ0)
				require.NoError(t, err)

				require.True(t, ctQL.Level() == params.MaxLevel())
				require.True(t, ctQL.Scale.Equal(params.DefaultScale()))

				verifyTestVectorsBootstrapping(params, ecd, dec, values, ctQL, t)
			})

			t.Run("RingDegreeSwitch", func(t *testing.T) {

				// Residual CI ring with a smaller degree than the bootstrapping ring; the
				// residual primes must be congruent to 1 modulo the bootstrap ring's
				// NthRoot (4*2^bootstrapLogN = 2^(bootstrapLogN+2)).
				schemeParamsLit := testPrec45
				schemeParamsLit.RingType = ring.ConjugateInvariant

				if *flagLongTest {
					schemeParamsLit.LogN = 16
				}

				bootstrapLogN := schemeParamsLit.LogN
				schemeParamsLit.LogNthRoot = bootstrapLogN + 2
				schemeParamsLit.LogN -= 3

				params, err := ckks.NewParametersFromLiteral(schemeParamsLit)
				require.NoError(t, err)

				btpParams, err := NewParametersFromLiteral(params, ParametersLiteral{
					LogN:                   utils.Pointy(bootstrapLogN),
					UseDefaultRotationKeys: useDefaultRotationKeys,
					NativeCI:               true,
				})
				require.NoError(t, err)

				require.True(t, btpParams.isNativeCI())
				require.Equal(t, ring.ConjugateInvariant, btpParams.BootstrappingParameters.RingType())
				require.Greater(t, btpParams.BootstrappingParameters.N(), params.N())

				btpParams.Mod1ParametersLiteral.LogMessageRatio += 16 - params.LogN()

				sk := rlwe.NewKeyGenerator(params).GenSecretKeyNew()
				ecd := ckks.NewEncoder(params)
				enc := rlwe.NewEncryptor(params, sk)
				dec := rlwe.NewDecryptor(params, sk)

				btpKeys, _, err := btpParams.GenEvaluationKeys(sk)
				require.NoError(t, err)

				evaluator, err := NewEvaluator(btpParams, btpKeys)
				require.NoError(t, err)

				count := btpParams.BootstrappingParameters.N() / params.N()
				messages := make([][]float64, count)
				cts := make([]rlwe.Ciphertext, count)
				for i := range cts {
					values := make([]float64, params.MaxSlots())
					for j := range values {
						values[j] = 0.03*float64(i+1) - 0.1 + 0.005*float64((j+3*i)%11)
					}
					messages[i] = values

					plaintext := ckks.NewPlaintext(params, 0)
					require.NoError(t, ecd.Encode(values, plaintext))
					ct, err := enc.EncryptNew(plaintext)
					require.NoError(t, err)
					require.Equal(t, 0, ct.Level())
					cts[i] = *ct
				}

				outputs, err := evaluator.BootstrapMany(cts)
				require.NoError(t, err)
				require.Len(t, outputs, count)
				for i := range outputs {
					ct := &outputs[i]
					require.Equal(t, params.N(), ct.Value[0].N())
					require.Equal(t, params.MaxLevel(), ct.Level())
					require.True(t, ct.Scale.Equal(params.DefaultScale()))
					require.Equal(t, params.LogMaxDimensions(), ct.LogDimensions)
					verifyTestVectorsBootstrapping(params, ecd, dec, messages[i], ct, t)
				}
			})
		})
	}
}

func verifyTestVectorsBootstrapping(params ckks.Parameters, encoder *ckks.Encoder, decryptor *rlwe.Decryptor, valuesWant, element interface{}, t *testing.T) {
	precStats := ckks.GetPrecisionStats(params, encoder, decryptor, valuesWant, element, 0, false)
	if *printPrecisionStats {
		t.Log(precStats.String())
	}

	rf64 := precStats.AVGLog2Prec.Real
	if64 := precStats.AVGLog2Prec.Imag

	minPrec := math.Log2(params.DefaultScale().Float64()) - float64(params.LogN()+2)
	if minPrec < 0 {
		minPrec = 0
	}

	minPrec -= 10

	require.GreaterOrEqual(t, rf64, minPrec)
	require.GreaterOrEqual(t, if64, minPrec)
}
