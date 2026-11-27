package clientcontext

import (
	"bytes"
	"testing"

	"github.com/cipherflow-fhe/lattigo/core/rlwe"
	"github.com/cipherflow-fhe/lattigo/ring"
	"github.com/cipherflow-fhe/lattigo/schemes/ckks"
	"github.com/stretchr/testify/require"
)

func TestPublicContextCapabilitiesAndStrictEnvelope(t *testing.T) {
	params := testParams(t, ring.ConjugateInvariant)
	plan := KeyPlan{DefaultRotations: true}
	model, err := New(params, plan)
	require.NoError(t, err)
	public := exportFile(t, model.WritePublic)
	data, err := RestorePublicFrom(bytes.NewReader(public), uint64(len(public)), params, plan)
	require.NoError(t, err)
	require.Nil(t, data.SecretKey)
	require.True(t, model.PublicKey.Equal(data.PublicKey))
	for _, bad := range [][]byte{exportFile(t, model.WriteFull), exportFile(t, model.WriteEval), append(bytes.Clone(public), 0), public[:len(public)-1]} {
		_, err := RestorePublicFrom(bytes.NewReader(bad), uint64(len(bad)), params, plan)
		require.Error(t, err)
	}
	encoder := ckks.NewEncoder(params)
	pt := ckks.NewPlaintext(params, params.MaxLevel())
	require.NoError(t, encoder.Encode([]float64{0.25, -0.5}, pt))
	ct, err := rlwe.NewEncryptor(params, data.PublicKey).EncryptNew(pt)
	require.NoError(t, err)
	values := make([]float64, params.MaxSlots())
	require.NoError(t, encoder.Decode(rlwe.NewDecryptor(params, model.SecretKey).DecryptNew(ct), values))
	require.InDelta(t, 0.25, values[0], 1e-5)
	require.InDelta(t, -0.5, values[1], 1e-5)
	_, err = data.WriteFull(nil)
	require.Error(t, err)
}
