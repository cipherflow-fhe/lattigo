package dft

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFFTPartition(t *testing.T) {
	require.Equal(t, []int{4, 4, 4, 3}, fftPartition(nil, 15, 4, true))
	require.Equal(t, []int{3, 4, 4, 4}, fftPartition(nil, 15, 4, false))
	layers := []int{4, 3, 4, 4}
	require.Equal(t, layers, fftPartition(layers, 15, 4, true))
	require.Equal(t, layers, fftPartition(layers, 15, 4, false))
	require.NoError(t, validateFFTLayers([]int{5, 3, 4, 4}, 16, 4))

	for _, invalid := range [][]int{{4, 3, 8}, {4, 0, 5, 6}, {4, -1, 5, 7}, {4, 4, 4, 4}, {4, 3, 3, 4}, {}} {
		require.Error(t, validateFFTLayers(invalid, 15, 4))
		require.Panics(t, func() { fftPartition(invalid, 15, 4, true) })
	}
}
