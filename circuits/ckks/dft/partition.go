package dft

import "fmt"

// validateFFTLayers checks that an explicit partition covers each FFT layer exactly once.
func validateFFTLayers(layers []int, logSlots, matrices int) error {
	if layers == nil {
		return nil
	}
	if len(layers) != matrices {
		return fmt.Errorf("FFTLayers has %d entries, want %d", len(layers), matrices)
	}
	remaining := logSlots
	for _, n := range layers {
		if n <= 0 || n > remaining {
			return fmt.Errorf("FFTLayers must be positive and sum to LogSlots=%d", logSlots)
		}
		remaining -= n
	}
	if remaining != 0 {
		return fmt.Errorf("FFTLayers must be positive and sum to LogSlots=%d", logSlots)
	}
	return nil
}

// fftPartition returns the partition in evaluation order. In the automatic partition,
// larger groups are placed first for encoding, and last for decoding.
func fftPartition(layers []int, logSlots, matrices int, encode bool) []int {
	if layers != nil {
		if err := validateFFTLayers(layers, logSlots, matrices); err != nil {
			panic(err)
		}
		return layers
	}
	merge := make([]int, matrices)
	remaining := logSlots
	for i := range merge {
		groups := matrices - i
		depth := (remaining + groups - 1) / groups
		if encode {
			merge[i] = depth
		} else {
			merge[matrices-1-i] = depth
		}
		remaining -= depth
	}
	return merge
}
