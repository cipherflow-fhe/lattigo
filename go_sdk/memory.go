package main

/*
#include <stdint.h>
typedef struct {
    uint64_t heap_alloc, heap_inuse, heap_released, num_gc;
    int64_t memory_limit;
} LattiGoMemoryStats;
*/
import "C"

import (
	"runtime"
	"runtime/debug"
)

// SetGoMemoryLimit changes the process-wide Go soft target. A negative value
// queries the existing target, including a GOMEMLIMIT configured at startup.
//
//export SetGoMemoryLimit
func SetGoMemoryLimit(bytes int64) int64 { return debug.SetMemoryLimit(bytes) }

//export GetGoMemoryStats
func GetGoMemoryStats(out *C.LattiGoMemoryStats) {
	if out == nil {
		return
	}
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	out.heap_alloc = C.uint64_t(stats.HeapAlloc)
	out.heap_inuse = C.uint64_t(stats.HeapInuse)
	out.heap_released = C.uint64_t(stats.HeapReleased)
	out.num_gc = C.uint64_t(stats.NumGC)
	out.memory_limit = C.int64_t(debug.SetMemoryLimit(-1))
}
