//go:build race

package cwtch

// raceSlowdown scales wall-clock budgets in tests built with -race: the race
// detector instruments every memory access (Go documents a 2-20x CPU cost),
// which shipped binaries never carry. Strict budgets are checked without it.
const raceSlowdown = 5
