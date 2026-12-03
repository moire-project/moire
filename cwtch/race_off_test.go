//go:build !race

package cwtch

// raceSlowdown is 1 without the race detector: budgets are checked as is.
const raceSlowdown = 1
