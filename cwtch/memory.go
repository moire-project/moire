package cwtch

import "runtime/debug"

// releaseMemory runs a garbage collection and returns freed pages to the
// operating system, after the references to wiped keys and messages were
// dropped (Burn Identity, Nuke Mode, Duress). Go may still hold copies made
// by the runtime or in immutable strings; this narrows, not closes, the
// window in which they stay in RAM.
//
// A variable so that tests can observe that it runs.
var releaseMemory = func() {
	debug.FreeOSMemory()
}
