//go:build linux

package guard

import "testing"

func TestSandboxRecordMergesRepeats(t *testing.T) {
	s := &sandbox{}
	a := Attempt{PID: 9, Comm: "bpfload", Syscall: "bpf", Action: "denied", Detail: "tried to load or attach an eBPF program"}
	for i := 0; i < 4; i++ {
		s.record(a)
	}
	s.record(Attempt{PID: 9, Comm: "bpfload", Syscall: "mount", Action: "denied", Detail: "tried to change mounts"})
	if len(s.attempts) != 2 || s.attempts[0].Count != 4 || s.attempts[0].Times() != " (x4)" || s.attempts[1].Times() != "" {
		t.Fatalf("attempts not merged: %+v", s.attempts)
	}
}
