//go:build linux

// Command bpfload is a LAB helper for the wormpath guard demo. It loads an inert eBPF
// socket filter (it only returns 0 and is never attached to anything), writes its PID,
// and sleeps, the way an implant would keep a program loaded. It does not hide, hook or
// intercept anything by itself.
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func main() {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:    "lab_implant",
		Type:    ebpf.SocketFilter,
		License: "MIT",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "bpfload:", err)
		os.Exit(1)
	}
	defer prog.Close()
	fmt.Println(os.Getpid())
	time.Sleep(10 * time.Minute)
}
