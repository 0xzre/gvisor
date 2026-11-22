// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package systrap

import (
	"errors"
	"fmt"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestNewSubprocessInitSyscallThreadFailure(t *testing.T) {
	s, err := New(platform.Options{DisableSyscallPatching: true, DisableFastPath: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if s.memoryFile != globalPool.source.memoryFile {
		t.Cleanup(s.memoryFile.Destroy)
	}
	memoryFile := globalPool.source.memoryFile
	// Hold pooled subprocesses so each attempt initializes a new stub.
	for sp := globalPool.fetchAvailable(); sp != nil; sp = globalPool.fetchAvailable() {
		defer globalPool.markAvailable(sp)
	}
	for _, test := range []struct {
		name    string
		syscall uintptr
		rule    seccomp.SyscallRule
	}{
		{"read-only message", unix.SYS_MMAP, seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(unix.PROT_READ)}},
		{"writable message", unix.SYS_MMAP, seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(unix.PROT_READ | unix.PROT_WRITE)}},
		{"seccomp notification", seccomp.SYS_SECCOMP, seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(linux.SECCOMP_FILTER_FLAG_NEW_LISTENER)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			if test.syscall == seccomp.SYS_SECCOMP && !seccompNotifyIsSupported {
				t.Skip("seccomp notifications are unsupported")
			}
			// Each filter is installed only in the stub created for this attempt.
			program := seccomp.Program{
				RuleSets: []seccomp.RuleSet{{
					Rules:  seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{test.syscall: test.rule}),
					Action: seccomp.ReturnError.Code(uint16(unix.ENOMEM)),
				}},
				Options: seccomp.ProgramOptions{DefaultAction: seccomp.Allow, BadArchAction: seccomp.Allow},
			}
			instructions, _, err := program.Build()
			if err != nil {
				t.Fatalf("build seccomp filter: %v", err)
			}
			fr, err := memoryFile.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
			if err != nil {
				t.Fatalf("allocate seccomp filter: %v", err)
			}
			defer memoryFile.DecRef(fr)
			blocks, err := memoryFile.MapInternal(fr, hostarch.Write)
			if err != nil {
				t.Fatalf("map seccomp filter: %v", err)
			}
			// A 64-bit sock_fprog header precedes the filter bytecode.
			data := make([]byte, 16)
			hostarch.ByteOrder.PutUint16(data, uint16(len(instructions)))
			hostarch.ByteOrder.PutUint64(data[8:], uint64(userCodeAddr+16))
			data = append(data, bpf.ToBytecode(instructions)...)
			if _, err := safemem.CopySeq(blocks, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(data))); err != nil {
				t.Fatalf("write seccomp filter: %v", err)
			}

			for range 3 {
				var stub *thread
				create := func() (*thread, error) {
					th, err := globalPool.source.createStub()
					if err != nil {
						return nil, err
					}
					if _, err := th.syscallIgnoreInterrupt(&th.initRegs, unix.SYS_MMAP,
						arch.SyscallArgument{Value: uintptr(userCodeAddr)},
						arch.SyscallArgument{Value: uintptr(hostarch.PageSize)},
						arch.SyscallArgument{Value: unix.PROT_READ},
						arch.SyscallArgument{Value: unix.MAP_SHARED | unix.MAP_FIXED},
						arch.SyscallArgument{Value: uintptr(memoryFile.FD())},
						arch.SyscallArgument{Value: uintptr(fr.Start)}); err != nil {
						th.destroy()
						return nil, fmt.Errorf("map seccomp filter in stub: %w", err)
					}
					if _, err := th.syscallIgnoreInterrupt(&th.initRegs, seccomp.SYS_SECCOMP,
						arch.SyscallArgument{Value: linux.SECCOMP_SET_MODE_FILTER},
						arch.SyscallArgument{Value: 0},
						arch.SyscallArgument{Value: uintptr(userCodeAddr)}); err != nil {
						th.destroy()
						return nil, fmt.Errorf("install seccomp filter in stub: %w", err)
					}
					stub = th
					return th, nil
				}
				sp, err := newSubprocess(create, memoryFile, true, true)
				if stub == nil {
					t.Fatalf("create filtered stub: %v", err)
				}
				if pid, waitErr := unix.Wait4(int(stub.tid), nil, unix.WALL|unix.WNOHANG, nil); waitErr != unix.ECHILD {
					stub.destroy()
					t.Errorf("Wait4 after initialization failure = (%d, %v), want ECHILD", pid, waitErr)
				}
				if sp != nil || !errors.Is(err, unix.ENOMEM) {
					t.Fatalf("newSubprocess = (%v, %v), want (nil, ENOMEM)", sp, err)
				}
			}
		})
	}
	sp, err := newSubprocess(globalPool.source.createStub, memoryFile, true, true)
	if err != nil {
		t.Fatalf("newSubprocess after initialization failures: %v", err)
	}
	sp.Release()
}

func TestNewSubprocessInitSyscallThreadExitedStub(t *testing.T) {
	s, err := New(platform.Options{DisableSyscallPatching: true, DisableFastPath: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if s.memoryFile != globalPool.source.memoryFile {
		t.Cleanup(s.memoryFile.Destroy)
	}
	for sp := globalPool.fetchAvailable(); sp != nil; sp = globalPool.fetchAvailable() {
		defer globalPool.markAvailable(sp)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	create := func() (*thread, error) {
		stub, err := globalPool.source.createStub()
		if err != nil {
			return nil, err
		}
		// Simulate the stub exiting before syscall-thread initialization.
		stub.destroy()
		return stub, nil
	}
	sp, err := newSubprocess(create, globalPool.source.memoryFile, true, true)
	if sp != nil || !errors.Is(err, unix.ESRCH) {
		t.Fatalf("newSubprocess with exited stub = (%v, %v), want (nil, ESRCH)", sp, err)
	}
}
