// Copyright 2019 Path Network, Inc. All rights reserved.
// Copyright 2024 Konrad Zemek <konrad.zemek@gmail.com>
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package buffers

import (
	"math"
	"sync"
)

// How the buffer pool works
// ─────────────────────────
// sync.Pool stores reusable objects to reduce heap allocation pressure.
// Each pooled object here is a *[]byte — a pointer to a slice header.
//
// A slice header is a small 24-byte struct (on 64-bit) with three fields:
//
//     ┌──────────────────┬────────┬──────────┐
//     │ pointer (to data)│ length │ capacity │
//     └──────────────────┴────────┴──────────┘
//
// The New function creates a 65535-byte backing array via make(), then
// returns &slice — a heap-allocated pointer to the slice header. The pool
// stores this *[]byte.
//
// Get() retrieves the *[]byte from the pool, dereferences it to copy the
// slice header into a plain []byte, and returns that. The caller works
// with a regular []byte value backed by the pooled array.
//
// Put() receives the caller's []byte (a function parameter, i.e. a local
// copy of the slice header), takes its address with &buf, and stores that
// pointer in the pool. Because &buf escapes into the pool, the compiler
// heap-allocates a new slice header (~24 bytes) on every Put call. The
// expensive 65535-byte backing array is reused, but the slice header is
// freshly allocated each cycle. This is a minor overhead compared to
// allocating the full buffer, and is an acceptable trade-off for the
// simpler API of passing plain []byte values rather than *[]byte pointers.

var buffers sync.Pool

func init() {
	buffers.New = func() any {
		slice := make([]byte, math.MaxUint16)
		return &slice
	}
}

// Get retrieves a zeroed, full-length buffer (65535 bytes) from the pool,
// or allocates a new one if the pool is empty.
func Get() []byte {
	return *buffers.Get().(*[]byte)
}

// Put returns a buffer to the pool for reuse. The buffer is validated and
// sanitized before being stored.
func Put(buf []byte) {
	// SECURITY FIX: Reject buffers whose backing array is not the expected
	// pool size. Without this check, a resliced buffer (e.g. buf[:n]) or a
	// foreign slice could be accepted into the pool. On the next Get() the
	// caller would receive a short buffer — len would be n instead of
	// 65535 — potentially causing short reads or data corruption. The cap
	// check ensures only correctly-sized buffers re-enter the pool.
	if cap(buf) != math.MaxUint16 {
		return
	}

	// SECURITY FIX: Restore the slice length to the full backing array
	// capacity before clearing. If a caller passed a resliced view
	// (buf[:n]) that happened to have the right cap, only n bytes would
	// be zeroed without this step, leaving stale data in bytes n..65534.
	buf = buf[:cap(buf)]

	// SECURITY FIX: Zero the contents of the backing array before
	// returning the buffer to the pool. Without this, the next connection
	// to Get() this buffer would receive memory containing data from the
	// previous connection — PROXY headers, client IP addresses, and
	// potentially application payload. This is a cross-connection
	// information leak.
	//
	// clear(buf) zeroes every byte in the slice (buf[0] through
	// buf[len-1]) but does NOT touch the slice header itself — the
	// pointer, length, and capacity fields remain intact. So after clear:
	//   len(buf)  → still 65535
	//   cap(buf)  → still 65535
	//   buf[0..N] → all 0x00
	//
	// clear() is available since Go 1.21, which matches go.mod.
	clear(buf)

	buffers.Put(&buf)
}
