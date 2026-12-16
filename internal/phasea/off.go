//go:build !socketprototype || !linux || !cgo

package phasea

import (
	"context"
	"errors"
)

const Supported = false

func Configure(context.Context, Boundary, string, bool) error {
	return errors.New("UDP receiver verification requires a Linux socketprototype build with cgo")
}
