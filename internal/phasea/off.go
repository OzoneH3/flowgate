//go:build !socketprototype || !linux || !cgo

package phasea

import (
	"context"
	"errors"
)

const Supported = false

func Configure(context.Context, Boundary, string, string, bool) error {
	return errors.New("UDP receiver verification requires a Linux socketprototype build with cgo")
}

func RecoverOwned(_ string, _ Boundary, reclaim func() error) error {
	if err := CheckUnenrolled(); err != nil {
		return err
	}
	return reclaim()
}
