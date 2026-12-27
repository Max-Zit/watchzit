//go:build !linux

package helper

import "errors"

func freeSpace(string) (uint64, error) { return 0, errors.ErrUnsupported }
