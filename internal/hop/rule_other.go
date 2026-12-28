//go:build !linux

package hop

import "errors"

func install(span, int, string, int) (func() error, error) {
	return nil, errors.New("automatic Hysteria port hopping requires Linux nftables")
}
