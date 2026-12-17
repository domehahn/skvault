//go:build !unix

package lease

import "errors"

func lockFile(string) (func(), error) {
	return nil, errors.New("persistent lease store needs a unix platform (process lock)")
}
