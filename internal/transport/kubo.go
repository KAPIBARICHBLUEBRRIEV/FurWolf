package transport

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"regexp"
)

// RU: Kubo связывает выбранный объект с CID и локальным RPC тестового узла.
// EN: Kubo binds one selected object to a CID and the test node's local RPC.
type Kubo struct {
	Address netip.AddrPort
	Digest  string
	CID     string
}

var labCID = regexp.MustCompile(`^b(afybe|afkre)[i-p][a-z2-7]{52}$`)

// RU: Open читает один CIDv1 через cat. Проверку полученных байтов выполняет store.PutExpected.
// EN: Open reads one CIDv1 via cat. store.PutExpected verifies the resulting bytes.
func (k Kubo) Open(ctx context.Context, digest string) (io.ReadCloser, error) {
	if k.Address.Addr() != netip.MustParseAddr("127.0.0.1") || k.Address.Port() == 0 || digest == "" || digest != k.Digest || !labCID.MatchString(k.CID) {
		return nil, errors.New("invalid lab endpoint or object mapping")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+k.Address.String()+"/api/v0/cat?arg="+k.CID, nil)
	if err != nil {
		return nil, err
	}
	return requestLocal(req)
}
