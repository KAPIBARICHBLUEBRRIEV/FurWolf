package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
)

type Direct struct{ Address netip.AddrPort }

// RU: Open обращается только к числовому адресу обратной петли без прокси и перенаправлений.
// EN: Open contacts only a numeric loopback address without proxies or redirects.
func (d Direct) Open(ctx context.Context, digest string) (io.ReadCloser, error) {
	if !d.Address.Addr().IsLoopback() || d.Address.Addr().Zone() != "" || d.Address.Port() == 0 {
		return nil, errors.New("lab requires loopback")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+d.Address.String()+"/objects/"+digest, nil)
	if err != nil {
		return nil, err
	}
	return requestLocal(req)
}

// RU: requestLocal применяет одинаковые ограничения к прямой передаче и RPC.
// EN: requestLocal applies the same limits to direct and RPC transfers.
func requestLocal(req *http.Request) (io.ReadCloser, error) {
	return requestPeer(req, nil)
}

// RU: requestPeer задаёт одинаковые ограничения для локальных и защищённых запросов.
// EN: requestPeer enforces the same bounds on local and authenticated requests.
func requestPeer(req *http.Request, cfg *tls.Config) (io.ReadCloser, error) {
	client := http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: cfg, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192},
		// RU: Возвращаем первый ответ, исключая смену поставщика.
		// EN: Return the first response to prevent switching providers.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if req.Header.Get("FurWolf-Challenge") != "" && (resp.Header.Get("FurWolf-Response") != "1" || resp.ContentLength != 32) {
		resp.Body.Close()
		return nil, errors.New("invalid challenge response")
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("provider HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// RU: ShareOne разрешает только чтение одного выбранного объекта на локальном стенде.
// EN: ShareOne permits reading just one selected object on the local test bench.
func ShareOne(root, digest string) http.Handler {
	// RU: Перед отправкой проверяем копию поставщика и скрываем локальные пути при ошибках.
	// EN: Verify the provider copy before sending and suppress local paths on errors.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/objects/"+digest {
			http.NotFound(w, r)
			return
		}
		f, err := store.Open(root, digest)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		io.Copy(w, f)
	})
}
