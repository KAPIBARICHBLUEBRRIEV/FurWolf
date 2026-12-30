package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html"
)

type resource struct{ address, kind string }
type exchange struct {
	resource
	mime string
	at   time.Time
	body []byte
}

// RU: Получаем адреса один раз. TLS сверяет исходное имя, сокет использует проверенный IP.
// EN: Resolve once. TLS verifies the original hostname while the socket uses a pinned IP.
func Save(root, origin, raw string, consent bool) (Result, error) {
	if !consent || !allowed(origin, raw) {
		return Result{}, denied
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host := strings.TrimPrefix(origin, "https://")
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host+".")
	if err != nil || len(ips) == 0 {
		return Result{}, errors.New("origin lookup failed")
	}
	for _, ip := range ips {
		if !public(ip) {
			return Result{}, denied
		}
	}
	tr := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 32768}
	defer tr.CloseIdleConnections()
	// RU: Запрещаем смену назначения и повторное разрешение имени.
	// EN: Prevent destination changes and a second DNS lookup.
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != host+":443" {
			return nil, denied
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(ips[0].String(), "443"))
	}
	return capture(ctx, tr, root, origin, raw)
}

// RU: Собираем прямые зависимости без исполнения кода. Не переходим по чужим ссылкам.
// EN: Discover direct dependencies without executing code or following external links.
func dependencies(page exchange, origin string) ([]resource, error) {
	base, _ := url.Parse(page.address)
	seen := map[string]bool{page.address: true}
	var assets []resource
	z := html.NewTokenizer(bytes.NewReader(page.body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			if z.Err() != io.EOF {
				return nil, denied
			}
			return assets, nil
		case html.StartTagToken, html.SelfClosingTagToken:
			tag := z.Token()
			if tag.Data == "base" || tag.Data == "form" || tag.Data == "input" {
				return nil, denied
			}
			if tag.Data != "img" && tag.Data != "link" {
				continue
			}
			var src, href, rel string
			for _, a := range tag.Attr {
				switch a.Key {
				case "src":
					src = a.Val
				case "href":
					href = a.Val
				case "rel":
					rel = a.Val
				}
			}
			kind := "image"
			if tag.Data == "link" {
				if !strings.EqualFold(rel, "stylesheet") {
					continue
				}
				src, kind = href, "style"
			}
			if src == "" {
				continue
			}
			u, err := base.Parse(src)
			if err != nil || !allowed(origin, u.String()) {
				return nil, denied
			}
			if !seen[u.String()] {
				if len(assets) >= 16 {
					return nil, denied
				}
				seen[u.String()] = true
				assets = append(assets, resource{u.String(), kind})
			}
		}
	}
}

// RU: RoundTrip не следует редиректам. Проверяем весь комплект до первой записи на диск.
// EN: RoundTrip never follows redirects. Validate the complete set before any disk write.
func capture(ctx context.Context, tr http.RoundTripper, root, origin, raw string) (Result, error) {
	queue := []resource{{raw, "page"}}
	var records []exchange
	prior, modified := previous(root, raw)
	remaining := int64(8 << 20)
	for i := 0; i < len(queue); i++ {
		item := queue[i]
		if !allowed(origin, item.address) {
			return Result{}, denied
		}
		req, err := http.NewRequestWithContext(ctx, "GET", item.address, nil)
		if err != nil {
			return Result{}, denied
		}
		req.Header.Set("User-Agent", "FurWolf/0.1")
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("Cache-Control", "no-cache")
		if i == 0 && modified != "" {
			req.Header.Set("If-Modified-Since", modified)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return Result{}, errors.New("web request failed")
		}
		if resp.StatusCode == 304 && i == 0 && modified != "" {
			resp.Body.Close()
			if permitted(resp.Header) != nil || len(resp.Trailer) > 0 {
				return Result{}, denied
			}
			prior.Unchanged = true
			return prior, nil
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			return Result{}, fmt.Errorf("%s HTTP %d", item.kind, resp.StatusCode)
		}
		typ, err := media(resp.Header, item.kind)
		limit := min(remaining, 2<<20)
		if err != nil || resp.ContentLength > limit || len(resp.Trailer) > 0 {
			resp.Body.Close()
			return Result{}, denied
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close()
		if err != nil || int64(len(body)) > limit || len(resp.Trailer) > 0 || sensitive.Match(body) || strings.HasPrefix(typ, "text/") && !utf8.Valid(body) {
			return Result{}, denied
		}
		remaining -= int64(len(body))
		if i == 0 {
			modified = date(resp.Header.Get("Last-Modified"))
		}
		r := exchange{item, typ, time.Now().UTC(), body}
		records = append(records, r)
		if typ == "text/html" {
			more, err := dependencies(r, origin)
			if err != nil {
				return Result{}, err
			}
			queue = append(queue, more...)
		}
	}
	return persist(root, records, modified)
}
