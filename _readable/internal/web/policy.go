package web

import (
	"errors"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var denied = errors.New("web capture refused by policy")
var hostPattern = regexp.MustCompile(`^([a-z0-9-]+\.)+[a-z]{2,63}$`)
var pathPattern = regexp.MustCompile(`^/[a-zA-Z0-9_./-]*$`)
var sensitive = regexp.MustCompile(`(?i)(authorization|set-cookie|cookie|password|passwd|api[_-]?key|token|session(id)?|secret|csrf)["' ]*[=:]|bearer[[:space:]]+|https?://[^/[:space:]]+@|-----BEGIN [A-Z ]*PRIVATE KEY`)
var opaque = regexp.MustCompile(`[a-zA-Z0-9_-]{24,}|(?i:token|secret|password|session|api[_-]?key|auth|reset)`)

// RU: Разрешаем только простые публичные пути на явно указанном HTTPS-сайте.
// EN: Permit only plain public paths on the explicitly selected HTTPS origin.
func allowed(origin, raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && origin == "https://"+u.Host && hostPattern.MatchString(u.Host) &&
		len(raw) <= 2048 && raw == origin+u.Path && pathPattern.MatchString(u.Path) && !strings.Contains(u.Path, "..") && !opaque.MatchString(u.Path) && !opaque.MatchString(u.Host)
}

// RU: Пилот работает по IPv4 и отбрасывает специальные диапазоны до соединения.
// EN: Restrict the pilot to IPv4 and reject special ranges before connecting.
func public(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, block := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(block).Contains(ip) {
			return false
		}
	}
	return true
}

// RU: Проверяем все строки заголовков до чтения тела. Неизвестные варианты отклоняем.
// EN: Inspect every header line before reading the body. Reject unknown variants.
func permitted(h http.Header) error {
	for _, key := range []string{"Cookie", "Set-Cookie", "Authorization", "Proxy-Authorization", "Content-Range", "Content-Encoding", "Trailer"} {
		if len(h.Values(key)) != 0 {
			return denied
		}
	}
	for _, value := range h.Values("Cache-Control") {
		v := strings.ToLower(value)
		if strings.Contains(v, "private") || strings.Contains(v, "no-store") {
			return denied
		}
	}
	for _, value := range h.Values("Vary") {
		if !strings.EqualFold(strings.TrimSpace(value), "Accept-Encoding") {
			return denied
		}
	}
	return nil
}

// RU: Разрешаем только ожидаемый тип содержимого без произвольных параметров.
// EN: Accept only the expected media type without arbitrary parameters.
func media(h http.Header, kind string) (string, error) {
	if permitted(h) != nil {
		return "", denied
	}
	typ, p, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || len(h.Values("Content-Type")) != 1 || len(p) > 0 && (len(p) != 1 || !strings.EqualFold(p["charset"], "utf-8")) {
		return "", denied
	}
	switch kind {
	case "page":
		if typ == "text/html" || typ == "text/plain" {
			return typ, nil
		}
	case "style":
		if typ == "text/css" {
			return typ, nil
		}
	case "image":
		switch typ {
		case "image/png", "image/jpeg", "image/webp", "image/gif":
			return typ, nil
		}
	}
	return "", denied
}
