package web

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// RU: Формируем ключ SURT для простых адресов пилота без параметров.
// EN: Build a SURT index key for the pilot's query-free URLs.
func surt(raw string) string {
	u, _ := url.Parse(raw)
	labels := strings.Split(strings.TrimPrefix(u.Host, "www."), ".")
	slices.Reverse(labels)
	key := strings.ToLower(u.Path)
	if len(key) > 1 {
		key = strings.TrimSuffix(key, "/")
	}
	return strings.Join(labels, ",") + ")" + key
}

// RU: Каждый ответ занимает отдельный gzip-блок. В HTTP сохраняем только разрешённые поля.
// EN: Write one gzip member per response and retain only approved HTTP fields.
func appendResponse(warc *bytes.Buffer, r exchange) (string, error) {
	offset := warc.Len()
	sum := sha256.Sum256(r.body)
	digest := "sha256:" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])
	typ := r.mime
	if strings.HasPrefix(typ, "text/") {
		typ += "; charset=utf-8"
	}
	header := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", typ, len(r.body))
	gz := gzip.NewWriter(warc)
	fmt.Fprintf(gz, "WARC/1.1\r\nWARC-Type: response\r\nWARC-Record-ID: <urn:uuid:%s>\r\nWARC-Target-URI: %s\r\nWARC-Date: %s\r\nWARC-Payload-Digest: %s\r\nContent-Type: application/http; msgtype=response\r\nContent-Length: %d\r\n\r\n%s", uuid.NewString(), r.address, r.at.Format(time.RFC3339), digest, len(header)+len(r.body), header)
	gz.Write(r.body)
	gz.Write([]byte("\r\n\r\n"))
	if err := gz.Close(); err != nil {
		return "", err
	}
	meta, err := json.Marshal(map[string]string{"url": r.address, "mime": r.mime, "status": "200", "digest": digest, "length": fmt.Sprint(warc.Len() - offset), "offset": fmt.Sprint(offset), "filename": "data.warc.gz"})
	return fmt.Sprintf("%s %s %s\n", surt(r.address), r.at.Format("20060102150405"), meta), err
}

// RU: Упаковываем WARC без дополнительного сжатия для чтения по смещениям CDXJ.
// EN: Store WARC without outer compression so CDXJ byte offsets remain seekable.
func bundle(records []exchange) ([]byte, error) {
	var warc, output, pages bytes.Buffer
	var index []string
	for _, r := range records {
		line, err := appendResponse(&warc, r)
		if err != nil {
			return nil, err
		}
		index = append(index, line)
	}
	slices.Sort(index)
	page := records[0]
	ts := page.at.Format(time.RFC3339)
	pages.WriteString(`{"format":"json-pages-1.0","id":"pages","title":"FurWolf"}` + "\n")
	if err := json.NewEncoder(&pages).Encode(map[string]string{"id": uuid.NewString(), "url": page.address, "title": page.address, "ts": ts}); err != nil {
		return nil, err
	}
	z := zip.NewWriter(&output)
	var resources []map[string]any
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{"archive/data.warc.gz", warc.Bytes()},
		{"indexes/index.cdx", []byte(strings.Join(index, ""))},
		{"pages/pages.jsonl", pages.Bytes()},
	} {
		w, err := z.CreateHeader(&zip.FileHeader{Name: entry.name, Method: zip.Store})
		if err != nil {
			return nil, err
		}
		if _, err = w.Write(entry.data); err != nil {
			return nil, err
		}
		resources = append(resources, map[string]any{"path": entry.name, "name": path.Base(entry.name), "bytes": len(entry.data), "hash": fmt.Sprintf("sha256:%x", sha256.Sum256(entry.data))})
	}
	manifest, err := z.Create("datapackage.json")
	if err != nil {
		return nil, err
	}
	if err = json.NewEncoder(manifest).Encode(map[string]any{"profile": "data-package", "wacz_version": "1.1.1", "created": ts, "software": "FurWolf", "resources": resources, "mainPageUrl": page.address, "mainPageDate": ts}); err != nil {
		return nil, err
	}
	if err = z.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
