package transport

import (
	"context"
	"io"
)

// RU: Поставщик отдаёт поток по хешу. Получатель закрывает его и проверяет содержимое.
// EN: A provider streams by digest. The receiver closes the stream and checks its contents.
type Provider interface {
	// RU: Open учитывает отмену до завершения чтения.
	// EN: Open respects cancellation throughout the read.
	Open(ctx context.Context, digest string) (io.ReadCloser, error)
}
