package node

import (
	"context"
	"fmt"
	"math"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: Fetch проверяет отдельно полученное описание и лимит до обращения к выбранному узлу.
// EN: Fetch checks independently supplied metadata and the byte cap before contacting the chosen peer.
func Fetch(ctx context.Context, root string, raw []byte, id string, limit int64, peer transport.Provider) error {
	return FetchReplica(ctx, root, raw, id, limit, math.MaxInt64, peer)
}

// RU: FetchReplica проверяет размер до запроса и передаёт общую квоту хранилищу.
// EN: FetchReplica checks size before requesting bytes and passes the total quota to storage.
func FetchReplica(ctx context.Context, root string, raw []byte, id string, limit, quota int64, peer transport.Provider) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b, state, err := trust.Check(root, raw, id)
	if err != nil {
		return err
	}
	if state != trust.Trusted {
		return fmt.Errorf("signer: %s", state)
	}
	c := b.Capture
	if c.Size > limit {
		return fmt.Errorf("object exceeds limit of %d bytes", limit)
	}
	if f, err := store.Open(root, c.Hash); err == nil {
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if info.Size() != c.Size {
			return store.ErrIntegrity
		}
		return nil
	}
	if err := store.CheckQuota(root, c.Hash, c.Size, quota); err != nil {
		return err
	}
	body, err := peer.Open(ctx, c.Hash)
	if err != nil {
		return err
	}
	defer body.Close()
	return store.PutReplica(ctx, root, body, c.Hash, c.Size, quota)
}
