package factory

import (
	"context"
	"fmt"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/postgres"
	"github.com/bearice/exitward/internal/store/sqlite"
)

func Open(ctx context.Context, cfg config.DatabaseConfig) (store.Store, error) {
	switch cfg.Driver {
	case "sqlite":
		return sqlite.Open(ctx, cfg)
	case "postgres":
		return postgres.Open(ctx, cfg)
	default:
		return nil, fmt.Errorf("unsupported database driver %q", cfg.Driver)
	}
}
