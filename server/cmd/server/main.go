package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"mws-ai-dev-server/internal/config"
	"mws-ai-dev-server/internal/db"
	"mws-ai-dev-server/internal/httpapi"
)

func main() {
	zerolog.TimeFieldFormat = time.RFC3339Nano
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stdout, TimeFormat: time.RFC3339Nano})

	cfg := config.Load()

	disableDB := os.Getenv("DISABLE_DB") == "1" || os.Getenv("DISABLE_DB") == "true"
	var pool *pgxpool.Pool
	if disableDB {
		log.Warn().Msg("DISABLE_DB enabled; using in-memory store")
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		p, err := db.NewPool(ctx, cfg)
		if err != nil {
			log.Warn().Err(err).Msg("db connect failed; falling back to in-memory store")
		} else {
			pool = p
			defer pool.Close()
		}
	}

	app := fiber.New(fiber.Config{
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	})

	httpapi.Register(app, cfg, pool)

	go func() {
		log.Info().Str("addr", ":"+cfg.ServerPort).Msg("server listening")
		if err := app.Listen(":" + cfg.ServerPort); err != nil {
			log.Error().Err(err).Msg("fiber listen error")
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	_ = shutdownCtx

	if err := app.Shutdown(); err != nil {
		log.Error().Err(err).Msg("shutdown error")
	}
}

