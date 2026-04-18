package main

import (
	"context"
	"flag"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/dokploy/waf/internal/analyzer"
	"github.com/dokploy/waf/internal/api"
	"github.com/dokploy/waf/internal/config"
	"github.com/dokploy/waf/internal/store"
)

func main() {
	cfgPath := flag.String("config", "/etc/waf/config.yaml", "path to config file")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		panic(err)
	}
	setupLogger(cfg.Log)

	st, err := store.New(cfg.Redis.Addr, cfg.Redis.Password, cfg.Redis.DB)
	if err != nil {
		log.Fatal().Err(err).Msg("redis")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if cfg.Analyzer.Enabled {
		a := analyzer.New(st, cfg.Analyzer)
		go a.Run(ctx)
		log.Info().Msg("analyzer started")
	}

	srv := api.New(st, cfg.API.AuthToken)
	httpSrv := &http.Server{
		Addr:         cfg.API.Listen,
		Handler:      srv.Router(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 0, // SSE needs no write deadline
	}

	go func() {
		log.Info().Str("listen", cfg.API.Listen).Msg("api listening")
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal().Err(err).Msg("http")
		}
	}()

	waitForSignal()
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	_ = httpSrv.Shutdown(shutdownCtx)
}

func setupLogger(c config.LogConfig) {
	lvl, err := zerolog.ParseLevel(c.Level)
	if err != nil {
		lvl = zerolog.InfoLevel
	}
	zerolog.SetGlobalLevel(lvl)
	if c.Pretty {
		log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339})
	}
}

func waitForSignal() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
}
