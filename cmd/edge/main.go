package main

import (
	"context"
	"flag"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/dokploy/waf/internal/config"
	"github.com/dokploy/waf/internal/edge"
	"github.com/dokploy/waf/internal/geo"
	"github.com/dokploy/waf/internal/ratelimit"
	"github.com/dokploy/waf/internal/rules"
	"github.com/dokploy/waf/internal/store"
	wafengine "github.com/dokploy/waf/internal/waf"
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

	var corazaEng *wafengine.Engine
	if cfg.Coraza.Enabled {
		corazaEng, err = wafengine.New(cfg.Coraza)
		if err != nil {
			log.Fatal().Err(err).Msg("coraza")
		}
		log.Info().Msg("coraza + OWASP CRS loaded")
	}

	var geoResolver *geo.Resolver
	if cfg.GeoIP.Enabled && cfg.GeoIP.DBPath != "" {
		geoResolver, err = geo.Open(cfg.GeoIP.DBPath, cfg.GeoIP.BlockedCountries, cfg.GeoIP.AllowedCountries)
		if err != nil {
			log.Warn().Err(err).Msg("geoip disabled: could not open db")
		} else {
			defer geoResolver.Close()
			log.Info().Strs("blocked", cfg.GeoIP.BlockedCountries).Msg("geoip loaded")
		}
	}

	var rl *ratelimit.Limiter
	if cfg.RateLimit.Enabled {
		rl = ratelimit.New(st.Client(), cfg.RateLimit.RPS, cfg.RateLimit.Burst)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ev := rules.NewEvaluator(st)
	ev.Start(ctx, 10*time.Second)

	srv, err := edge.New(edge.Deps{
		Cfg: cfg.Edge, RLCfg: cfg.RateLimit, GeoCfg: cfg.GeoIP,
		Coraza: corazaEng, Store: st, RL: rl, Geo: geoResolver, Rules: ev,
	})
	if err != nil {
		log.Fatal().Err(err).Msg("edge")
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/", srv.Handler())

	httpSrv := &http.Server{
		Addr:         cfg.Edge.Listen,
		Handler:      mux,
		ReadTimeout:  cfg.Edge.ReadTimeout,
		WriteTimeout: cfg.Edge.WriteTimeout,
	}

	go func() {
		log.Info().Str("listen", cfg.Edge.Listen).Str("upstream", cfg.Edge.Upstream).Msg("edge listening")
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal().Err(err).Msg("http")
		}
	}()

	waitForSignal()
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	_ = httpSrv.Shutdown(shutdownCtx)
	ev.Stop()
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
