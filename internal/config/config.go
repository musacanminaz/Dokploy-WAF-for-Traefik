package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Edge      EdgeConfig      `yaml:"edge"`
	API       APIConfig       `yaml:"api"`
	Redis     RedisConfig     `yaml:"redis"`
	Coraza    CorazaConfig    `yaml:"coraza"`
	GeoIP     GeoIPConfig     `yaml:"geoip"`
	RateLimit RateLimitConfig `yaml:"ratelimit"`
	Analyzer  AnalyzerConfig  `yaml:"analyzer"`
	Log       LogConfig       `yaml:"log"`
}

type EdgeConfig struct {
	Listen            string        `yaml:"listen"`
	Upstream          string        `yaml:"upstream"`
	TrustProxyHeaders bool          `yaml:"trust_proxy_headers"`
	BodyLimitBytes    int64         `yaml:"body_limit_bytes"`
	ReadTimeout       time.Duration `yaml:"read_timeout"`
	WriteTimeout      time.Duration `yaml:"write_timeout"`
	BlockMode         bool          `yaml:"block_mode"` // false = detect-only
}

type APIConfig struct {
	Listen    string `yaml:"listen"`
	AuthToken string `yaml:"auth_token"`
}

type RedisConfig struct {
	Addr     string `yaml:"addr"`
	Password string `yaml:"password"`
	DB       int    `yaml:"db"`
}

type CorazaConfig struct {
	Enabled       bool     `yaml:"enabled"`
	IncludeCRS    bool     `yaml:"include_crs"`
	ParanoiaLevel int      `yaml:"paranoia_level"`
	ExtraRules    []string `yaml:"extra_rules"`
	AnomalyInbound  int    `yaml:"anomaly_threshold_inbound"`
	AnomalyOutbound int    `yaml:"anomaly_threshold_outbound"`
}

type GeoIPConfig struct {
	Enabled          bool     `yaml:"enabled"`
	DBPath           string   `yaml:"db_path"`
	BlockedCountries []string `yaml:"blocked_countries"`
	AllowedCountries []string `yaml:"allowed_countries"`
}

type RateLimitConfig struct {
	Enabled     bool          `yaml:"enabled"`
	RPS         float64       `yaml:"rps"`
	Burst       int           `yaml:"burst"`
	BanDuration time.Duration `yaml:"ban_duration"`
	BanAfter    int           `yaml:"ban_after_violations"`
}

type AnalyzerConfig struct {
	Enabled              bool          `yaml:"enabled"`
	BruteForceThreshold  int           `yaml:"brute_force_threshold"`
	BruteForceWindow     time.Duration `yaml:"brute_force_window"`
	BruteForceBanTime    time.Duration `yaml:"brute_force_ban_time"`
	BruteForcePaths      []string      `yaml:"brute_force_paths"`
}

type LogConfig struct {
	Level  string `yaml:"level"`
	Pretty bool   `yaml:"pretty"`
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	c := defaults()
	if err := yaml.Unmarshal(raw, c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	applyEnvOverrides(c)
	return c, nil
}

func defaults() *Config {
	return &Config{
		Edge: EdgeConfig{
			Listen:            ":8080",
			Upstream:          "http://traefik:80",
			TrustProxyHeaders: true,
			BodyLimitBytes:    10 << 20,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			BlockMode:         true,
		},
		API:   APIConfig{Listen: ":9090"},
		Redis: RedisConfig{Addr: "redis:6379"},
		Coraza: CorazaConfig{
			Enabled:         true,
			IncludeCRS:      true,
			ParanoiaLevel:   1,
			AnomalyInbound:  5,
			AnomalyOutbound: 4,
		},
		RateLimit: RateLimitConfig{
			Enabled:     true,
			RPS:         50,
			Burst:       100,
			BanDuration: 15 * time.Minute,
			BanAfter:    3,
		},
		Analyzer: AnalyzerConfig{
			Enabled:             true,
			BruteForceThreshold: 10,
			BruteForceWindow:    5 * time.Minute,
			BruteForceBanTime:   1 * time.Hour,
			BruteForcePaths:     []string{"/login", "/api/auth", "/wp-login.php"},
		},
		Log: LogConfig{Level: "info", Pretty: false},
	}
}

func applyEnvOverrides(c *Config) {
	if v := os.Getenv("WAF_REDIS_ADDR"); v != "" {
		c.Redis.Addr = v
	}
	if v := os.Getenv("WAF_UPSTREAM"); v != "" {
		c.Edge.Upstream = v
	}
	if v := os.Getenv("WAF_API_TOKEN"); v != "" {
		c.API.AuthToken = v
	}
}
