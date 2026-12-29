package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rumpl/incident-events/incidentio"
	"github.com/rumpl/incident-events/mcpserver"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	var level slog.LevelVar
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: &level}))
	err := run(ctx, logger, &level)
	stop()
	if err != nil {
		logger.Error("incident-events exited with error", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, logger *slog.Logger, level *slog.LevelVar) error {
	stdio := flag.Bool("stdio", env("INCIDENTIO_STDIO", "") == "true", "serve MCP over stdio instead of Streamable HTTP")
	addr := flag.String("addr", env("INCIDENTIO_ADDR", "127.0.0.1:8090"), "MCP HTTP listen address (ignored with -stdio)")
	mode := flag.String("mode", env("INCIDENTIO_MODE", "poll"), "poll, webhook or both")
	pollInterval := flag.Duration("poll-interval", envDuration("INCIDENTIO_POLL_INTERVAL", 30*time.Second), "poll interval")
	webhookAddr := flag.String("webhook-addr", env("INCIDENTIO_WEBHOOK_ADDR", "127.0.0.1:8091"), "webhook listen address (serves /webhook)")
	baseURL := flag.String("base-url", env("INCIDENTIO_BASE_URL", incidentio.DefaultBaseURL), "incident.io API base URL")
	statePath := flag.String("state", env("INCIDENTIO_STATE", ""), "JSON file remembering reported changes across restarts")
	services := flag.String("services", env("INCIDENTIO_SERVICES", ""), "comma-separated services to watch (names or IDs)")
	teams := flag.String("teams", env("INCIDENTIO_TEAMS", ""), "comma-separated teams to watch (names or IDs)")
	sources := flag.String("alert-sources", env("INCIDENTIO_ALERT_SOURCES", ""), "comma-separated alert sources to watch (names or IDs)")
	minSeverity := flag.String("min-severity", env("INCIDENTIO_MIN_SEVERITY", ""), "minimum incident severity (name or rank)")
	logLevel := flag.String("log-level", env("INCIDENTIO_LOG_LEVEL", "info"), "debug, info, warn or error")
	flag.Parse()

	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		return fmt.Errorf("invalid -log-level: %w", err)
	}
	cfg := incidentio.Config{
		APIKey:        os.Getenv("INCIDENTIO_API_KEY"),
		BaseURL:       *baseURL,
		Mode:          incidentio.Mode(*mode),
		PollInterval:  *pollInterval,
		WebhookAddr:   *webhookAddr,
		WebhookSecret: os.Getenv("INCIDENTIO_WEBHOOK_SECRET"),
		Filter: incidentio.Filter{
			Services:     split(*services),
			Teams:        split(*teams),
			AlertSources: split(*sources),
			MinSeverity:  *minSeverity,
		},
		Logger: logger,
	}
	if *statePath != "" {
		cfg.State = incidentio.FileState{Path: *statePath}
	}
	w, err := incidentio.New(ctx, cfg)
	if err != nil {
		return err
	}
	if err := w.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = w.Close() }()

	if *stdio {
		logger.Info("incident-events MCP server running on stdio", "mode", cfg.Mode)
		return mcpserver.ServeStdio(ctx, w, os.Stdin, os.Stdout)
	}
	srv, err := mcpserver.Listen(*addr, w)
	if err != nil {
		return err
	}
	if err := srv.Start(); err != nil {
		return err
	}
	logger.Info("incident-events MCP server listening", "url", srv.URL(), "mode", cfg.Mode)
	select {
	case <-ctx.Done():
	case err = <-srv.Errors():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if closeErr := srv.Close(shutdownCtx); err == nil {
		err = closeErr
	}
	return err
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if d, err := time.ParseDuration(env(key, "")); err == nil {
		return d
	}
	return fallback
}

func split(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
