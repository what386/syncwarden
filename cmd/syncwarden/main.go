package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"syncwarden/internal/command"
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() { <-signals; cancel(); signal.Reset(os.Interrupt, syscall.SIGTERM) }()
	code := command.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	signal.Stop(signals)
	cancel()
	os.Exit(code)
}
