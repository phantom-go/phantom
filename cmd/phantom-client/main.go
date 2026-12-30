// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

// phantom-client offers the connections of package client to the apps of a
// computer, as a SOCKS5 proxy.
package main

import (
	"errors"
	"flag"
	"net"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/phantom-go/phantom/client"
	"github.com/phantom-go/phantom/internal/config"
	"github.com/phantom-go/phantom/internal/logger"
)

var log = logger.New()

// version is injected at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	useQUIC := flag.Bool("quic", false, "use QUIC transport")
	configPath := flag.String("config", "config.json", "path to configuration file")
	doImport := flag.Bool("import", false, "ask for a phantom:// link and save it as the configuration file")
	showVersion := flag.Bool("version", false, "print version and exit")
	logLevel := flag.String("log-level", os.Getenv("PHANTOM_LOG_LEVEL"), "log level: debug, info, warn, error")
	flag.Parse()
	log = logger.NewWithLevel(*logLevel)

	if *showVersion {
		os.Stdout.WriteString("phantom-client " + version + "\n")
		return
	}

	if isLink(*configPath) || slices.ContainsFunc(flag.Args(), isLink) {
		log.Error("a link contains the password and does not belong on the command line, where it stays in the shell's history; run phantom-client --import and paste it")
		os.Exit(2)
	}
	if *doImport {
		if err := importLink(os.Stdin, os.Stderr, *configPath, checkServer); err != nil {
			log.Error("import link", "err", err)
			os.Exit(1)
		}
		return
	}

	cfg, err := config.LoadClient(*configPath)
	if errors.Is(err, os.ErrNotExist) {
		log.Error("there is no configuration file yet; run phantom-client --import and paste your phantom:// link", "file", *configPath)
		os.Exit(1)
	}
	if err != nil {
		log.Error("load config", "err", err)
		os.Exit(1)
	}
	if config.InsecurePermissions(*configPath) {
		log.Warn("config file is readable by other users and contains the password; run: chmod 600 " + *configPath)
	}
	switch cfg.Client.TLSFingerprint {
	case "HelloFirefox_Auto", "HelloEdge_Auto":
		// uTLS's newest Firefox parrot is Firefox 120 (2023) and its Edge
		// parrot is Edge 85 (2020): both stand out against real current
		// browsers and neither offers post-quantum key exchange.
		log.Warn("tls_fingerprint " + cfg.Client.TLSFingerprint + " imitates an outdated browser and has no post-quantum key exchange; HelloChrome_Auto (the default) is recommended")
	}
	if *useQUIC {
		if cfg.Client.Transport == "ws" {
			log.Error("QUIC and transport=ws are mutually exclusive")
			os.Exit(1)
		}
		cfg.Client.Transport = "quic"
	}

	c, err := client.New(clientConfig(&cfg.Client))
	if err != nil {
		log.Error("load config", "err", err)
		os.Exit(1)
	}
	ln, err := net.Listen("tcp", cfg.Client.Socks5Addr)
	if err != nil {
		log.Error("listen socks5", "err", err)
		os.Exit(1)
	}
	log.Info("socks5 listening", "addr", cfg.Client.Socks5Addr)

	// Say goodbye to the server on the way out: it would otherwise keep the
	// connection for up to a minute.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		signal.Stop(stop) // a second one ends the program at once
		ln.Close()
	}()
	serve(ln, c)
	c.Close()
}

// clientConfig returns the settings of the configuration file as package client
// takes them.
func clientConfig(c *config.ClientConfig) client.Config {
	idle := c.IdleTimeout()
	if idle == 0 {
		idle = -1 // never
	}
	return client.Config{
		Server:               c.ServerAddr,
		Password:             c.Password,
		Transport:            c.Transport,
		WSPath:               c.WSPath,
		SkipVerify:           !c.VerifyEnabled(),
		PinnedCertSHA256:     c.PinnedCertSHA256,
		Fingerprint:          c.TLSFingerprint,
		Connections:          c.SessionPoolSize,
		StreamsPerConnection: c.SessionGrowthThreshold,
		IdleTimeout:          idle,
		Logger:               log,
	}
}
