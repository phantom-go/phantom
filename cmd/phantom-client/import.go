// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/phantom-go/phantom/client"
	"github.com/phantom-go/phantom/internal/config"
)

// importLink reads one phantom:// link from in, tries it with check and saves
// it as the new configuration file path. A link the server refuses is not
// saved; one that cannot be tried, because there is no way to the server at the
// moment, is.
//
// The link is read from the input, never taken from the command line: it
// contains the password, and arguments stay in the shell's history and are
// visible to every user of the machine while the program runs.
func importLink(in io.Reader, out io.Writer, path string, check func(*config.Config) error) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists; move it away first, or name another file with --config", path)
	}
	fmt.Fprintln(out, "Paste the phantom:// link and press Enter:")
	line, err := bufio.NewReader(io.LimitReader(in, 16<<10)).ReadString('\n')
	if err != nil && err != io.EOF {
		return err
	}
	c, err := config.ParseLink(line)
	if err != nil {
		return err
	}
	full := &config.Config{Client: *c}
	if err := full.Validate(); err != nil {
		return err
	}
	fmt.Fprintf(out, "Connecting to %s ...\n", c.ServerAddr)
	err = check(full)
	var ne net.Error
	if err != nil && !errors.As(err, &ne) {
		return fmt.Errorf("not saved: %w", err)
	}
	if serr := config.SaveClient(path, c); serr != nil {
		return serr
	}
	if err != nil {
		fmt.Fprintf(out, "Could not reach the server: %v\n", err)
	} else {
		fmt.Fprintln(out, "Connected: the server accepts the password.")
	}
	fmt.Fprintf(out, "Saved %s. It contains the password.\n", path)
	fmt.Fprintf(out, "Run phantom-client --config %s, then use the SOCKS5 proxy %s.\n", path, c.Socks5Addr)
	return nil
}

const checkTimeout = 20 * time.Second

// checkServer makes sure that the server can be reached and accepts the
// password.
func checkServer(cfg *config.Config) error {
	settings := clientConfig(&cfg.Client)
	settings.Logger = nil // the caller reports what goes wrong
	c, err := client.New(settings)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	_, err = c.Ping(ctx)
	return err
}

// isLink reports whether a command-line argument is a link.
func isLink(arg string) bool {
	return strings.HasPrefix(strings.ToLower(arg), "phantom://")
}
