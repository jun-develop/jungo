package main

import (
	"fmt"
	"net"
	"strconv"

	"github.com/jun-develop/junkit/console"
	"github.com/jun-develop/junkit/stringx"
)

// IsPortInUse attempts to bind to the given port on localhost.
func IsPortInUse(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return true
	}
	_ = ln.Close()

	return false
}

// promptAppName prompts and normalizes application name.
func promptAppName(term *console.Terminal, question, defaultName string) (string, error) {
	for {
		raw, err := term.Prompt(question, defaultName)
		if err != nil {
			return "", err
		}

		norm := stringx.Slug(raw)
		if norm == "" {
			term.Error("Invalid name. Must contain alphanumeric characters.")
			continue
		}
		
		if norm != raw {
			term.Info("Normalized app name to: %s", norm)
		}
		return norm, nil
	}
}

// promptPort asks for a TCP port number (1-65535) and checks availability.
func promptPort(term *console.Terminal, question string, defaultPort, excludePort int) (int, error) {
	for {
		raw, err := term.Prompt(question, strconv.Itoa(defaultPort))
		if err != nil {
			return 0, err
		}

		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			term.Error("Invalid port. Must be a number between 1 and 65535.")
			continue
		}

		if excludePort > 0 && port == excludePort {
			term.Error("Port %d conflicts with the app/db port (%d). Must be different.", port, excludePort)
			continue
		}

		if IsPortInUse(port) {
			term.Warn("Port %d appears to be currently in use on localhost.", port)
			confirm, err := term.Confirm(fmt.Sprintf("Use port %d anyway?", port), false)
			if err != nil {
				return 0, err
			}
			if !confirm {
				continue
			}
		} else {
			term.Success("Port %d is available", port)
		}

		return port, nil
	}
}
