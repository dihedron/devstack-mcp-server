// Package connect is the client of the server running as a service: the MCP
// client starts it, and it carries the protocol to the service's socket.
package connect

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
)

// Connect is the command that carries standard input and output to the service.
type Connect struct {
	// Socket is the socket of the service.
	Socket string `long:"socket" default:"/run/devstack-mcp-server/mcp.sock" description:"The socket of the service."`
}

// Execute is the real implementation of the Connect command.
func (cmd *Connect) Execute(args []string) error {
	return bridge(cmd.Socket, os.Stdin, os.Stdout)
}

// bridge copies in to the socket and the socket to out, until the server closes.
func bridge(socket string, in io.Reader, out io.Writer) error {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return fmt.Errorf("connecting to the service (is the socket enabled, and are you in its group?): %w", err)
	}
	defer func() { _ = conn.Close() }()
	go func() {
		if _, err := io.Copy(conn, in); err != nil {
			slog.Error("sending to the service", "error", err)
		}
		// the end of the input is the end of the session, not of the answers
		if err := conn.CloseWrite(); err != nil {
			slog.Debug("closing the sending side", "error", err)
		}
	}()
	if _, err := io.Copy(out, conn); err != nil {
		return fmt.Errorf("receiving from the service: %w", err)
	}
	return nil
}
