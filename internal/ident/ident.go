// Package ident asks a client's ident server (RFC 1413) which user owns a
// connection.
//
// The answer comes from the client's own machine, so it is only a hint:
// IRC servers show it in place of the user name the client gave, without
// the '~' that marks an unconfirmed name.
package ident

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
)

// Port is the ident service's well-known port.
const Port = 113

// maxReply bounds what is read from the ident server; RFC 1413 replies
// are well under 1000 bytes.
const maxReply = 1000

var (
	ErrNoUser   = errors.New("ident: no user in reply")
	ErrBadReply = errors.New("ident: malformed reply")
)

// Query asks the ident server at the client's address which user owns the
// connection between local (our end) and remote (the client's end). The
// query comes from our address on that connection, as servers expect.
// port is the ident server's port (Port, except in tests).
func Query(ctx context.Context, local, remote *net.TCPAddr, port int) (string, error) {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: local.IP, Zone: local.Zone}}
	target := net.JoinHostPort(remote.IP.String(), strconv.Itoa(port))
	if remote.Zone != "" {
		target = net.JoinHostPort(remote.IP.String()+"%"+remote.Zone, strconv.Itoa(port))
	}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	if _, err := io.WriteString(conn, strconv.Itoa(remote.Port)+" , "+strconv.Itoa(local.Port)+"\r\n"); err != nil {
		return "", err
	}
	line, err := bufio.NewReaderSize(io.LimitReader(conn, maxReply), maxReply).ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return "", err
	}
	return ParseReply(line, remote.Port, local.Port)
}

// ParseReply reads a reply to the query "remotePort , localPort":
//
//	6193, 23 : USERID : UNIX : stjohns
//
// It returns the user id, or ErrNoUser for an ERROR reply, or ErrBadReply.
// The ports must be the ones asked about, so a reply cannot be meant for
// another connection.
func ParseReply(line string, remotePort, localPort int) (string, error) {
	line = strings.TrimRight(line, "\r\n")
	fields := strings.SplitN(line, ":", 4)
	if len(fields) < 3 {
		return "", ErrBadReply
	}
	ports := strings.Split(fields[0], ",")
	if len(ports) != 2 {
		return "", ErrBadReply
	}
	rp, err1 := strconv.Atoi(strings.TrimSpace(ports[0]))
	lp, err2 := strconv.Atoi(strings.TrimSpace(ports[1]))
	if err1 != nil || err2 != nil || rp != remotePort || lp != localPort {
		return "", ErrBadReply
	}
	switch strings.ToUpper(strings.TrimSpace(fields[1])) {
	case "USERID":
	case "ERROR":
		return "", ErrNoUser
	default:
		return "", ErrBadReply
	}
	if len(fields) != 4 {
		return "", ErrBadReply
	}
	// The user id is everything after the third colon, and may itself
	// contain colons; RFC 1413 says to strip leading and trailing spaces.
	user := strings.TrimSpace(fields[3])
	if user == "" {
		return "", ErrNoUser
	}
	return user, nil
}
