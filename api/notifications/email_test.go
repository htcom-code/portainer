package notifications

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	portainer "github.com/portainer/portainer/api"

	"github.com/stretchr/testify/require"
)

// mailServer is a small SMTP server that accepts user/secret.
type mailServer struct {
	tls          *tls.Config //nolint:forbidigo
	fromTheStart bool
	startTLS     bool
	refuseFrom   bool
	refuseRcpt   bool

	mu       sync.Mutex
	messages []string
	rcpts    []string
	secure   bool
}

func (m *mailServer) start(t *testing.T) int {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}

			go m.serve(connection)
		}
	}()

	return listener.Addr().(*net.TCPAddr).Port
}

func (m *mailServer) serve(connection net.Conn) {
	defer func() { _ = connection.Close() }()

	encrypted := m.fromTheStart
	if encrypted {
		connection = tls.Server(connection, m.tls)
	}

	reader := bufio.NewReader(connection)
	reply := func(text string) { _, _ = io.WriteString(connection, text+"\r\n") }

	reply("220 mail.test ESMTP")
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}

		command := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(command, "EHLO"):
			if m.startTLS && !encrypted {
				reply("250-mail.test\r\n250-STARTTLS\r\n250 AUTH PLAIN")
			} else {
				reply("250-mail.test\r\n250 AUTH PLAIN")
			}
		case command == "STARTTLS":
			reply("220 go ahead")
			connection = tls.Server(connection, m.tls)
			reader = bufio.NewReader(connection)
			encrypted = true
		case strings.HasPrefix(command, "AUTH PLAIN"):
			data, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line)[len("AUTH PLAIN "):])
			if string(data) == "\x00user\x00secret" {
				reply("235 welcome")
			} else {
				reply("535 wrong credentials")
			}
		case strings.HasPrefix(command, "MAIL FROM") && m.refuseFrom:
			reply("550 not your address")
		case strings.HasPrefix(command, "RCPT TO"):
			if m.refuseRcpt {
				reply("550 nobody here")
				continue
			}

			m.mu.Lock()
			m.rcpts = append(m.rcpts, command)
			m.mu.Unlock()
			reply("250 ok")
		case command == "DATA":
			reply("354 go on")

			var message strings.Builder
			for {
				text, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if text == ".\r\n" {
					break
				}
				message.WriteString(text)
			}

			m.mu.Lock()
			m.messages = append(m.messages, message.String())
			m.secure = encrypted
			m.mu.Unlock()
			reply("250 stored")
		case command == "QUIT":
			reply("221 bye")

			return
		default:
			reply("250 ok")
		}
	}
}

// testCertificate returns a certificate for 127.0.0.1 and the pool that trusts it.
func testCertificate(t *testing.T) (*tls.Config, *x509.CertPool) { //nolint:forbidigo
	t.Helper()

	server := httptest.NewTLSServer(nil)
	t.Cleanup(server.Close)

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	return &tls.Config{Certificates: server.TLS.Certificates, MinVersion: tls.VersionTLS12}, pool //nolint:forbidigo
}

func emailTo(port int, security string) portainer.NotificationEmail {
	return portainer.NotificationEmail{
		Enabled:     true,
		Host:        "127.0.0.1",
		Port:        port,
		Security:    security,
		Username:    "user",
		Password:    "secret",
		FromName:    "Portainer",
		FromAddress: "portainer@example.com",
		Recipients:  []string{"a@example.com", "b@example.com"},
	}
}

func TestSendEmail(t *testing.T) {
	tlsConfig, pool := testCertificate(t)
	emailRoots = pool
	t.Cleanup(func() { emailRoots = nil })

	for name, test := range map[string]struct {
		server   *mailServer
		security string
		secure   bool
	}{
		"ssl":                     {&mailServer{tls: tlsConfig, fromTheStart: true}, securitySSL, true},
		"starttls":                {&mailServer{tls: tlsConfig, startTLS: true}, securitySTARTTLS, true},
		"auto with encryption":    {&mailServer{tls: tlsConfig, startTLS: true}, securityAuto, true},
		"auto without encryption": {&mailServer{}, securityAuto, false},
	} {
		t.Run(name, func(t *testing.T) {
			email := emailTo(test.server.start(t), test.security)

			result := sendEmail(t.Context(), &email, "Two\r\nBcc: x@example.com", "the text")
			require.True(t, result.OK, result.Error)

			test.server.mu.Lock()
			defer test.server.mu.Unlock()

			require.Len(t, test.server.messages, 1)
			require.Len(t, test.server.rcpts, 2)
			require.Equal(t, test.secure, test.server.secure)
			require.Contains(t, test.server.messages[0], "Subject: [Portainer] Two Bcc: x@example.com\r\n")
			require.Contains(t, test.server.messages[0], "the text")
		})
	}
}

func TestSendEmailFailures(t *testing.T) {
	tlsConfig, pool := testCertificate(t)

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedPort := closed.Addr().(*net.TCPAddr).Port
	require.NoError(t, closed.Close())

	for name, test := range map[string]struct {
		server   *mailServer
		security string
		password string
		roots    *x509.CertPool
		step     string
	}{
		"no server":            {nil, securityAuto, "secret", pool, stepConnect},
		"unknown certificate":  {&mailServer{tls: tlsConfig, fromTheStart: true}, securitySSL, "secret", x509.NewCertPool(), stepTLS},
		"no STARTTLS":          {&mailServer{}, securitySTARTTLS, "secret", pool, stepTLS},
		"TLS at a plain port":  {&mailServer{}, securitySSL, "secret", pool, stepTLS},
		"wrong password":       {&mailServer{tls: tlsConfig, startTLS: true}, securitySTARTTLS, "wrong", pool, stepAuth},
		"sender not accepted":  {&mailServer{refuseFrom: true}, securityAuto, "secret", pool, stepSender},
		"nobody gets the mail": {&mailServer{refuseRcpt: true}, securityAuto, "secret", pool, stepRecipient},
	} {
		t.Run(name, func(t *testing.T) {
			emailRoots = test.roots
			t.Cleanup(func() { emailRoots = nil })

			port := closedPort
			if test.server != nil {
				port = test.server.start(t)
			}

			email := emailTo(port, test.security)
			email.Password = test.password

			result := sendEmail(t.Context(), &email, "subject", "text")
			require.False(t, result.OK)
			require.Equal(t, test.step, result.Step, result.Error)
			require.NotContains(t, result.Error, "secret")
		})
	}
}
