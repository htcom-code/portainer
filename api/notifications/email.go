package notifications

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/textproto"
	"slices"
	"strings"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/crypto"
	"github.com/portainer/portainer/pkg/libhttp/ssrf"

	"github.com/wneessen/go-mail"
	"github.com/wneessen/go-mail/smtp"
)

// The steps at which sending can fail.
const (
	stepConnect   = "connect"
	stepTLS       = "tls"
	stepAuth      = "auth"
	stepSender    = "sender"
	stepRecipient = "recipient"
	stepSend      = "send"
)

const emailTimeout = 15 * time.Second

// emailRoots are the accepted certificate authorities, nil for those of the system.
var emailRoots *x509.CertPool

// TestResult tells whether something was sent, and if not, why.
type TestResult struct {
	OK bool `json:"ok" example:"false"`
	// Step that failed: connect, tls, auth, sender, recipient or send
	Step  string `json:"step,omitempty" example:"auth" enums:"connect,tls,auth,sender,recipient,send"`
	Error string `json:"error,omitempty" example:"the mail server did not accept the user or the password"`
	// Time that it took
	Milliseconds int64 `json:"milliseconds" example:"412"`
}

// emailAuth signs in with what the server offers. It also shows how far a connection got,
// which the errors of the library do not tell.
type emailAuth struct {
	smtp.Auth
	email   *portainer.NotificationEmail
	started bool
}

func (a *emailAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	a.started = true

	// Without encryption only if the administrator allows it
	unencrypted := a.email.Security == securityAuto

	switch {
	case slices.Contains(server.Auth, "PLAIN"):
		a.Auth = smtp.PlainAuth("", a.email.Username, a.email.Password, server.Name, unencrypted)
	case slices.Contains(server.Auth, "LOGIN"):
		a.Auth = smtp.LoginAuth(a.email.Username, a.email.Password, server.Name, unencrypted)
	case slices.Contains(server.Auth, "CRAM-MD5"):
		a.Auth = smtp.CRAMMD5Auth(a.email.Username, a.email.Password)
	default:
		return "", nil, errors.New("the mail server offers none of PLAIN, LOGIN and CRAM-MD5")
	}

	return a.Auth.Start(server)
}

// emailConnection is a client together with how far its connection got.
type emailConnection struct {
	client    *mail.Client
	auth      *emailAuth
	email     *portainer.NotificationEmail
	connected bool
}

func newEmailConnection(email *portainer.NotificationEmail) (*emailConnection, error) {
	c := &emailConnection{email: email, auth: &emailAuth{email: email}}

	tlsConfig := crypto.CreateTLSConfiguration(false)
	tlsConfig.ServerName = email.Host
	tlsConfig.RootCAs = emailRoots

	options := []mail.Option{
		mail.WithPort(email.Port),
		mail.WithTimeout(emailTimeout),
		mail.WithTLSConfig(tlsConfig),
		// The allow list for outgoing connections applies here, too
		mail.WithDialContextFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := ssrf.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}

			c.connected = true

			if email.Security != securitySSL {
				return connection, nil
			}

			encrypted := tls.Client(connection, tlsConfig)
			if err := encrypted.HandshakeContext(ctx); err != nil {
				return nil, errors.Join(err, connection.Close())
			}

			return encrypted, nil
		}),
	}

	switch email.Security {
	case securitySSL:
		options = append(options, mail.WithSSL())
	case securitySTARTTLS:
		options = append(options, mail.WithTLSPolicy(mail.TLSMandatory))
	default:
		options = append(options, mail.WithTLSPolicy(mail.TLSOpportunistic))
	}

	if email.Username != "" {
		options = append(options, mail.WithSMTPAuthCustom(c.auth))
	}

	var err error
	c.client, err = mail.NewClient(email.Host, options...)

	return c, err
}

// failure names the step at which err happened.
func (c *emailConnection) failure(err error) TestResult {
	// The reason as the server or the network gives it, without the message and its headers
	reason := err.Error()

	if sendError, ok := errors.AsType[*mail.SendError](err); ok {
		switch sendError.Reason {
		case mail.ErrSMTPMailFrom:
			return TestResult{Step: stepSender, Error: "the mail server did not accept the sender: " + reason}
		case mail.ErrSMTPRcptTo:
			return TestResult{Step: stepRecipient, Error: "the mail server did not accept a recipient: " + reason}
		default:
			return TestResult{Step: stepSend, Error: "the mail server did not accept the message: " + reason}
		}
	}

	_, answered := errors.AsType[*textproto.Error](err)

	switch {
	case !c.connected:
		return TestResult{Step: stepConnect, Error: "no connection to the mail server: " + reason}
	case c.auth.started:
		return TestResult{Step: stepAuth, Error: "the mail server did not accept the user or the password: " + reason}
	case answered:
		return TestResult{Step: stepConnect, Error: "the mail server refused the connection: " + reason}
	default:
		return TestResult{Step: stepTLS, Error: "no secure connection, check the security and the port: " + reason}
	}
}

// checkEmail connects and signs in, without sending anything.
func checkEmail(ctx context.Context, email *portainer.NotificationEmail) TestResult {
	return withEmail(ctx, email, func(*mail.Client, *smtp.Client) error { return nil })
}

// sendEmail sends a message to all recipients.
func sendEmail(ctx context.Context, email *portainer.NotificationEmail, subject, text string) TestResult {
	message := mail.NewMsg()

	if err := message.FromFormat(email.FromName, email.FromAddress); err != nil {
		return TestResult{Step: stepSender, Error: err.Error()}
	}

	if err := message.To(email.Recipients...); err != nil {
		return TestResult{Step: stepRecipient, Error: err.Error()}
	}

	// A subject has one line, and the names in it are chosen by users
	message.Subject("[Portainer] " + strings.Join(strings.Fields(subject), " "))
	message.SetDate()
	message.SetMessageID()
	// Keeps out-of-office replies away
	message.SetGenHeader("Auto-Submitted", "auto-generated")
	message.SetBodyString(mail.TypeTextPlain, text)

	return withEmail(ctx, email, func(client *mail.Client, connection *smtp.Client) error {
		return client.SendWithSMTPClient(connection, message)
	})
}

func withEmail(ctx context.Context, email *portainer.NotificationEmail, send func(*mail.Client, *smtp.Client) error) TestResult {
	started := time.Now()

	c, err := newEmailConnection(email)
	if err != nil {
		return TestResult{Step: stepConnect, Error: err.Error()}
	}

	connection, err := c.client.DialToSMTPClientWithContext(ctx)
	if err == nil {
		err = send(c.client, connection)
		// What was sent is accepted, whether or not the server says goodbye
		_ = c.client.CloseWithSMTPClient(connection)
	}

	result := TestResult{OK: true}
	if err != nil {
		result = c.failure(err)
	}

	result.Milliseconds = time.Since(started).Milliseconds()

	return result
}

// emailText is the body of a message: what happened, the details, and where to look.
func (s *Service) emailText(event *Event) string {
	var text strings.Builder

	text.WriteString(event.Summary + "\n\n")
	text.WriteString("Time: " + time.Unix(event.Timestamp, 0).UTC().Format("2006-01-02 15:04:05 UTC") + "\n")

	for _, key := range event.detailKeys() {
		text.WriteString(key + ": " + event.Details[key] + "\n")
	}

	if address := s.publicURL(); address != "" {
		text.WriteString("\nOpen Portainer: " + address + "\n")
	}

	return text.String()
}
