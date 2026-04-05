/*
Copyright The ORAS Authors.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package docker

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/docker/distribution/registry/api/errcode"
	"github.com/docker/distribution/registry/client/auth"
	"github.com/docker/distribution/registry/client/auth/challenge"
	"github.com/docker/distribution/registry/client/transport"
	"github.com/docker/go-connections/tlsconfig"
	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
)

// The following functions are adapted from github.com/docker/docker/registry.
// We need these to support passing in a transport that has custom TLS configuration.
// They are not exposed in the docker/registry package, which is why they are copied here.
// docker/docker dependency removed: replaced with docker/distribution and local implementations.

// registryAuthConfig holds authentication configuration for registry login.
// This replaces github.com/docker/docker/api/types/registry.AuthConfig.
type registryAuthConfig struct {
	Username      string
	Password      string
	ServerAddress string
	IdentityToken string
}

// apiEndpoint represents a single registry endpoint for authentication.
// This replaces github.com/docker/docker/registry.APIEndpoint.
type apiEndpoint struct {
	URL       *url.URL
	TLSConfig *tls.Config
}

// authClientID is the OAuth client ID used when requesting tokens from a registry.
// Mirrors the value of github.com/docker/docker/registry.AuthClientID.
const authClientID = "docker"

type loginCredentialStore struct {
	authConfig *registryAuthConfig
}

func (lcs loginCredentialStore) Basic(*url.URL) (string, string) {
	return lcs.authConfig.Username, lcs.authConfig.Password
}

func (lcs loginCredentialStore) RefreshToken(*url.URL, string) string {
	return lcs.authConfig.IdentityToken
}

func (lcs loginCredentialStore) SetRefreshToken(u *url.URL, service, token string) {
	lcs.authConfig.IdentityToken = token
}

// loginWithTLS tries to login to the v2 registry server.
// A custom tls.Config is used to override the default TLS configuration of the different registry endpoints.
// The tls.Config is created using the provided certificate, certificate key and certificate authority.
// insecure controls whether HTTP (true) or HTTPS (false) is used when constructing endpoints.
func (c *Client) loginWithTLS(ctx context.Context, insecure bool, certFile, keyFile, caFile string, authConfig *registryAuthConfig, userAgent string) (string, string, error) {
	tlsConfig, err := tlsconfig.Client(tlsconfig.Options{CAFile: caFile, CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		return "", "", err
	}

	endpoints, err := getEndpoints(authConfig.ServerAddress, insecure)
	if err != nil {
		return "", "", err
	}

	var status, token string
	for _, endpoint := range endpoints {
		endpoint.TLSConfig = tlsConfig
		status, token, err = loginV2(authConfig, endpoint, userAgent)

		if err != nil {
			if isNotAuthorizedError(err) {
				return "", "", err
			}

			logrus.WithError(err).Infof("Error logging in to endpoint, trying next endpoint")
			continue
		}

		return status, token, nil
	}

	return "", "", err
}

// getEndpoints returns the registry endpoints for the given server address.
// It replaces registry.Service.LookupPushEndpoints from github.com/docker/docker/registry.
// A single endpoint is returned for the resolved hostname; mirrors are intentionally excluded
// to prevent sending credentials of the upstream registry to a mirror.
// Localhost addresses always use HTTP, matching docker daemon behaviour.
func getEndpoints(address string, insecure bool) ([]apiEndpoint, error) {
	registryHostName := dockerIndexHostname

	if address != "" {
		// Normalise the address so url.Parse can extract the host component.
		if !strings.HasPrefix(address, "https://") && !strings.HasPrefix(address, "http://") {
			address = "https://" + address
		}
		u, err := url.Parse(address)
		if err != nil {
			return nil, fmt.Errorf("invalid parameter: unable to parse server address: %w", err)
		}
		registryHostName = u.Host
	}

	// localhost is always treated as insecure (plain HTTP), mirroring the behaviour
	// of github.com/docker/docker/registry.isInsecureRegistry for loopback addresses.
	host := registryHostName
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	// "[::1]" covers the bracket-quoted form that url.Parse produces for IPv6 loopback with port.
	if insecure || host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]" {
		endpointURL := &url.URL{Scheme: "http", Host: registryHostName}
		return []apiEndpoint{{URL: endpointURL}}, nil
	}

	endpointURL := &url.URL{Scheme: "https", Host: registryHostName}
	return []apiEndpoint{{URL: endpointURL}}, nil
}

// loginV2 tries to login to the v2 registry server. The given registry
// endpoint will be pinged to get authorization challenges. These challenges
// will be used to authenticate against the registry to validate credentials.
func loginV2(authConfig *registryAuthConfig, endpoint apiEndpoint, userAgent string) (string, string, error) {
	var (
		endpointStr          = strings.TrimRight(endpoint.URL.String(), "/") + "/v2/"
		modifiers            = registryHeaders(userAgent)
		authTransport        = transport.NewTransport(newTransport(endpoint.TLSConfig), modifiers...)
		credentialAuthConfig = *authConfig
		creds                = loginCredentialStore{authConfig: &credentialAuthConfig}
	)

	logrus.Debugf("attempting v2 login to registry endpoint %s", endpointStr)

	loginClient, err := v2AuthHTTPClient(endpoint.URL, authTransport, modifiers, creds, nil)
	if err != nil {
		return "", "", err
	}

	req, err := http.NewRequest(http.MethodGet, endpointStr, nil)
	if err != nil {
		return "", "", err
	}

	resp, err := loginClient.Do(req)
	if err != nil {
		err = translateV2AuthError(err)
		return "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		return "Login Succeeded", credentialAuthConfig.IdentityToken, nil
	}

	// TODO(dmcgowan): Attempt to further interpret result, status code and error code string
	return "", "", errors.Errorf("login attempt to %s failed with status: %d %s", endpointStr, resp.StatusCode, http.StatusText(resp.StatusCode))
}

// newTransport returns a new HTTP transport. If tlsConfig is nil, it uses the
// default TLS configuration.
func newTransport(tlsConfig *tls.Config) *http.Transport {
	if tlsConfig == nil {
		tlsConfig = tlsconfig.ServerDefault()
	}

	direct := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	return &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         direct.DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     tlsConfig,
		// TODO(dmcgowan): Call close idle connections when complete and use keep alive
		DisableKeepAlives: true,
	}
}

// registryHeaders returns request modifiers that add a User-Agent header.
// This replaces github.com/docker/docker/registry.Headers.
func registryHeaders(userAgent string) []transport.RequestModifier {
	return []transport.RequestModifier{
		transport.NewHeaderRequestModifier(http.Header{"User-Agent": []string{userAgent}}),
	}
}

// pingV2Registry pings the v2 registry endpoint and returns a challenge manager
// populated with the auth challenges advertised by the server.
// This replaces github.com/docker/docker/registry.PingV2Registry.
func pingV2Registry(endpoint *url.URL, rt http.RoundTripper) (challenge.Manager, error) {
	pingClient := &http.Client{
		Transport: rt,
		Timeout:   15 * time.Second,
	}
	endpointStr := endpoint.String() + "/v2/"
	req, err := http.NewRequest(http.MethodGet, endpointStr, nil)
	if err != nil {
		return nil, err
	}
	resp, err := pingClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	challengeManager := challenge.NewSimpleManager()
	if resp.StatusCode == http.StatusUnauthorized {
		if err := challengeManager.AddResponse(resp); err != nil {
			return nil, err
		}
	}
	return challengeManager, nil
}

func v2AuthHTTPClient(endpoint *url.URL, authTransport http.RoundTripper, modifiers []transport.RequestModifier, creds auth.CredentialStore, scopes []auth.Scope) (*http.Client, error) {
	challengeManager, err := pingV2Registry(endpoint, authTransport)
	if err != nil {
		return nil, err
	}

	tokenHandlerOptions := auth.TokenHandlerOptions{
		Transport:     authTransport,
		Credentials:   creds,
		OfflineAccess: true,
		ClientID:      authClientID,
		Scopes:        scopes,
	}
	tokenHandler := auth.NewTokenHandlerWithOptions(tokenHandlerOptions)
	basicHandler := auth.NewBasicHandler(creds)
	modifiers = append(modifiers, auth.NewAuthorizer(challengeManager, tokenHandler, basicHandler))

	return &http.Client{
		Transport: transport.NewTransport(authTransport, modifiers...),
		Timeout:   15 * time.Second,
	}, nil
}

func translateV2AuthError(err error) error {
	switch e := err.(type) {
	case *url.Error:
		switch e2 := e.Err.(type) {
		case errcode.Error:
			switch e2.Code {
			case errcode.ErrorCodeUnauthorized:
				// Wrap as unauthorized; preserves the original error message for
				// isNotAuthorizedError to detect "401 Unauthorized" in the string.
				return fmt.Errorf("unauthorized: %w", err)
			}
		}
	}

	return err
}

func isNotAuthorizedError(err error) bool {
	return strings.Contains(err.Error(), "401 Unauthorized")
}
