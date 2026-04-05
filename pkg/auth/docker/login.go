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

	ctypes "github.com/docker/cli/cli/config/types"

	iface "oras.land/oras-go/pkg/auth"
)

// IndexHostname is the hostname of the Docker Hub index server.
// Kept for backwards compatibility with callers that reference this exported constant.
const IndexHostname = dockerIndexHostname

// Login logs in to a docker registry identified by the hostname.
// Deprecated: use LoginWithOpts
func (c *Client) Login(ctx context.Context, hostname, username, secret string, insecure bool) error {
	settings := &iface.LoginSettings{
		Context:  ctx,
		Hostname: hostname,
		Username: username,
		Secret:   secret,
		Insecure: insecure,
	}
	return c.login(settings)
}

// LoginWithOpts logs in to a docker registry identified by the hostname with custom options.
func (c *Client) LoginWithOpts(options ...iface.LoginOption) error {
	settings := &iface.LoginSettings{}
	for _, option := range options {
		option(settings)
	}
	return c.login(settings)
}

func (c *Client) login(settings *iface.LoginSettings) error {
	hostname := resolveHostname(settings.Hostname)
	cred := registryAuthConfig{
		Username:      settings.Username,
		ServerAddress: hostname,
	}
	if settings.Username == "" {
		cred.IdentityToken = settings.Secret
	} else {
		cred.Password = settings.Secret
	}

	ctx := settings.Context
	if ctx == nil {
		ctx = context.Background()
	}
	_ = ctx // ctx is forwarded to loginWithTLS for future use; basic loginV2 is synchronous
	userAgent := settings.UserAgent
	if userAgent == "" {
		userAgent = "oras"
	}

	var (
		token string
		err   error
	)

	if (settings.CertFile != "" && settings.KeyFile != "") || settings.CAFile != "" {
		// TLS login: use custom certificate files; insecure flag controls endpoint scheme.
		_, token, err = c.loginWithTLS(ctx, settings.Insecure, settings.CertFile, settings.KeyFile, settings.CAFile, &cred, userAgent)
	} else {
		// Basic login: build a single endpoint directly and run the v2 auth dance.
		// This replaces registry.NewService(opts) + remote.Auth() from docker/docker.
		endpoints, epErr := getEndpoints(hostname, settings.Insecure)
		if epErr != nil {
			return epErr
		}
		_, token, err = loginV2(&cred, endpoints[0], userAgent)
	}

	if err != nil {
		return err
	}

	if token != "" {
		cred.Username = ""
		cred.Password = ""
		cred.IdentityToken = token
	}

	// Store credential
	return c.primaryCredentialsStore(hostname).Store(toCLIAuthConfig(cred))
}

// toCLIAuthConfig converts a registryAuthConfig to the docker/cli AuthConfig type.
// Explicit field mapping is used because the two structs can diverge across versions.
func toCLIAuthConfig(a registryAuthConfig) ctypes.AuthConfig {
	return ctypes.AuthConfig{
		Username:      a.Username,
		Password:      a.Password,
		ServerAddress: a.ServerAddress,
		IdentityToken: a.IdentityToken,
	}
}
