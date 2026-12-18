package server

import (
	"encoding/base64"
	"errors"
	"fmt"
	"unicode/utf8"
)

type UserConfig struct {
	LogLevel                   string `mapstructure:"log-level"`
	Port                       int    `mapstructure:"port"`
	MetricsPort                int    `mapstructure:"metrics-port"`
	URL                        string `mapstructure:"url"`
	CertFile                   string `mapstructure:"cert-file"`
	KeyFile                    string `mapstructure:"key-file"`
	TokenSigningSecret         string `mapstructure:"token-signing-secret"`
	OAuthStateSecret           string `mapstructure:"oauth-state-secret"`
	OauthProvider              string `mapstructure:"oauth-provider"`
	LoginUsername              string `mapstructure:"login-username"`
	LoginPassword              string `mapstructure:"login-password"`
	CustomCompanyName          string `mapstructure:"custom-company-name"`
	ModulesAnonymousRead       bool   `mapstructure:"modules-anonymous-read"`
	ProvidersAnonymousRead     bool   `mapstructure:"providers-anonymous-read"`
	FetchAllowPrivateAddresses bool   `mapstructure:"fetch-allow-private-addresses"`
	LocalTokenSigningSecret    string `mapstructure:"local-token-signing-secret"`
	SamlDisplayName            string `mapstructure:"saml-display-name"`
	RbacPolicyPath             string `mapstructure:"rbac-policy-path"`
	RbacDefaultRole            string `mapstructure:"rbac-default-role"`
	MasterApiKey               string `mapstructure:"master-api-key"`
	AuthTokenExpiration        string `mapstructure:"auth-token-expiration"`
	UpstreamSecret             string `mapstructure:"upstream-secret"`
	UpstreamCacheTTL           string `mapstructure:"upstream-cache-ttl"`
	UpstreamCacheRetention     string `mapstructure:"upstream-cache-retention"`
	UpstreamAutoCreate         string `mapstructure:"upstream-auto-create"`
	UpstreamRejectExpiredKeys  bool   `mapstructure:"upstream-reject-expired-signing-keys"`
}

func (c UserConfig) ValidateAuthentication() error {
	hasUsername := c.LoginUsername != ""
	hasPassword := c.LoginPassword != ""
	if hasUsername != hasPassword {
		return errors.New("login-username and login-password must be configured together")
	}
	if hasPassword {
		if _, err := c.decodedLoginPassword(); err != nil {
			return err
		}
	}

	if c.OauthProvider == "" {
		if !hasUsername {
			return errors.New("configure oauth-provider or both login-username and login-password")
		}
		return nil
	}

	if c.OAuthStateSecret == "" {
		return errors.New("oauth-state-secret is required when oauth-provider is configured")
	}

	return nil
}

func (c UserConfig) decodedLoginPassword() (string, error) {
	if c.LoginPassword == "" {
		return "", nil
	}

	password, err := base64.StdEncoding.DecodeString(c.LoginPassword)
	if err != nil {
		return "", fmt.Errorf("login-password must be standard Base64: %w", err)
	}
	if len(password) == 0 {
		return "", errors.New("login-password must decode to a non-empty password")
	}
	if !utf8.Valid(password) {
		return "", errors.New("login-password must decode to valid UTF-8")
	}

	return string(password), nil
}
