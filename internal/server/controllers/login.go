package controllers

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"terralist/internal/server/models/oauth"
	"terralist/internal/server/services"
	"terralist/pkg/api"
	"terralist/pkg/auth"
	"terralist/pkg/session"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
)

const (
	authTerraformApiBase = "/auth"
	authDefaultApiBase   = "/api/auth"

	authorizeRoute = "/authorization"
	tokenRoute     = "/token"
	redirectRoute  = "/redirect"

	sessionRoute      = "/session"
	passwordLoginRoute = "/password"
)

// LoginController registers the endpoints required to handle the OAUTH 2.0
// authentication.
type LoginController interface {
	api.RestController

	// AuthorizationRoute returns the endpoint where Terraform can call for
	// initiating the authorization process.
	AuthorizationRoute() string

	// TokenRoute returns the endpoint where Terraform can call to validate
	// the code components and obtain the authorization token.
	TokenRoute() string

	// SessionDetailsRoute returns the endpoint where user' session details
	// can be found.
	SessionDetailsRoute() string

	// ClearSessionRoute returns the endpoint where user' session can be
	// cleared.
	ClearSessionRoute() string
}

// DefaultLoginController is a concrete implementation of LoginController.
type DefaultLoginController struct {
	Store                    session.Store
	LoginService             services.LoginService
	OAuthEnabled             bool
	PasswordLogin            services.PasswordLoginAuthenticator
	PasswordLoginRateLimiter interface {
		Allow(ip string) bool
	}
	CrossOrigin               *http.CrossOriginProtection

	HostURL *url.URL

	StateKey []byte
}

func (c *DefaultLoginController) Paths() []string {
	return []string{
		authTerraformApiBase,
		authDefaultApiBase,
	}
}

func (c *DefaultLoginController) AuthorizationRoute() string {
	return fmt.Sprintf("%s%s", authTerraformApiBase, authorizeRoute)
}

func (c *DefaultLoginController) TokenRoute() string {
	return fmt.Sprintf("%s%s", authTerraformApiBase, tokenRoute)
}

func (c *DefaultLoginController) SessionDetailsRoute() string {
	return fmt.Sprintf("%s%s", authDefaultApiBase, sessionRoute)
}

func (c *DefaultLoginController) ClearSessionRoute() string {
	return fmt.Sprintf("%s%s", authDefaultApiBase, sessionRoute)
}

func (c *DefaultLoginController) Subscribe(apis ...*gin.RouterGroup) {
	// tfApi should be compliant with the Terraform Registry Protocol for
	// authentication
	// Docs: https://www.terraform.io/docs/internals/login-protocol.html
	tfApi := apis[0]

	tfApi.GET(authorizeRoute, func(ctx *gin.Context) {
		if !c.requireOAuth(ctx) {
			return
		}

		r := &oauth.Request{
			ClientID:            ctx.Query("client_id"),
			CodeChallenge:       ctx.Query("code_challenge"),
			CodeChallengeMethod: ctx.Query("code_challenge_method"),
			RedirectURI:         ctx.Query("redirect_uri"),
			ResponseType:        ctx.Query("response_type"),
			State:               ctx.Query("state"),
		}

		if err := oauth.ValidateRedirectURI(r.RedirectURI, c.HostURL.Host); err != nil {
			ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
				"errors": []string{err.Error()},
			})
			return
		}

		state, err := r.ToPayload(c.StateKey)
		if err != nil {
			ctx.Redirect(
				http.StatusFound,
				c.redirectWithError(r.RedirectURI, r.State, oauth.WrapError(err, oauth.ServerError)),
			)
			return
		}

		authorizeURL, erro := c.LoginService.Authorize(state)
		if erro != nil {
			ctx.Redirect(http.StatusFound, c.redirectWithError(r.RedirectURI, r.State, erro))
			return
		}

		ctx.Redirect(http.StatusFound, authorizeURL)
	})

	tfApi.POST(tokenRoute, func(ctx *gin.Context) {
		if !c.requireOAuth(ctx) {
			return
		}

		var r oauth.TokenValidationRequest
		if err := ctx.Bind(&r); err != nil {
			// if we catch an error, we don't know where to redirect, just exit the routine
			return
		}

		if r.GrantType != "authorization_code" {
			ctx.Redirect(
				http.StatusFound,
				c.redirectWithError(
					r.RedirectURI,
					"",
					oauth.WrapError(fmt.Errorf("requested grant type is not supported"), oauth.AccessDenied),
				),
			)
			return
		}

		codeComponents, err := c.LoginService.ResolveCode(r.Code)
		if err != nil {
			ctx.Redirect(
				http.StatusFound,
				c.redirectWithError(r.RedirectURI, "", err),
			)
			return
		}

		resp, erro := c.LoginService.ValidateToken(codeComponents, r.CodeVerifier)
		if erro != nil {
			ctx.Redirect(http.StatusFound, c.redirectWithError(r.RedirectURI, "", erro))
			return
		}

		ctx.JSON(http.StatusOK, resp)
	})

	// api holds the routes that are not described by the Terraform protocol
	api := apis[1]

	if c.PasswordLogin != nil {
		api.POST(passwordLoginRoute, c.passwordLogin)
	}

	api.GET(redirectRoute, func(ctx *gin.Context) {
		if !c.requireOAuth(ctx) {
			return
		}

		code := ctx.Query("code")
		state := ctx.Query("state")

		if code == "" || state == "" {
			ctx.AbortWithStatus(http.StatusBadRequest)
			return
		}

		r, err := oauth.Payload(state).ToRequest(c.StateKey)
		if err != nil {
			ctx.AbortWithStatus(http.StatusBadRequest)
			return
		}

		if err := oauth.ValidateRedirectURI(r.RedirectURI, c.HostURL.Host); err != nil {
			ctx.AbortWithStatus(http.StatusBadRequest)
			return
		}

		codeComponents, erro := c.LoginService.UnpackCode(code, &r)
		if erro != nil {
			ctx.Redirect(http.StatusFound, c.redirectWithError(r.RedirectURI, r.State, erro))
			return
		}

		uri, err := url.Parse(r.RedirectURI)
		if err != nil {
			log.Warn().
				AnErr("Error", err).
				Str("RedirectURI", r.RedirectURI).
				Msg("An invalid redirect URI was detected during the OAUTH callback.")

			ctx.AbortWithStatus(http.StatusBadRequest)
			return
		}

		// Check if the call was made from this origin
		if uri.Host == c.HostURL.Host {
			// There's no need in validating the request, if we made this call
			// Save user session and redirect back
			sess, err := c.Store.Get(ctx.Request)
			if err != nil {
				log.Error().
					Err(err).
					Str("user", codeComponents.UserEmail).
					Msg("Failed to fetch session")

				ctx.Redirect(
					http.StatusFound,
					c.redirectWithError(
						uri.String(),
						"",
						oauth.WrapError(
							fmt.Errorf("could not fetch the session"),
							oauth.ServerError,
						),
					),
				)
				return
			}

			sess.Set("user", &auth.User{
				Name:        codeComponents.UserName,
				Email:       codeComponents.UserEmail,
				Groups:      codeComponents.UserGroups,
				Authority:   codeComponents.UserAuthority,
				AuthorityID: codeComponents.UserAuthorityID,
			})

			if err := c.Store.Save(ctx.Request, ctx.Writer, sess); err != nil {
				log.Error().
					Err(err).
					Str("user", codeComponents.UserEmail).
					Int("groups_count", len(codeComponents.UserGroups)).
					Msg("Failed to save session")

				ctx.Redirect(
					http.StatusFound,
					c.redirectWithError(
						uri.String(),
						"",
						oauth.WrapError(
							fmt.Errorf("could not save session"),
							oauth.ServerError,
						),
					),
				)
				return
			}

			// Redirect back
			ctx.Redirect(http.StatusFound, uri.String())
			return
		}

		redirectURL, erro := c.LoginService.Redirect(codeComponents, &r)
		if erro != nil {
			ctx.Redirect(http.StatusFound, c.redirectWithError(r.RedirectURI, r.State, erro))
			return
		}

		ctx.Redirect(http.StatusFound, redirectURL)
	})

	api.GET(sessionRoute, func(ctx *gin.Context) {
		sess, err := c.Store.Get(ctx.Request)
		if err != nil {
			ctx.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		user, ok := sess.Get("user")
		if !ok || user == nil {
			ctx.AbortWithStatus(http.StatusForbidden)
			return
		}

		u, ok := user.(*auth.User)
		if !ok {
			ctx.AbortWithStatus(http.StatusConflict)
			return
		}

		if u == nil {
			ctx.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		ctx.JSON(http.StatusOK, gin.H{
			"name":         u.Name,
			"email":        u.Email,
			"groups":       u.Groups,
			"authority":    u.Authority,
			"authority_id": u.AuthorityID,
		})
	})

	api.DELETE(sessionRoute, func(ctx *gin.Context) {
		sess, err := c.Store.Get(ctx.Request)
		if err != nil {
			ctx.Status(http.StatusAccepted)
			return
		}

		sess.Set("user", nil)

		if err := c.Store.Save(ctx.Request, ctx.Writer, sess); err != nil {
			ctx.JSON(http.StatusInternalServerError, gin.H{
				"errors": []string{fmt.Sprintf("could not wipe session: %v", err)},
			})
			return
		}

		ctx.Status(http.StatusNoContent)
	})
}

func (c *DefaultLoginController) requireOAuth(ctx *gin.Context) bool {
	if c.OAuthEnabled {
		return true
	}

	ctx.AbortWithStatus(http.StatusNotFound)
	return false
}

func (c *DefaultLoginController) passwordLogin(ctx *gin.Context) {
	if !c.passwordLoginRequestIsSecure(ctx) || c.CrossOrigin == nil || c.CrossOrigin.Check(ctx.Request) != nil {
		ctx.AbortWithStatus(http.StatusForbidden)
		return
	}

	if c.PasswordLoginRateLimiter == nil {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	if !c.PasswordLoginRateLimiter.Allow(ctx.ClientIP()) {
		ctx.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
			"errors": []string{"too many login attempts; try again later"},
		})
		return
	}

	ctx.Request.Body = http.MaxBytesReader(ctx.Writer, ctx.Request.Body, 4<<10)
	var request struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := ctx.ShouldBindJSON(&request); err != nil {
		ctx.AbortWithStatus(http.StatusBadRequest)
		return
	}

	if !c.PasswordLogin.Authenticate(request.Username, request.Password) {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"errors": []string{"invalid username or password"},
		})
		return
	}

	sess, err := c.Store.New(ctx.Request)
	if err != nil {
		log.Error().Err(err).Msg("Failed to create password login session")
		ctx.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	sess.Set("user", &auth.User{Name: request.Username})

	if err := c.Store.Save(ctx.Request, ctx.Writer, sess); err != nil {
		log.Error().Err(err).Msg("Failed to save password login session")
		ctx.AbortWithStatus(http.StatusInternalServerError)
		return
	}

	ctx.Status(http.StatusNoContent)
}

func (c *DefaultLoginController) passwordLoginRequestIsSecure(ctx *gin.Context) bool {
	if c.HostURL == nil {
		return false
	}

	host := strings.ToLower(c.HostURL.Hostname())
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil {
		loopback = ip.IsLoopback()
	}
	if loopback {
		return true
	}

	return c.HostURL.Scheme == "https" &&
		(ctx.Request.TLS != nil || strings.EqualFold(ctx.GetHeader("X-Forwarded-Proto"), "https"))
}

func (c *DefaultLoginController) redirectWithError(
	uri string,
	state string,
	err oauth.Error,
) string {
	queryParams := url.Values{
		"error":             []string{err.Kind()},
		"error_description": []string{err.Error()},
	}
	if state != "" {
		queryParams.Set("state", state)
	}

	return fmt.Sprintf("%s?%s", uri, queryParams.Encode())
}
