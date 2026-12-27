package server

// Connecting accounts (H9): the three admin calls the Control Plane makes for
// the connections screen, and the public listener a provider returns the
// owner's browser to.

// quantum_posture: tokens are verified as in auth.go, and a person's passkey as
// in admission (owner_assertion.go); this file adds no cryptography.

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/custody"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// CreateConnectLink implements AuthorityAdminService. The service token says who
// asks, and the assertion which person connects the account: with
// HELM_GATEWAY_OWNER_ASSERTION_REQUIRED on, neither makes a link alone.
func (s *AdminServer) CreateConnectLink(ctx context.Context, req *connect.Request[gatewayv1.CreateConnectLinkRequest]) (*connect.Response[gatewayv1.CreateConnectLinkResponse], error) {
	id, err := s.connectionWriter(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !s.Connections.Offering() {
		return nil, rpcError(connect.CodeFailedPrecondition, contracts.ReasonPreconditionFailed, false,
			errors.New("this gateway connects no accounts: set "+custody.EnvConnectFile+" and "+custody.EnvKeyFile))
	}
	consent, err := connectConsent(req.Msg)
	if err != nil {
		return nil, err
	}
	link, err := s.Connections.CreateLink(ctx, id.TenantID, id.WorkspaceID, consent.Provider, consent.ReturnURL, consent.BrowserBinding,
		func(ctx context.Context, tx *sql.Tx) (string, error) {
			return s.Admission.SpendConnectConsent(ctx, tx, id.Caller, consent)
		})
	if err != nil {
		return nil, connectionError(ctx, "CreateConnectLink", err)
	}
	return connect.NewResponse(&gatewayv1.CreateConnectLinkResponse{
		ConnectionId: link.ConnectionID, Url: link.URL, ExpiresAt: timestamppb.New(link.Expires),
	}), nil
}

// connectConsent reads what the link is asked for and the person's assertion.
func connectConsent(msg *gatewayv1.CreateConnectLinkRequest) (admission.ConnectConsent, error) {
	in := admission.ConnectConsent{Provider: msg.GetProvider(), ReturnURL: msg.GetReturnUrl(), BrowserBinding: msg.GetBrowserBinding(),
		Assertion: ownerAssertion(msg.GetOwnerAssertion())}
	if in.Assertion == nil {
		return in, nil
	}
	if err := msg.GetOwnerAssertionExpiresAt().CheckValid(); err != nil {
		return in, rpcError(connect.CodeInvalidArgument, contracts.ReasonSchemaViolation, false,
			errors.New("owner_assertion_expires_at is required with owner_assertion, and must be a valid timestamp"))
	}
	in.ExpiresAt = msg.GetOwnerAssertionExpiresAt().AsTime().Truncate(time.Second)
	return in, nil
}

// ListConnections implements AuthorityAdminService.
func (s *AdminServer) ListConnections(ctx context.Context, req *connect.Request[gatewayv1.ListConnectionsRequest]) (*connect.Response[gatewayv1.ListConnectionsResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeRead)
	if err != nil {
		return nil, err
	}
	connections, err := s.Connections.List(ctx, id.TenantID, id.WorkspaceID)
	if err != nil {
		return nil, connectionError(ctx, "ListConnections", err)
	}
	out := &gatewayv1.ListConnectionsResponse{}
	for _, c := range connections {
		out.Connections = append(out.Connections, connectionMessage(c))
	}
	return connect.NewResponse(out), nil
}

// RevokeConnection implements AuthorityAdminService. The order matters: first
// no more tokens, then no more permits, then the provider, which may be down.
func (s *AdminServer) RevokeConnection(ctx context.Context, req *connect.Request[gatewayv1.RevokeConnectionRequest]) (*connect.Response[gatewayv1.RevokeConnectionResponse], error) {
	id, err := s.connectionWriter(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	disconnected, err := s.Connections.Disconnect(ctx, id.TenantID, id.WorkspaceID, req.Msg.GetConnectionId())
	if err != nil {
		return nil, connectionError(ctx, "RevokeConnection", err)
	}
	if err := s.Admission.CancelReaching(ctx, id.TenantID, id.WorkspaceID, disconnected.Reaches); err != nil {
		return nil, connectionError(ctx, "RevokeConnection", err)
	}
	if disconnected.RevokedAtProvider { // already, or an open link, which connected nothing
		return connect.NewResponse(&gatewayv1.RevokeConnectionResponse{Connection: connectionMessage(disconnected)}), nil
	}
	revoked, err := s.Connections.RevokeAtProvider(ctx, id.TenantID, disconnected.ID)
	if err != nil {
		// Disconnected here; the answer says the provider has not yet dropped
		// it, and the call may be repeated.
		slog.WarnContext(ctx, "the provider has not revoked a disconnected grant", "provider", disconnected.Provider, "connection", disconnected.ID, "error", err)
		revoked = disconnected
	}
	return connect.NewResponse(&gatewayv1.RevokeConnectionResponse{Connection: connectionMessage(revoked)}), nil
}

// connectionWriter authenticates a call that changes connections: the
// provision scope, held by an active service principal of the tenant.
func (s *AdminServer) connectionWriter(ctx context.Context, header http.Header) (Identity, error) {
	id, err := s.Auth.Authenticate(ctx, header, ScopeProvision)
	if err != nil {
		return Identity{}, err
	}
	if id.WorkspaceID == "" {
		return Identity{}, rpcError(connect.CodeInvalidArgument, contracts.ReasonSchemaViolation, false, errors.New("the token names no workspace"))
	}
	err = s.Rows.ReadInTenant(ctx, id.TenantID, func(tx *authorityrows.Tx) error {
		p, err := tx.Principal(ctx, id.PrincipalID)
		if errors.Is(err, authorityrows.ErrNotFound) || (err == nil && (!p.Active || p.Kind != authorityrows.PrincipalService)) {
			return errConnectionWriter
		}
		return err
	})
	if errors.Is(err, errConnectionWriter) {
		return Identity{}, rpcError(connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege, false, err)
	}
	if err != nil {
		return Identity{}, connectionError(ctx, "connections", err)
	}
	return id, nil
}

var errConnectionWriter = errors.New("only an active service principal of the tenant changes its connections")

func connectionError(ctx context.Context, rpc string, err error) error {
	switch {
	case errors.Is(err, custody.ErrInvalid):
		return rpcError(connect.CodeInvalidArgument, contracts.ReasonSchemaViolation, false, err)
	case errors.Is(err, custody.ErrNotFound):
		return rpcError(connect.CodeNotFound, "", false, err)
	}
	return adminError(ctx, rpc, err)
}

func connectionMessage(c custody.Connection) *gatewayv1.Connection {
	out := &gatewayv1.Connection{ConnectionId: c.ID, Provider: c.Provider, AccountName: c.AccountName,
		RevokedAtProvider: c.RevokedAtProvider}
	if !c.ConnectedAt.IsZero() {
		out.ConnectedAt = timestamppb.New(c.ConnectedAt)
	}
	if !c.RevokedAt.IsZero() {
		out.RevokedAt = timestamppb.New(c.RevokedAt)
	}
	return out
}

// ConnectHandler serves the public callback listener: the one route a provider
// returns an owner's browser to. Nothing it logs holds the query, which carries
// the provider's one-time code.
func ConnectHandler(connections *custody.Connections) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+custody.CallbackPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		var cookie string
		if c, err := r.Cookie(custody.BrowserCookie); err == nil {
			cookie = c.Value
		}
		returnURL, connectionID, err := connections.Complete(r.Context(), r.URL.Query(), cookie)
		if err != nil && !errors.Is(err, custody.ErrDenied) && !errors.Is(err, custody.ErrLink) {
			slog.WarnContext(r.Context(), "an account was not connected", "error", err)
		}
		if returnURL == "" {
			if errors.Is(err, custody.ErrLink) {
				http.Error(w, custody.ErrLink.Error(), http.StatusGone)
				return
			}
			http.Error(w, "the gateway could not finish connecting; start again from the connections screen", http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: custody.BrowserCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		u, err2 := url.Parse(returnURL)
		if err2 != nil {
			http.Error(w, "the connect link has no usable return URL", http.StatusInternalServerError)
			return
		}
		q := u.Query()
		switch {
		case err == nil:
			q.Set("connection", connectionID)
		case errors.Is(err, custody.ErrDenied):
			q.Set("connect_error", "denied")
		case errors.Is(err, custody.ErrAccountTaken):
			q.Set("connect_error", "account_taken")
		default:
			q.Set("connect_error", "failed")
		}
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusSeeOther) //nolint:gosec // G710: CreateLink held the stored return URL to this gateway's own scheme and host; the request adds nothing to it.
	})
	return mux
}
