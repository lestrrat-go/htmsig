package http

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/lestrrat-go/htmsig"
	"github.com/lestrrat-go/htmsig/component"
)

// defaultVerificationErrorHandler returns a handler that responds with 401 Unauthorized
// and includes the error message in the response body.
var defaultVerificationErrorHandler http.Handler

func init() {
	defaultVerificationErrorHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := VerificationErrorFromContext(r.Context())
		errorMsg := "Signature verification failed"
		if err != nil {
			errorMsg = err.Error()
		}

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, "401 Unauthorized: %s\n", errorMsg)
	})
}

// VerifyRequest verifies the request signature using the provided context and header.
// This method is meant to be used in the server-side verification process.
func (v *Verifier) VerifyRequest(ctx context.Context, req *http.Request) error {
	if err := v.checkSignatureHeaders(req.Header); err != nil {
		return err
	}

	ctx = component.WithMode(ctx, component.ModeRequest)
	ctx = component.WithRequestInfoFromHTTP(ctx, req)

	options := v.buildVerificationOptions()
	return htmsig.VerifyRequest(ctx, req.Header, v.keyResolver, options...)
}

// VerifyResponse verifies the response signature using the provided context and header.
// This method is meant to be used in the client-side verification process.
func (v *Verifier) VerifyResponse(ctx context.Context, res *http.Response) error {
	if err := v.checkSignatureHeaders(res.Header); err != nil {
		return err
	}

	ctx = component.WithMode(ctx, component.ModeResponse)
	ctx = component.WithResponseInfoFromHTTP(ctx, res)

	// the context object MUST contain a request info object. If not,
	// the response object must contain a request object. If neither
	// is present, we cannot verify the response, and so we return an error.
	if _, ok := component.RequestInfoFromContext(ctx); !ok {
		if res.Request == nil {
			return fmt.Errorf("no request info available for response verification, and no request object in response")
		}
		ctx = component.WithRequestInfoFromHTTP(ctx, res.Request)
	}

	options := v.buildVerificationOptions()
	return htmsig.VerifyResponse(ctx, res.Header, v.keyResolver, options...)
}

// checkSignatureHeaders checks if required signature headers are present
func (v *Verifier) checkSignatureHeaders(hdr http.Header) error {
	sigHeader := strings.Join(hdr.Values(htmsig.SignatureHeader), "")
	sigInputHeader := strings.Join(hdr.Values(htmsig.SignatureInputHeader), "")

	if sigHeader == "" && sigInputHeader == "" {
		if v.skipOnMissing {
			return nil // Skip verification, allow request to continue
		}
		// No signature present, treat as verification failure
		return fmt.Errorf("missing signature headers")
	}
	return nil
}

// buildVerificationOptions creates verification options based on verifier settings
func (v *Verifier) buildVerificationOptions() []htmsig.VerifyOption {
	var options []htmsig.VerifyOption
	if v.validateExpires {
		options = append(options, htmsig.WithValidateExpires(true))
	}
	if v.clock != nil {
		options = append(options, htmsig.WithClock(v.clock))
	}
	return options
}

// KeyResolver resolves keys for signature verification.
// It can return the key directly or use a KeyID-based lookup.
type KeyResolver interface {
	ResolveKey(keyID string) (any, error)
}

// KeyResolverFunc is a function adapter for KeyResolver.
type KeyResolverFunc func(keyID string) (any, error)

func (f KeyResolverFunc) ResolveKey(keyID string) (any, error) {
	return f(keyID)
}

type staticKeyResolver struct {
	Key any // The static key to return for all lookups
}

// StaticKeyResolver provides a single static key for all verifications.
func StaticKeyResolver(key any) KeyResolver {
	return staticKeyResolver{Key: key}
}

func (s staticKeyResolver) ResolveKey(keyID string) (any, error) {
	return s.Key, nil
}

// MapKeyResolver provides key lookup from a map.
type MapKeyResolver struct {
	Keys map[string]any
}

func (m *MapKeyResolver) ResolveKey(keyID string) (any, error) {
	if key, exists := m.Keys[keyID]; exists {
		return key, nil
	}
	return nil, fmt.Errorf("key not found: %s", keyID)
}

// Verifier verifies incoming HTTP request signatures according to RFC 9421.
//
// For most use cases, prefer using Wrap() with WithVerification() which provides
// a more convenient API. Use Verifier directly only when you need verification-only
// middleware or want to integrate with existing middleware chains.
type Verifier struct {
	// keyResolver resolves keys for signature verification
	keyResolver KeyResolver

	// errorHandler is called when signature verification fails.
	// If nil, DefaultVerificationErrorHandler is used (returns 401 Unauthorized).
	errorHandler http.Handler

	// skipOnMissing determines behavior when no Signature header is present.
	// If true, verification is skipped and request continues.
	// If false (default), missing signature is treated as verification failure.
	skipOnMissing bool

	// validateExpires determines whether to validate signature expiration times.
	// If true (default), signatures with expired 'expires' parameters will be rejected.
	// If false, expiration validation is skipped.
	validateExpires bool

	// clock provides the current time for expiration checking.
	// If nil, SystemClock is used.
	clock Clock
}

// NewVerifier creates a new Verifier with the given key resolver.
//
// For most use cases, prefer using Wrap() with WithVerification() instead:
//
//	handler := http.Wrap(yourHandler, http.WithVerification(resolver, options...))
//
// Use NewVerifier directly only when you need a reusable verifier or
// verification-only middleware.
func NewVerifier(resolver KeyResolver, options ...VerifierOption) *Verifier {
	verifier := &Verifier{
		keyResolver:     resolver,
		errorHandler:    defaultVerificationErrorHandler,
		skipOnMissing:   false,
		validateExpires: true,
		clock:           SystemClock{},
	}

	for _, option := range options {
		switch option.Ident() {
		case identSkipOnMissing{}:
			verifier.skipOnMissing = option.Value().(bool)
		case identVerifierErrorHandler{}:
			verifier.errorHandler = option.Value().(http.Handler)
		case identValidateExpires{}:
			verifier.validateExpires = option.Value().(bool)
		case identClock{}:
			verifier.clock = option.Value().(Clock)
		}
	}

	return verifier
}
