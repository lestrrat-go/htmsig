package htmsig_test

import (
	"net/http"
	"testing"

	"github.com/lestrrat-go/htmsig"
	"github.com/lestrrat-go/htmsig/component"
	"github.com/lestrrat-go/htmsig/input"
	"github.com/stretchr/testify/require"
)

func TestVerifyMultipleSignatureLines(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", nil)
	require.NoError(t, err)
	ctx := component.WithRequestInfoFromHTTP(t.Context(), req)

	sign := func(label string) http.Header {
		def := input.NewDefinitionBuilder().Label(label).KeyID("k").Components(component.Method()).MustBuild()
		hdr := http.Header{}
		require.NoError(t, htmsig.SignRequest(ctx, hdr, input.NewValueBuilder().AddDefinition(def).MustBuild(), key))
		return hdr
	}
	combine := func(first, second http.Header) http.Header {
		hdr := first.Clone()
		hdr.Add(htmsig.SignatureInputHeader, second.Get(htmsig.SignatureInputHeader))
		hdr.Add(htmsig.SignatureHeader, second.Get(htmsig.SignatureHeader))
		return hdr
	}

	t.Run("all lines are verified", func(t *testing.T) {
		require.NoError(t, htmsig.VerifyRequest(ctx, combine(sign("one"), sign("two")), key))
	})

	t.Run("invalid signature on a later line", func(t *testing.T) {
		bad := sign("two")
		bad.Set(htmsig.SignatureHeader, "two=:AAAA:")
		require.Error(t, htmsig.VerifyRequest(ctx, combine(sign("one"), bad), key))
	})

	t.Run("repeated label", func(t *testing.T) {
		err := htmsig.VerifyRequest(ctx, combine(sign("one"), sign("one")), key)
		require.ErrorContains(t, err, "more than one")
	})
}
