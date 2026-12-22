package htmsig_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/lestrrat-go/htmsig"
	"github.com/lestrrat-go/htmsig/component"
	"github.com/lestrrat-go/htmsig/input"
	"github.com/stretchr/testify/require"
)

func TestSignatureParameters(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", nil)
	require.NoError(t, err)
	ctx := component.WithRequestInfoFromHTTP(t.Context(), req)

	mac := func(params string) string {
		h := hmac.New(sha256.New, key)
		_, _ = h.Write([]byte("\"@method\": GET\n\"@signature-params\": " + params))
		return "sig=:" + base64.StdEncoding.EncodeToString(h.Sum(nil)) + ":"
	}

	// Parameters as another signer might send them: unknown names and types, in any order
	const params = `("@method");tag="a; b";ext=token;keyid="k";ratio=1.5;flag;off=?0;blob=:AQID:;created=1618884473`

	t.Run("verify received parameters", func(t *testing.T) {
		hdr := http.Header{}
		hdr.Set(htmsig.SignatureInputHeader, "sig="+params)
		hdr.Set(htmsig.SignatureHeader, mac(params))
		require.NoError(t, htmsig.VerifyRequest(ctx, hdr, key))

		hdr.Set(htmsig.SignatureInputHeader, "sig="+strings.Replace(params, "ext=token", "ext=other", 1))
		require.Error(t, htmsig.VerifyRequest(ctx, hdr, key))
	})

	t.Run("sign additional parameters", func(t *testing.T) {
		def := input.NewDefinitionBuilder().Label("sig").Components(component.Method()).
			KeyID("k").Created(1618884473).Tag("a; b").Parameter("zeta", "1").Parameter("alpha", 2).MustBuild()
		hdr := http.Header{}
		require.NoError(t, htmsig.SignRequest(ctx, hdr, input.NewValueBuilder().AddDefinition(def).MustBuild(), key))

		const expected = `("@method");created=1618884473;keyid="k";tag="a; b";zeta="1";alpha=2`
		require.Equal(t, "sig="+expected, hdr.Get(htmsig.SignatureInputHeader))
		require.Equal(t, mac(expected), hdr.Get(htmsig.SignatureHeader))
	})

	t.Run("wrong type for a known parameter", func(t *testing.T) {
		_, err := input.Parse([]byte(`sig=("@method");expires="soon"`))
		require.ErrorContains(t, err, `parameter "expires" has the wrong type`)
	})

	t.Run("component parameter order", func(t *testing.T) {
		const identifier = `"example";c;a;b`
		comp, err := component.Parse([]byte(identifier))
		require.NoError(t, err)
		for range 20 {
			encoded, err := comp.MarshalSFV()
			require.NoError(t, err)
			require.Equal(t, identifier, string(encoded))
		}
	})
}
