package component_test

import (
	"net/http"
	"testing"

	"github.com/lestrrat-go/htmsig/component"
	"github.com/stretchr/testify/require"
)

func TestResolvePathKeepsPercentEncoding(t *testing.T) {
	for target, expected := range map[string]string{
		"https://example.com/a%2Fb":   "/a%2Fb",
		"https://example.com/a/b":     "/a/b",
		"https://example.com/a%20b":   "/a%20b",
		"https://example.com":         "/",
		"https://example.com/%7Euser": "/%7Euser",
	} {
		t.Run(target, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
			require.NoError(t, err)
			ctx := component.WithRequestInfoFromHTTP(t.Context(), req)

			value, err := component.Resolve(ctx, component.New("@path"))
			require.NoError(t, err)
			require.Equal(t, expected, value)
		})
	}
}
