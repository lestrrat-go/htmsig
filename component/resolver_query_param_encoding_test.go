package component_test

import (
	"net/http"
	"testing"

	"github.com/lestrrat-go/htmsig/component"
	"github.com/stretchr/testify/require"
)

func TestResolveQueryParamEncoding(t *testing.T) {
	// The first three cases are the examples in RFC 9421 Section 2.2.8
	const target = "https://example.com/parameters?var=this%20is%20a%20big%0Amultiline%20value&" +
		"bar=with+plus+whitespace&fa%C3%A7ade%22%3A%20=something&marks=~*-._&loose=100%;x"

	testcases := map[string]string{
		"var":                  "this%20is%20a%20big%0Amultiline%20value",
		"bar":                  "with%20plus%20whitespace",
		"fa%C3%A7ade%22%3A%20": "something",
		"marks":                "%7E*-._",
		"loose":                "100%25%3Bx",
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	require.NoError(t, err)
	ctx := component.WithRequestInfoFromHTTP(t.Context(), req)

	for name, expected := range testcases {
		t.Run(name, func(t *testing.T) {
			value, err := component.Resolve(ctx, component.QueryParam().WithParameter("name", name))
			require.NoError(t, err)
			require.Equal(t, expected, value)
		})
	}
}
