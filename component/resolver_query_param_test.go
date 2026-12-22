package component_test

import (
	"net/http"
	"testing"

	"github.com/lestrrat-go/htmsig/component"
	"github.com/stretchr/testify/require"
)

func TestResolveRepeatedQueryParam(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/?a=1&a=2&b=3", nil)
	require.NoError(t, err)
	ctx := component.WithRequestInfoFromHTTP(t.Context(), req)

	_, err = component.Resolve(ctx, component.QueryParam().WithParameter("name", "a"))
	require.ErrorContains(t, err, "occurs more than once")

	value, err := component.Resolve(ctx, component.QueryParam().WithParameter("name", "b"))
	require.NoError(t, err)
	require.Equal(t, "3", value)
}
