package component_test

import (
	"net/http"
	"testing"

	"github.com/lestrrat-go/htmsig/component"
	"github.com/stretchr/testify/require"
)

func TestResolveAbsentQuery(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/path", nil)
	require.NoError(t, err)
	ctx := component.WithRequestInfoFromHTTP(t.Context(), req)

	value, err := component.Resolve(ctx, component.New("@query"))
	require.NoError(t, err)
	require.Equal(t, "?", value)
}
