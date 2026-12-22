package component_test

import (
	"net/http"
	"testing"

	"github.com/lestrrat-go/htmsig/component"
	"github.com/stretchr/testify/require"
)

func TestResolveMultipleFieldLines(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", nil)
	require.NoError(t, err)
	req.Header.Add("Example-Header", "  first ")
	req.Header.Add("Example-Header", "\tsecond")
	req.Header.Add("Example-Header", "")

	ctx := component.WithRequestInfoFromHTTP(t.Context(), req)
	value, err := component.Resolve(ctx, component.New("example-header"))
	require.NoError(t, err)
	require.Equal(t, "first, second, ", value)
}
