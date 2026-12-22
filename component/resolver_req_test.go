package component_test

import (
	"net/http"
	"testing"

	"github.com/lestrrat-go/htmsig/component"
	"github.com/stretchr/testify/require"
)

func TestResolveReqParameter(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://example.com/?a=1", nil)
	require.NoError(t, err)
	req.Header.Set("Example-Header", "from request")
	res := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Example-Header": []string{"from response"}},
		Request:    req,
	}
	ctx := component.WithMode(t.Context(), component.ModeResponse)
	ctx = component.WithResponseInfoFromHTTP(ctx, res)

	field := component.New("example-header")
	value, err := component.Resolve(ctx, field)
	require.NoError(t, err)
	require.Equal(t, "from response", value)

	value, err = component.Resolve(ctx, field.WithParameter("req", true))
	require.NoError(t, err)
	require.Equal(t, "from request", value)

	_, err = component.Resolve(ctx, field.WithParameter("req", false))
	require.Error(t, err)

	value, err = component.Resolve(ctx, component.QueryParam().WithParameter("name", "a").WithParameter("req", true))
	require.NoError(t, err)
	require.Equal(t, "1", value)

	reqCtx := component.WithRequestInfoFromHTTP(t.Context(), req)
	_, err = component.Resolve(reqCtx, field.WithParameter("req", true))
	require.ErrorContains(t, err, "request context")
}
