package component_test

import (
	"net/http"
	"testing"

	"github.com/lestrrat-go/htmsig/component"
	"github.com/stretchr/testify/require"
)

func TestResolveByteSequenceField(t *testing.T) {
	// Inputs and outputs are the examples in RFC 9421 Section 2.1.3
	testcases := []struct {
		name     string
		lines    []string
		expected string
	}{
		{
			name:     "two lines",
			lines:    []string{"value, with, lots", "of, commas"},
			expected: ":dmFsdWUsIHdpdGgsIGxvdHM=:, :b2YsIGNvbW1hcw==:",
		},
		{
			name:     "one line",
			lines:    []string{"value, with, lots, of, commas"},
			expected: ":dmFsdWUsIHdpdGgsIGxvdHMsIG9mLCBjb21tYXM=:",
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", nil)
			require.NoError(t, err)
			for _, line := range tc.lines {
				req.Header.Add("Example-Header", line)
			}
			ctx := component.WithRequestInfoFromHTTP(t.Context(), req)

			value, err := component.Resolve(ctx, component.New("example-header").WithParameter("bs", true))
			require.NoError(t, err)
			require.Equal(t, tc.expected, value)
		})
	}
}
