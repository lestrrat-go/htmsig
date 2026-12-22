// Package serialize writes structured field values in the strict form that
// RFC 9421 signature bases use.
package serialize

import (
	"bytes"
	"fmt"

	"github.com/lestrrat-go/sfv"
)

// Parameters appends params to buf, in order, with no space after ";".
//
// sfv.Encoder removes that space with a text replacement, which also changes
// string values that contain "; ", so each value is encoded on its own here.
func Parameters(buf *bytes.Buffer, params *sfv.Parameters) error {
	for _, key := range params.Keys() {
		value := params.Values[key]
		buf.WriteByte(';')
		buf.WriteString(key)

		// Boolean true is written as the bare key
		if value.Type() == sfv.BooleanType {
			var b bool
			if err := value.GetValue(&b); err != nil {
				return fmt.Errorf("failed to get boolean parameter %q: %w", key, err)
			}
			if b {
				continue
			}
		}

		encoded, err := value.MarshalSFV()
		if err != nil {
			return fmt.Errorf("failed to encode parameter %q: %w", key, err)
		}
		buf.WriteByte('=')
		buf.Write(encoded)
	}
	return nil
}
