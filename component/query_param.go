package component

import (
	"encoding/hex"
	"net/url"
	"strings"
)

// queryParamValues returns the decoded values of every parameter whose encoded
// name is name. RFC 9421 Section 2.2.8 compares names in their encoded form.
func queryParamValues(rawQuery, name string) []string {
	var values []string
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")
		if encodeQueryComponent(decodeQueryComponent(key)) == name {
			values = append(values, decodeQueryComponent(value))
		}
	}
	return values
}

// decodeQueryComponent follows application/x-www-form-urlencoded parsing, which
// keeps a "%" that does not start a valid escape.
func decodeQueryComponent(s string) string {
	s = strings.ReplaceAll(s, "+", " ")
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if decoded, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				b.Write(decoded)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// queryEscapeFixer turns url.QueryEscape output into the
// application/x-www-form-urlencoded percent-encode set, with spaces as %20.
var queryEscapeFixer = strings.NewReplacer("+", "%20", "~", "%7E", "%2A", "*")

func encodeQueryComponent(s string) string {
	return queryEscapeFixer.Replace(url.QueryEscape(s))
}
