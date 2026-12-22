package input

import (
	"bytes"
	"fmt"

	"github.com/lestrrat-go/htmsig/component"
	"github.com/lestrrat-go/sfv"
)

// Value is a single signature input value (i.e. a single entry in
// the Signature-Input header field). A Value can contain multiple
// signature definitions.
type Value struct {
	definitions []*Definition
}

// ValueBuilder helps build Value objects
type ValueBuilder struct {
	val *Value
}

// NewValueBuilder creates a new ValueBuilder
func NewValueBuilder() *ValueBuilder {
	return &ValueBuilder{
		val: &Value{
			definitions: make([]*Definition, 0),
		},
	}
}

// AddDefinition adds a signature definition
func (b *ValueBuilder) AddDefinition(def *Definition) *ValueBuilder {
	b.val.definitions = append(b.val.definitions, def)
	return b
}

// Build creates the Value with validation
func (b *ValueBuilder) Build() (*Value, error) {
	// Validate that we have at least one definition
	if len(b.val.definitions) == 0 {
		return nil, fmt.Errorf("at least one definition is required")
	}

	return b.val, nil
}

// MustBuild creates the Value and panics if validation fails
func (b *ValueBuilder) MustBuild() *Value {
	val, err := b.Build()
	if err != nil {
		panic(err)
	}
	return val
}

// Definitions returns all signature definitions
func (v *Value) Definitions() []*Definition {
	return v.definitions
}

// AddDefinition adds a signature definition
func (v *Value) AddDefinition(def *Definition) *Value {
	v.definitions = append(v.definitions, def)
	return v
}

// GetDefinition returns a definition by label
func (v *Value) GetDefinition(label string) (*Definition, bool) {
	for _, def := range v.definitions {
		if def.Label() == label {
			return def, true
		}
	}
	return nil, false
}

// Len returns the number of definitions
func (v *Value) Len() int {
	return len(v.definitions)
}

// keepParsed records a parsed additional parameter, so that it is written back
// with the type it was received with.
func (b *DefinitionBuilder) keepParsed(key string, value sfv.BareItem) {
	if b.def.raw == nil {
		b.def.raw = make(map[string]sfv.BareItem)
	}
	b.def.raw[key] = value
}

// knownParameter returns a signature parameter defined by RFC 9421. It reports
// false if the parameter is absent. It checks the type itself, because
// sfv.Parameters.Get panics on a mismatch.
func knownParameter[T sfv.BareItem](params *sfv.Parameters, name string) (T, bool, error) {
	var zero T
	value, ok := params.Values[name]
	if !ok {
		return zero, false, nil
	}
	typed, ok := value.(T)
	if !ok {
		return zero, false, fmt.Errorf("parameter %q has the wrong type", name)
	}
	return typed, true, nil
}

func Parse(data []byte) (*Value, error) {
	// Parse the Signature-Input header field using sfv package
	dict, err := sfv.ParseDictionary(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Signature-Input header: %w", err)
	}

	// Create Value and extract all signature definitions
	builder := NewValueBuilder()

	// Iterate through dictionary keys (signature labels)
	for _, key := range dict.Keys() {
		var list sfv.InnerList
		if err := dict.GetValue(key, &list); err != nil {
			continue // Should not happen, but be safe
		}

		// Extract components from InnerList
		components := make([]component.Identifier, list.Len())
		for i := 0; i < list.Len(); i++ {
			item, ok := list.Get(i)
			if !ok {
				return nil, fmt.Errorf("failed to get component %d from signature %q", i, key)
			}

			comp, err := component.FromItem(item)
			if err != nil {
				return nil, fmt.Errorf("failed to convert component %d in signature %q: %w", i, key, err)
			}
			components[i] = comp
		}

		// Create definition builder with label and components
		defBuilder := NewDefinitionBuilder().
			Label(key).
			Components(components...)

		// Extract parameters from InnerList
		params := list.Parameters()
		if params != nil {
			// Extract standard parameters using params.Get with correct SFV types
			if created, ok, err := knownParameter[*sfv.IntegerBareItem](params, "created"); err != nil {
				return nil, fmt.Errorf("invalid signature %q: %w", key, err)
			} else if ok {
				defBuilder.Created(created.Value())
			}

			if expires, ok, err := knownParameter[*sfv.IntegerBareItem](params, "expires"); err != nil {
				return nil, fmt.Errorf("invalid signature %q: %w", key, err)
			} else if ok {
				defBuilder.Expires(expires.Value())
			}

			if keyid, ok, err := knownParameter[*sfv.StringBareItem](params, "keyid"); err != nil {
				return nil, fmt.Errorf("invalid signature %q: %w", key, err)
			} else if ok {
				defBuilder.KeyID(keyid.Value())
			}

			if alg, ok, err := knownParameter[*sfv.StringBareItem](params, "alg"); err != nil {
				return nil, fmt.Errorf("invalid signature %q: %w", key, err)
			} else if ok {
				defBuilder.Algorithm(alg.Value())
			}

			if nonce, ok, err := knownParameter[*sfv.StringBareItem](params, "nonce"); err != nil {
				return nil, fmt.Errorf("invalid signature %q: %w", key, err)
			} else if ok {
				defBuilder.Nonce(nonce.Value())
			}

			if tag, ok, err := knownParameter[*sfv.StringBareItem](params, "tag"); err != nil {
				return nil, fmt.Errorf("invalid signature %q: %w", key, err)
			} else if ok {
				defBuilder.Tag(tag.Value())
			}

			// Handle arbitrary parameters by iterating through all keys
			for _, paramKey := range params.Keys() {
				switch paramKey {
				case "created", "expires", "keyid", "alg", "nonce", "tag":
					// Already handled above
					continue
				default:
					// Arbitrary parameter - get the BareItem and extract its native value
					var paramValue sfv.BareItem
					if err := params.Get(paramKey, &paramValue); err == nil {
						// Extract native Go value based on SFV type
						switch paramValue.Type() {
						case sfv.IntegerType:
							var intVal int64
							if err := paramValue.GetValue(&intVal); err == nil {
								defBuilder.Parameter(paramKey, intVal)
							}
						case sfv.StringType:
							var strVal string
							if err := paramValue.GetValue(&strVal); err == nil {
								defBuilder.Parameter(paramKey, strVal)
							}
						case sfv.BooleanType:
							var boolVal bool
							if err := paramValue.GetValue(&boolVal); err == nil {
								defBuilder.Parameter(paramKey, boolVal)
							}
						case sfv.DecimalType:
							var decVal float64
							if err := paramValue.GetValue(&decVal); err == nil {
								defBuilder.Parameter(paramKey, decVal)
							}
						case sfv.ByteSequenceType:
							var bytesVal []byte
							if err := paramValue.GetValue(&bytesVal); err == nil {
								defBuilder.Parameter(paramKey, bytesVal)
							}
						case sfv.TokenType:
							var tokenVal string
							if err := paramValue.GetValue(&tokenVal); err == nil {
								defBuilder.Parameter(paramKey, tokenVal)
							}
						default:
							// For unknown types, store the BareItem as-is
							defBuilder.Parameter(paramKey, paramValue)
						}
						defBuilder.keepParsed(paramKey, paramValue)
					}
				}
			}
		}

		if params != nil {
			defBuilder.def.order = params.Keys()
		}

		// Build the definition with proper validation
		def, err := defBuilder.Build()
		if err != nil {
			return nil, fmt.Errorf("invalid signature definition %q: %w", key, err)
		}

		builder.AddDefinition(def)
	}

	return builder.Build()
}

// MarshalSFV implements the sfv.Marshaler interface for Value
// A Value marshals to a Dictionary with signature labels as keys and InnerLists as values
func (v *Value) MarshalSFV() ([]byte, error) {
	var buf bytes.Buffer
	seen := make(map[string]struct{}, len(v.definitions))
	for _, def := range v.definitions {
		label := def.Label()
		if _, ok := seen[label]; ok {
			return nil, fmt.Errorf("duplicate signature label %q", label)
		}
		seen[label] = struct{}{}

		// The dictionary rejects labels that are not valid keys
		if err := sfv.NewDictionary().Set(label, sfv.NewInnerList()); err != nil {
			return nil, fmt.Errorf("failed to set definition %q in dictionary: %w", label, err)
		}

		defBytes, err := def.MarshalSFV()
		if err != nil {
			return nil, fmt.Errorf("failed to marshal definition %q: %w", label, err)
		}

		if buf.Len() > 0 {
			buf.WriteString(", ")
		}
		buf.WriteString(label)
		buf.WriteByte('=')
		buf.Write(defBytes)
	}
	return buf.Bytes(), nil
}
