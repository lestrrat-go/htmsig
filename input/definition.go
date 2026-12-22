package input

import (
	"bytes"
	"fmt"
	"slices"
	"time"

	"github.com/lestrrat-go/blackmagic"
	"github.com/lestrrat-go/htmsig/component"
	"github.com/lestrrat-go/htmsig/internal/serialize"
	"github.com/lestrrat-go/sfv"
)

// Definition represents a single signature definition within a Value.
// A Definition must contain:
//   - a label (the signature label)
//   - a list of components (the signature components)
//     this list needs to have at least one member at the time of signing
//   - a key ID (the identifier for the key material used to sign)
//   - an algorithm (the algorithm used to sign)
//
// Everything else is optional, but can be used to provide additional
// information about the signature.
type Definition struct {
	// Required fields
	label      string                 // Signature label
	components []component.Identifier // List of covered components
	keyid      string                 // Key identifier
	algorithm  string                 // Signature algorithm

	// Optional signature parameters from RFC 9421 Section 2.3
	created *int64  // Creation time as UNIX timestamp
	expires *int64  // Expiration time as UNIX timestamp
	nonce   *string // Random unique value
	tag     *string // Application-specific tag

	// Additional parameters.
	params map[string]any
	extra  []string                // Names in params, in the order they were added
	raw    map[string]sfv.BareItem // Parsed values of params, which keep their type

	// Order of the signature parameters as received. Empty for a built Definition.
	order []string
}

// DefinitionBuilder helps build Definition objects
type DefinitionBuilder struct {
	def *Definition
}

// NewDefinitionBuilder creates a new DefinitionBuilder
func NewDefinitionBuilder() *DefinitionBuilder {
	return &DefinitionBuilder{
		def: &Definition{
			params: make(map[string]any),
		},
	}
}

// Label sets the signature label
func (b *DefinitionBuilder) Label(label string) *DefinitionBuilder {
	b.def.label = label
	return b
}

func (b *DefinitionBuilder) ResetComponents() *DefinitionBuilder {
	b.def.components = b.def.components[:0]
	return b
}

// Components adds the covered components.
func (b *DefinitionBuilder) Components(components ...component.Identifier) *DefinitionBuilder {
	b.def.components = append(b.def.components, components...)
	return b
}

// KeyID sets the key identifier
func (b *DefinitionBuilder) KeyID(keyid string) *DefinitionBuilder {
	b.def.keyid = keyid
	return b
}

// Algorithm sets the signature algorithm
func (b *DefinitionBuilder) Algorithm(algorithm string) *DefinitionBuilder {
	b.def.algorithm = algorithm
	return b
}

// Created sets the created timestamp
func (b *DefinitionBuilder) Created(timestamp int64) *DefinitionBuilder {
	b.def.created = &timestamp
	return b
}

// CreatedTime sets the created timestamp from a time.Time
func (b *DefinitionBuilder) CreatedTime(t time.Time) *DefinitionBuilder {
	timestamp := t.Unix()
	b.def.created = &timestamp
	return b
}

// Expires sets the expires timestamp
func (b *DefinitionBuilder) Expires(timestamp int64) *DefinitionBuilder {
	b.def.expires = &timestamp
	return b
}

// ExpiresTime sets the expires timestamp from a time.Time
func (b *DefinitionBuilder) ExpiresTime(t time.Time) *DefinitionBuilder {
	timestamp := t.Unix()
	b.def.expires = &timestamp
	return b
}

// Nonce sets the nonce parameter
func (b *DefinitionBuilder) Nonce(nonce string) *DefinitionBuilder {
	b.def.nonce = &nonce
	return b
}

// Tag sets the application-specific tag
func (b *DefinitionBuilder) Tag(tag string) *DefinitionBuilder {
	b.def.tag = &tag
	return b
}

// Parameter sets an additional parameter
func (b *DefinitionBuilder) Parameter(key string, value any) *DefinitionBuilder {
	if _, exists := b.def.params[key]; !exists {
		b.def.extra = append(b.def.extra, key)
	}
	delete(b.def.raw, key)
	b.def.params[key] = value
	return b
}

// Build creates the Definition with validation
func (b *DefinitionBuilder) Build() (*Definition, error) {
	// Validate required fields
	if b.def.label == "" {
		return nil, fmt.Errorf("label is required")
	}
	// Per RFC 9421 Appendix B.2.1, a minimal signature can have zero components
	// The signature base will still include the signature parameters line
	// Note: keyid is optional - it's only required when using KeyResolver
	// Note: algorithm is optional per RFC 9421 Section 3.2 step 6.2-6.4
	// It can be determined from key material, configuration, or the alg parameter

	return b.def, nil
}

// MustBuild creates the Definition and panics if validation fails
func (b *DefinitionBuilder) MustBuild() *Definition {
	def, err := b.Build()
	if err != nil {
		panic(err)
	}
	return def
}

// Label returns the signature label
func (d *Definition) Label() string {
	return d.label
}

// SetLabel sets the signature label
func (d *Definition) SetLabel(label string) *Definition {
	d.label = label
	return d
}

// Components returns the list of covered components
func (d *Definition) Components() []component.Identifier {
	return d.components
}

// KeyID returns the key identifier
func (d *Definition) KeyID() string {
	return d.keyid
}

// SetKeyID sets the key identifier
func (d *Definition) SetKeyID(keyid string) *Definition {
	d.keyid = keyid
	return d
}

// Algorithm returns the signature algorithm
func (d *Definition) Algorithm() string {
	return d.algorithm
}

// SetAlgorithm sets the signature algorithm
func (d *Definition) SetAlgorithm(algorithm string) *Definition {
	d.algorithm = algorithm
	return d
}

// Created returns the created timestamp
func (d *Definition) Created() (int64, bool) {
	if d.created == nil {
		return 0, false
	}
	return *d.created, true
}

// SetCreated sets the created timestamp
func (d *Definition) SetCreated(timestamp int64) *Definition {
	d.created = &timestamp
	return d
}

// Expires returns the expires timestamp
func (d *Definition) Expires() (int64, bool) {
	if d.expires == nil {
		return 0, false
	}
	return *d.expires, true
}

// SetExpires sets the expires timestamp
func (d *Definition) SetExpires(timestamp int64) *Definition {
	d.expires = &timestamp
	return d
}

// Nonce returns the nonce parameter
func (d *Definition) Nonce() (string, bool) {
	if d.nonce == nil {
		return "", false
	}
	return *d.nonce, true
}

// SetNonce sets the nonce parameter
func (d *Definition) SetNonce(nonce string) *Definition {
	d.nonce = &nonce
	return d
}

// Tag returns the application-specific tag
func (d *Definition) Tag() (string, bool) {
	if d.tag == nil {
		return "", false
	}
	return *d.tag, true
}

// SetTag sets the application-specific tag
func (d *Definition) SetTag(tag string) *Definition {
	d.tag = &tag
	return d
}

// Parameter returns an additional parameter
func (d *Definition) GetParameter(key string, dst any) error {
	v, ok := d.params[key]
	if !ok {
		return fmt.Errorf("parameter %q not found", key)
	}

	return blackmagic.AssignIfCompatible(dst, v)
}

func (d *Definition) Parameters() []string {
	return append(make([]string, 0, len(d.extra)), d.extra...)
}

// CreatedTime returns the created timestamp as a time.Time
func (d *Definition) CreatedTime() (time.Time, bool) {
	timestamp, ok := d.Created()
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(timestamp, 0), true
}

// SetCreatedTime sets the created timestamp from a time.Time
func (d *Definition) SetCreatedTime(t time.Time) *Definition {
	return d.SetCreated(t.Unix())
}

// ExpiresTime returns the expires timestamp as a time.Time
func (d *Definition) ExpiresTime() (time.Time, bool) {
	timestamp, ok := d.Expires()
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(timestamp, 0), true
}

// SetExpiresTime sets the expires timestamp from a time.Time
func (d *Definition) SetExpiresTime(t time.Time) *Definition {
	return d.SetExpires(t.Unix())
}

// MarshalSFV implements the sfv.Marshaler interface for Definition
// A Definition marshals to an InnerList with components and parameters
func (d *Definition) MarshalSFV() ([]byte, error) {
	list, err := d.SFV()
	if err != nil {
		return nil, fmt.Errorf("failed to convert definition into sfv: %w", err)
	}

	var buf bytes.Buffer
	buf.WriteByte('(')
	for i, comp := range d.components {
		encoded, err := comp.MarshalSFV()
		if err != nil {
			return nil, fmt.Errorf("failed to encode component %q: %w", comp.Name(), err)
		}
		if i > 0 {
			buf.WriteByte(' ')
		}
		buf.Write(encoded)
	}
	buf.WriteByte(')')

	if err := serialize.Parameters(&buf, list.Parameters()); err != nil {
		return nil, fmt.Errorf("failed to encode definition: %w", err)
	}
	return buf.Bytes(), nil
}

func (d *Definition) SFV() (*sfv.InnerList, error) {
	// Marshal as InnerList manually
	list := sfv.NewInnerList()
	for _, comp := range d.components {
		sfvc, err := comp.SFV()
		if err != nil {
			return nil, fmt.Errorf("failed to convert component %q to SFV: %w", comp, err)
		}
		if err := list.Add(sfvc); err != nil {
			return nil, fmt.Errorf("failed to add component to list: %w", err)
		}
	}

	values, err := d.parameterValues()
	if err != nil {
		return nil, err
	}

	// Received parameters keep their order. The rest follow in a fixed order.
	params := list.Parameters()
	names := append([]string(nil), d.order...)
	names = append(names, "created", "expires", "keyid", "alg", "nonce", "tag")
	names = append(names, d.extra...)
	for _, name := range names {
		value, ok := values[name]
		if !ok {
			continue
		}
		if err := params.Set(name, value); err != nil {
			return nil, fmt.Errorf("failed to set parameter %q: %w", name, err)
		}
	}

	return list, nil
}

// parameterValues returns every signature parameter of the definition by name.
func (d *Definition) parameterValues() (map[string]sfv.BareItem, error) {
	values := make(map[string]sfv.BareItem)
	if d.created != nil {
		values["created"] = sfv.BareInteger(*d.created)
	}
	if d.expires != nil {
		values["expires"] = sfv.BareInteger(*d.expires)
	}
	// An empty keyid or alg is only written when it was received that way
	if d.keyid != "" || slices.Contains(d.order, "keyid") {
		values["keyid"] = sfv.BareString(d.keyid)
	}
	if d.algorithm != "" || slices.Contains(d.order, "alg") {
		values["alg"] = sfv.BareString(d.algorithm)
	}
	if d.nonce != nil {
		values["nonce"] = sfv.BareString(*d.nonce)
	}
	if d.tag != nil {
		values["tag"] = sfv.BareString(*d.tag)
	}

	for _, key := range d.extra {
		if bi, ok := d.raw[key]; ok {
			values[key] = bi
			continue
		}
		bi, err := sfv.BareItemFrom(d.params[key])
		if err != nil {
			return nil, fmt.Errorf("failed to convert parameter %q: %w", key, err)
		}
		values[key] = bi
	}
	return values, nil
}
