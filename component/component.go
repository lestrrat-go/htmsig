package component

import (
	"bytes"
	"fmt"

	"github.com/lestrrat-go/blackmagic"
	"github.com/lestrrat-go/htmsig/internal/serialize"
	"github.com/lestrrat-go/sfv"
)

var (
	derivedMethod     = New("@method")
	derivedQueryParam = New("@query-param")
	derivedAuthority  = New("@authority")
	derivedTargetURI  = New("@target-uri")
	derivedStatus     = New("@status")
)

func Method() Identifier {
	return derivedMethod
}

func QueryParam() Identifier {
	return derivedQueryParam
}

func TargetURI() Identifier {
	return derivedTargetURI
}

func Authority() Identifier {
	return derivedAuthority
}

func Status() Identifier {
	return derivedStatus
}

// Identifier represents an HTTP Message Signature component identifier
// with its name and parameters according to RFC 9421
type Identifier struct {
	name       string // Component name (e.g., "@method", "content-type")
	parameters map[string]any
	keys       []string // Parameter names in the order they were added
}

// New creates a new Identifier with the given name
func New(name string) Identifier {
	return Identifier{
		name:       name,
		parameters: make(map[string]any),
	}
}

func (c Identifier) Name() string {
	return c.name
}

func (c Identifier) Parameters() []string {
	return append(make([]string, 0, len(c.keys)), c.keys...)
}

// WithParameter creates a new component with the parameter added to the component.
func (c Identifier) WithParameter(key string, value any) Identifier {
	// Create a new parameter map to avoid modifying the original
	newParams := make(map[string]any, len(c.parameters)+1)
	for k, v := range c.parameters {
		newParams[k] = v
	}
	newParams[key] = value

	newKeys := append([]string(nil), c.keys...)
	if _, exists := c.parameters[key]; !exists {
		newKeys = append(newKeys, key)
	}

	return Identifier{
		name:       c.name,
		parameters: newParams,
		keys:       newKeys,
	}
}

// HasParameter checks if the component has a specific parameter
func (c *Identifier) HasParameter(key string) bool {
	_, exists := c.parameters[key]
	return exists
}

// GetParameter gets a parameter value
func (c *Identifier) GetParameter(key string, dst any) error {
	return blackmagic.AssignIfCompatible(dst, c.parameters[key])
}

func (c *Identifier) SFV() (sfv.Item, error) {
	// Create a new SFV item with the component name
	item := sfv.String(c.name)

	// Add parameters to the item
	for _, k := range c.keys {
		if err := item.Parameter(k, c.parameters[k]); err != nil {
			return nil, fmt.Errorf("failed to add parameter %q: %w", k, err)
		}
	}

	return item, nil
}

// String returns the RFC 9421 string representation of the component identifier
func (c *Identifier) MarshalSFV() ([]byte, error) {
	sfvc, err := c.SFV()
	if err != nil {
		return nil, fmt.Errorf("failed to create SFV item: %w", err)
	}

	name, err := sfv.BareString(c.name).MarshalSFV()
	if err != nil {
		return nil, fmt.Errorf("failed to encode component name: %w", err)
	}

	buf := bytes.NewBuffer(name)
	if err := serialize.Parameters(buf, sfvc.Parameters()); err != nil {
		return nil, fmt.Errorf("failed to encode SFV: %w", err)
	}
	return buf.Bytes(), nil
}

func Parse(input []byte) (Identifier, error) {
	// Use the SFV parser to parse the input
	item, err := sfv.ParseItem(input)
	if err != nil {
		return Identifier{}, fmt.Errorf("failed to parse SFV input: %w", err)
	}

	return FromItem(item)
}

func FromItem(item sfv.Item) (Identifier, error) {
	// Convert the parsed item to an Identifier
	var name string
	if err := item.GetValue(&name); err != nil {
		return Identifier{}, fmt.Errorf("failed to get component name: %w", err)
	}
	id := Identifier{
		name:       name,
		parameters: make(map[string]any),
	}

	params := item.Parameters()
	for _, pname := range params.Keys() {
		var value sfv.BareItem
		if err := params.Get(pname, &value); err != nil {
			return Identifier{}, fmt.Errorf("failed to get parameter value for %q: %w", pname, err)
		}
		var val any
		if err := value.GetValue(&val); err != nil {
			return Identifier{}, fmt.Errorf("failed to convert parameter %q value: %w", pname, err)
		}
		id.parameters[pname] = val
		id.keys = append(id.keys, pname)
	}

	return id, nil
}
