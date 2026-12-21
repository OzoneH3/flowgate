//go:build go1.27 && goexperiment.jsonv2

package identity

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
)

// Write the same projection directly into the enclosing response. Avoid
// serializing and then parsing every nested attribution a second time.
func (a Attribution) MarshalJSONTo(enc *jsontext.Encoder) error {
	return jsonv2.MarshalEncode(enc, a.wireProjection(), json.DefaultOptionsV1())
}
