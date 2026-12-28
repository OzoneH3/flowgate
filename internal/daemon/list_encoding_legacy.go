//go:build !go1.27 || !goexperiment.jsonv2

package daemon

import (
	"encoding/json"
	"io"
)

func writeActivityResponse(w io.Writer, r *Response) error {
	return json.NewEncoder(w).Encode(r.wireProjection())
}
