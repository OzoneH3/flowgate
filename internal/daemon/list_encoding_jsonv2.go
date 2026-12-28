//go:build go1.27 && goexperiment.jsonv2

package daemon

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
)

// Activity replies can span several MiB. Encode into a request-local buffer
// with room for typical visible rows, instead of repeatedly growing a JSON
// scratch slice. Bound counts before multiplying (at most 6.75 MiB upfront).
// This is only an allocation hint. Longer replies still grow as needed.
func activityBufferHint(rows, events int) int {
	return 1536 * (min(rows, 4096) + 2*min(events, 256))
}

func writeActivityResponse(w io.Writer, r *Response) error {
	var b bytes.Buffer
	b.Grow(activityBufferHint(len(r.Activity.Rows), len(r.Events)))
	// Keep the v1 wire format and one complete, newline-terminated write.
	// Marshal errors must never expose a partial response to the peer.
	if err := jsonv2.MarshalWrite(&b, r.wireProjection(), json.DefaultOptionsV1()); err != nil {
		return err
	}
	b.WriteByte('\n')
	_, err := w.Write(b.Bytes())
	return err
}
