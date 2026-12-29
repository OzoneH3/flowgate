package identity

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
)

const processMapsLimit = 2 << 20

// Buffers contain scratch bytes, never reusable mapping evidence. Every call
// opens and reads the current file again. At most four buffers are retained,
// each bounded by the existing 2 MiB limit plus one overflow-detection byte.
var processMapsBuffers = make(chan []byte, 4)

// Same splitting as strings.Fields. A long pathname can have arbitrarily
// many components separated by whitespace, so always append beyond scratch.
func mappingFields(line string, scratch []string) []string {
	for field := range strings.FieldsSeq(line) {
		scratch = append(scratch, field)
	}
	return scratch
}

func takeMapsBuffer() []byte {
	select {
	case buf := <-processMapsBuffers:
		return buf[:0]
	default:
		return make([]byte, 0, 64<<10)
	}
}

func releaseMapsBuffer(buf []byte) {
	select {
	case processMapsBuffers <- buf[:0]:
	default:
	}
}

// Preserve the image and observer checks' readBound semantics, including
// the partial prefix on error. Return a private copy, never pooled bytes.
// Full process inspection below still rejects overflow and read failures.
func wineMappingPrefix(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf, _ := readProcessMaps(io.LimitReader(f, processMapsLimit), takeMapsBuffer())
	defer releaseMapsBuffer(buf)
	return string(buf)
}

func classifyProcessMaps(path, executable string) (string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	return scanMaps(f, executable, false)
}

func inspectProcessMaps(path, executable string) (string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	return scanProcessMaps(f, executable)
}

func scanProcessMaps(r io.Reader, executable string) (string, bool, error) {
	return scanMaps(r, executable, true)
}

func scanMaps(r io.Reader, executable string, wantText bool) (string, bool, error) {
	buf, err := readProcessMaps(r, takeMapsBuffer())
	defer releaseMapsBuffer(buf)
	if err != nil {
		return "", false, err
	}
	wine := wineRuntimeHint(executable, "") || bytes.Contains(buf, []byte("/ntdll.so")) || bytes.Contains(buf, []byte("/ntdll.dll"))
	if !wine || !wantText {
		return "", wine, nil
	}
	// Wine's image and prefix checks consume this exact snapshot. Copy only
	// this path's text so returning the scratch buffer cannot change it.
	return string(buf), true, nil
}

func readProcessMaps(r io.Reader, buf []byte) ([]byte, error) {
	const bound = processMapsLimit + 1
	empty := 0
	for {
		if len(buf) == cap(buf) {
			size := cap(buf) * 2
			if size == 0 {
				size = 64 << 10
			}
			if size > bound {
				size = bound
			}
			next := make([]byte, len(buf), size)
			copy(next, buf)
			buf = next
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if len(buf) > processMapsLimit {
			return buf, fmt.Errorf("process mappings exceed %d-byte inspection limit", processMapsLimit)
		}
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
		if n == 0 {
			empty++
			if empty == 100 {
				return buf, io.ErrNoProgress
			}
		} else {
			empty = 0
		}
	}
}
