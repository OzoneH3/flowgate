package identity

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
	"unicode"

	"golang.org/x/sys/unix"
)

type procStatRecord struct {
	start  string
	parent int
	zombie bool
}

// proc stat is a generated, size-zero file. Open it anew for each observation
// and read through EOF, including short reads. No descriptor or record crosses
// a generation or topology check. A normal Linux record fits on the stack.
func readProcStat(path string) (procStatRecord, error) {
	var scratch [1024]byte
	data, err := readProcRecord(path, scratch[:0], 8192)
	if err != nil {
		return procStatRecord{}, err
	}
	return parseProcStat(data)
}

// readProcRecord reads one freshly opened proc file through EOF. The caller
// supplies storage for typical records. Read at most one extra byte to detect
// overflow even if the kernel returned several short reads.
func readProcRecord(path string, data []byte, limit int) ([]byte, error) {
	fd, err := openHolderFile(path, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	data = data[:0]
	for {
		if len(data) == cap(data) {
			data = slices.Grow(data, 1)
		}
		n, err := unix.Read(fd, data[len(data):min(cap(data), limit+1)])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return data, nil
		}
		data = data[:len(data)+n]
		if len(data) > limit {
			return nil, errors.New("process record exceeds inspection limit")
		}
	}
}

// The command name may contain spaces, newlines and parentheses. Locate
// the last ") " with a byte scan instead of hashing the numeric suffix.
func procCommandEnd(data []byte) int {
	for end := bytes.LastIndexByte(data, ')'); end >= 0; end = bytes.LastIndexByte(data[:end], ')') {
		if end+1 < len(data) && data[end+1] == ' ' {
			return end
		}
	}
	return -1
}

func parseProcStat(data []byte) (procStatRecord, error) {
	end := procCommandEnd(data)
	if end < 0 {
		return procStatRecord{}, errors.New("process stat unavailable")
	}
	// FieldsSeq can make the read buffer escape through its yield callback.
	// Keep its Unicode whitespace semantics and copy only returned fields.
	data = data[end+2:]
	record := procStatRecord{}
	for column := 0; len(data) > 0; column++ {
		data = bytes.TrimLeftFunc(data, unicode.IsSpace)
		if len(data) == 0 {
			break
		}
		n := bytes.IndexFunc(data, unicode.IsSpace)
		if n < 0 {
			n = len(data)
		}
		field := data[:n]
		data = data[n:]
		switch column {
		case 0:
			record.zombie = len(field) == 1 && field[0] == 'Z'
		case 1:
			record.parent, _ = strconv.Atoi(string(field))
		case 19:
			record.start = string(field)
			return record, nil
		}
	}
	return procStatRecord{}, errors.New("short process stat")
}
