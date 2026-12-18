package identity

import (
	"bytes"
	"errors"
	"slices"
	"strconv"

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
	fd, err := openHolderFile(path, 0)
	if err != nil {
		return procStatRecord{}, err
	}
	defer unix.Close(fd)
	var scratch [1024]byte
	data := scratch[:0]
	for {
		if len(data) == cap(data) {
			data = slices.Grow(data, 1)
		}
		n, err := unix.Read(fd, data[len(data):min(cap(data), 8193)])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return procStatRecord{}, err
		}
		if n == 0 {
			return parseProcStat(data)
		}
		data = data[:len(data)+n]
		if len(data) > 8192 {
			return procStatRecord{}, errors.New("process stat exceeds inspection limit")
		}
	}
}

func parseProcStat(data []byte) (procStatRecord, error) {
	// The command name may itself contain spaces, newlines and parentheses.
	end := bytes.LastIndex(data, []byte(") "))
	if end < 0 {
		return procStatRecord{}, errors.New("process stat unavailable")
	}
	fields := bytes.FieldsSeq(data[end+2:])
	record := procStatRecord{}
	column := 0
	for field := range fields {
		switch column {
		case 0:
			record.zombie = len(field) == 1 && field[0] == 'Z'
		case 1:
			record.parent, _ = strconv.Atoi(string(field))
		case 19:
			record.start = string(field)
			return record, nil
		}
		column++
	}
	return procStatRecord{}, errors.New("short process stat")
}
