// Command opener issues scheduled, bounded TCP exchanges in the isolated
// FlowGate receiver lab. See README.md for the line protocol and boundaries.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const limit = 512

type attempt struct {
	Seq                                 int
	Goal, Dispatch, Start, Connect, End int64
	Local, Err                          string
	Bytes                               int
	Never, Timeout                      bool
}

type result struct {
	StartUs int64
	Sent    []attempt
}

// schedule advances on absolute deadlines. A full worker pool records a
// missed arrival rather than waiting for another operation to finish.
func schedule(rate, seconds, bound int, wait func(time.Duration) int64, run func(*attempt)) []attempt {
	rows := make([]attempt, rate*seconds)
	slots := make(chan struct{}, bound)
	var wg sync.WaitGroup
	for i := range rows {
		goal := time.Duration(i) * time.Second / time.Duration(rate)
		a := &rows[i]
		a.Seq = i
		a.Goal = goal.Microseconds()
		a.Dispatch = wait(goal)
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func(x *attempt) {
				defer wg.Done()
				defer func() { <-slots }()
				run(x)
			}(a)
		default:
			a.Never = true
			a.Err = "generator capacity"
		}
	}
	wg.Wait()
	return rows
}

func exchange(base time.Time, tag string, a *attempt) {
	address := fmt.Sprintf("10.79.0.2:%d", 43201+a.Seq%3)
	payload := fmt.Sprintf("%s/web/%d\n", tag, a.Seq)
	a.Start = time.Since(base).Microseconds()
	c, err := net.DialTimeout("tcp4", address, 4*time.Second)
	a.Connect = time.Since(base).Microseconds()
	if err == nil {
		defer c.Close()
		a.Local = c.LocalAddr().String()
		err = c.SetDeadline(time.Now().Add(4 * time.Second))
		if err == nil {
			_, err = io.WriteString(c, payload)
		}
		if err == nil {
			buf := make([]byte, len(payload))
			a.Bytes, err = io.ReadFull(c, buf)
			if err == nil && string(buf) != payload {
				panic("mismatched receiver echo")
			}
		}
	}
	a.End = time.Since(base).Microseconds()
	if err != nil {
		a.Err = err.Error()
		if e, ok := err.(net.Error); ok {
			a.Timeout = e.Timeout()
		}
	}
}

func execute(line string) (result, error) {
	var tag string
	var ns int64
	var rate, d int
	if _, err := fmt.Sscan(line, &tag, &ns, &rate, &d); err != nil || len(strings.Fields(line)) != 4 || len(tag) > 100 || strings.Contains(tag, "/") || rate < 1 || rate > 800 || d < 1 || d > 90 || rate*d > 36000 {
		return result{}, fmt.Errorf("expected tag start_ns rate[1..800] seconds[1..90] (at most 36000 arrivals)")
	}
	now := time.Now()
	if ns <= now.UnixNano() || ns > now.Add(time.Second*5).UnixNano() {
		return result{}, fmt.Errorf("start outside future five-second window")
	}
	base := now.Add(time.Duration(ns - now.UnixNano()))
	wait := func(offset time.Duration) int64 {
		time.Sleep(time.Until(base.Add(offset)))
		return time.Since(base).Microseconds()
	}
	return result{ns / 1000, schedule(rate, d, limit, wait, func(a *attempt) { exchange(base, tag, a) })}, nil
}

func main() {
	if h, err := os.Hostname(); err != nil || h != "fg-measure-1" || os.Getuid() != 1000 {
		panic("requires the isolated measurement guest as lab")
	}
	// Give the observed-application editor a persistent, exclusive witness.
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	fmt.Println("web")
	in := bufio.NewScanner(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for in.Scan() {
		r, err := execute(in.Text())
		if err != nil {
			panic(err)
		}
		if err := enc.Encode(r); err != nil {
			panic(err)
		}
	}
	if err := in.Err(); err != nil {
		panic(err)
	}
}
