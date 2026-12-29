// Private guest workload. Only the two addresses on the isolated veth are used.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"
)

func check(ok bool) {
	if !ok {
		panic("invalid guest fixture")
	}
}
func must(e error) {
	if e != nil {
		panic(e)
	}
}
func output(x any)        { must(json.NewEncoder(os.Stdout).Encode(x)) }
func number(s string) int { n, e := strconv.Atoi(s); must(e); return n }
func address(p int) string {
	if p == 44003 {
		return "[fd79::2]:44003"
	}
	if p == 44002 {
		return "10.79.0.3:44002"
	}
	return fmt.Sprintf("10.79.0.2:%d", p)
}

type Result struct {
	Role                                                                                 string
	Sent, Errors, Duplicates, Reordered, Unique, Last, MaxMissing, Negative, Connections int
	FirstNS, LastNS, MaxGapUS, Bytes                                                     int64
	TimesUS                                                                              []int64
}

func (r *Result) add(id int, when, delta int64, seen map[int]bool) {
	if seen[id] {
		r.Duplicates++
		return
	}
	seen[id] = true
	if id < r.Last {
		r.Reordered++
	}
	if r.Unique > 0 {
		r.MaxGapUS = max(r.MaxGapUS, (when-r.LastNS)/1000)
	} else {
		r.FirstNS = when
	}
	r.Unique++
	r.Last = max(r.Last, id)
	r.LastNS = when
	if delta < 0 {
		r.Negative++
	} else {
		r.TimesUS = append(r.TimesUS, delta/1000)
	}
}
func (r *Result) finish(seen map[int]bool, count int) {
	missing := 0
	for i := 1; i <= count; i++ {
		if seen[i] {
			missing = 0
		} else {
			missing++
			r.MaxMissing = max(r.MaxMissing, missing)
		}
	}
}
func (r *Result) summary() map[string]any {
	t := r.TimesUS
	r.TimesUS = nil
	sort.Slice(t, func(i, j int) bool { return t[i] < t[j] })
	p := map[string]int64{}
	for _, q := range []int{50, 95, 99, 100} {
		if len(t) > 0 {
			p[strconv.Itoa(q)] = t[(len(t)*q+99)/100-1]
		}
	}
	return map[string]any{"counts": *r, "us": p}
}
func server() {
	var mu sync.Mutex
	records := map[int]*Result{}
	ids := map[int]map[int]bool{}
	for p := 44001; p <= 44004; p++ {
		sock, err := net.ListenPacket("udp", address(p))
		must(err)
		go func() {
			var buf [256]byte
			for {
				n, src, e := sock.ReadFrom(buf[:])
				now := time.Now().UnixNano()
				must(e)
				check(n == 128)
				k := int(buf[0])
				id := int(binary.BigEndian.Uint32(buf[1:]))
				start := int64(binary.BigEndian.Uint64(buf[5:]))
				mu.Lock()
				if records[k] == nil {
					records[k] = &Result{Role: []string{"", "game", "voice", "web", "turn"}[k]}
					ids[k] = map[int]bool{}
				}
				records[k].add(id, now, now-start, ids[k])
				mu.Unlock()
				_, e = sock.WriteTo(buf[:n], src)
				must(e)
			}
		}()
	}
	requests := map[string]int{}
	data := make([]byte, 128*1024)
	proto := &http.Protocols{}
	proto.SetHTTP1(true)
	proto.SetUnencryptedHTTP2(true)
	h := http.Server{Protocols: proto, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests[r.URL.Path+" "+r.Proto]++
		mu.Unlock()
		size := 8192
		if r.URL.Path == "/pull" {
			size = len(data)
		}
		w.Write(data[:size])
	})}
	l, e := net.Listen("tcp", address(44005))
	must(e)
	go h.Serve(l)
	fmt.Println("ready")
	var counts map[string]int
	if json.NewDecoder(os.Stdin).Decode(&counts) != nil {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	results := map[string]any{}
	for k, r := range records {
		r.finish(ids[k], counts[r.Role])
		results[r.Role] = r.summary()
	}
	output(map[string]any{"receiver": results, "http": requests})
}
func udp(kind, hz, secs int) {
	role := []string{"", "game", "voice", "web", "turn"}[kind]
	r := Result{Role: role}
	var mu sync.Mutex
	seen := map[int]bool{}
	var wg sync.WaitGroup
	start := time.Now()
	var sock net.Conn
	var sockets []net.Conn
	rotate := hz * 8
	if kind == 2 {
		rotate = hz * secs
	}
	if kind == 3 {
		rotate = 20
	}
	if kind == 4 {
		rotate = 2
	}
	for i := 0; i < hz*secs; i++ {
		target := start.Add(time.Second * time.Duration(i) / time.Duration(hz))
		if kind == 3 {
			target = start.Add(time.Duration(i/20)*time.Second + time.Duration(i%20)*time.Millisecond*2)
		}
		time.Sleep(time.Until(target))
		if i%rotate == 0 {
			port := 44001 + i/rotate%2
			if kind == 2 {
				port = 44003
			}
			if kind == 3 {
				port = 44004
			}
			c, e := net.Dial("udp", address(port))
			must(e)
			sock = c
			sockets = append(sockets, c)
			r.Connections++
			if len(sockets) > 64 {
				sockets[0].Close()
				sockets = sockets[1:]
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				var buf [128]byte
				for {
					n, e := c.Read(buf[:])
					if e != nil {
						return
					}
					t := time.Now().UnixNano()
					check(n == 128 && int(buf[0]) == kind)
					id := int(binary.BigEndian.Uint32(buf[1:]))
					sent := int64(binary.BigEndian.Uint64(buf[5:]))
					mu.Lock()
					r.add(id, t, t-sent, seen)
					mu.Unlock()
				}
			}()
		}
		var buf [128]byte
		buf[0] = byte(kind)
		binary.BigEndian.PutUint32(buf[1:], uint32(i+1))
		binary.BigEndian.PutUint64(buf[5:], uint64(time.Now().UnixNano()))
		r.Sent++
		if _, e := sock.Write(buf[:]); e != nil {
			r.Errors++
		}
	}
	time.Sleep(time.Until(start.Add(time.Duration(secs) * time.Second)))
	time.Sleep(400 * time.Millisecond)
	for _, c := range sockets {
		c.Close()
	}
	wg.Wait()
	r.finish(seen, r.Sent)
	output(r.summary())
}
func tcp(role string, secs int) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	r := Result{Role: role}
	h2 := role == "mux"
	proto := &http.Protocols{}
	proto.SetHTTP1(!h2)
	proto.SetUnencryptedHTTP2(h2)
	tr := &http.Transport{Protocols: proto, DisableKeepAlives: !h2, MaxConnsPerHost: 8}
	tr.DialContext = func(ctx context.Context, n, a string) (net.Conn, error) {
		start := time.Now()
		c, e := new(net.Dialer).DialContext(ctx, n, a)
		mu.Lock()
		defer mu.Unlock()
		if e == nil {
			r.Connections++
			r.TimesUS = append(r.TimesUS, time.Since(start).Microseconds())
		}
		return c, e
	}
	client := http.Client{Transport: tr, Timeout: 2 * time.Second}
	freq, lanes, size := 2, 2, 8192
	if role == "mux" {
		freq = 1
		lanes = 6
	}
	if role == "pull" {
		freq = 4
		lanes = 6
		size = 128 * 1024
	}
	if role == "auth" {
		freq = 1
		lanes = 1
	}
	start := time.Now()
	for i := 0; i < secs*freq; i++ {
		time.Sleep(time.Until(start.Add(time.Second * time.Duration(i) / time.Duration(freq))))
		for j := 0; j < lanes; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, err := client.Get("http://" + address(44005) + "/" + role)
				var n int64
				if err == nil {
					n, err = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
				mu.Lock()
				defer mu.Unlock()
				r.Sent++
				if err != nil || n != int64(size) || resp.StatusCode != 200 || (resp.ProtoMajor == 2) != h2 {
					r.Errors++
				} else {
					r.Unique++
					r.Bytes += n
				}
			}()
		}
	}
	wg.Wait()
	tr.CloseIdleConnections()
	output(r.summary())
}
func main() {
	name, _ := os.Hostname()
	mac, _ := os.ReadFile("/sys/class/net/ens16/address")
	role := filepath.Base(os.Args[0])
	check(name == "fg-measure-1" && os.Getuid() == 1000)
	if role == "peer" {
		_, err := net.InterfaceByName("fgpeer")
		must(err)
		server()
		return
	}
	check(string(mac) == "52:54:00:f6:01:01\n")
	_, err := net.InterfaceByName("fgdesk")
	must(err)
	if os.Args[1] == "hold" {
		c, e := net.ListenPacket("udp4", "10.79.0.1:0")
		must(e)
		defer c.Close()
		fmt.Println("ready")
		bufio.NewReader(os.Stdin).ReadByte()
		return
	}
	hz, secs := number(os.Args[1]), number(os.Args[2])
	check(hz > 0 && hz <= 240 && secs > 0 && secs <= 300)
	switch role {
	case "game":
		udp(1, hz, secs)
	case "voice":
		udp(2, 50, secs)
	case "web":
		udp(3, 20, secs)
	case "turn":
		udp(4, 60, secs)
	case "pull", "short", "mux", "auth":
		tcp(role, secs)
	default:
		panic("role")
	}
}
