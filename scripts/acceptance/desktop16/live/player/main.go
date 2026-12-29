// Fixed private game endpoints. The controller never sends packets for the player.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

type Request struct {
	Source, Destination, Address, First, Count, Rate int
	Replace, Rotate                                  bool
}

type Arrival struct {
	ID, Source, Destination, Address int
	Sent, Received                   int64
}

func require(ok bool) {
	if !ok {
		panic("invalid guest fixture")
	}
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
func endpoint(a, p int) *net.UDPAddr {
	require((a == 2 || a == 3) && p >= 45000 && p <= 49000)
	return &net.UDPAddr{IP: net.IPv4(10, 79, 0, byte(a)), Port: p}
}
func far(port int) {
	_, err := net.InterfaceByName("fgpeer")
	must(err)
	var mu sync.Mutex
	var got []Arrival
	for a := 2; a <= 3; a++ {
		for p := port; p <= port+1; p++ {
			c, e := net.ListenUDP("udp4", endpoint(a, p))
			must(e)
			go func() {
				var data [256]byte
				for {
					n, src, e := c.ReadFromUDP(data[:])
					t := time.Now().UnixNano()
					must(e)
					var v Arrival
					must(json.Unmarshal(data[:n], &v))
					require(v.Source == src.Port && v.Destination == p && v.Address == a && src.IP.Equal(net.IPv4(10, 79, 0, 1)))
					v.Received = t
					mu.Lock()
					got = append(got, v)
					mu.Unlock()
				}
			}()
		}
	}
	fmt.Println("ready")
	s := bufio.NewScanner(os.Stdin)
	for s.Scan() {
		mu.Lock()
		must(json.NewEncoder(os.Stdout).Encode(got))
		got = nil
		mu.Unlock()
	}
}
func client() {
	b, e := os.ReadFile("/sys/class/net/ens16/address")
	must(e)
	require(string(b) == "52:54:00:f6:01:01\n")
	_, e = net.InterfaceByName("fgdesk")
	must(e)
	sockets := map[int]*net.UDPConn{}
	fmt.Println("ready")
	s := bufio.NewScanner(os.Stdin)
	for s.Scan() {
		var r Request
		must(json.Unmarshal(s.Bytes(), &r))
		require(r.Count >= 1 && r.Count <= 1000 && r.Rate >= 0 && r.Rate <= 240)
		start := time.Now()
		for i := 0; i < r.Count; i++ {
			if r.Rate > 0 {
				time.Sleep(time.Until(start.Add(time.Second * time.Duration(i) / time.Duration(r.Rate))))
			}
			src, d, a := r.Source, r.Destination, r.Address
			if r.Replace {
				src += i
			}
			if r.Rotate {
				a = 2 + i%2
				d += (i / 2) % 2
			}
			require(src >= 16000 && src <= 41999)
			c := sockets[src]
			if c == nil {
				c, e = net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(10, 79, 0, 1), Port: src}, endpoint(a, d))
				must(e)
				sockets[src] = c
			}
			require(c.RemoteAddr().String() == endpoint(a, d).String())
			v := Arrival{ID: r.First + i, Source: src, Destination: d, Address: a, Sent: time.Now().UnixNano()}
			payload, e := json.Marshal(v)
			must(e)
			n, e := c.Write(payload)
			must(e)
			require(n == len(payload))
			if r.Replace && i >= 32 {
				must(sockets[src-32].Close())
				delete(sockets, src-32)
			}
		}
		must(json.NewEncoder(os.Stdout).Encode(map[string]any{"sent": r.Count, "first": r.First, "elapsed": time.Since(start).Seconds()}))
	}
}
func main() {
	h, e := os.Hostname()
	must(e)
	require(h == "fg-measure-1" && os.Getuid() == 1000)
	if len(os.Args) == 3 && os.Args[1] == "peer" {
		p, e := strconv.Atoi(os.Args[2])
		must(e)
		far(p)
		return
	}
	client()
}
