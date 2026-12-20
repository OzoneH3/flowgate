package identity

import (
	"sync"
	"testing"
)

// Concurrent readers borrowing and returning buffers must
// never have write access to one another's storage.
func TestTCPPortScratchReaders(t *testing.T) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for id := byte(1); id <= 12; id++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 64 {
				buf := diagScratch()
				buf[0], buf[len(buf)-1] = id, id
				if buf[0] != id || buf[len(buf)-1] != id {
					t.Error("shared scratch storage")
				}
				returnDiagScratch(buf)
			}
		}()
	}
	close(start)
	wg.Wait()
	if len(diagBuffers) > 4 {
		t.Fatal("unbounded buffer retention")
	}
}

func BenchmarkTCPObservation(b *testing.B) {
	b.ReportAllocs()
	for range b.N {
		if _, err := tcpPortSockets(49999); err != nil {
			b.Fatal(err)
		}
	}
}
