package datagram

import (
	"net"
	"sync"
	"time"
)

// Relay forwards datagrams between the device and the upstream. It closes
// both endpoints and waits for all byte accounting before returning.
func Relay(device, upstream net.Conn, idle time.Duration, count func(up bool, n int)) {
	var mu sync.Mutex
	last := time.Now()
	done := make(chan struct{}, 2)
	copyDatagrams := func(dst, src net.Conn, up bool) {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			src.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if err != nil {
				mu.Lock()
				active := time.Since(last) < idle
				mu.Unlock()
				if timeout, ok := err.(net.Error); ok && timeout.Timeout() && active {
					continue
				}
				return
			}
			mu.Lock()
			last = time.Now()
			mu.Unlock()
			written, err := dst.Write(buf[:n])
			count(up, written)
			if err != nil || written != n {
				return
			}
		}
	}
	go copyDatagrams(upstream, device, true)
	go copyDatagrams(device, upstream, false)
	<-done
	device.Close()
	upstream.Close()
	<-done
}
