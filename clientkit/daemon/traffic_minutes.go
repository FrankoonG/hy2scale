package daemon

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/FrankoonG/hy2scale/clientkit/api"
)

// TrafficFile keeps the traffic of the last days, beside the configuration.
const TrafficFile = "traffic.gz"

const (
	minutesKept  = 7 * 24 * 60
	minutesSave  = 10 // minutes between two writes of the file
	minutesMagic = "h2dt1\n"
)

// TrafficMinutes holds the traffic of every minute the daemon ran in the
// last seven days, each as the average of its seconds. A minute without the
// daemon is absent.
type TrafficMinutes struct {
	path string // empty: kept in memory only

	mu      sync.Mutex
	done    []api.TrafficSample // oldest first; T is the start of the minute
	minute  int64               // start of the minute being summed (0: none)
	sum     api.TrafficSample
	seconds uint64
	unsaved int
}

// besideConfig is the path of a file kept next to the configuration ("" without one).
func besideConfig(config, name string) string {
	if config == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(config), name)
}

// OpenTrafficMinutes reads the file at path; one that is missing or damaged
// starts an empty history.
func OpenTrafficMinutes(path string) *TrafficMinutes {
	m := &TrafficMinutes{path: path}
	if path == "" {
		return m
	}
	if b, err := os.ReadFile(path); err == nil {
		if done, err := decodeMinutes(b); err == nil {
			m.done = done
		}
	}
	return m
}

// Add counts one second of traffic. It reports whether the file is due.
func (m *TrafficMinutes) Add(s api.TrafficSample) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if minute := s.T - s.T%60; minute != m.minute {
		m.closeMinute()
		m.minute = minute
		// the clock was set back: what lies ahead of it is not the past
		for len(m.done) > 0 && m.done[len(m.done)-1].T >= minute {
			m.done = m.done[:len(m.done)-1]
		}
	}
	m.sum.ExitUp += s.ExitUp
	m.sum.ExitDown += s.ExitDown
	m.sum.DirectUp += s.DirectUp
	m.sum.DirectDown += s.DirectDown
	m.seconds++
	return m.path != "" && m.unsaved >= minutesSave
}

func (m *TrafficMinutes) closeMinute() {
	if m.seconds == 0 {
		return
	}
	m.done = append(m.done, m.average())
	m.sum, m.seconds = api.TrafficSample{}, 0
	m.unsaved++
	oldest := m.minute - (minutesKept-2)*60 // minutesKept with the one that begins now
	drop := 0
	for drop < len(m.done) && m.done[drop].T < oldest {
		drop++
	}
	m.done = append(m.done[:0], m.done[drop:]...)
}

func (m *TrafficMinutes) average() api.TrafficSample {
	n := m.seconds
	return api.TrafficSample{T: m.minute, ExitUp: m.sum.ExitUp / n, ExitDown: m.sum.ExitDown / n,
		DirectUp: m.sum.DirectUp / n, DirectDown: m.sum.DirectDown / n}
}

// All returns the minutes, oldest first, with the present one as far as it got.
func (m *TrafficMinutes) All() []api.TrafficSample {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.all()
}

func (m *TrafficMinutes) all() []api.TrafficSample {
	out := make([]api.TrafficSample, len(m.done), len(m.done)+1)
	copy(out, m.done)
	if m.seconds > 0 {
		out = append(out, m.average())
	}
	return out
}

// Save writes the file.
func (m *TrafficMinutes) Save() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.path == "" {
		return nil
	}
	// a failed write is tried again after as many minutes, not every second
	m.unsaved = 0
	b, err := encodeMinutes(m.all())
	if err != nil {
		return err
	}
	return writeFileAtomic(m.path, b)
}

func encodeMinutes(list []api.TrafficSample) ([]byte, error) {
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	b := []byte(minutesMagic)
	last := int64(0)
	for _, s := range list {
		b = binary.AppendUvarint(b, uint64(s.T/60-last))
		last = s.T / 60
		for _, v := range []uint64{s.ExitUp, s.ExitDown, s.DirectUp, s.DirectDown} {
			b = binary.AppendUvarint(b, v)
		}
	}
	if _, err := z.Write(b); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func decodeMinutes(b []byte) ([]api.TrafficSample, error) {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(z)
	head := make([]byte, len(minutesMagic))
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if string(head) != minutesMagic {
		return nil, errors.New("not a traffic file")
	}
	var out []api.TrafficSample
	minute := uint64(0)
	for len(out) <= minutesKept {
		step, err := binary.ReadUvarint(r)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if step == 0 || step > 1<<32 {
			return nil, errors.New("minutes out of order")
		}
		minute += step
		s := api.TrafficSample{T: int64(minute) * 60}
		for _, v := range []*uint64{&s.ExitUp, &s.ExitDown, &s.DirectUp, &s.DirectDown} {
			if *v, err = binary.ReadUvarint(r); err != nil {
				return nil, errors.New("traffic file cut short")
			}
		}
		out = append(out, s)
	}
	return nil, errors.New("too many minutes")
}
