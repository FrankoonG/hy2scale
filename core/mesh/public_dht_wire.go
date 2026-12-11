package mesh

import (
	"bytes"
	"errors"
	"sort"
	"strconv"
)

type dhtDict map[string]any

const dhtMaxPacket = 1472

func dhtEncode(out []byte, value any) []byte {
	switch value := value.(type) {
	case string:
		return dhtEncode(out, []byte(value))
	case []byte:
		out = strconv.AppendInt(out, int64(len(value)), 10)
		return append(append(out, ':'), value...)
	case int64:
		return append(strconv.AppendInt(append(out, 'i'), value, 10), 'e')
	case dhtDict:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out = append(out, 'd')
		for _, key := range keys {
			out = dhtEncode(dhtEncode(out, key), value[key])
		}
		return append(out, 'e')
	case []any:
		out = append(out, 'l')
		for _, item := range value {
			out = dhtEncode(out, item)
		}
		return append(out, 'e')
	default:
		panic("unsupported DHT wire type")
	}
}

var errDHTWire = errors.New("invalid DHT bencode")

type dhtParser struct {
	left  []byte
	items int
}

func dhtDecode(input []byte) (dhtDict, error) {
	parser := dhtParser{left: input}
	value, err := parser.value(0)
	dict, ok := value.(dhtDict)
	if err != nil || !ok || len(parser.left) != 0 {
		return nil, errDHTWire
	}
	return dict, nil
}

func dhtNumber(input []byte) (int64, error) {
	number, err := strconv.ParseInt(string(input), 10, 64)
	if err != nil || !bytes.Equal(strconv.AppendInt(nil, number, 10), input) {
		return 0, errDHTWire
	}
	return number, nil
}

func (parser *dhtParser) value(depth int) (any, error) {
	parser.items++
	if depth > 6 || parser.items > 128 || len(parser.left) == 0 {
		return nil, errDHTWire
	}
	switch parser.left[0] {
	case 'i':
		end := bytes.IndexByte(parser.left, 'e')
		if end < 2 || end > 21 {
			return nil, errDHTWire
		}
		number, err := dhtNumber(parser.left[1:end])
		parser.left = parser.left[end+1:]
		return number, err
	case 'd', 'l':
		isDict := parser.left[0] == 'd'
		parser.left = parser.left[1:]
		var dict dhtDict
		var list []any
		if isDict {
			dict = make(dhtDict)
		}
		for len(parser.left) != 0 && parser.left[0] != 'e' {
			if isDict {
				keyBytes, err := parser.value(depth + 1)
				key, ok := keyBytes.([]byte)
				if err != nil || !ok {
					return nil, errDHTWire
				}
				if _, exists := dict[string(key)]; exists {
					return nil, errDHTWire
				}
				item, err := parser.value(depth + 1)
				if err != nil {
					return nil, err
				}
				dict[string(key)] = item
			} else {
				item, err := parser.value(depth + 1)
				if err != nil {
					return nil, err
				}
				list = append(list, item)
			}
		}
		if len(parser.left) == 0 {
			return nil, errDHTWire
		}
		parser.left = parser.left[1:]
		if isDict {
			return dict, nil
		}
		return list, nil
	default:
		colon := bytes.IndexByte(parser.left, ':')
		if colon < 1 || colon > 4 {
			return nil, errDHTWire
		}
		size, err := dhtNumber(parser.left[:colon])
		if err != nil || size < 0 || size > int64(len(parser.left)-colon-1) {
			return nil, errDHTWire
		}
		start, end := colon+1, colon+1+int(size)
		result := parser.left[start:end:end]
		parser.left = parser.left[end:]
		return result, nil
	}
}

func (dict dhtDict) bytes(key string) []byte {
	value, _ := dict[key].([]byte)
	return value
}
