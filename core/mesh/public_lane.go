package mesh

import "context"

// Lane carries only small rendezvous control frames on a rotating topic.
type Lane interface {
	Open(context.Context, LaneTopic) (LaneSession, error)
}

type LaneTopic struct {
	Name string
	Kind int
}

type LaneSession interface {
	Send(context.Context, []byte) error
	Recv(context.Context) ([]byte, error)
	Close() error
}
