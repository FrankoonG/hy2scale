package exit

import (
	"context"
	"time"

	"github.com/FrankoonG/hy2scale/core/msess"
	"github.com/FrankoonG/hy2scale/core/policy"
)

type qualityKey struct{}

// WithQuality carries a quality route's own settings to its session dials.
func WithQuality(ctx context.Context, q *policy.Quality) context.Context {
	if q.Empty() {
		return ctx
	}
	return context.WithValue(ctx, qualityKey{}, q)
}

func qualityOf(ctx context.Context) *policy.Quality {
	q, _ := ctx.Value(qualityKey{}).(*policy.Quality)
	return q
}

// TuningOf maps a route's quality settings to the session's (nil or an
// unset field = the automatic default).
func TuningOf(q *policy.Quality) msess.Tuning {
	var t msess.Tuning
	if q == nil {
		return t
	}
	sec := func(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }
	t.BadRatio = q.BadRatio
	if q.BadExtraMS != nil {
		t.BadExtra = time.Duration(*q.BadExtraMS) * time.Millisecond
		if *q.BadExtraMS == 0 {
			t.BadExtra = -1
		}
	}
	t.BadSpikes = q.LossLive / 100
	t.SettleSpikes = q.LossNew / 100
	t.StuckMin = time.Duration(q.StuckMS) * time.Millisecond
	t.BaselineWindow = time.Duration(q.BaselineMin) * time.Minute
	t.UpWindow, t.StuckWindow, t.MaxUpWindow = sec(q.UpS), sec(q.StuckUpS), sec(q.MaxUpS)
	if q.Standby != nil {
		t.Standby = *q.Standby
		if *q.Standby == 0 {
			t.Standby = -1
		}
	}
	return t
}
