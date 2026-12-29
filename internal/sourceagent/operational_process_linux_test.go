package sourceagent

import (
	"math"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// CPU covers the whole test process and the children it waited for during
// the interval. Neither metric isolates the work of an individual role.
// Linux ru_maxrss is a lifetime high-water mark in KiB. For children it is
// the largest single peak, including earlier waits, not a sum or cgroup use.
type operationalUsage struct {
	ElapsedNS, SelfCPUUS, ChildrenCPUUS, ProcessMaxRSSKiB, ChildMaxRSSKiB int64
}

type operationalProcess struct {
	started        time.Time
	self, children unix.Rusage
}

func readOperationalProcess(t *testing.T) (self, children unix.Rusage) {
	t.Helper()
	must(t, unix.Getrusage(unix.RUSAGE_SELF, &self))
	must(t, unix.Getrusage(unix.RUSAGE_CHILDREN, &children))
	return self, children
}

func startOperationalProcess(t *testing.T) operationalProcess {
	t.Helper()
	p := operationalProcess{started: time.Now()}
	p.self, p.children = readOperationalProcess(t)
	return p
}

func (p operationalProcess) finish(t *testing.T) operationalUsage {
	t.Helper()
	self, children := readOperationalProcess(t)
	usage, ok := p.delta(time.Since(p.started), self, children)
	if !ok {
		t.Fatal("invalid operational interval or regressed Linux resource counters")
	}
	return usage
}

func operationalCPUUS(before, after unix.Rusage) (int64, bool) {
	micros := func(v unix.Timeval) int64 {
		sec, us := int64(v.Sec), int64(v.Usec)
		if sec < 0 || us < 0 || us >= 1_000_000 || sec > (math.MaxInt64-us)/1_000_000 {
			return -1
		}
		return sec*1_000_000 + us
	}
	u0, u1 := micros(before.Utime), micros(after.Utime)
	s0, s1 := micros(before.Stime), micros(after.Stime)
	if u0 < 0 || s0 < 0 || u1 < u0 || s1 < s0 {
		return 0, false
	}
	user, system := u1-u0, s1-s0
	if system > math.MaxInt64-user {
		return 0, false
	}
	return user + system, true
}

func (p operationalProcess) delta(elapsed time.Duration, self, children unix.Rusage) (operationalUsage, bool) {
	selfUS, okSelf := operationalCPUUS(p.self, self)
	childrenUS, okChildren := operationalCPUUS(p.children, children)
	if elapsed <= 0 || !okSelf || !okChildren || p.self.Maxrss < 0 || p.children.Maxrss < 0 ||
		self.Maxrss < p.self.Maxrss || children.Maxrss < p.children.Maxrss {
		return operationalUsage{}, false
	}
	return operationalUsage{
		ElapsedNS: elapsed.Nanoseconds(), SelfCPUUS: selfUS, ChildrenCPUUS: childrenUS,
		ProcessMaxRSSKiB: int64(self.Maxrss), ChildMaxRSSKiB: int64(children.Maxrss),
	}, true
}

func TestOperationalProcessUsageRejectsRegressionsAndKeepsLifetimePeaks(t *testing.T) {
	p := operationalProcess{
		self:     unix.Rusage{Utime: unix.Timeval{Sec: 9, Usec: 999998}, Stime: unix.Timeval{Sec: 5}, Maxrss: 8192},
		children: unix.Rusage{Utime: unix.Timeval{Sec: 3}, Stime: unix.Timeval{Sec: 2, Usec: 999999}, Maxrss: 4096},
	}
	self, children := p.self, p.children
	self.Utime = unix.Timeval{Sec: 10, Usec: 3}
	self.Stime.Usec = 7
	self.Maxrss = 9000
	children.Utime.Usec = 20
	children.Stime = unix.Timeval{Sec: 3, Usec: 1}
	const elapsed = time.Second + time.Nanosecond
	want := operationalUsage{ElapsedNS: 1_000_000_001, SelfCPUUS: 12, ChildrenCPUUS: 22,
		ProcessMaxRSSKiB: 9000, ChildMaxRSSKiB: 4096}
	if got, ok := p.delta(elapsed, self, children); !ok || got != want {
		t.Fatal("incorrect CPU deltas or lifetime RSS peaks", got)
	}
	if got, ok := p.delta(elapsed, p.self, p.children); !ok || got.SelfCPUUS != 0 || got.ChildrenCPUUS != 0 ||
		got.ProcessMaxRSSKiB != 8192 || got.ChildMaxRSSKiB != 4096 {
		t.Fatal("unchanged counters lost lifetime peaks or charged earlier CPU", got)
	}
	if _, ok := p.delta(0, self, children); ok {
		t.Fatal("accepted a nonpositive interval")
	}
	// A larger combined CPU total cannot hide a regressing component.
	badSelf := self
	badSelf.Stime = unix.Timeval{Sec: 4, Usec: 999999}
	if _, ok := p.delta(elapsed, badSelf, children); ok {
		t.Fatal("accepted decreasing system CPU")
	}
	badChild := children
	badChild.Utime = unix.Timeval{Sec: 2, Usec: 999999}
	if _, ok := p.delta(elapsed, self, badChild); ok {
		t.Fatal("accepted decreasing child user CPU")
	}
	badChild = children
	badChild.Maxrss--
	if _, ok := p.delta(elapsed, self, badChild); ok {
		t.Fatal("accepted decreasing child RSS peak")
	}
	badSelf = self
	badSelf.Utime.Usec = 1_000_000
	if _, ok := p.delta(elapsed, badSelf, children); ok {
		t.Fatal("accepted a malformed timeval")
	}
}
