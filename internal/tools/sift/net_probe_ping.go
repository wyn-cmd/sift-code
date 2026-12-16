package sift

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type pingOutcome int

const (
	pingConnected pingOutcome = iota
	pingRefused
	pingTimeout
	pingFailed
)

// classifyDial reads the error's type, never its text.
func classifyDial(err error) pingOutcome {
	var ne net.Error
	switch {
	case err == nil:
		return pingConnected
	case errors.Is(err, syscall.ECONNREFUSED):
		return pingRefused
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return pingTimeout
	}
	return pingFailed
}

// tcpPing times TCP connects to one approved address. It sends no data.
func (t *netProbeTool) tcpPing(ctx context.Context, host string, ip net.IP, port, count int, pace *pacer) (string, error) {
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	var counts [4]int
	var rtts []time.Duration
	var lines []string
	for i := 1; i <= count; i++ {
		if err := pace.wait(ctx); err != nil {
			return "", err
		}
		start := time.Now()
		conn, err := t.dial(ctx, "tcp", addr)
		took := time.Since(start)
		out := classifyDial(err)
		counts[out]++
		switch out {
		case pingConnected:
			conn.Close()
			rtts = append(rtts, took)
			lines = append(lines, fmt.Sprintf("  %d. connected in %.1f ms", i, ms(took)))
		case pingRefused:
			lines = append(lines, fmt.Sprintf("  %d. refused after %.1f ms (the host is up, nothing listens)", i, ms(took)))
		case pingTimeout:
			lines = append(lines, fmt.Sprintf("  %d. timed out after %.1f ms", i, ms(took)))
		default:
			lines = append(lines, fmt.Sprintf("  %d. failed: %s", i, oneLine(err.Error(), 120)))
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "tcp_ping %s:%d (%s): %d sent, %d connected, %d refused, %d timed out, %d failed\n", host, port, ip, count,
		counts[pingConnected], counts[pingRefused], counts[pingTimeout], counts[pingFailed])
	if len(rtts) > 0 {
		lo, hi, sum := rtts[0], rtts[0], time.Duration(0)
		for _, r := range rtts {
			lo, hi, sum = min(lo, r), max(hi, r), sum+r
		}
		fmt.Fprintf(&b, "connect time min/avg/max = %.1f/%.1f/%.1f ms\n", ms(lo), ms(sum/time.Duration(len(rtts))), ms(hi))
	}
	b.WriteString(strings.Join(lines, "\n") + "\n")
	b.WriteString("\nThis is TCP connect timing, not ICMP: a filtered port reads as a timeout. Use check=icmp, traceroute or mtr (with sift-code netprobe network on) for ICMP-based probes.\n")
	return b.String(), nil
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
