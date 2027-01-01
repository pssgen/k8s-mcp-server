package kube

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
)

const (
	pageSize = 1000
	// MaxScan bounds how many objects one list call reads.
	MaxScan = 5000
	// MaxLogBytes bounds returned log text; the newest bytes are kept.
	MaxLogBytes = 64 << 10
	// maxLogRead bounds how much log data is pulled from the cluster.
	maxLogRead = 32 << 20
)

// ListAll pages through a list call, stopping at MaxScan. incomplete reports
// that more objects exist than were read.
func ListAll[T any](opts metav1.ListOptions, list func(metav1.ListOptions) (items []T, next string, err error)) (all []T, incomplete bool, err error) {
	opts.Limit = pageSize
	for {
		items, next, err := list(opts)
		if err != nil {
			return nil, false, err
		}
		all = append(all, items...)
		if next == "" {
			return all, false, nil
		}
		if len(all) >= MaxScan {
			return all, true, nil
		}
		opts.Continue = next
	}
}

// ListPods reads up to MaxScan pods.
func (c *Client) ListPods(ctx context.Context, ns string, opts metav1.ListOptions) (pods []corev1.Pod, incomplete bool, err error) {
	return ListAll(opts, func(o metav1.ListOptions) ([]corev1.Pod, string, error) {
		l, err := c.API.CoreV1().Pods(ns).List(ctx, o)
		if err != nil {
			return nil, "", err
		}
		return l.Items, l.Continue, nil
	})
}

// EventFilter selects events. Empty fields match everything.
type EventFilter struct {
	Namespace, Kind, Name, UID, Type string
}

func (f EventFilter) matches(e *corev1.Event) bool {
	o := e.InvolvedObject
	return (f.Kind == "" || strings.EqualFold(o.Kind, f.Kind)) && (f.Name == "" || o.Name == f.Name) &&
		(f.UID == "" || string(o.UID) == f.UID) && (f.Type == "" || e.Type == f.Type)
}

// ListEvents returns matching events, newest first.
func (c *Client) ListEvents(ctx context.Context, f EventFilter) (events []corev1.Event, incomplete bool, err error) {
	sel := fields.Set{}
	// Kind is matched locally only, so that callers may use any letter case.
	for k, v := range map[string]string{"involvedObject.name": f.Name, "involvedObject.uid": f.UID, "type": f.Type} {
		if v != "" {
			sel[k] = v
		}
	}
	opts := metav1.ListOptions{FieldSelector: sel.String(), Limit: pageSize}
	scanned := 0
	for {
		page, err := c.API.CoreV1().Events(f.Namespace).List(ctx, opts)
		if err != nil {
			return nil, false, err
		}
		scanned += len(page.Items)
		for i := range page.Items {
			if f.matches(&page.Items[i]) {
				events = append(events, page.Items[i])
			}
		}
		if page.Continue == "" {
			break
		}
		if scanned >= MaxScan {
			incomplete = true
			break
		}
		opts.Continue = page.Continue
	}
	slices.SortStableFunc(events, func(a, b corev1.Event) int {
		return cmp.Or(EventTime(&b).Compare(EventTime(&a)), cmp.Compare(a.Name, b.Name))
	})
	return events, incomplete, nil
}

// EventTime returns when an event was last seen, across both event APIs.
func EventTime(e *corev1.Event) time.Time {
	t := e.LastTimestamp.Time
	if e.Series != nil && e.Series.LastObservedTime.After(t) {
		t = e.Series.LastObservedTime.Time
	}
	if t.IsZero() {
		t = e.EventTime.Time
	}
	if t.IsZero() {
		t = e.CreationTimestamp.Time
	}
	return t
}

// EventCount returns how often an event occurred, across both event APIs.
func EventCount(e *corev1.Event) int32 {
	n := max(e.Count, 1)
	if e.Series != nil {
		n = max(n, e.Series.Count)
	}
	return n
}

// Logs is a bounded, redacted piece of container output.
type Logs struct {
	Text      string
	Truncated bool
}

// PodLogs reads the last lines of a container's log, redacted.
func (c *Client) PodLogs(ctx context.Context, ns, pod string, opts corev1.PodLogOptions) (Logs, error) {
	stream, err := c.API.CoreV1().Pods(ns).GetLogs(pod, &opts).Stream(ctx)
	if err != nil {
		return Logs{}, err
	}
	defer stream.Close()
	text, truncated, err := readTail(stream, MaxLogBytes, maxLogRead)
	if err != nil {
		return Logs{}, fmt.Errorf("read logs: %w", err)
	}
	return Logs{Text: text, Truncated: truncated}, nil
}

// readTail reads at most limit bytes and returns the redacted final keep
// bytes, starting on a line boundary where possible. Redaction runs before
// the cut so that a multi-line secret is not split from its header.
func readTail(r io.Reader, keep, limit int) (string, bool, error) {
	buf := make([]byte, 0, 32<<10)
	chunk := make([]byte, 32<<10)
	// The window is larger than keep so that redaction sees context.
	window := keep * 4
	total, truncated := 0, false
	for {
		n, err := r.Read(chunk)
		total += n
		buf = append(buf, chunk[:n]...)
		if len(buf) > 2*window {
			buf = append(buf[:0], buf[len(buf)-window:]...)
			truncated = true
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", false, err
		}
		if total >= limit {
			truncated = true
			break
		}
	}
	s := Redact(strings.ToValidUTF8(string(buf), "\uFFFD"))
	if len(s) > keep {
		s = strings.ToValidUTF8(s[len(s)-keep:], "")
		truncated = true
	}
	if truncated {
		if i := strings.IndexByte(s, '\n'); i >= 0 && i < len(s)-1 {
			s = s[i+1:]
		}
	}
	return s, truncated, nil
}
