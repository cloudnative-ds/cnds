package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// Client reads the status of the agent of a DC pod. It is the only channel from the operator to a DC:
// read-only, no credential.
type Client interface {
	Status(ctx context.Context, pod *corev1.Pod) (Status, error)
}

// HTTPClient implements Client over the pod network.
type HTTPClient struct {
	HTTP *http.Client
}

func (c *HTTPClient) Status(ctx context.Context, pod *corev1.Pod) (Status, error) {
	if pod.Status.PodIP == "" {
		return Status{}, fmt.Errorf("pod %s has no IP yet", pod.Name)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	url := "http://" + net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(StatusPort)) + StatusPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Status{}, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Status{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Status{}, fmt.Errorf("agent of %s: HTTP %d", pod.Name, resp.StatusCode)
	}
	var st Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return Status{}, fmt.Errorf("agent of %s: %w", pod.Name, err)
	}
	return st, nil
}
