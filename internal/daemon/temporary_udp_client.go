package daemon

import (
	"context"
	"errors"
	udp "flowgate/internal/temporaryudp"
	"slices"
)

// TemporaryUDPClient is bound to the generation advertised by list. On
// reconnect discard the client, all previews and the notification cursor.
// All methods perform exactly one call. In particular Confirm is never retried.
type TemporaryUDPClient struct {
	socket, generation      string
	wake, auto, interactive bool
}

var ErrTemporaryUDPUnsupported = errors.New("temporary UDP v1 is not supported by this daemon")

func NewTemporaryUDPClient(path string, list Response) (TemporaryUDPClient, error) {
	if list.Error != "" || path == "" || list.Generation == "" || list.Version != 1 || !slices.Contains(list.Capabilities, udp.Capability) {
		return TemporaryUDPClient{}, ErrTemporaryUDPUnsupported
	}
	return TemporaryUDPClient{socket: path, generation: list.Generation, wake: slices.Contains(list.Capabilities, udp.WakeCapability),
		auto: slices.Contains(list.Capabilities, udp.AutoCapability), interactive: slices.Contains(list.Capabilities, udp.InteractiveCapability)}, nil
}

func (c TemporaryUDPClient) call(op string, q udp.Request, token string) (Response, error) {
	return c.callContext(context.Background(), op, q, token)
}
func (c TemporaryUDPClient) callContext(ctx context.Context, op string, q udp.Request, token string) (Response, error) {
	if c.generation == "" || (op == "wait" && !c.wake) ||
		((op == "auto-review" || op == "stop-auto-review") && !c.auto) || (q.Interactive && !c.interactive) {
		return Response{}, ErrTemporaryUDPUnsupported
	}
	q.Version = udp.Version
	resp, err := callIPC(ctx, c.socket, Request{Operation: udp.Prefix + op, Version: 1, Generation: c.generation, TemporaryUDP: &q, PreviewToken: token})
	if err != nil {
		return resp, err
	}
	if resp.Generation != c.generation || resp.TemporaryUDP == nil || resp.TemporaryUDP.Version != udp.Version || !slices.Contains(resp.Capabilities, udp.Capability) {
		return Response{}, ErrTemporaryUDPUnsupported
	}
	return resp, nil
}

func (c TemporaryUDPClient) Status() (Response, error) { return c.call("status", udp.Request{}, "") }
func (c TemporaryUDPClient) Wait(sequence string) (Response, error) {
	return c.WaitContext(context.Background(), sequence)
}

// WaitContext cancels only this notification read. Reconnect with a new
// client after a daemon generation change. Never retry a decision on wake.
func (c TemporaryUDPClient) WaitContext(ctx context.Context, sequence string) (Response, error) {
	return c.callContext(ctx, "wait", udp.Request{After: sequence}, "")
}
func (c TemporaryUDPClient) AutoReview(q udp.Request) (Response, error) {
	return c.call("auto-review", q, "")
}
func (c TemporaryUDPClient) StopAutoReview(id string) (Response, error) {
	return c.call("stop-auto-review", udp.Request{AutoID: id}, "")
}
func (c TemporaryUDPClient) Watch(q udp.Request) (Response, error) { return c.call("watch", q, "") }
func (c TemporaryUDPClient) Review(id string) (Response, error) {
	return c.call("review", udp.Request{ReviewID: id}, "")
}
func (c TemporaryUDPClient) Preview(q udp.Request) (Response, error) { return c.call("preview", q, "") }
func (c TemporaryUDPClient) Confirm(token string, consent udp.Consent) (Response, error) {
	return c.call("confirm", udp.Request{Consent: consent}, token)
}
func (c TemporaryUDPClient) Receipt(token string) (Response, error) {
	return c.call("receipt", udp.Request{}, token)
}
func (c TemporaryUDPClient) Decline(id string) (Response, error) {
	return c.call("decline", udp.Request{ReviewID: id}, "")
}
func (c TemporaryUDPClient) Permissions() (Response, error) {
	return c.call("permissions", udp.Request{}, "")
}
func (c TemporaryUDPClient) End(id, epoch string) (Response, error) {
	return c.call("end", udp.Request{PermissionID: id, Epoch: epoch}, "")
}
func (c TemporaryUDPClient) Outcomes(after string) (Response, error) {
	return c.call("outcomes", udp.Request{After: after}, "")
}
