package daemon

import (
	"errors"
	udp "flowgate/internal/temporaryudp"
	"slices"
)

// TemporaryUDPClient is bound to the generation advertised by list. On
// reconnect discard the client, all previews and the notification cursor.
// All methods perform exactly one call. In particular Confirm is never retried.
type TemporaryUDPClient struct {
	socket, generation string
	wake               bool
}

var ErrTemporaryUDPUnsupported = errors.New("temporary UDP v1 is not supported by this daemon")

func NewTemporaryUDPClient(path string, list Response) (TemporaryUDPClient, error) {
	if list.Error != "" || path == "" || list.Generation == "" || list.Version != 1 || !slices.Contains(list.Capabilities, udp.Capability) {
		return TemporaryUDPClient{}, ErrTemporaryUDPUnsupported
	}
	return TemporaryUDPClient{path, list.Generation, slices.Contains(list.Capabilities, udp.WakeCapability)}, nil
}

func (c TemporaryUDPClient) call(op string, q udp.Request, token string) (Response, error) {
	if c.generation == "" || (op == "wait" && !c.wake) {
		return Response{}, ErrTemporaryUDPUnsupported
	}
	q.Version = udp.Version
	resp, err := Call(c.socket, Request{Operation: udp.Prefix + op, Version: 1, Generation: c.generation, TemporaryUDP: &q, PreviewToken: token})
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
	return c.call("wait", udp.Request{After: sequence}, "")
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
