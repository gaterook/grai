package teams

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/webrtc/v4"
)

const (
	peerChunk   = 16 << 10
	maxEnvelope = 6 << 20
)

var (
	errLegacySharing = errors.New("This version of sharing does not support peer connections.")
	errPeerSetup     = errors.New("Could not connect to the host. Nothing ran.")
	errPeerLost      = errors.New("The connection to the host was lost. Check host activity before retrying.")
)

// The service can issue short-lived credentials, but cannot direct a daemon
// to make arbitrary STUN or TURN requests on the local network.
func (a *Account) peerConfig(ctx context.Context, share string) (webrtc.Configuration, error) {
	var cfg ICEConfig
	var out webrtc.Configuration
	if err := a.request(ctx, "ice", map[string]string{"share": share}, &cfg); err != nil {
		return out, err
	}
	if len(cfg.Servers) > 8 {
		return out, ErrNetwork
	}
	for _, server := range cfg.Servers {
		if len(server.URLs) > 4 {
			return out, ErrNetwork
		}
		for _, u := range server.URLs {
			switch u {
			case "stun:turn.gaterook.com:3478", "turn:turn.gaterook.com:3478?transport=udp", "turn:turn.gaterook.com:3478?transport=tcp":
			default:
				return out, ErrNetwork
			}
		}
		out.ICEServers = append(out.ICEServers, webrtc.ICEServer{URLs: server.URLs, Username: server.Username, Credential: server.Credential})
	}
	return out, nil
}

// One ordered, negotiated data channel per call. Both descriptions, including
// DTLS fingerprints and ICE candidates, are sealed to the pinned device key.
type peerLink struct {
	pc     *webrtc.PeerConnection
	open   chan io.ReadWriteCloser
	ctx    context.Context
	cancel context.CancelFunc
	setup  *time.Timer
}

func (a *Account) connectPeer(ctx context.Context, cfg webrtc.Configuration) (*peerLink, error) {
	u, err := url.Parse(a.Server)
	local := err == nil && net.ParseIP(u.Hostname()).IsLoopback()
	var settings webrtc.SettingEngine
	settings.DetachDataChannels()
	settings.EnableDataChannelBlockWrite(true)
	settings.SetSCTPMaxMessageSize(peerChunk)
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	if local {
		// Keep local stands off the LAN, including in environments with
		// many virtual adapters, and usable without an internet connection.
		settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
		settings.SetIncludeLoopbackCandidate(true)
		settings.SetIPFilter(net.IP.IsLoopback)
		settings.SetRemoteIPFilter(net.IP.IsLoopback)
	} else {
		settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeUDP6})
		settings.SetRemoteIPFilter(net.IP.IsGlobalUnicast)
	}
	settings.LoggerFactory = &logging.DefaultLoggerFactory{Writer: io.Discard}
	api := webrtc.NewAPI(webrtc.WithSettingEngine(settings), webrtc.WithMediaEngine(&webrtc.MediaEngine{}))
	pc, err := api.NewPeerConnection(cfg)
	if err != nil {
		return nil, errPeerSetup
	}
	negotiated, id := true, uint16(0)
	dc, err := pc.CreateDataChannel("grai", &webrtc.DataChannelInit{Negotiated: &negotiated, ID: &id})
	if err != nil {
		_ = pc.Close()
		return nil, errPeerSetup
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &peerLink{pc: pc, ctx: ctx, cancel: cancel, setup: time.AfterFunc(20*time.Second, cancel), open: make(chan io.ReadWriteCloser, 1)}
	context.AfterFunc(ctx, func() { p.setup.Stop(); _ = pc.Close() })
	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		switch state {
		case webrtc.PeerConnectionStateDisconnected, webrtc.PeerConnectionStateClosed, webrtc.PeerConnectionStateFailed:
			cancel()
		}
	})
	pc.OnDataChannel(func(*webrtc.DataChannel) { cancel() })
	dc.OnOpen(func() {
		raw, err := dc.Detach()
		if err != nil {
			cancel()
			return
		}
		p.open <- raw
	})
	return p, nil
}

func (p *peerLink) remote(m Message, kind webrtc.SDPType) error {
	var sdp string
	if len(m.Payload) > 48<<10 || json.Unmarshal(m.Payload, &sdp) != nil {
		return errPeerSetup
	}
	// No media, TCP candidates, multicast DNS or unbounded candidate lists.
	media, candidates := 0, 0
	for _, line := range strings.Split(sdp, "\n") {
		if strings.HasPrefix(line, "m=") {
			media++
			if !strings.HasPrefix(line, "m=application ") {
				return errPeerSetup
			}
		}
		if strings.HasPrefix(line, "a=candidate:") {
			fields := strings.Fields(line)
			candidates++
			if candidates > 64 || len(fields) < 8 || !strings.EqualFold(fields[2], "udp") || net.ParseIP(fields[4]) == nil {
				return errPeerSetup
			}
		}
	}
	if media != 1 || p.pc.SetRemoteDescription(webrtc.SessionDescription{Type: kind, SDP: sdp}) != nil {
		return errPeerSetup
	}
	return nil
}

func (p *peerLink) signal(a *Account, device, id, share string, answering bool) (Envelope, error) {
	var desc webrtc.SessionDescription
	var err error
	if answering {
		desc, err = p.pc.CreateAnswer(nil)
	} else {
		desc, err = p.pc.CreateOffer(nil)
	}
	ready := webrtc.GatheringCompletePromise(p.pc)
	if err != nil || p.pc.SetLocalDescription(desc) != nil {
		return Envelope{}, errPeerSetup
	}
	// Send one complete description. A slow or unreachable relay must not
	// prevent the use of already collected direct candidates.
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
	case <-p.ctx.Done():
		return Envelope{}, errPeerSetup
	}
	local := p.pc.LocalDescription()
	if local == nil {
		return Envelope{}, errPeerSetup
	}
	raw, _ := json.Marshal(local.SDP)
	msg, err := a.seal(device, Message{Direction: desc.Type.String(), ID: id, Share: share, Payload: raw})
	msg.Signal = true
	return msg, err
}

func (p *peerLink) channel() (io.ReadWriteCloser, error) {
	select {
	case ch := <-p.open:
		p.setup.Stop()
		return ch, nil
	case <-p.ctx.Done():
		return nil, errPeerSetup
	}
}

// Measure the selected pair at request transfer. A configured TURN server
// does not imply a relay was used. Never retain candidate addresses.
func (p *peerLink) route() string {
	pair, err := p.pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	if err != nil || pair == nil || pair.Local == nil || pair.Remote == nil {
		return ""
	}
	if pair.Local.Typ == webrtc.ICECandidateTypeRelay || pair.Remote.Typ == webrtc.ICECandidateTypeRelay {
		return "turn"
	}
	if pair.Local.Typ == webrtc.ICECandidateTypeUnknown || pair.Remote.Typ == webrtc.ICECandidateTypeUnknown {
		return ""
	}
	return "direct"
}

// SCTP preserves message boundaries. A length followed by bounded binary
// chunks allows large tool results without a large SCTP receive queue.
func writeEnvelope(w io.Writer, data []byte) error {
	if len(data) < 40 || len(data) > maxEnvelope {
		return ErrUnavailable
	}
	if n, err := w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(data)))); err != nil || n != 4 {
		return errPeerLost
	}
	for len(data) > 0 {
		limit := min(len(data), peerChunk)
		if n, err := w.Write(data[:limit]); err != nil || n != limit {
			return errPeerLost
		}
		data = data[limit:]
	}
	return nil
}

func readEnvelope(r io.Reader) ([]byte, error) {
	var prefix [4]byte
	if n, err := r.Read(prefix[:]); err != nil || n != 4 {
		return nil, errPeerLost
	}
	size := binary.BigEndian.Uint32(prefix[:])
	if size < 40 || size > maxEnvelope {
		return nil, ErrUnavailable
	}
	data := make([]byte, size)
	for off := 0; off < len(data); {
		limit := min(len(data)-off, peerChunk)
		n, err := r.Read(data[off : off+limit])
		if err != nil || n != limit {
			return nil, errPeerLost
		}
		off += n
	}
	return data, nil
}

func (a *Account) peerCall(ctx context.Context, host string, call Envelope) (Envelope, error) {
	cfg, err := a.peerConfig(ctx, call.Share)
	if err != nil {
		return Envelope{}, err
	}
	p, err := a.connectPeer(ctx, cfg)
	if err != nil {
		return Envelope{}, err
	}
	defer p.cancel()
	offer, err := p.signal(a, host, call.ID, call.Share, false)
	if err != nil {
		return Envelope{}, err
	}
	result := Envelope{ID: call.ID, Share: call.Share}
	err = a.request(p.ctx, "call", offer, func(r io.Reader) error {
		var reply Envelope
		if json.NewDecoder(r).Decode(&reply) != nil || !reply.Signal || reply.ID != call.ID || reply.Share != call.Share {
			return errPeerSetup
		}
		answer, err := a.Open(host, "answer", reply)
		if err != nil || p.remote(answer, webrtc.SDPTypeAnswer) != nil {
			return errPeerSetup
		}
		// EOF means the directory ended the call (including revocation).
		go func() { _, _ = io.Copy(io.Discard, r); p.cancel() }()
		ch, err := p.channel()
		if err != nil {
			return err
		}
		defer ch.Close()
		if err = writeEnvelope(ch, call.Data); err != nil {
			return err
		}
		a.routes.Store(call.Share, p.route())
		result.Data, err = readEnvelope(ch)
		return err
	})
	return result, err
}

// ServePeer runs only after the caller's offer has passed pin and replay
// checks. The tool request is a separate sealed message on that same channel.
func (a *Account) ServePeer(ctx context.Context, device string, offer Message, run func(context.Context, Message) json.RawMessage) {
	cfg, err := a.peerConfig(ctx, offer.Share)
	if err != nil {
		return
	}
	p, err := a.connectPeer(ctx, cfg)
	if err != nil {
		return
	}
	defer p.cancel()
	if p.remote(offer, webrtc.SDPTypeOffer) != nil {
		return
	}
	answer, err := p.signal(a, device, offer.ID, offer.Share, true)
	if err != nil || a.request(p.ctx, "reply", answer, nil) != nil {
		return
	}
	ch, err := p.channel()
	if err != nil {
		return
	}
	defer ch.Close()
	data, err := readEnvelope(ch)
	if err != nil {
		return
	}
	m, err := a.Open(device, "call", Envelope{ID: offer.ID, Share: offer.Share, Data: data})
	if err != nil {
		return
	}
	a.routes.Store(m.Share, p.route())
	// There is exactly one call. A close or extra traffic invalidates a
	// pending approval. Keep the channel alive until the caller has read
	// the entire response and closed its end.
	go func() { var b [1]byte; _, _ = ch.Read(b[:]); p.cancel() }()
	m.Direction, m.Payload = "result", run(p.ctx, m)
	if _, err = a.CheckCall(p.ctx, m.ID, m.Share); err != nil {
		return
	}
	result, err := a.seal(device, m)
	if err == nil && writeEnvelope(ch, result.Data) == nil {
		<-p.ctx.Done()
	}
}
