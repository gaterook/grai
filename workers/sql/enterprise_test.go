//go:build sqlserver || oracle

package main

import (
	"encoding/json"
	"github.com/gaterook/grai/internal/gpp"
	"net"
	"testing"
)

func enterpriseClient(t *testing.T, c gpp.ConnectionConfig, grant gpp.EgressGrant, secret string) client {
	left, right := net.Pipe()
	w := &worker{}
	w.peer = gpp.NewPeer(left, left, w, gpp.PeerOptions{HostIDs: true})
	w.peer.Start()
	peer := gpp.NewPeer(right, right, testSecrets(secret), gpp.PeerOptions{}).Start()
	t.Cleanup(func() { right.Close(); left.Close(); peer.Close(); w.peer.Close() })
	if _, err := peer.Call(t.Context(), gpp.MethodHostHello, gpp.HelloParams{Protocol: 1, Core: gpp.HelloCore{ConnectorAPI: gpp.ConnectorAPIVersion}}); err != nil {
		t.Fatal(err)
	}
	raw, err := peer.Call(t.Context(), gpp.MethodPluginLoad, gpp.LoadParams{Generation: generation, DataDir: t.TempDir()})
	var result gpp.LoadedResult
	if err != nil || json.Unmarshal(raw, &result) != nil || result.Type != c.Type || len(result.Tools) != 10 {
		t.Fatalf("load: %s %v", raw, err)
	}
	return client{peer: peer, conn: c, token: "test-token", grant: grant}
}
