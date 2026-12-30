package ops

// fillTLSMode names the TLS mode of a draft that says nothing about it. The schemas offer
// "auto", and GRAI's form fills it in. A connector takes a missing mode for a connection
// from before that default: MySQL then insists on a certificate that a development server
// rarely has, and Redis and MongoDB do not try TLS at all. An AI app cannot know that. The
// person sees the mode in the request for the connection.
//
// It is the same for prod. The connectors decide what "auto" means there: MySQL
// and Redis on another computer still insist on TLS with a certificate they can verify.
func (e *Engine) fillTLSMode(connType string, cfg map[string]any) {
	conn, _ := cfg["connection"].(map[string]any)
	if conn["host"] == nil {
		return
	}
	resp, err := e.GetConnectorSchema(connType)
	if err != nil || len(resp.Schema) == 0 {
		return
	}
	// The members that the schema declares under one name, through its references and branches.
	declared := func(nodes []map[string]any, name string) (found []map[string]any) {
		expanded, _ := expandSchemaNodes(resp.Schema, nodes)
		for _, n := range expanded {
			props, _ := n["properties"].(map[string]any)
			if m, ok := props[name].(map[string]any); ok {
				found = append(found, m)
			}
		}
		return found
	}
	section := declared([]map[string]any{resp.Schema}, "connection")
	for _, name := range []string{"sslMode", "tls"} {
		if _, given := conn[name]; given {
			continue
		}
		for _, m := range declared(section, name) {
			if m["default"] == "auto" {
				conn[name] = "auto"
			}
		}
	}
}
