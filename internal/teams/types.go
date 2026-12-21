// Package teams implements GRAI's opt-in group connection sharing.
package teams

import (
	"encoding/json"
	"time"
)

type Member struct {
	Email   string `json:"email"`
	Role    string `json:"role"`
	Pending bool   `json:"pending,omitempty"`
	Device  string `json:"device,omitempty"`
}

type Company struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Role    string   `json:"role"`
	Members []Member `json:"members,omitempty"`
}

// Tool contains only the public definition and ceiling. No connector
// settings, local row identifiers, credentials or samples travel with it.
type Tool struct {
	Connection      string          `json:"connection"`
	Type            string          `json:"type"`
	Tool            string          `json:"tool"`
	Mode            string          `json:"mode"`
	ReadOnlyAllowed bool            `json:"readOnlyAllowed"`
	Ceiling         string          `json:"ceiling,omitempty"`
	Description     string          `json:"description,omitempty"`
	InputSchema     json.RawMessage `json:"inputSchema,omitempty"`
	Mutating        bool            `json:"mutating"`
}

type Endpoint struct {
	Slug  string `json:"slug"`
	Env   string `json:"env"`
	Tools []Tool `json:"tools"`
}

type Share struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Company   string    `json:"company"`
	Host      string    `json:"host"`
	Device    string    `json:"device"`
	Recipient string    `json:"recipient"`
	Peer      string    `json:"peer"`
	Endpoint  string    `json:"endpoint"`
	Env       string    `json:"env"`
	Tools     []Tool    `json:"tools"`
	State     string    `json:"state"`
	ExpiresAt time.Time `json:"expiresAt"`
	Online    bool      `json:"online"`
	Review    string    `json:"review,omitempty"` // Local fingerprint of the offer shown to its recipient.
	Route     string    `json:"route,omitempty"`  // Locally observed route of the last call, never a directory claim.
}

type Status struct {
	Server      string    `json:"server,omitempty"`
	Email       string    `json:"email,omitempty"`
	Device      string    `json:"device,omitempty"`
	Companies   []Company `json:"companies"`
	Invitations []Company `json:"invitations"`
	Shares      []Share   `json:"shares"`
}

type Action struct {
	Peer      string    `json:"peer,omitempty"`
	Device    string    `json:"device,omitempty"`
	Kind      string    `json:"kind"`
	Company   string    `json:"company,omitempty"`
	Name      string    `json:"name,omitempty"`
	Email     string    `json:"email,omitempty"`
	Role      string    `json:"role,omitempty"`
	Share     string    `json:"share,omitempty"`
	Title     string    `json:"title,omitempty"`
	Recipient string    `json:"recipient,omitempty"`
	Endpoint  string    `json:"endpoint,omitempty"`
	Tools     []Tool    `json:"tools,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
	// Local review options are consumed by the daemon before contacting the hub.
	Review        string `json:"review,omitempty"`
	LocalApproval bool   `json:"localApproval,omitempty"`
}

type ReceivedTool struct {
	Env         string          `json:"env"`
	Title       string          `json:"title"`
	Host        string          `json:"host"`
	Endpoint    string          `json:"endpoint"`
	Connection  string          `json:"connection"`
	Tool        string          `json:"tool"`
	Description string          `json:"description"`
	Mode        string          `json:"mode"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Mutating    bool            `json:"mutating"`
}

func Rank(mode string) int {
	switch mode {
	case "APPROVAL":
		return 1
	case "READ_ONLY":
		return 2
	case "BYPASS":
		return 3
	}
	return 0
}

func (t Tool) ValidCeiling(env string) bool {
	return Rank(t.Ceiling) > 0 && Rank(t.Ceiling) <= Rank(t.Mode) &&
		(t.Ceiling != "READ_ONLY" || t.ReadOnlyAllowed) && !(t.Ceiling == "BYPASS" && env == "prod")
}

type Envelope struct {
	ID     string `json:"id"`
	Share  string `json:"share"`
	Data   []byte `json:"data"`
	Signal bool   `json:"signal,omitempty"`
}
