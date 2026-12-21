package teams

// ICEConfig is fetched by the two devices of an active grant. Temporary
// credentials are never part of a share, account or browser response.
type ICEConfig struct {
	Servers []ICEServer `json:"servers"`
}

type ICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}
