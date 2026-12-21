package gpp

// SQLProbeMessage is the vocabulary shared by the SQL worker and local
// connection diagnostics. Never persist a driver's error text or a worker's
// arbitrary Code or Message. Either may contain data supplied by a server.
func SQLProbeMessage(code string) string {
	switch code {
	case "SSH_CONNECT":
		return "Could not reach the SSH server. Check the SSH host and port."
	case "SSH_CREDENTIALS":
		return "Could not load SSH credentials. Check the selected method, key file and passphrase."
	case "SSH_HOST_KEY":
		return "The SSH host key could not be verified. Check the server fingerprint with its administrator."
	case "SSH_HANDSHAKE":
		return "SSH negotiation or sign-in failed. Check the SSH port, user and authentication method."
	case "SSH_DOCKER":
		return "SSH connected but could not resolve the Docker target. Check the container and network."
	case "SSH_FORWARD":
		return "SSH connected but could not open the database port. Check TCP forwarding and the database host and port as seen from the SSH server."
	case "MYSQL_KEY_RETRIEVAL":
		return "Enable TLS to connect to MySQL with public key retrieval disabled."
	case "MYSQL_NO_TLS":
		return "MySQL did not offer TLS. For a trusted server without TLS, use SSH or loopback with Auto, public key retrieval enabled and no custom CA."
	case "MYSQL_REMOTE_TLS":
		return "Direct remote MySQL connections require TLS. Choose Auto in Advanced settings or connect through SSH if the server has no TLS."
	case "MYSQL_CERTIFICATE":
		return "MySQL certificate verification failed. Check the database hostname and CA certificate."
	case "MYSQL_TLS_REQUIRED":
		return "MySQL requires a secure connection (3159). Enable TLS for MySQL even when using SSH."
	case "MYSQL_ACCESS_DENIED":
		return "MySQL rejected the login (1045). Check the database user, password and allowed client host. With SSH, MySQL sees the connection from the SSH server."
	case "MYSQL_PASSWORD_MISSING":
		return "MySQL rejected a login without a password (1045). Enter the MySQL password under Credentials. SSH credentials are separate."
	case "MYSQL_HOST_DENIED":
		return "MySQL refused this client host (1130). Check which hosts the database account may connect from."
	case "MYSQL_DATABASE_DENIED":
		return "MySQL denied access to the selected database (1044). Check the account's grants."
	case "MYSQL_UNKNOWN_DATABASE":
		return "MySQL could not find the selected database (1049). Check the database name."
	case "MYSQL_AUTH_PLUGIN":
		return "The MySQL account requires an unsupported authentication method. Check its authentication plugin."
	case "MYSQL_CONNECT":
		return "Could not establish a MySQL session. Check the database host, port and SSL mode."
	case "MYSQL_TRANSACTION":
		return "Connected to MySQL but could not start a read-only transaction."
	case "MYSQL_IDENTITY":
		return "Connected to MySQL but could not read the server version and current user."
	case "MYSQL_DISCOVERY":
		return "Connected to MySQL but could not list databases. Check access to information_schema.SCHEMATA or enter a database name manually."
	case "MYSQL_METADATA":
		return "Connected to MySQL but could not read table and privilege information. Check access to information_schema."
	}
	return ""
}

func IsSQLProbeCode(code string) bool { return SQLProbeMessage(code) != "" }
