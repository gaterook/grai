// Package disclaim keeps the macOS permissions of other apps away from GRAI's daemon.
//
// macOS counts everything that an app starts as a part of the app, also after the app has
// quit. A daemon that Codex, Cursor or a terminal started first would have the permissions
// of that app, for example to see the screen or to use other apps, and so would every MCP
// server that GRAI starts for any AI app. The daemon therefore answers for itself: macOS
// asks for its permissions, and for those of the programs it starts, under the name grai.
package disclaim
