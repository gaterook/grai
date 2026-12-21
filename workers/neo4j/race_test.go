//go:build race

package neo4j

func init() { raceEnabled = true }
