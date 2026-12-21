package vault

import "errors"

// The v1 service remains readable only for migration and explicit purge.
// Releases that know only that service cannot load an upgraded master key.
const (
	itemService  = KeychainService + ".v2"
	keyLabel     = "GRAI Vault Master Key"
	recordLabel  = "GRAI integrity record"
	maxItemBytes = MaxRecordBytes * 2
)

var ErrDuplicateItem = errors.New("vault: a keystore item already exists")

// ItemProtector provides separate create-only and update-only operations in
// the v2 service. KeyProtector's original operations address the old service.
type ItemProtector interface {
	KeyProtector
	AddItem(account, label string, data []byte) error
	UpdateItem(account string, data []byte) error
	LoadItem(account string) ([]byte, error)
	DeleteItem(account string) error
}
