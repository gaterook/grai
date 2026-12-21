//go:build linux

package vault

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/godbus/dbus/v5"
)

const (
	secretServiceBusName     = "org.freedesktop.secrets"
	secretServicePath        = dbus.ObjectPath("/org/freedesktop/secrets")
	secretServiceIface       = "org.freedesktop.Secret.Service"
	secretCollectionIface    = "org.freedesktop.Secret.Collection"
	secretItemIface          = "org.freedesktop.Secret.Item"
	secretSessionIface       = "org.freedesktop.Secret.Session"
	secretPromptIface        = "org.freedesktop.Secret.Prompt"
	dbusRootPath             = dbus.ObjectPath("/")
	secretServiceItemLabel   = "GRAI Vault Master Key"
	secretServiceContentType = "text/plain; charset=utf8"
)

type secretServiceSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

type linuxSecretServiceProtector struct {
	service string
}

// NewDefaultOSKeyProtector returns the pure-Go Freedesktop Secret Service KeyProtector
// over the user's D-Bus session bus. It never invokes Unlock() or GUI prompts.
func NewDefaultOSKeyProtector(_ string) KeyProtector {
	return &linuxSecretServiceProtector{service: KeychainService}
}

func (p *linuxSecretServiceProtector) Name() string {
	return ProtectionLinuxSecretService
}

func (p *linuxSecretServiceProtector) Available() (bool, string) {
	conn, collPath, err := connectUnlockedSecretService()
	if err != nil {
		return false, err.Error()
	}
	_ = conn.Close()
	return true, fmt.Sprintf("Freedesktop Secret Service (%s, unlocked)", collPath)
}

func (p *linuxSecretServiceProtector) itemAttributes(account string) map[string]string {
	return map[string]string{
		"application": "grai",
		"service":     p.service,
		"account":     account,
	}
}

func (p *linuxSecretServiceProtector) Store(_, account string, key []byte) error {
	if len(key) != MasterKeyBytes {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidKey, len(key), MasterKeyBytes)
	}
	return p.write(account, secretServiceItemLabel, key, false)
}

func (p *linuxSecretServiceProtector) AddItem(account, label string, data []byte) error {
	return (&linuxSecretServiceProtector{itemService}).write(account, label, data, false)
}

func (p *linuxSecretServiceProtector) UpdateItem(account string, data []byte) error {
	return (&linuxSecretServiceProtector{itemService}).write(account, "", data, true)
}

func (p *linuxSecretServiceProtector) LoadItem(account string) ([]byte, error) {
	return (&linuxSecretServiceProtector{itemService}).Load("", account)
}

func (p *linuxSecretServiceProtector) DeleteItem(account string) error {
	return (&linuxSecretServiceProtector{itemService}).Delete("", account)
}

func (p *linuxSecretServiceProtector) write(account, label string, key []byte, update bool) error {
	if !isValidKeyAccount(account) || len(key) == 0 || len(key) > maxItemBytes {
		return ErrInvalidKey
	}

	conn, collPath, err := connectUnlockedSecretService()
	if err != nil {
		return err
	}
	defer conn.Close()

	sessionPath, err := openPlainSession(conn)
	if err != nil {
		return err
	}
	defer closeSession(conn, sessionPath)

	encoded := []byte(base64.StdEncoding.EncodeToString(key))
	defer ZeroBytes(encoded)

	props := map[string]dbus.Variant{
		secretItemIface + ".Label":      dbus.MakeVariant(label),
		secretItemIface + ".Attributes": dbus.MakeVariant(p.itemAttributes(account)),
	}
	secret := secretServiceSecret{
		Session:     sessionPath,
		Parameters:  []byte{},
		Value:       encoded,
		ContentType: secretServiceContentType,
	}

	var itemPath, promptPath dbus.ObjectPath
	collObj := conn.Object(secretServiceBusName, collPath)
	// CreateItem(replace=false) permits duplicates. Check uniqueness on
	// both sides of the call. Never issue a replacing CreateItem.
	var items []dbus.ObjectPath
	search := func() error {
		items = nil
		return collObj.Call(secretCollectionIface+".SearchItems", 0, p.itemAttributes(account)).Store(&items)
	}
	if err := search(); err != nil {
		return fmt.Errorf("%w: Secret Service search: %v", ErrKeystoreAccessDenied, err)
	}
	if len(items) > 1 || !update && len(items) != 0 {
		return ErrDuplicateItem
	}
	if update {
		if len(items) == 0 {
			return ErrKeystoreNotFound
		}
		if err := conn.Object(secretServiceBusName, items[0]).Call(secretItemIface+".SetSecret", 0, secret).Err; err != nil {
			return fmt.Errorf("%w: Secret Service update: %v", ErrKeystoreAccessDenied, err)
		}
		return nil
	}
	if err := collObj.Call(secretCollectionIface+".CreateItem", 0, props, secret, false).Store(&itemPath, &promptPath); err != nil {
		return fmt.Errorf("%w: Secret Service CreateItem failed: %v", ErrKeystoreAccessDenied, err)
	}
	if promptPath != "" && promptPath != dbusRootPath {
		dismissPrompt(conn, promptPath)
		return fmt.Errorf("%w: Secret Service required interactive prompt on store", ErrKeystoreLocked)
	}
	if itemPath == "" || itemPath == dbusRootPath {
		return fmt.Errorf("%w: Secret Service CreateItem returned empty item path", ErrKeystoreUnavailable)
	}
	if err := search(); err != nil {
		return fmt.Errorf("%w: Secret Service readback: %v", ErrKeystoreAccessDenied, err)
	}
	if len(items) != 1 || items[0] != itemPath {
		return ErrDuplicateItem
	}
	return nil
}

func (p *linuxSecretServiceProtector) Load(_, account string) ([]byte, error) {
	if !isValidKeyAccount(account) {
		return nil, fmt.Errorf("vault: invalid secret service account %q", account)
	}

	conn, collPath, err := connectUnlockedSecretService()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var items []dbus.ObjectPath
	collObj := conn.Object(secretServiceBusName, collPath)
	if err := collObj.Call(secretCollectionIface+".SearchItems", 0, p.itemAttributes(account)).Store(&items); err != nil {
		return nil, fmt.Errorf("%w: Secret Service SearchItems failed: %v", ErrKeystoreAccessDenied, err)
	}
	if len(items) == 0 {
		return nil, ErrKeystoreNotFound
	}

	if len(items) != 1 {
		return nil, ErrDuplicateItem
	}
	itemObj := conn.Object(secretServiceBusName, items[0])
	locked, err := readBoolProperty(itemObj, secretItemIface, "Locked")
	if err != nil {
		return nil, fmt.Errorf("%w: read Secret Service item lock state: %v", ErrKeystoreUnavailable, err)
	}
	if locked {
		return nil, ErrKeystoreLocked
	}

	sessionPath, err := openPlainSession(conn)
	if err != nil {
		return nil, err
	}
	defer closeSession(conn, sessionPath)

	var secret secretServiceSecret
	if err := itemObj.Call(secretItemIface+".GetSecret", 0, sessionPath).Store(&secret); err != nil {
		return nil, fmt.Errorf("%w: Secret Service GetSecret failed: %v", ErrKeystoreAccessDenied, err)
	}
	defer ZeroBytes(secret.Value)

	if len(secret.Value) > base64.StdEncoding.EncodedLen(maxItemBytes) {
		return nil, ErrInvalidKey
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(secret.Value)))
	if err != nil {
		return nil, fmt.Errorf("%w: decode Secret Service key: %v", ErrInvalidKey, err)
	}
	if p.service != itemService && len(raw) != MasterKeyBytes {
		ZeroBytes(raw)
		return nil, fmt.Errorf("%w: Secret Service key has %d bytes, want %d", ErrInvalidKey, len(raw), MasterKeyBytes)
	}
	return raw, nil
}

func (p *linuxSecretServiceProtector) Delete(_, account string) error {
	if !isValidKeyAccount(account) {
		return nil
	}

	conn, collPath, err := connectUnlockedSecretService()
	if err != nil {
		return err
	}
	defer conn.Close()

	var items []dbus.ObjectPath
	collObj := conn.Object(secretServiceBusName, collPath)
	if err := collObj.Call(secretCollectionIface+".SearchItems", 0, p.itemAttributes(account)).Store(&items); err != nil {
		return fmt.Errorf("vault: Secret Service SearchItems for delete: %w", err)
	}
	if len(items) > 1 {
		return ErrDuplicateItem
	}
	for _, itemPath := range items {
		itemObj := conn.Object(secretServiceBusName, itemPath)
		locked, lerr := readBoolProperty(itemObj, secretItemIface, "Locked")
		if lerr != nil || locked {
			return fmt.Errorf("%w: cannot delete locked Secret Service item", ErrKeystoreLocked)
		}
		var promptPath dbus.ObjectPath
		if err := itemObj.Call(secretItemIface+".Delete", 0).Store(&promptPath); err != nil {
			return fmt.Errorf("vault: Secret Service Delete item: %w", err)
		}
		if promptPath != "" && promptPath != dbusRootPath {
			dismissPrompt(conn, promptPath)
			return fmt.Errorf("%w: Secret Service required interactive prompt on delete", ErrKeystoreLocked)
		}
	}
	return nil
}

// connectUnlockedSecretService connects to a private D-Bus session bus, verifies that
// org.freedesktop.secrets already has an active owner (preventing unsolicited D-Bus
// activation wizards), resolves the default collection, and verifies Locked == false
// without ever calling Unlock().
func connectUnlockedSecretService() (*dbus.Conn, dbus.ObjectPath, error) {
	if strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS")) == "" {
		return nil, "", fmt.Errorf("%w: DBUS_SESSION_BUS_ADDRESS is not set (headless/SSH/container session)", ErrKeystoreUnavailable)
	}

	conn, err := dbus.SessionBusPrivate()
	if err != nil {
		return nil, "", fmt.Errorf("%w: connect D-Bus session bus: %v", ErrKeystoreUnavailable, err)
	}
	if err := conn.Auth(nil); err != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("%w: authenticate D-Bus session bus: %v", ErrKeystoreUnavailable, err)
	}
	if err := conn.Hello(); err != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("%w: D-Bus Hello failed: %v", ErrKeystoreUnavailable, err)
	}

	var hasOwner bool
	if err := conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, secretServiceBusName).Store(&hasOwner); err != nil || !hasOwner {
		_ = conn.Close()
		return nil, "", fmt.Errorf("%w: Freedesktop Secret Service daemon is not running", ErrKeystoreUnavailable)
	}

	svcObj := conn.Object(secretServiceBusName, secretServicePath)
	var collPath dbus.ObjectPath
	if err := svcObj.Call(secretServiceIface+".ReadAlias", 0, "default").Store(&collPath); err != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("%w: Secret Service ReadAlias(default) failed: %v", ErrKeystoreUnavailable, err)
	}
	if collPath == "" || collPath == dbusRootPath {
		_ = conn.Close()
		return nil, "", fmt.Errorf("%w: Secret Service has no default collection", ErrKeystoreUnavailable)
	}

	collObj := conn.Object(secretServiceBusName, collPath)
	locked, err := readBoolProperty(collObj, secretCollectionIface, "Locked")
	if err != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("%w: read Secret Service collection Locked state: %v", ErrKeystoreUnavailable, err)
	}
	if locked {
		_ = conn.Close()
		return nil, "", fmt.Errorf("%w: Freedesktop Secret Service default collection is locked", ErrKeystoreLocked)
	}

	return conn, collPath, nil
}

func openPlainSession(conn *dbus.Conn) (dbus.ObjectPath, error) {
	svcObj := conn.Object(secretServiceBusName, secretServicePath)
	var output dbus.Variant
	var sessionPath dbus.ObjectPath
	if err := svcObj.Call(secretServiceIface+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&output, &sessionPath); err != nil {
		return "", fmt.Errorf("%w: Secret Service OpenSession(plain) failed: %v", ErrKeystoreUnavailable, err)
	}
	if sessionPath == "" || sessionPath == dbusRootPath {
		return "", fmt.Errorf("%w: Secret Service returned empty session path", ErrKeystoreUnavailable)
	}
	return sessionPath, nil
}

func closeSession(conn *dbus.Conn, sessionPath dbus.ObjectPath) {
	if conn == nil || sessionPath == "" || sessionPath == dbusRootPath {
		return
	}
	_ = conn.Object(secretServiceBusName, sessionPath).Call(secretSessionIface+".Close", 0).Err
}

func dismissPrompt(conn *dbus.Conn, promptPath dbus.ObjectPath) {
	if conn == nil || promptPath == "" || promptPath == dbusRootPath {
		return
	}
	_ = conn.Object(secretServiceBusName, promptPath).Call(secretPromptIface+".Dismiss", 0).Err
}

func readBoolProperty(obj dbus.BusObject, iface, prop string) (bool, error) {
	var v dbus.Variant
	if err := obj.Call("org.freedesktop.DBus.Properties.Get", 0, iface, prop).Store(&v); err != nil {
		return false, err
	}
	b, ok := v.Value().(bool)
	if !ok {
		return false, fmt.Errorf("unexpected property type %T for %s.%s", v.Value(), iface, prop)
	}
	return b, nil
}
