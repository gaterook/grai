package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/pkg/sftp"
)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func reviewable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(v rune) bool { return control(v) && v != '\n' && v != '\t' && v != '\r' }) < 0
}

// The file tools never read or write a file whose name or folder says it
// holds keys, credentials, tokens or password hashes, whatever the policy
// allows: an approver who reads a path alone would not see that. The lists
// and patterns are those of the Java connector.
var (
	// copySuffixes are what editors, package managers and people add to the
	// name of a copy: a copy is what it copies.
	copySuffixes = []string{"~", ".bak", ".old", ".orig", ".backup", ".save", ".swp", ".tmp", ".rpmsave", ".rpmnew", ".dpkg-old", ".dpkg-dist", ".dpkg-new", "-"}
	keyFile      = regexp.MustCompile(`^(?:.*\.(pem|key|p12|pfx|p8|jks|keystore|bks|ppk|kdbx|kdb|keytab|gpg|pgp|ovpn))$`)
	sshKey       = regexp.MustCompile(`^(?:id_(rsa|dsa|ecdsa|ed25519|xmss)(_sk)?([._-].*)?|.*[._-](rsa|dsa|ecdsa|ed25519)(_sk)?|ssh_host_.*_key)$`)
	tokenFile    = regexp.MustCompile(`^(?:(^|.*[._-])tokens?($|[._-].*))$`)
	privateKey   = regexp.MustCompile(`^(?:.*(private[-_.]?key|privkey).*)$`)
	// sshPublic is what ssh_read_file may read directly in .ssh: public keys
	// and the files that only name hosts and keys.
	sshPublic     = regexp.MustCompile(`^(?:.*\.pub|known_hosts(\.old)?|authorized_keys2?|config)$`)
	secretNames   = []string{".netrc", "_netrc", ".pgpass", ".my.cnf", ".mylogin.cnf", ".npmrc", ".yarnrc", ".yarnrc.yml", ".pypirc", ".dockercfg", ".boto", ".s3cfg", ".terraformrc", "terraform.rc", ".gitcookies", "rclone.conf", "wallet.dat", ".histfile", ".history", "shadow", "gshadow", "master.passwd", "spwd.db", "k3s.yaml", "rke2.yaml"}
	secretFolders = []string{".ssh", ".gnupg", ".password-store", ".aws", ".azure", ".kube", ".docker", ".oci", ".terraform.d", "kubernetes.io~secret"}
)

// credential names what the file at target holds more often than not when its
// name or folder says it holds keys or credentials, or returns "". A write is
// refused anywhere in .ssh, even for a public key or authorized_keys.
func credential(target string, write bool) string {
	// The name is lower-cased as Java's toLowerCase(Locale.ROOT) does it, so the
	// rules judge the same text. Go maps İ (U+0130) to a lone i, which would turn
	// .ssh/confİg into config and allow its read; Java gives i and a combining
	// dot. No other character lower-cases differently into ASCII.
	lower := strings.ToLower(strings.ReplaceAll(target, "\u0130", "i\u0307"))
	segments := strings.Split(strings.TrimPrefix(lower, "/"), "/")
	if segments[0] == "" {
		return ""
	}
	name := segments[len(segments)-1]
	for i, folder := range segments[:len(segments)-1] {
		switch {
		case folder == ".ssh":
			if write || !sshPublic.MatchString(name) || i < len(segments)-2 {
				return "SSH keys (in .ssh)"
			}
		case slices.Contains(secretFolders, folder):
			return "keys or credentials (in " + folder + ")"
		case folder == ".config" && i+1 < len(segments)-1 && slices.Contains([]string{"gcloud", "gh", "hub", "rclone"}, segments[i+1]):
			return "keys or credentials (in .config/" + segments[i+1] + ")"
		case folder == "private" && i > 0 && (segments[i-1] == "ssl" || segments[i-1] == "tls"):
			return "private keys (in " + segments[i-1] + "/private)"
		case folder == "secrets" && i > 0 && segments[i-1] == "run":
			return "secrets (in run/secrets)"
		case folder == "keyrings" && i > 1 && segments[i-1] == "share":
			return "keys (in a keyring)"
		}
	}
	if strings.HasPrefix(lower, "/etc/kubernetes/") && strings.HasSuffix(name, ".conf") {
		return "a kubeconfig"
	}
	n := withoutCopySuffix(name)
	switch {
	case strings.HasPrefix(n, ".env") || strings.HasSuffix(n, ".env"):
		return ".env settings"
	case sshKey.MatchString(n):
		return "SSH keys"
	case strings.HasSuffix(n, ".tfstate") || strings.HasSuffix(n, ".tfstate.backup"):
		return "Terraform state"
	case strings.HasPrefix(n, "kubeconfig") || strings.HasSuffix(n, ".kubeconfig"):
		return "a kubeconfig"
	case keyFile.MatchString(n) || privateKey.MatchString(n):
		return "keys"
	case strings.Contains(n, "credential"):
		return "credentials"
	case strings.Contains(n, "secret"):
		return "secrets"
	case strings.Contains(n, "password") || strings.Contains(n, "vault_pass") || strings.Contains(n, "vault-pass") || strings.Contains(n, "passwd") && n != "passwd":
		return "passwords"
	case tokenFile.MatchString(n):
		return "a token"
	case slices.Contains(secretNames, n):
		if strings.Contains(n, "shadow") || strings.Contains(n, "passwd") || n == "spwd.db" {
			return "password hashes"
		}
		return "credentials"
	case strings.HasSuffix(n, "_history"):
		return "a shell history, where typed passwords end up"
	}
	return ""
}

// withoutCopySuffix gives id_ed25519 of id_ed25519.bak and shadow of shadow-.
func withoutCopySuffix(name string) string {
	n := name
	for again := true; again && len(n) > 1; {
		again = false
		for _, suffix := range copySuffixes {
			if strings.HasSuffix(n, suffix) && len(n) > len(suffix) {
				n = n[:len(n)-len(suffix)]
				again = true
			}
		}
	}
	return n
}

// pseudo reports the kernel views and devices under /proc, /sys and /dev,
// which hold no regular files to read or write.
func pseudo(target string) bool {
	for _, root := range []string{"/proc", "/sys", "/dev"} {
		if target == root || strings.HasPrefix(target, root+"/") {
			return true
		}
	}
	return false
}

// named refuses a read or a write of a file named like a credential, in the
// words of the Java connector.
func named(target, tool string) error {
	write := tool == writeTool
	verb, verbs := "read", "reads"
	if write {
		verb, verbs = "write", "writes"
	}
	if held := credential(target, write); held != "" {
		return worker.PublicError(target + " is named like a file that holds " + held + ", so " + tool + " doesn't " + verb + " it. The file tools never read or write keys, credentials, tokens, .env settings, Terraform state or password hashes.")
	}
	if pseudo(target) {
		return worker.PublicError(target + " is in /proc, /sys or /dev, which hold no regular files: " + tool + " " + verbs + " text files.")
	}
	return nil
}
func before(fs *sftp.Client, target, mode string) ([]byte, os.FileInfo, error) {
	if _, e := checkPath(fs, path.Dir(target), true); e != nil {
		return nil, nil, e
	}
	if mode == "create" {
		if _, e := fs.Lstat(target); !os.IsNotExist(e) {
			return nil, nil, worker.PublicError("Create requires an unused file name.")
		}
		return nil, nil, nil
	}
	f, info, e := file(fs, target)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	if info.Size() > 1<<20 {
		return nil, nil, invalid
	}
	b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil || int64(len(b)) != info.Size() || !reviewable(string(b)) {
		return nil, nil, unreadable
	}
	return b, info, nil
}

// hiddenInWrite stands above the diff of a write whose new text holds hidden values.
const hiddenInWrite = "Some values in the new text are hidden as ‹masked›. The file gets them as the AI app sent them, so they may differ from the current ones.\n"

func (r request) prepareWrite(ctx context.Context, s worker.Session, x *session) (gpp.PreparedAction, error) {
	fs, e := x.sftp()
	if e != nil {
		return gpp.PreparedAction{}, e
	}
	data, info, e := before(fs, r.Path, r.Mode)
	if e != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: e.Error()}, nil
	}
	// The person sees the whole diff. The model, which asked for the write,
	// sees only the text it sent: it may see the file only through
	// ssh_read_file and its rules, so neither the file's lines, nor its digest,
	// nor whether the write would change it reach the model. Identical text
	// still goes to the person.
	var hash any
	if info != nil {
		hash = digest(data)
	}
	r.payload["sha256Before"] = hash
	v := r.action()
	// The approved payload carries the file's digest for execute to check, and
	// GRAI keeps it from the model whatever the model's arguments hold.
	v.ModelHidden = []string{"sha256Before"}
	v.Kind = "TEXT"
	v.Language = "diff"
	v.Summary = r.Mode + " " + r.Path
	oldText, e := maskText(ctx, s, string(data))
	if e != nil {
		return gpp.PreparedAction{}, e
	}
	// The policy hides personal data in the new text too, for the person as for
	// the model. Two different addresses then look the same in the diff, so the
	// text says when it hides anything. The payload's digest is of the real text.
	newText, e := maskText(ctx, s, r.Content)
	if e != nil {
		return gpp.PreparedAction{}, e
	}
	names := "--- " + r.Path + "\n+++ " + r.Path + "\n"
	head := names
	if newText != sanitized(r.Content) {
		head += hiddenInWrite
	}
	switch {
	case info == nil:
		v.Text = head + diffLines("+", newText)
	case bytes.Equal(data, []byte(r.Content)):
		v.Text = names + "The file already holds the requested text, so the write would not change its content.\n"
	default:
		v.Text = head + diffLines("-", oldText) + diffLines("+", newText)
	}
	if info != nil {
		v.ModelText = head + fmt.Sprintf("The current file (%d bytes) is shown to the person only.\n", len(data)) + diffLines("+", newText)
	}
	v.Fields = []gpp.ActionField{{Label: "Mode", Value: r.Mode}, {Label: "New SHA-256", Value: text(r.payload["sha256"])}}
	v.AuditFacets = map[string]string{"path": r.Path, "mode": r.Mode}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &v, PreparedState: raw(obj{"path": r.Path, "mode": r.Mode, "sha256": hash})}, nil
}

// diffLines writes body as the lines of one side of a unified diff.
func diffLines(prefix, body string) string {
	if body == "" {
		return ""
	}
	out := prefix + strings.ReplaceAll(strings.TrimSuffix(body, "\n"), "\n", "\n"+prefix) + "\n"
	if !strings.HasSuffix(body, "\n") {
		out += "\\ No newline at end of file\n"
	}
	return out
}
func fileInfo(info os.FileInfo) obj {
	typ := "unknown"
	switch {
	case info.Mode().IsRegular():
		typ = "file"
	case info.IsDir():
		typ = "directory"
	case info.Mode()&os.ModeSymlink != 0:
		typ = "symlink"
	}
	m := obj{"size": info.Size(), "type": typ, "modified": info.ModTime().UTC().Format(time.RFC3339), "permissions": info.Mode().String(), "mode": fmt.Sprintf("%04o", info.Mode().Perm()), "owner": "", "group": "", "links": nil}
	if d, ok := info.Sys().(*sftp.FileStat); ok {
		m["owner"] = fmt.Sprint(d.UID)
		m["group"] = fmt.Sprint(d.GID)
	}
	return m
}
func (r request) write(fs *sftp.Client, a obj) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	expected, ok := a["sha256Before"]
	if !ok || r.Mode == "create" && expected != nil || r.Mode == "replace" && len(text(expected)) != 64 {
		return empty, denied
	}
	verify := func() (os.FileInfo, error) {
		data, info, e := before(fs, r.Path, r.Mode)
		if e != nil {
			return nil, e
		}
		if info != nil && digest(data) != expected {
			return nil, worker.PublicError("File changed after review. Request a new approval.")
		}
		return info, nil
	}
	prev, e := verify()
	if e != nil {
		return empty, e
	}
	// Stage in the destination directory. The commit uses a hard link for
	// create (never overwrite) or the server's atomic POSIX rename for replace.
	tmp := path.Join(path.Dir(r.Path), ".grai-"+rand.Text())
	f, e := fs.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL)
	if e != nil {
		return empty, refused
	}
	defer fs.Remove(tmp)
	if f.Chmod(0600) != nil {
		f.Close()
		return empty, refused
	}
	n, e := f.Write([]byte(r.Content))
	if e != nil || n != len(r.Content) {
		f.Close()
		return empty, refused
	}
	if prev != nil {
		if st, ok := prev.Sys().(*sftp.FileStat); ok {
			now, err := f.Stat()
			if err != nil {
				f.Close()
				return empty, refused
			}
			if current, ok := now.Sys().(*sftp.FileStat); ok && (st.UID != current.UID || st.GID != current.GID) {
				if f.Chown(int(st.UID), int(st.GID)) != nil {
					f.Close()
					return empty, refused
				}
			}
		}
		if f.Chmod(prev.Mode().Perm()) != nil {
			f.Close()
			return empty, refused
		}
	}
	if f.Close() != nil {
		return empty, refused
	}
	staged, _, e := before(fs, tmp, "replace")
	if e != nil || digest(staged) != a["sha256"] {
		return empty, refused
	}
	if _, e := verify(); e != nil {
		return empty, e
	}
	if r.Mode == "create" {
		e = fs.Link(tmp, r.Path)
	} else {
		e = fs.PosixRename(tmp, r.Path)
	}
	if e != nil {
		return empty, worker.PublicError("The remote write was not confirmed. Check the destination before retrying.")
	}
	// No digest goes back: the person approved the diff, and both digests were
	// checked above. The old one would tell the model what the file held. The
	// new one the model can compute from its own text, and when GRAI masks it
	// for equalling the old one, it would tell the model that the file already
	// held that text.
	out := obj{"path": r.Path, "mode": r.Mode, "bytes": n}
	if info, e := fs.Lstat(r.Path); e == nil {
		meta := fileInfo(info)
		for _, k := range []string{"permissions", "owner", "group", "modified"} {
			out[k] = meta[k]
		}
	}
	return result(out), nil
}
func (r request) files(ctx context.Context, s worker.Session, x *session, a obj) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	fs, e := x.sftp()
	if e != nil {
		return empty, e
	}
	if r.tool == writeTool {
		return r.write(fs, a)
	}
	if r.tool == readTool {
		f, info, e := file(fs, r.Path)
		if e != nil {
			return empty, e
		}
		defer f.Close()
		if info.Size() < r.Offset {
			return empty, invalid
		}
		n := int64(r.MaxBytes)
		if r.limits.MaxOutputBytes > 0 {
			n = min(n, r.limits.MaxOutputBytes)
		}
		data, e := readAt(f, r.Offset, min(info.Size()-r.Offset, n))
		if e != nil {
			return empty, e
		}
		from := r.Offset
		for r.Offset > 0 && len(data) > 0 && !utf8.RuneStart(data[0]) && from-r.Offset < 3 {
			data = data[1:]
			from++
		}
		if from+int64(len(data)) < info.Size() {
			for i := 0; i < 3 && len(data) > 0 && !utf8.Valid(data); i++ {
				data = data[:len(data)-1]
			}
		}
		if !reviewable(string(data)) || len(data) == 0 && from < info.Size() {
			return empty, unreadable
		}
		body, e := maskText(ctx, s, string(data))
		if e != nil {
			return empty, e
		}
		m := fileInfo(info)
		for _, k := range []string{"links", "mode", "type"} {
			delete(m, k)
		}
		next := from + int64(len(data))
		m["path"] = r.Path
		m["offset"] = from
		m["text"] = body
		m["bytes"] = len(data)
		m["truncated"] = next < info.Size()
		if next < info.Size() {
			m["nextOffset"] = next
		}
		v := result(m)
		if next < info.Size() {
			v.Truncated = true
			v.TruncatedReason = "size_limit"
		}
		return v, nil
	}
	dirs := []string{r.Path}
	entries := []obj{}
	skipped := []string{}
	reason := ""
	cap := 1000
	if r.limits.MaxRows > 0 {
		cap = min(cap, r.limits.MaxRows)
	}
	budget := int64(2 << 20)
	if r.limits.MaxResponseBytes > 0 {
		budget = min(budget, r.limits.MaxResponseBytes)
	}
	for i := 0; i < len(dirs) && reason == ""; i++ {
		dir := dirs[i]
		if _, e := checkPath(fs, dir, true); e != nil {
			return empty, e
		}
		files, cut, e := x.list(ctx, dir)
		if e != nil {
			if i == 0 {
				return empty, unreadable
			}
			skipped = append(skipped, dir)
			continue
		}
		slices.SortFunc(files, func(a, b os.FileInfo) int { return strings.Compare(a.Name(), b.Name()) })
		for _, info := range files {
			if !relative(info.Name()) || strings.Contains(info.Name(), "/") {
				continue
			}
			full := path.Join(dir, info.Name())
			if info.IsDir() && r.Depth == 2 && i == 0 && len(dirs) <= 1000 {
				dirs = append(dirs, full)
			}
			if ok, _ := path.Match(r.Pattern, info.Name()); r.Pattern != "" && !ok {
				continue
			}
			if len(entries) >= cap {
				reason = "row_limit"
				break
			}
			meta := fileInfo(info)
			meta["name"] = strings.TrimPrefix(full, strings.TrimSuffix(r.Path, "/")+"/")
			if info.Mode()&os.ModeSymlink != 0 {
				if target, e := fs.ReadLink(full); e == nil {
					meta["target"] = sanitized(target)
				}
			}
			budget -= int64(len(raw(meta)) + 1)
			if budget < 512 {
				reason = "size_limit"
				break
			}
			entries = append(entries, meta)
		}
		// A folder that sent more than listBudget is listed in part: its
		// entries are sorted among those that came, and the listing ends.
		if cut {
			reason = "scan_limit"
		}
	}
	out := obj{"path": r.Path, "depth": r.Depth, "pattern": nil, "entries": entries, "unreadable": skipped, "truncated": reason != "", "truncatedReason": nil}
	if r.Pattern != "" {
		out["pattern"] = r.Pattern
	}
	if reason != "" {
		out["truncatedReason"] = reason
	}
	v := result(out)
	v.Truncated = reason != ""
	v.TruncatedReason = reason
	return v, nil
}
