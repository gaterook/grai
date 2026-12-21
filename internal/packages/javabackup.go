package packages

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Names that only GRAI gives to directories next to runtime/jre:
//   - stages: Go's os.MkdirTemp(".jre-"), install.sh's mktemp ".jre.XXXXXX"
//     and install.ps1's ".jre-<GUID without dashes>";
//   - backups of a replaced runtime/jre: Go's "<stage>.backup", and
//     "jre.backup-<suffix>" from the installers.
var (
	javaStageName  = regexp.MustCompile(`^\.jre-[0-9]+$|^\.jre\.[A-Za-z0-9]{6}$|^\.jre-[0-9a-f]{32}$`)
	javaBackupName = regexp.MustCompile(`^\.jre-[0-9]+\.backup$|^jre\.backup-[A-Za-z0-9]{6}$|^jre\.backup-[0-9a-f]{32}$`)
	zuluPrefix     = regexp.MustCompile(`^zulu([0-9]+\.[0-9]+)\.([0-9]+)-ca-jre([0-9.]+)-$`)
)

// staleJavaAge keeps the stage of an installer that runs right now: only
// stages older than this are removed while Java is activated.
const staleJavaAge = 15 * time.Minute

// javaReleaseFiles are where a Zulu JRE keeps its release file: at the top
// on Linux and Windows, and inside the bundle on macOS (the top-level name
// is a link into it there).
var javaReleaseFiles = []string{"release", "zulu-25.jre/Contents/Home/release"}

// pinnedZulu returns the IMPLEMENTOR_VERSION and JAVA_VERSION that the
// release file of the pinned Azul build carries. An archive named
// zulu25.38.109-ca-jre25.0.5.0.3-<platform> says Zulu25.38+109-CA and
// 25.0.5.0.3 there.
func pinnedZulu(prefix string) (implementor, java string, ok bool) {
	m := zuluPrefix.FindStringSubmatch(prefix)
	if m == nil {
		return "", "", false
	}
	return "Zulu" + m[1] + "+" + m[2] + "-CA", m[3], true
}

// pinnedAzulJava reports whether dir (relative to root) is the Azul build
// that GRAI and its installers pin. Installers before the marker existed
// left exactly this runtime without .grai-managed-jre.
func pinnedAzulJava(root *os.Root, dir string) bool {
	implementor, java, ok := pinnedZulu(javaPrefix)
	if !ok {
		return false
	}
	for _, name := range javaReleaseFiles {
		p := dir + "/" + name
		info, err := root.Stat(p) // os.Root never leaves the home
		if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
			continue
		}
		data, err := root.ReadFile(p)
		if err != nil {
			continue
		}
		fields := map[string]string{}
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			if k, v, found := strings.Cut(sc.Text(), "="); found {
				fields[k] = strings.Trim(v, `"`)
			}
		}
		if fields["IMPLEMENTOR"] == "Azul Systems, Inc." && fields["IMPLEMENTOR_VERSION"] == implementor && fields["JAVA_VERSION"] == java {
			return true
		}
	}
	return false
}

// graiJava reports whether GRAI installed the runtime in dir: it carries
// GRAI's marker, or it is the pinned Azul build.
func graiJava(root *os.Root, dir string) bool {
	info, err := root.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	return marked(root, dir+"/"+jreMarker) || pinnedAzulJava(root, dir)
}

// cleanupJavaLeftovers removes, under <home>/runtime, the stages that only
// GRAI creates and the backups of runtimes that GRAI installed. A backup of
// a runtime GRAI cannot attribute to itself stays (it may be the person's
// own); KeptJavaRuntimes lists those. Entries younger than minAge stay too,
// and links are never followed.
func cleanupJavaLeftovers(root *os.Root, minAge time.Duration) error {
	entries, err := fs.ReadDir(root.FS(), "runtime")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	now := time.Now()
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || (!javaStageName.MatchString(name) && !javaBackupName.MatchString(name)) {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) < minAge {
			continue
		}
		p := "runtime/" + name
		if javaBackupName.MatchString(name) && !graiJava(root, p) {
			continue
		}
		if err := root.RemoveAll(p); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// KeptJavaRuntimes lists the backups of earlier runtimes in <home>/runtime
// that GRAI kept because it cannot tell whether it installed them.
func KeptJavaRuntimes(home string) []string {
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), "runtime")
	if err != nil {
		return nil
	}
	var kept []string
	for _, e := range entries {
		if e.IsDir() && javaBackupName.MatchString(e.Name()) && !graiJava(root, "runtime/"+e.Name()) {
			kept = append(kept, filepath.Join(home, "runtime", e.Name()))
		}
	}
	sort.Strings(kept)
	return kept
}

// KeptJavaNotice is the sentence that status and doctor print for each path
// KeptJavaRuntimes returns.
func KeptJavaNotice(path string) string {
	return "GRAI cannot tell whether it installed the Java runtime kept at " + path + ". Delete it when you no longer need it."
}

// removeGRAIJavaBackup removes the backup that installJava just made when
// GRAI installed the runtime it holds.
func removeGRAIJavaBackup(home, backup string) error {
	root, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer root.Close()
	p := "runtime/" + filepath.Base(backup)
	if !graiJava(root, p) {
		return nil
	}
	return root.RemoveAll(p)
}
